//! OSPF 线程:全部实例共用一个,只收发、计时、进出路由;路由计算在另一个线程(`ospf-spf`)。
//!
//! 本线程不等主线程,也不等路由表:分片忙时变化留在实例里按前缀合并,有空位了再取。

use crate::bfdd::{
    family, iface_changes, wall_base, Back, BfdHub, BfdRequest, BfdSub, IgpNotice, Relay, STACK,
};
use crate::dev::{device, ENODEV};
use crate::msg::Msg;
use rbird_bfd::util::Level as BLevel;
use rbird_cli::command::{LsaRouter, LsaScope, ShowLsadb};
use rbird_core::*;
use rbird_ospf::show::{LsadbQuery, LsadbScope};
use rbird_ospf::{
    ExportRoute, IfaceId, Input, Limits, NeighId, Ospf, OspfConfig, Output, Rx, SocketSpec, SpfJob,
};
use rbird_rib::{ChannelConfig, ExportPolicy, Exporter, Importer, PreExport, Rib, Waker};
use rbird_sys::iface::Snapshot;
use rbird_sys::sock::{DgramOpts, DgramSocket, SockOpts};
use rbird_sys::thread::{lock_stack, spawn as spawn_thread, Class, SchedPolicy};
use rbird_sys::{log, Event, Interest, Lane, Mailbox, Reactor, ReactorSize, TimerId, Token};
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::{channel, Sender};
use std::sync::Arc;

/// `show ospf …` 要看什么。
#[derive(Clone, Debug)]
pub enum OspfShow {
    Summary,
    /// 参数是接口名的匹配式。
    Neighbors(Option<String>),
    Interface(Option<String>),
    /// `state` 为假是 `topology`。
    State {
        state: bool,
        all: bool,
    },
    Lsadb(ShowLsadb),
}

impl OspfShow {
    /// 应答编号。实例没起来时用它输出 `<实例名>: is not up`。
    pub fn code(&self) -> u16 {
        match self {
            OspfShow::Summary => 1014,
            OspfShow::Neighbors(_) => 1013,
            OspfShow::Interface(_) => 1015,
            OspfShow::State { .. } => 1016,
            OspfShow::Lsadb(_) => 1017,
        }
    }
}

pub enum OspfMsg {
    /// 这个实例现在用的墙上时间差。
    #[cfg(test)]
    Wall(ProtoId, Sender<i64>),
    Start {
        rib: Arc<Rib>,
        proto: ProtoId,
        cfg: Box<OspfConfig>,
        channel: Box<ChannelConfig>,
        /// 通道的 `preference`。
        preference: u16,
        /// 带 `-R` 接手:头一次算完要报 [`IgpNotice::Learnt`]。
        recover: bool,
        /// 建好了(日志也写完了)答真,通道打不开答假。之后主线程记 up,再发 `Run`。
        reply: Sender<bool>,
    },
    /// 可以用接口了。与 `Start` 分开,日志的次序才和 BIRD 一样:先是区域,再是 up,再是接口。
    Run(ProtoId),
    /// 停下、路由的清空请求送进各分片之后报 `State(Down)`。
    Stop {
        proto: ProtoId,
        /// 控制口的 `graceful restart`。
        graceful: bool,
        /// 邻居马上断开,算出来的路由先留在表里,等 `Release` 再清。
        hold: bool,
    },
    /// 清掉 `hold` 停下的那些留着的路由。
    Release,
    /// 恢复期结束。还没算完的是到时限了,写明在等什么,不再看。
    GrDone,
    Reconfigure {
        proto: ProtoId,
        cfg: Box<OspfConfig>,
        channel: Box<ChannelConfig>,
        preference: u16,
        /// 假:要重启,什么都没改。
        reply: Sender<bool>,
    },
    Reload {
        proto: ProtoId,
        import: bool,
        export: bool,
    },
    /// `rbird_conf::debug` 的位。
    Debug(ProtoId, u32),
    Ifaces(Snapshot),
    /// 没有这个实例时答 `None`。
    Show {
        proto: ProtoId,
        what: OspfShow,
        reply: Sender<Option<Vec<(u16, String)>>>,
    },
    Status(Vec<ProtoId>, Sender<Vec<(ProtoId, String)>>),
    /// 计算线程送回的结果。内部用。
    SpfDone(u32, Box<SpfJob>),
    /// 已排上和正在算的都算完、结果都送进路由表之后答复。
    Sync(Sender<()>),
}

/// 主线程用:取一个实例的 `show ospf …`。
pub fn show(
    mb: &Mailbox<OspfMsg>,
    proto: ProtoId,
    name: &str,
    what: OspfShow,
) -> Vec<(u16, String)> {
    let code = what.code();
    let (reply, rx) = channel();
    let m = OspfMsg::Show { proto, what, reply };
    if mb.send_wait(Lane::Control, m).is_err() {
        log!(Bug, "OSPF thread is gone");
    }
    rx.recv()
        .ok()
        .flatten()
        .unwrap_or_else(|| vec![(code, format!("{name}: is not up"))])
}

/// `ospf_preexport()`:自己产生的路由不引入;主区是 stub 时什么都不引入。
struct Preexport {
    me: ProtoId,
    stub: bool,
}
impl Preexport {
    fn new(me: ProtoId, cf: &OspfConfig) -> Arc<Self> {
        let stub = !cf.accepts_export();
        Arc::new(Self { me, stub })
    }
}
impl ExportPolicy for Preexport {
    fn preexport(&self, r: &Route) -> PreExport {
        match self.never(r.src.proto, None) {
            true => PreExport::Reject,
            false => PreExport::Process,
        }
    }
    fn never(&self, src: ProtoId, _: Option<&PeerRef>) -> bool {
        self.stub || src == self.me
    }
    fn origin_only(&self) -> bool {
        true
    }
}

struct Inst {
    rib: Arc<Rib>,
    proto: ProtoId,
    name: String,
    /// 本次启动的编号,不复用:旧实例的计算结果、套接字事件认不到新实例头上。
    serial: u32,
    /// 标志位:`2 * slot` 是路由表,`2 * slot + 1` 是 BFD。
    slot: u32,
    p: Ospf,
    socks: HashMap<IfaceId, (DgramSocket, SocketSpec)>,
    bfd: HashMap<NeighId, BfdSub>,
    importer: Importer,
    exporter: Exporter,
    src: RouteSrc,
    preference: u16,
    /// 导出还有没取完的。
    pending: bool,
    /// 平滑重启还没恢复完,要引入的路由先不收。
    held: bool,
    /// 整个恢复期已经结束。
    gr_over: bool,
    /// 头一次算完要报。
    recover: bool,
    /// 平滑重启的恢复期:到这时才把接口给它,见 [`rbird_ospf::QUIET`]。
    run_at: Option<BTime>,
    /// 下次什么时候看算完没有;接口还没给它时是 `None`。
    first_at: Option<BTime>,
    /// 上次报的是不是算完了。
    learnt: bool,
    err_at: Option<BTime>,
}

impl Inst {
    /// 把现有的接口都给它。
    fn go(&mut self, ifaces: &Snapshot, now: BTime) {
        for i in ifaces.iter() {
            let e = IfaceEvent::Update(i.clone());
            self.p.handle(now, Input::Iface(e));
        }
        self.first_at = std::mem::take(&mut self.recover).then_some(now);
    }
}

/// 已经停下,清空请求还没送完。
struct Closing {
    proto: ProtoId,
    slot: u32,
    importer: Importer,
    /// 路由还留着,清空请求等 `Release` 才送。
    held: bool,
}

struct Worker {
    r: Reactor<OspfMsg>,
    hub: Arc<BfdHub>,
    back: Relay,
    spf: Sender<(u32, Box<SpfJob>)>,
    insts: Vec<Inst>,
    closing: Vec<Closing>,
    slots: Vec<bool>,
    serial: u32,
    ifaces: Snapshot,
    buf: Vec<u8>,
    /// 等着的人,和每个实例(按启动编号)的标记。
    syncs: Vec<(Sender<()>, HashMap<u32, u64>)>,
}

/// 起来以后待发报文的峰值(字节),各实例里最大的;`show status load` 看。
/// 每批事件处理完 `out` 就发空,平时读到的当前值总是 0,所以只记峰值。
pub struct Pending {
    pub peak: AtomicUsize,
    pub neigh_peak: AtomicUsize,
    /// 记着各邻居要哪几条占的内存的峰值,上限管的是它。
    pub reply_peak: AtomicUsize,
    /// 累计:到上限没答的、已经排着没再记的 LSA 条数。
    pub dropped: AtomicU64,
    pub repeated: AtomicU64,
}

pub static PENDING: Pending = Pending {
    peak: AtomicUsize::new(0),
    neigh_peak: AtomicUsize::new(0),
    reply_peak: AtomicUsize::new(0),
    dropped: AtomicU64::new(0),
    repeated: AtomicU64::new(0),
};

/// 最多多少个实例。
const SLOTS: usize = 1024;
/// 一次事件从一个套接字最多收多少个,收完让计时器和别的套接字跑一轮。
const RX_TURN: usize = 32;
/// 一轮里给邻居的数据库应答最多发多少字节左右,发完先去收别的套接字。最大的报文两个;平常的库一轮就发完。
const REPLY_TURN: usize = 120 << 10;
/// 判邻居失联之前每个套接字最多收多少个。比接收缓冲装得下的多(每个至少占 768 字节),
/// 所以醒来时已经在排队的一定读得完;之后才到的不算积压,被洪水冲时也不会一直收下去。
const RX_DRAIN: usize = 4096;
const EXPORT_TURN: usize = 256;
const RETRY: i64 = 1000;
/// 恢复期里隔多久看一次头一次算完没有(微秒)。
const FIRST: i64 = 100_000;

fn id(serial: u32, i: IfaceId) -> Token {
    Token(u64::from(serial) << 32 | u64::from(i.0))
}

/// 起 OSPF 线程和计算线程。`lock` 为真时把栈锁在内存里。
pub fn spawn(
    main: Mailbox<Msg>,
    hub: Arc<BfdHub>,
    policy: SchedPolicy,
    lock: bool,
) -> io::Result<Mailbox<OspfMsg>> {
    let (r, mb) = Reactor::new(ReactorSize {
        queue: 1024,
        flags: 2 * SLOTS,
        preallocate: true,
    })?;
    let back = Relay::spawn("ospf-aux", main, policy, || {})?;
    let warn = |w: &str| log!(Warn, "{w}");
    let (spf, jobs) = channel::<(u32, Box<SpfJob>)>();
    let to = mb.clone();
    spawn_thread("ospf-spf", Class::Worker, policy, warn, move || {
        while let Ok((serial, mut j)) = jobs.recv() {
            j.run();
            // OSPF 线程从不等计算线程,可以等它腾出队列
            if to
                .send_wait(Lane::Control, OspfMsg::SpfDone(serial, j))
                .is_err()
            {
                return;
            }
        }
    })?;
    let w = Worker {
        r,
        hub,
        back,
        spf,
        insts: Vec::new(),
        closing: Vec::new(),
        slots: Vec::new(),
        serial: 0,
        ifaces: Arc::default(),
        buf: vec![0; 65536],
        syncs: Vec::new(),
    };
    spawn_thread("ospf", Class::Critical, policy, warn, move || w.run(lock))?;
    Ok(mb)
}

impl Worker {
    fn log(&mut self, l: BLevel, m: String) {
        self.back.give(Back::Log(l, m));
    }

    fn run(mut self, lock: bool) {
        if lock {
            if let Err(e) = lock_stack(STACK) {
                self.log(BLevel::Warn, format!("Cannot lock memory of OSPF: {e}"));
            }
        }
        let mut ev = Vec::new();
        loop {
            let next = self.insts.iter().filter_map(|i| i.p.next_deadline()).min();
            let again = self.back.retry().then(|| BTime(BTime::now().0 + RETRY));
            let first = self.insts.iter().filter_map(|i| i.first_at).min();
            let run = self.insts.iter().filter_map(|i| i.run_at).min();
            match [next, again, first, run].into_iter().flatten().min() {
                Some(t) => self.r.timers.set(TimerId(0), t),
                None => self.r.timers.cancel(TimerId(0)),
            }
            ev.clear();
            if let Err(e) = self.r.poll(&mut ev) {
                self.log(BLevel::Error, format!("OSPF: {e}"));
                return;
            }
            // 每次醒来现取,系统校时之后口令的有效期当场按新时间算
            let wall = wall_base();
            for x in &mut self.insts {
                x.p.set_wall_base(wall);
            }
            // 要在收积压、判失联之前
            let stall = self.r.stall();
            if stall > 0 {
                let now = BTime::now();
                for x in &mut self.insts {
                    x.p.stalled(now, stall);
                }
            }
            // 套接字先收,再处理到点的计时器:耽误过的话,邻居的 hello 其实已经到了
            for e in ev.drain(..) {
                match e {
                    Event::Io { token, .. } => self.read(token),
                    Event::Flag(f) => self.woken(f),
                    Event::Msg(m) => self.msg(m),
                    Event::Timer(_) => {}
                }
            }
            for i in 0..self.insts.len() {
                self.settle(i);
            }
            if !self.syncs.is_empty() {
                self.answer();
            }
        }
    }

    /// 答复等着的人。
    fn answer(&mut self) {
        let insts = &self.insts;
        // 停下的实例:清空请求也要送完
        let closing = !self.closing.is_empty();
        self.syncs.retain_mut(|(tx, marks)| {
            marks.retain(|serial, m| {
                let x = insts.iter().find(|x| x.serial == *serial);
                // `import` 每轮把结果取完才停;分片忙时没取完,等下一轮
                x.is_some_and(|x| !x.p.calc_passed(*m) || x.importer.is_blocked())
            });
            let done = marks.is_empty() && !closing;
            if done {
                let _ = tx.send(());
            }
            !done
        });
    }

    fn at(&self, p: ProtoId) -> Option<usize> {
        self.insts.iter().position(|x| x.proto == p)
    }

    fn read(&mut self, t: Token) {
        let (serial, iface) = ((t.0 >> 32) as u32, IfaceId(t.0 as u32));
        if let Some(x) = self.insts.iter_mut().find(|x| x.serial == serial) {
            Self::receive(x, &mut self.buf, iface, RX_TURN);
        }
    }

    fn receive(x: &mut Inst, buf: &mut [u8], iface: IfaceId, most: usize) {
        let Some((k, _)) = x.socks.get(&iface) else {
            return;
        };
        for _ in 0..most {
            let p = match k.recv(buf) {
                Ok(p) => p,
                Err(e) if e.kind() == io::ErrorKind::InvalidData => continue,
                Err(_) => return,
            };
            let r = Rx {
                iface,
                src: p.src,
                dst: p.dst.unwrap_or(p.src),
                ttl: p.ttl,
                data: buf.get(p.start..p.end).unwrap_or(&[]),
            };
            x.p.rx(BTime::now(), r);
        }
    }

    /// 计时器、要发的包、路由进出。每轮每个实例都过一遍。
    fn settle(&mut self, i: usize) {
        // 收空与判断用同一个时刻:中间又耽误了,留给下一轮判
        let now = BTime::now();
        if let Some(x) = self.insts.get_mut(i) {
            if x.run_at.is_some_and(|t| t <= now) {
                x.run_at = None;
                x.go(&self.ifaces, now);
            }
            if x.p.inactivity_due(now) {
                // 上面只收了这一批报了可读的,一次最多 64 个套接字、每个 `RX_TURN` 个报文
                let l: Vec<IfaceId> = x.socks.keys().copied().collect();
                for iface in l {
                    Self::receive(x, &mut self.buf, iface, RX_DRAIN);
                }
            }
            if x.p.recovering() {
                Self::bfd_states(x, now);
            }
            x.p.poll(now);
            if x.held && x.gr_over && !x.p.recovering() {
                x.held = false;
                x.exporter.start();
                x.pending = true;
            }
        }
        self.export(i, now);
        self.outputs(i);
        self.import(i);
        self.learnt(i, now);
    }

    /// 平滑重启恢复要等 BFD 会话重新建好。
    fn bfd_states(x: &mut Inst, now: BTime) {
        for (n, s) in &x.bfd {
            if s.state() == rbird_bfd::State::Up {
                x.p.handle(now, Input::BfdUp(*n));
            }
        }
        let bfd = &x.bfd;
        x.p.recovery_bfd(&|n| {
            (bfd.get(&n)).is_none_or(|s| s.state() == rbird_bfd::State::AdminDown)
        });
    }

    /// 恢复期里每隔 `FIRST` 看一次 OSPF 学来的路由算完没有,算完并且都送进路由表就报,又没好也报。
    fn learnt(&mut self, i: usize, now: BTime) {
        let Some(x) = self.insts.get_mut(i) else {
            return;
        };
        let Some(at) = x.first_at else { return };
        for (n, s) in &x.bfd {
            if s.state() == rbird_bfd::State::Up {
                x.p.handle(now, Input::BfdUp(*n));
            }
        }
        let bfd = &x.bfd;
        // 没有 BFD 协议接管的一直是 AdminDown
        let none = |n| (bfd.get(&n)).is_none_or(|s| s.state() == rbird_bfd::State::AdminDown);
        // 报过算完之后,邻居一断当场就要报,不等下一次:正好这时放开就晚了
        if at > now && !(x.learnt && !x.p.first_up(now, &none)) {
            return;
        }
        x.first_at = Some(BTime(now.0 + FIRST));
        // `import` 刚把结果取完;分片忙时没取完,下次再看。
        // 报过算完也接着看,直到恢复期真的结束:别的协议还没好时邻居可能又断了(旧 BFD 会话超时就在这时候)
        let ok = x.p.first_done(now, &none) && (x.learnt || !x.importer.is_blocked());
        if ok != x.learnt {
            x.learnt = ok;
            self.back.give(Back::Notice(x.proto, IgpNotice::Learnt(ok)));
        }
    }

    fn outputs(&mut self, i: usize) {
        let Some(x) = self.insts.get_mut(i) else {
            return;
        };
        let s = x.p.take_out_stats();
        if s != Default::default() {
            PENDING.peak.fetch_max(s.peak, Relaxed);
            PENDING.neigh_peak.fetch_max(s.neigh_peak, Relaxed);
            PENDING.reply_peak.fetch_max(s.reply_peak, Relaxed);
        }
        if s.dropped + s.repeated > 0 {
            PENDING.dropped.fetch_add(s.dropped, Relaxed);
            PENDING.repeated.fetch_add(s.repeated, Relaxed);
        }
        let (mut room, now) = (REPLY_TURN, BTime::now());
        while let Some(o) = x.p.pop_output_within(&mut room, now) {
            let mut err = None;
            match o {
                Output::Open(s) => {
                    let iface = s.iface;
                    let r = open(&s, &self.ifaces).and_then(|k| {
                        self.r.register(&k, id(x.serial, iface), Interest::READ)?;
                        x.socks.insert(iface, (k, s));
                        Ok(())
                    });
                    let result = r.map_err(|e| e.to_string());
                    x.p.handle(BTime::now(), Input::SocketReady { iface, result });
                }
                // 关掉描述符时内核自动撤销登记
                Output::Close(k) => drop(x.socks.remove(&k)),
                Output::KernelChecksum(k, on) => {
                    if let Some((k, _)) = x.socks.get(&k) {
                        err = k.set_ipv6_checksum(if on { 12 } else { -1 }).err();
                    }
                }
                Output::JoinDr(k, g) => {
                    if let Some((k, s)) = x.socks.get(&k) {
                        err = k.join_group(g, s.ifindex).err();
                    }
                }
                Output::LeaveDr(k, g) => {
                    if let Some((k, s)) = x.socks.get(&k) {
                        err = k.leave_group(g, s.ifindex).err();
                    }
                }
                Output::Send { iface, dst, data } => {
                    if let Some((k, s)) = x.socks.get(&iface) {
                        // 发不出去就当丢包,OSPF 自己会重传
                        err = k
                            .send_to(&data, dst, 0, Some(s.local), s.ifindex)
                            .err()
                            .filter(|e| e.kind() != io::ErrorKind::WouldBlock);
                    }
                    x.p.recycle(data);
                }
                Output::BfdAdd {
                    neigh,
                    addr,
                    local,
                    ifindex,
                } => {
                    let q = BfdRequest {
                        remote: addr,
                        local: Some(local),
                        iface: Some(ifindex),
                        vrf: x.p.config().vrf,
                        opts: Default::default(),
                    };
                    let sub = self.hub.request(q, waker(&self.r, 2 * x.slot + 1));
                    x.bfd.insert(neigh, sub);
                }
                Output::BfdDel(n) => drop(x.bfd.remove(&n)),
                Output::RunSpf(j) => {
                    if self.spf.send((x.serial, j)).is_err() {
                        self.back.give(Back::Log(
                            BLevel::Bug,
                            format!("{}: SPF thread is gone", x.name),
                        ));
                    }
                }
                Output::Log(l, m) => self.back.give(Back::Log(l, m)),
            }
            if let Some(e) = err {
                let now = BTime::now();
                if x.err_at.is_none_or(|t| now.0 - t.0 > 1_000_000) {
                    x.err_at = Some(now);
                    let m = format!("{}: Socket error: {e}", x.name);
                    self.back.give(Back::Log(BLevel::Error, m));
                }
            }
        }
        if x.p.has_replies() {
            // 先收一轮别的邻居的请求,再接着发
            self.r.mailbox().set_flag(2 * x.slot);
        }
    }

    /// 算出来的路由送进表。分片忙时停下,剩下的在实例里按前缀合并着。
    fn import(&mut self, i: usize) {
        let Some(x) = self.insts.get_mut(i) else {
            return;
        };
        while !x.importer.is_blocked() {
            let Some((net, r)) = x.p.next_route() else {
                break;
            };
            x.importer.update(RouteUpdate {
                net,
                src: x.src,
                attrs: r.map(|r| Arc::new(r.to_attrs(x.preference))),
            });
        }
        x.importer.flush();
    }

    /// 要引入的外部路由。
    fn export(&mut self, i: usize, now: BTime) {
        let Some(x) = self.insts.get_mut(i).filter(|x| x.pending) else {
            return;
        };
        let mut ev = Vec::new();
        x.pending = x.exporter.poll(EXPORT_TURN, &mut ev);
        for e in ev {
            if matches!(e, ExportEvent::FeedEnd { .. }) {
                self.back.give(Back::Notice(x.proto, IgpNotice::Fed));
            }
            x.p.handle(
                now,
                match e {
                    ExportEvent::Route(c) => Input::Export {
                        net: c.net,
                        route: c.new.map(|r| ExportRoute::from_attrs(&r.attrs)),
                    },
                    ExportEvent::FeedBegin { .. } => Input::FeedBegin,
                    ExportEvent::FeedEnd { .. } => Input::FeedEnd,
                },
            );
        }
        x.p.poll(now);
        if x.pending {
            // 先让套接字和计时器跑一轮
            self.r.mailbox().set_flag(2 * x.slot);
        }
    }

    fn woken(&mut self, f: u32) {
        let slot = f / 2;
        if let Some(i) = self.closing.iter().position(|c| c.slot == slot) {
            self.finish(i);
            return;
        }
        let Some(x) = self.insts.iter_mut().find(|x| x.slot == slot) else {
            return;
        };
        if f == 2 * slot {
            x.pending = !x.held;
            x.importer.flush();
            return;
        }
        let now = BTime::now();
        for (n, s) in &x.bfd {
            if s.take().is_some_and(|e| e.down) {
                x.p.handle(now, Input::BfdDown(*n));
            }
        }
    }

    /// 清空请求送完了就算停下。
    fn finish(&mut self, i: usize) {
        let Some(c) = self.closing.get_mut(i) else {
            return;
        };
        if !c.importer.flush() || c.held {
            return;
        }
        let c = self.closing.remove(i);
        if let Some(s) = self.slots.get_mut(c.slot as usize) {
            *s = false;
        }
        let n = IgpNotice::State(ProtoState::Down);
        self.back.give(Back::Notice(c.proto, n));
    }

    // ---- 主线程的命令 ----

    fn msg(&mut self, m: OspfMsg) {
        let now = BTime::now();
        match m {
            OspfMsg::Start {
                rib,
                proto,
                cfg,
                channel,
                preference,
                recover,
                reply,
            } => {
                let ok = self.start(rib, proto, *cfg, *channel, preference, recover);
                // 日志也走这条路,排在它们后面
                self.back.give(Back::Answer(reply, ok));
            }
            OspfMsg::Run(p) => {
                if let Some(x) = self.at(p).and_then(|i| self.insts.get_mut(i)) {
                    if x.p.recovering() {
                        x.run_at = Some(BTime(now.0 + rbird_ospf::QUIET));
                    } else {
                        x.go(&self.ifaces, now);
                    }
                }
            }
            OspfMsg::Stop {
                proto,
                graceful,
                hold,
            } => self.stop(proto, graceful, hold),
            OspfMsg::Release => {
                // 倒着来:收完尾的会从列表里去掉
                for i in (0..self.closing.len()).rev() {
                    if let Some(c) = self.closing.get_mut(i).filter(|c| c.held) {
                        c.held = false;
                        c.importer.op(ChannelOp::Flush);
                        self.finish(i);
                    }
                }
            }
            OspfMsg::GrDone => {
                let mut l = Vec::new();
                for x in &mut self.insts {
                    x.gr_over = true;
                    x.recover = false;
                    if x.first_at.take().is_some() && !x.learnt {
                        let w = x.p.first_waits(now, &|_| false);
                        let w = w.unwrap_or_else(|| "routing table calculation".into());
                        l.push(format!(
                            "{}: Not recovered in time, waiting for {w}",
                            x.name
                        ));
                    }
                }
                for m in l {
                    self.log(BLevel::Warn, m);
                }
            }
            OspfMsg::Reconfigure {
                proto,
                cfg,
                channel,
                preference,
                reply,
            } => {
                let ok = self
                    .at(proto)
                    .is_some_and(|i| self.reconfigure(i, *cfg, *channel, preference));
                let _ = reply.send(ok);
            }
            OspfMsg::Reload {
                proto,
                import,
                export,
            } => {
                let Some(x) = self.at(proto).and_then(|i| self.insts.get_mut(i)) else {
                    return;
                };
                if import {
                    x.importer.reset_limits();
                    x.p.reload_routes(now);
                }
                // 还压着的,放开时本来就从头灌
                if export && !x.held {
                    x.exporter.refeed();
                    x.pending = true;
                }
            }
            OspfMsg::Debug(p, d) => {
                if let Some(x) = self.at(p).and_then(|i| self.insts.get_mut(i)) {
                    x.p.set_debug(rbird_bfd::from_conf::debug(d));
                }
            }
            #[cfg(test)]
            OspfMsg::Wall(p, tx) => {
                if let Some(x) = self.at(p).and_then(|i| self.insts.get(i)) {
                    let _ = tx.send(x.p.wall_base());
                }
            }
            OspfMsg::Ifaces(s) => {
                let l = iface_changes(&self.ifaces, &s);
                self.ifaces = s;
                // 还没给过接口的,到时整份给
                for x in self.insts.iter_mut().filter(|x| x.run_at.is_none()) {
                    for e in &l {
                        x.p.handle(now, Input::Iface(e.clone()));
                    }
                }
            }
            OspfMsg::Show { proto, what, reply } => {
                let i = self.at(proto).and_then(|i| self.insts.get(i));
                let _ = reply.send(i.map(|x| lines(&x.p, &what, now)));
            }
            OspfMsg::Status(v, tx) => {
                let r = v.into_iter().filter_map(|p| {
                    let x = self.at(p).and_then(|i| self.insts.get(i))?;
                    Some((p, x.p.status().to_string()))
                });
                let _ = tx.send(r.collect());
            }
            OspfMsg::Sync(tx) => {
                let mark = |x: &mut Inst| (x.serial, x.p.calc_mark());
                let marks = self.insts.iter_mut().map(mark).collect();
                self.syncs.push((tx, marks));
            }
            OspfMsg::SpfDone(serial, j) => {
                if let Some(x) = self.insts.iter_mut().find(|x| x.serial == serial) {
                    x.p.handle(now, Input::SpfDone(j));
                }
            }
        }
    }

    fn start(
        &mut self,
        rib: Arc<Rib>,
        proto: ProtoId,
        cfg: OspfConfig,
        mut ch: ChannelConfig,
        preference: u16,
        recover: bool,
    ) -> bool {
        let now = BTime::now();
        let down = |w: &mut Self, m: String| {
            w.log(BLevel::Error, m);
            false
        };
        let slot = match self.slots.iter().position(|s| !s) {
            Some(i) => i,
            None if self.slots.len() < SLOTS => {
                self.slots.push(false);
                self.slots.len() - 1
            }
            None => return down(self, format!("{}: Too many OSPF instances", cfg.name)),
        };
        ch.mode = ExportMode::Optimal;
        ch.policy = Preexport::new(proto, &cfg);
        let ch = match rib.open_channel(ch) {
            Ok(c) => c,
            Err(e) => return down(self, format!("{}: Cannot open channel: {e}", cfg.name)),
        };
        if let Some(s) = self.slots.get_mut(slot) {
            *s = true;
        }
        let slot = slot as u32;
        let w = waker(&self.r, 2 * slot);
        let mut importer = ch.importer();
        importer.set_waker(w.clone());
        let src = importer.source(0);
        let mut exporter = ch.exporter(w);
        // 平滑重启的恢复期里不收要引入的路由,恢复完再从头灌,与官方同
        let held = recover && cfg.gr_able;
        if !held {
            exporter.start();
        }
        self.serial = self.serial.wrapping_add(1);
        // 只用来错开计时器和取 v2 认证的起始序号,不要求不可预测
        let seed = (wall_base() as u64)
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .wrapping_add(u64::from(self.serial))
            ^ now.0 as u64;
        let name = cfg.name.clone();
        let make = if recover { Ospf::recover } else { Ospf::new };
        let mut p = make(Arc::new(cfg), Limits::default(), seed, now);
        p.set_wall_base(wall_base());
        self.insts.push(Inst {
            rib,
            proto,
            name,
            serial: self.serial,
            slot,
            p,
            socks: HashMap::new(),
            bfd: HashMap::new(),
            importer,
            exporter,
            src,
            preference,
            pending: !held,
            held,
            gr_over: false,
            recover,
            run_at: None,
            first_at: None,
            learnt: false,
            err_at: None,
        });
        self.outputs(self.insts.len() - 1);
        true
    }

    fn stop(&mut self, p: ProtoId, graceful: bool, hold: bool) {
        let Some(i) = self.at(p) else {
            // 没起来过
            let n = IgpNotice::State(ProtoState::Down);
            self.back.give(Back::Notice(p, n));
            return;
        };
        if let Some(x) = self.insts.get_mut(i) {
            match graceful {
                true => x.p.shutdown_graceful(BTime::now()),
                false => x.p.shutdown(BTime::now()),
            }
        }
        // 告诉邻居的 hello(平滑停是 Grace-LSA)和关套接字都在这里发出去
        self.outputs(i);
        let mut x = self.insts.remove(i);
        x.exporter.stop();
        // 要在主线程关通道之前释放
        drop(x.exporter);
        if !hold {
            x.importer.op(ChannelOp::Flush);
        }
        self.closing.push(Closing {
            proto: p,
            slot: x.slot,
            importer: x.importer,
            held: hold,
        });
        self.finish(self.closing.len() - 1);
    }

    fn reconfigure(
        &mut self,
        i: usize,
        cfg: OspfConfig,
        mut ch: ChannelConfig,
        preference: u16,
    ) -> bool {
        let now = BTime::now();
        let Some(x) = self.insts.get_mut(i) else {
            return false;
        };
        if !x.p.reconfigure(now, Arc::new(cfg)) {
            return false;
        }
        ch.mode = ExportMode::Optimal;
        ch.policy = Preexport::new(x.proto, x.p.config());
        if let Err(e) = x.rib.reconfigure_channel(ch, true) {
            // 换表一类主线程比较配置时就已经判为重启,走不到这里
            let m = format!("{}: Cannot reconfigure channel: {e}", x.name);
            self.back.give(Back::Log(BLevel::Bug, m));
            return false;
        }
        if x.preference != preference {
            x.preference = preference;
            x.p.reload_routes(now);
        }
        true
    }
}

fn waker(r: &Reactor<OspfMsg>, flag: u32) -> Waker {
    let mb = r.mailbox();
    Arc::new(move || mb.set_flag(flag))
}

fn open(s: &SocketSpec, ifs: &Snapshot) -> io::Result<DgramSocket> {
    // OSPF 套接字总是属于某个接口,编号 0 或者找不到都不能不绑定就打开
    let Some(dev) = device(s.ifindex, ifs)? else {
        return Err(io::Error::from_raw_os_error(ENODEV));
    };
    let o = DgramOpts {
        common: SockOpts {
            bind_dev: Some(dev),
            ttl: Some(s.ttl),
            tos: Some(s.tos),
            priority: Some(s.priority),
            ..Default::default()
        },
        want_dst: true,
        want_ttl: s.want_ttl,
        rcvbuf: 1 << 20,
        ..Default::default()
    };
    let k = DgramSocket::raw(family(s.local), 89, &o)?;
    if s.kernel_checksum {
        k.set_ipv6_checksum(12)?;
    }
    if s.broadcast {
        k.set_broadcast()?;
    }
    if let Some(g) = s.join {
        k.setup_multicast(s.ifindex, s.ttl)?;
        k.join_group(g, s.ifindex)?;
    }
    Ok(k)
}

fn lines(p: &Ospf, what: &OspfShow, now: BTime) -> Vec<(u16, String)> {
    let mut v = Vec::new();
    let mut w = |c: u16, l: &str| v.push((c, l.to_string()));
    match what {
        OspfShow::Summary => p.show(&mut w),
        OspfShow::Neighbors(i) => p.show_neighbors(i.as_deref(), now, &mut w),
        OspfShow::Interface(i) => p.show_interface(i.as_deref(), &mut w),
        OspfShow::State { state: true, all } => p.show_state(*all, &mut w),
        OspfShow::State { state: false, all } => p.show_topology(*all, &mut w),
        OspfShow::Lsadb(q) => {
            let q = LsadbQuery {
                scope: q.scope.map(|s| match s {
                    LsaScope::Global => LsadbScope::Global,
                    LsaScope::Area(a) => LsadbScope::Area(a),
                    LsaScope::Link => LsadbScope::Link,
                }),
                ty: q.ty.map(|t| t as u16),
                lsid: q.lsid,
                router: q.router.map(|r| match r {
                    LsaRouter::Own => p.config().router_id.0,
                    LsaRouter::Id(i) => i,
                }),
            };
            p.show_lsadb(&q, &mut w);
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msg::Hooks;
    use rbird_rib::RibConfig;
    use std::time::{Duration, Instant};

    /// 起、换配置、看、停一遍;没有接口,所以不开套接字。
    #[test]
    fn lifecycle_without_interfaces() {
        let (mut r, main) = Reactor::<Msg>::new(ReactorSize::default()).unwrap();
        let mut c = RibConfig::new(Arc::new(Hooks(main.clone())));
        c.shards = 2;
        let rib = Arc::new(Rib::new(c));
        let (t, p, ch) = (TableId(1), ProtoId(1), ChannelId(1));
        rib.create_table(t, rbird_rib::TableConfig::new("master4", NetType::Ip4))
            .unwrap();
        rib.add_proto(p, "ospf1", ProtoClass::Ospf);
        let policy = SchedPolicy {
            realtime: false,
            ..Default::default()
        };
        let mb = spawn(main, Arc::default(), policy, false).unwrap();
        let send = |m| assert!(mb.send_wait(Lane::Control, m).is_ok());
        let cfg = |tick| {
            let mut c = OspfConfig::new("ospf1", rbird_ospf::config::Version::V2);
            c.router_id = RouterId(1);
            c.tick = tick;
            c.areas = vec![rbird_ospf::config::AreaConfig::new(RouterId(0))];
            c.finish(false).unwrap();
            Box::new(c)
        };
        let chan = || Box::new(ChannelConfig::new(ch, p, "ipv4", t));
        let mut wait = |n: usize, ms: u64| {
            let (mut v, end) = (vec![], Instant::now() + Duration::from_millis(ms));
            while v.len() < n && Instant::now() < end {
                r.timers.set(TimerId(0), BTime(BTime::now().0 + 100_000));
                let mut ev = vec![];
                r.poll(&mut ev).unwrap();
                v.extend(ev.into_iter().filter_map(|e| match e {
                    // 停得早时灌完的通知可能来不及发
                    Event::Msg(Msg::Igp(_, IgpNotice::Fed)) => None,
                    Event::Msg(Msg::Igp(_, n)) => Some(format!("{n:?}")),
                    Event::Msg(Msg::Flushed(c)) => Some(format!("flushed {}", c.0)),
                    _ => None,
                }));
            }
            v.sort();
            v
        };
        assert_eq!(
            show(&mb, p, "ospf1", OspfShow::Summary)[0].1,
            "ospf1: is not up"
        );
        for hold in [false, true, false] {
            let (reply, rx) = channel();
            send(OspfMsg::Start {
                rib: rib.clone(),
                proto: p,
                cfg: cfg(1),
                channel: chan(),
                preference: 150,
                recover: false,
                reply,
            });
            assert!(rx.recv().unwrap());
            send(OspfMsg::Run(p));
            let (reply, rx) = channel();
            send(OspfMsg::Reconfigure {
                proto: p,
                cfg: cfg(3),
                channel: chan(),
                preference: 151,
                reply,
            });
            assert!(rx.recv().unwrap());
            let l = show(&mb, p, "ospf1", OspfShow::Summary);
            assert!(l.contains(&(1014, "RT scheduler tick: 3".into())), "{l:?}");
            let (tx, rx) = channel();
            send(OspfMsg::Status(vec![p], tx));
            assert_eq!(rx.recv().unwrap(), [(p, "Alone".to_string())]);
            crate::bfdd::wall_follows(&|tx| send(OspfMsg::Wall(p, tx)));
            send(OspfMsg::Stop {
                proto: p,
                graceful: false,
                hold,
            });
            if hold {
                // 答得了这句就是已经停了;路由要等放开才清
                let (tx, rx) = channel();
                send(OspfMsg::Status(vec![p], tx));
                assert_eq!(rx.recv().unwrap(), []);
                assert_eq!(wait(1, 300), [""; 0]);
                send(OspfMsg::Release);
            }
            assert_eq!(wait(2, 20_000), ["State(Down)", "flushed 1"]);
            // 导入、导出两头都已放手,主线程才能关
            rib.close_channel(ch).unwrap();
        }
    }
}
