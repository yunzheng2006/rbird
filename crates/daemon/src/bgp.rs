//! BGP 会话线程:一个线程管若干会话,负责套接字、计时、把路由送进路由表、把变化发给对端。
//! 会话本身是纯逻辑(`rbird_bgp::Session`),这里只搬运。

use crate::bfdd::{BfdHub, BfdRequest, BfdSub};
use crate::dev::{device, ENODEV};
use crate::listen::{claims, Arrival};
use crate::msg::{BgpNotice, Msg, Opened};
use crate::overload::{reading, Act};
use ahash::AHashMap;
use rbird_bfd::RequestOptions;
use rbird_bgp::{
    Accept, BfdSpec, BgpConfig, BgpInfo, ConnectSpec, ExportRules, LogClass, Output, Reconfigure,
    RouteBatch, Session, SessionParams, Shutdown, SockId, Transmit, UpdateLog,
};
use rbird_core::pressure::PressureLevel;
use rbird_core::*;
use rbird_rib::{
    ChannelConfig, ExportPolicy, Exporter, Importer, Intake, Owed, PreExport, Rib, Waker,
};
use rbird_sys::iface::Snapshot;
use rbird_sys::log::{write, Level};
use rbird_sys::sock::{ConnectOpts, SockOpts, TcpStream};
use rbird_sys::{log, Event, Interest, Lane, Mailbox, Reactor, ReactorSize, TimerId, Token};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub enum BgpMsg {
    Add {
        proto: ProtoId,
        params: SessionParams,
        cfg: Arc<BgpConfig>,
        bfd: RequestOptions,
    },
    /// 通道的过滤器等模板;会话建立时用它开通道。
    Start {
        proto: ProtoId,
        channels: Vec<ChannelConfig>,
        gr_recovery: bool,
    },
    /// 轮到这个会话了。
    Acquired(ProtoId),
    Stop(ProtoId, Shutdown),
    Remove(ProtoId),
    Reconfigure {
        proto: ProtoId,
        cfg: Arc<BgpConfig>,
        bfd: RequestOptions,
        router_id: RouterId,
        hostname: String,
        channels: Vec<ChannelConfig>,
        reply: Sender<Option<Vec<(bool, bool)>>>,
    },
    /// 每个通道:(请对端重发,重新下发)。
    Reload(ProtoId, Vec<(bool, bool)>),
    /// 过载:限制或放开一个通道收路由。
    Limit(ProtoId, usize, Act),
    /// 请对端把一个通道从头重发一遍,好重判。一定会答一次 [`BgpNotice::Resent`]。
    /// 真:对端上一遍一直没说发完也请。
    Resend(ProtoId, usize, bool),
    /// 又有标签可分了:补没分到的那几条。
    Labels(ProtoId),
    Ifaces(Snapshot),
    Info(ProtoId, Sender<(BgpInfo, String)>),
    Status(Vec<ProtoId>, Sender<Vec<(ProtoId, String)>>),
    Offer {
        a: Arrival,
        /// 已经问过几个线程;问满一圈后再问一圈,这次接受动态邻居。
        asked: usize,
    },
    /// 生成这个会话的那条连接。
    Adopt(ProtoId, Box<Arrival>),
    ListenFailed(ProtoId, bool),
    Debug(ProtoId, u32),
    /// 旁听什么。
    Tap(ProtoId, u32),
    /// 首次 ROA 收齐了,或者内存紧张:看看有没有等着重判的(`recheck.rs`)。
    Recheck,
    /// 平滑重启恢复结束,放开推迟的导出。
    GrDone,
    /// 各会话手里攒着的都送进路由表之后答复。
    Sync(Sender<()>),
}

struct Rules(ExportRules);
impl ExportPolicy for Rules {
    fn preexport(&self, r: &Route) -> PreExport {
        if self.0.allows(r) {
            PreExport::Process
        } else {
            PreExport::Reject
        }
    }
    fn never(&self, src: ProtoId, peer: Option<&PeerRef>) -> bool {
        self.0.never(src, peer)
    }
    fn passes(&self, src: ProtoId, attrs: &RouteAttrs) -> bool {
        self.0.passes(src, attrs)
    }
}

struct Conn {
    stream: TcpStream,
    token: u64,
    connecting: bool,
    out: Vec<u8>,
    pos: usize,
    interest: Interest,
}

struct Chan {
    importer: Importer,
    exporter: Exporter,
    slot: u32,
    /// 平滑重启恢复期间先不导出。
    gr_wait: bool,
    pending: bool,
    /// 取来了、会话还放不下的。重新下发时也不能清:导出器已经记成送过了,丢了撤销,对端会一直留着
    /// 旧路由。只有停导出时才清。
    held: VecDeque<ExportEvent>,
    /// 正在从 import table 重放。
    replay: bool,
}

struct Sess {
    s: Session,
    templates: Vec<ChannelConfig>,
    conns: AHashMap<SockId, Conn>,
    chans: Vec<Option<Chan>>,
    /// 路由表忙,先不读套接字。
    blocked: bool,
    /// 过载时读满一份就歇到这时(计时器编号加 `THROTTLE`)。
    throttled: bool,
    rate: Option<u32>,
    internal: bool,
    /// 有 TCP 密码。
    secured: bool,
    /// 上次等过各分片之后又收了单播路由,见 [`Worker::order`]。
    ahead: bool,
    bfd: Option<BfdSub>,
    vrf: Option<IfIndex>,
    bfd_opts: RequestOptions,
}

/// 限速计时器:会话编号加上它。
const THROTTLE: u64 = 1 << 32;

/// 等着的人,和他还在等的通道。
type Syncing = (Sender<()>, HashSet<(ProtoId, usize)>);

struct Worker {
    r: Reactor<BgpMsg>,
    /// 全部会话共用。
    update_log: Arc<UpdateLog>,
    main: Mailbox<Msg>,
    rib: Arc<Rib>,
    /// 全部会话线程的邮箱,转交没人认领的连接用。
    peers: Vec<Mailbox<BgpMsg>>,
    me: usize,
    /// 每条更新要按编号找会话和连接几十次,不用标准库那种慢而防碰撞的哈希。
    sess: AHashMap<ProtoId, Sess>,
    tokens: AHashMap<u64, (ProtoId, SockId)>,
    next_token: u64,
    /// 唤醒标志位 → 会话与通道。
    slots: Vec<Option<(ProtoId, usize)>>,
    /// BFD 标志位(减去 `SLOTS`)→ 会话。
    bfd_slots: Vec<Option<ProtoId>>,
    hub: Arc<BfdHub>,
    ifaces: rbird_bgp::neigh::Ifaces,
    pressure: Arc<Pressure>,
    /// 内存危急时可以拒收新前缀(手工打开的)。
    refuse: bool,
    /// 整个程序在停,见 [`Pool::halt`]。
    halt: Arc<AtomicBool>,
    buf: Vec<u8>,
    syncs: Vec<Syncing>,
    /// 这一轮里投给路由表、还没处理的零散更新。
    owed: Owed,
    /// 最早什么时候可以再等各分片,见 [`Worker::order`]。
    order_next: Instant,
    /// 从导出器取事件用,反复用。
    events: Vec<ExportEvent>,
    /// 开始处理当前这件事的时刻:一件事里不必反复问时钟。
    now: BTime,
}

/// 每个线程最多多少个通道。
const SLOTS: usize = 16 * 1024;
/// 主线程排着的消息少于这么多,才当场处理路由表。远小于队列上限。
const MAIN_ROOM: usize = 256;
const TX_CHUNK: usize = 64 * 1024;

pub struct Pool {
    pub workers: Vec<Mailbox<BgpMsg>>,
    placed: RefCell<Placement>,
    halt: Arc<AtomicBool>,
}

/// 哪个会话在哪个线程。按协议编号取余会让两路全表凑巧挤在同一个线程,别的线程却空着。
#[derive(Default)]
struct Placement(HashMap<ProtoId, usize>);

impl Placement {
    /// 放到会话最少的线程;已经放过的不动。
    fn add(&mut self, p: ProtoId, threads: usize) -> usize {
        if let Some(i) = self.0.get(&p) {
            return *i;
        }
        let load = |i: &usize| self.0.values().filter(|x| *x == i).count();
        let i = (0..threads).min_by_key(load).unwrap_or(0);
        self.0.insert(p, i);
        i
    }
}

impl Pool {
    pub fn new(
        n: usize,
        main: Mailbox<Msg>,
        rib: &Arc<Rib>,
        pressure: &Arc<Pressure>,
        hub: &Arc<BfdHub>,
        policy: rbird_sys::thread::SchedPolicy,
        refuse: bool,
    ) -> io::Result<Self> {
        let mut rs = Vec::new();
        for _ in 0..n.max(1) {
            rs.push(Reactor::new(ReactorSize {
                queue: 8192,
                // 后一半给 BFD
                flags: 2 * SLOTS,
                preallocate: false,
            })?);
        }
        let workers: Vec<_> = rs.iter().map(|r| r.1.clone()).collect();
        let update_log = Arc::<UpdateLog>::default();
        let halt = Arc::<AtomicBool>::default();
        for (me, (r, _)) in rs.into_iter().enumerate() {
            let w = Worker {
                update_log: update_log.clone(),
                r,
                main: main.clone(),
                rib: rib.clone(),
                peers: workers.clone(),
                me,
                sess: AHashMap::new(),
                tokens: AHashMap::new(),
                next_token: 0,
                slots: Vec::new(),
                bfd_slots: Vec::new(),
                hub: hub.clone(),
                ifaces: Arc::new([]),
                pressure: pressure.clone(),
                refuse,
                halt: halt.clone(),
                buf: vec![0; 64 * 1024],
                syncs: Vec::new(),
                owed: rib.owed(),
                order_next: Instant::now(),
                events: Vec::new(),
                now: BTime::now(),
            };
            let warn = |w: &str| log!(Warn, "{w}");
            let class = rbird_sys::thread::Class::Worker;
            rbird_sys::thread::spawn(&format!("bgp-{me}"), class, policy, warn, move || w.run())?;
        }
        Ok(Self {
            workers,
            placed: RefCell::default(),
            halt,
        })
    }
    /// 整个程序要停了:从现在起各会话不再往外发路由变化,只等着断开。协议是一个一个停的,先停的
    /// 一清路由,还没停的会话就会把撤销发给对端;平滑重启时对端便不替我们留这些路由了。
    /// 停机没有反悔,这个标记不会放下。
    pub fn halt(&self) {
        self.halt.store(true, Ordering::Release);
    }
    /// 会话在哪个线程;还没建就没有。
    pub fn thread_of(&self, p: ProtoId) -> Option<usize> {
        self.placed.borrow().0.get(&p).copied()
    }
    /// 主线程专用:会话线程从不等主线程,可以等它腾出队列。
    pub fn send(&self, p: ProtoId, m: BgpMsg) {
        let mut placed = self.placed.borrow_mut();
        let i = placed.add(p, self.workers.len());
        if matches!(m, BgpMsg::Remove(_)) {
            placed.0.remove(&p);
        }
        if self.workers[i].send_wait(Lane::Control, m).is_err() {
            log!(Bug, "BGP worker is gone");
        }
    }
    pub fn broadcast(&self, f: impl Fn() -> BgpMsg) {
        for w in &self.workers {
            let _ = w.send_wait(Lane::Control, f());
        }
    }
}

fn sock_opts(o: &rbird_bgp::SockOpts) -> SockOpts {
    SockOpts {
        ttl: Some(o.ttl),
        min_ttl: o.min_ttl,
        tos: Some(0xc0),
        ..Default::default()
    }
}

impl Worker {
    fn run(mut self) {
        let mut ev = Vec::new();
        loop {
            if let Err(e) = self.r.poll(&mut ev) {
                log!(Err, "BGP: {e}");
                return;
            }
            for e in ev.drain(..) {
                self.now = BTime::now();
                match e {
                    Event::Timer(t) if t.0 >= THROTTLE => {
                        let p = ProtoId(t.0 as u32);
                        if let Some(x) = self.sess.get_mut(&p) {
                            x.throttled = false;
                        }
                        self.rearm(p);
                    }
                    Event::Timer(t) => {
                        let p = ProtoId(t.0 as u32);
                        let rx = self.rx_pending(p);
                        self.with(p, |s, now| s.timeout(now, rx));
                    }
                    Event::Io {
                        token,
                        readable,
                        writable,
                    } => self.io(token.0, readable, writable),
                    Event::Flag(f) => self.woken(f),
                    Event::Msg(m) => self.msg(m),
                }
            }
            // 路由表那边会用"等到有空位"的方式通知主线程(超限、清空),而主线程可能正等着
            // 本线程答复。队列空着大半才当场做,否则交给分片线程
            if self.main.gauge().len() < MAIN_ROOM {
                self.owed.settle();
            } else {
                self.owed.hand_over();
            }
            if !self.syncs.is_empty() {
                self.answer();
            }
        }
    }

    /// 答复等着各会话送完的人。
    fn answer(&mut self) {
        let sess = &self.sess;
        self.syncs.retain_mut(|(tx, left)| {
            // 通道关了就没有可等的:关之前已经送完
            left.retain(|(p, i)| {
                let c = sess.get(p).and_then(|x| x.chans.get(*i));
                c.is_some_and(Option::is_some)
            });
            if left.is_empty() {
                let _ = tx.send(());
            }
            !left.is_empty()
        });
    }

    fn notify(&self, p: ProtoId, n: BgpNotice) {
        // 主线程可能正在等本线程答复,所以不能无限等它;它的控制队列按协议数留够了
        if self.main.try_send(Lane::Control, Msg::Bgp(p, n)).is_err() {
            log!(Bug, "main queue refused a BGP notice");
        }
    }

    /// 对会话做一件事,然后把它的要求都办了。
    fn with(&mut self, p: ProtoId, f: impl FnOnce(&mut Session, BTime)) {
        let now = self.now;
        if let Some(x) = self.sess.get_mut(&p) {
            f(&mut x.s, now);
            self.settle(p);
        }
    }

    fn settle(&mut self, p: ProtoId) {
        loop {
            let Some(x) = self.sess.get_mut(&p) else {
                return;
            };
            let Some(o) = x.s.poll() else { break };
            self.output(p, o);
        }
        let Some(x) = self.sess.get_mut(&p) else {
            return;
        };
        let mut blocked = false;
        for (i, c) in x.chans.iter_mut().enumerate() {
            let Some(c) = c else { continue };
            let sent = c.importer.flush_direct(&mut self.owed);
            blocked |= !sent;
            if !c.replay && c.importer.recheck_due() {
                // 和重放 `import table` 走同一条路
                c.replay = true;
                self.r.mailbox().set_flag(c.slot);
            }
            if sent && !c.replay {
                // 送空过一次,放标记之前攒着的就都送出去了
                for w in &mut self.syncs {
                    w.1.remove(&(p, i));
                }
            }
        }
        let was = std::mem::replace(&mut x.blocked, blocked);
        let (id, t) = (TimerId(p.0.into()), x.s.next_timeout());
        // 每处理一批都会到这里,多数时候没变
        if self.r.timers.deadline(id) != t {
            match t {
                Some(t) => self.r.timers.set(id, t),
                None => self.r.timers.cancel(id),
            }
        }
        if was != blocked {
            self.rearm(p);
        }
    }

    /// 按当前需要重新登记每条连接关心什么。
    fn rearm(&mut self, p: ProtoId) {
        let Some(x) = self.sess.get_mut(&p) else {
            return;
        };
        for c in x.conns.values_mut() {
            let want = Interest {
                read: !c.connecting && !x.blocked && !x.throttled,
                write: c.connecting || c.pos < c.out.len(),
            };
            if want != c.interest && self.r.modify(&c.stream, Token(c.token), want).is_ok() {
                c.interest = want;
            }
        }
    }

    fn rx_pending(&self, p: ProtoId) -> bool {
        let Some(x) = self.sess.get(&p) else {
            return false;
        };
        x.conns.values().any(|c| c.stream.readable())
    }

    fn output(&mut self, p: ProtoId, o: Output) {
        match o {
            Output::Log(c, m) => write(
                match c {
                    LogClass::Trace => Level::Trace,
                    LogClass::Info => Level::Info,
                    LogClass::Remote => Level::Remote,
                    LogClass::Warn => Level::Warn,
                    LogClass::Error => Level::Err,
                },
                format_args!("{m}"),
            ),
            Output::State(st) => {
                match st {
                    ProtoState::Up => self.start_export(p),
                    ProtoState::Stop | ProtoState::Down => self.stop_channels(p),
                    // 对端平滑重启:路由留着,导出要停,否则重连后不会当作第一次下发,
                    // 也就不发 End-of-RIB,对端清不掉旧路由
                    ProtoState::Start => self.pause_export(p),
                }
                self.notify(p, BgpNotice::State(st));
            }
            Output::Disabled => self.notify(p, BgpNotice::Disabled),
            Output::Listen(l) => self.notify(p, BgpNotice::Listen(l)),
            Output::Unlisten(l) => self.notify(p, BgpNotice::Unlisten(l)),
            Output::GrUnlock(c) => self.notify(p, BgpNotice::GrUnlock(c)),
            Output::Connect(id, c) => self.connect(p, id, &c),
            Output::Close(id) => {
                if let Some(c) = self.sess.get_mut(&p).and_then(|x| x.conns.remove(&id)) {
                    self.tokens.remove(&c.token);
                }
            }
            Output::WantWrite(id) => {
                // 已经在等套接字能写了,到时会接着取;现在去写只会白试一次
                let c = self.sess.get(&p).and_then(|x| x.conns.get(&id));
                if !c.is_some_and(|c| c.interest.write && c.pos < c.out.len()) {
                    self.transmit(p, id);
                }
            }
            Output::Established(_, info) => {
                if let Some(x) = self.sess.get_mut(&p) {
                    // 限速是跟着连接的,新连接要重新设
                    x.rate = None;
                }
                let limited = self.open_channels(p, &info);
                // 没开成的通道(编号用完了)收到的路由没处放,不能还显示 up
                let chans = self.sess.get(&p).map(|x| &x.chans);
                let open = |i| chans.is_some_and(|c| c.get(i).is_some_and(Option::is_some));
                let up = info.iter().enumerate().map(|(i, c)| Opened {
                    active: c.active && open(i),
                    reloadable: c.reloadable,
                    limited: limited.contains(&i),
                });
                self.notify(p, BgpNotice::Channels(up.collect()));
            }
            Output::Routes(b) => {
                self.order(p, &b);
                if let Some(c) = self.chan(p, b.channel) {
                    // 不用 add-path 时一批里都是同一个来源,只查一次
                    let mut last = None;
                    for (net, path) in b.nets {
                        let src = match last {
                            Some((p, s)) if p == path => s,
                            _ => c.importer.source(path),
                        };
                        last = Some((path, src));
                        c.importer.update(RouteUpdate {
                            net,
                            src,
                            attrs: b.attrs.clone(),
                        });
                    }
                }
            }
            Output::Channel(i, op) => {
                if let Some(c) = self.chan(p, i) {
                    c.importer.op(op);
                }
            }
            Output::RequestFeed(i) => {
                // 恢复期内还没开始导出:这次请求由开始导出时的首次喂送回应
                if let Some(c) = self.chan(p, i) {
                    c.exporter.refeed();
                    self.export(p, i);
                }
            }
            Output::Recovered(i) => self.notify(p, BgpNotice::Recovered(i)),
            Output::Resent(i, r) => self.notify(p, BgpNotice::Resent(i, Ok(r))),
            Output::Bfd(spec) => self.bfd(p, spec),
            Output::Tap(t) => crate::mrt::tapped(&t),
        }
    }

    fn name(&self, p: ProtoId) -> String {
        self.sess
            .get(&p)
            .and_then(|x| x.templates.first())
            .and_then(|_| self.rib.filter_env().proto_name(p))
            .map_or_else(|| "?".into(), |n| n.to_string())
    }

    /// 对端先发单播路由、再发管着它的 flowspec 规则,规则校验时那些路由要已经在表里:入方向过滤器只跑
    /// 一次,这时判成不通过、被它拒掉,之后单播路由到了也救不回来。所以中间等各分片把前面的做完。
    /// 分片忙的时候等不起,歇够了再等:别的会话也在这个线程上。
    fn order(&mut self, p: ProtoId, b: &RouteBatch) {
        let Some(x) = self.sess.get_mut(&p) else {
            return;
        };
        let checked = |a: &Arc<RouteAttrs>| a.recursive.as_ref().is_some_and(|r| r.flow.is_some());
        if !b.attrs.as_ref().is_some_and(checked) {
            x.ahead |= matches!(b.nets.first(), Some((Net::Ip4(_) | Net::Ip6(_), _)));
            return;
        }
        let now = Instant::now();
        if !x.ahead || now < self.order_next {
            return;
        }
        x.ahead = false;
        for c in x.chans.iter_mut().flatten() {
            c.importer.flush();
        }
        self.owed.hand_over();
        self.rib.catch_up(Duration::from_millis(100));
        let end = Instant::now();
        self.order_next = end + (end - now) * 4;
    }

    fn chan(&mut self, p: ProtoId, i: usize) -> Option<&mut Chan> {
        self.sess.get_mut(&p)?.chans.get_mut(i)?.as_mut()
    }

    // ---- 连接 ----

    fn connect(&mut self, p: ProtoId, id: SockId, c: &ConnectSpec) {
        let dev = match device(c.iface.unwrap_or(c.vrf), &self.ifaces) {
            Ok(d) => d,
            Err(e) => {
                log!(Err, "{}: {e}", self.name(p));
                if let Some(x) = self.sess.get_mut(&p) {
                    x.s.closed(self.now, id, ENODEV);
                }
                return;
            }
        };
        let o = ConnectOpts {
            remote: c.remote,
            port: c.port,
            local: c.local,
            local_port: 0,
            md5: c.md5.clone(),
            opts: SockOpts {
                bind_dev: dev,
                scope: c.iface.unwrap_or_default(),
                freebind: c.free_bind,
                ..sock_opts(&c.sock)
            },
        };
        let r = TcpStream::connect(&o).and_then(|s| self.attach(p, id, s, true));
        if let Err(e) = r {
            let errno = e.raw_os_error().unwrap_or(0);
            if let Some(x) = self.sess.get_mut(&p) {
                x.s.closed(self.now, id, errno);
            }
        }
    }

    fn attach(&mut self, p: ProtoId, id: SockId, s: TcpStream, connecting: bool) -> io::Result<()> {
        self.next_token += 1;
        let token = self.next_token;
        let interest = if connecting {
            Interest::WRITE
        } else {
            Interest::READ
        };
        self.r.register(&s, Token(token), interest)?;
        self.tokens.insert(token, (p, id));
        if let Some(x) = self.sess.get_mut(&p) {
            let c = Conn {
                stream: s,
                token,
                connecting,
                out: Vec::new(),
                pos: 0,
                interest,
            };
            x.conns.insert(id, c);
            // 会话正停读时新接的也先不读:登记着不读,一来东西就空转
            self.rearm(p);
        }
        Ok(())
    }

    fn io(&mut self, token: u64, readable: bool, writable: bool) {
        // 同一批事件里前面的可能已经关掉了这条连接
        let Some(&(p, id)) = self.tokens.get(&token) else {
            return;
        };
        let Some(c) = self.sess.get_mut(&p).and_then(|x| x.conns.get_mut(&id)) else {
            return;
        };
        if c.connecting {
            let err = match c.stream.take_error() {
                Ok(None) if writable => None,
                Ok(None) => return,
                Ok(Some(e)) | Err(e) => Some(e.raw_os_error().unwrap_or(libc_eio())),
            };
            c.connecting = false;
            let local = c.stream.local().map(|l| l.0);
            self.rearm(p);
            match (err, local) {
                (None, Ok(ip)) => self.with(p, |s, now| s.connected(now, id, ip)),
                (e, _) => self.with(p, |s, now| s.closed(now, id, e.unwrap_or(0))),
            }
            return;
        }
        if writable {
            self.transmit(p, id);
            self.settle(p);
        }
        if readable {
            self.read(p, id);
        }
    }

    fn read(&mut self, p: ProtoId, id: SockId) {
        let mut buf = std::mem::take(&mut self.buf);
        let mut total = 0;
        while let Some(x) = self.sess.get_mut(&p) {
            let (turn, rate) = reading(&self.pressure, x.internal);
            if total >= turn {
                break;
            }
            if rate != x.rate {
                x.rate = rate;
                x.s.set_rx_rate(self.now, rate);
            }
            let room = match x.s.read_budget(self.now, id) {
                (0, Some(until)) => {
                    x.throttled = true;
                    let t = TimerId(THROTTLE + u64::from(p.0));
                    self.r.timers.set(t, until);
                    self.rearm(p);
                    break;
                }
                (0, None) => break,
                (n, _) => n.min(buf.len()),
            };
            let Some(c) = x.conns.get(&id).filter(|_| !x.blocked) else {
                break;
            };
            match c.stream.read(buf.get_mut(..room).unwrap_or(&mut [])) {
                Ok(0) => {
                    self.with(p, |s, now| s.closed(now, id, 0));
                    break;
                }
                Ok(n) => {
                    total += n;
                    if total > n {
                        // 一口气读很多时别让时刻落后太久
                        self.now = BTime::now();
                    }
                    let data = buf.get(..n).unwrap_or(&[]);
                    self.with(p, |s, now| s.recv(now, id, data));
                    if n < room {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    let errno = e.raw_os_error().unwrap_or(0);
                    self.with(p, |s, now| s.closed(now, id, errno));
                    break;
                }
            }
        }
        self.buf = buf;
    }

    fn transmit(&mut self, p: ProtoId, id: SockId) {
        let now = self.now;
        let Some(x) = self.sess.get_mut(&p) else {
            return;
        };
        let Some(c) = x.conns.get_mut(&id).filter(|c| !c.connecting) else {
            return;
        };
        // 会话说过后面没有了
        let mut last = false;
        loop {
            if c.pos < c.out.len() {
                match c.stream.write(c.out.get(c.pos..).unwrap_or(&[])) {
                    Ok(n) => {
                        c.pos += n;
                        continue;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    // 剩下的等能写了再来,那时会再问一次会话
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        // EPIPE 只是对端已关闭
                        let n = e.raw_os_error().filter(|n| *n != 32).unwrap_or(0);
                        x.s.closed(now, id, n);
                        return;
                    }
                }
            }
            c.out.clear();
            c.pos = 0;
            if last {
                break;
            }
            match x.s.transmit(now, id, &mut c.out, TX_CHUNK) {
                Transmit::Idle if c.out.is_empty() => {
                    if !x.s.holds(id) {
                        // 刚发完 NOTIFICATION:紧接着就关。留到轮到 `Close` 时再关的话,中间要写
                        // 日志、停通道,对端这时发来的东西没人读,关闭就成了 RST(BIRD 也是写完就关)
                        let token = c.token;
                        x.conns.remove(&id);
                        self.tokens.remove(&token);
                        return;
                    }
                    break;
                }
                t => last = t == Transmit::Last,
            }
        }
        let write = c.pos < c.out.len();
        let pending = x.chans.iter().flatten().any(|c| c.pending);
        if write != c.interest.write {
            self.rearm(p);
        }
        if !pending {
            return;
        }
        // 队列腾出了位置,接着取等着的导出
        let n = self.sess.get(&p).map_or(0, |x| x.chans.len());
        for i in 0..n {
            if self.chan(p, i).is_some_and(|c| c.pending) {
                self.export(p, i);
            }
        }
    }

    // ---- 通道 ----

    fn waker(&self, slot: u32) -> Waker {
        let mb = self.r.mailbox();
        Arc::new(move || mb.set_flag(slot))
    }

    fn take_slot(&mut self, v: (ProtoId, usize)) -> Option<u32> {
        let i = match self.slots.iter().position(Option::is_none) {
            Some(i) => i,
            None if self.slots.len() < SLOTS => {
                self.slots.push(None);
                self.slots.len() - 1
            }
            None => return None,
        };
        self.slots[i] = Some(v);
        Some(i as u32)
    }

    /// 返回一打开就限制住的通道:危急时不能先放一阵再等主线程来关。
    fn open_channels(&mut self, p: ProtoId, info: &[rbird_bgp::ChannelInfo]) -> Vec<usize> {
        let mut limited = Vec::new();
        for (i, inf) in info.iter().enumerate() {
            let Some(x) = self.sess.get_mut(&p) else {
                return limited;
            };
            // 平滑重启:通道还留着,接着用
            let kept = x.chans.get(i).is_some_and(Option::is_some);
            if !inf.active {
                // 重连后对端不再支持这个地址族
                if kept {
                    self.close_chan(p, i);
                }
                continue;
            }
            if kept {
                self.renew(p, i, inf);
                if self.gate(p, i) {
                    limited.push(i);
                }
                continue;
            }
            let (Some(mut cfg), Some(rules)) = (x.templates.get(i).cloned(), x.s.export_rules(i))
            else {
                continue;
            };
            cfg.mode = inf.export_mode;
            cfg.policy = Arc::new(Rules(rules));
            let ch = match self.rib.open_channel(cfg) {
                Ok(c) => c,
                Err(e) => {
                    log!(Bug, "Cannot open BGP channel: {e}");
                    continue;
                }
            };
            let Some(slot) = self.take_slot((p, i)) else {
                log!(Err, "Too many BGP channels in one thread");
                let _ = self.rib.close_channel(ch.id());
                continue;
            };
            let w = self.waker(slot);
            let mut importer = ch.importer();
            importer.set_waker(w.clone());
            let c = Chan {
                importer,
                exporter: ch.exporter(w),
                slot,
                gr_wait: inf.gr_wait,
                pending: false,
                held: VecDeque::new(),
                replay: false,
            };
            if let Some(x) = self.sess.get_mut(&p) {
                if x.chans.len() <= i {
                    x.chans.resize_with(i + 1, || None);
                }
                x.chans[i] = Some(c);
            }
            if self.gate(p, i) {
                limited.push(i);
            }
        }
        limited
    }

    /// 会话刚建立:打开了拒收而且正危急就先拒收新前缀,否则放开(平滑重启留下来的通道可能还限制着)。
    /// 要在读到第一条更新之前做,不然对端发来的全量会漏。返回是否限制了。
    fn gate(&mut self, p: ProtoId, i: usize) -> bool {
        let critical = self.refuse && self.pressure.parts().0 == PressureLevel::Critical;
        let Some(x) = self.sess.get_mut(&p) else {
            return false;
        };
        let Some(Some(c)) = x.chans.get(i) else {
            return false;
        };
        let limit = critical && x.s.shed(self.now, i).is_ok();
        let v = if limit {
            Intake::KnownOnly
        } else {
            Intake::Open
        };
        self.rib.set_intake(c.importer.channel(), v);
        limit
    }

    /// 主线程要求限制或放开一个通道。
    fn limit(&mut self, p: ProtoId, i: usize, a: Act) {
        let now = self.now;
        let Some(x) = self.sess.get_mut(&p) else {
            return;
        };
        let Some(Some(c)) = x.chans.get(i) else {
            return;
        };
        let id = c.importer.channel();
        match a {
            // 先问会话:对端不支持刷新的,拒收或丢掉的再也要不回来,只能限速
            Act::Close(_) | Act::Shed(_) => match x.s.shed(now, i) {
                Ok(()) if matches!(a, Act::Shed(_)) => self.rib.shed(id),
                Ok(()) => self.rib.set_intake(id, Intake::KnownOnly),
                Err(_) => self.notify(p, BgpNotice::ShedRefused(i)),
            },
            Act::Reopen(_) => {
                // 先放开再请对端重发
                self.rib.set_intake(id, Intake::Open);
                // 请对端重发之前都要重置上限的状态,否则原来挡住的会把补发的也挡掉
                c.importer.reset_limits();
                // 上次取回之后还缺的,会话以为已经补齐了
                let missing = |s: rbird_rib::ChannelStats| s.missing_routes > 0;
                if self.rib.channel_stats(id).is_some_and(missing) {
                    let _ = x.s.shed(now, i);
                }
                if !x.s.recover(now, i) {
                    // 没有缺口,不会再有 `Recovered`
                    self.notify(p, BgpNotice::Recovered(i));
                }
            }
        }
        self.settle(p);
    }

    fn resend(&mut self, p: ProtoId, i: usize, force: bool) {
        let now = self.now;
        let x = self.sess.get_mut(&p);
        let r = match x.and_then(|x| Some((&mut x.s, x.chans.get_mut(i)?.as_mut()?))) {
            Some((s, c)) => s.resend(now, i, force).map(|()| {
                // 同 `reload in`:原来挡住的不算数了,不然会把重发的也挡掉
                c.importer.reset_limits()
            }),
            None => Err(rbird_bgp::ResendRefused::NotEstablished),
        };
        if let Err(e) = r {
            self.notify(p, BgpNotice::Resent(i, Err(e)));
        }
        self.settle(p);
    }

    fn start_export(&mut self, p: ProtoId) {
        let n = self.sess.get(&p).map_or(0, |x| x.chans.len());
        for i in 0..n {
            if let Some(c) = self.chan(p, i).filter(|c| !c.gr_wait) {
                c.exporter.start();
                self.export(p, i);
            }
        }
    }

    fn pause_export(&mut self, p: ProtoId) {
        let Some(x) = self.sess.get_mut(&p) else {
            return;
        };
        for c in x.chans.iter_mut().flatten() {
            c.exporter.stop();
            c.pending = false;
            c.held = VecDeque::new();
        }
    }

    /// 平滑重启留下的通道接着用,但导出方式和协议规则是上一次会话协商的,换成这一次的。
    fn renew(&mut self, p: ProtoId, i: usize, inf: &rbird_bgp::ChannelInfo) {
        let Some(x) = self.sess.get_mut(&p) else {
            return;
        };
        let rules = x.s.export_rules(i);
        let Some(Some(c)) = x.chans.get_mut(i) else {
            return;
        };
        c.gr_wait = inf.gr_wait;
        let id = c.importer.channel();
        if let (Some(old), Some(rules)) = (self.rib.channel_config(id), rules) {
            let mut n = (*old).clone();
            n.mode = inf.export_mode;
            n.policy = Arc::new(Rules(rules));
            if let Err(e) = self.rib.reconfigure_channel(n, false) {
                log!(Bug, "Cannot reconfigure BGP channel: {e}");
            }
        }
    }

    fn stop_channels(&mut self, p: ProtoId) {
        let n = self.sess.get(&p).map_or(0, |x| x.chans.len());
        for i in 0..n {
            self.close_chan(p, i);
        }
    }

    fn close_chan(&mut self, p: ProtoId, i: usize) {
        let at = self.sess.get_mut(&p).and_then(|x| x.chans.get_mut(i));
        let Some(mut c) = at.and_then(Option::take) else {
            return;
        };
        c.exporter.stop();
        // 要在主线程关通道之前释放
        drop(c.exporter);
        c.importer.op(ChannelOp::Flush);
        // 清空必须送到;会话已经停了,等一下没关系
        c.importer.flush_wait();
        if let Some(s) = self.slots.get_mut(c.slot as usize) {
            *s = None;
        }
    }

    /// 会话要(或不要)BFD。断线通知直接来自 BFD 线程,不经过主线程。
    fn bfd(&mut self, p: ProtoId, spec: Option<BfdSpec>) {
        let slot = match self.bfd_slots.iter().position(|s| *s == Some(p)) {
            Some(i) => Some(i),
            None => self.bfd_slots.iter().position(Option::is_none),
        };
        let Some(x) = self.sess.get_mut(&p) else {
            return;
        };
        let Some(s) = spec else {
            x.bfd = None;
            for s in self.bfd_slots.iter_mut().filter(|s| **s == Some(p)) {
                *s = None;
            }
            return;
        };
        let i = slot.unwrap_or(self.bfd_slots.len());
        if i >= SLOTS {
            log!(Err, "Too many BFD sessions in one BGP thread");
            return;
        }
        if i == self.bfd_slots.len() {
            self.bfd_slots.push(None);
        }
        self.bfd_slots[i] = Some(p);
        let (mb, flag) = (self.r.mailbox(), (SLOTS + i) as u32);
        let q = BfdRequest {
            remote: s.remote,
            local: s.local,
            iface: s.iface,
            vrf: x.vrf,
            opts: x.bfd_opts.clone(),
        };
        // 先放掉旧的再要新的
        x.bfd = None;
        x.bfd = Some(self.hub.request(q, Arc::new(move || mb.set_flag(flag))));
    }

    fn woken(&mut self, slot: u32) {
        if let Some(i) = (slot as usize).checked_sub(SLOTS) {
            let Some(Some(p)) = self.bfd_slots.get(i).copied() else {
                return;
            };
            let e = self.sess.get(&p).and_then(|x| x.bfd.as_ref()?.take());
            if e.is_some_and(|e| e.down) {
                self.with(p, |s, now| s.bfd_down(now));
            }
            return;
        }
        let Some(Some((p, i))) = self.slots.get(slot as usize).copied() else {
            return;
        };
        if let Some(c) = self.chan(p, i).filter(|c| c.replay) {
            c.replay = c.importer.step_reload();
            if c.replay && !c.importer.is_blocked() {
                // 一次一小批,先照顾别的会话;分片忙时等它来叫
                let slot = c.slot;
                self.r.mailbox().set_flag(slot);
            }
        }
        self.export(p, i);
        // 分片腾出了地方:把攒着的送出去,能读就接着读
        self.settle(p);
    }

    fn export(&mut self, p: ProtoId, i: usize) {
        let Some(x) = self.sess.get_mut(&p) else {
            return;
        };
        let Some(Some(c)) = x.chans.get_mut(i) else {
            return;
        };
        if self.halt.load(Ordering::Acquire) {
            c.held.clear();
            c.pending = false;
            return;
        }
        let mut ended = 0;
        // 上次放不下的先交;还是放不下就等 `transmit` 腾出地方
        let mut stuck = false;
        if !c.held.is_empty() {
            let h = x.s.export(i, &mut c.held, &mut self.events);
            (stuck, ended) = (h.stuck, h.ended);
        }
        let room = x.s.room(i);
        if stuck || room == 0 {
            c.pending = true;
        } else {
            c.pending = c.exporter.poll(room.min(256), &mut self.events);
            // 取完再看:上面看过之后才开始停的话,取到的可能已经是停机引起的撤销
            if self.halt.load(Ordering::Acquire) {
                self.events.clear();
                c.held.clear();
                c.pending = false;
                return;
            }
            let h = x.s.export(i, &mut c.held, &mut self.events);
            ended += h.ended;
            if h.stuck {
                c.pending = true;
            } else if c.pending {
                // 先让别的会话和计时跑一轮,再接着取
                self.r.mailbox().set_flag(c.slot);
            }
        }
        // 会话真收下了结尾才算灌完,留在 `held` 里的不算;正在重灌时,上一轮晚到的结尾也不算。
        // 只用来写日志,丢了不要紧
        let later = |e: &ExportEvent| matches!(e, ExportEvent::FeedEnd { .. });
        if ended > 0 && !c.exporter.is_feeding() && !c.held.iter().any(later) {
            let fed = Msg::Fed(c.exporter.channel());
            let _ = self.main.try_send(Lane::Control, fed);
        }
    }

    // ---- 主线程的命令 ----

    fn msg(&mut self, m: BgpMsg) {
        match m {
            BgpMsg::Add {
                proto,
                params,
                cfg,
                bfd,
            } => {
                let vrf = params.vrf.map(Option::unwrap_or_default);
                let internal = cfg.is_internal();
                let secured = cfg.password.is_some();
                let mut s = Session::new(params, cfg);
                s.share_update_log(self.update_log.clone());
                let x = Sess {
                    s,
                    templates: Vec::new(),
                    conns: AHashMap::new(),
                    chans: Vec::new(),
                    blocked: false,
                    throttled: false,
                    rate: None,
                    internal,
                    secured,
                    ahead: false,
                    bfd: None,
                    vrf,
                    bfd_opts: bfd,
                };
                self.sess.insert(proto, x);
            }
            BgpMsg::Start {
                proto,
                channels,
                gr_recovery,
            } => {
                let ifs = self.ifaces.clone();
                if let Some(x) = self.sess.get_mut(&proto) {
                    x.templates = channels;
                }
                self.with(proto, |s, now| s.start(now, ifs, gr_recovery));
            }
            BgpMsg::Sync(tx) => {
                let busy = self.sess.iter().flat_map(|(p, x)| {
                    let busy = |c: &Chan| c.replay || c.importer.is_blocked();
                    let v = x.chans.iter().enumerate();
                    v.filter(move |(_, c)| c.as_ref().is_some_and(busy))
                        .map(|(i, _)| (*p, i))
                });
                let busy = busy.collect();
                self.syncs.push((tx, busy));
            }
            BgpMsg::Acquired(p) => {
                self.with(p, |s, now| s.acquired(now));
            }
            BgpMsg::Stop(p, why) => self.with(p, |s, now| s.shutdown(now, why)),
            BgpMsg::Remove(p) => {
                if let Some(x) = self.sess.remove(&p) {
                    for c in x.conns.values() {
                        self.tokens.remove(&c.token);
                    }
                }
                self.r.timers.cancel(TimerId(p.0.into()));
                self.r.timers.cancel(TimerId(THROTTLE + u64::from(p.0)));
            }
            BgpMsg::Reconfigure {
                proto,
                cfg,
                bfd,
                router_id,
                hostname,
                channels,
                reply,
            } => {
                let Some(x) = self.sess.get_mut(&proto) else {
                    let _ = reply.send(None);
                    return;
                };
                x.secured = cfg.password.is_some();
                match x.s.reconfigure(self.now, cfg, router_id, &hostname) {
                    Reconfigure::Restart => {
                        let _ = reply.send(None);
                    }
                    Reconfigure::Applied(needs) => {
                        if x.bfd_opts != bfd {
                            x.bfd_opts = bfd.clone();
                            if let Some(b) = &x.bfd {
                                b.update(bfd);
                            }
                        }
                        x.templates = channels;
                        for (i, t) in x.templates.iter().enumerate() {
                            if !matches!(x.chans.get(i), Some(Some(_))) {
                                continue;
                            }
                            // 导出模式和协议规则是会话协商出来的,沿用
                            let Some(old) = self.rib.channel_config(t.id) else {
                                continue;
                            };
                            let mut n = t.clone();
                            n.mode = old.mode;
                            n.policy = match x.s.export_rules(i) {
                                Some(r) => Arc::new(Rules(r)),
                                None => old.policy.clone(),
                            };
                            if let Err(e) = self.rib.reconfigure_channel(n, true) {
                                log!(Bug, "Cannot reconfigure BGP channel: {e}");
                            }
                        }
                        let _ =
                            reply.send(Some(needs.iter().map(|n| (n.import, n.export)).collect()));
                        self.settle(proto);
                    }
                }
            }
            BgpMsg::Limit(p, i, a) => self.limit(p, i, a),
            BgpMsg::Resend(p, i, force) => self.resend(p, i, force),
            BgpMsg::Labels(p) => {
                for c in
                    (self.sess.get_mut(&p).into_iter()).flat_map(|x| x.chans.iter_mut().flatten())
                {
                    // 送不完的留在句柄里,分片有空位时唤醒标志会叫
                    if c.importer.retry_labels() > 0 {
                        c.importer.flush();
                    }
                }
            }
            BgpMsg::Reload(p, what) => {
                for (i, (import, export)) in what.into_iter().enumerate() {
                    if import {
                        let Some(c) = self.chan(p, i) else {
                            continue;
                        };
                        // 有 import table 就从里面重放,不用请对端重发
                        if c.importer.start_reload() {
                            c.replay = true;
                            let slot = c.slot;
                            self.r.mailbox().set_flag(slot);
                        } else {
                            c.importer.reset_limits();
                            self.with(p, |s, now| {
                                s.request_refresh(now, i);
                            });
                        }
                    }
                    if export {
                        if let Some(c) = self.chan(p, i) {
                            c.exporter.refeed();
                            self.export(p, i);
                        }
                    }
                }
                self.settle(p);
            }
            BgpMsg::Ifaces(s) => {
                self.ifaces = s.iter().cloned().collect();
                let all: Vec<_> = self.sess.keys().copied().collect();
                for p in all {
                    let i = self.ifaces.clone();
                    self.with(p, |s, now| s.ifaces(now, i));
                }
            }
            BgpMsg::Info(p, tx) => {
                if let Some(x) = self.sess.get_mut(&p) {
                    let i = x.s.info(self.now);
                    let _ = tx.send((i, x.s.status()));
                }
            }
            BgpMsg::Status(v, tx) => {
                let r = v
                    .into_iter()
                    .filter_map(|p| Some((p, self.sess.get(&p)?.s.status())))
                    .collect();
                let _ = tx.send(r);
            }
            BgpMsg::Offer { a, asked } => self.offer(a, asked),
            BgpMsg::Adopt(p, a) => self.accept(p, *a),
            BgpMsg::ListenFailed(p, auth) => self.with(p, |s, now| s.listen_failed(now, auth)),
            BgpMsg::Debug(p, d) => {
                if let Some(x) = self.sess.get_mut(&p) {
                    x.s.set_debug(d);
                }
            }
            BgpMsg::Tap(p, m) => {
                if let Some(x) = self.sess.get_mut(&p) {
                    x.s.set_tap(m);
                }
            }
            BgpMsg::Recheck => {
                let all: Vec<_> = self.sess.keys().copied().collect();
                for p in all {
                    self.settle(p);
                }
            }
            BgpMsg::GrDone => {
                let all: Vec<_> = self.sess.keys().copied().collect();
                for p in all {
                    if let Some(x) = self.sess.get_mut(&p) {
                        x.s.gr_recovery_done();
                    }
                    let n = self.sess.get(&p).map_or(0, |x| x.chans.len());
                    for i in 0..n {
                        if let Some(c) = self.chan(p, i).filter(|c| c.gr_wait) {
                            c.gr_wait = false;
                            c.exporter.start();
                            self.export(p, i);
                        }
                    }
                    self.settle(p);
                }
            }
        }
    }

    fn offer(&mut self, a: Arrival, asked: usize) {
        let round = asked / self.peers.len();
        let hit = self
            .sess
            .iter()
            .find(|(p, x)| {
                let trusted = !x.secured || a.owners.contains(p);
                x.s.matches(&a.what)
                    .is_some_and(|dynamic| claims(round, dynamic, running(&x.s), trusted))
            })
            .map(|(p, _)| *p);
        let Some(p) = hit else {
            if asked + 1 >= 3 * self.peers.len() {
                self.notify(ProtoId(0), BgpNotice::Unclaimed(a.what));
                return;
            }
            let next = &self.peers[(self.me + 1) % self.peers.len()];
            let m = BgpMsg::Offer {
                a,
                asked: asked + 1,
            };
            // 队满就丢掉这条连接,对端会重连
            let _ = next.try_send(Lane::Data, m);
            return;
        };
        // 在跑却没登记监听口:连接没有验过密钥,而刚生成的会话会先收下备用,所以不能交给它
        if round == 1 && running(&self.sess[&p].s) {
            self.with(p, |s, now| s.turn_away(now, &a.what));
            return;
        }
        self.accept(p, a);
    }

    fn accept(&mut self, p: ProtoId, a: Arrival) {
        let Some(x) = self.sess.get_mut(&p) else {
            return;
        };
        // 等轮到它时对端已经不要了:同时互连剩下的。会话建好了就不能拿它当对端重启
        if x.s.state() == ProtoState::Up && a.stream.closed_by_peer() {
            x.s.turn_away(self.now, &a.what);
            return self.settle(p);
        }
        match x.s.accept(self.now, &a.what) {
            Accept::Yes(id, o) => {
                let stream = a.stream;
                let set = o.min_ttl.map_or(Ok(()), |t| stream.set_min_ttl(t));
                let r = set
                    .and_then(|()| stream.set_ttl(o.ttl))
                    .and_then(|()| self.attach(p, id, stream, false));
                if let Err(e) = r {
                    let n = e.raw_os_error().unwrap_or(0);
                    self.with(p, |s, now| s.closed(now, id, n));
                }
            }
            Accept::No => {}
            // 走可以丢的那一档:连接洪水不能挤掉会话状态的通知。丢了对端会重连
            Accept::Spawn(_) => {
                let m = Msg::Bgp(p, BgpNotice::Spawn(Box::new(a)));
                let _ = self.main.try_send(Lane::Data, m);
            }
        }
        self.settle(p);
    }
}

fn running(s: &Session) -> bool {
    matches!(s.state(), ProtoState::Start | ProtoState::Up)
}

fn libc_eio() -> i32 {
    5
}

#[cfg(test)]
mod placement_tests {
    use super::*;

    #[test]
    fn sessions_spread_over_threads() {
        let mut x = Placement::default();
        // 编号除以 2 同余的也要分开
        let v = [2, 4, 6, 8].map(|i| x.add(ProtoId(i), 2));
        assert_eq!(v, [0, 1, 0, 1]);
        assert_eq!(x.add(ProtoId(4), 2), 1);
        x.0.remove(&ProtoId(4));
        assert_eq!(x.add(ProtoId(10), 2), 1);
    }
}
