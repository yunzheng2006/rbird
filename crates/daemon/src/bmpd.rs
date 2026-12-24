//! BMP(RFC 7854):把 BGP 会话的起落和收到的路由报给监控站。报文编码在 `rbird_bgp::bmp`。
//!
//! 每个 `protocol bmp` 一个线程,没配就没有。会话的起落由会话线程直接投进来([`peer`]),路由从路由表订阅:
//! 过滤后的看主表(每条路由都要),只挑 BGP 通道自己收来的。
//!
//! - **先后**:会话线程先投"建立了",之后才往路由表送路由。所以取到一批路由之后,先把邮箱里的处理完再处理这批。
//! - **站收得慢**:攒了 [`SOFT`] 还没发出去,就不再取路由,变化在路由表里合并,只留最后一次;`tx buffer limit`
//!   管的是已经编好的。一分钟一个字节都发不出去,断开重连。
//! - **攒一会儿再取**:闲着时来了变化,等 [`LINGER`] 再取,取就取到没有为止。站上看晚几十毫秒没有关系,
//!   一条一条地醒、一条一条地写,CPU 要多花几倍。

use crate::bfdd::{wall_base, IgpNotice};
use crate::dev::device;
use crate::msg::Msg;
use rbird_bgp::bmp::{self, BmpFamily, BmpPeer};
use rbird_bgp::{Tap, Tapped};
use rbird_core::*;
use rbird_rib::{ChannelConfig, Exporter, FilterSpec, Rib};
use rbird_sys::iface::Snapshot;
use rbird_sys::sock::{ConnectOpts, SockOpts, TcpStream};
use rbird_sys::thread::{spawn as spawn_thread, Class, SchedPolicy};
use rbird_sys::{log, Event, Interest, Lane, Mailbox, Reactor, ReactorSize, TimerId, Token};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::mpsc::Sender;
use std::sync::{Arc, PoisonError, RwLock};

/// 先等一等再连:启动时别的协议还没起好。
const CONNECT_INIT: i64 = 200_000;
const CONNECT_RETRY: i64 = 10_000_000;
/// 问到的会话陆续报来,等齐了一起下发。
const GATHER: i64 = 100_000;
const STALLED: i64 = 60_000_000;
/// 编好还没发出去的超过这么多就先不取路由。
const SOFT: usize = 4 << 20;
/// 发空以后缓冲最多留这么大。
const SPARE: usize = 256 << 10;
const BATCH: usize = 512;
const LINGER: i64 = 20_000;
/// 通道编号从这里往上找空的:与配置里的、动态会话的都隔开。
const CHANNELS: u32 = rbird_conf::SPAWNED_IDS + (8 << 10);

const T_CONNECT: TimerId = TimerId(0);
const T_FEED: TimerId = TimerId(1);
const T_STALL: TimerId = TimerId(2);
const T_TAKE: TimerId = TimerId(3);
/// 路由表有变化。
const F_CHANGED: u32 = 0;
/// 有一条会话起落没投进来:站上的已经不对了,断开重报。
const F_MISSED: u32 = 1;
/// 手里还有取到没处理的。
const F_HELD: u32 = 2;

pub enum BmpMsg {
    Peer(Box<PeerEvent>),
    Stop,
    Limit(u64),
    Debug(u32),
    Ifaces(Snapshot),
    Show(Sender<Vec<(u16, String)>>),
    Status(Sender<Vec<(ProtoId, String)>>),
}

/// 会话的起落,连同只有守护进程知道的。
#[derive(Clone)]
pub struct PeerEvent {
    pub proto: ProtoId,
    pub name: Arc<str>,
    pub what: Tapped,
    /// 本地、对端的端口。
    pub ports: (u16, u16),
    /// 各通道的名字和表,次序与会话里的相同。
    pub channels: Vec<(Arc<str>, TableId)>,
}

pub struct Params {
    pub proto: ProtoId,
    pub name: Arc<str>,
    pub cfg: rbird_conf::BmpConfig,
    pub debug: u32,
    pub vrf: IfIndex,
    pub ifaces: Snapshot,
    pub router_id: RouterId,
}

type Sinks = Vec<(ProtoId, Mailbox<BmpMsg>)>;
static SINKS: RwLock<Sinks> = RwLock::new(Vec::new());

/// 会话线程调:从不等待。投不进去就让它断开站、重连后全部重报。
pub fn peer(e: PeerEvent) {
    for (_, m) in SINKS.read().unwrap_or_else(PoisonError::into_inner).iter() {
        if m.try_send(Lane::Control, BmpMsg::Peer(Box::new(e.clone())))
            .is_err()
        {
            m.set_flag(F_MISSED);
        }
    }
}
pub fn is_peer(t: &Tap) -> bool {
    matches!(t.what, Tapped::Up(_) | Tapped::Down { .. })
}

struct Stream {
    name: Arc<str>,
    table: TableId,
    f: BmpFamily,
    /// 已经给全了。
    sync: bool,
}
struct Peer {
    name: Arc<str>,
    p: BmpPeer,
    streams: Vec<Stream>,
}
struct Table {
    chan: ChannelId,
    ex: Exporter,
    /// 有后来才问到的会话,要从头下发一遍。
    feed: bool,
}

struct Conn {
    stream: TcpStream,
    token: u64,
    connecting: bool,
    interest: Interest,
}

struct Worker {
    r: Reactor<BmpMsg>,
    main: Mailbox<Msg>,
    rib: Arc<Rib>,
    x: Params,
    conn: Option<Conn>,
    /// 连上了(发过开头)。
    started: bool,
    err: Option<io::Error>,
    out: VecDeque<u8>,
    sent: u64,
    total: u64,
    peers: HashMap<ProtoId, Peer>,
    tables: HashMap<TableId, Table>,
    /// 取到还没处理的,见模块说明。
    held: Vec<(TableId, ExportEvent)>,
    /// 攒够了,正在取;取空了再从头攒。
    taking: bool,
    /// 编一条用的,反复用。
    buf: Vec<u8>,
    token: u64,
    /// 墙上时间减单调时间。
    wall: i64,
    stop: bool,
}

pub fn spawn(
    main: Mailbox<Msg>,
    rib: Arc<Rib>,
    policy: SchedPolicy,
    x: Params,
) -> io::Result<Mailbox<BmpMsg>> {
    let (r, mb) = Reactor::new(ReactorSize {
        queue: 64 * 1024,
        flags: 3,
        preallocate: false,
    })?;
    let id = x.proto;
    let w = Worker {
        r,
        main,
        rib,
        x,
        conn: None,
        started: false,
        err: None,
        out: VecDeque::new(),
        sent: 0,
        total: 0,
        peers: HashMap::new(),
        tables: HashMap::new(),
        held: Vec::new(),
        taking: false,
        buf: Vec::new(),
        token: 0,
        wall: 0,
        stop: false,
    };
    let warn = |w: &str| log!(Warn, "{w}");
    let sinks = || SINKS.write().unwrap_or_else(PoisonError::into_inner);
    sinks().push((id, mb.clone()));
    if let Err(e) = spawn_thread("bmp", Class::Worker, policy, warn, move || w.run()) {
        sinks().retain(|s| s.0 != id);
        return Err(e);
    }
    Ok(mb)
}
/// 不再给它投会话的起落。
pub fn detach(id: ProtoId) {
    let mut s = SINKS.write().unwrap_or_else(PoisonError::into_inner);
    s.retain(|s| s.0 != id);
}

impl Worker {
    fn after(&mut self, t: TimerId, us: i64) {
        self.r.timers.set(t, BTime(BTime::now().0 + us));
    }
    fn trace(&self, flag: u32, m: std::fmt::Arguments<'_>) {
        if self.x.debug & flag != 0 {
            log!(Trace, "{}: {m}", self.x.name);
        }
    }
    fn state(&self, s: ProtoState) {
        // 主线程可能正等着本线程答复,不能反过来等它
        let m = Msg::Igp(self.x.proto, IgpNotice::State(s));
        if self.main.try_send(Lane::Control, m).is_err() {
            log!(Bug, "main queue refused a BMP notice");
        }
    }

    fn run(mut self) {
        self.after(T_CONNECT, CONNECT_INIT);
        let mut ev = Vec::new();
        while !self.stop {
            if let Err(e) = self.r.poll(&mut ev) {
                log!(Err, "{}: {e}", self.x.name);
                break;
            }
            self.wall = wall_base();
            for e in ev.drain(..) {
                match e {
                    Event::Io {
                        token,
                        readable,
                        writable,
                    } => self.io(token.0, readable, writable),
                    Event::Msg(m) => self.msg(m),
                    Event::Timer(T_CONNECT) if !self.started => self.connect(),
                    Event::Timer(T_FEED) => self.feed(),
                    Event::Timer(T_STALL) if !self.out.is_empty() => self.stalled(),
                    Event::Timer(T_TAKE) => self.taking = true,
                    Event::Flag(F_MISSED) => self.missed(),
                    Event::Flag(F_CHANGED) if !self.taking => self.after(T_TAKE, LINGER),
                    Event::Timer(_) | Event::Flag(_) => {}
                }
            }
            for (t, e) in std::mem::take(&mut self.held) {
                self.event(t, e);
            }
            self.write();
            self.take();
        }
        self.shut();
    }

    // ---- 连接 ----

    fn connect(&mut self) {
        self.close();
        let to = self.x.cfg.station;
        self.trace(
            rbird_conf::debug::EVENTS,
            format_args!("Connecting to {} port {}", to.ip(), to.port()),
        );
        self.token += 1;
        let token = self.token;
        let r = device(self.x.vrf, &self.x.ifaces).and_then(|dev| {
            let stream = TcpStream::connect(&ConnectOpts {
                remote: to.ip(),
                port: to.port(),
                local: self.x.cfg.local,
                local_port: 0,
                md5: None,
                opts: SockOpts {
                    bind_dev: dev,
                    tos: Some(0xc0),
                    ..Default::default()
                },
            })?;
            self.r.register(&stream, Token(token), Interest::WRITE)?;
            Ok(stream)
        });
        match r {
            Ok(stream) => {
                self.conn = Some(Conn {
                    stream,
                    token,
                    connecting: true,
                    interest: Interest::WRITE,
                })
            }
            Err(e) => log!(
                Err,
                "{}: Socket error: {}",
                self.x.name,
                rbird_sys::process::strerror(&e)
            ),
        }
        self.after(T_CONNECT, CONNECT_RETRY);
    }

    fn io(&mut self, token: u64, readable: bool, writable: bool) {
        let Some(c) = self.conn.as_mut().filter(|c| c.token == token) else {
            return;
        };
        if c.connecting {
            match c.stream.take_error() {
                Ok(None) if writable => {
                    c.connecting = false;
                    self.established();
                }
                Ok(None) => {}
                Ok(Some(e)) | Err(e) => self.lost(Some(e)),
            }
            return;
        }
        if !readable {
            return;
        }
        // 站不该发什么来;读掉,只看断没断
        let mut b = [0; 4096];
        loop {
            match self.conn.as_ref().map(|c| c.stream.read(&mut b)) {
                Some(Ok(0)) => return self.lost(None),
                Some(Ok(_)) => {}
                Some(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                Some(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => return,
                Some(Err(e)) => return self.lost(Some(e)),
                None => return,
            }
        }
    }

    fn established(&mut self) {
        self.trace(rbird_conf::debug::EVENTS, format_args!("Connected"));
        self.r.timers.cancel(T_CONNECT);
        self.started = true;
        self.err = None;
        self.sent = 0;
        self.trace(
            rbird_conf::debug::EVENTS,
            format_args!("BMP session established"),
        );
        self.put(|w, o| bmp::initiation(o, &w.x.cfg.sys_descr, &w.x.cfg.sys_name));
        // 主线程收到后请各会话报一遍
        self.state(ProtoState::Up);
    }

    fn lost(&mut self, e: Option<io::Error>) {
        match &e {
            Some(e) => {
                let e = rbird_sys::process::strerror(e);
                self.trace(
                    rbird_conf::debug::EVENTS,
                    format_args!("Connection lost ({e})"),
                );
            }
            None => self.trace(rbird_conf::debug::EVENTS, format_args!("Connection closed")),
        }
        self.err = e;
        self.down();
    }
    fn missed(&mut self) {
        if self.started {
            log!(
                Warn,
                "{}: Missed a session change, reconnecting to report everything again",
                self.x.name
            );
            self.err = None;
            self.down();
        }
    }
    fn stalled(&mut self) {
        log!(Err, "{}: Connection stalled", self.x.name);
        self.err = None;
        self.down();
    }
    fn down(&mut self) {
        self.close();
        self.after(T_CONNECT, CONNECT_RETRY);
        self.state(ProtoState::Start);
    }
    /// 断开,忘掉报过的一切。
    fn close(&mut self) {
        if std::mem::take(&mut self.started) {
            self.sent = 0;
            self.trace(
                rbird_conf::debug::EVENTS,
                format_args!("BMP session closed"),
            );
        }
        self.conn = None;
        self.out = VecDeque::new();
        self.held.clear();
        self.peers.clear();
        for (_, t) in self.tables.drain() {
            let _ = self.rib.close_channel(t.chan);
        }
        self.taking = false;
        self.r.timers.cancel(T_FEED);
        self.r.timers.cancel(T_STALL);
        self.r.timers.cancel(T_TAKE);
    }
    /// 停协议。
    fn shut(&mut self) {
        if self.started {
            self.put(|_, o| bmp::termination(o));
            // 尽力写一次;排在前面的发不完就算了
            self.write();
        }
        self.close();
    }

    // ---- 发 ----

    fn put(&mut self, f: impl FnOnce(&Self, &mut Vec<u8>)) {
        if !self.started {
            return;
        }
        let mut b = Vec::new();
        f(self, &mut b);
        self.push(&b);
    }
    fn push(&mut self, b: &[u8]) {
        if self.out.len() as u64 + b.len() as u64 > self.x.cfg.tx_limit {
            return self.stalled();
        }
        if self.out.is_empty() && !b.is_empty() {
            self.after(T_STALL, STALLED);
        }
        self.out.extend(b);
    }

    fn write(&mut self) {
        let Some(c) = self.conn.as_mut().filter(|c| !c.connecting) else {
            return;
        };
        let mut n = 0;
        while !self.out.is_empty() {
            match c.stream.write(self.out.as_slices().0) {
                Ok(k) => {
                    self.out.drain(..k);
                    n += k as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                // 真断了读的时候会知道
                Err(_) => break,
            }
        }
        let want = Interest {
            read: true,
            write: !self.out.is_empty(),
        };
        if want != c.interest && self.r.modify(&c.stream, Token(c.token), want).is_ok() {
            c.interest = want;
        }
        (self.sent, self.total) = (self.sent + n, self.total + n);
        if self.out.is_empty() {
            self.r.timers.cancel(T_STALL);
            if self.out.capacity() > SPARE {
                self.out = VecDeque::new();
            }
        } else if n > 0 {
            self.after(T_STALL, STALLED);
        }
    }

    // ---- 会话 ----

    fn msg(&mut self, m: BmpMsg) {
        match m {
            BmpMsg::Peer(e) => self.session(*e),
            BmpMsg::Stop => self.stop = true,
            BmpMsg::Limit(n) => self.x.cfg.tx_limit = n,
            BmpMsg::Debug(d) => self.x.debug = d,
            BmpMsg::Ifaces(s) => self.x.ifaces = s,
            BmpMsg::Status(tx) => {
                let s = match (self.started, &self.conn) {
                    (true, _) => "Established",
                    (_, Some(_)) => "Connect",
                    _ => "Idle",
                };
                let s = match &self.err {
                    None => s.into(),
                    Some(e) => format!("{s:<14}Error: {}", rbird_sys::process::strerror(e)),
                };
                let _ = tx.send(vec![(self.x.proto, s)]);
            }
            BmpMsg::Show(tx) => {
                let _ = tx.send(self.show());
            }
        }
    }

    fn session(&mut self, e: PeerEvent) {
        if !self.started {
            return;
        }
        match e.what {
            Tapped::Up(u) => {
                if self.peers.contains_key(&e.proto) {
                    return;
                }
                self.trace(
                    rbird_conf::debug::STATES,
                    format_args!("Peer up for {}", e.name),
                );
                self.put(|_, o| {
                    bmp::peer_up(o, &u.peer, u.local, e.ports, &u.sent, &u.received);
                });
                // 过滤前的要等路由表能订阅 `import table`;`check_protocols` 已经拒绝
                let post = self.x.cfg.post_policy;
                let of = |(f, (name, table)): (&Option<BmpFamily>, &(Arc<str>, TableId))| {
                    Some(Stream {
                        name: name.clone(),
                        table: *table,
                        f: (*f)?,
                        sync: !u.late,
                    })
                };
                let each = u.families.iter().zip(&e.channels).filter(|_| post);
                let p = Peer {
                    name: e.name,
                    p: u.peer,
                    streams: each.filter_map(of).collect(),
                };
                for s in &p.streams {
                    // 刚建立的还一条都没收,当它是给全了的空表
                    if !u.late {
                        self.end_of_rib(&p, s);
                    }
                    if self.started {
                        self.watch(s.table, u.late);
                    }
                }
                // 途中攒满断开了的话,重连后会重新报来
                if self.started {
                    self.peers.insert(e.proto, p);
                }
            }
            Tapped::Down { peer, as4, why } => {
                let Some(p) = self.peers.remove(&e.proto) else {
                    return;
                };
                self.trace(
                    rbird_conf::debug::STATES,
                    format_args!("Peer down for {}", p.name),
                );
                self.put(|_, o| bmp::peer_down(o, &peer, as4, &why));
                let used = |t: &TableId| {
                    let mut all = self.peers.values().flat_map(|p| &p.streams);
                    all.any(|s| s.table == *t)
                };
                let gone: Vec<_> = self.tables.keys().filter(|t| !used(t)).copied().collect();
                for t in gone {
                    if let Some(t) = self.tables.remove(&t) {
                        let _ = self.rib.close_channel(t.chan);
                    }
                }
            }
            _ => {}
        }
    }

    fn end_of_rib(&mut self, p: &Peer, s: &Stream) {
        self.trace(
            rbird_conf::debug::PACKETS,
            format_args!("Sending END-OF-RIB for {}.{}", p.name, s.name),
        );
        let at = BTime::now().0 + self.wall;
        self.put(|_, o| bmp::end_of_rib(o, &p.p, s.f.af, true, at));
    }

    // ---- 路由 ----

    /// 订阅一张表。`late`:有会话早就建立了,要从头下发一遍。
    fn watch(&mut self, t: TableId, late: bool) {
        if !self.tables.contains_key(&t) {
            let free = (CHANNELS..CHANNELS + (4 << 10))
                .map(ChannelId)
                .find(|c| self.rib.channel_config(*c).is_none());
            let Some(id) = free else {
                return log!(Err, "{}: Too many channels", self.x.name);
            };
            let mut cfg = ChannelConfig::new(id, self.x.proto, "monitor", t);
            cfg.mode = ExportMode::Any;
            cfg.out_filter = FilterSpec::Accept;
            cfg.router_id = self.x.router_id;
            let ch = match self.rib.open_channel(cfg) {
                Ok(c) => c,
                Err(e) => return log!(Err, "{}: Cannot open channel: {e}", self.x.name),
            };
            let mb = self.r.mailbox();
            let ex = ch.exporter(Arc::new(move || mb.set_flag(F_CHANGED)));
            let new = Table {
                chan: id,
                ex,
                feed: true,
            };
            self.tables.insert(t, new);
        }
        if let Some(x) = self.tables.get_mut(&t) {
            x.feed |= late;
        }
        if self.tables.values().any(|t| t.feed) {
            self.after(T_FEED, GATHER);
        }
    }
    fn feed(&mut self) {
        for t in self.tables.values_mut() {
            if std::mem::take(&mut t.feed) {
                t.ex.start();
            }
        }
    }

    /// 取一批,下一轮先处理邮箱再处理它。
    fn take(&mut self) {
        if !self.taking {
            return;
        }
        // 上限配得很小时也要在碰到它之前停下,否则一灌全表就断开重连
        if self.out.len() >= SOFT.min(self.x.cfg.tx_limit as usize / 4) {
            // 写出去之后会再来
            return;
        }
        let mut ev = Vec::new();
        for (id, t) in &mut self.tables {
            if t.ex.has_pending() && self.held.len() < BATCH {
                t.ex.poll(BATCH, &mut ev);
                self.held.extend(ev.drain(..).map(|e| (*id, e)));
            }
        }
        // 取空之后再来的,订阅会另外叫醒
        self.taking = !self.held.is_empty();
        if self.taking {
            self.r.mailbox().set_flag(F_HELD);
        }
    }

    fn event(&mut self, t: TableId, e: ExportEvent) {
        match e {
            ExportEvent::Route(c) => self.route(t, &c),
            ExportEvent::FeedBegin { .. } => {}
            ExportEvent::FeedEnd { .. } => {
                // 又有要从头来的,这次不算
                if self.tables.get(&t).is_none_or(|t| t.feed) {
                    return;
                }
                let mut all = std::mem::take(&mut self.peers);
                for p in all.values_mut() {
                    for i in 0..p.streams.len() {
                        let s = &p.streams[i];
                        if s.table == t && !s.sync {
                            self.end_of_rib(p, s);
                            p.streams[i].sync = true;
                        }
                    }
                }
                // 途中攒满断开了的话,报过的都不算数了
                if self.started {
                    self.peers = all;
                }
            }
        }
    }

    fn route(&mut self, t: TableId, c: &RouteChange) {
        let Some(src) = c.path.or(c.new.as_ref().map(|r| r.src)) else {
            return;
        };
        let Some(p) = self.peers.get(&src.proto) else {
            return;
        };
        let v4 = matches!(c.net, Net::Ip4(_));
        let Some(s) = p
            .streams
            .iter()
            .find(|s| s.table == t && s.f.af.is_ipv4() == v4)
        else {
            // 经 pipe 到别的表去的
            return;
        };
        let at = match &c.new {
            Some(r) => r.lastmod.0,
            None => BTime::now().0,
        };
        let mut b = std::mem::take(&mut self.buf);
        b.clear();
        let ok = bmp::route(
            &mut b,
            &p.p,
            &s.f,
            true,
            at + self.wall,
            (&c.net, src.private),
            c.new.as_ref().map(|r| &r.attrs.ext),
        );
        if ok {
            self.push(&b);
        } else {
            log!(Warn, "{}: Cannot encode update for {}", self.x.name, c.net);
        }
        self.buf = b;
    }

    // ---- 显示 ----

    fn show(&self) -> Vec<(u16, String)> {
        let to: SocketAddr = self.x.cfg.station;
        let mut v = vec![
            ("Station address:", to.ip().to_string()),
            ("Station port:", to.port().to_string()),
        ];
        if let Some(a) = self.x.cfg.local {
            v.push(("Local address:", a.to_string()));
        }
        if let Some(e) = &self.err {
            v.push(("Last error:", rbird_sys::process::strerror(e)));
        }
        let size = |n: u64| rbird_cli::fmt::size(n);
        v.push((
            "Pending TX:",
            format!(
                "{} (limit {})",
                size(self.out.len() as u64),
                size(self.x.cfg.tx_limit)
            ),
        ));
        v.push(("Session TX:", size(self.sent)));
        v.push(("Total TX:", size(self.total)));
        v.into_iter()
            .map(|(k, x)| (1006, format!("  {k:<19} {x}")))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 队列满了投不进去:置标志,让线程知道漏了,不是悄悄丢掉。
    #[test]
    fn a_refused_notice_is_noticed() {
        let (mut r, mb) = Reactor::<BmpMsg>::new(ReactorSize {
            queue: 1,
            flags: 2,
            preallocate: false,
        })
        .unwrap();
        let id = ProtoId(4_000_000);
        SINKS.write().unwrap().push((id, mb));
        let e = PeerEvent {
            proto: ProtoId(1),
            name: "a".into(),
            what: Tapped::State { old: 1, new: 2 },
            ports: (0, 0),
            channels: vec![],
        };
        peer(e.clone());
        peer(e);
        detach(id);
        let (mut ev, mut got) = (Vec::new(), (0, 0));
        while got != (1, 1) {
            r.poll(&mut ev).unwrap();
            for e in ev.drain(..) {
                match e {
                    Event::Msg(BmpMsg::Peer(_)) => got.0 += 1,
                    Event::Flag(F_MISSED) => got.1 += 1,
                    _ => {}
                }
            }
        }
    }
}
