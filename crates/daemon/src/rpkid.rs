//! RPKI-RTR 客户端线程:全部实例共用一个。协议本身在 `rbird_rpki`,这里管套接字、解析主机名、写 ROA 表。

use crate::bfdd::IgpNotice;
use crate::dev::device;
use crate::msg::Msg;
use rbird_core::*;
use rbird_rib::{Behind, ChannelConfig, Importer, Rib, Sent};
use rbird_rpki::{Chan as Which, LogClass, Output, Reconfigure, Rpki, RpkiConfig, SockId};
use rbird_sys::iface::Snapshot;
use rbird_sys::log::{write, Level};
use rbird_sys::sock::{ConnectOpts, SockOpts, TcpStream};
use rbird_sys::ssh::{tunnel, SshConfig};
use rbird_sys::thread::{spawn as spawn_thread, Class, SchedPolicy};
use rbird_sys::{log, Event, Interest, Lane, Mailbox, Reactor, ReactorSize, TimerId, Token};
use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::Instant;

pub enum RpkiMsg {
    Start {
        proto: ProtoId,
        name: Arc<str>,
        cfg: Box<RpkiConfig>,
        /// ROA4、ROA6 通道。
        channels: [Option<Box<ChannelConfig>>; 3],
        preference: [u16; 3],
        debug: u32,
        vrf: IfIndex,
    },
    /// 停下、清空请求送出之后报 `State(Down)`。
    Stop(ProtoId),
    /// 假:要重启,什么都没改。
    Reconfigure(ProtoId, Box<RpkiConfig>, Sender<bool>),
    Debug(ProtoId, u32),
    Ifaces(Snapshot),
    Show(ProtoId, Sender<Vec<(u16, String)>>),
    Status(Vec<ProtoId>, Sender<Vec<(ProtoId, String)>>),
    /// 此刻收下的都往表里送完了再答;过了这个时刻就不用答了。普通的查询不等。
    Sync(Sender<()>, BTime),
    /// 主机名解析完了。内部用。
    Resolved(u32, SockId, Result<Vec<IpAddr>, String>),
    /// SSH 隧道架好了,或者没架成。内部用。
    Tunnel(u32, u64, Result<(), String>),
}

/// 换算配置。
pub fn config(p: &rbird_conf::ProtoConfig, c: &rbird_conf::RpkiConfig) -> RpkiConfig {
    let i = |secs, keep| rbird_rpki::Interval { secs, keep };
    let has = |t| p.channels.iter().any(|c| c.net_type == t);
    RpkiConfig {
        host: c.hostname.clone(),
        ip: c.ip,
        port: c.port,
        local_ip: c.local_ip,
        password: c.password.as_ref().map(|p| Secret::new(p.0.clone())),
        ssh: c.ssh.as_ref().map(|s| rbird_rpki::Ssh {
            user: s.user.clone(),
            private_key: s.private_key.clone(),
            known_hosts: s.remote_key.clone(),
        }),
        refresh: i(c.refresh, c.keep_refresh),
        retry: i(c.retry, c.keep_retry),
        expire: i(c.expire, c.keep_expire),
        ignore_max_length: c.ignore_max_length,
        min_version: c.min_version,
        max_version: c.max_version,
        roa4: has(NetType::Roa4),
        roa6: has(NetType::Roa6),
        aspa: has(NetType::Aspa),
    }
}

/// 系统给的原因(`gai_strerror`)。标准库在前面加了自己的一句。
fn why_unresolved(e: &io::Error) -> String {
    let s = rbird_sys::process::strerror(e);
    match s.strip_prefix("failed to lookup address information: ") {
        Some(t) => t.to_string(),
        None => s,
    }
}

/// 主机名有几个地址时,下次从哪个开始。
#[derive(Clone, Copy, PartialEq, Debug)]
enum Turn {
    /// 按解析给的次序。
    First,
    /// 还用这个:上条连接上收齐过,或者正降一版重连。
    Stay(IpAddr),
    /// 从它后面那个开始:连不通、哪一版都没有回音,或者回了但一次也没收齐。
    After(IpAddr),
}

struct Conn {
    id: SockId,
    ip: IpAddr,
    stream: TcpStream,
    token: u64,
    connecting: bool,
    /// TCP 连上了,在等 SSH 隧道;这期间 `connecting` 仍为真。
    tunnel: bool,
    /// 正在写的那个报文剩下的,一定写完,不能半截换掉;和等在后面的最新一个。
    ///
    /// 来源可以只发不收,还不停地逼我们回请求。都留着没有上限,停读又会和正堵着往这边写的来源两头卡住。
    /// 而新的请求说的总是"照我现在的状态给我数据",旧的没发出去就不必发了;Error 之后紧跟着就关,不会被盖。
    now: Vec<u8>,
    next: Option<Vec<u8>>,
    /// 盖掉过没发出去的,已经说过一次。
    deaf: bool,
    interest: Interest,
}

impl Conn {
    /// 能写多少写多少。
    fn send(&mut self) {
        while !self.connecting {
            if self.now.is_empty() {
                match self.next.take() {
                    Some(d) => self.now = d,
                    None => break,
                }
            }
            match self.stream.write(&self.now) {
                Ok(n) => drop(self.now.drain(..n)),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                // 真断了读的时候会知道
                Err(_) => break,
            }
        }
    }
    /// 排一个报文。返回假:对方一直不收,前一个没发出去就被盖掉了。
    fn queue(&mut self, d: Vec<u8>) -> bool {
        self.send();
        if self.now.is_empty() {
            self.now = d;
            return true;
        }
        self.next.replace(d).is_none()
    }
}

struct Inst {
    proto: ProtoId,
    name: Arc<str>,
    /// 不复用:旧实例的解析结果认不到新实例头上。
    serial: u32,
    p: Rpki,
    conn: Option<Conn>,
    /// 这次解析出来还没试过的地址。
    addrs: VecDeque<IpAddr>,
    /// 下次解析完从哪个地址开始。
    turn: Turn,
    chans: [Option<Importer>; 3],
    vrf: IfIndex,
    /// 主线程要它停,不再自己重来。
    stopping: bool,
    /// 上次启动以来连上过。
    up: bool,
    /// 套接字里还有没读的:先接着读,已经收下的晚点再进表。
    more: bool,
    /// 收下还没进表的太多,先不读了。
    full: bool,
    /// 各通道这一轮送过、分片没收完:腾出位置会叫醒。叫醒只有一次,没再送过就不能指望它。
    waiting: [bool; 3],
    /// 因为内存紧张而停读,已经说过一次。
    warned: bool,
    /// 起动以来头一次收齐。
    loaded: Loaded,
    /// 没写公钥的告警是照哪份配置写的:一份配置只写一次。
    open_door: Option<Arc<rbird_rpki::RpkiConfig>>,
    /// SSH 隧道的名额按它算,各实例各算各的。
    tunnels: Arc<()>,
}

#[derive(Clone, Copy)]
enum Loaded {
    No,
    /// 收齐了,等着往表里送完:各通道要送到第几条。
    Sending([u64; 3]),
    Told,
}

impl Inst {
    /// 头一次收齐、而且都往表里送完了,返回一次真。
    fn just_loaded(&mut self) -> bool {
        if matches!(self.loaded, Loaded::No) && self.p.loaded() {
            let all = |c: &Option<Importer>| c.as_ref().map_or(0, |c| c.progress().0);
            self.loaded = Loaded::Sending([0, 1, 2].map(|k| all(&self.chans[k])));
        }
        let Loaded::Sending(to) = self.loaded else {
            return false;
        };
        let done =
            |(c, to): (&Option<Importer>, u64)| c.as_ref().is_none_or(|c| c.progress().1 >= to);
        let done = self.chans.iter().zip(to).all(done);
        if done {
            self.loaded = Loaded::Told;
        }
        done
    }

    /// 刚收下的先生效;套接字读空了、或者攒多了,才往表里送。分片忙时不等,腾出位置会叫醒本线程。
    ///
    /// 首次灌表时先读完最要紧:路由不等 ROA,收到就过滤,还在套接字里的 ROA 帮不上忙。
    /// `asked`:有人等着进表。
    ///
    /// 套接字空一瞬就会走到送这一步,所以一次只送一段,送完看一眼又来了没有,来了就先回去读。
    /// 压久了的、有人等着的送两段再看:来源不停地全速发时,一轮读一段、送一段几乎降不下来。
    /// 该停读的时候不让:不读又不送,就两头都停了。所以 `full` 为真时,一定有通道在等分片叫醒。
    fn hand_over(&mut self, asked: bool) {
        let (mut full, mut tight, mut calm) = (false, false, true);
        // 连接没了就不会再有可读的来叫醒,别压着
        let more = self.more && self.conn.is_some();
        for (c, waiting) in self.chans.iter_mut().zip(&mut self.waiting) {
            *waiting = false;
            let Some(c) = c else { continue };
            c.take_effect();
            // 该不该停读,这一轮从头到尾按同一条线算:内存级别随时会变,中途换了线就可能停了读、又没送
            let b = c.behind();
            let line = if self.full { b.max / 2 } else { b.max };
            let over = |b: &Behind| b.stuck || b.len >= line;
            let late = b.due.is_some_and(|t| t <= Instant::now());
            if !more || self.full || asked || late || b.direct || b.len >= b.max {
                let mut least = if late || asked { 2 } else { 1 };
                loop {
                    match c.flush_some() {
                        Sent::All => break,
                        Sent::Stuck => {
                            *waiting = true;
                            break;
                        }
                        Sent::Some => least -= 1,
                    }
                    let unread = |c: &Conn| !c.connecting && c.stream.readable();
                    if least <= 0 && !over(&c.behind()) && self.conn.as_ref().is_some_and(unread) {
                        // 没有登记叫醒:还有没读的,马上又会轮到;万一没有,也有 `deadline` 的定时
                        self.more = true;
                        break;
                    }
                }
            }
            let b = c.behind();
            calm &= b.calm;
            if over(&b) {
                debug_assert!(*waiting, "停读了却没有人会来叫醒");
                full = true;
                tight |= b.tight && !b.stuck;
            }
        }
        self.full = full;
        if tight && !self.warned {
            self.warned = true;
            log!(
                Warn,
                "{}: Memory is low, reading ROAs slowly; routes may be checked before their ROAs arrive",
                self.name
            );
        }
        // 停停读读会有很多次,同一阵紧张只说一次
        self.warned &= !calm;
    }

    /// 压着没送的最晚什么时候开始送。对端之后可能一直安静,不能只靠它来叫醒。
    fn deadline(&self) -> Option<BTime> {
        let of = |(c, waiting): (&Option<Importer>, &bool)| {
            // 分片腾出位置会叫醒;到时了还定时就是空转
            if *waiting {
                return None;
            }
            let due = c.as_ref()?.behind().due?;
            let left = due.saturating_duration_since(Instant::now());
            // 往上取整:早醒一点就又要等一次
            Some(BTime(BTime::now().0 + left.as_micros() as i64 + 1))
        };
        self.chans.iter().zip(&self.waiting).filter_map(of).min()
    }
}

struct Worker {
    r: Reactor<RpkiMsg>,
    main: Mailbox<Msg>,
    rib: Arc<Rib>,
    insts: Vec<Inst>,
    ifaces: Snapshot,
    next: u64,
    serial: u32,
    syncs: Vec<Syncing>,
    lookup: Lookup,
}

/// 等着手里的送完的人。
struct Syncing {
    to: Sender<()>,
    /// 过了就不等了:有人等着时是边读边送的,走了的人不能一直占着。
    end: BTime,
    /// 还差哪些:实例、第几个通道、送到第几条。
    left: Vec<(u32, usize, u64)>,
}

pub fn spawn(
    main: Mailbox<Msg>,
    rib: Arc<Rib>,
    policy: SchedPolicy,
) -> io::Result<Mailbox<RpkiMsg>> {
    spawn_with(main, rib, policy, lookup)
}

fn spawn_with(
    main: Mailbox<Msg>,
    rib: Arc<Rib>,
    policy: SchedPolicy,
    lookup: Lookup,
) -> io::Result<Mailbox<RpkiMsg>> {
    let (r, mb) = Reactor::new(ReactorSize {
        queue: 1024,
        flags: 1,
        preallocate: false,
    })?;
    let w = Worker {
        r,
        main,
        rib,
        insts: Vec::new(),
        ifaces: Arc::default(),
        next: 0,
        serial: 0,
        syncs: Vec::new(),
        lookup,
    };
    let warn = |w: &str| log!(Warn, "{w}");
    spawn_thread("rpki", Class::Worker, policy, warn, move || w.run())?;
    Ok(mb)
}

/// 一次解析最多用几个地址。
const MAX_ADDRS: usize = 16;

/// 按解析给的次序,一样的只留一个,最多 `MAX_ADDRS` 个;再转到 `turn` 说的那个开头。
fn in_turn(l: Vec<IpAddr>, turn: Turn) -> VecDeque<IpAddr> {
    let mut q = VecDeque::with_capacity(l.len().min(MAX_ADDRS));
    for ip in l {
        if q.len() == MAX_ADDRS {
            break;
        }
        if !q.contains(&ip) {
            q.push_back(ip);
        }
    }
    let (ip, skip) = match turn {
        Turn::First => return q,
        Turn::Stay(ip) => (ip, 0),
        Turn::After(ip) => (ip, 1),
    };
    if let Some(k) = q.iter().position(|x| *x == ip) {
        q.rotate_left(k + skip);
    }
    q
}

/// 解析主机名。单测里换成别的。
type Lookup = fn(&RpkiConfig) -> Result<Vec<IpAddr>, String>;
fn lookup(c: &RpkiConfig) -> Result<Vec<IpAddr>, String> {
    match (c.host.as_str(), c.port).to_socket_addrs() {
        Ok(l) => Ok(l.map(|a| a.ip()).collect()),
        Err(e) => Err(why_unresolved(&e)),
    }
}

fn index(w: Which) -> usize {
    match w {
        Which::Roa4 => 0,
        Which::Roa6 => 1,
        Which::Aspa => 2,
    }
}

impl Worker {
    fn run(mut self) {
        let mut ev = Vec::new();
        loop {
            let next = |x: &Inst| x.p.next_timeout().into_iter().chain(x.deadline()).min();
            match self.insts.iter().filter_map(next).min() {
                Some(t) => self.r.timers.set(TimerId(0), t),
                None => self.r.timers.cancel(TimerId(0)),
            }
            if let Err(e) = self.r.poll(&mut ev) {
                log!(Err, "RPKI: {e}");
                return;
            }
            for e in ev.drain(..) {
                match e {
                    Event::Io {
                        token,
                        readable,
                        writable,
                    } => self.io(token.0, readable, writable),
                    Event::Msg(m) => self.msg(m),
                    Event::Timer(_) | Event::Flag(_) => {}
                }
            }
            let now = BTime::now();
            for i in 0..self.insts.len() {
                if let Some(x) = self.insts.get_mut(i) {
                    if x.p.next_timeout().is_some_and(|t| t <= now) {
                        let rx = x.conn.as_ref().is_some_and(|c| c.stream.readable());
                        x.p.timeout(now, rx);
                    }
                }
                self.settle(i);
            }
            self.answer();
        }
    }

    /// 答复等着送完的人。
    fn answer(&mut self) {
        let (insts, now) = (&self.insts, BTime::now());
        self.syncs.retain_mut(|Syncing { to: tx, end, left }| {
            if *end <= now {
                return false;
            }
            // 实例没了就没有可等的:停下时已经送完
            left.retain(|&(s, k, to)| {
                let x = insts.iter().find(|x| x.serial == s);
                let c = x.and_then(|x| x.chans.get(k)?.as_ref());
                c.is_some_and(|c| c.progress().1 < to)
            });
            if left.is_empty() {
                let _ = tx.send(());
            }
            !left.is_empty()
        });
    }

    fn at(&self, p: ProtoId) -> Option<usize> {
        self.insts.iter().position(|x| x.proto == p)
    }

    fn notify(&self, p: ProtoId, n: IgpNotice) {
        // 主线程可能正等着本线程答复,不能反过来等它
        if self.main.try_send(Lane::Control, Msg::Igp(p, n)).is_err() {
            log!(Bug, "main queue refused an RPKI notice");
        }
    }

    fn settle(&mut self, i: usize) {
        while let Some(o) = self.insts.get_mut(i).and_then(|x| x.p.poll()) {
            let Some(x) = self.insts.get_mut(i) else {
                return;
            };
            match o {
                Output::Log(c, m) => write(
                    match c {
                        LogClass::Trace => Level::Trace,
                        LogClass::Info => Level::Info,
                        LogClass::Warn => Level::Warn,
                    },
                    format_args!("{m}"),
                ),
                Output::State(s) => {
                    let p = x.proto;
                    // 通道连上了才起,之后断开退回 start(路由留着),与 BIRD 相同;
                    // 从没连上过的一直是 down
                    let was = x.up;
                    x.up = s == ProtoState::Up || (was && s == ProtoState::Start);
                    let chan = match s {
                        ProtoState::Up => Some(ChannelState::Up),
                        ProtoState::Start if was => Some(ChannelState::Start),
                        ProtoState::Down if was && !x.stopping => Some(ChannelState::Down),
                        _ => None,
                    };
                    if s == ProtoState::Down {
                        x.turn = Turn::First;
                    }
                    if s == ProtoState::Down && !x.stopping {
                        // 出错停下:清掉路由,马上再来
                        for c in x.chans.iter_mut().flatten() {
                            c.op(ChannelOp::RefreshBegin);
                            c.op(ChannelOp::RefreshEnd);
                        }
                        x.p.start(BTime::now());
                    }
                    if let Some(c) = chan {
                        self.notify(p, IgpNotice::Channel(c));
                    }
                    if s != ProtoState::Down {
                        self.notify(p, IgpNotice::State(s));
                    }
                }
                Output::Connect(id) => self.connect(i, id),
                Output::Close(id) => {
                    if x.conn.as_ref().is_some_and(|c| c.id == id) {
                        // 说的是这条连接,不能留给下一条
                        x.more = false;
                        if let Some(mut c) = x.conn.take() {
                            x.turn = match c.connecting {
                                true => Turn::After(c.ip),
                                false => Turn::Stay(c.ip),
                            };
                            // 里面可能是 Error 报文,尽力写一次
                            c.send();
                        }
                    }
                }
                Output::Spent => {
                    if let Turn::Stay(ip) = x.turn {
                        x.turn = Turn::After(ip);
                    }
                }
                Output::Send(id, d) => {
                    if let Some(c) = x.conn.as_mut().filter(|c| c.id == id) {
                        if !c.queue(d) && !std::mem::replace(&mut c.deaf, true) {
                            log!(
                                Warn,
                                "{}: Cache server does not read our queries, sending only the latest one",
                                x.name
                            );
                        }
                    }
                }
                Output::Route(w, net, attrs) => {
                    if let Some(c) = x.chans.get_mut(index(w)).and_then(Option::as_mut) {
                        let src = c.source(0);
                        c.put_off(RouteUpdate { net, src, attrs });
                    }
                }
                Output::Channel(w, op) => {
                    if let Some(c) = x.chans.get_mut(index(w)).and_then(Option::as_mut) {
                        c.op(op);
                    }
                }
            }
        }
        if let Some(x) = self.insts.get_mut(i) {
            x.hand_over(!self.syncs.is_empty());
        }
        if let Some(x) = self.insts.get_mut(i).filter(|x| !x.stopping) {
            if x.just_loaded() {
                let p = x.proto;
                let _ = self.main.send_wait(Lane::Control, Msg::RoaLoaded(p));
            }
        }
        self.write(i);
    }

    fn write(&mut self, i: usize) {
        let Some(x) = self.insts.get_mut(i) else {
            return;
        };
        let Some(c) = x.conn.as_mut() else { return };
        c.send();
        let want = Interest {
            read: !c.connecting && !x.full,
            write: c.connecting && !c.tunnel || !c.now.is_empty(),
        };
        if want != c.interest && self.r.modify(&c.stream, Token(c.token), want).is_ok() {
            c.interest = want;
        }
    }

    fn connect(&mut self, i: usize, id: SockId) {
        let Some(x) = self.insts.get_mut(i) else {
            return;
        };
        let cfg = x.p.config().clone();
        x.addrs.clear();
        if let Some(ip) = cfg.ip {
            x.addrs.push_back(ip);
            return self.advance(i, id, None);
        }
        // 解析可能卡很久,放到临时线程里
        let (mb, serial, lookup) = (self.r.mailbox(), x.serial, self.lookup);
        let r = std::thread::Builder::new()
            .name("rpki-dns".into())
            .spawn(move || {
                let _ = mb.send_wait(Lane::Control, RpkiMsg::Resolved(serial, id, lookup(&cfg)));
            });
        if let Err(e) = r {
            x.p.closed(BTime::now(), id, &e.to_string());
        }
    }

    /// 挨个试还没试过的地址,直到有一个在连;都试过了才算这一轮没成。`why`:刚才那个为什么没连上。
    /// 地址有多少个由对方的 DNS 说了算,所以是循环,不能一层套一层地调。
    fn advance(&mut self, i: usize, id: SockId, mut why: Option<String>) {
        loop {
            let Some(x) = self.insts.get_mut(i) else {
                return;
            };
            let now = BTime::now();
            let Some(ip) = x.addrs.pop_front() else {
                let why = why.as_deref().unwrap_or("Name or service not known");
                return x.p.closed(now, id, why);
            };
            if let Some(why) = why {
                x.p.skipped(now, &why);
            }
            match self.connect_to(i, id, ip) {
                Ok(()) => return,
                Err(e) => why = Some(rbird_sys::process::strerror(&e)),
            }
        }
    }

    /// 开始连这一个地址。
    fn connect_to(&mut self, i: usize, id: SockId, ip: IpAddr) -> io::Result<()> {
        let Some(x) = self.insts.get_mut(i) else {
            return Ok(());
        };
        x.more = false;
        x.p.trying(ip);
        let cfg = x.p.config().clone();
        self.next += 1;
        let token = self.next;
        let stream = device(x.vrf, &self.ifaces).and_then(|dev| {
            let stream = TcpStream::connect(&ConnectOpts {
                remote: ip,
                port: cfg.port,
                local: cfg.local_ip,
                local_port: 0,
                md5: cfg.password.clone(),
                opts: SockOpts {
                    bind_dev: dev,
                    tos: Some(0xc0),
                    ..Default::default()
                },
            })?;
            self.r.register(&stream, Token(token), Interest::WRITE)?;
            Ok(stream)
        })?;
        x.conn = Some(Conn {
            id,
            ip,
            stream,
            token,
            connecting: true,
            tunnel: false,
            now: Vec::new(),
            next: None,
            deaf: false,
            interest: Interest::WRITE,
        });
        Ok(())
    }

    fn io(&mut self, token: u64, readable: bool, writable: bool) {
        let hit = |x: &Inst| x.conn.as_ref().is_some_and(|c| c.token == token);
        let Some(i) = self.insts.iter().position(hit) else {
            return;
        };
        let now = BTime::now();
        let Some(x) = self.insts.get_mut(i) else {
            return;
        };
        x.more = false;
        let Some(c) = x.conn.as_mut() else { return };
        let id = c.id;
        if c.tunnel {
            return;
        }
        if c.connecting {
            let err = match c.stream.take_error() {
                Ok(None) if writable => None,
                Ok(None) => return,
                Ok(Some(e)) | Err(e) => Some(rbird_sys::process::strerror(&e)),
            };
            match err {
                None if x.p.config().ssh.is_some() => {
                    if let Err(e) = self.dig(i) {
                        if let Some(x) = self.insts.get_mut(i) {
                            x.conn = None;
                        }
                        let e = rbird_sys::process::strerror(&e);
                        self.advance(i, id, Some(e));
                    }
                }
                None => {
                    c.connecting = false;
                    x.p.connected(now, id);
                }
                Some(e) => {
                    x.conn = None;
                    self.advance(i, id, Some(e));
                }
            }
            return;
        }
        if !readable {
            return;
        }
        let mut buf = [0; 16384];
        // 一轮不多读,让别的实例也轮得到
        for _ in 0..16 {
            let Some(c) = x.conn.as_ref().filter(|c| c.id == id) else {
                return;
            };
            match c.stream.read(&mut buf) {
                Ok(0) => {
                    x.turn = Turn::Stay(c.ip);
                    x.conn = None;
                    return x.p.closed(now, id, "");
                }
                Ok(n) => x.p.recv(now, id, buf.get(..n).unwrap_or(&[])),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                Err(e) => {
                    x.turn = Turn::Stay(c.ip);
                    x.conn = None;
                    return x.p.closed(now, id, &rbird_sys::process::strerror(&e));
                }
            }
        }
        // 读满这么多次时可能正好读空了,那样就不会再有可读的来叫醒
        x.more = x.conn.as_ref().is_some_and(|c| c.stream.readable());
    }

    /// TCP 连上了:在上面架 SSH 隧道。握手在另一个线程里,这里不等。
    fn dig(&mut self, i: usize) -> io::Result<()> {
        let Some(x) = self.insts.get_mut(i) else {
            return Ok(());
        };
        let cfg = x.p.config().clone();
        let (Some(s), Some(c)) = (&cfg.ssh, x.conn.take()) else {
            return Ok(());
        };
        let told = x.open_door.as_ref().is_some_and(|c| Arc::ptr_eq(c, &cfg));
        if s.known_hosts.is_none() && !told {
            x.open_door = Some(cfg.clone());
            let (n, h, p) = (&x.name, &cfg.host, cfg.port);
            log!(Warn, "{n}: SSH Identity {}@{h}:{p}: No remote public key configured, the server is not verified", s.user);
        }
        self.r.deregister(&c.stream)?;
        self.next += 1;
        let (token, serial, mb) = (self.next, x.serial, self.r.mailbox());
        let done = move |r| {
            let _ = mb.send_wait(Lane::Control, RpkiMsg::Tunnel(serial, token, r));
        };
        let conf = SshConfig {
            user: s.user.clone(),
            private_key: s.private_key.clone(),
            known_hosts: s.known_hosts.clone(),
        };
        let stream = tunnel(&x.tunnels, c.stream, cfg.host.clone(), cfg.port, conf, done)?;
        let interest = Interest {
            read: false,
            write: false,
        };
        self.r.register(&stream, Token(token), interest)?;
        x.conn = Some(Conn {
            stream,
            token,
            tunnel: true,
            interest,
            ..c
        });
        Ok(())
    }

    fn tunnelled(&mut self, serial: u32, token: u64, r: Result<(), String>) {
        // 这期间可能已经停了、重连了
        let Some(i) = self.insts.iter().position(|x| x.serial == serial) else {
            return;
        };
        let Some(x) = self.insts.get_mut(i) else {
            return;
        };
        let Some(c) = x.conn.as_mut().filter(|c| c.token == token) else {
            return;
        };
        let id = c.id;
        match r {
            Ok(()) => {
                (c.connecting, c.tunnel) = (false, false);
                x.p.connected(BTime::now(), id);
            }
            Err(e) => {
                x.conn = None;
                let user = x.p.config().ssh.as_ref().map_or("", |s| &s.user);
                // 日志由 `Rpki::closed` 写:原因变了才写
                let e = format!("SSH as {user}: {e}");
                self.advance(i, id, Some(e));
            }
        }
        self.settle(i);
    }

    fn msg(&mut self, m: RpkiMsg) {
        let now = BTime::now();
        match m {
            RpkiMsg::Start {
                proto,
                name,
                cfg,
                channels,
                preference,
                debug,
                vrf,
            } => {
                let mut chans = [None, None, None];
                for (c, to) in channels.into_iter().zip(&mut chans) {
                    let Some(c) = c else { continue };
                    match self.rib.open_channel(*c) {
                        Ok(h) => {
                            let (mut i, mb) = (h.importer(), self.r.mailbox());
                            i.set_waker(Arc::new(move || mb.set_flag(0)));
                            *to = Some(i);
                        }
                        Err(e) => log!(Err, "{name}: Cannot open channel: {e}"),
                    }
                }
                self.serial = self.serial.wrapping_add(1);
                let mut p = Rpki::new(&name, Arc::new(*cfg), preference, debug);
                p.start(now);
                self.insts.push(Inst {
                    proto,
                    name,
                    serial: self.serial,
                    p,
                    conn: None,
                    addrs: VecDeque::new(),
                    turn: Turn::First,
                    chans,
                    vrf,
                    stopping: false,
                    up: false,
                    more: false,
                    full: false,
                    waiting: [false; 3],
                    warned: false,
                    loaded: Loaded::No,
                    open_door: None,
                    tunnels: Arc::default(),
                });
            }
            RpkiMsg::Stop(proto) => {
                if let Some(i) = self.at(proto) {
                    if let Some(x) = self.insts.get_mut(i) {
                        x.stopping = true;
                        x.p.shutdown(now);
                    }
                    self.settle(i);
                    let x = self.insts.remove(i);
                    for mut c in x.chans.into_iter().flatten() {
                        c.op(ChannelOp::Flush);
                        c.flush_wait();
                    }
                }
                self.notify(proto, IgpNotice::State(ProtoState::Down));
            }
            RpkiMsg::Reconfigure(proto, cfg, reply) => {
                let x = self.at(proto).and_then(|i| self.insts.get_mut(i));
                let ok =
                    x.is_some_and(|x| x.p.reconfigure(now, Arc::new(*cfg)) == Reconfigure::Applied);
                let _ = reply.send(ok);
            }
            RpkiMsg::Debug(proto, d) => {
                if let Some(x) = self.at(proto).and_then(|i| self.insts.get_mut(i)) {
                    x.p.set_debug(d);
                }
            }
            RpkiMsg::Ifaces(s) => self.ifaces = s,
            RpkiMsg::Show(proto, reply) => {
                let mut v = Vec::new();
                if let Some(x) = self.at(proto).and_then(|i| self.insts.get(i)) {
                    x.p.show(now, &mut |c, t| v.push((c, t.to_string())));
                }
                let _ = reply.send(v);
            }
            RpkiMsg::Sync(to, end) => {
                // 同一轮里先读的套接字,读到的可能还没交给导入句柄
                (0..self.insts.len()).for_each(|i| self.settle(i));
                let left = self.insts.iter().flat_map(|x| {
                    let v = x.chans.iter().enumerate();
                    v.filter_map(|(k, c)| Some((x.serial, k, c.as_ref()?.progress())))
                        .filter(|(_, _, (all, done))| done < all)
                        .map(|(s, k, (all, _))| (s, k, all))
                });
                let left = left.collect();
                self.syncs.push(Syncing { to, end, left });
            }
            RpkiMsg::Status(v, reply) => {
                let one = |p: ProtoId| {
                    let x = self.at(p).and_then(|i| self.insts.get(i))?;
                    Some((p, format!("{}{}", x.p.status(), x.p.remark(BTime::now()))))
                };
                let _ = reply.send(v.into_iter().filter_map(one).collect());
            }
            RpkiMsg::Tunnel(serial, token, r) => self.tunnelled(serial, token, r),
            RpkiMsg::Resolved(serial, id, r) => {
                let Some(i) = self.insts.iter().position(|x| x.serial == serial) else {
                    return;
                };
                match r {
                    Ok(l) => {
                        if let Some(x) = self.insts.get_mut(i) {
                            x.addrs = in_turn(l, x.turn);
                            x.turn = Turn::First;
                        }
                        self.advance(i, id, None);
                    }
                    Err(e) => {
                        if let Some(x) = self.insts.get_mut(i) {
                            let host = &x.p.config().host;
                            log!(Err, "{}: Cannot resolve hostname '{host}': {e}", x.name);
                            x.p.closed(now, id, &e);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msg::Hooks;
    use rbird_rib::{Limit, LimitAction, RibConfig, TableConfig};
    use rbird_rpki::pdu::Pdu;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;
    use std::time::Duration;

    const T: TableId = TableId(1);

    fn table() -> (Reactor<Msg>, Mailbox<Msg>, Arc<Rib>) {
        table_under(Arc::default())
    }
    fn table_under(pressure: Arc<Pressure>) -> (Reactor<Msg>, Mailbox<Msg>, Arc<Rib>) {
        let (r, main) = Reactor::<Msg>::new(ReactorSize::default()).unwrap();
        let mut c = RibConfig::new(Arc::new(Hooks(main.clone())));
        c.shards = 1;
        c.pressure = pressure;
        let rib = Arc::new(Rib::new(c));
        rib.create_table(T, TableConfig::new("r4", NetType::Roa4))
            .unwrap();
        rib.add_proto(ProtoId(1), "rtr", ProtoClass::Rpki);
        (r, main, rib)
    }
    #[test]
    fn addresses_take_turns() {
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
        let all = || {
            vec![
                ip("2001:db8::1"),
                ip("192.0.2.1"),
                ip("2001:db8::1"),
                ip("192.0.2.2"),
            ]
        };
        let got = |turn| Vec::from(in_turn(all(), turn));
        let (a, b, c) = (ip("2001:db8::1"), ip("192.0.2.1"), ip("192.0.2.2"));
        assert_eq!(got(Turn::First), [a, b, c]);
        assert_eq!(got(Turn::After(a)), [b, c, a]);
        assert_eq!(got(Turn::After(c)), [a, b, c]);
        assert_eq!(got(Turn::Stay(b)), [b, c, a]);
        // 这次解析没给出它
        assert_eq!(got(Turn::Stay(ip("203.0.113.1"))), [a, b, c]);
        assert_eq!(got(Turn::After(ip("203.0.113.1"))), [a, b, c]);
        assert!(in_turn(vec![], Turn::After(b)).is_empty());
    }

    #[derive(Clone, Copy, PartialEq)]
    enum How {
        /// 收到查询就断开,什么也不回。
        Shut,
        /// 收下不理。
        Mute,
        /// 回一半就断,那一半里有一条别处没有的。
        Half,
        /// 只认版本 0,别的回错误码 4,等对方来断。
        Old,
        Good,
    }
    fn only(k: u8) -> Pdu<'static> {
        Pdu::Prefix {
            add: true,
            ip: [10, 0, k, 0].into(),
            len: 24,
            max_len: 24,
            asn: 64500,
        }
    }
    type Asked = Arc<Mutex<Vec<(usize, u8, Instant)>>>;
    /// 127.0.0.1、127.0.0.2 上同一个端口的假缓存服务器,记下谁几时收到哪一版的查询。
    struct Caches {
        port: u16,
        how: Vec<Arc<Mutex<How>>>,
        asked: Asked,
        held: Arc<Mutex<Vec<std::net::TcpStream>>>,
    }
    impl Caches {
        fn new(how: &[How]) -> Caches {
            let (first, port) = loop {
                let l = TcpListener::bind("127.0.0.1:0").unwrap();
                let port = l.local_addr().unwrap().port();
                if let Ok(m) = TcpListener::bind(("127.0.0.2", port)) {
                    break ([l, m], port);
                }
            };
            let c = Caches {
                port,
                how: how.iter().map(|h| Arc::new(Mutex::new(*h))).collect(),
                asked: Arc::default(),
                held: Arc::default(),
            };
            for (k, (l, how)) in first.into_iter().zip(c.how.iter().cloned()).enumerate() {
                let (asked, held) = (c.asked.clone(), c.held.clone());
                std::thread::spawn(move || {
                    for s in l.incoming() {
                        let mut s = s.unwrap();
                        let mut q = [0; 8];
                        s.read_exact(&mut q).unwrap();
                        // 查询读完整:留着没读的就关,对方收到的是 RST,已发的数据会丢
                        let rest = u32::from_be_bytes([q[4], q[5], q[6], q[7]]) as usize - 8;
                        s.read_exact(&mut vec![0; rest]).unwrap();
                        asked.lock().unwrap().push((k, q[0], Instant::now()));
                        let how = *how.lock().unwrap();
                        if how == How::Shut {
                            continue;
                        }
                        if how == How::Half {
                            for p in [Pdu::CacheResponse { session: 7 }, only(2)] {
                                s.write_all(&p.encode(q[0])).unwrap();
                            }
                            continue;
                        }
                        if how == How::Old && q[0] > 0 {
                            let p = Pdu::Error {
                                code: 4,
                                pdu: &[],
                                text: b"",
                            };
                            s.write_all(&p.encode(0)).unwrap();
                            held.lock().unwrap().push(s);
                            continue;
                        }
                        if how != How::Mute {
                            let t = (q[0] > 0).then_some([3600, 600, 7200]);
                            for p in [
                                Pdu::CacheResponse { session: 7 },
                                only(1),
                                Pdu::EndOfData {
                                    session: 7,
                                    serial: 1,
                                    timers: t,
                                },
                            ] {
                                s.write_all(&p.encode(q[0])).unwrap();
                            }
                        }
                        held.lock().unwrap().push(s);
                    }
                });
            }
            c
        }
        /// 等答完的那条连接留下来,再由服务器这头断开它。
        fn cut(&self) {
            within("答完", Duration::from_secs(5), || {
                !self.held.lock().unwrap().is_empty()
            });
            self.held.lock().unwrap().clear();
        }
        fn asked(&self) -> Vec<(usize, u8)> {
            let v = self.asked.lock().unwrap();
            v.iter().map(|x| (x.0, x.1)).collect()
        }
        /// 每个地址试完一轮,到下一轮开头,隔了多少毫秒。
        fn waits(&self) -> Vec<u128> {
            let v = self.asked.lock().unwrap();
            let next = v.windows(2).filter(|w| w[0].1 == 0);
            next.map(|w| (w[1].2 - w[0].2).as_millis()).collect()
        }
    }
    /// 连着这两台的线程,重试间隔 1 秒。
    fn against(c: &Caches, rib: &Arc<Rib>, main: Mailbox<Msg>, lookup: Lookup) -> Mailbox<RpkiMsg> {
        let policy = SchedPolicy {
            realtime: false,
            ..Default::default()
        };
        let mb = spawn_with(main, rib.clone(), policy, lookup).unwrap();
        let cfg = RpkiConfig {
            host: "cache.example.net".into(),
            port: c.port,
            retry: rbird_rpki::Interval {
                secs: 1,
                keep: true,
            },
            roa4: true,
            ..Default::default()
        };
        let m = RpkiMsg::Start {
            proto: ProtoId(1),
            name: "rtr".into(),
            cfg: Box::new(cfg),
            channels: [Some(Box::new(channel())), None, None],
            preference: [100; 3],
            debug: 0,
            vrf: IfIndex(0),
        };
        assert!(mb.send_wait(Lane::Control, m).is_ok());
        mb
    }
    fn both(_: &RpkiConfig) -> Result<Vec<IpAddr>, String> {
        Ok(vec![[127, 0, 0, 1].into(), [127, 0, 0, 2].into()])
    }

    /// 第一个地址连得上,但哪一版都没有回音:下一轮换第二个。
    #[test]
    fn a_mute_address_gives_way_to_the_next() {
        for bad in [How::Shut, How::Mute] {
            let (_r, main, rib) = table();
            let c = Caches::new(&[bad, How::Good]);
            let mb = against(&c, &rib, main, both);
            within("换到第二个地址", Duration::from_secs(15), || {
                valid(&rib, 1)
            });
            // 断开的同一版再试一次才降
            let want: &[_] = match bad {
                How::Shut => &[(0, 2), (0, 2), (0, 1), (0, 1), (0, 0), (1, 2)],
                _ => &[(0, 2), (0, 1), (0, 0), (1, 2)],
            };
            assert_eq!(c.asked(), want);
            assert!(c.waits()[0] >= 900, "{:?}", c.waits());
            assert!(mb
                .send_wait(Lane::Control, RpkiMsg::Stop(ProtoId(1)))
                .is_ok());
        }
    }

    /// 换到的那个总是回一半就断:不赖着它,第一个好了要能回去。版本不动。
    #[test]
    fn a_half_working_address_is_not_kept() {
        let (_r, main, rib) = table();
        let c = Caches::new(&[How::Shut, How::Half]);
        let mb = against(&c, &rib, main, both);
        within("换到第二个地址", Duration::from_secs(15), || {
            valid(&rib, 2)
        });
        *c.how[0].lock().unwrap() = How::Good;
        within("回到第一个地址", Duration::from_secs(15), || {
            valid(&rib, 1)
        });
        let want = [(0, 2), (0, 2), (0, 1), (0, 1), (0, 0), (1, 2), (0, 2)];
        assert_eq!(c.asked(), want);
        within("那半份清掉", Duration::from_secs(5), || {
            !valid(&rib, 2)
        });
        assert!(valid(&rib, 1));
        assert!(mb
            .send_wait(Lane::Control, RpkiMsg::Stop(ProtoId(1)))
            .is_ok());
    }

    /// 头一台给半份就断,第二台才收齐:只报一次"首次收齐",报的时候先前独有的那条已经清掉、数过。
    #[test]
    fn the_first_full_load_is_told_once_after_a_broken_one() {
        let (mut r, main, rib) = table();
        let c = Caches::new(&[How::Half, How::Good]);
        let mb = against(&c, &rib, main, both);
        let (mut ev, mut told) = (Vec::new(), 0);
        // 报过以后再断一次、再收齐,看两秒,不该又报
        let mut end = BTime(BTime::now().0 + 15_000_000);
        while BTime::now() < end {
            r.timers.set(TimerId(9), end);
            r.poll(&mut ev).unwrap();
            for e in ev.drain(..) {
                if !matches!(e, Event::Msg(Msg::RoaLoaded(ProtoId(1)))) {
                    continue;
                }
                told += 1;
                assert!(rib.fence().wait(Duration::from_secs(5)));
                assert_eq!(c.asked(), [(0, 2), (1, 2)]);
                assert_eq!((valid(&rib, 1), valid(&rib, 2)), (true, false));
                assert_eq!(rib.swept(ChannelId(1)), 1);
                c.cut();
                end = BTime(BTime::now().0 + 2_000_000);
            }
        }
        assert_eq!(told, 1);
        assert!(c.asked().len() > 2, "断开以后没有重连");
        assert!(mb
            .send_wait(Lane::Control, RpkiMsg::Stop(ProtoId(1)))
            .is_ok());
    }

    /// 回错误码 4 的:降版重连还在同一个地址上。
    #[test]
    fn a_rejected_version_is_retried_on_the_same_address() {
        let (_r, main, rib) = table();
        let c = Caches::new(&[How::Shut, How::Old]);
        let mb = against(&c, &rib, main, both);
        within("收齐", Duration::from_secs(15), || valid(&rib, 1));
        let want = [(0, 2), (0, 2), (0, 1), (0, 1), (0, 0), (1, 2), (1, 0)];
        assert_eq!(c.asked(), want);
        assert!(mb
            .send_wait(Lane::Control, RpkiMsg::Stop(ProtoId(1)))
            .is_ok());
    }

    /// 都没有回音:轮着来,每轮之间都等重试间隔。只有一个地址时还是它。
    #[test]
    fn all_mute_addresses_take_turns() {
        let one: Lookup = |_| Ok(vec![[127, 0, 0, 1].into()]);
        for (lookup, second) in [(both as Lookup, 1), (one, 0)] {
            let (_r, main, rib) = table();
            let c = Caches::new(&[How::Shut, How::Shut]);
            let mb = against(&c, &rib, main, lookup);
            within("三轮", Duration::from_secs(15), || c.asked().len() >= 15);
            let want = [0, second, 0]
                .map(|k| [(k, 2), (k, 2), (k, 1), (k, 1), (k, 0)])
                .concat();
            assert_eq!(c.asked()[..15], want);
            assert!(c.waits().iter().all(|t| *t >= 900), "{:?}", c.waits());
            assert!(mb
                .send_wait(Lane::Control, RpkiMsg::Stop(ProtoId(1)))
                .is_ok());
        }
    }

    /// 收齐过的那台不出声了:不降版本,接连三次就换地址,记录一直在。
    #[test]
    fn a_synced_address_is_left_only_after_three() {
        let (_r, main, rib) = table();
        let c = Caches::new(&[How::Good, How::Good]);
        let mb = against(&c, &rib, main, both);
        within("收齐", Duration::from_secs(5), || valid(&rib, 1));
        *c.how[0].lock().unwrap() = How::Shut;
        c.cut();
        within("换到第二个地址", Duration::from_secs(15), || {
            assert!(valid(&rib, 1), "记录不能清");
            c.asked().last().is_some_and(|x| x.0 == 1)
        });
        let want = [(0, 2), (0, 2), (0, 2), (0, 2), (1, 2)];
        assert_eq!(c.asked(), want);
        // 在第二个地址上断一次:还用它,不跳回第一个
        c.cut();
        within("重连", Duration::from_secs(5), || c.asked().len() > 5);
        assert_eq!(c.asked()[5], (1, 2));
        assert!(valid(&rib, 1));
        assert!(mb
            .send_wait(Lane::Control, RpkiMsg::Stop(ProtoId(1)))
            .is_ok());
    }

    /// 组播地址不能用 TCP 连,内核当场拒绝,一个包也不发。
    fn hopeless(n: u32) -> impl Iterator<Item = IpAddr> {
        (0..n).map(|k| IpAddr::V4((0xef00_0000 + k).into()))
    }

    /// 解析出几千个地址,全都当场连不上:只走一轮,不会把栈用完,之后按重试间隔再来。
    #[test]
    fn thousands_of_hopeless_addresses() {
        let (_r, main, rib) = table();
        let (r, _mb) = Reactor::new(ReactorSize::default()).unwrap();
        let run = move || {
            let (mut x, _peer) = inst(&rib);
            let cfg = RpkiConfig {
                host: "cache.example.net".into(),
                roa4: true,
                ..Default::default()
            };
            x.conn = None;
            x.p = Rpki::new("rtr", Arc::new(cfg), [100; 3], 0);
            x.p.start(BTime::now());
            let mut w = Worker {
                r,
                main,
                rib,
                insts: vec![x],
                ifaces: Arc::default(),
                next: 0,
                serial: 1,
                syncs: Vec::new(),
                lookup,
            };
            let state = |w: &Worker| {
                let x = &w.insts[0];
                let left = x.p.next_timeout().map(|t| t.0 - BTime::now().0);
                let left = left.map(|us| (us + 999_999) / 1_000_000);
                (w.next, x.conn.is_none(), x.addrs.len(), left)
            };
            // 同样的地址先来许多遍,不能占掉名额
            let l = (0..3000).flat_map(|_| hopeless(1));
            let l = l.chain(hopeless(5000)).collect();
            w.msg(RpkiMsg::Resolved(1, SockId(1), Ok(l)));
            assert_eq!(state(&w), (MAX_ADDRS as u64, true, 0, Some(600)));
            // 不靠上限:真有这么多个也不能一层套一层
            w.insts[0].p.shutdown(BTime::now());
            w.insts[0].p.start(BTime::now());
            w.insts[0].addrs = hopeless(5000).collect();
            w.advance(0, SockId(2), None);
            assert_eq!(state(&w), (MAX_ADDRS as u64 + 5000, true, 0, Some(600)));
        };
        let t = std::thread::Builder::new().stack_size(256 << 10);
        t.spawn(run).unwrap().join().unwrap();
    }

    fn channel() -> ChannelConfig {
        ChannelConfig::new(ChannelId(1), ProtoId(1), "roa4", T)
    }
    /// 第 `k` 个 /24。
    fn prefix(k: u32) -> Prefix4 {
        Prefix4::new((0x0a00_0000 + (k << 8)).into(), 24).unwrap()
    }
    fn valid(rib: &Rib, k: u32) -> bool {
        rib.filter_env().roa_check(T, &Net::Ip4(prefix(k)), 64500) == RoaResult::Valid
    }
    fn within(what: &str, d: Duration, f: impl Fn() -> bool) {
        let end = Instant::now() + d;
        while !f() {
            assert!(Instant::now() < end, "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// 连着一个真套接字的实例,和它的对端。
    fn inst(rib: &Rib) -> (Inst, std::net::TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let o = ConnectOpts {
            remote: [127, 0, 0, 1].into(),
            port: l.local_addr().unwrap().port(),
            local: None,
            local_port: 0,
            md5: None,
            opts: SockOpts::default(),
        };
        let stream = TcpStream::connect(&o).unwrap();
        let x = Inst {
            proto: ProtoId(1),
            name: "rtr".into(),
            serial: 1,
            p: Rpki::new("rtr", Arc::default(), [100; 3], 0),
            conn: Some(Conn {
                id: SockId(1),
                ip: [127, 0, 0, 1].into(),
                stream,
                token: 1,
                connecting: false,
                tunnel: false,
                now: Vec::new(),
                next: None,
                deaf: false,
                interest: Interest::READ,
            }),
            addrs: VecDeque::new(),
            turn: Turn::First,
            chans: [
                Some(rib.open_channel(channel()).unwrap().importer()),
                None,
                None,
            ],
            vrf: IfIndex(0),
            stopping: false,
            up: true,
            more: false,
            full: false,
            waiting: [false; 3],
            warned: false,
            loaded: Loaded::No,
            open_door: None,
            tunnels: Arc::default(),
        };
        (x, l.accept().unwrap().0)
    }
    /// 收下第 `k` 个前缀的 ROA。
    fn put(x: &mut Inst, a: &Arc<RouteAttrs>, k: u32, on: bool) {
        let c = x.chans[0].as_mut().unwrap();
        let net = Net::Roa4 {
            prefix: prefix(k),
            max_len: 24,
            asn: 64500,
        };
        let (src, attrs) = (c.source(0), on.then(|| a.clone()));
        c.put_off(RouteUpdate { net, src, attrs });
    }
    fn unread(x: &Inst) -> bool {
        x.conn.as_ref().unwrap().stream.readable()
    }
    fn progress(x: &Inst) -> (u64, u64) {
        x.chans[0].as_ref().unwrap().progress()
    }

    /// 以为套接字里还有、其实再也不来了:压着的撤销靠定时器送出去,不等对端再说话。
    #[test]
    fn what_is_held_back_goes_out_on_time() {
        let (_r, _main, rib) = table();
        let (mut x, _peer) = inst(&rib);
        let a = Arc::new(RouteAttrs::new(RtsSource::Rpki, Dest::None, 100));
        put(&mut x, &a, 1, true);
        x.hand_over(false);
        within("进表", Duration::from_secs(5), || valid(&rib, 1));
        assert!(x.deadline().is_none(), "没有压着的,不用定时");
        x.more = true;
        put(&mut x, &a, 1, false);
        x.hand_over(false);
        assert!(valid(&rib, 1), "还压着");
        let left = x.deadline().unwrap().0 - BTime::now().0;
        assert!(left <= 500_001, "{left}");
        std::thread::sleep(Duration::from_micros(left.max(0) as u64));
        x.hand_over(false);
        within("撤销", Duration::from_secs(1), || !valid(&rib, 1));
        assert!(x.deadline().is_none());
    }

    /// 套接字里一直有没读的,照主循环那样只靠定时器醒,过这么久。返回醒了几次。
    fn run_for(x: &mut Inst, d: Duration) -> u32 {
        let (end, mut n) = (Instant::now() + d, 0);
        x.more = true;
        x.hand_over(false);
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let due = x.deadline().map(|t| (t.0 - BTime::now().0).max(0) as u64);
            let wait = due.map_or(left, |t| left.min(Duration::from_micros(t)));
            std::thread::sleep(wait);
            if Instant::now() >= end {
                return n;
            }
            n += 1;
            x.hand_over(false);
        }
    }

    /// 压着的全是已经生效的新增:不因为压久了就去和读抢,读空了才送;来源一直不停的,到兜底的时限也送。
    /// 等的时候不空转。
    #[test]
    fn additions_in_effect_wait_until_everything_is_read() {
        let a = Arc::new(RouteAttrs::new(RtsSource::Rpki, Dest::None, 100));
        for quiet in [true, false] {
            let (_r, _main, rib) = table();
            let (mut x, _peer) = inst(&rib);
            put(&mut x, &a, 1, true);
            let n = run_for(&mut x, Duration::from_millis(1500));
            assert!(valid(&rib, 1), "当场生效");
            assert_eq!(progress(&x), (1, 0), "不该送");
            assert!(n <= 2, "空转了 {n} 次");
            // 后来的不把时限往后推
            put(&mut x, &a, 2, true);
            if quiet {
                x.more = false;
                x.hand_over(false);
            } else {
                let n = run_for(&mut x, Duration::from_millis(9000));
                assert!(n <= 4, "空转了 {n} 次");
            }
            assert_eq!(progress(&x), (2, 2), "{quiet}");
            assert!(x.deadline().is_none());
        }
    }

    /// 新增里夹了撤销:从撤销来的时候算,半秒就开始送;次序不变。
    #[test]
    fn a_withdrawal_among_additions_goes_out_on_time() {
        let (_r, _main, rib) = table();
        let (mut x, _peer) = inst(&rib);
        let a = Arc::new(RouteAttrs::new(RtsSource::Rpki, Dest::None, 100));
        put(&mut x, &a, 1, true);
        put(&mut x, &a, 2, true);
        run_for(&mut x, Duration::from_millis(700));
        assert_eq!(progress(&x), (2, 0), "还没有撤销");
        // 1 撤了又来,2 撤了;之后还有新增
        for (k, on) in [(1, false), (1, true), (2, false), (3, true)] {
            put(&mut x, &a, k, on);
        }
        x.hand_over(false);
        let left = x.deadline().unwrap().0 - BTime::now().0;
        assert!((300_000..=500_001).contains(&left), "{left}");
        let n = run_for(&mut x, Duration::from_millis(800));
        assert_eq!(progress(&x), (6, 6));
        assert!(n <= 3, "空转了 {n} 次");
        within("撤销", Duration::from_secs(1), || !valid(&rib, 2));
        assert!(valid(&rib, 1) && valid(&rib, 3));
    }

    /// 限了条数的通道,新增也要进了表才管用:照撤销的时限送。
    #[test]
    fn additions_under_a_limit_go_out_on_time() {
        let (_r, _main, rib) = table();
        let (mut x, _peer) = inst(&rib);
        let mut c = channel();
        c.limits.import = Some(Limit {
            max: 10,
            action: LimitAction::Block,
        });
        rib.reconfigure_channel(c, true).unwrap();
        let a = Arc::new(RouteAttrs::new(RtsSource::Rpki, Dest::None, 100));
        put(&mut x, &a, 1, true);
        x.more = true;
        x.hand_over(false);
        assert_eq!(progress(&x), (1, 0));
        assert!(!valid(&rib, 1), "会不会超限还不知道");
        let n = run_for(&mut x, Duration::from_millis(800));
        assert_eq!(progress(&x), (1, 1));
        assert!(n <= 3, "空转了 {n} 次");
        within("进表", Duration::from_secs(1), || valid(&rib, 1));
    }

    /// 对方只发不收,逼着我们不停地回请求:没发出去的最多留两个报文;它肯收了以后,收到的个个完整,
    /// 最后一个是最新的。
    #[test]
    fn queries_to_a_deaf_source_do_not_pile_up() {
        let (_r, _main, rib) = table();
        let (mut x, mut peer) = inst(&rib);
        let c = x.conn.as_mut().unwrap();
        let query = |serial: u32| {
            let mut d = vec![0, 1, 0, 7, 0, 0, 0, 12];
            d.extend(serial.to_be_bytes());
            d
        };
        let (mut n, mut dropped) = (0, 0);
        while dropped < 20_000 {
            n += 1;
            dropped += !c.queue(query(n)) as u32;
            let held = c.now.len() + c.next.as_ref().map_or(0, Vec::len);
            assert!(held <= 24, "攒了 {held} 字节");
            assert!(n < 50_000_000, "一直没堵住,测不出东西");
        }
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let (mut last, mut got) = (0, 0);
        let mut one = [0; 12];
        while last < n {
            peer.read_exact(&mut one).unwrap();
            c.send();
            let serial = u32::from_be_bytes(one[8..].try_into().unwrap());
            assert_eq!(one[..], query(serial)[..], "不完整");
            assert!(serial > last, "次序乱了");
            (last, got) = (serial, got + 1);
        }
        assert!(got < n && c.now.is_empty() && c.next.is_none());
    }

    /// 套接字空了一瞬,开始往表里送,这时又来了数据:只送一段就回去读,不把攒着的全送完。
    /// 回去之后万一没有数据了,也没有人叫醒,剩下的照样要送完。
    #[test]
    fn delivery_gives_way_to_new_data_and_still_finishes() {
        const N: u32 = 65_536;
        let (_r, _main, rib) = table();
        let (mut x, mut peer) = inst(&rib);
        let a = Arc::new(RouteAttrs::new(RtsSource::Rpki, Dest::None, 100));
        (0..N).for_each(|k| put(&mut x, &a, k, true));
        // 读空过了,又来了
        x.more = false;
        peer.write_all(&[0]).unwrap();
        within("到了", Duration::from_secs(5), || unread(&x));
        x.hand_over(false);
        assert!(valid(&rib, N - 1), "都当场生效");
        assert_eq!(progress(&x), (N.into(), 16_384), "只该送一段");
        assert!(x.more && !x.full);
        // 数据被取走,之后再也没有了
        let c = x.conn.as_ref().unwrap();
        assert_eq!(c.stream.read(&mut [0; 16]).unwrap(), 1);
        assert!(!unread(&x));
        let end = Instant::now() + Duration::from_secs(20);
        while progress(&x).1 < N.into() {
            // 要么定了时,要么分片会来叫醒;两样都没有就永远停在这里了
            assert!(x.deadline().is_some() || x.waiting[0], "没有人会来叫醒");
            assert!(Instant::now() < end, "送不完:{:?}", progress(&x));
            std::thread::sleep(Duration::from_millis(2));
            x.hand_over(false);
        }
    }

    /// 攒满了停读,套接字里又一直有没读的:这时不能因为有数据就不送,不然两头都停。
    #[test]
    fn a_full_queue_drains_although_the_socket_has_data() {
        const N: u32 = 65_536;
        // 已经停着的,和内存刚转紧、上限忽然变小、这一轮才该停的
        for full in [true, false] {
            let p = Arc::new(Pressure::default());
            let (_r, _main, rib) = table_under(p.clone());
            let (mut x, mut peer) = inst(&rib);
            let a = Arc::new(RouteAttrs::new(RtsSource::Rpki, Dest::None, 100));
            (0..N).for_each(|k| put(&mut x, &a, k, true));
            p.set_now(PressureLevel::Elevated, PressureLevel::Normal);
            peer.write_all(&[0]).unwrap();
            within("到了", Duration::from_secs(5), || unread(&x));
            (x.more, x.full) = (true, full);
            let end = Instant::now() + Duration::from_secs(20);
            loop {
                x.hand_over(false);
                // 停读时套接字不会来叫,只能靠分片
                assert!(!x.full || x.waiting[0], "没有人会来叫醒");
                if !x.full {
                    break;
                }
                assert!(Instant::now() < end, "停住了:{:?}", progress(&x));
                std::thread::sleep(Duration::from_millis(2));
            }
            // 正往分片送的那段算剩下的,所以不能看 `progress`
            let left = x.chans[0].as_ref().unwrap().behind().len;
            assert!(left < 32 * 1024, "{left}");
            assert!(unread(&x), "一直有没读的,不然测不出东西");
        }
    }

    /// 同一轮里先读了套接字、后处理"送完没有":刚读到的也要算在内。
    #[test]
    fn what_was_just_read_counts_when_asked() {
        let (_m, main, rib) = table();
        let (r, _mb) = Reactor::new(ReactorSize {
            queue: 16,
            flags: 1,
            preallocate: false,
        })
        .unwrap();
        let mut w = Worker {
            r,
            main,
            rib,
            insts: Vec::new(),
            ifaces: Arc::default(),
            next: 0,
            serial: 0,
            syncs: Vec::new(),
            lookup,
        };
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        w.msg(RpkiMsg::Start {
            proto: ProtoId(1),
            name: "rtr".into(),
            cfg: Box::new(RpkiConfig {
                host: "127.0.0.1".into(),
                ip: Some([127, 0, 0, 1].into()),
                port: l.local_addr().unwrap().port(),
                max_version: 0,
                roa4: true,
                ..Default::default()
            }),
            channels: [Some(Box::new(channel())), None, None],
            preference: [100; 3],
            debug: 0,
            vrf: IfIndex(0),
        });
        w.settle(0);
        let (mut s, _) = l.accept().unwrap();
        let token = w.insts[0].conn.as_ref().unwrap().token;
        if w.insts[0].conn.as_ref().unwrap().connecting {
            w.io(token, false, true);
        }
        w.settle(0);
        s.read_exact(&mut [0; 8]).unwrap();
        s.write_all(&[0, 3, 0, 7, 0, 0, 0, 8]).unwrap();
        s.write_all(&[
            0, 4, 0, 0, 0, 0, 0, 20, 1, 24, 24, 0, 10, 0, 1, 0, 0, 0, 0xfb, 0xf4,
        ])
        .unwrap();
        // 两截可能分两次到
        let end = Instant::now() + Duration::from_secs(5);
        let mut asked = 0;
        while asked == 0 {
            assert!(Instant::now() < end, "没读到");
            w.io(token, true, false);
            let had = w.insts[0].chans[0].as_ref().unwrap().progress().0;
            assert_eq!(had, 0, "还没交给导入句柄,不然测不出东西");
            let (tx, _rx) = std::sync::mpsc::channel();
            w.msg(RpkiMsg::Sync(tx, BTime(BTime::now().0 + 5_000_000)));
            asked = w.insts[0].chans[0].as_ref().unwrap().progress().0;
        }
        assert_eq!(asked, 1);
        // 换了连接,旧的那条"还有没读的"不能留着:新的还在握手,等不来可读
        w.insts[0].more = true;
        w.connect_to(0, SockId(99), [127, 0, 0, 1].into()).unwrap();
        assert!(!w.insts[0].more);
    }

    /// 来源把数据切成小截发,发完就不吭声(连结束标记也没有):一秒内新增、撤销都要管用;
    /// 问"送完没有"时刚收下的也要算上。
    #[test]
    fn a_source_that_goes_quiet_is_still_taken_in() {
        const N: u32 = 512;
        let (_r, main, rib) = table();
        let policy = SchedPolicy {
            realtime: false,
            ..Default::default()
        };
        let mb = spawn(main, rib.clone(), policy).unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let cfg = RpkiConfig {
            host: "127.0.0.1".into(),
            ip: Some([127, 0, 0, 1].into()),
            port: l.local_addr().unwrap().port(),
            max_version: 0,
            roa4: true,
            ..Default::default()
        };
        let m = RpkiMsg::Start {
            proto: ProtoId(1),
            name: "rtr".into(),
            cfg: Box::new(cfg),
            channels: [Some(Box::new(channel())), None, None],
            preference: [100; 3],
            debug: 0,
            vrf: IfIndex(0),
        };
        assert!(mb.send_wait(Lane::Control, m).is_ok());
        let (mut s, _) = l.accept().unwrap();
        s.set_nodelay(true).unwrap();
        s.read_exact(&mut [0; 8]).unwrap();
        s.write_all(&[0, 3, 0, 7, 0, 0, 0, 8]).unwrap();
        let mut give = |k: u32, on: bool| {
            let mut b = vec![0, 4, 0, 0, 0, 0, 0, 20, on as u8, 24, 24, 0];
            b.extend(prefix(k).bits().to_be_bytes());
            b.extend(64500u32.to_be_bytes());
            s.write_all(&b).unwrap();
        };
        for round in 0..8 {
            // 每轮条数不同,停下的地方也就不同
            let n = N - round;
            (0..n).for_each(|k| give(k, true));
            within("新增", Duration::from_secs(1), || valid(&rib, n - 1));
            (0..n).for_each(|k| give(k, false));
            within("撤销", Duration::from_secs(1), || {
                (0..n).all(|k| !valid(&rib, k))
            });
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let end = BTime(BTime::now().0 + 5_000_000);
        assert!(mb.send_wait(Lane::Control, RpkiMsg::Sync(tx, end)).is_ok());
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(()));
        assert!(mb
            .send_wait(Lane::Control, RpkiMsg::Stop(ProtoId(1)))
            .is_ok());
    }

    #[test]
    fn resolver_errors_use_the_system_text() {
        // `.invalid` 按标准不会存在;有没有网络,文字不同
        let e = ("no-such-host.invalid", 323).to_socket_addrs().unwrap_err();
        let s = why_unresolved(&e);
        assert!(!s.is_empty() && !s.contains("failed to lookup"), "{s}");
    }
}
