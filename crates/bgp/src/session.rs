//! 会话状态机(参照 `proto/bgp/bgp.c`)。
//!
//! 不碰套接字,不读时钟:时间由调用方传入,要做的事排进输出队列。
//! 函数名与 BIRD 对应的地方在注释里注明。

use crate::api::*;
use crate::attrs::*;
use crate::config::*;
use crate::export::{self, never, preexport, ExportChan, ExportCtx};
use crate::labeled::{self, Labels, Shape, IMPLICIT_NULL};
use crate::msg::{self, Caps, GRF_FORWARDING, GRF_RESTART};
use crate::neigh::{self, Ifaces};
use crate::tx::{Queue, Write};
use crate::update::{self, Ctx};
use crate::util::Rng;
use rbird_bgp_types::{aspath, attr};
use rbird_core::flow::Pins;
use rbird_core::*;
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

const SEC: i64 = 1_000_000;

/// 待发队列默认上限(前缀数)。一条约 100 字节。
pub const DEFAULT_TX_CAP: usize = 200_000;
/// 错误日志默认每秒几条。
pub const DEFAULT_LOG_RATE: u32 = 20;
/// 取回路由时,对端不支持增强刷新就靠"多久没有新更新"判断收完了。
const RECOVER_IDLE: i64 = 15 * SEC;
/// 等另一条连接的 OPEN 最多等多久,见 [`Session::confirmed`]。
const YIELD: i64 = 2 * SEC;
/// 见 [`Session::just_up`]。
const SETTLE: i64 = 5 * SEC;
/// 取回最多等多久。全表对端几乎一直有更新,只看空闲会没完没了,后面排队的会话全被卡住。
const RECOVER_MAX: i64 = 600 * SEC;

/// 建会话时定下、与配置无关的参数。
#[derive(Clone, Debug)]
pub struct SessionParams {
    pub proto: ProtoId,
    pub name: Arc<str>,
    pub router_id: RouterId,
    pub hostname: String,
    pub vrf: neigh::Vrf,
    /// 动态邻居的子会话:对端地址。
    pub dynamic_ip: Option<IpAddr>,
    /// 随机数种子,计时抖动用。
    pub seed: u64,
    pub debug: u32,
    /// 旁听什么,见 [`crate::api::tap`];0 是不旁听。
    pub tap: u32,
    /// 每个通道的待发队列上限:等着发布的和等着撤销的合计多少条。
    pub tx_cap: usize,
    /// 对端报文引起的错误日志每秒最多几条(积攒 10 秒的量),0 不限。平时用 [`DEFAULT_LOG_RATE`]。
    pub log_rate: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum St {
    Idle,
    Connect,
    Active,
    OpenSent,
    OpenConfirm,
    Established,
    Close,
}
impl St {
    /// RFC 6396 里的编号。
    fn mrt(self) -> u8 {
        match self {
            St::Idle | St::Close => 1,
            St::Connect => 2,
            St::Active => 3,
            St::OpenSent => 4,
            St::OpenConfirm => 5,
            St::Established => 6,
        }
    }
    fn name(self) -> &'static str {
        match self {
            St::Idle => "Idle",
            St::Connect => "Connect",
            St::Active => "Active",
            St::OpenSent => "OpenSent",
            St::OpenConfirm => "OpenConfirm",
            St::Established => "Established",
            St::Close => "Close",
        }
    }
    /// RFC 6608 的状态机错误子码。
    fn fsm_sub(self) -> u8 {
        match self {
            St::OpenSent => 1,
            St::OpenConfirm => 2,
            St::Established => 3,
            _ => 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Start {
    /// 等锁、等邻居。
    Prepare,
    /// 出错后等一会儿。
    Delay,
    Connect,
}

#[derive(Clone, PartialEq, Eq, Debug)]
enum LastError {
    None,
    Misc(&'static str),
    Socket(i32),
    Rx(u8, u8),
    Tx(u8, u8),
    Auto,
    ManDown,
}

type Timer = Option<BTime>;

struct Conn {
    st: St,
    sock: Option<SockId>,
    /// 这条连接的本地地址。
    local: Option<IpAddr>,
    connect: Timer,
    hold: Timer,
    keepalive: Timer,
    send_hold: Timer,
    /// 该收的都收到了,但对端多半会留另一条:先不建立,最多等到这时,见 [`Session::confirmed`]。
    held: Timer,
    /// 第一条 KEEPALIVE 先压着,最多到这时,见 [`Session::rx_open`]。
    mute: Timer,
    hold_time: u32,
    keepalive_time: u32,
    send_hold_time: u32,
    as4: bool,
    ext_messages: bool,
    received_as: u32,
    local_caps: Caps,
    remote_caps: Caps,
    // 待发的报文
    want_open: bool,
    want_keepalive: bool,
    notify: Option<Vec<u8>>,
    want_close: bool,
    /// 已经要求过可写通知。
    kicked: bool,
    /// 不足一条报文的剩余字节。长度先校验,所以不会超过最大报文长。
    rx: Vec<u8>,
    limit: Option<RxLimit>,
    /// 轮流发各通道:上次的通道和连续次数。
    last_chan: usize,
    last_count: u32,
}

/// 限速读取的令牌桶。
#[derive(Clone, Copy)]
struct RxLimit {
    rate: i64,
    tokens: i64,
    at: BTime,
}
impl RxLimit {
    /// 把到现在为止该得的额度加上,最多攒一秒的量。不足一个字节时先不动,免得问得太勤反而永远攒不起来。
    fn settle(&mut self, now: BTime) {
        let us = (now.0 - self.at.0).clamp(0, 10 * SEC);
        let gain = us * self.rate / SEC;
        if gain > 0 {
            self.tokens = (self.tokens + gain).min(self.rate);
            self.at = now;
        }
    }
}

impl Conn {
    fn new() -> Self {
        Conn {
            st: St::Idle,
            sock: None,
            local: None,
            connect: None,
            hold: None,
            keepalive: None,
            send_hold: None,
            held: None,
            mute: None,
            hold_time: 0,
            keepalive_time: 0,
            send_hold_time: 0,
            as4: false,
            ext_messages: false,
            received_as: 0,
            local_caps: Caps::default(),
            remote_caps: Caps::default(),
            want_open: false,
            want_keepalive: false,
            notify: None,
            want_close: false,
            kicked: false,
            rx: vec![],
            limit: None,
            last_chan: 0,
            last_count: 0,
        }
    }
    fn max_len(&self) -> usize {
        if self.ext_messages {
            msg::MAX_EXT_LEN
        } else {
            msg::MAX_LEN
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Feed {
    None,
    Loading,
    Loaded,
    Refreshing,
    Refreshed,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Gr {
    None,
    Active,
    Llgr,
}

struct Chan {
    active: bool,
    ext_next_hop: bool,
    add_path_rx: bool,
    add_path_tx: bool,
    next_hop: Nh,
    has_next_hop: bool,
    gr_ready: bool,
    gr: Gr,
    stale: Timer,
    stale_time: u32,
    feed: Feed,
    load: Feed,
    q: Queue,
    want_refresh: bool,
    want_begin: bool,
    want_update: bool,
    /// 完整下发正在进行,或者已经要求、还没开始。
    feeding: bool,
    /// 这次会话里已经开始过下发。
    fed: bool,
    /// 这期间又有人要:结束后再来一遍。对端狂发刷新请求时最多多下发一遍。
    feed_again: bool,
    intake: Intake,
    /// 取回到什么时候算完;不支持增强刷新时随更新往后推,但不超过 `recover_by`。
    recover: Timer,
    recover_by: BTime,
    /// `Resending` 时:这一遍的结尾认得出来。
    marked: bool,
    /// 请求之后收到过更新(只在不支持增强刷新时用)。
    resent: bool,
    /// 上一条改过的属性:输入和结果。按内容比,所以过滤器每条都新建一份时也认得出。
    /// 结果还取决于会话和配置,这些一变就要清掉。
    memo: Option<(Arc<RouteAttrs>, export::Out)>,
    /// 属于哪个参数组:同组的会话共用改好的属性。和 `memo` 同时作废。
    group: Option<export::Group>,
}

impl Chan {
    fn new(cap: usize) -> Self {
        Chan {
            active: false,
            ext_next_hop: false,
            add_path_rx: false,
            add_path_tx: false,
            next_hop: Nh {
                addr: ZERO6,
                ll: None,
            },
            has_next_hop: false,
            gr_ready: false,
            gr: Gr::None,
            stale: None,
            stale_time: 0,
            feed: Feed::None,
            load: Feed::None,
            q: Queue::new(cap),
            want_refresh: false,
            want_begin: false,
            want_update: false,
            feeding: false,
            fed: false,
            feed_again: false,
            intake: Intake::Full,
            recover: None,
            recover_by: BTime(0),
            marked: false,
            resent: false,
            memo: None,
            group: None,
        }
    }
    fn wants(&self) -> bool {
        self.want_refresh || self.want_begin || self.want_update
    }
    fn reset_tx(&mut self) {
        self.q.clear();
        self.memo = None;
        self.group = None;
        self.want_refresh = false;
        self.want_begin = false;
        self.want_update = false;
        self.feeding = false;
        self.fed = false;
        self.feed_again = false;
    }
}

/// 下一跳上最多挂几个标签(`MPLS_MAX_LABEL_STACK`)。
const MAX_STACK: usize = 8;

const OUT: usize = 0;
const IN: usize = 1;

/// 某次会话、某个通道的出方向规则快照。可以在任何线程里用。
#[derive(Clone, Debug)]
pub struct ExportRules {
    x: ExportCtx,
    cf: Arc<BgpConfig>,
    af: crate::af::Af,
}
impl ExportRules {
    /// 假:协议拒绝(`PreExport::Reject`),不必过过滤器。
    pub fn allows(&self, r: &Route) -> bool {
        self.passes(r.src.proto, &r.attrs)
    }
    /// 同上,还没拼成路由时用。
    pub fn passes(&self, src: ProtoId, a: &RouteAttrs) -> bool {
        // 没通过校验的 flowspec 不往外发;自己配的不校验
        let failed = self.af.is_flow() && a.dest == Dest::Unreachable && a.bgp.is_some();
        !failed && preexport(&self.x, &self.cf, self.af, src, &a.ext, a.bgp.as_deref())
    }
    /// 只凭来历就能断定 [`allows`](Self::allows) 必定答假。
    pub fn never(&self, src: ProtoId, peer: Option<&PeerRef>) -> bool {
        never(&self.x, &self.cf, src, peer.map(|p| &**p))
    }
}

/// [`Session::export`] 收下了多少。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Handed {
    /// 有放不下、留在调用者手里的。
    pub stuck: bool,
    /// 会话收下了几个 `FeedEnd`:前面的路由都已经进了发送队列。留着的不算,等真收下那次才算。
    pub ended: usize,
}

/// `Got UPDATE`、`Sending UPDATE` 两行调试日志的限频。官方是整个进程收发各一个令牌桶
/// (每秒 1 条,最多攒 5 条),所有会话合着算,所以守护进程要让各会话共用一份。
#[derive(Default)]
pub struct UpdateLog {
    rx: Mutex<Bucket>,
    tx: Mutex<Bucket>,
}

#[derive(Default)]
struct Bucket {
    /// 攒下的微秒数;`None` 是还没用过,按攒满算。
    left: Option<i64>,
    at: BTime,
    drop: bool,
}

enum Limit {
    Pass,
    /// 刚开始被限:写一行 `...`。
    First,
    Drop,
}

impl Bucket {
    fn take(&mut self, now: BTime) -> Limit {
        // 官方的上限是 5 << 20 微秒,不是整 5 秒
        const FULL: i64 = 5 << 20;
        let gained = (now.0 - self.at.0).max(0);
        let left = self.left.map_or(FULL, |l| (l + gained).min(FULL));
        // 各线程的时刻有先后,不往回拨
        self.at = self.at.max(now);
        if left < SEC {
            self.left = Some(left);
            return match std::mem::replace(&mut self.drop, true) {
                false => Limit::First,
                true => Limit::Drop,
            };
        }
        self.left = Some(left - SEC);
        self.drop = false;
        Limit::Pass
    }
}

pub struct Session {
    p: SessionParams,
    update_log: Arc<UpdateLog>,
    cf: Arc<BgpConfig>,
    now: BTime,
    rng: Rng,
    ifaces: Ifaces,
    out: VecDeque<Output>,

    state: ProtoState,
    start_state: Start,
    disabled: bool,
    gr_recovery: bool,
    conns: [Conn; 2],
    /// 已建立的是哪条连接。
    est: Option<usize>,
    /// 什么时候建好的。
    est_at: BTime,
    chans: Vec<Chan>,
    next_sock: u64,
    decide: bool,

    local_ip: Option<IpAddr>,
    remote_ip: Option<IpAddr>,
    remote_as: u32,
    public_as: u32,
    remote_id: u32,
    rr_cluster_id: u32,
    link_addr: Option<Ipv6Addr>,
    neigh: Option<neigh::Neighbor>,
    /// 动态会话还没起好就先收着的连接,和它的本地地址。
    postponed: Option<(SockId, IpAddr)>,
    listening: Option<ListenSpec>,
    bfd: Option<BfdSpec>,
    route_refresh: bool,
    enhanced_refresh: bool,
    gr_ready: bool,
    llgr_ready: bool,
    peer: Option<PeerRef>,
    xctx: Option<ExportCtx>,

    startup: Timer,
    gr_timer: Timer,
    startup_delay: u32,
    last_proto_error: Option<BTime>,
    last_error: LastError,
    stats: Stats,
    /// 出错日志的令牌,免得对端用坏报文刷爆日志。
    log_tokens: i64,
    log_at: BTime,
    message: Option<String>,
    /// 解析报文的缓冲,反复用。
    scratch: update::Scratch,
    /// 以前解析过的属性。结果还取决于会话状态,一变就要清空。
    seen: crate::seen::Seen,
    /// 上一条更新的递归下一跳。邻居给的下一跳很少变,变了才新建。
    recursive: Option<Arc<Recursive>>,
    /// 出方向组属性的缓冲,反复用。
    build: ExtBuilder,
}

fn secs(s: u32) -> i64 {
    s as i64 * SEC
}

impl Session {
    pub fn new(p: SessionParams, cf: Arc<BgpConfig>) -> Self {
        let chans = cf.channels.iter().map(|_| Chan::new(p.tx_cap)).collect();
        Session {
            rng: Rng::new(p.seed),
            update_log: Arc::default(),
            now: BTime(0),
            ifaces: Arc::new([]),
            out: VecDeque::new(),
            state: ProtoState::Down,
            start_state: Start::Prepare,
            disabled: false,
            gr_recovery: false,
            conns: [Conn::new(), Conn::new()],
            est: None,
            est_at: BTime(0),
            chans,
            next_sock: 1,
            decide: false,
            local_ip: cf.local_ip,
            remote_ip: p.dynamic_ip.or(cf.remote_ip),
            remote_as: cf.remote_as,
            public_as: cf.local_as,
            remote_id: 0,
            rr_cluster_id: 0,
            link_addr: None,
            neigh: None,
            postponed: None,
            listening: None,
            bfd: None,
            route_refresh: false,
            enhanced_refresh: false,
            gr_ready: false,
            llgr_ready: false,
            peer: None,
            xctx: None,
            startup: None,
            gr_timer: None,
            startup_delay: 0,
            last_proto_error: None,
            last_error: LastError::None,
            stats: Stats::default(),
            log_tokens: 10 * p.log_rate as i64,
            log_at: BTime(0),
            message: None,
            build: ExtBuilder::new(),
            scratch: Default::default(),
            seen: Default::default(),
            recursive: None,
            p,
            cf,
        }
    }

    // ── 输出 ──────────────────────────────────────────────

    /// 取下一件要做的事。每次调用输入函数之后都要取空。
    pub fn poll(&mut self) -> Option<Output> {
        self.out.pop_front()
    }
    pub fn state(&self) -> ProtoState {
        self.state
    }
    pub fn config(&self) -> &Arc<BgpConfig> {
        &self.cf
    }
    /// 对端或本机最近一次给出的关闭说明(`show protocols all` 的 `Message:`)。
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }
    pub fn set_debug(&mut self, debug: u32) {
        self.p.debug = debug;
    }
    /// 旁听什么,见 [`crate::api::tap`]。
    pub fn set_tap(&mut self, mask: u32) {
        self.p.tap = mask;
    }

    fn tap(&mut self, c: usize, what: Tapped) {
        let k = &self.conns[c];
        self.out.push_back(Output::Tap(Box::new(Tap {
            peer_as: self.remote_as,
            local_as: self.cf.local_as,
            iface: self.neigh.map_or(IfIndex(0), |n| n.iface),
            v4: self.remote_ip.is_some_and(|a| a.is_ipv4()),
            peer_ip: k.sock.and(self.remote_ip),
            local_ip: k.sock.and(k.local),
            what,
        })));
    }
    fn enter(&mut self, c: usize, st: St) {
        let old = std::mem::replace(&mut self.conns[c].st, st);
        self.tap_state(c, old);
    }
    /// 连接 `c` 刚从 `old` 变成现在的状态。
    fn tap_state(&mut self, c: usize, old: St) {
        let (old, new) = (old.mrt(), self.conns[c].st.mrt());
        if self.p.tap & tap::STATES != 0 && old != new {
            self.tap(c, Tapped::State { old, new });
        }
    }
    /// 收到的报文。很少开,所以判断放在外面。
    #[cold]
    fn tap_message(&mut self, c: usize, m: &[u8]) {
        // 解析之前就要知道前缀带不带路径号:各通道不一致时看这条是哪个地址族的
        let rx = |f: fn(&Chan) -> bool| self.chans.iter().filter(|x| x.active).any(f);
        let add_path = m[18] == msg::UPDATE
            && rx(|x| x.add_path_rx)
            && (!rx(|x| !x.add_path_rx)
                || update::family(m).is_some_and(|f| {
                    let mut all = self.cf.channels.iter().zip(&self.chans);
                    all.any(|(cc, ch)| cc.af == f && ch.active && ch.add_path_rx)
                }));
        let k = &self.conns[c];
        let as4 = k.st >= St::OpenConfirm && k.as4;
        let message = m.to_vec();
        self.tap(
            c,
            Tapped::Received {
                message,
                as4,
                add_path,
            },
        );
    }

    fn log(&mut self, c: LogClass, s: impl std::fmt::Display) {
        let t = format!("{}: {s}", self.p.name);
        self.out.push_back(Output::Log(c, t));
    }
    fn trace(&mut self, flag: u32, s: impl std::fmt::Display) {
        if self.p.debug & flag != 0 {
            self.log(LogClass::Trace, s);
        }
    }
    /// 换成与别的会话共用的限频。
    pub fn share_update_log(&mut self, l: Arc<UpdateLog>) {
        self.update_log = l;
    }
    fn trace_update(&mut self, rx: bool) {
        if self.p.debug & D_PACKETS == 0 {
            return;
        }
        let l = &self.update_log;
        let b = if rx { &l.rx } else { &l.tx };
        let r = b.lock().unwrap_or_else(|e| e.into_inner()).take(self.now);
        match r {
            Limit::Pass if rx => self.log(LogClass::Trace, "Got UPDATE"),
            Limit::Pass => self.log(LogClass::Trace, "Sending UPDATE"),
            // 官方这一行不带协议名
            Limit::First => self
                .out
                .push_back(Output::Log(LogClass::Trace, "...".into())),
            Limit::Drop => {}
        }
    }
    /// 对端造成的、可能大量出现的日志,按 `log_rate` 限速。
    fn report(&mut self, c: LogClass, s: impl std::fmt::Display) {
        let rate = self.p.log_rate as i64;
        if rate == 0 {
            return self.log(c, s);
        }
        let gained = (self.now.0 - self.log_at.0) * rate / SEC;
        if gained > 0 {
            self.log_tokens = (self.log_tokens + gained).min(10 * rate);
            self.log_at = self.now;
        }
        if self.log_tokens > 0 {
            self.log_tokens -= 1;
            self.log(c, s);
            if self.log_tokens == 0 {
                self.log(c, "Too many errors, suppressing further messages");
            }
        }
    }

    // ── 计时 ──────────────────────────────────────────────

    /// 按 RFC 4271 第 10 节抖动,0 是不计时(`bgp_start_timer`)。
    fn jitter(&mut self, s: u32) -> Timer {
        (s > 0).then(|| {
            let t = secs(s);
            BTime(self.now.0 + t - self.rng.below((t / 4 + 1) as u64) as i64)
        })
    }
    fn after(&self, s: u32) -> Timer {
        Some(BTime(self.now.0.saturating_add(secs(s))))
    }

    /// 最近一个到点时刻。
    pub fn next_timeout(&self) -> Option<BTime> {
        // 每处理一批都会问,所以写成一路取小,不拼迭代器
        let mut m = i64::MAX;
        let mut at = |t: Timer| m = m.min(t.map_or(i64::MAX, |t| t.0));
        at(self.startup);
        at(self.gr_timer);
        for c in &self.conns {
            at(c.connect);
            at(c.hold);
            at(c.keepalive);
            at(c.send_hold);
            at(c.held);
            at(c.mute);
        }
        for c in &self.chans {
            at(c.stale);
            at(c.recover);
        }
        (m != i64::MAX).then_some(BTime(m))
    }

    /// 计时到点。`rx_pending`:已建立的连接上还有没读走的数据
    /// (此时保持时间到了也不断,可能只是我们来不及处理)。
    pub fn timeout(&mut self, now: BTime, rx_pending: bool) {
        self.now = now;
        let due = |t: &mut Timer| {
            let d = t.is_some_and(|t| t <= now);
            if d {
                *t = None;
            }
            d
        };
        if due(&mut self.startup) {
            self.startup_done();
        }
        if due(&mut self.gr_timer) {
            self.gr_timeout();
        }
        for i in 0..self.chans.len() {
            if due(&mut self.chans[i].stale) {
                self.trace(D_EVENTS, "Long-lived stale timeout");
                self.gr_done(i);
            }
            if due(&mut self.chans[i].recover) {
                let c = &mut self.chans[i];
                let mut end = Resent::Timeout;
                let marked = match c.intake {
                    Intake::Resending => c.marked,
                    _ => self.enhanced_refresh,
                };
                if !marked && now < c.recover_by {
                    // 对端不标明重发到哪里为止,静下来就当收完了。还有数据压着没读的不是静下来
                    if rx_pending {
                        c.recover = Some(BTime(now.0 + RECOVER_IDLE).min(c.recover_by));
                        continue;
                    }
                    // 一条都没来:多半没理会这次请求,不能当成收完
                    if c.resent {
                        end = match self.enhanced_refresh {
                            true => Resent::Mixed,
                            false => Resent::Unmarked,
                        };
                        if c.intake == Intake::Recovering {
                            let end = Output::Channel(i, ChannelOp::ResendEnd);
                            self.out.push_back(end);
                        }
                    }
                }
                self.recovered(i, end);
            }
        }
        for c in [OUT, IN] {
            if due(&mut self.conns[c].keepalive) && self.conns[c].sock.is_some() {
                self.conns[c].want_keepalive = true;
                self.kick(c);
            }
            if due(&mut self.conns[c].connect) {
                self.connect_timeout(c);
            }
            if due(&mut self.conns[c].hold) {
                self.hold_timeout(c, rx_pending);
            }
            if due(&mut self.conns[c].send_hold) {
                self.send_hold_timeout(c);
            }
            if due(&mut self.conns[c].mute) && self.conns[c].st == St::OpenConfirm {
                self.conns[c].want_keepalive = true;
                self.kick(c);
            }
            if due(&mut self.conns[c].held) && self.conns[c].st == St::OpenConfirm {
                self.establish(c);
            }
        }
        self.finish();
    }

    /// 每次输入之后跑一遍,相当于 BIRD 事件循环里的 `bgp_decision`。
    fn finish(&mut self) {
        // 等着的那条没了(对端放弃了它),或者轮不到它了
        for c in [OUT, IN] {
            let other = self.conns[OUT + IN - c].st;
            if self.conns[c].mute.is_some() && other != St::OpenSent {
                self.conns[c].mute = None;
                if self.conns[c].st == St::OpenConfirm {
                    self.conns[c].want_keepalive = true;
                    self.kick(c);
                }
            }
            if self.conns[c].held.is_some() && other != St::OpenSent {
                self.conns[c].held = None;
                if self.conns[c].st == St::OpenConfirm {
                    self.establish(c);
                }
            }
        }
        while std::mem::take(&mut self.decide) {
            if self.state == ProtoState::Start
                && self.conns[OUT].st == St::Idle
                && self.conns[IN].st != St::OpenConfirm
                && !self.passive()
                && self.start_state >= Start::Connect
            {
                self.active();
            }
            if self.state == ProtoState::Stop && self.conns.iter().all(|c| c.st == St::Idle) {
                self.down();
            }
        }
    }

    // ── 生命周期 ──────────────────────────────────────────

    fn passive(&self) -> bool {
        self.cf.passive || self.remote_ip.is_none()
    }
    fn vrf_ix(&self) -> IfIndex {
        self.p.vrf.flatten().unwrap_or_default()
    }
    fn single_hop(&self) -> bool {
        self.cf.hops() == 0 && self.remote_ip.is_some()
    }
    fn set_state(&mut self, s: ProtoState) {
        if self.state != s {
            self.state = s;
            self.out.push_back(Output::State(s));
        }
    }

    /// 起协议(`bgp_start`)。`gr_recovery`:本机正在平滑重启恢复。
    /// 之后要取得"同一邻居只有一个会话"的锁([`Session::lock_key`]),再调 [`Session::acquired`]。
    pub fn start(&mut self, now: BTime, ifaces: Ifaces, gr_recovery: bool) {
        self.now = now;
        if self.state != ProtoState::Down {
            return;
        }
        self.ifaces = ifaces;
        self.disabled = false;
        self.gr_recovery = gr_recovery;
        self.local_ip = self.cf.local_ip;
        self.remote_ip = self.p.dynamic_ip.or(self.cf.remote_ip);
        self.remote_as = self.cf.remote_as;
        self.public_as = if self.cf.confederation != 0 && !self.cf.is_interior() {
            self.cf.confederation
        } else {
            self.cf.local_as
        };
        self.start_state = Start::Prepare;
        self.conns = [Conn::new(), Conn::new()];
        self.est = None;
        self.neigh = None;
        self.postponed = None;
        self.gr_ready = false;
        self.llgr_ready = false;
        self.stats = Stats {
            established: self.stats.established,
            ..Default::default()
        };
        self.remote_id = 0;
        self.link_addr = None;
        self.rr_cluster_id = match (self.cf.rr_client, self.cf.rr_cluster_id) {
            (false, _) => 0,
            (true, 0) => self.p.router_id.0,
            (true, id) => id,
        };
        self.gr_timer = None;
        self.startup = None;
        self.chans = self
            .cf
            .channels
            .iter()
            .map(|_| Chan::new(self.p.tx_cap))
            .collect();
        self.set_state(ProtoState::Start);
    }

    /// 本机平滑重启的恢复期结束(`graceful_restart_done`),要对每个会话都调。
    /// 不调的话,以后重连时 OPEN 里仍会说自己正在重启。
    pub fn gr_recovery_done(&mut self) {
        self.gr_recovery = false;
    }

    /// 同一个键的会话同时只能有一个在跑(BIRD 的 object lock)。
    /// 依次是对端(或地址段)、本地地址、端口、接口、是否动态。
    #[allow(clippy::type_complexity)]
    pub fn lock_key(
        &self,
    ) -> (
        Option<IpRange>,
        Option<IpAddr>,
        u16,
        Option<String>,
        IfIndex,
    ) {
        let host = |a: IpAddr| IpRange {
            addr: a,
            len: if a.is_ipv4() { 32 } else { 128 },
        };
        (
            self.remote_ip.map(host).or(self.cf.remote_range),
            self.cf.local_ip,
            self.cf.remote_port,
            self.cf.iface.clone(),
            if self.cf.iface.is_some() {
                IfIndex(0)
            } else {
                self.vrf_ix()
            },
        )
    }

    /// 拿到锁(`bgp_start_locked`)。
    pub fn acquired(&mut self, now: BTime) {
        self.now = now;
        if self.state != ProtoState::Start || self.start_state != Start::Prepare {
            return;
        }
        if !self.single_hop() {
            self.initiate();
        } else if self
            .remote_ip
            .is_none_or(|a| matches!(neigh::classify_host(a), None | Some(Scope::Host)))
        {
            let a = self.remote_text();
            self.log(LogClass::Error, format_args!("Invalid remote address {a}"));
            self.disabled = true;
            self.out.push_back(Output::Disabled);
            self.store_error(None, LastError::Misc("Invalid next hop"));
            self.set_state(ProtoState::Down);
        } else {
            self.neigh = self.lookup_neighbor();
            match self.neigh.filter(|n| !n.is_local) {
                None => {
                    let a = self.remote_text();
                    self.trace(
                        D_EVENTS,
                        format_args!("Waiting for {a} to become my neighbor"),
                    );
                }
                Some(n) if self.cf.check_link == Some(true) && !n.link_up => {
                    let name = neigh::by_index(&self.ifaces, n.iface).map(|i| i.name.clone());
                    let name = name.unwrap_or_default();
                    self.trace(D_EVENTS, format_args!("Waiting for link on {name}"));
                }
                Some(n) => self.start_neighbor(n),
            }
        }
        self.finish();
    }

    fn remote_text(&self) -> String {
        match self.remote_ip {
            Some(a) => with_iface(a, self.cf.iface.as_deref()),
            None => "::".into(),
        }
    }
    fn cf_iface(&self) -> Option<Option<IfIndex>> {
        match &self.cf.iface {
            None => Some(None),
            // 配了接口但接口还不存在:外层 None
            Some(n) => neigh::by_name(&self.ifaces, n).map(|i| Some(i.index)),
        }
    }
    fn lookup_neighbor(&self) -> Option<neigh::Neighbor> {
        neigh::find(&self.ifaces, self.p.vrf, self.remote_ip?, self.cf_iface()?)
    }

    fn start_neighbor(&mut self, n: neigh::Neighbor) {
        self.neigh = Some(n);
        self.local_ip = self.local_ip.or(Some(n.local_addr));
        self.link_addr = match self.local_ip {
            Some(IpAddr::V6(a)) if neigh::is_link_local(a.into()) => Some(a),
            _ => self.iface_ll(n.iface),
        };
        self.initiate();
    }
    fn iface_ll(&self, i: IfIndex) -> Option<Ipv6Addr> {
        match neigh::by_index(&self.ifaces, i)?.llv6()?.ip {
            IpAddr::V6(a) => Some(a),
            IpAddr::V4(_) => None,
        }
    }

    fn vrf_ifaces(&self) -> Option<export::VrfIfaces> {
        let v = self.p.vrf?;
        Some(export::VrfIfaces::new(v, &self.ifaces))
    }

    /// 接口变化(`bgp_neigh_notify`)。
    pub fn ifaces(&mut self, now: BTime, ifaces: Ifaces) {
        self.now = now;
        self.ifaces = ifaces;
        self.seen.clear();
        let vrf = self.vrf_ifaces();
        if let Some(x) = self.xctx.as_mut().filter(|x| x.vrf != vrf) {
            x.vrf = vrf;
            // 改好的属性是按原来那些接口算的
            for c in &mut self.chans {
                (c.memo, c.group) = (None, None);
            }
        }
        if !self.single_hop() || !matches!(self.state, ProtoState::Start | ProtoState::Up) {
            return;
        }
        let prepare = self.start_state == Start::Prepare && self.state == ProtoState::Start;
        let new = self.lookup_neighbor().filter(|n| !n.is_local);
        let old = self.neigh.filter(|_| !prepare);
        match new {
            None if !prepare => self.neigh_lost("Neighbor lost", false),
            // 邻居换到别的接口:BIRD 先报丢失再报出现
            Some(n) if old.is_some_and(|o| o.iface != n.iface) => {
                self.neigh_lost("Neighbor lost", false)
            }
            Some(n) if self.cf.check_link == Some(true) && !n.link_up => {
                if !prepare {
                    self.neigh_lost("Link down", self.state == ProtoState::Up);
                }
            }
            Some(n) if prepare => {
                self.trace(D_EVENTS, "Neighbor ready");
                self.start_neighbor(n);
            }
            Some(n) => self.neigh = Some(n),
            None => {}
        }
        self.finish();
    }
    fn neigh_lost(&mut self, why: &'static str, delay: bool) {
        self.trace(D_EVENTS, why);
        self.store_error(None, LastError::Misc(why));
        if delay {
            self.update_startup_delay();
        }
        self.stop(Some((0, vec![])));
    }

    fn listen_spec(&self) -> ListenSpec {
        let cf = &self.cf;
        let v4 = match (self.remote_ip, cf.remote_range) {
            (Some(a), _) => a.is_ipv4(),
            (None, r) => r.is_some_and(|r| r.addr.is_ipv4()),
        };
        let any = if v4 {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            ZERO6
        };
        // 动态邻居生成的会话也登记整段的钥匙:原协议停了,内核里这把还得在,否则不带密码的也连得上。
        // 不按单个地址各装一把:内核给每个套接字的钥匙有上限
        let peer = cf.remote_range.or(self.remote_ip.map(|a| IpRange {
            addr: a,
            len: if a.is_ipv4() { 32 } else { 128 },
        }));
        let md5 = match (&cf.password, peer) {
            (Some(k), Some(peer)) => Some(Md5Spec {
                local: cf.local_ip,
                peer,
                iface: cf.iface.clone(),
                key: k.clone(),
            }),
            _ => None,
        };
        ListenSpec {
            addr: if cf.strict_bind {
                cf.local_ip.unwrap_or(any)
            } else {
                any
            },
            port: cf.local_port,
            iface: cf.iface.clone().filter(|_| cf.strict_bind),
            vrf: self.vrf_ix(),
            free_bind: cf.free_bind,
            md5,
        }
    }

    /// `bgp_initiate`
    fn initiate(&mut self) {
        let l = self.listen_spec();
        self.listening = Some(l.clone());
        self.out.push_back(Output::Listen(l));
        self.start_state = Start::Delay;
        self.update_bfd();
        if self.startup_delay > 0 {
            let d = self.startup_delay;
            self.trace(
                D_EVENTS,
                format_args!("Startup delayed by {d} seconds due to errors"),
            );
            self.startup = self.jitter(d);
        } else {
            self.startup_done();
        }
    }

    /// 监听套接字开不了,或者 MD5 设不上(`auth` 为真)。
    pub fn listen_failed(&mut self, now: BTime, auth: bool) {
        self.now = now;
        if self.listening.is_none() || self.state != ProtoState::Start {
            return;
        }
        if !auth {
            self.log(LogClass::Error, "Cannot open listening socket");
        }
        for c in [OUT, IN] {
            self.drop_conn(c);
        }
        self.disabled = true;
        self.out.push_back(Output::Disabled);
        let e = if auth {
            "Authentication failed"
        } else {
            "No listening socket"
        };
        self.store_error(None, LastError::Misc(e));
        self.down();
    }

    fn startup_done(&mut self) {
        self.trace(D_EVENTS, "Started");
        self.start_state = Start::Connect;
        if !self.passive() {
            self.active();
        }
        if let Some((s, local)) = self.postponed.take() {
            self.conns[IN] = Conn::new();
            self.conns[IN].sock = Some(s);
            self.conns[IN].local = Some(local);
            self.send_open(IN);
        }
    }

    /// `bgp_stop`。`cease` 为 `None` 时不发 NOTIFICATION。
    fn stop(&mut self, cease: Option<(u8, Vec<u8>)>) {
        self.set_state(ProtoState::Stop);
        for c in [OUT, IN] {
            match self.conns[c].st {
                St::Idle | St::Close => {}
                St::Connect | St::Active => self.enter_idle(c),
                _ => match &cease {
                    None => {
                        self.enter_close(c);
                        self.conns[c].want_close = true;
                        self.kick(c);
                    }
                    Some((sub, d)) => self.error(c, msg::Error::new(6, *sub, d)),
                },
            }
        }
        self.decide = true;
    }

    fn down(&mut self) {
        if let Some(l) = self.listening.take() {
            self.out.push_back(Output::Unlisten(l));
        }
        if self.bfd.take().is_some() {
            self.out.push_back(Output::Bfd(None));
        }
        if let Some((s, _)) = self.postponed.take() {
            self.out.push_back(Output::Close(s));
        }
        self.neigh = None;
        self.seen.clear();
        self.startup = None;
        self.gr_timer = None;
        self.peer = None;
        self.xctx = None;
        self.start_state = Start::Prepare;
        for i in 0..self.chans.len() {
            let old = std::mem::replace(&mut self.chans[i], Chan::new(self.p.tx_cap));
            // 会话没了,收到的路由也全清了,谈不上缺口;等着的人不用再等
            self.moot(i, old.intake, Resent::Closed);
        }
        self.trace(D_EVENTS, "Down");
        self.set_state(ProtoState::Down);
    }

    /// 停协议(`bgp_shutdown`)。停稳后会输出 `State(Down)`。
    pub fn shutdown(&mut self, now: BTime, why: Shutdown) {
        self.now = now;
        if matches!(self.state, ProtoState::Down | ProtoState::Stop) {
            return;
        }
        self.trace(D_EVENTS, "Shutdown requested");
        let gr = self.cf.gr_mode == GrMode::Able || self.cf.llgr() == GrMode::Able;
        let (sub, text) = match why {
            Shutdown::ConfigRemoved => (Some(3), None),
            Shutdown::ConfigRestart => (Some(6), None),
            Shutdown::AdminDown(m) => (Some(2), m),
            Shutdown::AdminRestart(m) => (Some(4), m),
            Shutdown::Graceful => (if gr { None } else { Some(2) }, None),
            Shutdown::InLimit { restart } | Shutdown::OutLimit { restart } => {
                let sub = match why {
                    Shutdown::InLimit { .. } => {
                        self.log(LogClass::Warn, "Route limit exceeded, shutting down");
                        1
                    }
                    _ if restart => 4,
                    _ => 2,
                };
                self.store_error(None, LastError::Auto);
                if restart {
                    self.update_startup_delay();
                } else {
                    self.startup_delay = 0;
                }
                self.stop(Some((sub, vec![])));
                self.finish();
                return;
            }
        };
        self.store_error(None, LastError::ManDown);
        self.startup_delay = 0;
        let data = text.map_or(vec![], |t| {
            // RFC 9003:一个字节长度加文字;在字符边界上截断
            let mut n = t.len().min(255);
            while !t.is_char_boundary(n) {
                n -= 1;
            }
            let mut d = vec![n as u8];
            d.extend_from_slice(&t.as_bytes()[..n]);
            d
        });
        self.stop(sub.map(|s| (s, data)));
        self.finish();
    }

    // ── 错误 ──────────────────────────────────────────────

    fn store_error(&mut self, c: Option<usize>, e: LastError) {
        // 已建立时不管次要连接上的错误;停的过程中保留最初的原因
        if self.state == ProtoState::Up && c.is_some() && c != self.est {
            return;
        }
        if self.state != ProtoState::Stop {
            self.last_error = e;
        }
    }

    fn update_startup_delay(&mut self) {
        let cf = self.cf.clone();
        if let Some(t) = self.last_proto_error {
            if self.now.0 - t.0 >= secs(cf.error_amnesia_time) {
                self.startup_delay = 0;
            }
        }
        self.last_proto_error = Some(self.now);
        if cf.disable_after_error {
            self.startup_delay = 0;
            self.disabled = true;
            self.out.push_back(Output::Disabled);
        } else if self.startup_delay == 0 {
            self.startup_delay = cf.error_delay_time_min;
        } else {
            self.startup_delay = self
                .startup_delay
                .saturating_mul(2)
                .min(cf.error_delay_time_max);
        }
    }

    fn log_error(&mut self, received: bool, code: u8, sub: u8, data: &[u8]) {
        if code == 6 && !received {
            return;
        }
        let (args, text) = msg::error_args(code, sub, data);
        if code == 6 && (sub == 2 || sub == 4) {
            self.message = text;
        }
        let what = if received { "Received" } else { "Error" };
        let dsc = msg::error_text(code, sub);
        self.log(LogClass::Remote, format_args!("{what}: {dsc}{args}"));
    }

    /// `bgp_error`:记日志、发 NOTIFICATION、关连接。
    fn error(&mut self, c: usize, e: msg::Error) {
        if matches!(self.conns[c].st, St::Close | St::Idle) {
            return;
        }
        self.log_error(false, e.code, e.sub, &e.data);
        self.store_error(Some(c), LastError::Tx(e.code, e.sub));
        self.trace(
            D_PACKETS,
            format_args!("Sending NOTIFICATION(code={}.{})", e.code, e.sub),
        );
        let mut n = vec![e.code, e.sub];
        if !e.log_only {
            n.extend_from_slice(&e.data);
        }
        self.enter_close(c);
        self.conns[c].notify = Some(n);
        self.kick(c);
        if e.code != 6 {
            self.update_startup_delay();
            self.stop(Some((0, vec![])));
        }
    }

    // ── 连接 ──────────────────────────────────────────────

    fn new_sock(&mut self) -> SockId {
        self.next_sock += 1;
        SockId(self.next_sock)
    }
    /// 会话还要不要这条连接。不要了的随后会有 [`Output::Close`],提前关掉也行。
    pub fn holds(&self, s: SockId) -> bool {
        self.postponed.is_some_and(|p| p.0 == s) || self.conn_of(s).is_some()
    }
    fn conn_of(&self, s: SockId) -> Option<usize> {
        [OUT, IN]
            .into_iter()
            .find(|c| self.conns[*c].sock == Some(s))
    }
    fn kick(&mut self, c: usize) {
        if let (Some(s), false) = (self.conns[c].sock, self.conns[c].kicked) {
            self.conns[c].kicked = true;
            self.out.push_back(Output::WantWrite(s));
        }
    }
    /// 关套接字、清掉连接的一切(`bgp_close_conn`)。
    fn drop_conn(&mut self, c: usize) {
        let old = std::mem::replace(&mut self.conns[c], Conn::new());
        if let Some(s) = old.sock {
            self.out.push_back(Output::Close(s));
        }
    }
    fn enter_idle(&mut self, c: usize) {
        let was = self.conns[c].st;
        self.drop_conn(c);
        self.tap_state(c, was);
        self.decide = true;
        if was == St::Established {
            self.leave_established();
        }
    }
    fn enter_close(&mut self, c: usize) {
        let hold = self.jitter(10);
        let k = &mut self.conns[c];
        let was = std::mem::replace(&mut k.st, St::Close);
        k.keepalive = None;
        k.hold = hold;
        k.rx = vec![];
        self.tap_state(c, was);
        if was == St::Established {
            self.leave_established();
        }
    }
    fn leave_established(&mut self) {
        self.trace(D_EVENTS, "BGP session closed");
        self.est = None;
        if self.state == ProtoState::Up {
            self.stop(Some((0, vec![])));
        }
    }

    /// 重新准备主动连接。状态留着原来的,旁听才知道是从哪个状态变过来的(`bgp_setup_conn`)。
    fn renew_out(&mut self) {
        let st = self.conns[OUT].st;
        self.conns[OUT] = Conn::new();
        self.conns[OUT].st = st;
    }
    fn active(&mut self) {
        let d = self.cf.connect_delay_time.max(1);
        self.trace(D_EVENTS, format_args!("Connect delayed by {d} seconds"));
        self.renew_out();
        self.enter(OUT, St::Active);
        self.conns[OUT].connect = self.jitter(d);
    }

    fn sock_opts(&self) -> SockOpts {
        let hops = self.cf.hops().max(1);
        if self.cf.ttl_security {
            SockOpts {
                ttl: 255,
                min_ttl: Some((256 - hops as u16) as u8),
            }
        } else {
            SockOpts {
                ttl: hops,
                min_ttl: None,
            }
        }
    }

    fn connect(&mut self) {
        let Some(remote) = self.remote_ip else { return };
        let local = self.local_ip;
        let iface = self.neigh.map(|n| n.iface);
        let r = self.remote_text();
        let l = local.map_or("::".into(), |a| {
            let n = iface.and_then(|i| neigh::by_index(&self.ifaces, i));
            with_iface(a, n.map(|i| i.name.as_str()))
        });
        self.trace(
            D_EVENTS,
            format_args!("Connecting to {r} from local address {l}"),
        );
        let s = self.new_sock();
        self.renew_out();
        self.conns[OUT].sock = Some(s);
        self.conns[OUT].local = local;
        self.enter(OUT, St::Connect);
        self.conns[OUT].connect = self.jitter(self.cf.connect_retry_time);
        self.out.push_back(Output::Connect(
            s,
            ConnectSpec {
                local,
                remote,
                port: self.cf.remote_port,
                iface,
                vrf: self.vrf_ix(),
                free_bind: self.cf.free_bind,
                md5: self.cf.password.clone(),
                sock: self.sock_opts(),
            },
        ));
    }

    fn connect_timeout(&mut self, c: usize) {
        if self.state == ProtoState::Start {
            let was = self.conns[c].st;
            self.drop_conn(c);
            self.conns[c].st = was;
            self.connect();
        } else {
            self.enter_idle(c);
        }
    }

    /// 主动连接成功。`local` 是套接字实际用的本地地址。
    pub fn connected(&mut self, now: BTime, s: SockId, local: IpAddr) {
        self.now = now;
        if self.conn_of(s) != Some(OUT) || self.conns[OUT].st != St::Connect {
            return;
        }
        self.trace(D_EVENTS, "Connected");
        self.conns[OUT].local = Some(local);
        self.local_ip = self.local_ip.or(Some(local));
        self.send_open(OUT);
        self.finish();
    }

    /// 连接断开或出错,包括主动连接失败。`errno` 为 0 是对端正常关闭。
    pub fn closed(&mut self, now: BTime, s: SockId, errno: i32) {
        self.now = now;
        if self.postponed.is_some_and(|p| p.0 == s) {
            self.postponed = None;
            self.out.push_back(Output::Close(s));
            return;
        }
        let Some(c) = self.conn_of(s) else { return };
        self.store_error(Some(c), LastError::Socket(errno));
        if errno != 0 {
            let e = strerror(errno);
            self.trace(D_EVENTS, format_args!("Connection lost ({e})"));
        } else {
            self.trace(D_EVENTS, "Connection closed");
        }
        if self.conns[c].st == St::Established && self.gr_ready {
            self.graceful_restart();
        }
        self.enter_idle(c);
        self.finish();
    }

    /// 这条进来的连接归不归本会话。多个会话都匹配时,`Some(false)`(指定了对端)
    /// 优先于 `Some(true)`(动态)。
    pub fn matches(&self, i: &Incoming) -> Option<bool> {
        let link = neigh::is_link_local(i.remote) || neigh::is_link_local(i.local);
        let ok = self.remote_ip.is_none_or(|a| a == i.remote)
            && (self.p.dynamic_ip.is_some()
                || self.cf.remote_range.is_none_or(|r| r.contains(i.remote)))
            && self.vrf_ix() == i.vrf
            && self.cf.local_port == i.local_port
            && (!link || self.cf_iface() == Some(Some(i.iface)))
            && self.cf.local_ip.is_none_or(|a| a == i.local);
        ok.then_some(self.remote_ip.is_none())
    }

    fn trace_incoming(&mut self, i: &Incoming, acc: bool) {
        let a = with_iface(
            i.remote,
            neigh::by_index(&self.ifaces, i.iface).map(|i| i.name.as_str()),
        );
        self.trace(
            D_EVENTS,
            format_args!(
                "Incoming connection from {a} (port {}) {}",
                i.remote_port,
                if acc { "accepted" } else { "rejected" }
            ),
        );
    }
    /// 连接是给这个会话的,但不能收(来自没有替它验过密钥的监听口):只写日志。
    pub fn turn_away(&mut self, now: BTime, i: &Incoming) {
        self.now = now;
        self.trace_incoming(i, false);
    }

    /// 会话刚建好。这时才轮到处理的进来的连接,是同时互连剩下的那条,不是对端重启了(官方分不出,会把刚建好的断掉):
    /// 对端的进程真没了的话,内核会先把老连接断掉。来不及断的(整台机器没打招呼就重启),由拒掉时顺手发的那条
    /// KEEPALIVE 探出来。
    fn just_up(&self) -> bool {
        self.now.0 - self.est_at.0 < SETTLE
    }

    /// 接受一条进来的连接(`bgp_incoming_connection`)。
    pub fn accept(&mut self, now: BTime, i: &Incoming) -> Accept {
        self.now = now;
        let running = matches!(self.state, ProtoState::Start | ProtoState::Up);
        // 刚建出来的动态子会话:先收着,等起好再用
        if self.p.dynamic_ip.is_some()
            && running
            && self.start_state < Start::Connect
            && self.postponed.is_none()
        {
            let s = self.new_sock();
            self.postponed = Some((s, i.local));
            return Accept::Yes(s, self.sock_opts());
        }
        let mut acc =
            running && self.start_state >= Start::Connect && self.conns[IN].sock.is_none();
        if let (Some(e), true, true) = (self.est, self.gr_ready, self.just_up()) {
            acc = false;
            // 万一对端真是没打招呼就重启了:在老连接上发一条,对端的内核会回 RST,马上就知道,不用等保持时间
            self.conns[e].want_keepalive = true;
            self.kick(e);
        } else if let (Some(e), true) = (self.est, self.gr_ready) {
            // 对端重启后先连上来了,老连接还没断
            self.store_error(None, LastError::Misc("Graceful restart"));
            self.graceful_restart();
            self.enter_idle(e);
            acc = true;
            if self.conns[IN].st > St::Active {
                self.drop_conn(IN);
            }
        }
        self.trace_incoming(i, acc);
        let r = if !acc {
            Accept::No
        } else if self.remote_ip.is_none() {
            Accept::Spawn(self.sock_opts())
        } else {
            let s = self.new_sock();
            self.local_ip = self.local_ip.or(Some(i.local));
            self.conns[IN] = Conn::new();
            self.conns[IN].sock = Some(s);
            self.conns[IN].local = Some(i.local);
            self.send_open(IN);
            Accept::Yes(s, self.sock_opts())
        };
        self.finish();
        r
    }

    fn send_open(&mut self, c: usize) {
        let caps = Caps::local(&self.cf, self.public_as, &self.p.hostname, self.gr_recovery);
        let hold = self.jitter(self.cf.initial_hold_time);
        let k = &mut self.conns[c];
        k.connect = None;
        k.local_caps = caps;
        k.want_open = true;
        k.hold = hold;
        self.enter(c, St::OpenSent);
        self.kick(c);
    }

    fn hold_timeout(&mut self, c: usize, rx_pending: bool) {
        let st = self.conns[c].st;
        if st == St::Close {
            self.trace(D_EVENTS, "Connection stalled");
            self.enter_idle(c);
        } else if rx_pending {
            self.conns[c].hold = self.jitter(10);
        } else if st == St::Established && self.llgr_ready {
            self.trace(D_EVENTS, "Hold timer expired");
            self.graceful_restart();
            self.enter_idle(c);
        } else {
            self.error(c, msg::Error::new(4, 0, &[]));
        }
    }

    fn send_hold_timeout(&mut self, c: usize) {
        if matches!(self.conns[c].st, St::Close | St::Idle) {
            return;
        }
        self.log_error(false, 8, 0, &[]);
        self.store_error(Some(c), LastError::Tx(8, 0));
        self.enter_idle(c);
        self.update_startup_delay();
        self.stop(Some((0, vec![])));
    }

    // ── BFD ───────────────────────────────────────────────

    fn update_bfd(&mut self) {
        let want = match (self.cf.bfd, self.remote_ip) {
            (Some(mode), Some(remote)) => Some(BfdSpec {
                remote,
                local: self.local_ip,
                iface: self.neigh.map(|n| n.iface).filter(|_| self.cf.hops() == 0),
                vrf: self.vrf_ix(),
                mode,
            }),
            _ => None,
        };
        if want != self.bfd {
            self.bfd = want.clone();
            self.out.push_back(Output::Bfd(want));
        }
    }

    /// BFD 会话断开(从 up 变成 down 时调一次)。
    pub fn bfd_down(&mut self, now: BTime) {
        self.now = now;
        let Some(mode) = self.bfd.as_ref().map(|b| b.mode) else {
            return;
        };
        if !matches!(self.state, ProtoState::Start | ProtoState::Up) {
            return;
        }
        self.trace(D_EVENTS, "BFD session down");
        self.store_error(None, LastError::Misc("BFD session down"));
        if mode == BfdMode::Graceful {
            if self.est.is_some() && self.gr_ready {
                self.graceful_restart();
            }
            for c in [IN, OUT] {
                if self.conns[c].st > St::Idle {
                    self.enter_idle(c);
                }
            }
        } else {
            if self.state == ProtoState::Up {
                self.update_startup_delay();
            }
            self.stop(Some((0, vec![])));
        }
        self.finish();
    }

    // ── 平滑重启 ──────────────────────────────────────────

    /// 发现对端平滑重启(`bgp_handle_graceful_restart`)。调用方随后把连接关掉。
    fn graceful_restart(&mut self) {
        let Some(e) = self.est else { return };
        let pending = self.chans.iter().any(|c| c.gr != Gr::None);
        self.trace(
            D_EVENTS,
            format_args!(
                "Neighbor graceful restart detected{}",
                if pending { " - already pending" } else { "" }
            ),
        );
        let t = (self.conns[e].remote_caps.gr_time as u32)
            .clamp(self.cf.min_gr_time, self.cf.max_gr_time);
        for (i, c) in self.chans.iter_mut().enumerate() {
            if !c.active {
                continue;
            }
            use ChannelOp::*;
            let ops: &[ChannelOp] = match (c.gr_ready, c.gr) {
                (false, _) => &[RefreshBegin, RefreshEnd],
                (true, Gr::None) => &[RefreshBegin],
                (true, Gr::Active) => &[RefreshEnd, RefreshBegin],
                (true, Gr::Llgr) => &[RefreshBegin, ModifyStale],
            };
            if c.gr_ready && c.gr == Gr::None {
                c.gr = Gr::Active;
            }
            self.out.extend(ops.iter().map(|o| Output::Channel(i, *o)));
            c.reset_tx();
            c.feed = Feed::None;
        }
        self.set_state(ProtoState::Start);
        self.gr_timer = self.after(t);
    }

    fn gr_done(&mut self, i: usize) {
        if self.chans[i].gr == Gr::None {
            return;
        }
        self.chans[i].gr = Gr::None;
        self.chans[i].stale = None;
        if self.chans.iter().all(|c| c.gr == Gr::None) {
            self.trace(D_EVENTS, "Neighbor graceful restart done");
        }
        self.out
            .push_back(Output::Channel(i, ChannelOp::RefreshEnd));
    }

    fn gr_timeout(&mut self) {
        self.trace(D_EVENTS, "Neighbor graceful restart timeout");
        if !self.llgr_ready {
            self.stop(Some((0, vec![])));
            return;
        }
        for i in 0..self.chans.len() {
            if self.chans[i].gr != Gr::Active {
                continue;
            }
            if self.chans[i].stale_time == 0 {
                self.gr_done(i);
            } else {
                self.chans[i].gr = Gr::Llgr;
                self.chans[i].stale = self.after(self.chans[i].stale_time);
                self.out
                    .push_back(Output::Channel(i, ChannelOp::ModifyStale));
            }
        }
    }

    // ── 建立 ──────────────────────────────────────────────

    /// 两边同时互连时留哪一条:路由器号大的一方发起的(RFC 4271 6.8)。
    fn preferred(&self, peer: u32) -> usize {
        let my = self.p.router_id.0;
        match my < peer || (my == peer && self.public_as < self.remote_as) {
            true => IN,
            false => OUT,
        }
    }

    /// 双方的 OPEN 和对端的 KEEPALIVE 都到了,可以建立。
    ///
    /// 但该留的是另一条、而那条还在等对端的 OPEN 时,先等一等:对端的 OPEN 一到,对端就会放弃这条。抢先建了的话,
    /// 我们放弃那条、对端放弃这条,两条都没了,还要再等一轮重连,对端按平滑重启留着的路由也跟着撤掉。
    /// 等到以下任何一样就建立:那条关了;对端在这条上又发了别的,说明它已经建好;到了 [`YIELD`]。
    fn confirmed(&mut self, c: usize) {
        let k = &self.conns[c];
        let other = OUT + IN - c;
        let waits = k.held.is_none()
            && self.conns[other].st == St::OpenSent
            && (k.mute.is_some() || self.preferred(self.remote_id) == other);
        if waits {
            self.trace(D_EVENTS, "Waiting for the other connection");
            self.conns[c].held = Some(BTime(self.now.0 + YIELD));
        } else {
            self.establish(c);
        }
    }

    /// `bgp_conn_enter_established_state`
    fn establish(&mut self, c: usize) {
        self.conns[c].held = None;
        if self.conns[c].mute.take().is_some() {
            self.conns[c].want_keepalive = true;
        }
        self.est_at = self.now;
        self.trace(D_EVENTS, "BGP session established");
        self.stats.established += 1;
        let cf = self.cf.clone();
        let local = self.conns[c].local_caps.clone();
        let peer = self.conns[c].remote_caps.clone();
        if self.remote_as == 0 {
            self.remote_as = self.conns[c].received_as;
        }
        if self.link_addr.is_none() {
            self.link_addr = self.neigh.and_then(|n| self.iface_ll(n.iface));
        }
        self.est = Some(c);
        self.last_error = LastError::None;
        self.route_refresh = peer.route_refresh;
        self.enhanced_refresh = local.enhanced_refresh && peer.enhanced_refresh;
        self.gr_ready = false;
        self.llgr_ready = false;
        let peer_gr_ready = peer.gr_aware && peer.gr_flags & GRF_RESTART == 0;
        self.gr_timer = None;

        let mut infos = vec![];
        for (i, cc) in cf.channels.iter().enumerate() {
            let loc = local.af(cc.af);
            let rem = peer.af(cc.af);
            let active = loc.ready && rem.ready;
            let gr = active && local.gr_aware && rem.gr_able;
            let llgr = active && local.llgr_aware && rem.llgr_able;
            self.gr_ready |= gr || llgr;
            self.llgr_ready |= llgr;
            if self.gr_recovery && (!active || !peer_gr_ready) {
                self.out.push_back(Output::GrUnlock(i));
            }
            let failed = match self.chans[i].gr {
                Gr::None => false,
                Gr::Active => !(active && rem.gr_able && rem.gr_af_flags & GRF_FORWARDING != 0),
                Gr::Llgr => !(active && rem.llgr_able && rem.gr_af_flags & GRF_FORWARDING != 0),
            };
            if failed {
                self.gr_done(i);
            }
            let ch = &mut self.chans[i];
            ch.active = active;
            ch.feed = Feed::None;
            ch.load = if peer.gr_aware {
                Feed::Loading
            } else {
                Feed::None
            };
            ch.gr_ready = gr || llgr;
            ch.stale_time = if local.llgr_aware {
                let (lo, hi) = (
                    cc.min_llgr_time.unwrap_or(0),
                    cc.max_llgr_time.unwrap_or(u32::MAX),
                );
                rem.llgr_time.clamp(lo, hi.max(lo))
            } else {
                0
            };
            ch.ext_next_hop = cc.ext_next_hop && (!cc.af.is_ipv4() || rem.ext_next_hop);
            ch.add_path_rx = loc.add_path & ADD_PATH_RX != 0 && rem.add_path & ADD_PATH_TX != 0;
            ch.add_path_tx = loc.add_path & ADD_PATH_TX != 0 && rem.add_path & ADD_PATH_RX != 0;
            ch.reset_tx();
            // 新会话本来就发全量,缺口不用再补
            let was = std::mem::replace(&mut ch.intake, Intake::Full);
            ch.recover = None;
            self.moot(i, was, Resent::Closed);
            let ch = &self.chans[i];
            infos.push(ChannelInfo {
                active,
                reloadable: self.route_refresh || cc.import_table,
                export_mode: if ch.add_path_tx {
                    ExportMode::Any
                } else if cc.secondary {
                    ExportMode::Accepted
                } else {
                    ExportMode::Optimal
                },
                gr_wait: self.gr_recovery && loc.gr_able && peer_gr_ready,
            });
            if active {
                self.channel_next_hop(i, cc);
            }
        }

        let internal = cf.is_internal();
        let (Some(remote_ip), iface) = (self.remote_ip, self.neigh.map(|n| n.iface)) else {
            return;
        };
        let info = Arc::new(BgpPeer {
            proto: self.p.proto,
            remote_ip,
            iface: iface.unwrap_or(IfIndex(0)),
            vrf: self.p.vrf,
            local_as: cf.local_as,
            remote_as: self.remote_as,
            confederation: cf.confederation,
            remote_id: RouterId(self.remote_id),
            rr_cluster_id: self.rr_cluster_id,
            is_internal: internal,
            is_interior: cf.is_interior(),
            rr_client: cf.rr_client,
            rs_client: cf.rs_client,
            default_local_pref: cf.default_local_pref,
            default_med: cf.default_med,
            compare_path_lengths: cf.compare_path_lengths,
            med_metric: cf.med_metric,
            igp_metric: cf.igp_metric,
            prefer_older: cf.prefer_older,
            deterministic_med: cf.deterministic_med,
        });
        self.peer = Some(PeerRef(info.clone()));
        self.seen.clear();
        self.xctx = Some(ExportCtx {
            proto: self.p.proto,
            is_interior: cf.is_interior(),
            public_as: self.public_as,
            rr_cluster_id: self.rr_cluster_id,
            remote_ip,
            iface,
            vrf: self.vrf_ifaces(),
            as4: self.conns[c].as4,
            peer_llgr_aware: peer.llgr_aware,
        });
        self.enter(c, St::Established);
        self.out.push_back(Output::Established(info, infos));
        self.set_state(ProtoState::Up);
    }

    /// 定出"自己当下一跳"时用的地址(`bgp_channel_start`)。
    fn channel_next_hop(&mut self, i: usize, cc: &BgpChannelConfig) {
        let v4 = cc.af.is_ipv4();
        let ext = self.chans[i].ext_next_hop;
        let src = self.local_ip;
        let mut a = cc
            .next_hop_addr
            .or(src.filter(|s| s.is_ipv4() == v4 || ext));
        if a.is_none() {
            let ix = match self.neigh {
                Some(n) => Some(n.iface),
                None => src
                    .and_then(|s| neigh::find(&self.ifaces, self.p.vrf, s, None))
                    .map(|n| n.iface),
            };
            a = ix
                .and_then(|i| neigh::by_index(&self.ifaces, i))
                .and_then(|i| if v4 { i.addr4() } else { i.addr6() })
                .map(|a| a.ip);
        }
        // flowspec 不带下一跳,这里算出来的只用来显示
        self.chans[i].has_next_hop = a.is_some() || cc.af.is_flow();
        self.chans[i].memo = None;
        self.chans[i].group = None;
        let Some(mut addr) = a else {
            self.log(LogClass::Warn, "Missing next hop address");
            self.chans[i].next_hop = Nh {
                addr: ZERO6,
                ll: None,
            };
            return;
        };
        let mut ll = None;
        if addr.is_ipv6() && self.neigh.is_some() {
            ll = self.link_addr;
            if ll.is_none() {
                self.log(LogClass::Warn, "Missing link-local address");
            }
        }
        if neigh::is_link_local(addr) {
            addr = ZERO6;
        }
        self.chans[i].next_hop = Nh { addr, ll };
    }

    // ── 收 ────────────────────────────────────────────────

    /// 收到数据。处理完所有完整的报文,不足一条的留着等下次。
    pub fn recv(&mut self, now: BTime, s: SockId, mut data: &[u8]) {
        self.now = now;
        let Some(c) = self.conn_of(s) else { return };
        if let Some(l) = &mut self.conns[c].limit {
            l.tokens -= data.len() as i64;
        }
        while self.conn_of(s) == Some(c)
            && matches!(
                self.conns[c].st,
                St::OpenSent | St::OpenConfirm | St::Established
            )
        {
            if self.conns[c].rx.is_empty() {
                // 常见情形:直接在来的数据上解析,不复制
                let len = match self.frame(data, c) {
                    Ok(Some(len)) if len <= data.len() => len,
                    Ok(_) => {
                        self.conns[c].rx.extend_from_slice(data);
                        break;
                    }
                    Err(e) => {
                        self.error(c, e);
                        break;
                    }
                };
                let (m, rest) = data.split_at(len);
                data = rest;
                self.packet(c, m);
            } else {
                let need = match self.frame(&self.conns[c].rx, c) {
                    Ok(n) => n.unwrap_or(msg::HEADER_LEN),
                    Err(e) => {
                        self.error(c, e);
                        break;
                    }
                };
                let buf = &mut self.conns[c].rx;
                if buf.len() < need {
                    let (a, rest) = data.split_at((need - buf.len()).min(data.len()));
                    buf.extend_from_slice(a);
                    data = rest;
                    if buf.len() < need {
                        break;
                    }
                    if need == msg::HEADER_LEN {
                        // 刚凑齐报文头,回去看真正的长度
                        if self
                            .frame(&self.conns[c].rx, c)
                            .is_ok_and(|n| n != Some(need))
                        {
                            continue;
                        }
                    }
                }
                let m = std::mem::take(&mut self.conns[c].rx);
                if m.len() < msg::HEADER_LEN {
                    break;
                }
                match self.frame(&m, c) {
                    Ok(_) => self.packet(c, &m),
                    Err(e) => self.error(c, e),
                }
            }
        }
        self.finish();
    }

    /// 看报文头:返回整条报文的长度,头不全返回 `None`。长度在这里校验,之后才缓存。
    fn frame(&self, d: &[u8], c: usize) -> Result<Option<usize>, msg::Error> {
        let Some(h) = d.first_chunk::<{ msg::HEADER_LEN }>() else {
            return Ok(None);
        };
        if h[..16] != [0xff; 16] {
            return Err(msg::Error::new(1, 1, &[]));
        }
        let len = u16::from_be_bytes([h[16], h[17]]) as usize;
        if !(msg::HEADER_LEN..=self.conns[c].max_len()).contains(&len) {
            return Err(msg::Error::new(1, 2, &h[16..18]));
        }
        Ok(Some(len))
    }

    fn packet(&mut self, c: usize, m: &[u8]) {
        self.stats.rx_messages += 1;
        self.stats.rx_bytes += m.len() as u64;
        if self.p.tap & tap::MESSAGES != 0 {
            self.tap_message(c, m);
        }
        let b = &m[msg::HEADER_LEN..];
        let hdr_len = &m[16..18];
        let bad_len = || msg::Error::new(1, 2, hdr_len);
        let st = self.conns[c].st;
        match m[18] {
            msg::OPEN => {
                let r = if st != St::OpenSent {
                    Err(msg::Error::new(5, st.fsm_sub(), &[]))
                } else {
                    self.rx_open(c, b)
                };
                if let Err(e) = r {
                    self.error(c, e);
                }
            }
            msg::UPDATE => self.rx_update(c, b, bad_len()),
            msg::NOTIFICATION if b.len() < 2 => self.error(c, bad_len()),
            msg::NOTIFICATION => self.rx_notification(c, b),
            msg::KEEPALIVE => {
                self.trace(D_PACKETS, "Got KEEPALIVE");
                self.conns[c].hold = self.jitter(self.conns[c].hold_time);
                match st {
                    St::OpenConfirm => self.confirmed(c),
                    St::Established => {}
                    _ => self.error(c, msg::Error::new(5, st.fsm_sub(), &[])),
                }
            }
            msg::ROUTE_REFRESH => {
                if self.conns[c].held.is_some() {
                    self.establish(c);
                }
                self.rx_refresh(c, m, bad_len())
            }
            t => self.error(c, msg::Error::new(1, 3, &[t])),
        }
    }

    fn rx_open(&mut self, c: usize, b: &[u8]) -> Result<(), msg::Error> {
        let cf = self.cf.clone();
        if let Some(&[4, a0, a1, h0, h1, i0, i1, i2, i3]) = b.first_chunk::<9>() {
            let (a, h) = (u16::from_be_bytes([a0, a1]), u16::from_be_bytes([h0, h1]));
            self.trace(
                D_PACKETS,
                format_args!("Got OPEN(as={a},hold={h},id={i0}.{i1}.{i2}.{i3})"),
            );
        }
        let mut warn = vec![];
        let r = msg::read_open(b, cf.capabilities, &mut warn);
        for w in warn {
            self.log(LogClass::Warn, w);
        }
        let o = r?;
        let hold_err = msg::Error::new(2, 6, &o.hold.to_be_bytes());
        let hold = o.hold as u32;
        if (1..3).contains(&hold) {
            return Err(hold_err);
        }
        // 按比例缩放:配置的保持时间被对端压低时,其余时间跟着缩
        let hold_time = hold.min(cf.hold_time);
        let scale = |t: u32| (t as u64 * hold_time as u64 / cf.hold_time.max(1) as u64) as u32;
        let mut keepalive_time = match cf.keepalive_time {
            0 => hold_time / 3,
            k => scale(k),
        };
        let send_hold_time = cf.send_hold_time.map_or(2 * hold_time, scale);
        if hold_time > 0 && keepalive_time == 0 {
            keepalive_time = 1;
        }
        if hold_time < cf.min_hold_time || keepalive_time < cf.min_keepalive_time {
            return Err(hold_err);
        }
        let internal = cf.is_internal();
        if o.id == 0 || (internal && o.id == self.p.router_id.0) {
            let mut e = msg::Error::new(2, 3, &o.id.to_be_bytes());
            e.log_only = true;
            return Err(e);
        }
        if cf.capabilities && !self.caps_ok(&cf, &self.conns[c].local_caps, &o.caps) {
            return Err(msg::Error::new(2, 7, &[]));
        }
        let asn = o.caps.as4.unwrap_or(o.asn as u32);
        if o.caps.as4.is_some_and(|a| a != o.asn as u32) && o.asn as u32 != crate::aspath::AS_TRANS
        {
            self.log(LogClass::Warn, "Peer advertised inconsistent AS numbers");
        }
        let bad_as = match self.remote_as {
            0 => asn == cf.local_as,
            r => asn != r,
        };
        if bad_as {
            return Err(if o.caps.as4.is_some() {
                msg::Error::new(2, 2, &asn.to_be_bytes())
            } else {
                msg::Error::new(2, 2, &o.asn.to_be_bytes())
            });
        }
        use Role::*;
        let role_err = |r: Option<u8>| {
            let mut e = msg::Error::new(2, 11, &[r.unwrap_or(255)]);
            e.log_only = true;
            e
        };
        if let (Some(l), Some(r)) = (cf.local_role, o.caps.role) {
            let want = match l {
                Peer => Peer,
                Customer => Provider,
                Provider => Customer,
                RsClient => RsServer,
                RsServer => RsClient,
            };
            if r != want as u8 {
                return Err(role_err(Some(r)));
            }
        }
        if cf.require_roles && o.caps.role.is_none() {
            return Err(role_err(None));
        }

        // 连接冲突(RFC 4271 6.8、RFC 6286)
        let other = OUT + IN - c;
        match self.conns[other].st {
            St::Connect | St::Active => self.enter_idle(other),
            St::Idle | St::OpenSent | St::Close => {}
            st => {
                if st == St::OpenConfirm && self.preferred(o.id) == c {
                    self.trace(
                        D_EVENTS,
                        "Connection collision, giving up the other connection",
                    );
                    self.error(other, msg::Error::new(6, 7, &[]));
                } else {
                    self.trace(D_EVENTS, "Connection collision, giving up this connection");
                    return Err(msg::Error::new(6, 7, &[]));
                }
            }
        }

        let hold = self.jitter(hold_time);
        let send_hold = self.jitter(send_hold_time);
        // 我们连过去的那条,对端可能还没从队列里取。这时在它那条上发 KEEPALIVE,它就建好了,再取出我们那条会
        // 当成我们重启(官方这么判),把刚建好的断掉。等对端在我们那条上发了 OPEN,就知道它取过了
        let mute = c == IN && self.conns[OUT].st == St::OpenSent;
        let until = mute.then_some(BTime(self.now.0 + YIELD));
        let k = &mut self.conns[c];
        k.received_as = asn;
        k.hold_time = hold_time;
        k.keepalive_time = keepalive_time;
        k.send_hold_time = send_hold_time;
        k.as4 = k.local_caps.as4.is_some() && o.caps.as4.is_some();
        k.ext_messages = k.local_caps.ext_messages && o.caps.ext_messages;
        k.remote_caps = o.caps;
        k.want_keepalive = !mute;
        k.mute = until;
        k.hold = hold;
        k.send_hold = send_hold;
        self.enter(c, St::OpenConfirm);
        self.remote_id = o.id;
        self.kick(c);
        Ok(())
    }

    /// `bgp_check_capabilities`
    fn caps_ok(&self, cf: &BgpConfig, local: &Caps, remote: &Caps) -> bool {
        if (cf.require_refresh && !remote.route_refresh)
            || (cf.require_enhanced_refresh && !remote.enhanced_refresh)
            || (cf.require_as4 && remote.as4.is_none())
            || (cf.require_extended_messages && !remote.ext_messages)
            || (cf.require_hostname && remote.hostname.is_none())
            || (cf.require_gr && !remote.gr_aware)
            || (cf.require_llgr && !remote.llgr_aware)
        {
            return false;
        }
        let mut count = 0;
        for cc in &cf.channels {
            let (l, r) = (local.af(cc.af), remote.af(cc.af));
            if !(l.ready && r.ready) {
                if cc.mandatory {
                    return false;
                }
                continue;
            }
            let half = |a: u8, b: u8| l.add_path & a != 0 && r.add_path & b == 0;
            if (cc.require_ext_next_hop && !r.ext_next_hop)
                || (cc.require_add_path
                    && (half(ADD_PATH_RX, ADD_PATH_TX) || half(ADD_PATH_TX, ADD_PATH_RX)))
            {
                return false;
            }
            count += 1;
        }
        count > 0
    }

    fn rx_notification(&mut self, c: usize, b: &[u8]) {
        let (code, sub) = (b[0], b[1]);
        self.log_error(true, code, sub, &b[2..]);
        self.store_error(Some(c), LastError::Rx(code, sub));
        self.enter_close(c);
        self.conns[c].want_close = true;
        self.kick(c);
        if code != 6 {
            self.update_startup_delay();
            self.stop(Some((0, vec![])));
        } else {
            let bit = 1u32 << if sub <= 8 { sub } else { 0 };
            if self.cf.disable_after_cease & bit != 0 {
                self.log(LogClass::Info, "Disabled after Cease notification");
                self.startup_delay = 0;
                self.disabled = true;
                self.out.push_back(Output::Disabled);
            }
        }
    }

    fn channel(&self, af: crate::af::Af) -> Option<usize> {
        let i = self.cf.channels.iter().position(|c| c.af == af)?;
        self.chans[i].active.then_some(i)
    }

    fn rx_refresh(&mut self, c: usize, m: &[u8], bad_len: msg::Error) {
        let b = &m[msg::HEADER_LEN..];
        let st = self.conns[c].st;
        if st != St::Established {
            return self.error(c, msg::Error::new(5, st.fsm_sub(), &[]));
        }
        if !self.conns[c].local_caps.route_refresh {
            return self.error(c, msg::Error::new(1, 3, &m[18..19]));
        }
        let &[a0, a1, sub, safi] = b else {
            return self.error(
                c,
                if b.len() < 4 {
                    bad_len
                } else {
                    msg::Error::new(7, 1, &m[..m.len().min(2048)])
                },
            );
        };
        let af = crate::af::Af::new(u16::from_be_bytes([a0, a1]), safi);
        let Some(i) = self.channel(af) else {
            return self.report(
                LogClass::Warn,
                format_args!(
                    "Got ROUTE-REFRESH subtype {sub} for AF {}.{safi}, ignoring",
                    af.afi()
                ),
            );
        };
        match if self.enhanced_refresh {
            sub
        } else {
            msg::RR_REQUEST
        } {
            msg::RR_REQUEST => {
                self.trace(D_PACKETS, "Got ROUTE-REFRESH");
                self.ask_feed(i);
            }
            msg::RR_BEGIN => {
                self.trace(D_PACKETS, "Got BEGIN-OF-RR");
                if self.chans[i].load == Feed::Loading {
                    return self.report(
                        LogClass::Warn,
                        "BEGIN-OF-RR received before END-OF-RIB, ignoring",
                    );
                }
                self.chans[i].load = Feed::Refreshing;
                self.out
                    .push_back(Output::Channel(i, ChannelOp::RefreshBegin));
            }
            msg::RR_END => {
                self.trace(D_PACKETS, "Got END-OF-RR");
                if self.chans[i].load != Feed::Refreshing {
                    return self.report(
                        LogClass::Warn,
                        "END-OF-RR received without prior BEGIN-OF-RR, ignoring",
                    );
                }
                self.chans[i].load = Feed::None;
                self.out
                    .push_back(Output::Channel(i, ChannelOp::RefreshEnd));
                match self.chans[i].intake {
                    Intake::Recovering => self.recovered(i, Resent::Done),
                    Intake::Resending if self.chans[i].marked => self.recovered(i, Resent::Done),
                    _ => {}
                }
            }
            s => self.report(
                LogClass::Warn,
                format_args!("Got ROUTE-REFRESH message with unknown subtype {s}, ignoring"),
            ),
        }
    }

    fn rx_update(&mut self, c: usize, b: &[u8], bad_len: msg::Error) {
        self.trace_update(true);
        self.stats.rx_updates += 1;
        // 有的实现不发第一条 KEEPALIVE 就发 UPDATE
        if self.conns[c].st == St::OpenConfirm {
            self.establish(c);
        }
        let st = self.conns[c].st;
        if st != St::Established {
            return self.error(c, msg::Error::new(5, st.fsm_sub(), &[]));
        }
        self.conns[c].hold = self.jitter(self.conns[c].hold_time);
        if b.len() < 4 {
            return self.error(c, bad_len);
        }
        if let Err(sub) = self.update_body(c, b) {
            self.error(c, msg::Error::new(3, sub, &[]));
        }
    }

    fn update_body(&mut self, c: usize, b: &[u8]) -> Result<(), u8> {
        let split = self.seen.split(b);
        if let Some(x) = &split {
            if let Some((af, a)) = self.seen.get() {
                if cfg!(debug_assertions) {
                    self.check_seen(c, b, af, &a);
                }
                if !x.unreach.is_empty() {
                    self.nlri(crate::af::Af::IPV4, x.unreach, None, false, false)?;
                }
                return self.nlri(af, x.nlri, Some(a), false, true);
            }
        }
        let (u, quiet) = self.decode(c, b);
        let u = u?;
        let keep = split.is_some() && quiet && !u.aigp_seen;
        self.updated(&u, keep)
    }

    /// 解析报文体并把日志报出去;第二个返回值为真表示什么都没报。
    fn decode<'a>(&mut self, c: usize, b: &'a [u8]) -> (Result<update::Update<'a>, u8>, bool) {
        let cf = self.cf.clone();
        let ctx = Ctx {
            as4: self.conns[c].as4,
            local_as: cf.local_as,
            public_as: self.public_as,
            remote_as: self.remote_as,
            local_id: self.p.router_id.0,
            rr_cluster_id: self.rr_cluster_id,
        };
        let mut log = vec![];
        let r = update::decode(&ctx, &cf, b, &mut log, &mut self.scratch);
        let quiet = log.is_empty();
        for l in log {
            self.report(LogClass::Remote, l);
        }
        (r, quiet)
    }

    /// 只在调试版里用:沿用的结果必须和重新解析的一样,否则就是哪里变了却没清空。
    fn check_seen(&mut self, c: usize, b: &[u8], af: crate::af::Af, old: &RouteAttrs) {
        let u = self.decode(c, b).0.expect("解析过的又出错");
        let (to, nh) = match u.mp_reach {
            Some((to, nh, _)) => (to, nh),
            None => (crate::af::Af::IPV4, u.ip_next_hop),
        };
        assert_eq!(to, af);
        let ext = u.attrs.expect("解析过的又没有属性");
        let i = self.channel(af).expect("通道没了");
        let new = self.route_attrs(i, &ext, nh, u.aigp_seen);
        assert_eq!(new.ok().flatten().as_ref(), Some(old));
    }

    fn updated(&mut self, u: &update::Update<'_>, keep: bool) -> Result<(), u8> {
        if let Some(af) = u.eor {
            self.trace(D_PACKETS, "Got END-OF-RIB");
            match self.channel(af) {
                Some(i) => self.end_of_rib(i),
                None => self.bad_af(af),
            }
            return Ok(());
        }
        use crate::af::Af;
        if !u.ip_unreach.is_empty() {
            self.nlri(Af::IPV4, u.ip_unreach, None, false, false)?;
        }
        if let Some((af, d)) = u.mp_unreach.filter(|x| !x.1.is_empty()) {
            self.nlri(af, d, None, false, false)?;
        }
        let mut werr = u.err_withdraw;
        if !u.ip_reach.is_empty() {
            let a = u.attrs.as_ref().map(|a| (a, u.ip_next_hop, u.aigp_seen));
            self.reach(Af::IPV4, u.ip_reach, a, &mut werr, keep)?;
        }
        if let Some((af, nh, d)) = u.mp_reach.filter(|x| !x.2.is_empty()) {
            let a = u.attrs.as_ref().map(|a| (a, nh, u.aigp_seen));
            self.reach(af, d, a, &mut werr, keep)?;
        }
        Ok(())
    }

    fn bad_af(&mut self, af: crate::af::Af) {
        self.report(
            LogClass::Remote,
            format_args!("Unexpected AF <{}/{}> in UPDATE", af.afi(), af.safi()),
        );
    }

    fn end_of_rib(&mut self, i: usize) {
        if self.chans[i].load == Feed::Loading {
            self.chans[i].load = Feed::None;
        }
        if self.gr_recovery {
            self.out.push_back(Output::GrUnlock(i));
        }
        self.gr_done(i);
    }

    fn reach(
        &mut self,
        af: crate::af::Af,
        d: &[u8],
        attrs: Option<(&ExtAttrs, &[u8], bool)>,
        werr: &mut bool,
        keep: bool,
    ) -> Result<(), u8> {
        let Some(i) = self.channel(af) else {
            self.bad_af(af);
            return Ok(());
        };
        let mut a = None;
        if let Some((ext, nh, aigp)) = attrs {
            a = self.route_attrs(i, ext, nh, aigp)?.map(Arc::new);
            *werr |= a.is_none();
            if let (true, Some(a)) = (keep, &a) {
                self.seen.put(af, a.clone());
            }
        }
        self.nlri(af, d, a, *werr, true)
    }

    /// 组成交给路由表的属性(`decode_next_hop` 与 `bgp_finish_attrs`)。
    /// `Err` 断会话;`Ok(None)` 转撤销,原因已经记日志。
    /// 下一跳有问题也照样往下查,这样日志和 BIRD 一条不差。
    fn route_attrs(
        &mut self,
        i: usize,
        ext: &ExtAttrs,
        nh: &[u8],
        aigp_seen: bool,
    ) -> Result<Option<RouteAttrs>, u8> {
        let cf = self.cf.clone();
        let cc = &cf.channels[i];
        let flow = cc.af.is_flow();
        let nh = match flow {
            true => None,
            false => Some(labeled::decode_next_hop(cc.af, nh).ok_or(9u8)?),
        };
        let mut ok = true;
        let mut bad = |me: &mut Self, s: String| {
            me.report(LogClass::Remote, s);
            ok = false;
        };
        let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::None, cc.preference);
        a.from = self.remote_ip;
        a.bgp = self.peer.clone();
        a.ext = ext.clone();
        if let Some(nh) = nh {
            if let Err(e) = self.resolve_next_hop(i, cc, nh, &mut a) {
                bad(self, format!("Invalid NEXT_HOP attribute - {e}"));
            }
            if a.ext.find(attr::NEXT_HOP).map(|e| e.value) != Some(nh.into()) {
                a.ext.put_bgp(attr::NEXT_HOP, nh.into());
            }
        } else {
            a.ext.unset(attr::code(attr::NEXT_HOP));
        }
        if aigp_seen && cc.aigp != Some(true) {
            self.report(
                LogClass::Remote,
                "Discarding AIGP attribute received on non-AIGP session",
            );
            a.ext.unset(attr::code(attr::AIGP));
        }
        if let (true, Some(role)) = (cc.af.role_applicable(), cf.local_role) {
            match (role, a.ext.u32(attr::OTC)) {
                (Role::Provider | Role::RsServer, Some(_)) => bad(
                    self,
                    "Route leak detected - OTC attribute from downstream".into(),
                ),
                (Role::Peer, Some(v)) if v != cf.remote_as => bad(
                    self,
                    format!("Route leak detected - OTC attribute with mismatched ASN ({v})"),
                ),
                (Role::Customer | Role::Peer | Role::RsClient, None) => {
                    a.ext.put_bgp(attr::OTC, AttrRef::U32(cf.remote_as))
                }
                _ => {}
            }
        }
        if let (true, Some(p)) = (Shape::of(cc.af).is_some_and(|s| s.mpls), cf.mpls_policy) {
            a.put(AttrCode::MPLS_POLICY, AttrFlags::NONE, AttrRef::U32(p));
        }
        Ok(ok.then_some(a))
    }

    /// 检查下一跳,填 `dest` 或 `recursive`(`bgp_apply_next_hop`)。
    fn resolve_next_hop(
        &mut self,
        i: usize,
        cc: &BgpChannelConfig,
        nh: Nh,
        a: &mut RouteAttrs,
    ) -> Result<(), String> {
        if nh.addr.is_ipv4() != cc.af.is_ipv4() && !self.chans[i].ext_next_hop {
            let name = cc.af.name().unwrap_or("?");
            return Err(format!(
                "mismatched address family ({} for {name})",
                nh.addr
            ));
        }
        let zero = nh.addr.is_unspecified();
        if cc.recursive() {
            if zero {
                return Err("zero address".into());
            }
            let t = if nh.addr.is_ipv4() {
                cc.igp_table_ip4
            } else {
                cc.igp_table_ip6
            };
            let table = t.ok_or_else(|| format!("no IGP table for {}", nh.addr))?;
            let ll = nh
                .ll
                .filter(|_| cc.next_hop_prefer == Some(NhPrefer::Local));
            let r = Recursive {
                table,
                via: nh.addr,
                ll: ll.map(IpAddr::V6),
                labels: Default::default(),
                flow: None,
            };
            if self.recursive.as_deref() != Some(&r) {
                self.recursive = Some(Arc::new(r));
            }
            a.recursive = self.recursive.clone();
            return Ok(());
        }
        let (ip, on) = match (zero, nh.ll) {
            (false, _) => (nh.addr, None),
            (true, Some(l)) => (IpAddr::V6(l), self.neigh.map(|n| n.iface)),
            _ => return Err("zero address".into()),
        };
        let n = neigh::find(&self.ifaces, self.p.vrf, ip, on)
            .ok_or_else(|| format!("address {ip} not directly reachable"))?;
        if n.is_local {
            return Err(format!("address {ip} is local"));
        }
        a.dest = Dest::via(ip, n.iface);
        a.igp_metric = cc.cost;
        Ok(())
    }

    fn nlri(
        &mut self,
        af: crate::af::Af,
        mut d: &[u8],
        attrs: Option<Arc<RouteAttrs>>,
        report: bool,
        reach: bool,
    ) -> Result<(), u8> {
        let Some(i) = self.channel(af) else {
            self.bad_af(af);
            return Ok(());
        };
        let ch = &mut self.chans[i];
        let add_path = ch.add_path_rx;
        let quiet = match ch.intake {
            Intake::Recovering => !self.enhanced_refresh,
            Intake::Resending => !ch.marked,
            _ => false,
        };
        if quiet {
            ch.recover = Some(BTime(self.now.0 + RECOVER_IDLE).min(ch.recover_by));
            ch.resent = true;
        }
        if let Some(s) = Shape::of(af) {
            return self.labeled_nlri(i, s, d, attrs, report, reach);
        }
        let min = if af.is_ipv4() { 4 } else { 5 };
        let mut nets = Vec::with_capacity(d.len() / min + 1);
        let mut pins = Pins::default();
        let mut r = Ok(());
        while !d.is_empty() {
            let next = match af.is_flow() {
                false => update::next_nlri(&mut d, af.is_ipv4(), add_path),
                true => match update::next_flow(&mut d, af.is_ipv4(), add_path, attrs.is_some()) {
                    // 撤的是谁也没在用的规则;要是在收,就是编号用完了:只丢这一条
                    Ok(None) => {
                        if attrs.is_some() {
                            self.report(LogClass::Error, "Too many flowspec rules, one ignored");
                        }
                        continue;
                    }
                    Ok(Some((id, net, pin))) => {
                        pins.extend(Some(pin));
                        Ok((id, net))
                    }
                    Err(why) => {
                        if let Some(w) = why {
                            self.report(LogClass::Remote, format_args!("Invalid flow route: {w}"));
                        }
                        Err(1)
                    }
                },
            };
            match next {
                Ok((id, net)) => nets.push((net, id)),
                Err(e) => {
                    r = Err(e);
                    break;
                }
            }
        }
        if report {
            for (n, _) in &nets {
                self.report(
                    LogClass::Remote,
                    format_args!("Invalid route {n} withdrawn"),
                );
            }
        }
        let cc = &self.cf.channels[i];
        if let (Some(t), Some(a)) = (cc.base_table.filter(|_| cc.validate), &attrs) {
            // 占着的跟着各批走,这一份到这里才放
            self.check_flows(i, t, a, nets);
            drop(pins);
            return r;
        }
        if !nets.is_empty() {
            self.out.push_back(Output::Routes(RouteBatch {
                channel: i,
                attrs,
                nets,
                pins,
            }));
        }
        r
    }

    /// flowspec 规则要校验来源(`rt_flowspec_check()`)。不用看单播表就知道的当场定下,其余的交给路由表:
    /// 结果随单播表变。先后也照官方:没写目的前缀的不过,然后内部邻居、路径为空的通过,再看单播表。
    ///
    /// 已知差距(官方也这样):v6 的目的前缀带偏移时,照偏移之前补 0 的前缀去查。`dst ::/64 offset 64` 实际管着
    /// 所有地址,只要对端给了默认路由就能通过。RFC 8956 只认偏移为 0 的。要挡住,入方向过滤器按 `net.dst` 只收
    /// 自己的前缀。
    ///
    /// 同一条报文里目的前缀相同的连着的规则共用一份属性。
    fn check_flows(
        &mut self,
        channel: usize,
        table: TableId,
        a: &Arc<RouteAttrs>,
        nets: Vec<(Net, u32)>,
    ) {
        let interior = self.cf.is_interior();
        let path = match a.get(attr::code(attr::AS_PATH)) {
            Some(AttrRef::AsPath(p)) => p,
            _ => &[],
        };
        let rule = |dst, via| Recursive {
            table,
            via,
            ll: None,
            labels: Default::default(),
            flow: Some(Arc::new(FlowRule {
                dst,
                // 内部邻居给的不比这个;留着的话,对端换着填就能让同一个前缀反复算
                asn: match interior {
                    true => 0,
                    false => aspath::first_regular(path).unwrap_or(0),
                },
                originator: a.get_u32(attr::code(attr::ORIGINATOR_ID)).unwrap_or(0),
                from: a.from,
                interior,
            })),
        };
        let mut last: Option<(Option<Net>, RouteBatch)> = None;
        for (net, id) in nets {
            let dst = match net {
                _ if !rbird_core::flow::has_dst(&net) => None,
                Net::Flow4(p, _) => Some((Net::Ip4(p), IpAddr::V4(p.addr()))),
                Net::Flow6(p, _) => Some((Net::Ip6(p), IpAddr::V6(p.addr()))),
                _ => None,
            };
            let key = dst.map(|d| d.0);
            if let Some((_, b)) = last.as_mut().filter(|l| l.0 == key) {
                b.nets.push((net, id));
                b.pins.hold(&net);
                continue;
            }
            let mut a = (**a).clone();
            match dst {
                None => a.dest = Dest::Unreachable,
                // 只有联盟段的也算空(`rta_as_path_is_empty()`)
                Some(_) if interior && aspath::length(path) == 0 => {}
                Some((dst, via)) => a.recursive = Some(Arc::new(rule(dst, via))),
            }
            let mut b = RouteBatch {
                channel,
                attrs: Some(Arc::new(a)),
                nets: vec![(net, id)],
                pins: Pins::default(),
            };
            b.pins.hold(&net);
            if let Some((_, b)) = last.replace((key, b)) {
                self.out.push_back(Output::Routes(b));
            }
        }
        self.out.extend(last.map(|l| Output::Routes(l.1)));
    }

    /// 带标签单播和 VPN 的前缀:标签写在每条前缀里,所以相邻、标签相同的才共用一份属性。
    fn labeled_nlri(
        &mut self,
        i: usize,
        s: Shape,
        mut d: &[u8],
        attrs: Option<Arc<RouteAttrs>>,
        report: bool,
        reach: bool,
    ) -> Result<(), u8> {
        let add_path = self.chans[i].add_path_rx;
        let (mut labels, mut last) = (Labels::new(), Labels::new());
        let mut nets: Vec<(Net, u32)> = vec![];
        let mut now: Option<Arc<RouteAttrs>> = None;
        let mut r = Ok(());
        let send = |me: &mut Self, nets: &mut Vec<_>, attrs: &Option<Arc<RouteAttrs>>| {
            if !nets.is_empty() {
                me.out.push_back(Output::Routes(RouteBatch {
                    channel: i,
                    attrs: attrs.clone(),
                    nets: std::mem::take(nets),
                    pins: Pins::default(),
                }));
            }
        };
        while !d.is_empty() {
            let (id, net) = match s.next(&mut d, add_path, reach, &mut labels) {
                Ok(x) => x,
                Err(e) => {
                    r = Err(e);
                    break;
                }
            };
            if report {
                self.report(
                    LogClass::Remote,
                    format_args!("Invalid route {net} withdrawn"),
                );
            }
            if let (Some(a), true) = (&attrs, now.is_none() || labels != last) {
                send(self, &mut nets, &now);
                now = Some(if s.mpls {
                    self.with_labels(a, &labels)
                } else {
                    a.clone()
                });
                last.clone_from(&labels);
            }
            nets.push((net, id));
        }
        send(self, &mut nets, &now);
        r
    }

    /// 把前缀里的标签放进属性和下一跳(`bgp_apply_mpls_labels`)。
    /// 扩展属性块仍是同一份:对端可以在一条更新里塞几千个不同标签,再带一块最大的属性。
    fn with_labels(&mut self, a: &RouteAttrs, l: &[u32]) -> Arc<RouteAttrs> {
        let mut a = a.clone();
        a.set_stack(l);
        // 只有一个隐式空标签等于没有标签
        let l = if l == [IMPLICIT_NULL.0] { &[] } else { l };
        let hop = || l.iter().map(|l| Label(*l)).collect();
        if l.len() > MAX_STACK {
            // 字面如此:BIRD 的格式串写错了,打不出个数
            self.report(LogClass::Remote, "Too many MPLS labels ($u)");
            (a.dest, a.recursive) = (Dest::Unreachable, None);
        } else if let Some(r) = &a.recursive {
            if !l.is_empty() {
                let mut r = Recursive::clone(r);
                r.labels = hop();
                a.recursive = Some(Arc::new(r));
            }
        } else if let Dest::Unicast(n) = &mut a.dest {
            for n in n {
                n.labels = hop();
            }
        }
        Arc::new(a)
    }

    // ── 发 ────────────────────────────────────────────────

    /// 过滤器之前的检查(`bgp_preexport`),给路由表的 `ExportPolicy` 用。
    /// 会话每次建立后取一份新的;没建立时返回 `None`。
    pub fn export_rules(&self, ch: usize) -> Option<ExportRules> {
        Some(ExportRules {
            x: self.xctx.clone()?,
            cf: self.cf.clone(),
            af: self.cf.channels.get(ch)?.af,
        })
    }

    /// 发布或撤销一条路由,已经过出方向过滤器(`bgp_rt_notify`)。
    pub fn announce(&mut self, ch: usize, c: &RouteChange) {
        let (Some(x), true) = (&self.xctx, self.est.is_some()) else {
            return;
        };
        if !self.chans.get(ch).is_some_and(|c| c.active) {
            return;
        }
        let k = &self.chans[ch];
        let mut group = k.group;
        let cc = &self.cf.channels[ch];
        let id = c.path.filter(|_| k.add_path_tx).map_or(0, |s| s.global);
        let mut why = None;
        let attrs = c.new.as_ref().and_then(|r| {
            if let Some((_, out)) = k.memo.as_ref().filter(|m| m.0 == r.attrs) {
                return Some(out.clone());
            }
            let xc = ExportChan {
                af: cc.af,
                ext_next_hop: k.ext_next_hop,
                next_hop: k.next_hop,
            };
            let g = *group.get_or_insert_with(|| export::group(x, &self.cf, cc, &xc));
            match export::shared(g, x, &self.cf, cc, &xc, &r.attrs, &mut self.build) {
                Ok(a) => Some(a),
                Err(e) => {
                    why = Some(e);
                    None
                }
            }
        });
        let mut attrs = attrs;
        // 带标签的地址族才有
        if let Some(l) = attrs.as_ref().and_then(|a| a.labels.as_deref()) {
            // 长度字节只有一个,标签多了放不下;和前缀长度有关,所以不能在改属性时查
            let n = l.len();
            if !Shape::of(cc.af).is_none_or(|s| s.fits(n, &c.net)) {
                why = Some(format!("Malformed MPLS stack - too many labels ({n})"));
                attrs = None;
            }
        }
        if let Some(e) = why {
            self.report(LogClass::Error, e);
            self.report(
                LogClass::Error,
                format_args!("Invalid route {} withdrawn", c.net),
            );
        }
        let k = &mut self.chans[ch];
        k.group = group;
        if let (Some(r), Some(a)) = (&c.new, &attrs) {
            if !k
                .memo
                .as_ref()
                .is_some_and(|m| m.1.ext.ptr_eq(&a.ext) && m.1.labels == a.labels)
            {
                k.memo = Some((r.attrs.clone(), a.clone()));
            }
        }
        let (ext, labels) = attrs.map_or((None, None), |a| (Some(a.ext), a.labels));
        k.q.change(c.net, id, ext, labels, c.replaces);
        if !k.q.is_empty() {
            self.want_update(ch);
        }
    }

    fn want_update(&mut self, ch: usize) {
        self.chans[ch].want_update = true;
        if let Some(e) = self.est {
            self.kick(e);
        }
    }

    /// 把从路由表取来的 `events` 交进来。放不下的按原次序留在 `held` 里,下次先处理它们。
    /// 有留下的就等 `transmit` 腾出地方再来,这之前不要再去取。
    ///
    /// 不能取来多少就收多少:一批按前缀算,add-path 加扩展报文时能有几百兆,而且改写之后每个会话
    /// 各占一份。留着的只是路由表里那一份的引用。
    pub fn export(
        &mut self,
        ch: usize,
        held: &mut VecDeque<ExportEvent>,
        events: &mut Vec<ExportEvent>,
    ) -> Handed {
        let mut h = Handed::default();
        while let Some(e) = held.pop_front() {
            if let Some(e) = self.one_event(ch, e, &mut h) {
                held.push_front(e);
                held.extend(events.drain(..));
                h.stuck = true;
                return h;
            }
        }
        if held.capacity() > 1024 {
            held.shrink_to(0);
        }
        let mut it = events.drain(..);
        while let Some(e) = it.next() {
            if let Some(e) = self.one_event(ch, e, &mut h) {
                held.push_back(e);
                held.extend(it);
                h.stuck = true;
                return h;
            }
        }
        h
    }
    /// 放不下就原样还回来。
    fn one_event(&mut self, ch: usize, e: ExportEvent, h: &mut Handed) -> Option<ExportEvent> {
        match &e {
            ExportEvent::Route(r) if r.new.is_some() && self.room(ch) == 0 => return Some(e),
            ExportEvent::Route(_) if self.chans[ch].q.full() => return Some(e),
            ExportEvent::Route(r) => self.announce(ch, r),
            ExportEvent::FeedBegin { initial, .. } => self.feed_begin(ch, *initial),
            ExportEvent::FeedEnd { .. } => {
                self.feed_end(ch);
                h.ended += 1;
            }
        }
        None
    }

    /// 还能去取多少条变化。为 0 时应当暂停,等 `transmit` 腾出地方。
    ///
    /// 按批给的多出一截交给 [`export`](Self::export) 处理。
    pub fn room(&self, ch: usize) -> usize {
        self.chans[ch].q.room()
    }

    /// 完整下发开始(`bgp_feed_begin`)。
    pub fn feed_begin(&mut self, ch: usize, initial: bool) {
        if self.est.is_none() || !self.chans.get(ch).is_some_and(|c| c.active) {
            return;
        }
        let gr = self.cf.gr_mode != GrMode::Off;
        let enhanced = self.enhanced_refresh;
        let k = &mut self.chans[ch];
        k.feeding = true;
        // 平滑重启后通道没关过,路由表会说这是重发;但对这次会话来说是第一轮,必须以 End-of-RIB 结尾
        if initial | !std::mem::replace(&mut k.fed, true) {
            if gr {
                k.feed = Feed::Loading;
            }
        } else if enhanced && !matches!(k.feed, Feed::Loading | Feed::Loaded) {
            // End-of-RIB 之前不能发 BoRR
            k.feed = Feed::Refreshing;
            k.want_begin = true;
            if let Some(e) = self.est {
                self.kick(e);
            }
        }
    }
    /// 完整下发结束(`bgp_feed_end`)。
    pub fn feed_end(&mut self, ch: usize) {
        if self.est.is_none() || !self.chans.get(ch).is_some_and(|c| c.active) {
            return;
        }
        let k = &mut self.chans[ch];
        k.feed = match k.feed {
            Feed::Loading => Feed::Loaded,
            Feed::Refreshing => Feed::Refreshed,
            f => f,
        };
        k.feeding = false;
        if std::mem::take(&mut k.feed_again) {
            self.ask_feed(ch);
        }
        self.want_update(ch);
    }
    fn ask_feed(&mut self, ch: usize) {
        let k = &mut self.chans[ch];
        if std::mem::replace(&mut k.feeding, true) {
            k.feed_again = true;
        } else {
            self.out.push_back(Output::RequestFeed(ch));
        }
    }

    /// 请对端重发(`reload in`)。对端不支持刷新时返回假。
    /// 有 `import table` 的通道应当由路由表从中重放,不必调这个。
    pub fn request_refresh(&mut self, now: BTime, ch: usize) -> bool {
        self.now = now;
        if self.est.is_none()
            || !self.route_refresh
            || !self.chans.get(ch).is_some_and(|c| c.active)
        {
            return false;
        }
        self.chans[ch].want_refresh = true;
        if let Some(e) = self.est {
            self.kick(e);
        }
        true
    }

    /// 上次给的数据已经全部交给内核,可以再要:把报文接到 `o` 后面,写够 `max` 字节左右为止
    /// (最后一条报文可能超出)。优先级:NOTIFICATION、OPEN、KEEPALIVE、其余。
    pub fn transmit(&mut self, now: BTime, s: SockId, o: &mut Vec<u8>, max: usize) -> Transmit {
        self.now = now;
        let Some(c) = self.conn_of(s) else {
            return Transmit::Idle;
        };
        let start = o.len();
        let mut more = true;
        while more && o.len() - start < max.max(1) {
            more = self.one_message(c, o);
        }
        if self.conn_of(s) != Some(c) {
            // 刚刚把连接关了
            self.finish();
            return Transmit::Idle;
        }
        if matches!(self.conns[c].st, St::OpenConfirm | St::Established) {
            self.conns[c].send_hold = self.jitter(self.conns[c].send_hold_time);
        }
        let k = &mut self.conns[c];
        if more || k.want_close {
            // 没取完,或者等这条发出去还要关连接
            return if o.len() > start {
                Transmit::Data
            } else {
                Transmit::Idle
            };
        }
        k.kicked = false;
        if o.len() > start {
            Transmit::Last
        } else {
            Transmit::Idle
        }
    }

    fn one_message(&mut self, c: usize, o: &mut Vec<u8>) -> bool {
        let at = o.len();
        let k = &mut self.conns[c];
        if k.want_close {
            self.enter_idle(c);
            return false;
        }
        if let Some(n) = k.notify.take() {
            k.want_close = true;
            o.resize(at + msg::HEADER_LEN, 0);
            o.extend_from_slice(&n);
            self.sent(o, at, msg::NOTIFICATION);
            // 等这条真正发出去再关
            return false;
        }
        if std::mem::take(&mut k.want_open) {
            o.resize(at + msg::HEADER_LEN, 0);
            let (asn, hold, id) = (self.public_as, self.cf.hold_time, self.p.router_id.0);
            let caps = self.cf.capabilities.then_some(&mut k.local_caps);
            msg::put_open(o, asn, hold, id, caps);
            self.trace(
                D_PACKETS,
                format_args!("Sending OPEN(ver=4,as={asn},hold={hold},id={id:08x})"),
            );
            self.sent(o, at, msg::OPEN);
            return true;
        }
        if k.st == St::Close {
            return false;
        }
        if std::mem::take(&mut k.want_keepalive) {
            self.trace(D_PACKETS, "Sending KEEPALIVE");
            self.conns[c].keepalive = self.jitter(self.conns[c].keepalive_time);
            o.resize(at + msg::HEADER_LEN, 0);
            self.sent(o, at, msg::KEEPALIVE);
            return true;
        }
        if self.est != Some(c) {
            return false;
        }
        while let Some(i) = self.next_channel(c) {
            o.resize(at + msg::HEADER_LEN, 0);
            if let Some(ty) = self.channel_message(c, i, o) {
                self.sent(o, at, ty);
                return true;
            }
            o.truncate(at);
        }
        false
    }

    fn sent(&mut self, o: &mut [u8], at: usize, ty: u8) {
        msg::finish(o, at, ty);
        self.stats.tx_messages += 1;
        self.stats.tx_bytes += (o.len() - at) as u64;
        if ty == msg::UPDATE {
            self.stats.tx_updates += 1;
        }
    }

    /// 轮到哪个通道:同一个最多连发 16 条。
    fn next_channel(&mut self, c: usize) -> Option<usize> {
        let n = self.chans.len();
        let wants = |i: usize| self.chans[i].active && self.chans[i].wants();
        let k = &self.conns[c];
        let i = if k.last_chan < n && k.last_count < 16 && wants(k.last_chan) {
            k.last_chan
        } else {
            (1..=n).map(|d| (k.last_chan + d) % n).find(|i| wants(*i))?
        };
        let k = &mut self.conns[c];
        if i != k.last_chan || k.last_count >= 16 {
            k.last_count = 0;
        }
        k.last_chan = i;
        k.last_count += 1;
        Some(i)
    }

    fn channel_message(&mut self, c: usize, i: usize, o: &mut Vec<u8>) -> Option<u8> {
        let cf = self.cf.clone();
        let cc = &cf.channels[i];
        let k = &mut self.chans[i];
        if std::mem::take(&mut k.want_refresh) {
            self.trace(D_PACKETS, "Sending ROUTE-REFRESH");
            cc.af.put4(msg::RR_REQUEST, o);
            return Some(msg::ROUTE_REFRESH);
        }
        if std::mem::take(&mut k.want_begin) {
            self.trace(D_PACKETS, "Sending BEGIN-OF-RR");
            cc.af.put4(msg::RR_BEGIN, o);
            return Some(msg::ROUTE_REFRESH);
        }
        let w = Write {
            af: cc.af,
            shape: Shape::of(cc.af),
            as4: self.conns[c].as4,
            add_path: k.add_path_tx,
            ext_next_hop: k.ext_next_hop,
            llnh: cc.llnh_format,
            max_len: self.conns[c].max_len(),
        };
        let mut long = vec![];
        let some = k.q.create(&w, o, &mut long);
        if !long.is_empty() {
            self.report(LogClass::Error, "Attribute list too long");
            for n in long {
                self.report(LogClass::Error, format_args!("- withdrawing {n}"));
            }
        }
        if some {
            self.trace_update(false);
            return Some(msg::UPDATE);
        }
        // 发完了,看要不要补 End-of-RIB 或 EoRR
        let k = &mut self.chans[i];
        k.want_update = false;
        match k.feed {
            Feed::Loaded => {
                k.feed = Feed::None;
                self.trace(D_PACKETS, "Sending END-OF-RIB");
                if cc.af == crate::af::Af::IPV4 {
                    o.extend_from_slice(&[0; 4]);
                } else {
                    o.extend_from_slice(&[0, 0, 0, 6, attr::OPTIONAL, attr::MP_UNREACH, 3]);
                    cc.af.put3(o);
                }
                Some(msg::UPDATE)
            }
            Feed::Refreshed => {
                k.feed = Feed::None;
                self.trace(D_PACKETS, "Sending END-OF-RR");
                cc.af.put4(msg::RR_END, o);
                Some(msg::ROUTE_REFRESH)
            }
            _ => None,
        }
    }

    // ── 过载保护 ──────────────────────────────────────────

    /// 限速读取:每秒字节数,`None` 取消。实际速率不低于 [`Session::rx_floor`]。
    pub fn set_rx_rate(&mut self, now: BTime, rate: Option<u32>) {
        self.now = now;
        let Some(c) = self.est else { return };
        let floor = self.rx_floor() as i64;
        // 先按旧速率结清:压力在两级之间来回时速率反复变,不结清的话每变一次就白等一段,
        // 一直变就一直读不到
        if let Some(l) = &mut self.conns[c].limit {
            l.settle(now);
        }
        self.conns[c].limit = rate.map(|r| {
            let rate = (r as i64).max(floor);
            match self.conns[c].limit {
                // 不足一个字节的零头也留着,所以起算时刻不动
                Some(l) => RxLimit {
                    rate,
                    tokens: l.tokens.min(rate),
                    ..l
                },
                None => RxLimit {
                    rate,
                    tokens: rate,
                    at: now,
                },
            }
        });
    }
    /// 保底速率(字节 / 秒)。对端的 KEEPALIVE 排在它前面发的 UPDATE 后面,
    /// 所以保底要保证三分之一保持时间内至少读完两条最大报文:读到任何一条完整的
    /// UPDATE 或 KEEPALIVE 都会重置保持时间。
    pub fn rx_floor(&self) -> u32 {
        let (max, hold) = self.est.map_or((msg::MAX_LEN, 0), |c| {
            (self.conns[c].max_len(), self.conns[c].hold_time)
        });
        let need = (6 * max as u32).checked_div(hold).unwrap_or(0);
        need.max(8192)
    }
    /// 现在可以读多少字节。为 0 时到第二个返回值的时刻再来问,这期间不要读这个套接字。
    pub fn read_budget(&mut self, now: BTime, s: SockId) -> (usize, Option<BTime>) {
        self.now = now;
        let Some(c) = self.conn_of(s) else {
            return (0, None);
        };
        let Some(l) = &mut self.conns[c].limit else {
            return (usize::MAX, None);
        };
        l.settle(now);
        if l.tokens > 0 {
            (l.tokens as usize, None)
        } else {
            // 攒够八分之一秒的量再读,免得每次只读几个字节
            let wait = (l.rate / 8 - l.tokens) * SEC / l.rate + 1;
            (0, Some(BTime(now.0 + wait)))
        }
    }

    /// 路由表要丢这个通道收到的路由(`rib.shed`),或者开始拒收新前缀之前先问这里。
    /// 返回 `Ok` 就记下"有缺口",压力过去后用 [`Session::recover`] 补。
    /// 会话不断,我方宣告不变;丢哪些由路由表定。
    ///
    /// 对端不支持路由刷新就拒绝:丢了以后只有断会话才能补齐,而断会话会撤掉我方宣告,
    /// 比不丢更糟。这种会话只能限速。
    pub fn shed(&mut self, now: BTime, ch: usize) -> Result<(), ShedRefused> {
        self.now = now;
        if self.cf.is_interior() {
            return Err(ShedRefused::Internal);
        }
        if self.est.is_none() || !self.chans.get(ch).is_some_and(|c| c.active) {
            return Err(ShedRefused::NotEstablished);
        }
        if !self.route_refresh {
            return Err(ShedRefused::NoRefresh);
        }
        if self.chans[ch].intake != Intake::Shed {
            let was = std::mem::replace(&mut self.chans[ch].intake, Intake::Shed);
            if was == Intake::Resending {
                // 压力过去以后要整张取回,重发那遍不用等了
                self.moot(ch, was, Resent::Shed);
            }
            self.chans[ch].recover = None;
            self.log(LogClass::Warn, "Overload, dropping received routes");
        }
        Ok(())
    }
    /// 把丢掉的取回来。返回真:之后一定会有一次 `Recovered`,等到它再轮到下一个会话。
    /// 返回假:这个通道没有缺口,不用等。
    ///
    /// 支持增强刷新的以 EoRR 为准;不支持的,15 秒没有更新就算收完。两种都最多等 10 分钟。
    /// 期间会话断开或重连也算补齐,因为新会话本来就发全量。
    pub fn recover(&mut self, now: BTime, ch: usize) -> bool {
        self.now = now;
        match self.chans.get(ch).map(|c| c.intake) {
            None | Some(Intake::Full) => return false,
            Some(Intake::Recovering) => return true,
            // 没丢过路由,但重发也是整张:让它做完
            Some(Intake::Resending) => return false,
            Some(Intake::Shed) => {}
        }
        // 正在等对端平滑重启时发不出请求:保持原状,重连或放弃时会给出 `Recovered`
        if self.request_refresh(now, ch) {
            self.log(LogClass::Info, "Overload over, requesting routes again");
            let by = BTime(now.0 + RECOVER_MAX);
            let idle = BTime(now.0 + 2 * RECOVER_IDLE);
            let k = &mut self.chans[ch];
            k.intake = Intake::Recovering;
            k.recover_by = by;
            k.resent = false;
            k.recover = Some(if self.enhanced_refresh { by } else { idle });
            if !self.enhanced_refresh {
                let begin = Output::Channel(ch, ChannelOp::ResendBegin);
                self.out.push_back(begin);
            }
        }
        true
    }
    fn recovered(&mut self, ch: usize, end: Resent) {
        let was = std::mem::replace(&mut self.chans[ch].intake, Intake::Full);
        self.chans[ch].recover = None;
        if was == Intake::Resending {
            self.out.push_back(Output::Resent(ch, end));
            return;
        }
        self.log(LogClass::Info, "Received routes restored");
        self.out.push_back(Output::Recovered(ch));
    }
    /// 不用再等了:补齐缺口的、重发的都算有了着落。
    fn moot(&mut self, ch: usize, was: Intake, why: Resent) {
        match was {
            Intake::Full => {}
            Intake::Resending => self.out.push_back(Output::Resent(ch, why)),
            Intake::Shed | Intake::Recovering => self.out.push_back(Output::Recovered(ch)),
        }
    }

    /// 没丢过路由,只请对端从头重发一遍,让每条都再过一次导入过滤器。返回 `Ok`:之后一定会有一次
    /// [`Output::Resent`]。时限和 [`recover`](Self::recover) 一样,但只有标明了头尾的才算收完。会话不断,
    /// 我方宣告不动。
    ///
    /// `force`:对端上一遍一直没说发完也请。这时它标的头尾说不清是哪一遍的,只能算没有标明。
    /// iBGP 也可以:这里什么都不丢。
    pub fn resend(&mut self, now: BTime, ch: usize, force: bool) -> Result<(), ResendRefused> {
        self.now = now;
        let Some(c) = self
            .chans
            .get(ch)
            .filter(|c| c.active && self.est.is_some())
        else {
            return Err(ResendRefused::NotEstablished);
        };
        if !self.route_refresh {
            return Err(ResendRefused::NoRefresh);
        }
        // 已经在重发时,它的结尾说的是上一次,分不清;头一遍还没发完时,重发的开头会被当成不该来的
        let clear = c.load == Feed::None;
        if c.intake != Intake::Full || !(clear || force) || c.want_refresh {
            return Err(ResendRefused::Busy);
        }
        if !self.request_refresh(now, ch) {
            return Err(ResendRefused::NotEstablished);
        }
        let by = BTime(now.0 + RECOVER_MAX);
        let k = &mut self.chans[ch];
        k.intake = Intake::Resending;
        k.recover_by = by;
        k.resent = false;
        k.marked = self.enhanced_refresh && clear;
        k.recover = Some(match k.marked {
            true => by,
            false => BTime(now.0 + 2 * RECOVER_IDLE),
        });
        Ok(())
    }

    // ── 重配置与显示 ──────────────────────────────────────

    /// 换新配置(`bgp_reconfigure`)。路由表、过滤器、限额的变化由配置模块另行判断。
    /// 要重启时不改动任何东西。
    pub fn reconfigure(
        &mut self,
        now: BTime,
        new: Arc<BgpConfig>,
        router_id: RouterId,
        hostname: &str,
    ) -> Reconfigure {
        self.now = now;
        if router_id != self.p.router_id || hostname != self.p.hostname {
            return Reconfigure::Restart;
        }
        let old = self.cf.clone();
        // 这些项变了不用重启,比较时先抹平
        let mut o = (*old).clone();
        let n = (*new).clone();
        o.bfd = n.bfd;
        o.check_link = n.check_link;
        o.require_refresh = n.require_refresh;
        o.require_enhanced_refresh = n.require_enhanced_refresh;
        o.require_as4 = n.require_as4;
        o.require_extended_messages = n.require_extended_messages;
        o.require_hostname = n.require_hostname;
        o.require_gr = n.require_gr;
        o.require_llgr = n.require_llgr;
        // 换策略只要重新导入带标签的地址族;`mpls` 通道增减才要重启
        let relabel = o.mpls_policy != n.mpls_policy;
        if o.mpls_policy.is_some() && n.mpls_policy.is_some() {
            o.mpls_policy = n.mpls_policy;
        }
        o.channels = n.channels.clone();
        if o != n || old.channels.len() != n.channels.len() {
            return Reconfigure::Restart;
        }
        let up = self.state == ProtoState::Up;
        let mut needs = vec![];
        for (i, (a, b)) in old.channels.iter().zip(&n.channels).enumerate() {
            let ch = &self.chans[i];
            let mut a2 = a.clone();
            a2.min_llgr_time = b.min_llgr_time;
            a2.max_llgr_time = b.max_llgr_time;
            a2.mandatory = b.mandatory;
            a2.require_ext_next_hop = b.require_ext_next_hop;
            a2.require_add_path = b.require_add_path;
            a2.preference = b.preference;
            a2.gw_mode = b.gw_mode;
            a2.next_hop_prefer = b.next_hop_prefer;
            a2.aigp = b.aigp;
            a2.cost = b.cost;
            a2.next_hop_self = b.next_hop_self;
            a2.next_hop_keep = b.next_hop_keep;
            a2.llnh_format = b.llnh_format;
            a2.aigp_originate = b.aigp_originate;
            a2.import_set = b.import_set;
            a2.export_set = b.export_set;
            let range = b.min_llgr_time.unwrap_or(0)..=b.max_llgr_time.unwrap_or(u32::MAX);
            if a2 != *b
                || (ch.stale_time != 0 && !range.contains(&ch.stale_time))
                || (b.mandatory && !a.mandatory && !(up && ch.active))
            {
                return Reconfigure::Restart;
            }
            let import = a.gw_mode != b.gw_mode
                || a.next_hop_prefer != b.next_hop_prefer
                || a.aigp != b.aigp
                || a.cost != b.cost
                || a.preference != b.preference
                || (relabel && Shape::of(b.af).is_some_and(|s| s.mpls));
            if import && up && ch.active && !self.route_refresh {
                return Reconfigure::Restart;
            }
            needs.push(ReloadNeed {
                import,
                export: a.next_hop_self != b.next_hop_self
                    || a.next_hop_keep != b.next_hop_keep
                    || a.llnh_format != b.llnh_format
                    || a.aigp != b.aigp
                    || a.aigp_originate != b.aigp_originate,
            });
        }
        for c in &self.conns {
            if matches!(c.st, St::OpenConfirm | St::Established)
                && !self.caps_ok(&n, &c.local_caps, &c.remote_caps)
            {
                return Reconfigure::Restart;
            }
        }
        self.cf = new;
        self.seen.clear();
        for c in &mut self.chans {
            (c.memo, c.group) = (None, None);
        }
        if self.start_state > Start::Prepare {
            self.update_bfd();
        }
        Reconfigure::Applied(needs)
    }

    fn timer(&self, t: Timer, total: u32) -> TimerInfo {
        TimerInfo {
            remains: t.map(|t| (t.0 - self.now.0).max(0)),
            total,
        }
    }

    fn state_text(&self) -> &'static str {
        if self.state == ProtoState::Down {
            return "Down";
        }
        let st = self.conns[OUT].st.max(self.conns[IN].st);
        if st == St::Idle && self.start_state >= Start::Connect && self.passive() {
            return "Passive";
        }
        st.name()
    }
    fn error_text(&self) -> String {
        match &self.last_error {
            LastError::None | LastError::ManDown => String::new(),
            LastError::Misc(s) => format!("Error: {s}"),
            LastError::Socket(0) => "Socket: Connection closed".into(),
            LastError::Socket(e) => format!("Socket: {}", strerror(*e)),
            LastError::Rx(c, s) => format!("Received: {}", msg::error_text(*c, *s)),
            LastError::Tx(c, s) => format!("BGP Error: {}", msg::error_text(*c, *s)),
            LastError::Auto => "Automatic shutdown: Route limit exceeded".into(),
        }
    }
    /// `show protocols` 最后一列(`bgp_get_status`)。
    pub fn status(&self) -> String {
        if self.state == ProtoState::Down {
            self.error_text()
        } else {
            format!("{:<14}{}", self.state_text(), self.error_text())
        }
    }

    /// `show protocols all` 里 BGP 的部分。
    pub fn info(&mut self, now: BTime) -> BgpInfo {
        self.now = now;
        let cf = &self.cf;
        let oc = &self.conns[OUT];
        let start = self.state == ProtoState::Start;
        let gr = self.chans.iter().any(|c| c.gr != Gr::None);
        let err = self.error_text();
        BgpInfo {
            state: self.state_text(),
            neighbor: match (self.remote_ip, cf.remote_range) {
                (None, Some(r)) => NeighborInfo::Range(r),
                (a, _) => NeighborInfo::Address(a.unwrap_or(ZERO6), cf.iface.clone()),
            },
            neighbor_port: (self.est == Some(OUT) && cf.remote_port != 179)
                .then_some(cf.remote_port),
            neighbor_as: self.remote_as,
            local_as: cf.local_as,
            gr_active: gr,
            error_wait: (start && self.start_state < Start::Connect && self.startup.is_some())
                .then(|| self.timer(self.startup, self.startup_delay)),
            connect_delay: (start && oc.st == St::Active && oc.connect.is_some())
                .then(|| self.timer(oc.connect, cf.connect_delay_time)),
            restart_timer: (start && gr && self.gr_timer.is_some())
                .then(|| self.timer(self.gr_timer, 0)),
            up: self.est.filter(|_| self.state == ProtoState::Up).map(|c| {
                let k = &self.conns[c];
                let mut s = String::from(if cf.is_internal() {
                    "internal"
                } else {
                    "external"
                });
                for (on, t) in [
                    (cf.hops() != 0, " multihop"),
                    (cf.rr_client, " route-reflector"),
                    (cf.rs_client, " route-server"),
                    (k.as4, " AS4"),
                ] {
                    if on {
                        s += t;
                    }
                }
                UpInfo {
                    neighbor_id: RouterId(self.remote_id),
                    local_caps: k.local_caps.clone(),
                    neighbor_caps: k.remote_caps.clone(),
                    session: s,
                    source_address: self.local_ip,
                    hold: self.timer(k.hold, k.hold_time),
                    keepalive: self.timer(k.keepalive, k.keepalive_time),
                    send_hold: self.timer(k.send_hold, k.send_hold_time),
                }
            }),
            last_error: (!err.is_empty()).then_some(err),
            channels: cf
                .channels
                .iter()
                .zip(&self.chans)
                .map(|(cc, k)| BgpChannelInfo {
                    af: cc.af,
                    neighbor_gr: gr.then_some(match k.gr {
                        Gr::None => "None",
                        Gr::Active => "Regular",
                        Gr::Llgr => "Long-lived",
                    }),
                    stale_timer: k.stale.map(|_| self.timer(k.stale, 0)),
                    next_hop: (self.state == ProtoState::Up && k.active)
                        .then_some((k.next_hop.addr, k.next_hop.ll.map(IpAddr::V6))),
                    igp_table_ip4: cc.igp_table_ip4,
                    igp_table_ip6: cc.igp_table_ip6,
                    base_table: cc.base_table,
                    intake: k.intake,
                    tx_pending: k.q.pending(),
                })
                .collect(),
            stats: self.stats,
        }
    }
    /// 会话自己占的缓冲大约多少字节,给内存记账用。
    pub fn buffer_bytes(&self) -> usize {
        let rx: usize = self.conns.iter().map(|c| c.rx.capacity()).sum();
        rx + self.chans.iter().map(|c| c.q.heap_bytes()).sum::<usize>()
    }
    /// 有没有哪个通道没有可用的下一跳地址(发布会全部失败)。
    pub fn missing_next_hop(&self) -> bool {
        self.chans.iter().any(|c| c.active && !c.has_next_hop)
    }
}

/// `地址%接口`:只有本地链路地址才带接口。
fn with_iface(a: IpAddr, i: Option<&str>) -> String {
    match i {
        Some(i) if neigh::is_link_local(a) => format!("{a}%{i}"),
        _ => a.to_string(),
    }
}

/// 不带 `(os error N)` 的系统错误文字。
fn strerror(e: i32) -> String {
    let s = std::io::Error::from_raw_os_error(e).to_string();
    match s.rfind(" (os error") {
        Some(i) => s[..i].to_string(),
        None => s,
    }
}
