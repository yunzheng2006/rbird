//! BFD 会话与请求。对照 `proto/bfd/bfd.c`。
//!
//! 会话表、索引、计时堆和输出队列都在创建时按上限分配好;会话稳定后收包、发包、计时都不碰堆内存。

use crate::config::*;
use crate::ifs::{IfChange, IfTable, IfacePattern, SCOPE_HOST};
use crate::packet::{self, *};
use crate::util::*;
use rbird_core::time::BTime;
use rbird_core::{IfIndex, IfaceEvent, Net};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
#[repr(u8)]
pub enum State {
    #[default]
    AdminDown = 0,
    Down = 1,
    Init = 2,
    Up = 3,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::AdminDown => "AdminDown",
            State::Down => "Down",
            State::Init => "Init",
            State::Up => "Up",
        }
    }
    fn from_bits(v: u8) -> Self {
        match v & 3 {
            0 => State::AdminDown,
            1 => State::Down,
            2 => State::Init,
            _ => State::Up,
        }
    }
}

/// 诊断码。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Diag(pub u8);

impl Diag {
    pub const NOTHING: Diag = Diag(0);
    pub const TIMEOUT: Diag = Diag(1);
    pub const NEIGHBOR_DOWN: Diag = Diag(3);
}

impl std::fmt::Display for Diag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.0 {
            0 => "None",
            1 => "Time expired",
            2 => "Echo failed",
            3 => "Neighbor down",
            4 => "Fwd plane reset",
            5 => "Path down",
            6 => "Concat path down",
            7 => "Admin down",
            8 => "Rev concat path down",
            n => return write!(f, "Error #{n}"),
        })
    }
}

/// 请求方自己选的编号,由守护进程保证不重复(例如高 32 位放协议编号)。最高位为 1 的留给本模块。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct ReqId(pub u64);

const INTERNAL: u64 = 1 << 63;

/// 发送套接字编号。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct SockId(pub u32);

#[derive(Clone, Debug)]
pub enum Command {
    /// 请求一个会话。相同(对端地址, 接口)的请求合并成一个会话,**不看本端地址**;
    /// 会话参数取最早的那个请求。
    Request {
        id: ReqId,
        addr: IpAddr,
        local: IpAddr,
        /// `None` 为多跳。
        iface: Option<IfIndex>,
        opts: RequestOptions,
    },
    Update {
        id: ReqId,
        opts: RequestOptions,
    },
    /// 撤回请求。最后一个请求撤回时会话删除。
    Cancel(ReqId),
    Iface(IfaceEvent),
}

/// 状态通知。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Event {
    pub id: ReqId,
    pub state: State,
    pub diag: Diag,
    /// 会话由 Up 掉到 Down 且不是对方主动停用:请求方应当作邻居失联处理。
    pub down: bool,
}

/// 发送套接字的参数(UDP,TOS 0xc0,优先级为网络控制)。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TxSocket {
    pub id: SockId,
    pub local: IpAddr,
    /// 单跳:绑定到这个接口。
    pub iface: Option<IfIndex>,
    pub dport: u16,
    /// 单跳为 255;多跳用系统缺省值。
    pub ttl: Option<u8>,
    /// `strict bind`:还要在 (`local`, `dport`) 上开一个接收套接字,收到的报文同样交给 [`Bfd::rx`]。
    pub bound_rx: bool,
}

#[derive(Clone, Debug)]
pub enum Output {
    /// 源端口从 49152–65535 里选。打不开时记日志即可,会话留在 Down。
    Open(TxSocket),
    Close(SockId),
    Send {
        sock: SockId,
        dst: IpAddr,
        pkt: Packet,
    },
    Notify(Event),
    Log(Level, String),
}

/// 收到的报文。
#[derive(Clone, Copy, Debug)]
pub struct Rx<'a> {
    /// 从哪个目的端口收到:4784 为真,3784 为假。
    pub multihop: bool,
    pub iface: IfIndex,
    pub src: IpAddr,
    /// 单跳必须带上。
    pub ttl: Option<u8>,
    pub data: &'a [u8],
}

const POLL_TX: u8 = 1;
const POLL_RX: u8 = 2;

#[derive(Debug)]
struct Session {
    addr: IpAddr,
    ifindex: Option<IfIndex>,
    sock: SockId,
    cf: IfaceOptions,
    passive: bool,
    poll_active: u8,
    poll_scheduled: u8,
    loc_state: State,
    rem_state: State,
    loc_diag: Diag,
    rem_diag: Diag,
    loc_id: u32,
    rem_id: u32,
    // *_new 是写进报文的值,*_int 是计时用的值;两者只在 poll 过程中不同
    des_min_tx_int: u32,
    des_min_tx_new: u32,
    req_min_rx_int: u32,
    req_min_rx_new: u32,
    rem_min_tx: u32,
    rem_min_rx: u32,
    rem_demand: bool,
    detect_mult: u8,
    rem_mult: u8,
    last_tx: Option<BTime>,
    /// 间隔变化时重定发送时刻的时间:新时刻可能已经过去,那不算迟到。
    tx_set: BTime,
    last_rx: Option<BTime>,
    tx_recur: i64,
    tx_rand: u32,
    requests: Vec<ReqId>,
    since: BTime,
    csn: Csn,
    /// 自身停顿之后在重新核对:到这个时刻为止掉线先不告诉请求方,见 [`Bfd::stalled`]。
    recheck: Option<BTime>,
    /// 在这之前再停顿也不给第二次。
    recheck_from: BTime,
}

/// 停顿后至少等多久。没到 Up 时双方约每秒才发一个包,走到 Up 要一来一回再一来。
const RECHECK: i64 = 3_000_000;

impl Session {
    fn tx_interval(&self) -> u32 {
        self.des_min_tx_int.max(self.rem_min_rx)
    }
    fn detect_time(&self) -> i64 {
        self.req_min_rx_int.max(self.rem_min_tx) as i64 * self.rem_mult as i64
    }
}

#[derive(Debug)]
struct TxIface {
    sock: SockId,
    local: IpAddr,
    iface: Option<IfIndex>,
    cf: IfaceOptions,
    users: u32,
}

#[derive(Debug)]
struct Request {
    slot: Option<u32>,
    opts: RequestOptions,
    state: State,
}

#[derive(Debug)]
struct Neighbor {
    cf: NeighborConfig,
    req: Option<ReqId>,
}

/// 运行统计。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Stats {
    /// 发送计时器的迟到时间。
    pub tx_late: Lateness,
    /// 检测计时器(超时)的迟到时间:断线检测比理论值多花的时间。
    pub hold_late: Lateness,
    pub rx: u64,
    pub tx: u64,
    pub rx_bad: u64,
    /// 因为到达上限被拒绝的请求。
    pub refused: u64,
}

pub struct Bfd {
    cf: Arc<BfdConfig>,
    limits: Limits,
    wall_base: i64,
    rng: Rng,
    ifs: IfTable,
    sessions: Vec<Option<Session>>,
    free: Vec<u32>,
    by_id: HashMap<u32, u32>,
    by_addr: HashMap<(IpAddr, IfIndex), u32>,
    ifaces: Vec<TxIface>,
    next_sock: u32,
    requests: HashMap<ReqId, Request>,
    neighbors: Vec<Neighbor>,
    next_internal: u64,
    timers: TimerHeap,
    out: VecDeque<Output>,
    tbf: Tbf,
    stats: Stats,
    /// 最早一个 `Session::recheck`;可能偏早,不会偏晚。
    recheck_at: Option<BTime>,
    /// Up 会话里最短的检测时间;可能偏短,不会偏长。醒晚了不到这么久的,一个会话都不用看。
    min_detect: i64,
    /// 醒着时顺手提前发的:离到点最多还差间隔的几分之一。0 为不提前。
    early: i64,
}

/// 见 [`Bfd::early`]:间隔的 5%。放宽会省更多醒来,但会话会慢慢并到同一拍上一起发。
const EARLY: i64 = 20;

fn tx_timer(slot: u32) -> u32 {
    slot * 2
}
fn hold_timer(slot: u32) -> u32 {
    slot * 2 + 1
}

fn merge(cf: &IfaceOptions, o: &RequestOptions) -> IfaceOptions {
    IfaceOptions {
        min_rx: o.min_rx.filter(|v| *v != 0).unwrap_or(cf.min_rx),
        min_tx: o.min_tx.filter(|v| *v != 0).unwrap_or(cf.min_tx),
        idle_tx: o.idle_tx.filter(|v| *v != 0).unwrap_or(cf.idle_tx),
        multiplier: o.multiplier.filter(|v| *v != 0).unwrap_or(cf.multiplier),
        passive: o.passive.unwrap_or(cf.passive),
        auth: o.auth.filter(|a| *a != AuthType::None).unwrap_or(cf.auth),
        passwords: o.passwords.clone().unwrap_or_else(|| cf.passwords.clone()),
    }
}

impl Bfd {
    /// `seed`:随机种子,用于会话编号与发送间隔的抖动。
    ///
    /// 接收套接字由调用方按配置在 3784(`accept_direct`)与 4784(`accept_multihop`)端口、
    /// 按 `accept_ipv4/6` 各开一个;`strict_bind` 时不开这些,改按 [`TxSocket::bound_rx`]。
    pub fn new(cf: Arc<BfdConfig>, limits: Limits, seed: u64, now: BTime) -> Self {
        let n = limits.sessions;
        let mut b = Bfd {
            ifs: IfTable::new(cf.vrf),
            limits,
            wall_base: 0,
            rng: Rng(seed),
            sessions: (0..n).map(|_| None).collect(),
            free: (0..n as u32).rev().collect(),
            by_id: HashMap::with_capacity(n),
            by_addr: HashMap::with_capacity(n),
            ifaces: Vec::with_capacity(64),
            next_sock: 0,
            requests: HashMap::with_capacity(limits.requests),
            neighbors: Vec::new(),
            next_internal: INTERNAL,
            timers: TimerHeap::new(n * 2),
            out: VecDeque::with_capacity(n * 2 + 64),
            tbf: Tbf::new(1, 5),
            stats: Stats::default(),
            recheck_at: None,
            min_detect: i64::MAX,
            early: EARLY,
            cf,
        };
        b.start_neighbors(now);
        b
    }

    /// 墙上时间换算:`BTime(0)` 对应的 UNIX 微秒数。只影响口令有效期。校时后重设。
    pub fn set_wall_base(&mut self, base: i64) {
        self.wall_base = base;
    }
    pub fn wall_base(&self) -> i64 {
        self.wall_base
    }

    pub fn config(&self) -> &Arc<BfdConfig> {
        &self.cf
    }
    /// `debug` 命令:只换调试开关。
    pub fn set_debug(&mut self, d: crate::util::Debug) {
        Arc::make_mut(&mut self.cf).debug = d;
    }
    pub fn stats(&self) -> &Stats {
        &self.stats
    }
    pub fn reset_stats(&mut self) {
        self.stats = Stats::default();
    }

    /// 下次必须调用 [`Bfd::poll`] 的时刻。
    pub fn next_deadline(&self) -> Option<BTime> {
        let t = self.timers.first().map(|t| t.0);
        [t, self.recheck_at].into_iter().flatten().min()
    }

    /// 本线程醒晚了 `late` 微秒(进程被停过、整机被抢占过、自己忙过头)。要在收包和 [`poll`](Self::poll) 之前调用。
    ///
    /// 停顿不短于检测时间的 Up 会话,这期间的“掉线”说明不了链路坏了:对端是因为收不到我们才断的,
    /// 或者报文根本没机会收。所以给一次宽限(检测时间,至少 [`RECHECK`]),期间照常收发、照常走状态,
    /// 只是掉线先不告诉请求方;回到 Up 就当没发生,到期还不是 Up 才报。期限定了就不再改。
    /// 对端主动停用(AdminDown)不等。回到 Up 并连续一个检测时间没再停顿,才有下一次。
    ///
    /// 与 BIRD 不同:它没有这一层,停顿后断不断取决于主线程取到的是哪个中间状态。
    pub fn stalled(&mut self, now: BTime, late: i64) {
        // 计时器总会晚几十微秒,所以几乎每次醒来都会走到这里
        if late < self.min_detect {
            return;
        }
        self.min_detect = i64::MAX;
        let mut n = 0;
        for s in self.sessions.iter_mut().flatten() {
            let detect = s.detect_time();
            if s.loc_state == State::Up {
                self.min_detect = self.min_detect.min(detect);
            }
            if s.recheck.is_some() || s.loc_state != State::Up || late < detect {
                continue;
            }
            let again = now < s.recheck_from;
            s.recheck_from = BTime(now.0 + detect);
            if again {
                continue;
            }
            let end = BTime(now.0 + detect.max(RECHECK));
            s.recheck = Some(end);
            self.recheck_at = Some(self.recheck_at.map_or(end, |t| t.min(end)));
            n += 1;
        }
        if n > 0 {
            let (name, secs) = (&self.cf.name, late as f64 / 1e6);
            let m = format!("{name}: This process was stalled for {secs:.1} s, rechecking {n} BFD sessions before reporting any as down");
            self.out.push_back(Output::Log(Level::Warn, m));
        }
    }

    /// 宽限到期:还不是 Up 的,这时才报掉线。
    fn recheck_expired(&mut self, now: BTime) {
        self.recheck_at = None;
        for s in self.sessions.iter_mut().flatten() {
            let Some(end) = s.recheck else { continue };
            if end > now {
                self.recheck_at = Some(self.recheck_at.map_or(end, |t| t.min(end)));
                continue;
            }
            s.recheck = None;
            if s.loc_state != State::Up {
                Self::release(&mut self.out, &mut self.requests, s, true);
            }
        }
    }

    /// 把压着的掉线告诉请求方。
    fn release(
        out: &mut VecDeque<Output>,
        requests: &mut HashMap<ReqId, Request>,
        s: &Session,
        down: bool,
    ) {
        for id in &s.requests {
            let Some(r) = requests.get_mut(id).filter(|r| r.state == State::Up) else {
                continue;
            };
            r.state = s.loc_state;
            if id.0 & INTERNAL == 0 {
                out.push_back(Output::Notify(Event {
                    id: *id,
                    state: s.loc_state,
                    diag: s.loc_diag,
                    down,
                }));
            }
        }
    }

    pub fn pop_output(&mut self) -> Option<Output> {
        self.out.pop_front()
    }

    /// 处理到点的计时器。**先收完套接字里已有的报文再调用**,否则本线程被耽误时会误判超时。
    pub fn poll(&mut self, now: BTime) {
        self.fire(now, true);
    }

    /// 同上,但遇到要判超时的就停下返回假:调用方去把套接字收空,再调 [`poll`](Self::poll)。
    /// 到点多半只是要发包,用不着每次都去收一遍。
    #[must_use]
    pub fn poll_sends(&mut self, now: BTime) -> bool {
        self.fire(now, false)
    }

    fn fire(&mut self, now: BTime, timeouts: bool) -> bool {
        while let Some((when, id)) = self.timers.first().filter(|t| t.0 <= now) {
            let slot = id / 2;
            let late = now.0 - when.0;
            if id % 2 == 1 {
                if !timeouts {
                    return false;
                }
                self.timers.stop(id);
                self.stats.hold_late.add(late);
                self.timeout(slot, now);
                continue;
            }
            let Some(s) = self.sessions[slot as usize].as_mut() else {
                self.timers.stop(id);
                continue;
            };
            self.stats.tx_late.add(late.min(now.0 - s.tx_set.0));
            // 对照 timers_fire():落后太多时从现在重新算,不补发
            let mut next = when.0 + s.tx_recur;
            if next <= now.0 {
                next = now.0 + s.tx_recur.max(1);
            }
            next += self.rng.below(s.tx_rand.saturating_add(1)) as i64;
            s.last_tx = Some(now);
            self.timers.set(id, BTime(next));
            self.send(slot, false, now);
        }
        if self.recheck_at.is_some_and(|t| t <= now) {
            if !timeouts {
                return false;
            }
            self.recheck_expired(now);
        }
        self.send_early(now);
        true
    }

    /// 反正已经醒了:把马上要到点的也发掉,省得再单独醒一次。
    ///
    /// 到点时刻仍是随机抽的,这里只提前一点点;离上次发出不足间隔的 75% 的不动(RFC 5880 第 6.8.7 节)。
    /// 只看最早到点的那些,遇到不能提前的就停。
    fn send_early(&mut self, now: BTime) {
        while let Some((when, id)) = self.timers.first() {
            let Some(s) = self.sessions[(id / 2) as usize].as_mut() else {
                return;
            };
            let most = (s.tx_interval() as i64).checked_div(self.early);
            if id % 2 == 1
                || most.is_none_or(|m| when.0 - now.0 > m)
                || s.last_tx.is_none_or(|l| now.0 - l.0 < s.tx_recur)
            {
                return;
            }
            let next = now.0 + s.tx_recur.max(1);
            s.last_tx = Some(now);
            let next = next + self.rng.below(s.tx_rand.saturating_add(1)) as i64;
            self.timers.set(id, BTime(next));
            self.send(id / 2, false, now);
        }
    }

    pub fn command(&mut self, now: BTime, c: Command) {
        match c {
            Command::Request {
                id,
                addr,
                local,
                iface,
                opts,
            } => self.request(id, addr, local, iface, opts, now),
            Command::Update { id, opts } => {
                let Some(r) = self.requests.get_mut(&id) else {
                    return;
                };
                if r.opts != opts {
                    r.opts = opts;
                    if let Some(slot) = r.slot {
                        self.reconfigure_session(slot, now);
                    }
                }
            }
            Command::Cancel(id) => self.cancel(id),
            Command::Iface(ev) => {
                let ch = self.ifs.apply(&ev);
                if ch
                    .iter()
                    .any(|c| !matches!(c, IfChange::Mtu(_) | IfChange::Link(_)))
                {
                    self.check_neighbors(now);
                }
            }
        }
    }

    pub fn rx(&mut self, now: BTime, r: Rx<'_>) {
        self.stats.rx += 1;
        if let Err((d, v)) = self.receive(now, &r) {
            self.stats.rx_bad += 1;
            let name = &self.cf.name;
            if let Some(m) = self.tbf.limit(now, || {
                format!("{name}: Bad packet from {} - {d} ({v})", r.src)
            }) {
                self.out.push_back(Output::Log(Level::Remote, m));
            }
        }
    }

    fn receive(&mut self, now: BTime, r: &Rx<'_>) -> Result<(), (&'static str, u32)> {
        if !r.multihop {
            // 单跳必须能证明对方直连(RFC 5881 第 5 节);取不到 TTL 也拒绝
            let ttl = r.ttl.unwrap_or(0);
            if ttl < 255 {
                return Err(("wrong TTL", ttl as u32));
            }
        }
        let mut p = Packet::copy(r.data);
        let c = packet::parse(&mut p)?;
        let slot = if c.rcv_id != 0 {
            *self
                .by_id
                .get(&c.rcv_id)
                .ok_or(("unknown session id", c.rcv_id))?
        } else {
            if c.state > State::Down as u8 {
                return Err(("invalid init state", c.state as u32));
            }
            let ix = if r.multihop { IfIndex(0) } else { r.iface };
            // 没有对应的会话:不记日志
            let Some(&slot) = self.by_addr.get(&(r.src, ix)) else {
                return Ok(());
            };
            slot
        };
        let Some(s) = self.sessions[slot as usize].as_mut() else {
            return Ok(());
        };
        // 会话编号是对方报的,不能当作来源的证明:不核对的话,远处的人猜中编号,
        // 从不查 TTL 的多跳端口就能驱动单跳会话
        if r.multihop != s.ifindex.is_none() {
            return Err(("wrong port for session", s.loc_id));
        }
        if s.ifindex.is_some_and(|i| i != r.iface) {
            return Err(("wrong interface for session", r.iface.0));
        }
        // 单跳不核对源地址:TTL 与接口已证明对方直连,而对方可能用同一接口上的另一个地址应答。
        // 多跳没有别的凭据,必须核对;日志写明两个地址,便于看出是配置没对齐
        if r.multihop && s.addr != r.src {
            self.stats.rx_bad += 1;
            let (name, addr) = (&self.cf.name, s.addr);
            let m = self.tbf.limit(now, || {
                format!(
                    "{name}: Bad packet from {} - wrong source address, session expects {addr}",
                    r.src
                )
            });
            self.out.extend(m.map(|m| Output::Log(Level::Remote, m)));
            return Ok(());
        }
        if c.rcv_id == 0 && s.loc_state == State::Up && c.snd_id != s.rem_id {
            return Err(("mismatched remote id", c.snd_id));
        }
        let wall = self.wall_base + now.0;
        if let Err(e) = packet::verify(&p, &s.cf, &mut s.csn, s.detect_mult, wall) {
            self.stats.rx_bad += 1;
            let (name, addr) = (&self.cf.name, s.addr);
            let m = self.tbf.limit(now, || match e {
                AuthError::Plain(d, v) => {
                    format!("{name}: Authentication failed for {addr} - {d} ({v})")
                }
                AuthError::Csn { rcv, old } => format!(
                    "{name}: Authentication failed for {addr} - wrong sequence number (rcv {rcv}, old {old})"
                ),
            });
            self.out.extend(m.map(|m| Output::Log(Level::Auth, m)));
            return Ok(());
        }
        let old_tx = s.des_min_tx_int;
        let old_rx = s.rem_min_rx;
        s.rem_id = c.snd_id;
        s.rem_state = State::from_bits(c.state);
        s.rem_diag = Diag(c.diag);
        s.rem_demand = c.flags & F_DEMAND != 0;
        s.rem_min_tx = c.min_tx;
        s.rem_min_rx = c.min_rx;
        s.rem_mult = c.mult;
        if s.rem_state == State::AdminDown && s.recheck.take().is_some() && s.loc_state != State::Up
        {
            Self::release(&mut self.out, &mut self.requests, s, false);
        }
        if self.cf.debug.packets {
            let m = format!(
                "{}: CTL received from {} [{}{}]",
                self.cf.name,
                r.src,
                s.rem_state.as_str(),
                fmt_flags(c.flags)
            );
            self.out.push_back(Output::Log(Level::Trace, m));
        }
        self.process(slot, c.flags, old_tx, old_rx, now);
        Ok(())
    }

    /// `bfd_session_process_ctl()`
    fn process(&mut self, slot: u32, flags: u8, old_tx: u32, old_rx: u32, now: BTime) {
        let Some(s) = self.sessions[slot as usize].as_mut() else {
            return;
        };
        if s.poll_active != 0 && flags & F_FINAL != 0 {
            let done = s.poll_active & !s.poll_scheduled;
            if done & POLL_TX != 0 {
                s.des_min_tx_int = s.des_min_tx_new;
            }
            if done & POLL_RX != 0 {
                s.req_min_rx_int = s.req_min_rx_new;
            }
            s.poll_active = s.poll_scheduled;
            s.poll_scheduled = 0;
        }
        if s.des_min_tx_int != old_tx || s.rem_min_rx != old_rx {
            Self::update_tx_interval(s, slot, &mut self.timers, now);
        }
        s.last_rx = Some(now);
        Self::update_detection(s, slot, &mut self.timers);
        use State::*;
        let next = match (s.loc_state, s.rem_state) {
            (AdminDown, _) => return,
            (Down, Down) => Some((Init, Diag::NOTHING)),
            (Down, Init) => Some((Up, Diag::NOTHING)),
            (State::Init, AdminDown) => Some((Down, Diag::NEIGHBOR_DOWN)),
            (State::Init, State::Init | Up) => Some((Up, Diag::NOTHING)),
            (Up, AdminDown | Down) => Some((Down, Diag::NEIGHBOR_DOWN)),
            _ => None,
        };
        if let Some((st, d)) = next {
            self.set_state(slot, st, d, now);
        }
        // 对端的间隔、倍数,或刚到 Up,都可能让最短的变短
        if let Some(s) = self.sessions[slot as usize].as_ref() {
            if s.loc_state == State::Up {
                self.min_detect = self.min_detect.min(s.detect_time());
            }
        }
        self.control_tx(slot, false, now);
        if flags & F_POLL != 0 {
            self.send(slot, true, now);
        }
    }

    fn update_tx_interval(s: &mut Session, slot: u32, t: &mut TimerHeap, now: BTime) {
        let i = s.tx_interval();
        let lo = i - i / 4;
        let hi = i - i / 10;
        s.tx_recur = lo as i64;
        s.tx_rand = hi - lo;
        if let Some(l) = s.last_tx {
            t.set(tx_timer(slot), BTime(l.0 + lo as i64));
            s.tx_set = now;
        }
    }

    fn update_detection(s: &Session, slot: u32, t: &mut TimerHeap) {
        if let Some(l) = s.last_rx {
            t.set(hold_timer(slot), BTime(l.0 + s.detect_time()));
        }
    }

    fn control_tx(&mut self, slot: u32, reset: bool, now: BTime) {
        let Some(s) = self.sessions[slot as usize].as_mut() else {
            return;
        };
        let id = tx_timer(slot);
        let stop = (s.passive && s.rem_id == 0)
            || (s.rem_demand
                && s.poll_active == 0
                && s.loc_state == State::Up
                && s.rem_state == State::Up)
            || s.rem_min_rx == 0;
        if stop {
            self.timers.stop(id);
            s.last_tx = None;
        } else if reset || self.timers.get(id).is_none() {
            s.last_tx = None;
            self.timers.set(id, now);
        }
    }

    fn request_poll(&mut self, slot: u32, what: u8, now: BTime) {
        let Some(s) = self.sessions[slot as usize].as_mut() else {
            return;
        };
        if s.rem_id == 0 {
            return;
        }
        s.poll_scheduled |= what;
        if s.poll_active != 0 {
            return;
        }
        s.poll_active = s.poll_scheduled;
        s.poll_scheduled = 0;
        self.control_tx(slot, true, now);
    }

    fn set_min_tx(&mut self, slot: u32, v: u32, now: BTime) {
        let Some(s) = self.sessions[slot as usize].as_mut() else {
            return;
        };
        if v == s.des_min_tx_new {
            return;
        }
        s.des_min_tx_new = v;
        // 会话已建立时,放慢发送要等对方确认
        if s.loc_state != State::Up || v < s.des_min_tx_int {
            s.des_min_tx_int = v;
            Self::update_tx_interval(s, slot, &mut self.timers, now);
        }
        self.request_poll(slot, POLL_TX, now);
    }

    fn set_min_rx(&mut self, slot: u32, v: u32, now: BTime) {
        let Some(s) = self.sessions[slot as usize].as_mut() else {
            return;
        };
        if v == s.req_min_rx_new {
            return;
        }
        s.req_min_rx_new = v;
        // 会话已建立时,缩短检测时间要等对方确认
        if s.loc_state != State::Up || v > s.req_min_rx_int {
            s.req_min_rx_int = v;
            Self::update_detection(s, slot, &mut self.timers);
            self.min_detect = self.min_detect.min(s.detect_time());
        }
        self.request_poll(slot, POLL_RX, now);
    }

    fn timeout(&mut self, slot: u32, now: BTime) {
        let Some(s) = self.sessions[slot as usize].as_mut() else {
            return;
        };
        let addr = s.addr;
        s.rem_state = State::Down;
        s.rem_id = 0;
        s.rem_min_tx = 0;
        s.rem_min_rx = 1;
        s.rem_demand = false;
        s.rem_mult = 0;
        s.csn.rx = None;
        s.poll_active = 0;
        s.poll_scheduled = 0;
        self.trace(|| format!("Session to {addr} expired"));
        self.set_state(slot, State::Down, Diag::TIMEOUT, now);
        self.control_tx(slot, true, now);
    }

    fn set_state(&mut self, slot: u32, st: State, diag: Diag, now: BTime) {
        let Some(s) = self.sessions[slot as usize].as_mut() else {
            return;
        };
        let old = s.loc_state;
        if old == st {
            return;
        }
        let (addr, rem) = (s.addr, s.rem_state);
        s.loc_state = st;
        s.loc_diag = diag;
        s.since = now;
        if st == State::Up && s.recheck.take().is_some() {
            s.recheck_from = BTime(now.0 + s.detect_time());
        }
        let hold = s.recheck.is_some();
        for id in &s.requests {
            if let Some(r) = self.requests.get_mut(id) {
                if hold && r.state == State::Up {
                    continue;
                }
                Self::notify(&mut self.out, *id, r, st, rem, diag);
            }
        }
        let (tx, idle) = (s.cf.min_tx, s.cf.idle_tx);
        self.trace(|| {
            format!(
                "Session to {addr} changed state from {} to {}",
                old.as_str(),
                st.as_str()
            )
        });
        if st == State::Up {
            self.set_min_tx(slot, tx, now);
        }
        if old == State::Up {
            self.set_min_tx(slot, idle, now);
        }
    }

    fn notify(
        out: &mut VecDeque<Output>,
        id: ReqId,
        r: &mut Request,
        state: State,
        remote: State,
        diag: Diag,
    ) {
        let old = std::mem::replace(&mut r.state, state);
        if old == state || id.0 & INTERNAL != 0 {
            return;
        }
        out.push_back(Output::Notify(Event {
            id,
            state,
            diag,
            down: old == State::Up && state == State::Down && remote != State::AdminDown,
        }));
    }

    fn send(&mut self, slot: u32, fin: bool, now: BTime) {
        let Some(s) = self.sessions[slot as usize].as_mut() else {
            return;
        };
        let flags = if fin {
            F_FINAL
        } else if s.poll_active != 0 {
            F_POLL
        } else {
            0
        };
        let mut pkt = packet::encode(&Ctl {
            diag: s.loc_diag.0,
            state: s.loc_state as u8,
            flags,
            mult: s.detect_mult,
            snd_id: s.loc_id,
            rcv_id: s.rem_id,
            min_tx: s.des_min_tx_new,
            min_rx: s.req_min_rx_new,
        });
        let wall = self.wall_base + now.0;
        let ok = packet::sign(&mut pkt, &s.cf, &mut s.csn, now.0, wall);
        let (sock, dst, st) = (s.sock, s.addr, s.loc_state);
        if !ok {
            let name = &self.cf.name;
            let m = self.tbf.limit(now, || {
                format!("{name}: No suitable password found for authentication")
            });
            self.out.extend(m.map(|m| Output::Log(Level::Error, m)));
        }
        if self.cf.debug.packets {
            let m = format!(
                "{}: Sending CTL to {dst} [{}{}]",
                self.cf.name,
                st.as_str(),
                fmt_flags(pkt.bytes()[1])
            );
            self.out.push_back(Output::Log(Level::Trace, m));
        }
        self.stats.tx += 1;
        self.out.push_back(Output::Send { sock, dst, pkt });
    }

    fn trace(&mut self, f: impl FnOnce() -> String) {
        if self.cf.debug.events {
            let m = format!("{}: {}", self.cf.name, f());
            self.out.push_back(Output::Log(Level::Trace, m));
        }
    }

    // ---- 请求 ----

    fn request(
        &mut self,
        id: ReqId,
        addr: IpAddr,
        local: IpAddr,
        iface: Option<IfIndex>,
        opts: RequestOptions,
        now: BTime,
    ) {
        if self.requests.contains_key(&id) {
            self.cancel(id);
        }
        let key = (addr, iface.unwrap_or_default());
        let found = self.by_addr.get(&key).copied();
        let full = self.requests.len() >= self.limits.requests
            || (found.is_none() && self.free.is_empty());
        if full {
            self.stats.refused += 1;
            let m = format!(
                "{}: Too many sessions, request for {addr} refused",
                self.cf.name
            );
            self.out.push_back(Output::Log(Level::Error, m));
            if id.0 & INTERNAL == 0 {
                self.out.push_back(Output::Notify(Event {
                    id,
                    state: State::AdminDown,
                    diag: Diag::NOTHING,
                    down: false,
                }));
            }
            return;
        }
        let Some(slot) = found.or_else(|| self.add_session(addr, local, iface, &opts, now)) else {
            return;
        };
        let mut r = Request {
            slot: Some(slot),
            opts,
            state: State::AdminDown,
        };
        if let Some(s) = self.sessions[slot as usize].as_mut() {
            s.requests.push(id);
            Self::notify(
                &mut self.out,
                id,
                &mut r,
                s.loc_state,
                s.rem_state,
                s.loc_diag,
            );
        }
        self.requests.insert(id, r);
    }

    fn cancel(&mut self, id: ReqId) {
        let Some(slot) = self.requests.remove(&id).and_then(|r| r.slot) else {
            return;
        };
        if let Some(s) = self.sessions[slot as usize].as_mut() {
            s.requests.retain(|r| *r != id);
            if s.requests.is_empty() {
                self.remove_session(slot);
            }
        }
    }

    fn iface_options(cf: &BfdConfig, ifs: &IfTable, iface: Option<IfIndex>) -> IfaceOptions {
        match iface {
            None => cf.multihop.clone(),
            Some(ix) => ifs.get(ix).and_then(|i| {
                let hit = |p: &&(IfacePattern, IfaceOptions)| p.0.matches(i, None);
                cf.ifaces.iter().find(hit).map(|p| p.1.clone())
            }),
        }
        .unwrap_or_default()
    }

    fn get_iface(&mut self, local: IpAddr, iface: Option<IfIndex>) -> usize {
        if let Some(i) = self
            .ifaces
            .iter()
            .position(|i| i.local == local && i.iface == iface)
        {
            self.ifaces[i].users += 1;
            return i;
        }
        let sock = SockId(self.next_sock);
        self.next_sock = self.next_sock.wrapping_add(1);
        self.out.push_back(Output::Open(TxSocket {
            id: sock,
            local,
            iface,
            dport: if iface.is_some() {
                CONTROL_PORT
            } else {
                MULTIHOP_PORT
            },
            ttl: iface.map(|_| 255),
            bound_rx: self.cf.strict_bind,
        }));
        self.ifaces.push(TxIface {
            sock,
            local,
            iface,
            cf: Self::iface_options(&self.cf, &self.ifs, iface),
            users: 1,
        });
        self.ifaces.len() - 1
    }

    fn add_session(
        &mut self,
        addr: IpAddr,
        local: IpAddr,
        iface: Option<IfIndex>,
        opts: &RequestOptions,
        now: BTime,
    ) -> Option<u32> {
        let slot = self.free.pop()?;
        let i = self.get_iface(local, iface);
        let sock = self.ifaces[i].sock;
        let cf = merge(&self.ifaces[i].cf, opts);
        let mut id = self.rng.next_u32();
        while id == 0 || self.by_id.contains_key(&id) {
            id = id.wrapping_add(1);
        }
        let mut s = Session {
            addr,
            ifindex: iface,
            sock,
            passive: cf.passive,
            poll_active: 0,
            poll_scheduled: 0,
            loc_state: State::Down,
            rem_state: State::Down,
            loc_diag: Diag::NOTHING,
            rem_diag: Diag::NOTHING,
            loc_id: id,
            rem_id: 0,
            des_min_tx_int: cf.idle_tx,
            des_min_tx_new: cf.idle_tx,
            req_min_rx_int: cf.min_rx,
            req_min_rx_new: cf.min_rx,
            rem_min_tx: 0,
            rem_min_rx: 1,
            rem_demand: false,
            detect_mult: cf.multiplier,
            rem_mult: 0,
            last_tx: None,
            tx_set: now,
            last_rx: None,
            tx_recur: 0,
            tx_rand: 0,
            requests: Vec::with_capacity(4),
            since: now,
            csn: Csn {
                tx: self.rng.next_u32(),
                ..Csn::default()
            },
            cf,
            recheck: None,
            recheck_from: now,
        };
        Self::update_tx_interval(&mut s, slot, &mut self.timers, now);
        self.by_id.insert(id, slot);
        self.by_addr.insert((addr, iface.unwrap_or_default()), slot);
        self.sessions[slot as usize] = Some(s);
        self.control_tx(slot, true, now);
        self.trace(|| format!("Session to {addr} added"));
        Some(slot)
    }

    fn remove_session(&mut self, slot: u32) {
        let Some(s) = self.sessions[slot as usize].take() else {
            return;
        };
        self.timers.stop(tx_timer(slot));
        self.timers.stop(hold_timer(slot));
        self.by_id.remove(&s.loc_id);
        self.by_addr
            .remove(&(s.addr, s.ifindex.unwrap_or_default()));
        self.free.push(slot);
        if let Some(i) = self.ifaces.iter().position(|i| i.sock == s.sock) {
            self.ifaces[i].users -= 1;
            if self.ifaces[i].users == 0 {
                self.ifaces.remove(i);
                self.out.push_back(Output::Close(s.sock));
            }
        }
        self.trace(|| format!("Session to {} removed", s.addr));
    }

    fn reconfigure_session(&mut self, slot: u32, now: BTime) {
        let Some(s) = self.sessions[slot as usize].as_mut() else {
            return;
        };
        let (Some(r), Some(i)) = (
            s.requests.first().and_then(|id| self.requests.get(id)),
            self.ifaces.iter().find(|i| i.sock == s.sock),
        ) else {
            return;
        };
        s.cf = merge(&i.cf, &r.opts);
        let tx = if s.loc_state == State::Up {
            s.cf.min_tx
        } else {
            s.cf.idle_tx
        };
        let (rx, addr) = (s.cf.min_rx, s.addr);
        self.set_min_tx(slot, tx, now);
        self.set_min_rx(slot, rx, now);
        if let Some(s) = self.sessions[slot as usize].as_mut() {
            s.detect_mult = s.cf.multiplier;
            s.passive = s.cf.passive;
        }
        self.control_tx(slot, false, now);
        self.trace(|| format!("Session to {addr} reconfigured"));
    }

    // ---- 配置里的 neighbor ----

    fn start_neighbors(&mut self, now: BTime) {
        self.neighbors = self
            .cf
            .neighbors
            .iter()
            .map(|n| Neighbor {
                cf: n.clone(),
                req: None,
            })
            .collect();
        self.check_neighbors(now);
    }

    /// 多跳的立即建;单跳的在对端直连时建,不直连时撤。
    fn check_neighbors(&mut self, now: BTime) {
        for i in 0..self.neighbors.len() {
            let n = &self.neighbors[i];
            let c = n.cf.clone();
            let want = if c.multihop {
                c.local.map(|l| (l, None))
            } else {
                let ix = match &c.iface {
                    None => Some(None),
                    Some(name) => self
                        .ifs
                        .iter()
                        .find(|i| i.name == *name)
                        .map(|i| Some(i.index)),
                };
                ix.and_then(|ix| self.ifs.neigh(c.addr, ix, false))
                    .filter(|(_, s, _)| *s > SCOPE_HOST)
                    .and_then(|(ix, _, a)| Some((c.local.or(a.map(|a| a.ip))?, Some(ix))))
            };
            match (want, n.req) {
                (Some((local, iface)), None) => {
                    let id = ReqId(self.next_internal);
                    self.next_internal += 1;
                    self.neighbors[i].req = Some(id);
                    self.request(id, c.addr, local, iface, RequestOptions::default(), now);
                }
                (None, Some(id)) => {
                    self.neighbors[i].req = None;
                    self.cancel(id);
                }
                _ => {}
            }
        }
    }

    /// 换配置。返回 `false` 表示必须重启实例(与 bird 的判断相同)。
    pub fn reconfigure(&mut self, now: BTime, new: Arc<BfdConfig>) -> bool {
        let o = &self.cf;
        if (
            o.accept_ipv4,
            o.accept_ipv6,
            o.accept_direct,
            o.accept_multihop,
        ) != (
            new.accept_ipv4,
            new.accept_ipv6,
            new.accept_direct,
            new.accept_multihop,
        ) || o.strict_bind != new.strict_bind
            || o.zero_udp6_checksum_rx != new.zero_udp6_checksum_rx
            || o.vrf != new.vrf
        {
            return false;
        }
        self.cf = new;
        for i in 0..self.ifaces.len() {
            let cf = Self::iface_options(&self.cf, &self.ifs, self.ifaces[i].iface);
            if cf == self.ifaces[i].cf {
                continue;
            }
            self.ifaces[i].cf = cf;
            let sock = self.ifaces[i].sock;
            for slot in 0..self.sessions.len() {
                if self.sessions[slot].as_ref().is_some_and(|s| s.sock == sock) {
                    self.reconfigure_session(slot as u32, now);
                }
            }
        }
        let old = std::mem::take(&mut self.neighbors);
        for n in old {
            if self.cf.neighbors.contains(&n.cf) {
                self.neighbors.push(n);
            } else if let Some(id) = n.req {
                self.cancel(id);
            }
        }
        for c in self.cf.neighbors.clone() {
            if !self.neighbors.iter().any(|n| n.cf == c) {
                self.neighbors.push(Neighbor { cf: c, req: None });
            }
        }
        self.check_neighbors(now);
        true
    }

    /// 停掉实例:关闭套接字,各请求方得到 AdminDown(不算断线)。不向对端发 AdminDown,与 bird 相同。
    pub fn shutdown(&mut self) {
        for (id, r) in self.requests.iter_mut() {
            Self::notify(
                &mut self.out,
                *id,
                r,
                State::AdminDown,
                State::AdminDown,
                Diag::NOTHING,
            );
        }
        for i in self.ifaces.drain(..) {
            self.out.push_back(Output::Close(i.sock));
        }
        self.requests.clear();
        self.neighbors.clear();
        for slot in 0..self.sessions.len() as u32 {
            self.timers.stop(tx_timer(slot));
            self.timers.stop(hold_timer(slot));
            if self.sessions[slot as usize].take().is_some() {
                self.free.push(slot);
            }
        }
        self.by_id.clear();
        self.by_addr.clear();
    }

    // ---- 查看 ----

    /// `show bfd sessions` 的数据,写进调用方给的数组(先清空)。
    ///
    /// 数组由查询方按 [`Bfd::session_count`] 的量级预先分配好、随请求带来,再随回应带走:
    /// 这样 BFD 线程里既不分配也不释放,不会因为分配器内部的锁等别的线程。
    /// 次序与 bird 一样按会话编号的高 8 位;编号是随机的,次序没有含义。
    pub fn sessions_into(&self, q: &SessionQuery, now: BTime, out: &mut Vec<SessionInfo>) {
        out.clear();
        for (i, s) in self.sessions.iter().enumerate() {
            if let Some(s) = s.as_ref().filter(|s| q.matches(s.addr, s.ifindex)) {
                out.push(self.info(i as u32, s, now));
            }
        }
        out.sort_unstable_by_key(|s| (s.loc_id >> 24, s.loc_id));
    }

    pub fn session_count(&self) -> usize {
        self.by_id.len()
    }

    /// 同上,自己分配数组;不要在 BFD 线程里用。
    pub fn sessions(&self, q: &SessionQuery, now: BTime) -> Vec<SessionInfo> {
        let mut v = Vec::new();
        self.sessions_into(q, now, &mut v);
        v
    }

    fn info(&self, slot: u32, s: &Session, now: BTime) -> SessionInfo {
        let left = |t| self.timers.get(t).map(|w| (w.0 - now.0).max(0));
        SessionInfo {
            addr: s.addr,
            iface: s.ifindex,
            state: s.loc_state,
            remote_state: s.rem_state,
            since: s.since,
            diag: s.loc_diag,
            remote_diag: s.rem_diag,
            loc_id: s.loc_id,
            rem_id: s.rem_id,
            interval: if s.last_tx.is_some() {
                s.tx_interval() as i64
            } else {
                0
            },
            timeout: s.detect_time(),
            tx_left: left(tx_timer(slot)),
            detect_left: left(hold_timer(slot)),
            min_tx: s.des_min_tx_int,
            min_rx: s.req_min_rx_int,
            multiplier: s.detect_mult,
            remote_min_tx: s.rem_min_tx,
            remote_min_rx: s.rem_min_rx,
            remote_demand: s.rem_demand,
            remote_multiplier: s.rem_mult,
            auth: s.cf.auth,
            rx_csn: s.csn.rx,
            tx_csn: s.csn.tx,
        }
    }
}

/// `show bfd sessions` 的筛选条件。
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct SessionQuery {
    pub address: Option<Net>,
    pub iface: Option<IfIndex>,
    /// `Some(true)` 只要 IPv4,`Some(false)` 只要 IPv6。
    pub ipv4: Option<bool>,
    /// `Some(true)` 只要单跳,`Some(false)` 只要多跳。
    pub direct: Option<bool>,
}

impl SessionQuery {
    fn matches(&self, addr: IpAddr, iface: Option<IfIndex>) -> bool {
        self.address
            .as_ref()
            .is_none_or(|n| crate::ifs::in_net(addr, n))
            && (self.iface.is_none() || self.iface == iface)
            && self.ipv4.is_none_or(|v| v == addr.is_ipv4())
            && self.direct.is_none_or(|v| v == iface.is_some())
    }
}

/// 一条会话。时间单位微秒。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SessionInfo {
    pub addr: IpAddr,
    /// `None` 为多跳。名字由查询方查。
    pub iface: Option<IfIndex>,
    pub state: State,
    pub remote_state: State,
    pub since: BTime,
    pub diag: Diag,
    pub remote_diag: Diag,
    pub loc_id: u32,
    pub rem_id: u32,
    pub interval: i64,
    pub timeout: i64,
    pub tx_left: Option<i64>,
    pub detect_left: Option<i64>,
    pub min_tx: u32,
    pub min_rx: u32,
    pub multiplier: u8,
    pub remote_min_tx: u32,
    pub remote_min_rx: u32,
    pub remote_demand: bool,
    pub remote_multiplier: u8,
    pub auth: AuthType,
    pub rx_csn: Option<u32>,
    pub tx_csn: u32,
}

/// `show bfd sessions` 的表头(应答编号 1020,前面一行是 `<实例名>:`)。
pub const TABLE_HEADER: &str =
    "IP address                Interface  State      Since         Interval  Timeout";

impl SessionInfo {
    /// `show bfd sessions` 的一行。`iface` 是接口名(多跳时不看);
    /// `since` 由调用方按 `timeformat protocol` 排好。
    pub fn line(&self, iface: &str, since: &str) -> String {
        format!(
            "{:<25} {:<10} {:<10} {:<12}  {}  {}",
            self.addr.to_string(),
            self.iface.map_or("---", |_| iface),
            self.state.as_str(),
            since,
            fmt_time(self.interval, 7),
            fmt_time(self.timeout, 7)
        )
    }

    /// `show bfd sessions all` 的若干行,末尾有一个空行。
    pub fn detail(&self, iface: &str, since: &str) -> Vec<String> {
        let mut v = Vec::new();
        let mut a = |k: &str, x: String| v.push(format!("  {k:<21} {x}"));
        let t = |us: u32| fmt_time(us as i64, 0);
        a("Address:", self.addr.to_string());
        a("Interface:", self.iface.map_or("---", |_| iface).into());
        let kind = if self.iface.is_some() {
            "Direct"
        } else {
            "Multihop"
        };
        a("Session type:", kind.into());
        a("Session state:", self.state.as_str().into());
        a("Remote state:", self.remote_state.as_str().into());
        a("Last state change:", since.into());
        a("Local diagnostic:", self.diag.to_string());
        a("Remote diagnostic:", self.remote_diag.to_string());
        a("Local discriminator:", self.loc_id.to_string());
        a("Remote discriminator:", self.rem_id.to_string());
        if let Some(l) = self.tx_left {
            a(
                "Transmit timer:",
                format!("{} / {}", fmt_time(l, 0), fmt_time(self.interval, 0)),
            );
        }
        if let Some(l) = self.detect_left {
            a(
                "Detect timer:",
                format!("{} / {}", fmt_time(l, 0), fmt_time(self.timeout, 0)),
            );
        }
        let yn = |b| if b { "Yes" } else { "No" }.to_string();
        let mut sect = |h: &str, rows: Vec<(&str, String)>| {
            v.push(format!("  {h}:"));
            v.extend(rows.into_iter().map(|(k, x)| format!("    {k:<19} {x}")));
        };
        sect(
            "Local parameters",
            vec![
                ("Min TX interval:", t(self.min_tx)),
                ("Min RX interval:", t(self.min_rx)),
                ("Demand mode:", yn(false)),
                ("Multiplier:", self.multiplier.to_string()),
            ],
        );
        sect(
            "Remote parameters",
            vec![
                ("Min TX interval:", t(self.remote_min_tx)),
                ("Min RX interval:", t(self.remote_min_rx)),
                ("Demand mode:", yn(self.remote_demand)),
                ("Multiplier:", self.remote_multiplier.to_string()),
            ],
        );
        if self.auth != AuthType::None {
            let mut r = vec![("Type:", self.auth.as_str().to_string())];
            if let Some(c) = self.rx_csn {
                r.push(("RX CSN:", c.to_string()));
            }
            if self.auth != AuthType::Simple {
                r.push(("TX CSN:", self.tx_csn.to_string()));
            }
            sect("Authentication", r);
        }
        v.push(String::new());
        v
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
