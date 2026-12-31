//! BFD 线程,以及别的协议向它要会话的登记处 [`BfdHub`]。
//!
//! 硬要求:BFD 线程不等任何别的线程,会话稳定后不分配也不释放内存。为此:
//! - 会话请求放进 `BfdHub::ops`,BFD 线程只 `try_lock`,拿不到就过 0.5 毫秒再来;还没取走的由投递方合并;
//! - 状态写进每个请求自己的原子格子,再叫 `wake`(只许置标志位);
//! - 日志、查看结果、给主线程的通知走有界通道交给辅助线程 [`Relay`],由它去写文件、排版、释放;
//! - 交进来的 `Arc` 在登记处另留一份,由普通线程定期清理,最后一次释放就不会落在 BFD 线程上。
//!
//! 建立、删除会话和换配置时会分配,打开 `debug` 时每条日志也会。

use crate::dev::{device, shown_name};
use crate::msg::Msg;
use rbird_bfd::auth::Password;
use rbird_bfd::util::{Debug, Level as BLevel};
use rbird_bfd::{
    Bfd, BfdConfig, Command, Diag, Limits, Output, ReqId, RequestOptions, Rx, SessionInfo,
    SessionQuery, SockId, State, TxSocket, CONTROL_PORT, MULTIHOP_PORT, TABLE_HEADER,
};
use rbird_core::*;
use rbird_sys::iface::Snapshot;
use rbird_sys::log::{write, Level};
use rbird_sys::sock::{AddrFamily, DgramOpts, DgramSocket, SockOpts};
use rbird_sys::thread::{lock_stack, spawn as spawn_thread, Class, SchedPolicy};
use rbird_sys::{log, Event, Interest, Lane, Mailbox, Reactor, ReactorSize, TimerId, Token};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, sync_channel, Sender, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, TryLockError};
use std::time::{SystemTime, UNIX_EPOCH};

/// OSPF、BFD 报给主线程的。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IgpNotice {
    State(ProtoState),
    Channel(ChannelState),
    /// 完整下发做完了。
    Fed,
    /// 恢复期里:OSPF 学来的路由头一次算完、已送进路由表。假:算完之后邻居又断了,要重新等。
    Learnt(bool),
}

/// 线程启动时锁住这么多栈。
pub const STACK: usize = 128 * 1024;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// 墙上时间减去 `BTime` 的差,微秒。
pub fn wall_base() -> i64 {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let base = d.as_micros() as i64 - BTime::now().0;
    #[cfg(test)]
    let base = base + WALL_SHIFT.load(Ordering::Relaxed);
    base
}

/// 单测里当作系统校时:墙上时间一下子跳这么多微秒。
#[cfg(test)]
static WALL_SHIFT: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

/// 校时(往前、往回)之后,线程下一次醒来就得用上新时间,不等接口变化。`ask` 让它报现在用的差。
#[cfg(test)]
pub fn wall_follows(ask: &dyn Fn(Sender<i64>)) {
    // 两个线程的单测同时跑,跳变是全进程的
    static ONE: Mutex<()> = Mutex::new(());
    let _one = lock(&ONE);
    for s in [0, 3600, -86_400, 0] {
        WALL_SHIFT.store(s * 1_000_000, Ordering::Relaxed);
        let (tx, rx) = channel();
        ask(tx);
        let off = rx.recv().unwrap() - wall_base();
        assert!(off.abs() < 60_000_000, "跳 {s} 秒后差 {off} 微秒");
    }
}

pub fn family(a: IpAddr) -> AddrFamily {
    match a {
        IpAddr::V4(_) => AddrFamily::V4,
        IpAddr::V6(_) => AddrFamily::V6,
    }
}

/// 从旧快照到新快照要报的变化。
pub fn iface_changes(old: &Snapshot, new: &Snapshot) -> Vec<IfaceEvent> {
    let gone = old
        .iter()
        .filter(|o| !new.iter().any(|n| n.index == o.index))
        .map(|o| IfaceEvent::Gone(o.index));
    let changed = new.iter().filter(|n| {
        let was = old.iter().find(|o| o.index == n.index);
        !was.is_some_and(|o| Arc::ptr_eq(o, n) || o == *n)
    });
    gone.chain(changed.map(|n| IfaceEvent::Update(n.clone())))
        .collect()
}

// ---- 辅助线程 ----

/// 关键线程交出去、由辅助线程办的事。
pub enum Back {
    Log(BLevel, String),
    Notice(ProtoId, IgpNotice),
    Sessions(Sender<Option<Vec<SessionInfo>>>, Option<Vec<SessionInfo>>),
    Answer(Sender<bool>, bool),
}

/// 关键线程手里的一头。`give` 不加锁、不分配、不等待。
pub struct Relay {
    tx: SyncSender<Back>,
    wake: Mailbox<()>,
    /// 通道满时暂存不能丢的;日志直接丢并计数。
    held: VecDeque<Back>,
    lost: u64,
}

const RELAY: usize = 4096;

impl Relay {
    pub fn give(&mut self, b: Back) {
        if self.lost > 0 {
            let m = format!("{} log messages were lost", self.lost);
            if self.tx.try_send(Back::Log(BLevel::Warn, m)).is_ok() {
                self.lost = 0;
            }
        }
        // 先前的还没送走就排在它们后面,保住次序
        let r = match b {
            b if self.held.is_empty() => self.tx.try_send(b),
            b => Err(TrySendError::Full(b)),
        };
        match r {
            Ok(()) => self.wake.set_flag(0),
            Err(TrySendError::Full(Back::Log(..))) => self.lost += 1,
            Err(TrySendError::Full(b)) => self.held.push_back(b),
            Err(TrySendError::Disconnected(_)) => {}
        }
    }
    /// 再试着送暂存的。返回真表示还有剩,过一会儿再来。
    pub fn retry(&mut self) -> bool {
        while let Some(b) = self.held.pop_front() {
            if let Err(TrySendError::Full(b)) = self.tx.try_send(b) {
                self.held.push_front(b);
                break;
            }
            self.wake.set_flag(0);
        }
        !self.held.is_empty()
    }

    /// `tidy` 至少每 10 秒叫一次。
    pub fn spawn(
        name: &str,
        main: Mailbox<Msg>,
        policy: SchedPolicy,
        tidy: impl Fn() + Send + 'static,
    ) -> io::Result<Self> {
        let (tx, rx) = sync_channel(RELAY);
        let (mut r, wake) = Reactor::<()>::new(ReactorSize {
            queue: 1,
            flags: 1,
            preallocate: true,
        })?;
        let warn = |w: &str| log!(Warn, "{w}");
        spawn_thread(name, Class::Normal, policy, warn, move || {
            let mut ev = Vec::new();
            loop {
                let at = BTime(BTime::now().0 + 10_000_000);
                r.timers.set(TimerId(0), at);
                ev.clear();
                if let Err(e) = r.poll(&mut ev) {
                    log!(Err, "IGP helper: {e}");
                    return;
                }
                // 只用 try_recv:有接收方睡在通道上时,发送方才需要拿锁叫醒它
                while let Ok(b) = rx.try_recv() {
                    handle_back(&main, b);
                }
                tidy();
            }
        })?;
        Ok(Self {
            tx,
            wake,
            held: VecDeque::with_capacity(64),
            lost: 0,
        })
    }
}

fn handle_back(main: &Mailbox<Msg>, b: Back) {
    match b {
        Back::Log(l, m) => {
            let l = match l {
                BLevel::Debug => Level::Debug,
                BLevel::Trace => Level::Trace,
                BLevel::Info => Level::Info,
                BLevel::Remote => Level::Remote,
                BLevel::Warn => Level::Warn,
                BLevel::Error => Level::Err,
                BLevel::Auth => Level::Auth,
                BLevel::Bug => Level::Bug,
            };
            write(l, format_args!("{m}"));
        }
        // 主线程可能正等着本线程转交答复,所以不能反过来等它
        Back::Notice(p, n) => {
            if main.try_send(Lane::Control, Msg::Igp(p, n)).is_err() {
                log!(Bug, "main queue refused an IGP notice");
            }
        }
        // 等答复的人已经走了就算了
        Back::Sessions(tx, v) => drop(tx.send(v)),
        Back::Answer(tx, v) => drop(tx.send(v)),
    }
}

// ---- 登记处 ----

/// 要一个会话。
#[derive(Clone, Debug)]
pub struct BfdRequest {
    pub remote: IpAddr,
    /// 不写时:单跳取接口上同族的第一个地址,多跳由内核选。
    pub local: Option<IpAddr>,
    /// 单跳必填;多跳为 `None`。
    pub iface: Option<IfIndex>,
    /// 请求方协议的 VRF:`None` 没设,`Some(0)` 默认,其余为主设备编号。
    pub vrf: Option<IfIndex>,
    pub opts: RequestOptions,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BfdEvent {
    pub state: State,
    pub diag: Diag,
    /// 会话由 Up 掉下来,而且不是对方主动停用:按邻居失联处理。取走之前即使又恢复了也还在。
    pub down: bool,
}

type Wake = Arc<dyn Fn() + Send + Sync>;

/// 位 0–1 状态,位 2 掉过线,位 3 有新变化,位 8–15 诊断码。
struct Slot {
    v: AtomicU32,
    wake: Wake,
    /// 这个请求最近一次放进队列的是哪一项,见 [`Ops`]。只在队列的锁里读写。
    last: AtomicU64,
}
const DOWN: u32 = 4;
const FRESH: u32 = 8;

fn state_of(v: u32) -> State {
    match v & 3 {
        1 => State::Down,
        2 => State::Init,
        3 => State::Up,
        _ => State::AdminDown,
    }
}

impl Slot {
    fn put(&self, st: State, diag: Diag, down: bool) {
        let new = st as u32 | u32::from(diag.0) << 8 | FRESH | if down { DOWN } else { 0 };
        let mut old = self.v.load(Ordering::Relaxed);
        while let Err(v) = self.v.compare_exchange_weak(
            old,
            new | (old & DOWN),
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            old = v;
        }
        (self.wake)();
    }
    fn take(&self) -> Option<BfdEvent> {
        let v = self.v.fetch_and(!(FRESH | DOWN), Ordering::AcqRel);
        (v & FRESH != 0).then(|| BfdEvent {
            state: state_of(v),
            diag: Diag((v >> 8) as u8),
            down: v & DOWN != 0,
        })
    }
}

/// 一个请求;丢弃就是撤回。
pub struct BfdSub {
    hub: Arc<BfdHub>,
    id: u64,
    slot: Arc<Slot>,
}

impl BfdSub {
    /// 上次取过之后的变化。
    pub fn take(&self) -> Option<BfdEvent> {
        self.slot.take()
    }
    /// 会话还没建(没有 BFD 协议接它)时是 `AdminDown`。
    pub fn state(&self) -> State {
        state_of(self.slot.v.load(Ordering::Acquire))
    }
    pub fn update(&self, opts: RequestOptions) {
        self.hub.keep_passwords(&opts.passwords);
        self.hub.op(|q| {
            let last = &self.slot.last;
            let n = q.update(last.load(Ordering::Relaxed), self.id, opts);
            last.store(n, Ordering::Relaxed);
        });
    }
}

impl Drop for BfdSub {
    fn drop(&mut self) {
        let last = &self.slot.last;
        self.hub
            .op(|q| q.cancel(last.load(Ordering::Relaxed), self.id));
    }
}

enum Op {
    Add(u64, BfdRequest, Arc<Slot>),
    Update(u64, RequestOptions),
    Cancel(u64),
    /// 合并掉了的空位。
    Gone,
}

/// 还没被 BFD 线程取走的请求。
///
/// 同一个请求只留最后的样子:还没取走就撤回的,当没来过;换参数的改在原处。这样 BFD 线程停住时,排着的
/// 至多是没取走的请求加上要撤的旧会话,不随会话起落的次数涨。撤回的没有人在等,不用通知;同一对端、接口
/// 的别的请求是另外一项,照样会建、照样得到通知。
///
/// 不同请求之间的先后不能动:换请求时是先要新的再撤旧的,颠倒了会把好着的会话拆掉重建。所以合并掉的
/// 留个空位,攒多了再一起去掉;撤掉的那个后面还有人要同一个会话,就让后面的顶到它的位置:连换几次时,
/// 最早那个旧的是排在它后面撤的,它一走,会话就有一阵没人要了。
///
/// 这些全在投递方做:BFD 线程不分配也不释放。
#[derive(Default)]
struct Ops {
    /// 序号只增不减,所以按它能二分查找。
    list: Vec<(u64, Op)>,
    next: u64,
    gone: usize,
}

impl Ops {
    fn push(&mut self, o: Op) -> u64 {
        self.next += 1;
        self.list.push((self.next, o));
        self.next
    }
    /// 序号是 `n` 的在哪;已经取走的没有。
    fn find(&self, n: u64) -> Option<usize> {
        self.list.binary_search_by_key(&n, |x| x.0).ok()
    }
    /// 返回它现在是哪一项。
    fn update(&mut self, last: u64, id: u64, new: RequestOptions) -> u64 {
        let i = self.find(last);
        match i.map(|i| &mut self.list[i].1) {
            Some(Op::Add(_, spec, _)) => spec.opts = new,
            Some(Op::Update(_, opts)) => *opts = new,
            _ => return self.push(Op::Update(id, new)),
        }
        last
    }
    /// 第 `i` 项空出来了,原来要的是 `was`:后面第一个要同一个会话的顶上来。
    fn step_in(&mut self, i: usize, was: &BfdRequest) {
        let same = |x: &(u64, Op)| match &x.1 {
            Op::Add(_, q, _) => (q.remote, q.iface, q.vrf) == (was.remote, was.iface, was.vrf),
            _ => false,
        };
        let Some(j) = self.list[i..].iter().position(same) else {
            return;
        };
        let o = std::mem::replace(&mut self.list[i + j].1, Op::Gone);
        if let Op::Add(_, _, slot) = &o {
            // 以后换参数、撤回还要找得到它
            slot.last.store(self.list[i].0, Ordering::Relaxed);
        }
        self.list[i].1 = o;
    }
    fn cancel(&mut self, last: u64, id: u64) {
        let at = self.find(last);
        let old = at.map(|i| std::mem::replace(&mut self.list[i].1, Op::Gone));
        self.gone += usize::from(old.is_some());
        match (at, old) {
            (Some(i), Some(Op::Add(_, spec, _))) => self.step_in(i, &spec),
            _ => {
                self.push(Op::Cancel(id));
            }
        }
        if self.gone > 64 && self.gone > self.list.len() / 2 {
            self.list.retain(|x| !matches!(x.1, Op::Gone));
            self.gone = 0;
        }
    }
}

/// 留一份引用的东西。
enum Keep {
    Iface(Arc<Iface>),
    Ifaces(Snapshot),
    Slot(Arc<Slot>),
    Passwords(Arc<[Password]>),
    Config(Arc<BfdConfig>),
}

impl Keep {
    fn key(&self) -> usize {
        match self {
            Keep::Iface(a) => Arc::as_ptr(a) as usize,
            Keep::Ifaces(a) => Arc::as_ptr(a) as usize,
            Keep::Slot(a) => Arc::as_ptr(a) as usize,
            Keep::Passwords(a) => Arc::as_ptr(a).cast::<()>() as usize,
            Keep::Config(a) => Arc::as_ptr(a) as usize,
        }
    }
    fn in_use(&self) -> bool {
        1 < match self {
            Keep::Iface(a) => Arc::strong_count(a),
            Keep::Ifaces(a) => Arc::strong_count(a),
            Keep::Slot(a) => Arc::strong_count(a),
            Keep::Passwords(a) => Arc::strong_count(a),
            Keep::Config(a) => Arc::strong_count(a),
        }
    }
}

enum BfdMsg {
    Start(ProtoId, Arc<BfdConfig>, Sender<bool>),
    Stop(ProtoId),
    Reconfigure(ProtoId, Arc<BfdConfig>, Sender<bool>),
    Debug(ProtoId, Debug),
    Ifaces(Snapshot),
    Show(
        ProtoId,
        SessionQuery,
        Vec<SessionInfo>,
        Sender<Option<Vec<SessionInfo>>>,
    ),
    /// 这个实例现在用的墙上时间差。
    #[cfg(test)]
    Wall(ProtoId, Sender<i64>),
}

/// 全进程一份。`request` 任何线程都能调;其余方法只给主线程。
#[derive(Default)]
pub struct BfdHub {
    ops: Mutex<Ops>,
    next: AtomicU64,
    keep: Mutex<HashMap<usize, Keep>>,
    mb: OnceLock<Mailbox<BfdMsg>>,
    /// 现有会话数,`show` 按它预分配。
    sessions: AtomicUsize,
}

/// 标志位:`ops` 里有东西。
const OPS: u32 = 0;

impl BfdHub {
    /// `wake` 由 BFD 线程调,只许做 `Mailbox::set_flag`。
    ///
    /// 没有 BFD 协议能接时先挂着,有了自动建。相同 (对端, 接口) 的请求共用一个会话,
    /// 参数取最早那个的。
    pub fn request(self: &Arc<Self>, spec: BfdRequest, wake: Wake) -> BfdSub {
        let slot = Arc::new(Slot {
            v: AtomicU32::new(State::AdminDown as u32),
            wake,
            last: AtomicU64::new(0),
        });
        self.keep_passwords(&spec.opts.passwords);
        self.keep([Keep::Slot(slot.clone())]);
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.op(|q| {
            let n = q.push(Op::Add(id, spec, slot.clone()));
            slot.last.store(n, Ordering::Relaxed);
        });
        BfdSub {
            hub: self.clone(),
            id,
            slot,
        }
    }

    fn op<T>(&self, f: impl FnOnce(&mut Ops) -> T) -> T {
        let r = f(&mut lock(&self.ops));
        if let Some(m) = self.mb.get() {
            m.set_flag(OPS);
        }
        r
    }

    fn keep(&self, l: impl IntoIterator<Item = Keep>) {
        let mut g = lock(&self.keep);
        // 地址相同说明是同一个对象:登记处自己还拿着,地址不会被别人用掉
        g.extend(l.into_iter().map(|k| (k.key(), k)));
    }
    fn keep_passwords(&self, p: &Option<Arc<[Password]>>) {
        if let Some(p) = p {
            self.keep([Keep::Passwords(p.clone())]);
        }
    }
    fn keep_config(&self, c: &Arc<BfdConfig>) {
        let pw = c.ifaces.iter().map(|i| &i.1).chain(&c.multihop);
        self.keep(pw.map(|o| Keep::Passwords(o.passwords.clone())));
        self.keep([Keep::Config(c.clone())]);
    }
    fn tidy(&self) {
        // 先取出来再放手:释放不占着锁。一轮清不掉的(外层里还包着内层)下轮再清
        let dead: Vec<Keep> = {
            let mut g = lock(&self.keep);
            let k: Vec<usize> = g
                .iter()
                .filter(|(_, v)| !v.in_use())
                .map(|(k, _)| *k)
                .collect();
            k.iter().filter_map(|k| g.remove(k)).collect()
        };
        drop(dead);
    }

    // ---- 主线程用的 ----

    /// BFD 线程从不等主线程,可以等它腾出队列。
    fn send(&self, m: BfdMsg) {
        let r = self.mb.get().map(|b| b.send_wait(Lane::Control, m));
        if !matches!(r, Some(Ok(()))) {
            log!(Bug, "BFD thread is gone");
        }
    }
    /// 等它起来:挂着的请求都建成会话、日志都写完才返回,之后主线程再记 up,次序与 BIRD 一样。
    /// 配置用 `rbird_bfd::from_conf::config` 换算。假表示线程没了。
    pub fn start(&self, p: ProtoId, c: BfdConfig) -> bool {
        let c = Arc::new(c);
        self.keep_config(&c);
        let (tx, rx) = channel();
        self.send(BfdMsg::Start(p, c, tx));
        rx.recv().unwrap_or(false)
    }
    /// 停下后报 `State(Down)`。各请求方得到 `AdminDown`,请求留着等下一个实例。
    pub fn stop(&self, p: ProtoId) {
        self.send(BfdMsg::Stop(p));
    }
    /// 假表示要重启,什么都没改。
    pub fn reconfigure(&self, p: ProtoId, c: BfdConfig) -> bool {
        let c = Arc::new(c);
        self.keep_config(&c);
        let (tx, rx) = channel();
        self.send(BfdMsg::Reconfigure(p, c, tx));
        rx.recv().unwrap_or(false)
    }
    /// `flags` 是 `rbird_conf::debug` 的位。
    pub fn debug(&self, p: ProtoId, flags: u32) {
        self.send(BfdMsg::Debug(p, rbird_bfd::from_conf::debug(flags)));
    }
    pub fn ifaces(&self, s: Snapshot) {
        self.keep(s.iter().map(|i| Keep::Iface(i.clone())));
        self.keep([Keep::Ifaces(s.clone())]);
        self.send(BfdMsg::Ifaces(s));
    }

    /// `show bfd sessions` 里一个实例的输出(都是 1020 行)。`time` 按配置的格式写时刻。
    pub fn show(
        &self,
        p: ProtoId,
        name: &str,
        q: &rbird_cli::command::ShowBfd,
        ifs: &Snapshot,
        time: impl Fn(BTime) -> String,
    ) -> Vec<(u16, String)> {
        let sq = SessionQuery {
            address: q.address,
            iface: q.iface.as_ref().map(|n| {
                let i = ifs.iter().find(|i| i.name == *n);
                // 没有这个接口:给一个匹配不到的
                i.map_or(IfIndex(u32::MAX), |i| i.index)
            }),
            ipv4: q.ipv4.then_some(true).or(q.ipv6.then_some(false)),
            direct: q.direct.then_some(true).or(q.multihop.then_some(false)),
        };
        let n = self.sessions.load(Ordering::Relaxed) + 64;
        let (tx, rx) = channel();
        self.send(BfdMsg::Show(p, sq, Vec::with_capacity(n), tx));
        let Some(v) = rx.recv().ok().flatten() else {
            return vec![(1020, format!("{name}: is not up"))];
        };
        let mut out = vec![format!("{name}:")];
        if !q.all {
            out.push(TABLE_HEADER.into());
        }
        for s in v {
            let i = shown_name(s.iface, ifs);
            let t = time(s.since);
            if q.all {
                out.extend(s.detail(i, &t));
            } else {
                out.push(s.line(i, &t));
            }
        }
        out.into_iter().map(|l| (1020, l)).collect()
    }
}

// ---- BFD 线程 ----

struct Reg {
    spec: BfdRequest,
    slot: Arc<Slot>,
    /// 由哪个实例接着;`None` 是还挂着。
    at: Option<ProtoId>,
}

struct Inst {
    proto: ProtoId,
    name: String,
    b: Bfd,
    /// (套接字, 是不是多跳端口, `strict bind` 时属于哪个发送套接字)
    /// (套接字, 多跳, 属于哪个发送套接字)
    rx: Vec<(DgramSocket, bool, Option<SockId>)>,
    tx: HashMap<SockId, (DgramSocket, TxSocket)>,
    /// 设备还不在、没开成的;接口有变化时再试。状态机只要一次,不会再来要。
    want_rx: Vec<(AddrFamily, bool)>,
    want_tx: Vec<TxSocket>,
    /// 上次报发送错误的时刻。
    err_at: Option<BTime>,
}

struct Worker {
    r: Reactor<BfdMsg>,
    hub: Arc<BfdHub>,
    back: Relay,
    /// 按启动先后;请求交给第一个肯接的。
    insts: Vec<Inst>,
    /// 按请求先后。
    regs: BTreeMap<u64, Reg>,
    ifaces: Snapshot,
    ops: Vec<(u64, Op)>,
    ops_due: bool,
    /// 这一轮报了可读的接收套接字。
    ready: Vec<Token>,
}

/// 拿描述符当编号。关掉后号被别的套接字用上也不要紧,至多多收一次空的。
fn token(s: &DgramSocket) -> Token {
    Token(s.as_raw_fd() as u64)
}

impl Inst {
    fn receive(&mut self, which: impl Fn(Token) -> bool) {
        let mut buf = [0u8; 256];
        for (s, multihop, _) in self.rx.iter().filter(|r| which(token(&r.0))) {
            for _ in 0..RX_TURN {
                let p = match s.recv(&mut buf) {
                    Ok(p) => p,
                    Err(e) if e.kind() == io::ErrorKind::InvalidData => continue,
                    Err(_) => break,
                };
                let r = Rx {
                    multihop: *multihop,
                    iface: p.ifindex,
                    src: p.src,
                    ttl: p.ttl,
                    data: buf.get(p.start..p.end).unwrap_or(&[]),
                };
                self.b.rx(BTime::now(), r);
            }
        }
    }
}

/// 拿不到锁、通道满时隔多久再试,微秒。
const RETRY: i64 = 500;
/// 一轮每个套接字最多收多少个:被洪水冲时也要轮到计时器。
const RX_TURN: usize = 4096;

/// 起线程。`lock` 为真时把栈锁在内存里。
pub fn spawn(
    main: Mailbox<Msg>,
    policy: SchedPolicy,
    hub: &Arc<BfdHub>,
    lock: bool,
) -> io::Result<()> {
    let (r, mb) = Reactor::new(ReactorSize {
        queue: 1024,
        flags: 1,
        preallocate: true,
    })?;
    let h = hub.clone();
    let back = Relay::spawn("bfd-aux", main, policy, move || h.tidy())?;
    if hub.mb.set(mb).is_err() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    let w = Worker {
        r,
        hub: hub.clone(),
        back,
        insts: Vec::with_capacity(8),
        regs: BTreeMap::new(),
        ifaces: Arc::default(),
        ops: Vec::with_capacity(1024),
        // 起线程之前就有的请求
        ops_due: true,
        // 一次最多取这么多个事件
        ready: Vec::with_capacity(512),
    };
    let warn = |w: &str| log!(Warn, "{w}");
    spawn_thread("bfd", Class::Critical, policy, warn, move || w.run(lock))?;
    Ok(())
}

impl Worker {
    fn log(&mut self, l: BLevel, m: String) {
        self.back.give(Back::Log(l, m));
    }

    fn run(mut self, lock: bool) {
        if lock {
            if let Err(e) = lock_stack(STACK) {
                self.log(BLevel::Warn, format!("Cannot lock memory of BFD: {e}"));
            }
        }
        let mut ev = Vec::with_capacity(512);
        loop {
            if self.ops_due {
                self.take_ops();
            }
            let again = self.back.retry() || self.ops_due;
            let next = self.insts.iter().filter_map(|i| i.b.next_deadline()).min();
            let soon = again.then(|| BTime(BTime::now().0 + RETRY));
            match [next, soon].into_iter().flatten().min() {
                Some(t) => self.r.timers.set(TimerId(0), t),
                None => self.r.timers.cancel(TimerId(0)),
            }
            ev.clear();
            if let Err(e) = self.r.poll(&mut ev) {
                self.log(BLevel::Error, format!("BFD: {e}"));
                return;
            }
            // 每次醒来现取,系统校时之后口令的有效期当场按新时间算
            let wall = wall_base();
            for x in &mut self.insts {
                x.b.set_wall_base(wall);
            }
            // 要在收积压、判超时之前
            let stall = self.r.stall();
            if stall > 0 {
                let now = BTime::now();
                for x in &mut self.insts {
                    x.b.stalled(now, stall);
                }
            }
            self.ready.clear();
            for e in ev.drain(..) {
                match e {
                    Event::Io { token, .. } => self.ready.push(token),
                    Event::Flag(_) => self.ops_due = true,
                    Event::Msg(m) => self.msg(m),
                    Event::Timer(_) => {}
                }
            }
            self.turn();
        }
    }

    /// 收包、判超时、把要发的发掉。
    fn turn(&mut self) {
        for i in 0..self.insts.len() {
            let Some(x) = self.insts.get_mut(i) else {
                return;
            };
            let now = BTime::now();
            if !self.ready.is_empty() {
                x.receive(|t| self.ready.contains(&t));
            }
            // 要判超时的先把全部套接字收空:本线程被耽误过的话,对方的报文其实已经在里面,
            // 而一次醒来不保证报全。时刻在收之前就定好
            if !x.b.poll_sends(now) {
                x.receive(|_| true);
                x.b.poll(now);
            }
            self.outputs(i);
        }
    }

    fn outputs(&mut self, i: usize) {
        while let Some(o) = self.insts.get_mut(i).and_then(|x| x.b.pop_output()) {
            let Some(x) = self.insts.get_mut(i) else {
                return;
            };
            let err = match o {
                Output::Open(s) => open_tx(&self.r, &self.ifaces, x, s).err(),
                Output::Close(s) => {
                    x.tx.remove(&s);
                    x.want_tx.retain(|w| w.id != s);
                    x.rx.retain(|r| r.2 != Some(s));
                    None
                }
                Output::Send { sock, dst, pkt } => x.tx.get(&sock).and_then(|(k, s)| {
                    let ix = s.iface.unwrap_or_default();
                    // 发不出去就当丢包,对方会按超时处理。源地址要写明:只给出接口时,
                    // 内核会忽略 bind 的地址,改用接口的主地址
                    k.send_to(pkt.bytes(), dst, s.dport, Some(s.local), ix)
                        .err()
                        .filter(|e| e.kind() != io::ErrorKind::WouldBlock)
                }),
                Output::Notify(e) => {
                    if let Some(r) = self.regs.get(&e.id.0) {
                        r.slot.put(e.state, e.diag, e.down);
                    }
                    None
                }
                Output::Log(l, m) => {
                    self.back.give(Back::Log(l, m));
                    None
                }
            };
            if let Some(e) = err {
                let now = BTime::now();
                if x.err_at.is_none_or(|t| now.0 - t.0 > 1_000_000) {
                    x.err_at = Some(now);
                    let m = format!("{}: Socket error: {e}", x.name);
                    self.back.give(Back::Log(BLevel::Error, m));
                }
            }
        }
    }

    // ---- 请求 ----

    fn take_ops(&mut self) {
        let mut g = match self.hub.ops.try_lock() {
            Ok(g) => g,
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
            // 占着锁的是普通线程,原地转会不让它跑完
            Err(TryLockError::WouldBlock) => return,
        };
        std::mem::swap(&mut g.list, &mut self.ops);
        g.gone = 0;
        drop(g);
        self.ops_due = false;
        let mut ops = std::mem::take(&mut self.ops);
        let now = BTime::now();
        for (_, o) in ops.drain(..) {
            match o {
                Op::Gone => {}
                Op::Add(id, spec, slot) => {
                    let r = Reg {
                        spec,
                        slot,
                        at: None,
                    };
                    self.regs.insert(id, r);
                    self.place(id, now);
                }
                Op::Update(id, opts) => {
                    let Some(r) = self.regs.get_mut(&id) else {
                        continue;
                    };
                    r.spec.opts = opts.clone();
                    let at = r.at;
                    if let Some(x) = self.insts.iter_mut().find(|x| Some(x.proto) == at) {
                        let id = ReqId(id);
                        x.b.command(now, Command::Update { id, opts });
                    }
                }
                Op::Cancel(id) => {
                    let at = self.regs.remove(&id).and_then(|r| r.at);
                    if let Some(x) = self.insts.iter_mut().find(|x| Some(x.proto) == at) {
                        x.b.command(now, Command::Cancel(ReqId(id)));
                    }
                }
            }
        }
        self.ops = ops;
        self.flush();
    }

    /// `bfd_submit_request()`:交给第一个肯接的实例,都不接就挂着。
    fn place(&mut self, id: u64, now: BTime) {
        let Some(r) = self.regs.get_mut(&id) else {
            return;
        };
        r.at = None;
        let q = &r.spec;
        let hit = |x: &&mut Inst| x.b.config().accepts(q.remote, q.iface.is_some(), q.vrf);
        let Some(x) = self.insts.iter_mut().find(hit) else {
            return;
        };
        let v4 = q.remote.is_ipv4();
        let own = || {
            let i = self.ifaces.iter().find(|i| Some(i.index) == q.iface)?;
            i.addrs.iter().map(|a| a.ip).find(|a| a.is_ipv4() == v4)
        };
        let c = Command::Request {
            id: ReqId(id),
            addr: q.remote,
            local: q
                .local
                .or_else(own)
                .unwrap_or(family(q.remote).unspecified()),
            iface: q.iface,
            opts: q.opts.clone(),
        };
        r.at = Some(x.proto);
        x.b.command(now, c);
    }

    fn flush(&mut self) {
        for i in 0..self.insts.len() {
            self.outputs(i);
        }
        let n = self.insts.iter().map(|x| x.b.session_count()).sum();
        self.hub.sessions.store(n, Ordering::Relaxed);
    }

    // ---- 主线程的命令 ----

    fn msg(&mut self, m: BfdMsg) {
        let now = BTime::now();
        match m {
            BfdMsg::Start(p, c, tx) => {
                self.start(p, c, now);
                // 会话的日志先送出去
                self.flush();
                self.back.give(Back::Answer(tx, true));
                return;
            }
            BfdMsg::Stop(p) => self.stop(p, now),
            BfdMsg::Reconfigure(p, c, tx) => {
                let x = self.insts.iter_mut().find(|x| x.proto == p);
                let ok = x.is_some_and(|x| x.b.reconfigure(now, c));
                self.back.give(Back::Answer(tx, ok));
            }
            BfdMsg::Debug(p, d) => {
                if let Some(x) = self.insts.iter_mut().find(|x| x.proto == p) {
                    x.b.set_debug(d);
                }
            }
            #[cfg(test)]
            BfdMsg::Wall(p, tx) => {
                if let Some(x) = self.insts.iter().find(|x| x.proto == p) {
                    let _ = tx.send(x.b.wall_base());
                }
            }
            BfdMsg::Ifaces(s) => {
                let l = iface_changes(&self.ifaces, &s);
                self.ifaces = s;
                for x in &mut self.insts {
                    for e in &l {
                        x.b.command(now, Command::Iface(e.clone()));
                    }
                }
                for i in 0..self.insts.len() {
                    self.reopen(i);
                }
            }
            BfdMsg::Show(p, q, mut v, tx) => {
                let x = self.insts.iter().find(|x| x.proto == p);
                let r = x.map(|x| {
                    x.b.sessions_into(&q, now, &mut v);
                    v
                });
                self.back.give(Back::Sessions(tx, r));
                return;
            }
        }
        self.flush();
    }

    fn start(&mut self, p: ProtoId, c: Arc<BfdConfig>, now: BTime) {
        let seed = (wall_base() as u64)
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .wrapping_add(u64::from(p.0))
            ^ now.0 as u64;
        let mut x = Inst {
            proto: p,
            name: c.name.clone(),
            b: Bfd::new(c.clone(), Limits::default(), seed, now),
            rx: Vec::with_capacity(4),
            tx: HashMap::new(),
            want_rx: Vec::new(),
            want_tx: Vec::new(),
            err_at: None,
        };
        x.b.set_wall_base(wall_base());
        if !c.strict_bind {
            for (multihop, on) in [(false, c.accept_direct), (true, c.accept_multihop)] {
                for (af, yes) in [
                    (AddrFamily::V4, c.accept_ipv4),
                    (AddrFamily::V6, c.accept_ipv6),
                ] {
                    if !(on && yes) {
                        continue;
                    }
                    x.want_rx.push((af, multihop));
                }
            }
        }
        for i in self.ifaces.iter() {
            x.b.command(now, Command::Iface(IfaceEvent::Update(i.clone())));
        }
        self.insts.push(x);
        self.reopen(self.insts.len() - 1);
        // `bfd_take_requests()`:挂着的按先后来
        let wait: Vec<u64> = self
            .regs
            .iter()
            .filter(|(_, r)| r.at.is_none())
            .map(|(k, _)| *k)
            .collect();
        for id in wait {
            self.place(id, now);
        }
    }

    /// 别的 VRF 的接收套接字开、关端口共用;返回有没有这样的套接字。
    ///
    /// 不同 VRF 的 BFD 用同一个端口,没绑设备的那个会挡住别人,除非绑的那一刻两边都允许。用
    /// `SO_REUSEPORT`:内核只让同一用户的套接字共用,别的用户的进程挤不进来截报文;绑的设备不同,
    /// 也不会被归成一组分摊报文。绑完就关,平时仍是独占。没有哪个实例写 `vrf` 时没有"别的 VRF"。
    fn share_ports(&self, vrf: IfIndex, on: bool) -> bool {
        let other = |x: &&Inst| x.b.config().vrf.unwrap_or_default() != vrf;
        let mut any = false;
        for (s, _, owner) in self.insts.iter().filter(other).flat_map(|x| &x.rx) {
            any |= owner.is_none() && s.set_reuse_port(on).is_ok();
        }
        any
    }

    /// 这个 VRF 里是不是已经有实例在听这个端口。
    fn has_rx(&self, vrf: IfIndex, af: AddrFamily, multihop: bool) -> bool {
        let same = |x: &&Inst| x.b.config().vrf.unwrap_or_default() == vrf;
        let mut rx = self.insts.iter().filter(same).flat_map(|x| &x.rx);
        rx.any(|(s, mh, owner)| owner.is_none() && *mh == multihop && s.family() == af)
    }

    /// 打开还没开成的套接字。设备仍不在的继续留着;别的错误记日志后放弃,与 bird 相同。
    fn reopen(&mut self, i: usize) {
        let Some(x) = self.insts.get_mut(i) else {
            return;
        };
        let c = x.b.config().clone();
        let mut errors = Vec::new();
        let vrf = c.vrf.unwrap_or_default();
        // 设备不在就什么也不碰,接着等
        if let Ok(dev) = device(vrf, &self.ifaces) {
            let want = std::mem::take(&mut x.want_rx);
            let shared = !want.is_empty() && self.share_ports(vrf, true);
            for (af, mh) in want {
                // 内核碰到头一个允许共用的就放行,不再往后看,所以同一个 VRF 里开重了要自己拦:
                // 不带共用去绑,照样报占用
                let share = shared && !self.has_rx(vrf, af, mh);
                let s = open_rx(&self.r, &c, af, None, dev.as_deref(), mh, share);
                let s = s.and_then(|s| {
                    if share {
                        s.set_reuse_port(false)?;
                    }
                    Ok(s)
                });
                match (s, self.insts.get_mut(i)) {
                    (Ok(s), Some(x)) => x.rx.push((s, mh, None)),
                    (Err(e), _) => errors.push(e),
                    _ => {}
                }
            }
            if shared {
                self.share_ports(vrf, false);
            }
        }
        let Some(x) = self.insts.get_mut(i) else {
            return;
        };
        for s in std::mem::take(&mut x.want_tx) {
            errors.extend(open_tx(&self.r, &self.ifaces, x, s).err());
        }
        for e in errors {
            self.back.give(Back::Log(
                BLevel::Error,
                format!("{}: Socket error: {e}", c.name),
            ));
        }
    }

    fn stop(&mut self, p: ProtoId, now: BTime) {
        if let Some(i) = self.insts.iter().position(|x| x.proto == p) {
            if let Some(x) = self.insts.get_mut(i) {
                x.b.shutdown();
            }
            self.outputs(i);
            self.insts.remove(i);
            // `bfd_drop_requests()`:交给别的实例,没有就挂着
            let lost: Vec<u64> = self
                .regs
                .iter()
                .filter(|(_, r)| r.at == Some(p))
                .map(|(k, _)| *k)
                .collect();
            for id in lost {
                self.place(id, now);
            }
        }
        let n = IgpNotice::State(ProtoState::Down);
        self.back.give(Back::Notice(p, n));
    }
}

fn open_rx(
    r: &Reactor<BfdMsg>,
    c: &BfdConfig,
    af: AddrFamily,
    bind: Option<(IpAddr, IfIndex)>,
    dev: Option<&str>,
    multihop: bool,
    share: bool,
) -> io::Result<DgramSocket> {
    let o = DgramOpts {
        common: SockOpts {
            bind_dev: dev.map(str::to_string),
            scope: bind.map_or(IfIndex(0), |b| b.1),
            tos: Some(0xc0),
            priority: Some(7),
            ..Default::default()
        },
        bind: bind.map(|b| b.0),
        reuse_port: share,
        want_dst: true,
        want_ttl: !multihop,
        rcvbuf: 1 << 20,
        no_csum6: c.zero_udp6_checksum_rx,
        ..Default::default()
    };
    let port = if multihop {
        MULTIHOP_PORT
    } else {
        CONTROL_PORT
    };
    let s = DgramSocket::udp(af, port, &o)?;
    r.register(&s, token(&s), Interest::READ)?;
    Ok(s)
}

/// 设备不在时不打开:不绑定的套接字会收发到别的 VRF 里去。记下来等它出现,不算错误。
fn open_tx(r: &Reactor<BfdMsg>, ifs: &Snapshot, x: &mut Inst, s: TxSocket) -> io::Result<()> {
    let af = family(s.local);
    let want = s.iface.or(x.b.config().vrf).unwrap_or_default();
    let Ok(dev) = device(want, ifs) else {
        x.want_tx.push(s);
        return Ok(());
    };
    let dev = dev.as_deref();
    let o = DgramOpts {
        common: SockOpts {
            bind_dev: dev.map(str::to_string),
            scope: s.iface.unwrap_or_default(),
            ttl: s.ttl,
            tos: Some(0xc0),
            priority: Some(7),
            ..Default::default()
        },
        bind: Some(s.local),
        ..Default::default()
    };
    let from = 49152 + (BTime::now().0 as u64 % 16384) as u16;
    let k = DgramSocket::udp_port_range(af, 49152, 65535, from, &o)?;
    if s.bound_rx {
        let at = (s.local, s.iface.unwrap_or_default());
        let mh = s.iface.is_none();
        let c = x.b.config().clone();
        x.rx.push((
            open_rx(r, &c, af, Some(at), dev, mh, false)?,
            mh,
            Some(s.id),
        ));
    }
    x.tx.insert(s.id, (k, s));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn worker() -> Worker {
        let size = ReactorSize::default();
        let (main, _) = Reactor::<Msg>::new(size)
            .map(|(r, m)| (m, std::mem::forget(r)))
            .unwrap();
        let back = Relay::spawn("t", main, SchedPolicy::default(), || {}).unwrap();
        Worker {
            r: Reactor::new(size).unwrap().0,
            hub: Arc::default(),
            back,
            insts: Vec::new(),
            regs: BTreeMap::new(),
            ifaces: Arc::default(),
            ops: Vec::new(),
            ops_due: false,
            ready: Vec::new(),
        }
    }

    /// 配了 VRF 而设备不在:一个套接字都不开;设备出现后补开。
    #[test]
    fn a_missing_vrf_device_opens_nothing_until_it_appears() {
        let mut w = worker();
        let mut c = BfdConfig::new("b");
        // 用 lo 冒充 VRF 设备:它一定存在,绑定得上
        let lo = IfIndex(1);
        c.vrf = Some(lo);
        let now = BTime::now();
        w.start(ProtoId(1), Arc::new(c), now);
        assert!(w.insts[0].rx.is_empty(), "设备不在却开了接收套接字");
        assert!(!w.insts[0].want_rx.is_empty());
        let n = w.insts[0].want_rx.len();
        w.msg(BfdMsg::Ifaces(Arc::default()));
        assert_eq!(w.insts[0].want_rx.len(), n, "还是不在,接着等");
        let i = Iface {
            index: lo,
            name: "lo".into(),
            ..Iface::default()
        };
        w.msg(BfdMsg::Ifaces(Arc::new(vec![Arc::new(i)])));
        // 不管端口有没有被占,都已经真的去开过
        assert!(w.insts[0].want_rx.is_empty());
    }
    use std::sync::atomic::AtomicUsize;

    /// BFD 线程不动时会话反复起落、反复换参数:排着的不随次数涨;线程又动了以后,该在的都在、参数是最后的,
    /// 早先交过去的照样撤掉,先后不变。
    #[test]
    fn waiting_requests_are_merged() {
        let mut w = worker();
        let ask = |w: &Worker, k: u8| {
            let q = BfdRequest {
                remote: IpAddr::from([192, 0, 2, k]),
                local: None,
                iface: None,
                vrf: None,
                opts: Default::default(),
            };
            w.hub.request(q, Arc::new(|| {}))
        };
        let opts = |n: u32| RequestOptions {
            min_rx: Some(n),
            ..Default::default()
        };
        let mut subs: Vec<_> = (0..100).map(|k| ask(&w, k)).collect();
        w.take_ops();
        assert_eq!(w.regs.len(), 100);
        // 从这里起线程不动。每个都是先要新的,再放掉旧的,和会话重配置时一样
        for round in 0..300 {
            for k in 0..100u8 {
                subs[k as usize] = ask(&w, k);
                subs[k as usize].update(opts(round));
                subs[k as usize].update(opts(round + 1));
            }
        }
        {
            let g = lock(&w.hub.ops);
            let n = g.list.len();
            assert!(n <= 2 * (100 + 100) + 65, "排着 {n} 项");
            // 一上来那批各撤一次;来了又撤的都没了,每个对端只剩最后那个新请求
            let live = |f: fn(&Op) -> bool| g.list.iter().filter(|x| f(&x.1)).count();
            assert_eq!(live(|o| matches!(o, Op::Cancel(_))), 100);
            assert_eq!(live(|o| matches!(o, Op::Add(..))), 100);
            assert_eq!(live(|o| matches!(o, Op::Update(..))), 0);
            assert!(g.list.is_sorted_by_key(|x| x.0));
            // 每个对端都是先要新的再撤旧的:反过来的话,会话中间没人要,会被拆掉重建。
            // 头一批的编号是 0 到 99,正好是对端的最后一段
            let place = |f: &dyn Fn(&Op) -> bool| g.list.iter().position(|x| f(&x.1)).unwrap();
            for k in 0..100u8 {
                let ip = IpAddr::from([192, 0, 2, k]);
                let add = place(&|o| matches!(o, Op::Add(_, q, _) if q.remote == ip));
                let cancel = place(&|o| matches!(o, Op::Cancel(id) if *id == u64::from(k)));
                assert!(add < cancel, "对端 {k}:{add} {cancel}");
            }
        }
        w.take_ops();
        assert_eq!(w.regs.len(), 100);
        for s in &subs {
            let r = &w.regs[&s.id];
            assert_eq!(r.spec.opts, opts(300));
            assert!(Arc::ptr_eq(&r.slot, &s.slot), "通知要送到还在等的那个");
        }
        // 取走之后再换参数、撤回,都是新的一项
        subs[0].update(opts(7));
        subs[0].update(opts(8));
        subs.pop();
        assert_eq!(lock(&w.hub.ops).list.len(), 2);
        w.take_ops();
        assert_eq!(w.regs.len(), 99);
        assert_eq!(w.regs[&subs[0].id].spec.opts, opts(8));
        // 换过参数、还没取走就撤回:换参数的那一项不用了,撤回不能省
        subs[1].update(opts(9));
        subs.remove(1);
        w.take_ops();
        assert_eq!(w.regs.len(), 98);
        drop(subs);
        w.take_ops();
        assert!(w.regs.is_empty() && lock(&w.hub.ops).list.is_empty());
    }

    /// 换请求时先要新的、再撤旧的:取走之前合并过别的,这个先后也不变。
    #[test]
    fn merging_keeps_the_order() {
        let hub: Arc<BfdHub> = Arc::default();
        let ask = || {
            let q = BfdRequest {
                remote: IpAddr::from([192, 0, 2, 1]),
                local: None,
                iface: None,
                vrf: None,
                opts: Default::default(),
            };
            hub.request(q, Arc::new(|| {}))
        };
        let old = ask();
        // 当作已经取走
        lock(&hub.ops).list.clear();
        (0..500).for_each(|_| drop(ask()));
        // 连着换很多次,每次都是先要新的再撤手上的
        let mut new = ask();
        drop(old);
        (0..500).for_each(|_| new = ask());
        (0..500).for_each(|_| drop(ask()));
        new.update(RequestOptions::default());
        let g = lock(&hub.ops);
        let left: Vec<_> = (g.list.iter())
            .filter_map(|x| match &x.1 {
                Op::Add(id, ..) => Some((true, *id)),
                Op::Cancel(id) => Some((false, *id)),
                _ => None,
            })
            .collect();
        assert_eq!(left, [(true, new.id), (false, 0)]);
        assert!(
            !g.list.iter().any(|x| matches!(x.1, Op::Update(..))),
            "换了位置以后还要并得上"
        );
        assert!(g.list.len() < 80);
        drop(g);
    }

    #[test]
    fn a_down_is_kept_until_taken() {
        let n = Arc::new(AtomicUsize::new(0));
        let c = n.clone();
        let s = Slot {
            v: AtomicU32::new(0),
            wake: Arc::new(move || {
                c.fetch_add(1, Ordering::Relaxed);
            }),
            last: AtomicU64::new(0),
        };
        assert_eq!(s.take(), None);
        s.put(State::Up, Diag::NOTHING, false);
        s.put(State::Down, Diag::TIMEOUT, true);
        s.put(State::Init, Diag::NOTHING, false);
        s.put(State::Up, Diag::NOTHING, false);
        // 取之前已经恢复,掉过线这件事也不能丢
        let e = s.take().unwrap();
        assert!(e.down && e.state == State::Up);
        assert_eq!(s.take(), None);
        assert_eq!(n.load(Ordering::Relaxed), 4);
        assert_eq!(state_of(s.v.load(Ordering::Relaxed)), State::Up);
    }

    /// 别处都放手之前登记处不放;之后由 `tidy` 放。
    #[test]
    fn the_hub_is_the_last_owner() {
        let h = BfdHub::default();
        let i = Arc::new(Iface::default());
        let w = Arc::downgrade(&i);
        let s: Snapshot = Arc::new(vec![i]);
        h.keep(s.iter().map(|i| Keep::Iface(i.clone())));
        h.keep([Keep::Ifaces(s.clone()), Keep::Ifaces(s.clone())]);
        h.tidy();
        assert_eq!(lock(&h.keep).len(), 2);
        drop(s);
        h.tidy();
        h.tidy();
        assert!(w.upgrade().is_none() && lock(&h.keep).is_empty());
    }

    #[test]
    fn iface_changes_are_minimal() {
        let f = |ix, name: &str| {
            Arc::new(Iface {
                index: IfIndex(ix),
                name: name.into(),
                ..Default::default()
            })
        };
        let a = f(1, "a");
        let old: Snapshot = Arc::new(vec![a.clone(), f(2, "b"), f(3, "c")]);
        let new: Snapshot = Arc::new(vec![a, f(2, "b"), f(3, "x"), f(4, "d")]);
        let l: Vec<u32> = iface_changes(&old, &new)
            .iter()
            .map(|e| match e {
                IfaceEvent::Update(i) => i.index.0,
                IfaceEvent::Gone(i) => 100 + i.0,
                IfaceEvent::ScanEnd => 0,
            })
            .collect();
        assert_eq!(l, [3, 4]);
        assert!(matches!(
            iface_changes(&new, &old)[..],
            [IfaceEvent::Gone(IfIndex(4)), IfaceEvent::Update(_)]
        ));
    }

    /// 线程起停。不接受任何会话,所以不开套接字:请求一直挂着。
    #[test]
    fn lifecycle_without_sockets() {
        let (mut r, main) = Reactor::<Msg>::new(ReactorSize::default()).unwrap();
        let policy = SchedPolicy {
            realtime: false,
            ..Default::default()
        };
        let hub: Arc<BfdHub> = Arc::default();
        let ask = || {
            let q = BfdRequest {
                remote: "192.0.2.1".parse().unwrap(),
                local: None,
                iface: None,
                vrf: None,
                opts: Default::default(),
            };
            hub.request(q, Arc::new(|| {}))
        };
        let early = ask();
        spawn(main, policy, &hub, false).unwrap();
        let p = ProtoId(1);
        let mut c = BfdConfig::new("bfd1");
        (c.accept_ipv4, c.accept_ipv6) = (false, false);
        let q = Default::default();
        let ifs = Snapshot::default();
        let show = || hub.show(p, "bfd1", &q, &ifs, |_| "T".into());
        assert_eq!(show(), [(1020, "bfd1: is not up".to_string())]);
        assert!(!hub.reconfigure(p, c.clone()));
        let mut next = || loop {
            let mut ev = vec![];
            r.poll(&mut ev).unwrap();
            for e in ev {
                if let Event::Msg(Msg::Igp(_, n)) = e {
                    return n;
                }
            }
        };
        for _ in 0..3 {
            assert!(hub.start(p, c.clone()));
            let late = ask();
            assert!(hub.reconfigure(p, c.clone()));
            assert_eq!(show().len(), 2);
            assert_eq!((early.take(), late.state()), (None, State::AdminDown));
            wall_follows(&|tx| {
                let mb = hub.mb.get().unwrap();
                assert!(mb.send_wait(Lane::Control, BfdMsg::Wall(p, tx)).is_ok());
            });
            hub.stop(p);
            assert_eq!(next(), IgpNotice::State(ProtoState::Down));
        }
    }
}
