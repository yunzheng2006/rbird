//! 内核写入线程:收各内核协议的导出事件,批量写内核,定期对账。
//! 扫描在另一个线程上读,读完一批送回来。

use crate::learn::{Change, Learn, ScanMsg};
use crate::msg::Msg;
use crate::settled::{Backlog, Progress};
use crate::turns::Turns;
use rbird_core::*;
use rbird_rib::{ExportPolicy, Exporter, Importer, PreExport, Waker};
use rbird_sys::krt::{
    scan, watch_socket, KrtConfig, KrtId, NetlinkIo, Notice, Pace, ScanRequest, Step, SyncStatus,
    Syncer,
};
use rbird_sys::log::RateLimit;
use rbird_sys::nl::route::{
    parse_route, KAttrs, KRoute, Metric, RTAX_CC_ALGO, RTAX_MAX, RTPROT_BIRD,
};
use rbird_sys::nl::{Msgs, Socket, RX_BUF};
use rbird_sys::sock::AddrFamily;
use rbird_sys::{
    log, log_rl, Event, Interest, Lane, Mailbox, Reactor, ReactorSize, SendError, TimerId, Timers,
    Token,
};
use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::ops::Deref;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};

/// 最多同时有多少个内核协议:每个占一个唤醒标志。
pub const MAX_KRT: usize = 1024;

pub enum KrtMsg {
    Start(Box<Start>),
    /// 停止。`flush`:从内核里清掉;做完回 `Msg::KrtStopped`。
    Stop {
        proto: ProtoId,
        flush: bool,
        /// 关机:不限占比,只保留小批之间的让出,免得超过服务管理器的停止时限。
        hurry: bool,
    },
    Debug(ProtoId, u32),
    /// 平滑重启恢复结束。
    GrDone,
    /// 出方向过滤器换了,重新下发。
    Refeed(ProtoId),
    /// `learn`:入方向过滤器换了,重新扫描并全部重报。
    Relearn(ProtoId),
    /// `learn`:有接口关了。内核清走它的路由时不一定通知,马上扫一遍。
    IfaceDown,
    /// `learn`:通道的 preference 换了。
    Preference(ProtoId, u16),
    Scanned(ScanRequest, Vec<KRoute>),
    ScanDone(ScanRequest, io::Result<bool>),
    /// 内核通知的变化,别的程序写的。
    Changed(Vec<KRoute>),
    /// 内核丢了通知。
    Lost,
    /// 学来的都送进路由表之后答复。
    Learned(Sender<()>),
    /// 各协议还欠多少,带着编号马上答。
    Progress(u64),
    /// 现在排在导出队列里的都写完、有了结果之后答复。
    Sync(Sender<Vec<(ProtoId, Progress)>>),
}

pub struct Start {
    pub proto: ProtoId,
    pub name: Arc<str>,
    pub cfg: KrtConfig,
    /// 0 表示用路由自带的 `krt_metric`。
    pub metric: u32,
    /// 0 表示只在启动时扫描。
    pub scan_time: u32,
    pub slot: u32,
    pub debug: u32,
    pub exporter: Exporter,
    /// 平滑重启恢复中,等 [`KrtMsg::GrDone`] 才开始导出。
    pub gr_wait: bool,
    pub learn: Option<(Learn, Importer)>,
    /// 表已被别的协议占用时返回它的编号。
    pub reply: Sender<Result<Arc<SyncStatus>, ProtoId>>,
}

/// 内核协议的出方向规则(`krt_preexport`)。
pub struct KrtPolicy(pub ProtoId);
impl ExportPolicy for KrtPolicy {
    fn preexport(&self, r: &Route) -> PreExport {
        // 自己从内核学来的不写回去;没有去向的内核表示不了
        if r.src.proto == self.0 || matches!(r.attrs.dest, Dest::None) {
            PreExport::Reject
        } else {
            PreExport::Process
        }
    }
}

struct Proto {
    name: Arc<str>,
    metric: u32,
    scan_time: u32,
    slot: u32,
    debug: u32,
    exporter: Exporter,
    cfg: KrtConfig,
    learn: Option<Learning>,
    /// 扫描途中又要扫:扫完马上再来一遍。
    again: bool,
    gr_wait: bool,
    /// 导出队列里还没取完的:标记,和放标记的时刻。
    oldest: Option<(u64, BTime)>,
}

impl Proto {
    fn packets(&self) -> bool {
        self.debug & rbird_conf::debug::PACKETS != 0
    }
}

struct Learning {
    known: Learn,
    importer: Importer,
    src: RouteSrc,
}

impl Learning {
    fn submit(&mut self, v: Vec<Change>) {
        for (net, attrs) in v {
            self.importer.update(RouteUpdate {
                net,
                src: self.src,
                attrs,
            });
        }
        // 送不完的留在句柄里,分片有空位时唤醒标志会叫
        self.importer.flush();
    }
}

/// 一个等着"写完"的:每个协议的导出队列标记,过了一个去掉一个。
struct Syncing {
    marks: HashMap<ProtoId, u64>,
    reply: Sender<Vec<(ProtoId, Progress)>>,
}

/// 写内核要用的一切,放在一把锁里:平时归写入线程,零散更新由会话线程当场写时借用。
///
/// 次序靠这把锁:从导出队列取、写进内核、收结果在同一次持锁内做完,放锁时手里没有取了没写的。
/// 所以换谁来写,都不会越过先取走的。
struct Worker {
    mb: Mailbox<KrtMsg>,
    /// 只在写入线程处理一轮时才是真的,见 `run`;会话线程用不到计时器。
    timers: Timers,
    turns: Turns,
    main: Mailbox<Msg>,
    s: Syncer<NetlinkIo>,
    scanner: Mailbox<ScanMsg>,
    protos: HashMap<ProtoId, Proto>,
    slots: HashMap<u32, ProtoId>,
    /// 相同属性只转换一次:全表的路由常常只有几百种内核属性。
    pace: Pace,
    /// 额度用完了,等着接着导出的。
    waiting: Vec<ProtoId>,
    /// 连续几次写内核出问题,决定隔多久重新对账。
    failures: u32,
    cache: HashMap<usize, (Arc<RouteAttrs>, u32, Arc<KAttrs>)>,
    learned: Vec<Sender<()>>,
    syncing: Vec<Syncing>,
    backlog: Arc<Backlog>,
    /// 清空、补缺这样的大活从什么时候起没做完。
    busy_since: Option<BTime>,
}

/// 节流计时器;其余编号是协议号。
const T_PACE: TimerId = TimerId(u64::MAX);
const CACHE_MAX: usize = 4096;

struct Shared {
    w: Mutex<Worker>,
    mb: Mailbox<KrtMsg>,
}

/// 写入线程的邮箱,加上让会话线程当场写的入口。
#[derive(Clone)]
pub struct Krt(Arc<Shared>);
impl Deref for Krt {
    type Target = Mailbox<KrtMsg>;
    fn deref(&self) -> &Mailbox<KrtMsg> {
        &self.0.mb
    }
}

/// 一次当场写最多取多少条;更多的交给写入线程。
const FEW: usize = 64;

type Noted = Vec<(Krt, u32)>;
thread_local! {
    /// 正在 [`settle`] 里:有东西要写的先记下,不叫醒写入线程。
    static NOTED: RefCell<Option<Noted>> = const { RefCell::new(None) };
}

/// 记下的没人处理(中途出错)也要交出去。
struct Settling;
impl Drop for Settling {
    fn drop(&mut self) {
        let v = NOTED.with(|n| n.borrow_mut().take());
        for (k, slot) in v.into_iter().flatten() {
            k.set_flag(slot);
        }
    }
}

/// 会话线程跑 `f`(处理零散更新);期间冒出来要写内核的,跑完当场写,不行的交给写入线程。
pub fn settle(f: impl FnOnce()) {
    NOTED.with(|n| *n.borrow_mut() = Some(Vec::new()));
    let end = Settling;
    f();
    let v = NOTED.with(|n| n.borrow_mut().replace(Vec::new()));
    for (k, slot) in v.into_iter().flatten() {
        k.direct(slot);
    }
    drop(end);
}

impl Krt {
    /// 导出队列有东西时怎么叫。
    ///
    /// 不会漏:队列由空变不空必叫一次,每次叫要么置标志,要么由叫的线程随后自己来取;
    /// 它拿不到锁、没取空时也置标志。
    pub fn waker(&self, slot: u32) -> Waker {
        let k = self.clone();
        Arc::new(move || {
            let noted = NOTED.try_with(|n| match n.borrow_mut().as_mut() {
                Some(v) => {
                    if !v.iter().any(|x| x.1 == slot && Arc::ptr_eq(&x.0 .0, &k.0)) {
                        v.push((k.clone(), slot));
                    }
                    true
                }
                None => false,
            });
            if !noted.unwrap_or(false) {
                k.set_flag(slot);
            }
        })
    }

    /// 在会话线程上写。从不等锁。
    fn direct(&self, slot: u32) {
        let g = match self.0.w.try_lock() {
            Ok(g) => Some(g),
            Err(TryLockError::Poisoned(e)) => Some(e.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        };
        if g.is_none_or(|mut w| w.direct(slot)) {
            self.set_flag(slot);
        }
    }

    fn lock(&self) -> MutexGuard<'_, Worker> {
        self.0.w.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// 起两个线程,返回写入线程的邮箱。
/// `share` 是写内核最多占的时间(千分之几),`batch` 是每批的目标耗时(微秒),
/// `direct` 是会话线程当场写一次最多占多久(微秒,0 是从不当场写)。
pub fn spawn(
    main: Mailbox<Msg>,
    share: u32,
    batch: i64,
    direct: i64,
    policy: rbird_sys::thread::SchedPolicy,
    backlog: Arc<Backlog>,
) -> io::Result<Krt> {
    use rbird_sys::thread::{spawn, Class};
    let warn = |w: &str| log!(Warn, "{w}");
    let (r, mb) = Reactor::new(ReactorSize {
        queue: 256,
        flags: MAX_KRT,
        preallocate: false,
    })?;
    let (sr, scanner) = Reactor::new(ReactorSize {
        queue: 2 * MAX_KRT,
        ..Default::default()
    })?;
    let sock = Socket::open(0)?;
    if sock.set_strict().is_err() {
        log!(
            Warn,
            "KRT: Netlink strict checking failed, will scan all tables at once"
        );
    }
    let back = mb.clone();
    spawn("krt-scan", Class::Worker, policy, warn, move || {
        scan_loop(sr, sock, back)
    })?;
    let mut w = Worker {
        mb: mb.clone(),
        timers: Timers::default(),
        turns: Turns::new(direct),
        main,
        s: Syncer::new(NetlinkIo::new()?),
        scanner,
        protos: HashMap::new(),
        slots: HashMap::new(),
        pace: Pace::new(share, 20_000),
        waiting: Vec::new(),
        failures: 0,
        cache: HashMap::new(),
        learned: Vec::new(),
        syncing: Vec::new(),
        backlog,
        busy_since: None,
    };
    w.s.set_batch_time(batch);
    let k = Krt(Arc::new(Shared {
        w: Mutex::new(w),
        mb,
    }));
    let me = k.clone();
    spawn("krt", Class::Worker, policy, warn, move || me.run(r))?;
    Ok(k)
}

/// 收内核通知的套接字。
const T_WATCH: Token = Token(0);
/// 一次事件最多收多少个数据报。
const WATCH_TURN: usize = 64;

fn watch(r: &Reactor<ScanMsg>) -> io::Result<Socket> {
    let s = watch_socket()?;
    r.register(&s, T_WATCH, Interest::READ)?;
    Ok(s)
}

/// 收一轮通知。返回假:写入线程没了。
fn watched(s: &Socket, buf: &mut [u8], back: &Mailbox<KrtMsg>) -> bool {
    let mut v = Vec::new();
    let mut lost = false;
    for _ in 0..WATCH_TURN {
        match s.recv(buf, false) {
            // 自己写的也会听到,不是新消息
            Ok(n) => v.extend(
                Msgs(buf.get(..n).unwrap_or(&[]))
                    .filter_map(|m| parse_route(&m))
                    .filter(|r| r.protocol != RTPROT_BIRD),
            ),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) if e.raw_os_error() == Some(ENOBUFS) => lost = true,
            Err(e) => {
                log!(Err, "Netlink recvmsg: {e}");
                break;
            }
        }
    }
    let send = |m| !matches!(back.send_wait(Lane::Data, m), Err(SendError::Closed(_)));
    (v.is_empty() || send(KrtMsg::Changed(v))) && (!lost || send(KrtMsg::Lost))
}

/// 扫描和通知放在同一个线程里收,先后才对得上:扫描途中发生的变化,通知一定排在扫描结果后面处理。
fn scan_loop(mut r: Reactor<ScanMsg>, sock: Socket, back: Mailbox<KrtMsg>) {
    let mut buf = vec![0; RX_BUF];
    let mut watching: Option<Socket> = None;
    let mut seq = 0u32;
    let mut ev = Vec::new();
    loop {
        if let Err(e) = r.poll(&mut ev) {
            log!(Err, "KRT: scanner: {e}");
            return;
        }
        for e in ev.drain(..) {
            let q = match e {
                Event::Msg(ScanMsg::Scan(q)) => q,
                Event::Msg(ScanMsg::Watch(on)) => {
                    if !on {
                        // 关掉描述符就不再收了
                        watching = None;
                    } else if watching.is_none() {
                        match watch(&r) {
                            Ok(s) => watching = Some(s),
                            Err(e) => {
                                log!(
                                    Err,
                                    "KRT: Unable to watch kernel routes: {e}, scanning only"
                                )
                            }
                        }
                    }
                    continue;
                }
                Event::Io { token: T_WATCH, .. } => {
                    if let Some(s) = &watching {
                        if !watched(s, &mut buf, &back) {
                            return;
                        }
                    }
                    continue;
                }
                _ => continue,
            };
            seq = seq.wrapping_add(1);
            // 写入线程从不等扫描线程,所以这里可以等它腾出队列
            let done = scan(&sock, &q, seq, &mut buf, 256, |v| {
                let _ = back.send_wait(Lane::Data, KrtMsg::Scanned(q, v));
            });
            if let Err(SendError::Closed(_)) = back.send_wait(Lane::Data, KrtMsg::ScanDone(q, done))
            {
                return;
            }
        }
    }
}

/// 路由属性里和内核有关的部分(`nl_send_route`)。
pub fn kernel_attrs(a: &RouteAttrs, metric: u32) -> KAttrs {
    let mut k = KAttrs::new(a.dest.clone(), metric);
    for e in a.ext.iter() {
        if e.code.is_custom() || e.code.class_id() != ProtoClass::Kernel as u8 {
            continue;
        }
        match (e.code, e.value) {
            (AttrCode::KRT_METRIC, v) if metric == 0 => k.metric = v.as_u32().unwrap_or(0),
            (AttrCode::KRT_PREFSRC, AttrRef::Ip(ip)) => k.prefsrc = Some(ip),
            (AttrCode::KRT_REALM, v) => k.realm = v.as_u32().unwrap_or(0),
            (AttrCode::KRT_SCOPE, v) => k.scope = v.as_u32().map(|s| s as u8),
            (c, v) => {
                let id = c.id().wrapping_sub(AttrCode::KRT_METRICS.id());
                match v {
                    AttrRef::Str(s) if id == RTAX_CC_ALGO => {
                        k.metrics.push(Metric::CcAlgo(s.into()))
                    }
                    AttrRef::U32(v) | AttrRef::Bitfield(v) if id > 0 && id < RTAX_MAX => {
                        k.metrics.push(Metric::Num(id, v))
                    }
                    _ => {}
                }
            }
        }
    }
    k
}

fn kid(p: ProtoId) -> KrtId {
    KrtId(p.0)
}

const ENOBUFS: i32 = 105;

/// 过一会儿再试可能就成的错误。
fn transient(e: i32) -> bool {
    // EAGAIN、ENOMEM、EBUSY
    matches!(e, 11 | 12 | 16 | ENOBUFS)
}

impl Krt {
    /// 写入线程。睡着时不拿锁。
    fn run(self, mut r: Reactor<KrtMsg>) {
        let mut ev = Vec::new();
        loop {
            if let Err(e) = r.poll(&mut ev) {
                log!(Err, "KRT: {e}");
                return;
            }
            let mut w = self.lock();
            std::mem::swap(&mut w.timers, &mut r.timers);
            w.turn(&mut ev);
            std::mem::swap(&mut w.timers, &mut r.timers);
        }
    }
}

impl Worker {
    fn turn(&mut self, ev: &mut Vec<Event<KrtMsg>>) {
        self.backlog.begin(BTime::now());
        for e in ev.drain(..) {
            match e {
                Event::Msg(m) => self.msg(m),
                Event::Flag(s) => {
                    if let Some(p) = self.slots.get(&s) {
                        self.export(*p);
                    }
                }
                Event::Timer(T_PACE) => {
                    // 逐个来:谁写失败都不影响别的,失败的由重新对账补
                    for p in std::mem::take(&mut self.waiting) {
                        self.export(p);
                    }
                }
                Event::Timer(t) => self.start_scan(ProtoId(t.0 as u32)),
                Event::Io { .. } => {}
            }
            // 扫描出来的清理不排队,欠多了就在这里歇一下。最多 50 毫秒,主线程可能在等答复
            if let Some(t) = self.rest() {
                let us = (t.0 - BTime::now().0).clamp(0, 50_000) as u64;
                if self.pace_debt(t) {
                    std::thread::sleep(std::time::Duration::from_micros(us));
                }
            }
        }
        self.s.flush();
        self.work();
        self.report();
        self.answer();
        self.track();
    }

    /// 会话线程借用:只取零散的变化、写进内核。扫描、清空、补缺、灌整张表、学路由、
    /// 出了错的善后和答复都不做。返回真:还有事,要叫写入线程。
    fn direct(&mut self, slot: u32) -> bool {
        let now = BTime::now();
        let Some(&id) = self.slots.get(&slot) else {
            return false;
        };
        let p = self.protos.get(&id);
        let few = p
            .is_some_and(|p| !p.gr_wait && !p.exporter.is_feeding() && p.exporter.pending() <= FEW);
        // `is_initialized`:第一轮对账做完了,不再是启动时的灌表
        if !few
            || !self.turns.may(now)
            || !self.s.is_initialized(kid(id))
            || self.s.busy()
            || self.failures > 0
            || !self.waiting.is_empty()
            || !self.syncing.is_empty()
            || self.rest().is_some()
        {
            return true;
        }
        self.backlog.begin(now);
        let more = self.take(id, FEW).0;
        self.s.flush();
        self.rest();
        self.track();
        let end = BTime::now();
        self.turns.took(end, end.0 - now.0);
        more || self.s.busy() || !self.s.notices.is_empty()
    }

    /// 记下落后多少、多久。平常每轮都取空,不用放标记。
    fn track(&mut self) {
        let now = BTime::now();
        let mut pending = self.s.left();
        let mut since = None::<BTime>;
        for p in self.protos.values_mut() {
            let n = p.exporter.pending();
            pending += n;
            if p.oldest.is_some_and(|(m, _)| p.exporter.passed(m)) {
                p.oldest = None;
            }
            if n > 0 && p.oldest.is_none() {
                p.oldest = Some((p.exporter.mark(), now));
            }
            if let Some((_, t)) = p.oldest {
                since = Some(since.map_or(t, |s| s.min(t)));
            }
        }
        self.busy_since = match self.s.busy() {
            true => self.busy_since.or(Some(now)),
            false => None,
        };
        let since = [since, self.busy_since].into_iter().flatten().min();
        self.backlog.end(since, pending);
    }

    /// 答复等着的人。每轮之后看一眼:平常没人等,不花时间。
    fn answer(&mut self) {
        if !self.learned.is_empty() {
            let mut idle = true;
            for l in self.protos.values_mut().filter_map(|p| p.learn.as_mut()) {
                // 换了过滤器还没重学完的也算没完
                idle &= l.importer.flush() && !l.known.reload;
            }
            if idle {
                for tx in self.learned.drain(..) {
                    let _ = tx.send(());
                }
            }
        }
        if self.syncing.is_empty() {
            return;
        }
        for w in &mut self.syncing {
            w.marks.retain(|id, m| {
                let p = self.protos.get(id);
                p.is_some_and(|p| !p.exporter.passed(*m))
            });
        }
        // 清空、补缺都做完了,暂时的错误也重试过了,才知道结果
        let ready = |id: &ProtoId| self.s.is_initialized(kid(*id));
        if self.s.busy() || self.failures > 0 || !self.protos.keys().all(ready) {
            return;
        }
        let (done, rest) = std::mem::take(&mut self.syncing)
            .into_iter()
            .partition::<Vec<_>, _>(|w| w.marks.is_empty());
        self.syncing = rest;
        if done.is_empty() {
            return;
        }
        let v = self.progress();
        for w in done {
            let _ = w.reply.send(v.clone());
        }
    }

    fn progress(&self) -> Vec<(ProtoId, Progress)> {
        let one = |(id, p): (&ProtoId, &Proto)| {
            let (pending, failed) = self.s.unsynced(kid(*id));
            let pending = pending + p.exporter.pending();
            let oldest = match pending {
                0 => 0,
                _ => {
                    let t = p.oldest.map(|o| o.1).into_iter().chain(self.busy_since);
                    t.min().map_or(0, |t| BTime::now().0 - t.0)
                }
            };
            let v = Progress {
                pending,
                failed,
                oldest,
            };
            (*id, v)
        };
        self.protos.iter().map(one).collect()
    }

    /// 记下写内核的问题,需要的话安排重新对账。
    fn report(&mut self) {
        static RL: RateLimit = RateLimit::new();
        let text = |e| rbird_sys::process::strerror(&io::Error::from_raw_os_error(e));
        let mut resync = false;
        for n in std::mem::take(&mut self.s.notices) {
            match n {
                // 文字与官方相同,不带前缀;哪些没写进去看 `show status kernel`
                Notice::Failed(_, e) => {
                    // 暂时的问题很快再试;配置造成的(比如网关不可达)等平常的扫描
                    resync |= transient(e);
                    log_rl!(RL, Warn, "Netlink: {}", text(e));
                }
                Notice::Stuck(_, e) => {
                    resync = true;
                    log_rl!(RL, Warn, "Netlink: {}", text(e));
                }
                Notice::Overrun => {
                    resync = true;
                    log_rl!(
                        RL,
                        Warn,
                        "Kernel dropped some netlink messages, will resync on next scan."
                    );
                }
                Notice::Io(e) => {
                    resync = true;
                    log_rl!(RL, Err, "KRT: Netlink: {}, resyncing", text(e));
                }
                Notice::Left {
                    table,
                    count,
                    errno,
                } => log!(
                    Err,
                    "KRT: {count} routes could not be removed from kernel table {table}: {}",
                    text(errno)
                ),
            }
        }
        if resync {
            // 一直失败就越隔越久,最长约一分钟
            let at = BTime(BTime::now().0 + (1_000_000 << self.failures.min(6)));
            self.failures += 1;
            for p in self.protos.keys() {
                self.timers.set(TimerId(p.0.into()), at);
            }
        }
    }

    /// 把写内核的耗时记到账上;额度用完时返回要等到什么时候。
    fn rest(&mut self) -> Option<BTime> {
        let now = BTime::now();
        let us = self.s.take_spent();
        self.pace.spend(now, us);
        self.turns.load(now, us);
        self.pace.wait(now)
    }

    /// 欠得多:要等一百毫秒以上。
    fn pace_debt(&self, until: BTime) -> bool {
        until.0 - BTime::now().0 > 100_000
    }

    /// 有额度就做一步大活,然后回去照看别的消息。
    fn work(&mut self) {
        let mut until = self.rest();
        let mut retry = None;
        if until.is_none() && self.s.busy() {
            match self.s.step() {
                Step::Idle | Step::More => {}
                Step::Retry => retry = Some(BTime(BTime::now().0 + 100_000)),
                // 没删掉的已经告警。停止流程必须走完,不能让主线程一直等
                Step::Cleared { id, .. } => {
                    let m = Msg::KrtStopped(ProtoId(id.0));
                    let _ = self.main.send_wait(Lane::Control, m);
                }
                Step::Rescan(k) => {
                    let at = BTime(BTime::now().0 + 1_000_000);
                    self.timers.set(TimerId(k.0.into()), at);
                }
            }
            until = self.rest();
        }
        if !self.waiting.is_empty() || self.s.busy() {
            let at = until.max(retry).unwrap_or(BTime::now());
            self.timers.set(T_PACE, at);
        }
    }

    fn msg(&mut self, m: KrtMsg) {
        match m {
            KrtMsg::Start(s) => {
                let r = self.s.add(kid(s.proto), s.cfg).map_err(|k| ProtoId(k.0));
                let ok = r.is_ok();
                let _ = s.reply.send(r);
                if ok {
                    self.slots.insert(s.slot, s.proto);
                    let mut p = Proto {
                        name: s.name,
                        metric: s.metric,
                        scan_time: s.scan_time,
                        slot: s.slot,
                        debug: s.debug,
                        exporter: s.exporter,
                        cfg: s.cfg,
                        learn: s.learn.map(|(known, mut importer)| {
                            let mb = self.mb.clone();
                            let slot = s.slot;
                            importer.set_waker(Arc::new(move || mb.set_flag(slot)));
                            let src = importer.source(0);
                            Learning {
                                known,
                                importer,
                                src,
                            }
                        }),
                        again: false,
                        gr_wait: s.gr_wait,
                        oldest: None,
                    };
                    if !p.gr_wait {
                        p.exporter.start();
                    }
                    self.protos.insert(s.proto, p);
                    self.watch();
                    self.export(s.proto);
                }
            }
            KrtMsg::Stop {
                proto,
                flush,
                hurry,
            } => {
                if hurry {
                    self.pace = Pace::new(1000, 20_000);
                }
                if let Some(mut p) = self.protos.remove(&proto) {
                    p.exporter.stop();
                    self.slots.remove(&p.slot);
                    let learn = p.learn.take();
                    // 先释放导出端,主线程随后才能关通道
                    drop(p);
                    if let Some(mut l) = learn {
                        // 学来的从表里清掉;清完由路由表报告,主线程那时才关通道
                        l.importer.op(ChannelOp::Flush);
                        l.importer.flush_wait();
                    }
                    self.watch();
                    self.timers.cancel(TimerId(proto.0.into()));
                    self.cache.clear();
                    self.waiting.retain(|p| *p != proto);
                    // 清完了由 `work` 报告
                    self.s.remove(kid(proto), flush);
                    return;
                }
                let _ = self.main.send_wait(Lane::Control, Msg::KrtStopped(proto));
            }
            KrtMsg::Debug(p, d) => {
                if let Some(x) = self.protos.get_mut(&p) {
                    x.debug = d;
                }
            }
            KrtMsg::GrDone => {
                let v = self.protos.iter_mut().filter(|(_, p)| p.gr_wait);
                let ids: Vec<_> = v
                    .map(|(id, p)| {
                        p.gr_wait = false;
                        p.exporter.start();
                        *id
                    })
                    .collect();
                for p in ids {
                    self.export(p);
                }
            }
            KrtMsg::Refeed(p) => {
                if let Some(x) = self.protos.get_mut(&p) {
                    x.exporter.refeed();
                }
                self.export(p);
            }
            KrtMsg::Scanned(q, v) => {
                let p = self.protos.get_mut(&ProtoId(q.id.0));
                let (name, trace, mut learn) = match p {
                    Some(p) => (p.name.clone(), p.packets(), p.learn.as_mut()),
                    None => ("".into(), false, None),
                };
                for r in v {
                    let Some(r) = self.s.scanned(&q, r) else {
                        continue;
                    };
                    let Some(l) = &mut learn else { continue };
                    let what = l.known.scanned(&r);
                    if trace {
                        log!(Trace, "{name}: {}: {what}", r.net);
                    }
                }
            }
            KrtMsg::ScanDone(q, r) => {
                let complete = match r {
                    Ok(c) => c,
                    Err(e) => {
                        log!(Err, "KRT: Scan of table {} failed: {e}", q.cfg.table);
                        false
                    }
                };
                self.s.end_scan(&q, complete);
                if complete && self.s.notices.is_empty() {
                    self.failures = 0;
                }
                let p = ProtoId(q.id.0);
                if let Some(x) = self.protos.get_mut(&p) {
                    if let Some(l) = x.learn.as_mut().filter(|_| complete) {
                        let mut out = Vec::new();
                        l.known.end(&mut out);
                        l.submit(out);
                    }
                    if std::mem::take(&mut x.again) {
                        self.timers.set(TimerId(p.0.into()), BTime::now());
                        return;
                    }
                    // 没扫完整的一秒后重来,不等下个周期
                    let next = if complete { x.scan_time.into() } else { 1 };
                    if next > 0 {
                        let at = BTime(BTime::now().0 + next * 1_000_000);
                        self.timers.set(TimerId(p.0.into()), at);
                    }
                }
            }
            KrtMsg::Changed(v) => {
                let tables: HashMap<_, _> = self
                    .protos
                    .iter()
                    .filter(|(_, p)| p.learn.is_some())
                    .map(|(id, p)| ((p.cfg.af, p.cfg.table), *id))
                    .collect();
                let mut out: HashMap<ProtoId, Vec<Change>> = HashMap::new();
                for r in v {
                    let af = match r.net {
                        Net::Ip4(_) => AddrFamily::V4,
                        _ => AddrFamily::V6,
                    };
                    let Some(id) = tables.get(&(af, r.table)) else {
                        continue;
                    };
                    let Some(p) = self.protos.get_mut(id) else {
                        continue;
                    };
                    let trace = p.packets();
                    let Some(l) = &mut p.learn else { continue };
                    let what = l.known.changed(&r, out.entry(*id).or_default());
                    if trace {
                        log!(Trace, "{}: {}: {what}", p.name, r.net);
                    }
                }
                for (id, v) in out {
                    if let Some(l) = self.protos.get_mut(&id).and_then(|p| p.learn.as_mut()) {
                        l.submit(v);
                    }
                }
            }
            KrtMsg::Learned(tx) => self.learned.push(tx),
            KrtMsg::Progress(n) => {
                let m = Msg::KernelProgress(n, self.progress());
                let _ = self.main.try_send(Lane::Control, m);
            }
            KrtMsg::Sync(reply) => {
                let mark = |(id, p): (&ProtoId, &mut Proto)| (*id, p.exporter.mark());
                let marks = self.protos.iter_mut().map(mark).collect();
                self.syncing.push(Syncing { marks, reply });
            }
            KrtMsg::Lost => {
                static RL: RateLimit = RateLimit::new();
                log_rl!(
                    RL,
                    Warn,
                    "Kernel dropped some netlink messages, will resync on next scan."
                );
                // 通知还在涌来时别一遍遍地扫
                self.rescan_learning(1_000_000);
            }
            KrtMsg::IfaceDown => self.rescan_learning(0),
            KrtMsg::Relearn(p) => {
                if let Some(l) = self.protos.get_mut(&p).and_then(|p| p.learn.as_mut()) {
                    l.importer.reset_limits();
                    l.known.reload = true;
                    self.start_scan(p);
                }
            }
            KrtMsg::Preference(p, v) => {
                if let Some(l) = self.protos.get_mut(&p).and_then(|p| p.learn.as_mut()) {
                    l.known.preference = v;
                }
            }
        }
    }

    /// 有没有要学的变了:叫扫描线程开始或停止收通知。
    fn watch(&self) {
        let on = self.protos.values().any(|p| p.learn.is_some());
        // 不能等扫描线程:它可能正等着本线程腾队列
        let _ = self.scanner.try_send(Lane::Control, ScanMsg::Watch(on));
    }

    fn rescan_learning(&mut self, after: i64) {
        let at = BTime(BTime::now().0 + after);
        for (id, _) in self.protos.iter().filter(|(_, p)| p.learn.is_some()) {
            self.timers.set(TimerId(id.0.into()), at);
        }
    }

    fn start_scan(&mut self, p: ProtoId) {
        if self.protos.contains_key(&p) {
            match self.s.begin_scan(kid(p)) {
                Some(q) => {
                    let l = self.protos.get_mut(&p).and_then(|p| p.learn.as_mut());
                    if let Some(l) = l {
                        l.known.begin();
                    }
                    // 每个协议同时只有一个扫描,队列按协议数留够了
                    let _ = self.scanner.try_send(Lane::Control, ScanMsg::Scan(q));
                }
                None if self.s.busy() => {
                    let at = BTime(BTime::now().0 + 200_000);
                    self.timers.set(TimerId(p.0.into()), at);
                }
                None => {
                    if let Some(p) = self.protos.get_mut(&p) {
                        p.again = true;
                    }
                }
            }
        }
    }

    fn export(&mut self, id: ProtoId) {
        if !self.protos.contains_key(&id) {
            return;
        }
        if self.rest().is_some() {
            // 额度用完:变化留在路由表的导出队列里按前缀合并着,到时再取
            if !self.waiting.contains(&id) {
                self.waiting.push(id);
            }
            return;
        }
        let Some(p) = self.protos.get_mut(&id) else {
            return;
        };
        if let Some(l) = &mut p.learn {
            l.importer.flush();
        }
        let (more, ready) = self.take(id, 512);
        let Some(p) = self.protos.get(&id) else {
            return;
        };
        if more {
            // 让计时、停止等控制消息有机会先处理
            self.mb.set_flag(p.slot);
        }
        if ready {
            let name = p.name.clone();
            self.s.feed_end(kid(id));
            if !self.s.is_initialized(kid(id)) {
                if p.debug & rbird_conf::debug::EVENTS != 0 {
                    log!(Trace, "{name}: Scanning routing table");
                }
                self.start_scan(id);
            }
        }
    }

    /// 从导出队列取一段,交给 `Syncer`。返回:还有没有;完整下发到头了没有。
    fn take(&mut self, id: ProtoId, max: usize) -> (bool, bool) {
        let Some(p) = self.protos.get_mut(&id) else {
            return (false, false);
        };
        let mut ev = Vec::new();
        let more = p.exporter.poll(max, &mut ev);
        let mut ready = false;
        for e in ev {
            match e {
                ExportEvent::Route(c) => {
                    let new = c.new.map(|r| {
                        let key = Arc::as_ptr(&r.attrs) as usize;
                        if let Some((_, m, k)) = self.cache.get(&key) {
                            if *m == p.metric {
                                return k.clone();
                            }
                        }
                        if self.cache.len() >= CACHE_MAX {
                            self.cache.clear();
                        }
                        let k = Arc::new(kernel_attrs(&r.attrs, p.metric));
                        // 连同原件一起留着,指针才不会被别的属性复用
                        self.cache.insert(key, (r.attrs, p.metric, k.clone()));
                        k
                    });
                    self.s.set(kid(id), c.net, new);
                }
                ExportEvent::FeedBegin { .. } => {}
                ExportEvent::FeedEnd { .. } => ready = true,
            }
        }
        (more, ready)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_attributes_come_from_route_attributes() {
        let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::Blackhole, 100);
        let src: std::net::IpAddr = [192, 0, 2, 1].into();
        let none = AttrFlags::NONE;
        a.put(AttrCode::KRT_PREFSRC, none, AttrRef::Ip(src));
        a.put(AttrCode::KRT_METRIC, none, AttrRef::U32(55));
        a.put(
            AttrCode(AttrCode::KRT_METRICS.0 + 2),
            none,
            AttrRef::U32(1400),
        );
        a.put(
            AttrCode(AttrCode::KRT_METRICS.0 + 16),
            none,
            AttrRef::Str("bbr"),
        );
        a.put(AttrCode::BGP_MED, none, AttrRef::U32(9));
        let k = kernel_attrs(&a, 32);
        assert_eq!((k.metric, k.prefsrc), (32, Some(src)));
        assert_eq!(
            k.metrics,
            [Metric::Num(2, 1400), Metric::CcAlgo("bbr".into())]
        );
        assert_eq!(kernel_attrs(&a, 0).metric, 55);
    }
}
