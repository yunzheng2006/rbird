//! 内核写入线程:收各内核协议的导出事件,批量写内核,定期对账。
//! 扫描在另一个线程上读,读完一批送回来。

use crate::learn::{Change, Learn, ScanMsg};
use crate::mpls::{LabelRange, Strangers};
use crate::msg::Msg;
use crate::settled::{Backlog, Progress};
use ahash::AHashMap as HashMap;
use rbird_core::*;
use rbird_rib::{ExportPolicy, Exporter, Importer, PreExport};
use rbird_sys::krt::{
    scan, watch_socket, KernelIo, KrtConfig, KrtId, NetlinkIo, Notice, Pace, ScanRequest, Step,
    SyncStatus, Syncer,
};
use rbird_sys::log::RateLimit;
use rbird_sys::nl::route::{
    parse_route, Family, KAttrs, KRoute, Metric, RTAX_CC_ALGO, RTAX_MAX, RTPROT_BIRD,
};
use rbird_sys::nl::{Msgs, Socket, RX_BUF};
use rbird_sys::{
    log, log_rl, Event, Interest, Lane, Mailbox, Reactor, ReactorSize, SendError, TimerId, Token,
};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;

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
    /// 配置里的标签段(启动、重配置各一次)。没有配过标签域就不发。
    Labels(Vec<LabelRange>),
    /// 平滑重启恢复结束。
    GrDone,
    /// 起动时本地协议的第一批路由、下一跳都算完了。在这之前收到的 [`KrtMsg::Start`] 都先不导出。
    Started,
    /// 出方向过滤器换了,重新下发。
    Refeed(ProtoId),
    /// `learn`:入方向过滤器换了,重新扫描并全部重报。
    Relearn(ProtoId),
    /// `learn`:有接口关了。内核清走它的路由时不一定通知,马上扫一遍。
    IfaceDown,
    /// 接口断开后又恢复了,经它的路由要补写。
    IfaceBack(IfIndex),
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
    pub handle: Handle,
    pub debug: u32,
    pub exporter: Exporter,
    /// 平滑重启恢复中,等 [`KrtMsg::GrDone`] 才开始导出。
    pub gr_wait: bool,
    pub learn: Option<(Learn, Importer)>,
    /// 表已被别的协议占用时返回它的编号。
    pub reply: Sender<Result<Arc<SyncStatus>, ProtoId>>,
}

/// 主线程手里的一头:唤醒标志位,和"要停了"的标记。每次启动各有一份。
#[derive(Clone)]
pub struct Handle {
    pub slot: u32,
    halt: Arc<AtomicBool>,
}

impl Handle {
    pub fn new(slot: u32) -> Self {
        Self {
            slot,
            halt: Arc::default(),
        }
    }

    /// 停止。返回之后路由表里才发生的变化,一条都不会写进内核:关机时内核协议先停、别的协议后停,
    /// 那些撤销要是写了进去,平滑重启和 `persist` 要留的路由就没了。
    ///
    /// 光靠消息的次序不够:导出的唤醒是标志位,不和消息排队,写内核的线程可能先看到它。
    /// 也不等那个线程答复:它可能正卡在内核的锁上。
    pub fn stop(&self, krt: &Mailbox<KrtMsg>, proto: ProtoId, flush: bool, hurry: bool) {
        self.halt.store(true, Ordering::Release);
        let m = KrtMsg::Stop {
            proto,
            flush,
            hurry,
        };
        let _ = krt.send_wait(Lane::Control, m);
    }

    fn halted(&self) -> bool {
        self.halt.load(Ordering::Acquire)
    }
}

/// 内核协议的出方向规则(`krt_preexport`)。
pub struct KrtPolicy(pub ProtoId);
impl ExportPolicy for KrtPolicy {
    fn prompt(&self) -> bool {
        true
    }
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
    handle: Handle,
    debug: u32,
    exporter: Exporter,
    cfg: KrtConfig,
    learn: Option<Learning>,
    /// 扫描途中又要扫:扫完马上再来一遍。
    again: bool,
    gr_wait: bool,
    /// 还没开始导出。
    held: bool,
    /// 导出队列里还没取完的:标记,和放标记的时刻。
    oldest: Option<(u64, BTime)>,
}

impl Proto {
    fn packets(&self) -> bool {
        self.debug & rbird_conf::debug::PACKETS != 0
    }
}

/// 变化接连不断时攒小批:写完一批歇一会儿,其间到的一起写,免得每条都醒一次。
/// 歇着时哪些仍然马上叫,见 [`Exporter::rest`]。
///
/// 歇一次要多醒一回(定时),攒到的不到一条就是白费,所以只在速率够高时才歇。
struct Gather {
    /// 歇多久(微秒);0 是不歇。
    time: i64,
    last: BTime,
    /// 最近大约 [`Gather::SPAN`] 里来了几条(千分之一条)。
    recent: i64,
    /// 歇着的协议,以及到什么时候。
    resting: Vec<ProtoId>,
    until: Option<BTime>,
}

impl Gather {
    const SPAN: i64 = 200_000;

    fn new(time: i64) -> Self {
        Self {
            time,
            last: BTime(0),
            recent: 0,
            resting: Vec::new(),
            until: None,
        }
    }
    /// 取空了一次,取到 `n` 条。返回可以歇到什么时候;`None` 是照常等叫醒。
    fn took(&mut self, now: BTime, n: usize, p: ProtoId) -> Option<BTime> {
        if n == 0 || self.time == 0 {
            return None;
        }
        let dt = (now.0 - self.last.0).clamp(0, Self::SPAN);
        self.last = now;
        self.recent = self.recent * (Self::SPAN - dt) / Self::SPAN + n.min(1000) as i64 * 1000;
        // 照这个速率,歇一次平均攒得到一条半以上
        if self.recent * self.time < 1500 * Self::SPAN {
            return None;
        }
        if !self.resting.contains(&p) {
            self.resting.push(p);
        }
        // 几个协议合用一个钟点,定了就不往后推。已经过了的也照样返回,下一轮马上回来取:本线程忙得
        // 跨过了钟点时另起一个,先歇下的那个协议就要多等一段,一直这么忙就一直等下去
        let at = *self.until.get_or_insert(BTime(now.0 + self.time));
        debug_assert!(at.0 <= now.0 + self.time, "歇得比 `time` 久");
        Some(at)
    }
    fn due(&mut self) -> Vec<ProtoId> {
        self.until = None;
        std::mem::take(&mut self.resting)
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

struct Worker<K> {
    r: Reactor<KrtMsg>,
    main: Mailbox<Msg>,
    s: Syncer<K>,
    scanner: Mailbox<ScanMsg>,
    protos: HashMap<ProtoId, Proto>,
    slots: HashMap<u32, ProtoId>,
    /// 相同属性只转换一次:全表的路由常常只有几百种内核属性。
    pace: Pace,
    /// 额度用完了,等着接着导出的。
    waiting: Vec<ProtoId>,
    gather: Gather,
    /// 连续几次写内核出问题,决定隔多久重新对账。
    failures: u32,
    /// 上次因为"已存在"提前核对的时刻。
    checked: Option<BTime>,
    cache: HashMap<usize, (Arc<RouteAttrs>, u32, Arc<KAttrs>)>,
    learned: Vec<Sender<()>>,
    syncing: Vec<Syncing>,
    /// 收到过 [`KrtMsg::Started`]。
    started: bool,
    backlog: Arc<Backlog>,
    /// 清空、补缺这样的大活从什么时候起没做完。
    busy_since: Option<BTime>,
    strangers: Strangers,
}

/// 节流计时器;其余编号是协议号。
const T_PACE: TimerId = TimerId(u64::MAX);
/// 攒小批,到时回来取。
const T_GATHER: TimerId = TimerId(u64::MAX - 1);
const CACHE_MAX: usize = 4096;

/// 起两个线程,返回写入线程的邮箱。
/// `share` 是写内核最多占的时间(千分之几),`batch` 是每批的目标耗时,`gather` 是最多攒多久(微秒)。
pub fn spawn(
    main: Mailbox<Msg>,
    share: u32,
    batch: i64,
    gather: i64,
    policy: rbird_sys::thread::SchedPolicy,
    backlog: Arc<Backlog>,
) -> io::Result<Mailbox<KrtMsg>> {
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
        r,
        main,
        s: Syncer::new(NetlinkIo::new()?),
        scanner,
        protos: HashMap::new(),
        slots: HashMap::new(),
        pace: Pace::new(share, 20_000),
        waiting: Vec::new(),
        gather: Gather::new(gather),
        failures: 0,
        checked: None,
        cache: HashMap::new(),
        learned: Vec::new(),
        syncing: Vec::new(),
        started: false,
        backlog,
        busy_since: None,
        strangers: Strangers::default(),
    };
    w.s.set_batch_time(batch);
    spawn("krt", Class::Worker, policy, warn, move || w.run())?;
    Ok(mb)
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

fn warn_all(v: Vec<String>) {
    for m in v {
        log!(Warn, "{m}");
    }
}

fn kid(p: ProtoId) -> KrtId {
    KrtId(p.0)
}

const ENOBUFS: i32 = 105;
const EEXIST: i32 = 17;

/// 过一会儿再试可能就成的错误。
fn transient(e: i32) -> bool {
    // EAGAIN、ENOMEM、EBUSY
    matches!(e, 11 | 12 | 16 | ENOBUFS)
}

impl<K: KernelIo> Worker<K> {
    fn run(mut self) {
        let mut ev = Vec::new();
        loop {
            if let Err(e) = self.r.poll(&mut ev) {
                log!(Err, "KRT: {e}");
                return;
            }
            self.turn(&mut ev);
        }
    }

    /// 处理一轮取到的事件。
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
                Event::Timer(T_GATHER) => {
                    for p in self.gather.due() {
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
                Notice::Strays { table, count } => log!(
                    Warn,
                    "KRT: Removed {count} routes of ours from kernel table {table} that should not have been there"
                ),
                Notice::Taken(_) => {
                    // 尽快核对一遍,不等平常的扫描(可能是十分钟)。内核和账对不上才会这样,所以不必常来
                    let now = BTime::now();
                    if self.checked.is_none_or(|t| now.0 - t.0 > 60_000_000) {
                        self.checked = Some(now);
                        resync = true;
                    }
                    log_rl!(RL, Warn, "Netlink: {}", text(EEXIST));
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
                // 别的程序的标签路由不动;要写在日志里,不然看不出这个标签为什么没生效
                Notice::NotOurs(net, by) => log_rl!(
                    RL,
                    Warn,
                    "KRT: Kernel route {net} belongs to another program (protocol {by}), leaving it alone"
                ),
                Notice::Harmed(h) => {
                    resync = true;
                    let what = match h.restored {
                        true => "put it back",
                        false => "could not put it back, please check",
                    };
                    log!(
                        Err,
                        "KRT: MPLS label {} was taken over by another program (protocol {}) while we were changing it: {what}",
                        h.label,
                        h.protocol
                    );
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
                self.r.timers.set(TimerId(p.0.into()), at);
            }
        }
    }

    /// 把写内核的耗时记到账上;额度用完时返回要等到什么时候。
    fn rest(&mut self) -> Option<BTime> {
        let now = BTime::now();
        let us = self.s.take_spent();
        self.pace.spend(now, us);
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
                    self.r.timers.set(TimerId(k.0.into()), at);
                }
            }
            until = self.rest();
        }
        if !self.waiting.is_empty() || self.s.busy() {
            let at = until.max(retry).unwrap_or(BTime::now());
            self.r.timers.set(T_PACE, at);
        }
    }

    fn msg(&mut self, m: KrtMsg) {
        match m {
            KrtMsg::Start(s) => {
                let r = self.s.add(kid(s.proto), s.cfg).map_err(|k| ProtoId(k.0));
                let ok = r.is_ok();
                let _ = s.reply.send(r);
                if ok {
                    let slot = s.handle.slot;
                    self.slots.insert(slot, s.proto);
                    let p = Proto {
                        name: s.name,
                        metric: s.metric,
                        scan_time: s.scan_time,
                        handle: s.handle,
                        debug: s.debug,
                        exporter: s.exporter,
                        cfg: s.cfg,
                        learn: s.learn.map(|(known, mut importer)| {
                            let mb = self.r.mailbox();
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
                        held: true,
                        oldest: None,
                    };
                    self.protos.insert(s.proto, p);
                    self.watch();
                    self.release();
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
                    self.slots.remove(&p.handle.slot);
                    let learn = p.learn.take();
                    if p.cfg.family == Family::Mpls {
                        self.strangers.forget();
                    }
                    // 先释放导出端,主线程随后才能关通道
                    drop(p);
                    if let Some(mut l) = learn {
                        // 学来的从表里清掉;清完由路由表报告,主线程那时才关通道
                        l.importer.op(ChannelOp::Flush);
                        l.importer.flush_wait();
                    }
                    self.watch();
                    self.r.timers.cancel(TimerId(proto.0.into()));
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
            KrtMsg::Labels(v) => warn_all(self.strangers.configure(v)),
            KrtMsg::GrDone => {
                self.protos.values_mut().for_each(|p| p.gr_wait = false);
                self.release();
            }
            KrtMsg::Started => {
                self.started = true;
                self.release();
            }
            KrtMsg::Refeed(p) => {
                if let Some(x) = self.protos.get_mut(&p) {
                    x.exporter.refeed();
                }
                self.export(p);
            }
            // 停掉之前那一轮迟到的:内容已经旧了,结束消息更不能算到新的一轮头上,
            // 否则没学全就先交一次
            KrtMsg::Scanned(q, _) | KrtMsg::ScanDone(q, _) if !self.s.is_current(&q) => {}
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
                    if let Net::Mpls(l) = r.net {
                        self.strangers.see(l, r.protocol);
                    }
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
                if q.cfg.family == Family::Mpls {
                    // 对方不停地换号码时,每轮扫描都有新的
                    static RL: RateLimit = RateLimit::new();
                    for m in self.strangers.scanned(complete) {
                        log_rl!(RL, Warn, "{m}");
                    }
                }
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
                        self.r.timers.set(TimerId(p.0.into()), BTime::now());
                        return;
                    }
                    // 没扫完整的一秒后重来,不等下个周期
                    let next = if complete { x.scan_time.into() } else { 1 };
                    if next > 0 {
                        let at = BTime(BTime::now().0 + next * 1_000_000);
                        self.r.timers.set(TimerId(p.0.into()), at);
                    }
                }
            }
            KrtMsg::Changed(v) => {
                let tables: HashMap<_, _> = self
                    .protos
                    .iter()
                    .filter(|(_, p)| p.learn.is_some())
                    .map(|(id, p)| ((p.cfg.family, p.cfg.table), *id))
                    .collect();
                let mut out: HashMap<ProtoId, Vec<Change>> = HashMap::new();
                for r in v {
                    let Some(family) = Family::of(r.net.net_type()) else {
                        continue;
                    };
                    let Some(id) = tables.get(&(family, r.table)) else {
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
            KrtMsg::IfaceBack(i) => {
                for k in self.s.iface_back(i) {
                    self.r.timers.set(TimerId(k.0.into()), BTime::now());
                }
            }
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
            self.r.timers.set(TimerId(id.0.into()), at);
        }
    }

    /// 该等的都等到了的,开始导出;首次扫描在完整下发之后。从内核学路由的也一样:首次扫描晚了,学到的跟着
    /// 晚,起动时通常是几毫秒。
    fn release(&mut self) {
        if !self.started {
            return;
        }
        let v = self.protos.iter_mut().filter(|(_, p)| p.held && !p.gr_wait);
        let ids: Vec<_> = v
            .map(|(id, p)| {
                p.held = false;
                // 不攒时队列的上限也照原样
                if self.gather.time > 0 {
                    p.exporter.gather();
                }
                p.exporter.start();
                *id
            })
            .collect();
        for p in ids {
            self.export(p);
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
                    self.r.timers.set(TimerId(p.0.into()), at);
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
        let mut ev = Vec::new();
        let more = p.exporter.poll(512, &mut ev);
        // 要在取了之后看:停止之后才发生的变化,取到它就一定看得到标记。连同之前的一起丢掉,
        // 和 `Stop` 清空导出队列一样:要清表的按已写的清,不清表的下次启动对账
        if p.handle.halted() {
            return;
        }
        let mut ready = false;
        let route = |e: &&ExportEvent| matches!(e, ExportEvent::Route(_));
        let changes = ev.iter().filter(route).count();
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
        // 攒着时没有歇成,是又来了新的
        let more = more || {
            let at = self.gather.took(BTime::now(), changes, id);
            at.is_some_and(|at| match p.exporter.rest() {
                true => {
                    self.r.timers.set(T_GATHER, at);
                    false
                }
                false => true,
            })
        };
        if more {
            // 让计时、停止等控制消息有机会先处理
            self.r.mailbox().set_flag(p.handle.slot);
        }
        if ready {
            let name = p.name.clone();
            self.s.feed_end(kid(id));
            // 只用来写日志,丢了不要紧
            let fed = Msg::Fed(p.exporter.channel());
            let _ = self.main.try_send(Lane::Control, fed);
            if !self.s.is_initialized(kid(id)) {
                if p.debug & rbird_conf::debug::EVENTS != 0 {
                    log!(Trace, "{name}: Scanning routing table");
                }
                self.start_scan(id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 随机到达、速率在门槛(约每秒 60 条)上下来回变:任何时候都不比不攒醒得多。
    #[test]
    fn gathering_never_wakes_more_than_plain() {
        // 每条变化单独来时醒一次。返回攒的时候醒几次对变化条数的千分比
        let wakes = |rates: &[i64], period: i64| {
            let mut x = 12345u64;
            let mut rnd = || {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (x >> 33) as f64 / (1u64 << 31) as f64
            };
            let (mut at, mut t) = (Vec::new(), 0i64);
            while t < 60_000_000 {
                let r = rates[(t / period) as usize % rates.len()];
                t += (-(1.0 - rnd()).ln() * 1e6 / r as f64) as i64 + 1;
                at.push(t);
            }
            let (mut g, mut i, mut n) = (Gather::new(25_000), 0, 0);
            while i < at.len() {
                // 被叫醒,取走这一条
                let (mut now, mut got) = (at[i], 1);
                i += 1;
                n += 1;
                while let Some(until) = g.took(BTime(now), got, ProtoId(1)) {
                    // 定时回来,取走其间到的
                    now = until.0;
                    g.due();
                    n += 1;
                    got = at[i..].iter().take_while(|t| **t <= now).count();
                    i += got;
                }
            }
            n * 1000 / at.len()
        };
        for r in [5, 20, 40, 50, 60, 70, 100, 143, 500] {
            assert!(wakes(&[r], 1_000_000) <= 1005, "每秒 {r} 条");
        }
        for (r, period) in [
            ([40, 80], 1_000_000),
            ([40, 80], 100_000),
            ([20, 100], 200_000),
            ([10, 200], 100_000),
            ([55, 65], 500_000),
        ] {
            let w = wakes(&r, period);
            assert!(w <= 1000, "{r:?} 每 {period} 微秒换一次:{w}");
        }
        assert!(wakes(&[500], 1_000_000) < 150);
    }

    #[test]
    fn steady_changes_are_gathered() {
        let (a, b) = (ProtoId(1), ProtoId(2));
        let ms = |t: i64| BTime(1 + t * 1000);
        // 每 `gap` 毫秒来一条,一秒里歇了几次
        let rests = |gap: i64| {
            let mut g = Gather::new(25_000);
            let n = 1000 / gap;
            (0..n)
                .filter(|k| g.took(ms(1000 + k * gap), 1, a).is_some())
                .count()
        };
        // 每秒 1、10、20、40 条:歇了也攒不到,一次都不歇
        assert_eq!([500, 100, 50, 25].map(rests), [0; 4]);
        // 每秒 140 条以上:很快就一直歇着
        assert!(rests(7) > 110 && rests(2) > 480);
        // 两个协议合用一个钟点;到点发现没有新的,回到照常等叫醒
        let mut g = Gather::new(25_000);
        assert_eq!(g.took(ms(500), 100, a), Some(ms(525)));
        assert_eq!(g.took(ms(510), 1, b), Some(ms(525)));
        assert_eq!(g.due(), [a, b]);
        assert_eq!(g.took(ms(525), 0, a), None);
        assert!(g.due().is_empty());
        // 停了一阵之后又是孤零零的一条
        assert_eq!(g.took(ms(900), 1, a), None);
        let mut off = Gather::new(0);
        assert_eq!(off.took(ms(1), 500, a), None);
    }

    /// 从歇下到该回来取,最多 `time`:变化一直来、两个协议交错着来、线程忙得跨过了钟点,都不往后推。
    #[test]
    fn a_rest_is_never_extended() {
        const TIME: i64 = 25_000;
        let (a, b) = (ProtoId(1), ProtoId(2));
        // 线程一轮要忙多久(微秒):从很闲到比一次歇的还久
        for busy in [100, 1000, 7000, 24_000, 26_000, 60_000] {
            let mut g = Gather::new(TIME);
            // 各协议从什么时候歇下的
            let mut since = [None::<i64>; 2];
            let (mut now, mut rests) = (1_000_000, 0);
            for k in 0..2000 {
                // 到点的计时排在一轮的最前面,之后才是叫醒
                if g.until.is_some_and(|t| t.0 <= now) {
                    for p in g.due() {
                        let from = since[p.0 as usize - 1].take().unwrap();
                        // 到点那一刻线程可能正忙着上一轮
                        assert!(now - from <= TIME + busy, "忙 {busy}:等了 {}", now - from);
                    }
                }
                // 一轮忙到一半,另一个协议的急事来了
                now += busy;
                let p = [a, b][k % 2];
                if let Some(at) = g.took(BTime(now), 20, p) {
                    rests += 1;
                    let from = since[p.0 as usize - 1].get_or_insert(now);
                    assert!(at.0 <= *from + TIME, "忙 {busy}:钟点被推后");
                }
            }
            assert!(rests > 1000, "忙 {busy}:没歇过,等于没测");
        }
    }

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

    /// 假内核:只数写了几条、删了几条。
    #[derive(Clone, Default)]
    struct Counts(std::rc::Rc<std::cell::Cell<(usize, usize)>>);
    impl KernelIo for Counts {
        fn exec(&mut self, b: &rbird_sys::nl::Builder) -> io::Result<Vec<(u32, i32)>> {
            const RTM_DELROUTE: u16 = 25;
            let (mut add, mut del) = self.0.get();
            for m in Msgs(b.bytes()) {
                match m.ty {
                    RTM_DELROUTE => del += 1,
                    _ => add += 1,
                }
            }
            self.0.set((add, del));
            Ok(Vec::new())
        }
    }

    const N: usize = 512;
    const KRT: ProtoId = ProtoId(1);
    const BGP: ProtoId = ProtoId(2);

    /// 写内核线程的一套,放在本线程上一轮一轮地走;`N` 条 BGP 路由已经写进假内核。
    struct Rig {
        w: Worker<Counts>,
        kernel: Counts,
        handle: Handle,
        rib: rbird_rib::Rib,
        bgp: Importer,
        // 收信的一头要留着
        _main: Reactor<Msg>,
        _scan: Reactor<ScanMsg>,
    }

    fn nets() -> impl Iterator<Item = Net> {
        let a = u32::from(std::net::Ipv4Addr::new(198, 18, 0, 0));
        (0..N as u32).map(move |i| Net::Ip4(Prefix4::new((a + (i << 8)).into(), 24).unwrap()))
    }

    impl Rig {
        fn new() -> Self {
            let mut r = Self::open(true, false);
            let end = BTime::now().0 + 20_000_000;
            while r.kernel.0.get().0 < N {
                assert!(BTime::now().0 < end, "{:?}", r.kernel.0.get());
                r.round(&[]);
            }
            assert_eq!(r.kernel.0.get(), (N, 0));
            r
        }

        /// 走一轮;要扫描就答,内核里原来有 `left` 这些。返回要了几次扫描。
        fn round(&mut self, left: &[KRoute]) -> usize {
            let mut ev = events(&mut self.w.r);
            self.w.turn(&mut ev);
            let mut n = 0;
            for e in events(&mut self._scan) {
                if let Event::Msg(ScanMsg::Scan(q)) = e {
                    n += 1;
                    let mb = self.w.r.mailbox();
                    let all = KrtMsg::Scanned(q, left.to_vec());
                    assert!(mb.send_wait(Lane::Data, all).is_ok());
                    let m = KrtMsg::ScanDone(q, Ok(true));
                    assert!(mb.send_wait(Lane::Data, m).is_ok());
                }
            }
            events(&mut self._main);
            n
        }

        /// 起了一个内核协议,一轮还没走。`started`:起动的那批早就定下来了。
        fn open(started: bool, gr_wait: bool) -> Self {
            use rbird_rib::*;
            let (main_r, main) = Reactor::new(ReactorSize::default()).unwrap();
            let (r, mb) = Reactor::new(ReactorSize {
                queue: 256,
                flags: 8,
                preallocate: false,
            })
            .unwrap();
            let (scan_r, scanner) = Reactor::new(ReactorSize::default()).unwrap();
            let mut c = RibConfig::new(Arc::new(crate::msg::Hooks(main.clone())));
            c.shards = 2;
            let rib = Rib::new(c);
            let t = TableId(1);
            rib.create_table(t, TableConfig::new("master4", NetType::Ip4))
                .unwrap();
            rib.add_proto(KRT, "kernel1", ProtoClass::Kernel);
            rib.add_proto(BGP, "bgp1", ProtoClass::Bgp);
            let c = ChannelConfig::new(ChannelId(2), BGP, "ipv4", t);
            let mut bgp = rib.open_channel(c).unwrap().importer();
            let src = bgp.source(0);
            let via = Dest::via([192, 0, 2, 1].into(), IfIndex(2));
            let a = Arc::new(RouteAttrs::new(RtsSource::Bgp, via, 100));
            for net in nets() {
                let attrs = Some(a.clone());
                bgp.update(RouteUpdate { net, src, attrs });
            }
            bgp.flush_wait();
            rib.settle();

            let handle = Handle::new(3);
            let mut c = ChannelConfig::new(ChannelId(1), KRT, "ipv4", t);
            c.out_filter = FilterSpec::Accept;
            c.policy = Arc::new(KrtPolicy(KRT));
            let wake = mb.clone();
            let ch = rib.open_channel(c).unwrap();
            let (reply, _) = std::sync::mpsc::channel();
            let start = Start {
                proto: KRT,
                name: "kernel1".into(),
                cfg: KrtConfig {
                    family: Family::V4,
                    table: 100,
                },
                metric: 32,
                scan_time: 0,
                handle: handle.clone(),
                debug: 0,
                exporter: ch.exporter(Arc::new(move || wake.set_flag(3))),
                gr_wait,
                learn: None,
                reply,
            };
            let kernel = Counts::default();
            let w = Worker {
                r,
                main,
                s: Syncer::new(kernel.clone()),
                scanner,
                protos: HashMap::new(),
                slots: HashMap::new(),
                pace: Pace::new(1000, 20_000),
                waiting: Vec::new(),
                failures: 0,
                checked: None,
                cache: HashMap::new(),
                learned: Vec::new(),
                syncing: Vec::new(),
                started,
                backlog: Arc::default(),
                busy_since: None,
                strangers: Strangers::default(),
                gather: Gather::new(0),
            };
            let m = KrtMsg::Start(Box::new(start));
            assert!(mb.send_wait(Lane::Control, m).is_ok());
            Self {
                w,
                kernel,
                handle,
                rib,
                bgp,
                _main: main_r,
                _scan: scan_r,
            }
        }

        /// 照关机的次序来:先停内核协议,再撤掉 BGP 的路由;写内核的线程这段时间没醒。
        /// 返回它醒来那一轮取到的事件。
        fn stop_then_withdraw(&mut self, flush: bool) -> Vec<Event<KrtMsg>> {
            self.handle.stop(&self.w.r.mailbox(), KRT, flush, false);
            let src = self.bgp.source(0);
            for net in nets() {
                self.bgp.update(RouteUpdate {
                    net,
                    src,
                    attrs: None,
                });
            }
            self.bgp.flush_wait();
            self.rib.settle();
            let ev = events(&mut self.w.r);
            // 确认真的凑成了要测的情形:标志在前,停止在后
            let flag = ev.iter().position(|e| matches!(e, Event::Flag(3)));
            let stop = |e: &_| matches!(e, Event::Msg(KrtMsg::Stop { .. }));
            assert!(flag.unwrap() < ev.iter().position(stop).unwrap());
            assert!(self.w.protos[&KRT].exporter.has_pending());
            ev
        }

        /// 把停止走完,返回从内核里删了几条。
        fn finish(&mut self) -> usize {
            while self.w.s.busy() {
                self.w.turn(&mut Vec::new());
            }
            assert!(self.w.protos.is_empty());
            self.kernel.0.get().1
        }
    }

    /// 取一轮,最多等 10 毫秒。
    fn events<M>(r: &mut Reactor<M>) -> Vec<Event<M>> {
        const WAKE: TimerId = TimerId(u64::MAX - 2);
        r.timers.set(WAKE, BTime(BTime::now().0 + 10_000));
        let mut ev = Vec::new();
        r.poll(&mut ev).unwrap();
        r.timers.cancel(WAKE);
        ev.retain(|e| !matches!(e, Event::Timer(WAKE)));
        ev
    }

    /// 起动的那批路由还没定下来时不对账:上一个进程留在内核里的,不会先当成多余的删掉再加回来。
    #[test]
    fn the_kernel_is_left_alone_until_the_first_routes_settle() {
        // 早就定下来的那种就是原来的样子:这份测试要能看出差别
        for early in [false, true] {
            let mut r = Rig::open(early, false);
            // 默认路由此刻还没算出来,内核里有上一个进程写的
            let zero = Net::Ip4(Prefix4::new([0, 0, 0, 0].into(), 0).unwrap());
            let via = Dest::via([192, 0, 2, 1].into(), IfIndex(2));
            let left = [KRoute {
                new: true,
                net: zero,
                table: 100,
                protocol: RTPROT_BIRD,
                attrs: KAttrs::new(via.clone(), 32),
            }];
            let mut scans = 0;
            (0..20).for_each(|_| scans += r.round(&left));
            let (_, del) = r.kernel.0.get();
            assert_eq!((scans, del), if early { (1, 1) } else { (0, 0) });
            let attrs = Some(Arc::new(RouteAttrs::new(RtsSource::Bgp, via, 100)));
            let src = r.bgp.source(0);
            let net = zero;
            r.bgp.update(RouteUpdate { net, src, attrs });
            r.bgp.flush_wait();
            r.rib.settle();
            let mb = r.w.r.mailbox();
            assert!(mb.send_wait(Lane::Control, KrtMsg::Started).is_ok());
            (0..40).for_each(|_| scans += r.round(&left));
            assert_eq!(scans, 1, "只扫一次");
            let (add, del) = r.kernel.0.get();
            // 已经在内核里、又一样的不重写
            let want = if early { (N + 1, 1) } else { (N, 0) };
            assert_eq!((add, del), want);
        }
    }

    /// 没放开之前就停掉、或者换了导出过滤器:内核里旧的不动;放开之后,停掉的不会又导出来。
    #[test]
    fn stopping_or_refeeding_early_leaves_the_kernel_alone() {
        for stop in [Some(true), Some(false), None] {
            let mut r = Rig::open(false, false);
            r.round(&[]);
            let mb = r.w.r.mailbox();
            match stop {
                Some(flush) => r.handle.stop(&mb, KRT, flush, false),
                None => assert!(mb.send_wait(Lane::Control, KrtMsg::Refeed(KRT)).is_ok()),
            }
            let mut scans = 0;
            (0..20).for_each(|_| scans += r.round(&[]));
            assert_eq!((scans, r.kernel.0.get()), (0, (0, 0)), "{stop:?}");
            assert!(mb.send_wait(Lane::Control, KrtMsg::Started).is_ok());
            (0..40).for_each(|_| scans += r.round(&[]));
            let want = if stop.is_some() {
                (0, (0, 0))
            } else {
                (1, (N, 0))
            };
            assert_eq!((scans, r.kernel.0.get()), want, "{stop:?}");
        }
    }

    /// 参加平滑重启恢复的,两样都等到了才导出,谁先谁后都行。
    #[test]
    fn recovery_and_the_first_routes_are_both_waited_for() {
        for order in [[true, false], [false, true]] {
            let mut r = Rig::open(false, true);
            let mb = r.w.r.mailbox();
            for (i, gr) in order.into_iter().enumerate() {
                let m = if gr { KrtMsg::GrDone } else { KrtMsg::Started };
                assert!(mb.send_wait(Lane::Control, m).is_ok());
                (0..40).for_each(|_| _ = r.round(&[]));
                assert_eq!(r.kernel.0.get().0, [0, N][i]);
            }
        }
    }

    #[test]
    fn a_wakeup_ahead_of_the_stop_does_not_withdraw_kept_routes() {
        let mut r = Rig::new();
        let mut ev = r.stop_then_withdraw(false);
        r.w.turn(&mut ev);
        assert_eq!(r.finish(), 0);
    }

    /// 队列的锁正被别人拿着时,这一轮只交标志,停止要到下一轮。
    #[test]
    fn a_wakeup_without_the_stop_does_not_withdraw_kept_routes() {
        let mut r = Rig::new();
        let ev = r.stop_then_withdraw(false);
        let (mut later, mut first) = ev
            .into_iter()
            .partition::<Vec<_>, _>(|e| matches!(e, Event::Msg(_)));
        r.w.turn(&mut first);
        assert_eq!(r.kernel.0.get(), (N, 0));
        r.w.turn(&mut later);
        assert_eq!(r.finish(), 0);
    }

    /// 不留路由的停止:丢掉的撤销不能让清理漏掉,每条正好删一次。
    #[test]
    fn a_flushing_stop_still_clears_everything_once() {
        let mut r = Rig::new();
        let mut ev = r.stop_then_withdraw(true);
        r.w.turn(&mut ev);
        assert_eq!(r.finish(), N);
    }
}
