//! 内核写入线程:收各内核协议的导出事件,批量写内核,定期对账。
//! 扫描在另一个线程上读,读完一批送回来。

use crate::msg::Msg;
use rbird_core::*;
use rbird_rib::{ExportPolicy, Exporter, PreExport};
use rbird_sys::krt::{
    scan, KrtConfig, KrtId, NetlinkIo, Notice, Pace, ScanRequest, Step, SyncStatus, Syncer,
};
use rbird_sys::log::RateLimit;
use rbird_sys::nl::route::{KAttrs, KRoute, Metric, RTAX_CC_ALGO, RTAX_MAX};
use rbird_sys::nl::{Socket, RX_BUF};
use rbird_sys::{log, log_rl, Event, Lane, Mailbox, Reactor, ReactorSize, SendError, TimerId};
use std::collections::HashMap;
use std::io;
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
    /// 出方向过滤器换了,重新下发。
    Refeed(ProtoId),
    Scanned(ScanRequest, Vec<KRoute>),
    ScanDone(ScanRequest, io::Result<bool>),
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
}

struct Worker {
    r: Reactor<KrtMsg>,
    main: Mailbox<Msg>,
    s: Syncer<NetlinkIo>,
    scanner: Mailbox<ScanRequest>,
    protos: HashMap<ProtoId, Proto>,
    slots: HashMap<u32, ProtoId>,
    /// 相同属性只转换一次:全表的路由常常只有几百种内核属性。
    pace: Pace,
    /// 额度用完了,等着接着导出的。
    waiting: Vec<ProtoId>,
    /// 连续几次写内核出问题,决定隔多久重新对账。
    failures: u32,
    cache: HashMap<usize, (Arc<RouteAttrs>, u32, Arc<KAttrs>)>,
}

/// 节流计时器;其余编号是协议号。
const T_PACE: TimerId = TimerId(u64::MAX);
const CACHE_MAX: usize = 4096;

/// 起两个线程,返回写入线程的邮箱。
/// `share` 是写内核最多占的时间(千分之几),`batch` 是每批的目标耗时(微秒)。
pub fn spawn(
    main: Mailbox<Msg>,
    share: u32,
    batch: i64,
    policy: rbird_sys::thread::SchedPolicy,
) -> io::Result<Mailbox<KrtMsg>> {
    use rbird_sys::thread::{spawn, Class};
    let warn = |w: &str| log!(Warn, "{w}");
    let (r, mb) = Reactor::new(ReactorSize {
        queue: 256,
        flags: MAX_KRT,
        preallocate: false,
    })?;
    let (sr, scanner) = Reactor::new(ReactorSize {
        queue: MAX_KRT,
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
        failures: 0,
        cache: HashMap::new(),
    };
    w.s.set_batch_time(batch);
    spawn("krt", Class::Worker, policy, warn, move || w.run())?;
    Ok(mb)
}

fn scan_loop(mut r: Reactor<ScanRequest>, sock: Socket, back: Mailbox<KrtMsg>) {
    let mut buf = vec![0; RX_BUF];
    let mut seq = 0u32;
    let mut ev = Vec::new();
    loop {
        if let Err(e) = r.poll(&mut ev) {
            log!(Err, "KRT: scanner: {e}");
            return;
        }
        for e in ev.drain(..) {
            let Event::Msg(q) = e else { continue };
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

/// 过一会儿再试可能就成的错误。
fn transient(e: i32) -> bool {
    // EAGAIN、ENOMEM、EBUSY、ENOBUFS
    matches!(e, 11 | 12 | 16 | 105)
}

impl Worker {
    fn run(mut self) {
        let mut ev = Vec::new();
        loop {
            if let Err(e) = self.r.poll(&mut ev) {
                log!(Err, "KRT: {e}");
                return;
            }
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
        }
    }

    /// 记下写内核的问题,需要的话安排重新对账。
    fn report(&mut self) {
        static RL: RateLimit = RateLimit::new();
        let text = |e| rbird_sys::process::strerror(&io::Error::from_raw_os_error(e));
        let mut resync = false;
        for n in std::mem::take(&mut self.s.notices) {
            match n {
                Notice::Failed(net, e) => {
                    // 暂时的问题很快再试;配置造成的(比如网关不可达)等平常的扫描
                    resync |= transient(e);
                    log_rl!(RL, Warn, "Netlink: {net}: {}", text(e));
                }
                Notice::Stuck(net, e) => {
                    resync = true;
                    log_rl!(RL, Err, "Netlink: Cannot remove {net}: {}", text(e));
                }
                Notice::Overrun => {
                    resync = true;
                    log_rl!(RL, Warn, "Kernel dropped some netlink messages, resyncing");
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
                    self.slots.insert(s.slot, s.proto);
                    let mut p = Proto {
                        name: s.name,
                        metric: s.metric,
                        scan_time: s.scan_time,
                        slot: s.slot,
                        debug: s.debug,
                        exporter: s.exporter,
                    };
                    p.exporter.start();
                    self.protos.insert(s.proto, p);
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
                    // 先释放导出端,主线程随后才能关通道
                    drop(p);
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
            KrtMsg::Refeed(p) => {
                if let Some(x) = self.protos.get_mut(&p) {
                    x.exporter.refeed();
                }
                self.export(p);
            }
            KrtMsg::Scanned(q, v) => {
                for r in v {
                    // `learn` 还没做:别人写的路由只看不管
                    self.s.scanned(&q, r);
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
                if let Some(x) = self.protos.get(&p) {
                    // 没扫完整的一秒后重来,不等下个周期
                    let next = if complete { x.scan_time.into() } else { 1 };
                    if next > 0 {
                        let at = BTime(BTime::now().0 + next * 1_000_000);
                        self.r.timers.set(TimerId(p.0.into()), at);
                    }
                }
            }
        }
    }

    fn start_scan(&mut self, p: ProtoId) {
        if self.protos.contains_key(&p) {
            match self.s.begin_scan(kid(p)) {
                // 每个协议同时只有一个扫描,队列按协议数留够了
                Some(q) => drop(self.scanner.try_send(Lane::Control, q)),
                None if self.s.busy() => {
                    let at = BTime(BTime::now().0 + 200_000);
                    self.r.timers.set(TimerId(p.0.into()), at);
                }
                None => {}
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
        let mut ev = Vec::new();
        let more = p.exporter.poll(512, &mut ev);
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
        if more {
            // 让计时、停止等控制消息有机会先处理
            self.r.mailbox().set_flag(p.slot);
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
