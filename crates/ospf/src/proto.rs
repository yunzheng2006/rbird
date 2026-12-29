//! 协议实例:状态、入口、计时、路由计算的发起与结果落实。
//! 对照 `ospf.c`、`rt.c` 的 `rt_sync()`、`topology.c` 的外部路由部分。

use crate::api::*;
use crate::config::*;
use crate::iface::OIface;
use crate::lsa::*;
use crate::lsdb::*;
use crate::neigh::Neigh;
use crate::spf::{self, *};
use rbird_bfd::ifs::*;
use rbird_bfd::util::{Lateness, Level, Rng, Tbf};
use rbird_core::time::BTime;
use rbird_core::{IfIndex, Net, NextHop, NextHops, RouterId, RtsSource};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;

pub(crate) const SEC: i64 = 1_000_000;
/// 自己生成同一 LSA 的最短间隔。
pub(crate) const MIN_LS_INTERVAL: i64 = 5 * SEC;
/// 收同一 LSA 的最短间隔。
pub(crate) const MIN_LS_ARRIVAL: i64 = SEC;
const LS_REFRESH_TIME: i64 = 1800;

pub(crate) fn after(now: BTime, secs: u32) -> BTime {
    BTime(now.0 + secs as i64 * SEC)
}

/// 运行中的区。
#[derive(Debug)]
pub(crate) struct Area {
    pub id: u32,
    pub cf: AreaConfig,
    pub options: u32,
    /// 自己的 Router-LSA。
    pub rt: Option<Key>,
    pub update_rt_lsa: bool,
    pub transit: bool,
    pub translate: Translate,
    pub translator_timer: Option<BTime>,
    pub active: BTreeSet<(bool, Net)>,
    pub marked: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Translate {
    Off,
    On,
    /// 退出前的等待。
    Wait,
}

/// 运行统计。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Stats {
    /// hello 计时器的迟到时间。
    pub hello_late: Lateness,
    pub spf_runs: u64,
    /// 最近一次、最长一次路由计算用时(微秒)。
    pub spf_last_us: u64,
    pub spf_max_us: u64,
    /// 因为到上限没有收下的 LSA。
    pub lsa_refused: u64,
    pub rx: u64,
    pub tx: u64,
}

/// 待发报文的计数,见 [`Ospf::take_out_stats`]。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct OutStats {
    /// 待发报文占的内存,最多到过多少字节(按缓冲的容量算)。
    pub peak: usize,
    /// 等着答同一个邻居的,记着它们占的内存最多到过多少字节(一条按 [`REPLY_COST`](crate::config::REPLY_COST) 算)。
    pub neigh_peak: usize,
    /// 同上,各邻居之和。上限管的是这个。
    pub reply_peak: usize,
    /// 到上限没有答的条数;对方过一个重传间隔会再来要。
    pub dropped: u64,
    /// 已经排着、没有再记一遍的条数。
    pub repeated: u64,
}

/// 一个 `protocol ospf`。
pub struct Ospf {
    pub(crate) cf: Arc<OspfConfig>,
    pub(crate) limits: Limits,
    pub(crate) rng: Rng,
    pub(crate) wall_base: i64,
    pub(crate) ifs: IfTable,
    pub(crate) areas: Vec<Area>,
    pub(crate) ifaces: BTreeMap<IfaceId, OIface>,
    pub(crate) neighs: BTreeMap<NeighId, Neigh>,
    pub(crate) next_iface: u32,
    pub(crate) next_neigh: u32,
    pub(crate) db: Lsdb,
    /// 处于 Exchange、Loading 的邻居数。
    pub(crate) padj: u32,
    /// 正在帮多少个邻居优雅重启。
    pub(crate) gr_count: u32,
    /// 本机平滑重启:恢复期、恢复期的上限、等着撤旧 LSA、在等哪一轮计算。见 `restart.rs`。
    pub(crate) gr_recovery: bool,
    pub(crate) gr_cleanup: bool,
    pub(crate) gr_timeout: BTime,
    pub(crate) gr_mark: Option<u64>,
    /// 要重新计算路由。
    pub(crate) calcrt: bool,
    /// 算完强制重发全部路由。
    reload: bool,
    job_reload: bool,
    /// 本轮调度决定发起计算;等泛洪发出后再做快照。
    spf_due: bool,
    disp_at: Option<BTime>,
    /// 快速调度:提前的一次、上次时刻、当前间隔(毫秒)。
    fast_at: Option<BTime>,
    fast_last: Option<BTime>,
    fast_hold: u32,
    pub(crate) flood_pending: bool,
    pub(crate) csn64: u64,
    /// v3 的 LSA 编号。
    ids: BTreeMap<Net, u32>,
    ids_used: BTreeSet<u32>,
    /// 正在引入的外部路由。
    exported: BTreeSet<Net>,
    routes: BTreeMap<Net, OspfRoute>,
    dirty: BTreeSet<Net>,
    idle_job: Option<Box<SpfJob>>,
    generation: u64,
    running: bool,
    /// 发起过多少轮计算;正在算的就是第 `started` 轮。
    started: u64,
    next_mark: u64,
    marks: Vec<Mark>,
    /// 见 [`Ospf::first_done`]。
    pub(crate) first_mark: Option<u64>,
    /// 什么时候起来的。
    pub(crate) began: BTime,
    /// 最近一次调用给的时刻。
    clock: BTime,
    pub(crate) out: VecDeque<Output>,
    /// `out` 里各报文的缓冲容量之和,只用来计数。
    pub(crate) out_bytes: usize,
    /// 各邻居等着答的 LSA,各排各的,轮着发,轮到时才做报文:见 [`Ospf::next_reply`]。
    pub(crate) turns: VecDeque<(NeighId, VecDeque<Key>)>,
    /// `turns` 里的都刚发过一口气,到这时才接着发。
    pub(crate) reply_at: Option<BTime>,
    /// `turns` 里都有谁的哪一条。
    pub(crate) owed: BTreeSet<(NeighId, Key)>,
    pub(crate) out_stats: OutStats,
    pub(crate) bufs: Vec<Vec<u8>>,
    pub(crate) scratch: Vec<u8>,
    pub(crate) log_pkt: Tbf,
    pub(crate) log_lsa: Tbf,
    /// v3 承载 IPv4 时,没有 IPv4 地址的接口用的公共下一跳。
    pub(crate) loopback_addr: Option<IpAddr>,
    pub(crate) stats: Stats,
    down: bool,
}

/// 还没过的标记,见 [`Ospf::calc_mark`]。
struct Mark {
    id: u64,
    at: BTime,
    /// 这一轮算完就算过。`None`:本机的拓扑变化还没写进 LSA,不知道要等哪一轮。
    round: Option<u64>,
}

/// 各种计时器,也是 [`Ospf::poll`] 里到点后要做的事。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(crate) enum Timer {
    // hello 与失联判断排在前面:同时到点时先做
    Hello(IfaceId),
    Poll(IfaceId),
    Wait(IfaceId),
    Inactivity(NeighId),
    Gr(NeighId),
    AckDelay(NeighId),
    Dbdes(NeighId),
    Lsrq(NeighId),
    Lsrt(NeighId),
    Translator(u32),
    Disp,
    Fast,
    Reply,
}

impl Ospf {
    /// `cf` 要先过 [`OspfConfig::finish`]。
    pub fn new(cf: Arc<OspfConfig>, limits: Limits, seed: u64, now: BTime) -> Self {
        Self::build(cf, limits, seed, now, false)
    }

    pub(crate) fn build(
        cf: Arc<OspfConfig>,
        limits: Limits,
        seed: u64,
        now: BTime,
        recover: bool,
    ) -> Self {
        let v2 = cf.is_v2();
        let mut p = Ospf {
            ifs: IfTable::new(cf.vrf),
            db: Lsdb::new(v2, &limits),
            limits,
            rng: Rng(seed),
            wall_base: 0,
            areas: Vec::new(),
            ifaces: BTreeMap::new(),
            neighs: BTreeMap::new(),
            next_iface: 0,
            next_neigh: 0,
            padj: 0,
            gr_count: 0,
            gr_recovery: recover,
            gr_cleanup: false,
            gr_timeout: after(now, cf.gr_time),
            gr_mark: None,
            calcrt: false,
            reload: false,
            job_reload: false,
            spf_due: false,
            disp_at: Some(BTime(now.0 + 100_000)),
            fast_at: None,
            fast_last: None,
            fast_hold: 0,
            flood_pending: false,
            csn64: 0,
            ids: BTreeMap::new(),
            ids_used: BTreeSet::new(),
            exported: BTreeSet::new(),
            routes: BTreeMap::new(),
            dirty: BTreeSet::new(),
            idle_job: Some(Box::default()),
            generation: 0,
            running: false,
            started: 0,
            next_mark: 0,
            marks: Vec::new(),
            first_mark: None,
            began: now,
            clock: now,
            out: VecDeque::with_capacity(256),
            out_bytes: 0,
            turns: VecDeque::new(),
            reply_at: None,
            owed: BTreeSet::new(),
            out_stats: OutStats::default(),
            bufs: (0..16).map(|_| Vec::with_capacity(2048)).collect(),
            scratch: Vec::with_capacity(1 << 16),
            log_pkt: Tbf::new(1, 5),
            log_lsa: Tbf::new(4, 20),
            loopback_addr: None,
            stats: Stats::default(),
            down: false,
            cf,
        };
        if recover {
            p.trace(|| "Graceful restart started".into());
        }
        for a in p.cf.clone().areas.iter() {
            p.area_add(a);
        }
        p
    }

    pub fn config(&self) -> &Arc<OspfConfig> {
        &self.cf
    }
    /// `debug` 命令:只换调试开关。
    pub fn set_debug(&mut self, d: rbird_bfd::util::Debug) {
        Arc::make_mut(&mut self.cf).debug = d;
    }
    pub fn stats(&self) -> &Stats {
        &self.stats
    }
    /// 迟到统计重新开始记;别的计数不动。
    pub fn reset_late(&mut self) {
        self.stats.hello_late = Lateness::default();
    }
    pub(crate) fn v2(&self) -> bool {
        self.cf.is_v2()
    }
    pub(crate) fn router_id(&self) -> u32 {
        self.cf.router_id.0
    }

    /// 墙上时间换算:`BTime(0)` 对应的 UNIX 微秒数。用于口令有效期和 v2 的认证序号。
    pub fn set_wall_base(&mut self, base: i64) {
        self.wall_base = base;
    }
    pub fn wall_base(&self) -> i64 {
        self.wall_base
    }

    pub(crate) fn log(&mut self, l: Level, m: String) {
        let m = format!("{}: {m}", self.cf.name);
        self.out.push_back(Output::Log(l, m));
    }
    /// 限速后的日志。原文自带实例名;开始丢弃时的 `...` 不带(与 `log_rl()` 相同)。
    pub(crate) fn log_raw(&mut self, l: Level, m: Option<String>) {
        self.out.extend(m.map(|m| Output::Log(l, m)));
    }
    /// `debug { events }`
    pub(crate) fn trace(&mut self, f: impl FnOnce() -> String) {
        if self.cf.debug.events {
            self.log(Level::Trace, f());
        }
    }
    /// `debug { packets }`
    pub(crate) fn trace_pkt(&mut self, f: impl FnOnce() -> String) {
        if self.cf.debug.packets {
            self.log(Level::Trace, f());
        }
    }
    pub(crate) fn warn_pkt(&mut self, now: BTime, l: Level, f: impl FnOnce() -> String) {
        let name = &self.cf.name;
        let m = self.log_pkt.limit(now, || format!("{name}: {}", f()));
        self.log_raw(l, m);
    }

    // ---- 区 ----

    fn area_options(&self, k: AreaKind) -> u32 {
        let c = &self.cf;
        let kind = match k {
            AreaKind::Normal => OPT_E,
            AreaKind::Stub => 0,
            AreaKind::Nssa => OPT_N,
        };
        let own = if self.v2() {
            OPT_O
        } else {
            (if c.af == Af::Ip6 && !c.af_mc {
                OPT_V6
            } else {
                0
            }) | (if c.stub_router { 0 } else { OPT_R })
                | (if c.af_ext { OPT_AF } else { 0 })
        };
        kind | own
    }

    fn area_add(&mut self, a: &AreaConfig) {
        self.trace(|| format!("Adding area {}", a.id));
        self.areas.push(Area {
            id: a.id.0,
            options: self.area_options(a.kind),
            cf: a.clone(),
            rt: None,
            update_rt_lsa: false,
            transit: false,
            translate: Translate::Off,
            translator_timer: None,
            active: BTreeSet::new(),
            marked: false,
        });
        self.notify_rt(a.id.0);
    }

    pub(crate) fn area(&self, id: u32) -> Option<&Area> {
        self.areas.iter().find(|a| a.id == id)
    }
    pub(crate) fn area_mut(&mut self, id: u32) -> Option<&mut Area> {
        self.areas.iter_mut().find(|a| a.id == id)
    }
    pub(crate) fn area_kind(&self, id: u32) -> AreaKind {
        self.area(id).map_or(AreaKind::Normal, |a| a.cf.kind)
    }

    fn flush_area(&mut self, id: u32, now: BTime) {
        self.walk(|p, i| {
            let k = p.db.get(i).key;
            if lsa_scope(k.ty) == S_AREA && k.domain == id {
                p.flush_lsa(i, now);
            }
        });
    }

    /// 按插入次序走一遍库;途中可以增删。
    pub(crate) fn walk(&mut self, mut f: impl FnMut(&mut Self, LsaId)) {
        let mut s = 0;
        while let Some(i) = self.db.next_from(s) {
            s = self.db.get(i).seq + 1;
            f(self, i);
        }
    }

    // ---- 变化登记 ----

    /// Router-LSA 要更新。
    pub(crate) fn notify_rt(&mut self, area: u32) {
        if let Some(a) = self.area_mut(area) {
            a.update_rt_lsa = true;
        }
        self.kick();
    }

    pub(crate) fn schedule_rtcalc(&mut self) {
        if !self.calcrt {
            self.trace(|| "Scheduling routing table calculation".into());
            self.calcrt = true;
        }
        self.kick();
    }

    /// 快速调度打开时,提前安排一次处理;否则什么也不做,等下一个 tick。
    pub(crate) fn kick(&mut self) {
        if self.cf.fast_spf.is_some() && self.fast_at.is_none() {
            // 先记下,poll() 里再换算成时刻(这里没有当前时间)
            self.fast_at = Some(BTime(i64::MIN));
        }
    }

    fn arm_fast(&mut self, now: BTime) {
        let (Some(f), Some(BTime(i64::MIN))) = (self.cf.fast_spf, self.fast_at) else {
            return;
        };
        let ms = |v: u32| v as i64 * 1000;
        let mut at = now.0 + ms(f.initial);
        match self.fast_last {
            Some(l) if now.0 - l.0 < ms(f.max) => {
                at = at.max(l.0 + ms(self.fast_hold));
                self.fast_hold = self.fast_hold.saturating_mul(2).min(f.max);
            }
            _ => self.fast_hold = f.hold,
        }
        self.fast_at = Some(BTime(at));
    }

    // ---- 入口 ----

    pub fn handle(&mut self, now: BTime, i: Input) {
        if self.down {
            return;
        }
        self.clock = now;
        match i {
            Input::Iface(ev) => self.iface_event(&ev, now),
            Input::SocketReady { iface, result } => self.socket_ready(iface, result, now),
            Input::SpfDone(j) => self.spf_done(j, now),
            Input::Export { net, route } => self.export(net, route, now),
            Input::FeedBegin => self.walk(|p, i| {
                let e = p.db.get_mut(i);
                if e.mode == Mode::Export {
                    e.mode = Mode::ExportStale;
                }
            }),
            Input::FeedEnd => {
                self.walk(|p, i| {
                    if p.db.get(i).mode == Mode::ExportStale {
                        if let Some(n) = p.db.get(i).nf {
                            p.exported.remove(&n);
                        }
                        p.flush_lsa(i, now);
                    }
                });
            }
            Input::BfdDown(n) => self.bfd_down(n, now),
            Input::BfdUp(n) => {
                if let Some(n) = self.neighs.get_mut(&n) {
                    n.bfd_up = true;
                }
            }
        }
    }

    pub fn pop_output(&mut self, now: BTime) -> Option<Output> {
        let mut room = usize::MAX;
        self.pop(&mut room, now, false)
    }
    /// 同上,但给邻居的数据库应答这一次最多再取 `room` 字节左右,取到的从里面扣;别的不限。
    /// 返回 `None` 而 [`has_replies`](Self::has_replies) 为真:先去收别的套接字,再回来接着取。
    ///
    /// 库大时一家要一次就是几兆。一口气发给一家,它的收包缓冲装不下几个,丢了的要等一个重传间隔才再要;
    /// 中间不去收别家的请求,也就轮不起来。
    ///
    /// 同一个邻居隔一会儿才发下一口气,见 [`next_reply`](Self::next_reply);[`poll`](Self::poll) 到点后再来取。
    pub fn pop_output_within(&mut self, room: &mut usize, now: BTime) -> Option<Output> {
        self.pop(room, now, true)
    }
    fn pop(&mut self, room: &mut usize, now: BTime, paced: bool) -> Option<Output> {
        let reply = self.out.is_empty() && *room > 0 && self.next_reply(now, paced);
        let o = self.out.pop_front();
        if let Some(Output::Send { data, .. }) = &o {
            self.out_bytes = self.out_bytes.saturating_sub(data.capacity());
            if reply {
                *room = room.saturating_sub(data.capacity());
            }
        }
        if self.out.is_empty() {
            debug_assert_eq!(self.out_bytes, 0);
            self.out_bytes = 0;
        }
        o
    }
    /// 还有应答现在就能接着发。
    pub fn has_replies(&self) -> bool {
        !self.turns.is_empty() && self.reply_at.is_none()
    }

    /// 上次取过以来的计数,取走就清零。
    pub fn take_out_stats(&mut self) -> OutStats {
        std::mem::take(&mut self.out_stats)
    }

    /// 还回发完的缓冲。
    pub fn recycle(&mut self, mut buf: Vec<u8>) {
        if self.bufs.len() < 64 && buf.capacity() <= 4096 {
            buf.clear();
            self.bufs.push(buf);
        }
    }

    fn timers(&self, mut f: impl FnMut(BTime, Timer)) {
        let mut t = |at: Option<BTime>, k| {
            if let Some(a) = at {
                f(a, k)
            }
        };
        for (id, i) in &self.ifaces {
            t(i.hello_at, Timer::Hello(*id));
            t(i.poll_at, Timer::Poll(*id));
            t(i.wait_at, Timer::Wait(*id));
        }
        for (id, n) in &self.neighs {
            t(n.inactivity_at, Timer::Inactivity(*id));
            t(n.gr_at, Timer::Gr(*id));
            let ackd = n.ackd_at.filter(|_| !n.ack_delay.is_empty());
            t(ackd, Timer::AckDelay(*id));
            t(n.dbdes_at, Timer::Dbdes(*id));
            t(n.lsrq_at, Timer::Lsrq(*id));
            t(n.lsrt_at, Timer::Lsrt(*id));
        }
        for a in &self.areas {
            t(a.translator_timer, Timer::Translator(a.id));
        }
        t(self.disp_at, Timer::Disp);
        t(self.fast_at, Timer::Fast);
        t(self.reply_at, Timer::Reply);
    }

    /// 下次必须调用 [`Ospf::poll`] 的时刻。有东西待发时是过去的时刻。
    pub fn next_deadline(&self) -> Option<BTime> {
        if self.down {
            return None;
        }
        if self.flood_pending {
            return Some(BTime(i64::MIN));
        }
        let mut min = None;
        self.timers(|at, _| min = Some(min.map_or(at, |m: BTime| m.min(at))));
        min
    }

    /// 到点的计时器、积攒的泛洪、路由计算的发起。每处理完一批输入都要调用一次。
    pub fn poll(&mut self, now: BTime) {
        if self.down {
            return;
        }
        self.clock = now;
        // 计时器可能让别的计时器立即到点,所以要重复;次数有限,防止意外的死循环占住线程
        for _ in 0..8 {
            self.arm_fast(now);
            let mut due = Vec::new();
            self.timers(|at, k| {
                if at <= now {
                    due.push((k, at))
                }
            });
            if due.is_empty() {
                break;
            }
            due.sort_unstable();
            for (k, at) in due {
                self.fire(k, at, now);
            }
        }
        self.arm_fast(now);
        self.flood_event(now);
        self.start_spf();
    }

    /// 重复计时器的下一次:落后太多时从现在重新算。
    pub(crate) fn again(at: BTime, now: BTime, every: i64) -> Option<BTime> {
        let n = at.0 + every;
        Some(BTime(if n <= now.0 { now.0 + every } else { n }))
    }

    fn fire(&mut self, k: Timer, at: BTime, now: BTime) {
        match k {
            Timer::Hello(i) | Timer::Poll(i) | Timer::Wait(i) => self.iface_timer(k, i, at, now),
            Timer::Inactivity(n)
            | Timer::Gr(n)
            | Timer::AckDelay(n)
            | Timer::Dbdes(n)
            | Timer::Lsrq(n)
            | Timer::Lsrt(n) => self.neigh_timer(k, n, at, now),
            Timer::Translator(a) => {
                if let Some(a) = self.area_mut(a) {
                    a.translator_timer = None;
                    if a.translate == Translate::Wait {
                        a.translate = Translate::Off;
                        self.schedule_rtcalc();
                    }
                }
            }
            Timer::Disp => {
                self.disp_at = Self::again(at, now, self.cf.tick as i64 * SEC);
                self.dispatch(now);
            }
            // 之后取输出时接着发
            Timer::Reply => self.reply_at = None,
            Timer::Fast => {
                self.fast_at = None;
                self.fast_last = Some(now);
                self.dispatch(now);
            }
        }
    }

    /// `ospf_disp()`
    fn dispatch(&mut self, now: BTime) {
        if self.gr_recovery {
            self.update_recovery(now);
        }
        self.update_topology(now);
        self.update_lsadb(now);
        self.spf_due |= self.calcrt || self.reload;
        self.place_marks();
        if self.gr_cleanup {
            self.finish_recovery(now);
        }
    }

    // ---- 等路由算到位 ----

    /// 记下现在。之前收下的 LSA、已应用的配置与接口变化引发的计算全部完成后,
    /// [`calc_passed`](Self::calc_passed) 对返回的编号为真。
    ///
    /// 本机 LSA 有 5 秒最短间隔,接口或配置变化可能因此多等几秒。
    pub fn calc_mark(&mut self) -> u64 {
        self.next_mark += 1;
        let mut m = Mark {
            id: self.next_mark,
            at: self.clock,
            round: None,
        };
        // 调度时才写 LSA 的改动,或者被最短间隔压着的
        let topology = self.areas.iter().any(|a| a.update_rt_lsa)
            || self
                .ifaces
                .values()
                .any(|i| i.update_link_lsa || i.update_net_lsa)
            || self.held_back(m.at);
        if !topology {
            m.round = match (self.calcrt || self.reload || self.spf_due, self.running) {
                // 正在算的那轮用的是旧快照,要等下一轮
                (true, _) => Some(self.started + 1),
                (false, true) => Some(self.started),
                (false, false) => return m.id,
            };
        }
        self.marks.push(m);
        self.next_mark
    }

    /// 标记之前的变化是否都算完、结果都能从 [`next_route`](Self::next_route) 取到。
    /// 标记之后又来的变化不算,所以拓扑一直在变时也会变成真。
    pub fn calc_passed(&self, mark: u64) -> bool {
        self.down || !self.marks.iter().any(|m| m.id == mark)
    }

    /// 本机有没有因最短间隔还没发出、而且在 `at` 之后没有重新发过的拓扑 LSA。
    /// 之后发过又被压住的,压的是更晚的变化。
    fn held_back(&self, at: BTime) -> bool {
        let stale = |e: &Entry| e.inst_time.is_none_or(|t| t <= at);
        let me = self.router_id();
        let area = |a: &Area| {
            let i = a.rt.and_then(|k| self.db.find_any(&k));
            a.update_rt_lsa && i.is_none_or(|i| stale(self.db.get(i)))
        };
        self.areas.iter().any(area)
            || self.db.iter().any(|(_, e)| {
                e.next.is_some()
                    && e.key.rt == me
                    && matches!(e.key.ty, T_RT | T_NET | T_LINK | T_PREFIX)
                    && stale(e)
            })
    }

    /// 每次调度之后:本机的变化已经写进 LSA 的,定下要等哪一轮。
    fn place_marks(&mut self) {
        let mut l = std::mem::take(&mut self.marks);
        l.retain_mut(|m| {
            if m.round.is_none() && !self.held_back(m.at) {
                m.round = match (self.spf_due, self.running) {
                    (true, _) => Some(self.started + 1),
                    (false, true) => Some(self.started),
                    (false, false) => return false,
                };
            }
            true
        });
        self.marks = l;
    }

    fn update_lsadb(&mut self, now: BTime) {
        let me = self.router_id();
        let mut s = 0;
        while let Some(i) = self.db.next_from(s) {
            s = self.db.get(i).seq + 1;
            if self.db.get(i).next.is_some() {
                self.originate_next(i, now);
            }
            let e = self.db.get(i);
            let own = e.key.rt == me;
            let age = e.init_age as i64 + e.inst_time.map_or(now.0, |t| now.0 - t.0) / SEC;
            if e.maxage() {
                if e.body.is_some() && self.padj == 0 && e.ret_count == 0 {
                    self.clear_lsa(i);
                }
                let e = self.db.get(i);
                if e.body.is_none()
                    && e.next.is_none()
                    && e.ret_count == 0
                    && (!own || age >= MAXAGE as i64)
                {
                    self.db.remove(i);
                }
            } else if own && age >= LS_REFRESH_TIME {
                self.refresh_lsa(i, now);
            } else if age >= MAXAGE as i64 {
                self.flush_lsa(i, now);
            } else {
                self.db.get_mut(i).hdr.age = age as u16;
            }
        }
    }

    // ---- 路由计算 ----

    fn start_spf(&mut self) {
        // 上一次还没算完就等它,`spf_due` 留着
        if !self.spf_due || self.running {
            return;
        }
        let Some(mut j) = self.idle_job.take() else {
            return;
        };
        self.trace(|| "Starting routing table calculation".into());
        j.reset();
        let c = self.cf.clone();
        j.conf = JobConf {
            v2: self.v2(),
            ip4: c.af == Af::Ip4,
            router_id: self.router_id(),
            rfc1583: c.rfc1583,
            merge_external: c.merge_external,
            vpn_pe: c.vpn_pe,
            by_data: c.gr_able,
            ecmp: c.ecmp,
        };
        j.generation = self.generation;
        for (_, e) in self.db.iter() {
            if e.maxage() || !(is_topology(e.key.ty) || matches!(e.key.ty, T_LINK | T_PREFIX)) {
                continue;
            }
            if let Some(b) = &e.body {
                j.lsas.push(JobLsa {
                    key: e.key,
                    hdr: e.hdr,
                    body: b.clone(),
                    seq: e.seq,
                });
            }
        }
        for a in &self.areas {
            j.areas.push(JobArea {
                id: a.id,
                kind: a.cf.kind,
                options: a.options,
                rt: a.rt,
                summary: a.cf.summary,
                default_cost: a.cf.default_cost,
                default_type2: a.cf.default_cost_type2,
                default_nssa: a.cf.default_nssa,
                translator: a.cf.translator,
                translating: a.translate != Translate::Off,
                networks: a.cf.networks.clone(),
                external: a.cf.external.clone(),
            });
        }
        for i in self.ifaces.values() {
            j.ifaces.push(JobIface {
                area: i.area,
                iface_id: i.iface_id,
                ifindex: i.ifindex,
                weight: i.cf.ecmp_weight,
                rt_pos: i.rt_pos,
                px_pos: i.px_pos,
                data: i.link_data(),
                host_addr: i.addr.is_host(),
                neigh: i
                    .neighs
                    .iter()
                    .filter_map(|n| self.neighs.get(n))
                    // 正在帮它重启的,邻接断着也照样经它走:这时别处一有变化就会重算
                    .filter(|n| n.state == crate::neigh::NState::Full || n.gr_active)
                    .map(|n| (n.rid, n.ip))
                    .collect(),
            });
        }
        if self.areas.len() > 1 && self.areas.iter().any(|a| a.cf.kind == AreaKind::Nssa) {
            j.exported.clone_from(&self.exported);
        }
        // 计算途中又有变化会重新置位
        self.spf_due = false;
        self.calcrt = false;
        self.job_reload = std::mem::take(&mut self.reload);
        self.running = true;
        self.started += 1;
        self.out.push_back(Output::RunSpf(j));
    }

    fn spf_done(&mut self, mut j: Box<SpfJob>, now: BTime) {
        self.running = false;
        self.stats.spf_runs += 1;
        self.stats.spf_last_us = j.took_us;
        self.stats.spf_max_us = self.stats.spf_max_us.max(j.took_us);
        for (l, m) in j.logs.drain(..) {
            self.log(l, m);
        }
        if j.generation != self.generation {
            // 计算途中换了配置,结果作废
            j.reset();
            self.idle_job = Some(j);
            self.reload |= self.job_reload;
            self.schedule_rtcalc();
            let n = self.started;
            for r in self.marks.iter_mut().filter_map(|m| m.round.as_mut()) {
                *r = (*r).max(n + 1);
            }
            return;
        }
        let reload = self.job_reload;
        let mut reached = std::mem::take(&mut j.reached);
        reached.sort_unstable();
        self.walk(|p, i| {
            let e = p.db.get_mut(i);
            e.dist = reached
                .binary_search_by_key(&e.seq, |r| r.0)
                .ok()
                .map(|x| reached[x].1);
            if e.mode == Mode::RtCalc {
                e.mode = Mode::RtCalcStale;
            }
        });
        j.reached = reached;
        for (n, a) in self.areas.iter_mut().enumerate() {
            a.transit = j.transit.get(n).copied().unwrap_or(false);
            a.active.clear();
            for (_, ext, net) in j.active.iter().filter(|x| x.0 == a.id) {
                a.active.insert((*ext, *net));
            }
            let want = j.want_translate.get(n).copied().unwrap_or(false);
            if want {
                a.translate = Translate::On;
                a.translator_timer = None;
            } else if a.translate == Translate::On {
                a.translate = Translate::Wait;
                a.translator_timer = Some(after(now, a.cf.translator_stability));
            }
        }
        for o in j.origs.drain(..) {
            self.originate_calc(o, now);
        }
        self.sync_routes(&mut j, reload);
        let n = self.started;
        self.marks.retain(|m| m.round.is_none_or(|r| r > n));
        self.walk(|p, i| {
            if p.db.get(i).mode == Mode::RtCalcStale {
                p.flush_lsa(i, now);
            }
        });
        j.reset();
        self.idle_job = Some(j);
    }

    /// `rt_sync()`:检查下一跳,和上次的结果比较,记下变化。
    fn sync_routes(&mut self, j: &mut SpfJob, reload: bool) {
        let mut new = BTreeMap::new();
        for (net, r) in j.routes.drain(..) {
            if let Some(nh) = self.check_nexthops(&r.nhs) {
                let source = match r.ty {
                    spf::R_INTRA => RtsSource::Ospf,
                    spf::R_IA => RtsSource::OspfIa,
                    spf::R_EXT1 => RtsSource::OspfExt1,
                    _ => RtsSource::OspfExt2,
                };
                let r = OspfRoute {
                    source,
                    metric1: r.metric1,
                    metric2: r.metric2,
                    tag: r.tag,
                    router_id: RouterId(r.rid),
                    nexthops: nh,
                };
                if reload || self.routes.get(&net) != Some(&r) {
                    self.dirty.insert(net);
                }
                new.insert(net, r);
            }
        }
        for n in self.routes.keys() {
            if !new.contains_key(n) {
                self.dirty.insert(*n);
            }
        }
        self.routes = new;
        // 没人再用的 v3 编号还回去
        let gone: Vec<Net> = self
            .ids
            .keys()
            .filter(|n| {
                !self.routes.contains_key(n) && !j.keep.contains(n) && !self.exported.contains(n)
            })
            .copied()
            .collect();
        for n in gone {
            if let Some(id) = self.ids.remove(&n) {
                self.ids_used.remove(&id);
            }
        }
    }

    /// 网关必须是直连的别人的地址,否则整条路由不要。
    fn check_nexthops(&self, nhs: &[Nh]) -> Option<NextHops> {
        let mut v = NextHops::new();
        for n in nhs {
            let mut onlink = n.onlink;
            if let Some(gw) = n.gw {
                let ix = Some(n.ifindex);
                let mut s = self.ifs.neigh(gw, ix, onlink);
                // RFC 5838 2.5
                if s.is_none() && !self.v2() && gw.is_ipv4() {
                    onlink = true;
                    s = self.ifs.neigh(gw, ix, true);
                }
                if s.is_none_or(|(_, s, _)| s == SCOPE_HOST) {
                    return None;
                }
            }
            let mut h = NextHop::new(n.gw, n.ifindex);
            h.weight = n.weight;
            h.onlink = onlink;
            v.push(h);
        }
        Some(v)
    }

    /// 取一个有变化的前缀的当前结果;`None` 为撤销。
    pub fn next_route(&mut self) -> Option<(Net, Option<OspfRoute>)> {
        let n = self.dirty.pop_first()?;
        Some((n, self.routes.get(&n).cloned()))
    }

    /// 当前全部路由。
    pub fn routes(&self) -> impl Iterator<Item = (&Net, &OspfRoute)> {
        self.routes.iter()
    }

    pub fn reload_routes(&mut self, _now: BTime) {
        if !self.reload {
            self.trace(|| "Scheduling routing table calculation with route reload".into());
            self.reload = true;
        }
        self.kick();
    }

    // ---- 引入外部路由 ----

    /// `ort_to_lsaid()`
    pub(crate) fn lsa_id(&mut self, n: &Net) -> u32 {
        let Net::Ip4(p) = n else {
            return self.lsa_id3(n);
        };
        if !self.v2() {
            return self.lsa_id3(n);
        }
        let (id, l) = (p.bits(), p.plen());
        // 网段映射到自己的第一个或最后一个地址,挑父网段用不到的那个,避免撞号
        if l == 0 || l == 32 || id & (1 << (32 - l)) != 0 {
            id
        } else {
            id | !mask4(l)
        }
    }
    fn lsa_id3(&mut self, n: &Net) -> u32 {
        if let Some(i) = self.ids.get(n) {
            return *i;
        }
        let mut id = 1;
        for u in &self.ids_used {
            if *u != id {
                break;
            }
            id += 1;
        }
        self.ids_used.insert(id);
        self.ids.insert(*n, id);
        id
    }

    /// 单区且为 NSSA 时,引入的路由写成 NSSA-LSA。
    fn nssa_only(&self) -> Option<u32> {
        match &self.areas[..] {
            [a] if a.cf.kind == AreaKind::Nssa => Some(a.id),
            _ => None,
        }
    }

    /// `ospf_rt_notify()`
    fn export(&mut self, net: Net, route: Option<ExportRoute>, now: BTime) {
        if matches!(net, Net::Ip4(_)) != (self.cf.af == Af::Ip4) {
            return;
        }
        let oa = self.nssa_only();
        let Some(r) = route.filter(|_| self.cf.accepts_export() && self.cf.asbr) else {
            if !self.exported.remove(&net) {
                return;
            }
            let key = self.ext_key(oa, &net);
            if let Some(i) = self.db.find_any(&key) {
                if self.db.get(i).nf == Some(net) {
                    self.flush_lsa(i, now);
                }
            }
            // 刚撤掉的外部路由可能挡住了同网段的 NSSA 转换
            if self.areas.len() > 1 && self.areas.iter().any(|a| a.translate != Translate::Off) {
                self.schedule_rtcalc();
            }
            return;
        };
        let clamp = |p: &mut Self, m: Option<u32>, n: u8| {
            m.map(|v| {
                if v > LSINFINITY {
                    p.log(
                        Level::Warn,
                        format!("Invalid ospf_metric{n} value {v} for route {net}"),
                    );
                }
                v.min(LSINFINITY)
            })
        };
        let m1 = clamp(self, r.metric1, 1);
        let m2 = clamp(self, r.metric2, 2);
        let ebit = m2.is_some() || m1.is_none();
        let mut metric = if ebit {
            m2.unwrap_or(10000)
        } else {
            m1.unwrap_or(0)
        };
        // 两个都设时保证开销单调
        if ebit && m1.unwrap_or(0) > 0 && metric < LSINFINITY {
            metric += 1;
        }
        let mut fwd = r.gw.filter(|(gw, i)| self.gw_usable(*gw, *i)).map(|g| g.0);
        if let (Some(a), None) = (oa, fwd) {
            fwd = self.surrogate_fwaddr(a);
            if fwd.is_none() {
                self.log(
                    Level::Error,
                    format!("Cannot find forwarding address for NSSA-LSA {net}"),
                );
                return;
            }
        }
        let dn = self.cf.vpn_pe;
        if self.originate_ext(
            oa,
            net,
            Mode::Export,
            metric,
            ebit,
            fwd,
            r.tag,
            true,
            dn,
            now,
        ) {
            self.exported.insert(net);
        }
    }

    /// 网关在某个 OSPF 接口的网段里,别人能直接到,可以写进转发地址。
    fn gw_usable(&self, gw: IpAddr, ix: IfIndex) -> bool {
        !gw.is_unspecified()
            && !is_link_local(gw)
            && self
                .ifaces
                .values()
                .any(|i| i.ifindex == ix && (!self.v2() || in_net(gw, &i.addr.prefix())))
    }

    /// RFC 3101 2.3
    fn surrogate_fwaddr(&self, area: u32) -> Option<IpAddr> {
        let mut best: Option<(u8, IpAddr)> = None;
        for i in self.ifaces.values().filter(|i| i.area == area) {
            let one = [i.addr.clone()];
            let addrs = if self.v2() {
                &one[..]
            } else {
                self.ifs.get(i.ifindex).map_or(&[][..], |x| &x.addrs)
            };
            for a in addrs {
                if a.is_peer() || (!self.v2() && !self.usable_addr(a)) {
                    continue;
                }
                let np = Self::addr_pref(a, i.stub);
                if best.is_none_or(|b| np > b.0) {
                    best = Some((np, a.ip));
                }
            }
        }
        best.map(|b| b.1)
    }

    // ---- 重配置与停止 ----

    /// 换配置。返回 `false` 表示必须重启实例。
    pub fn reconfigure(&mut self, now: BTime, new: Arc<OspfConfig>) -> bool {
        let o = self.cf.clone();
        if o.router_id != new.router_id
            || o.version != new.version
            || o.af != new.af
            || o.vrf != new.vrf
            || o.rfc1583 != new.rfc1583
            || o.instance_id.unwrap_or(0) != new.instance_id.unwrap_or(0)
            || (o.areas.len() > 1) != (new.areas.len() > 1)
            || (self.areas.len() == 1 && o.areas[0].kind != new.areas[0].kind)
            || o.vpn_pe != new.vpn_pe
            || o.af_ext != new.af_ext
            || o.af_mc != new.af_mc
        {
            return false;
        }
        self.cf = new.clone();
        self.generation += 1;
        self.disp_at = Some(BTime(now.0 + 10_000));
        for a in &mut self.areas {
            a.marked = true;
        }
        for i in self.ifaces.values_mut() {
            i.marked = true;
        }
        for n in &new.areas {
            if self.area(n.id.0).is_some() {
                self.area_reconfigure(n, now);
            } else {
                self.area_add(n);
            }
        }
        self.reconfigure_ifaces(now);
        let gone: Vec<IfaceId> = self
            .ifaces
            .iter()
            .filter(|i| i.1.marked)
            .map(|i| *i.0)
            .collect();
        for i in gone {
            self.iface_shutdown(i, now);
            self.iface_remove(i, now);
        }
        self.wake_queued(now);
        let gone: Vec<u32> = self
            .areas
            .iter()
            .filter(|a| a.marked)
            .map(|a| a.id)
            .collect();
        for a in gone {
            self.trace(|| format!("Removing area {}", RouterId(a)));
            self.flush_area(a, now);
            self.areas.retain(|x| x.id != a);
        }
        self.schedule_rtcalc();
        true
    }

    fn area_reconfigure(&mut self, n: &AreaConfig, now: BTime) {
        let id = n.id.0;
        let options = self.area_options(n.kind);
        let Some(a) = self.area_mut(id) else { return };
        let changed = a.cf.kind != n.kind;
        a.cf = n.clone();
        a.options = options;
        a.marked = false;
        if changed {
            self.log(Level::Info, format!("Restarting area {}", n.id));
            let l: Vec<IfaceId> = self
                .ifaces
                .iter()
                .filter(|i| i.1.area == id)
                .map(|i| *i.0)
                .collect();
            for i in l {
                self.iface_shutdown(i, now);
                self.iface_remove(i, now);
            }
            self.flush_area(id, now);
        }
        self.notify_rt(id);
    }

    /// 停止:给所有邻居发空的 hello,让对方马上知道。之后本对象只能丢弃;
    /// 剩下的输出(发包、关套接字)仍要取完。
    pub fn shutdown(&mut self, now: BTime) {
        self.trace(|| "Shutdown requested".into());
        let l: Vec<IfaceId> = self.ifaces.keys().copied().collect();
        for i in &l {
            self.iface_shutdown(*i, now);
        }
        self.finish_shutdown();
    }

    pub(crate) fn finish_shutdown(&mut self) {
        for n in self.neighs.values().filter(|n| n.bfd) {
            self.out.push_back(Output::BfdDel(n.id));
        }
        let l: Vec<IfaceId> = self.ifaces.keys().copied().collect();
        for i in l {
            if self.ifaces.get(&i).is_some_and(|i| i.sock) {
                self.out.push_back(Output::Close(i));
            }
        }
        self.down = true;
    }

    /// `show protocols` 的说明栏。
    pub fn status(&self) -> &'static str {
        let full = |n: &Neigh| n.state == crate::neigh::NState::Full;
        if self.neighs.values().any(full) {
            "Running"
        } else {
            "Alone"
        }
    }

    /// 测试用:从头核对各计数。LSA 泄漏大多表现为引用数对不上。
    #[cfg(any(test, debug_assertions))]
    pub fn check_invariants(&self) {
        use crate::neigh::NState;
        let mut refs: BTreeMap<Key, u32> = BTreeMap::new();
        for n in self.neighs.values() {
            for (_, k, _) in n.lsrt.iter() {
                *refs.entry(*k).or_default() += 1;
            }
            assert!(self.ifaces[&n.iface].neighs.contains(&n.id));
        }
        for i in self.ifaces.values() {
            for l in &i.flood_queue {
                *refs.entry(self.db.get(*l).key).or_default() += 1;
            }
            let st = i.neighs.iter().map(|n| self.neighs[n].state);
            assert_eq!(st.filter(|s| *s == NState::Full).count() as u32, i.fadj);
        }
        let (mut bytes, mut ext) = (0, 0);
        for (_, e) in self.db.iter() {
            assert_eq!(refs.remove(&e.key).unwrap_or(0), e.ret_count, "{:?}", e.key);
            bytes += e.body.as_ref().map_or(0, |b| b.len());
            ext += is_external(e.key.ty) as usize;
        }
        assert!(refs.is_empty(), "重传表里有库中没有的 LSA:{refs:?}");
        assert_eq!((bytes, ext), (self.db.bytes, self.db.external));
        let part = |s| matches!(s, NState::Exchange | NState::Loading);
        let n = self.neighs.values().filter(|n| part(n.state)).count();
        assert_eq!(n as u32, self.padj);
    }
}
