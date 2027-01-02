//! 主线程:配置的提交与回退、协议生命周期、事件分发。
//! 状态机对照 `conf/conf.c` 与 `nest/proto.c`,日志字样相同。

use crate::args::Args;
use crate::bfdd::{BfdHub, BfdRequest, BfdSub, IgpNotice};
use crate::bgp::{BgpMsg, Pool};
use crate::children::Children;
use crate::clients::Clients;
use crate::crash::Conserve;
use crate::direct::{Change, Direct};
use crate::hits::Hits;
use crate::ifmon::IfMsg;
use crate::krt::{KrtMsg, KrtPolicy, Start};
use crate::learn::Learn;
use crate::limits::Limits;
use crate::listen::Listeners;
use crate::locks::lock_key;
use crate::mpls::ProtoLabels;
use crate::msg::{BgpNotice, Msg};
use crate::ospfd::OspfMsg;
use crate::overload::{Act, Control, Report};
use crate::proto::*;
use crate::rpkid::RpkiMsg;
use crate::statics::{Announce, Static};
use crate::txn::Txn;
use crate::vpn::{Rules, VpnMsg, VpnPolicy};
use rbird_bgp::{SessionParams, Shutdown};
use rbird_conf::diff::{proto_diff, route_same, ProtoDiff};
use rbird_conf::{Config, KrtLearn, ProtoKind, Vrf};
use rbird_core::*;
use rbird_rib::{FilterSpec, Limit, LimitAction, LimitDir, Limits as RibLimits, Rib};
use rbird_sys::iface::{IfaceNotice, Preferred, Snapshot};
use rbird_sys::krt::{KrtConfig, SyncStatus};
use rbird_sys::nl::route::Family;
use rbird_sys::signal::{Signal, Signals};
use rbird_sys::{log, Event, Lane, Mailbox, Reactor, TimerId, Token};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::mpsc::channel;
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reconf {
    Hard,
    Soft,
    Undo,
}

/// 与 BIRD 的 `CONF_*` 对应;`message()` 给出应答编号和文字。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    Done,
    Progress,
    Queued,
    Unqueued,
    Confirm,
    Shutdown,
    Nothing,
}

impl Outcome {
    pub fn message(self) -> (u16, &'static str) {
        match self {
            Outcome::Done => (3, "Reconfigured"),
            Outcome::Progress => (4, "Reconfiguration in progress"),
            Outcome::Queued => (
                5,
                "Reconfiguration already in progress, queueing new config",
            ),
            Outcome::Unqueued => (
                17,
                "Reconfiguration already in progress, removing queued config",
            ),
            Outcome::Confirm => (18, "Reconfiguration confirmed"),
            Outcome::Shutdown => (6, "Reconfiguration ignored, shutting down"),
            Outcome::Nothing => (19, "Nothing to do"),
        }
    }
}

/// 有人打开了拒收或丢弃。
pub const MAY_LOSE: &str =
    "Refusing routes under memory pressure is enabled, routing tables may become incomplete";

pub const T_UNDO: TimerId = TimerId(1);
pub const T_LIMIT: TimerId = TimerId(2);
pub const T_GR: TimerId = TimerId(3);
pub const T_LOAD: TimerId = TimerId(5);
pub const T_PLAN: TimerId = TimerId(6);
/// 主线程的标志位。静态路由要的 BFD 会话有变化。
const F_STATIC_BFD: u32 = 0;
/// 有 MPLS 标签还回来,或标签路由送不进去的时候过去了。
const F_LABELS: u32 = 1;
/// L3VPN 四条通道的次序,与 [`crate::vpn`] 约定的一致:对面是下标异或 2。
const SIDES: [NetType; 4] = [NetType::Ip4, NetType::Ip6, NetType::Vpn4, NetType::Vpn6];
pub const T_SETTLE: TimerId = TimerId(7);
pub const T_WAIT: TimerId = TimerId(8);
pub const T_QUERY: TimerId = TimerId(4);
pub const T_KERNEL: TimerId = TimerId(9);
pub const T_ACCEPT: TimerId = TimerId(10);
/// 保守模式到时间了。
pub const T_CONSERVE: TimerId = TimerId(11);
/// 等首次 ROA 收齐,见 `recheck.rs`。
pub const T_RECHECK: TimerId = TimerId(12);
/// `protocol mrt` 各有一个,低 32 位是协议编号。
const T_MRT: u64 = 1 << 32;
pub fn mrt_timer(p: ProtoId) -> TimerId {
    TimerId(T_MRT | u64::from(p.0))
}
pub const TOK_SIGNAL: Token = Token(0);

pub struct Daemon {
    pub args: Args,
    pub r: Reactor<Msg>,
    pub signals: Signals,
    pub rib: Arc<Rib>,
    pub ifmon: Mailbox<IfMsg>,
    pub krt: Mailbox<KrtMsg>,
    pub bgp: Pool,
    pub hub: Arc<BfdHub>,
    pub ospf: Mailbox<OspfMsg>,
    pub rpki: Mailbox<RpkiMsg>,
    /// 头一个 L3VPN 协议起来时才建线程。
    vpn: Option<Mailbox<VpnMsg>>,
    policy: rbird_sys::thread::SchedPolicy,
    pub listeners: Listeners,
    pub locks: crate::locks::Locks,
    /// 静态路由下一跳要的 BFD 会话。
    static_bfd: HashMap<(ProtoId, IpAddr, IfIndex), BfdSub>,
    pub clients: Clients,
    pub domains: crate::mpls::Domains,

    pub cfg: Arc<Config>,
    pub old: Option<(Arc<Config>, Reconf)>,
    future: Option<(Reconf, Option<Arc<Config>>)>,
    undo_available: bool,
    pub configuring: bool,
    pub shutting_down: bool,
    /// 关机途中全部协议都停稳了。
    all_quiet: bool,
    gr_down: bool,
    pub finished: bool,
    pub router_id: RouterId,
    pub hostname: String,
    pub boot: BTime,
    pub load: BTime,

    pub protos: Vec<Proto>,
    /// 接口快照;没有 `device` 协议时是空的,与 BIRD 相同。
    pub ifaces: Snapshot,
    seen_ifaces: Snapshot,
    /// 内核表所挂路由表 → 同步状态,`show route` 的 ` !` 用。
    pub sync: HashMap<TableId, (ProtoId, Arc<SyncStatus>)>,
    slots: Vec<bool>,
    /// 碰到路由条数上限、等着停或重启的协议。不能在回调里直接停。
    pub hits: Hits,
    /// 状态变化引出的后续动作,逐个处理,避免递归。
    todo: VecDeque<ProtoId>,
    /// 刚起来的 direct,等 `todo` 做完再报。
    late: Vec<ProtoId>,
    /// 过滤器变了、要重灌的 pipe。等这次换配置里别的都交出去再灌,与官方一样。
    refeed: Vec<(ProtoId, rbird_rib::Changed)>,
    /// 正在跑的查询线程;等着开始的记在各自的连接里。
    pub running: crate::route::Running,
    pub query: u64,
    /// 主线程最久的一次停顿(微秒)和当时在做什么;看过就清零。
    pub stall: (i64, &'static str),
    gr: Gr,
    pub(crate) recheck: crate::recheck::Recheck,
    pressure: Arc<Pressure>,
    pub overload: Control,
    pub losses: crate::overload::Losses,
    pub children: Children,
    pub txn: Txn,
    /// 等试算结果的 `configure plan`。
    pub planning: Vec<crate::impact::Waiting>,
    /// 主线程对路由表的改动次数,以及其中已经处理完的。
    pub changed: u64,
    pub settled: u64,
    /// 谁在等哪一次改动处理完。
    pub waiter: crate::commands::Waiter,
    /// 内核写入落后多少,内核线程写、谁都能读。
    pub backlog: Arc<crate::settled::Backlog>,
    pub kernel_seq: u64,
    pub kernel_last: Vec<(ProtoId, crate::settled::Progress)>,
    /// 最近一次级别变化。
    pub report: Option<Report>,
    pub conserve: Conserve,
}

#[derive(Default)]
pub struct Gr {
    /// 启动时要求恢复(`-R`)。
    init: bool,
    active: bool,
    wait: u32,
    /// 有线程在等路由表处理完,完了送回 [`Msg::GrSettled`]。
    settling: bool,
}

/// 新建守护进程要的零件。
pub struct Parts {
    pub args: Args,
    pub limits: Limits,
    pub r: Reactor<Msg>,
    pub signals: Signals,
    pub rib: Arc<Rib>,
    pub ifmon: Mailbox<IfMsg>,
    pub krt: Mailbox<KrtMsg>,
    pub backlog: Arc<crate::settled::Backlog>,
    pub bgp: Pool,
    pub hub: Arc<BfdHub>,
    pub ospf: Mailbox<OspfMsg>,
    pub rpki: Mailbox<RpkiMsg>,
    pub policy: rbird_sys::thread::SchedPolicy,
    pub clients: Clients,
    pub cfg: Config,
    pub ifaces: Snapshot,
    pub pressure: Arc<Pressure>,
    pub txn: Txn,
    /// 窗口内异常退出了几次,是不是因此进了保守模式。
    pub crashes: usize,
    pub conservative: bool,
}

/// 目前接不上的配置:明确报错,不静默忽略。
/// 内核协议带 `learn`:有自己学来的路由。
fn learns(p: &Proto) -> bool {
    matches!(&p.conf.kind, ProtoKind::Kernel(k) if k.learn != KrtLearn::None)
}

/// 同优先级、又分不出好坏的静态路由:用哪条只看声明或到达的先后,配置的人多半没想到。
fn warn_ties(c: &Config, starting: bool) {
    const MOST: usize = 100;
    let ties = rbird_conf::static_ties(c);
    for t in ties.iter().take(MOST) {
        let first = t.protos.first().map_or("", |p| p);
        let rule = match (starting, t.certain) {
            (true, true) => format!("using {first}, declared first"),
            (true, false) => format!("if still equal after filters, using {first}, declared first"),
            (false, _) => format!("the one already in use stays, a restart would use {first}"),
        };
        log!(
            Warn,
            "Static routes for {} in table {} have equal preference {} in {}: {rule}",
            t.net,
            t.table,
            t.preference,
            t.protos.join(", ")
        );
    }
    if ties.len() > MOST {
        log!(
            Warn,
            "{} more prefixes have static routes with equal preference",
            ties.len() - MOST
        );
    }
}

pub fn check_supported(c: &Config) -> Result<(), String> {
    if let Some((f, at)) = &c.mrtdump_file {
        crate::mrt::open(f).map_err(|e| {
            let e = rbird_sys::process::strerror(&e);
            format!("{at} Unable to open MRTDump file '{f}': {e}")
        })?;
    }
    check_protocols(c)
}

pub fn check_protocols(c: &Config) -> Result<(), String> {
    for p in &c.protos {
        let bad = |what: &str| Err(format!("{}:{}:1 {what}", p.location.0, p.location.1));
        match &p.kind {
            ProtoKind::Ospf(_) => {
                if let Err(e) = rbird_ospf::from_conf::config(p, RouterId(1), None) {
                    return bad(&e);
                }
            }
            ProtoKind::Rpki(k) => {
                if let Err(e) = crate::rpkid::config(p, k).check() {
                    return bad(&e);
                }
            }
            ProtoKind::Bgp(b) => {
                if let Err(e) = crate::bgpconf::convert(c, p, b) {
                    return bad(&e);
                }
            }
            _ => {}
        }
        // 其余协议的 mpls 通道还没接上
        let done = matches!(
            p.kind,
            ProtoKind::Static(_) | ProtoKind::Kernel(_) | ProtoKind::Bgp(_) | ProtoKind::L3vpn(_)
        );
        if !done && p.channels.iter().any(|c| c.mpls.is_some()) {
            return bad("MPLS channels are not supported yet");
        }
    }
    Ok(())
}

fn rib_limit(l: &rbird_conf::Limit) -> Option<Limit> {
    use rbird_conf::LimitAction as A;
    let action = match l.action {
        A::None => return None,
        A::Warn => LimitAction::Warn,
        A::Block => LimitAction::Block,
        A::Restart => LimitAction::Restart,
        A::Disable => LimitAction::Disable,
    };
    Some(Limit {
        max: l.limit,
        action,
    })
}

pub fn filter(c: &Config, id: FilterId) -> FilterSpec {
    match id {
        rbird_conf::FILTER_ACCEPT => FilterSpec::Accept,
        rbird_conf::FILTER_REJECT => FilterSpec::Reject,
        id => FilterSpec::Filter(rbird_filter::compile(c, id)),
    }
}

/// 收路由的通道从协议手里要标签;`mpls` 通道自己放的就是标签路由。
fn channel_labels(
    l: &Option<Arc<ProtoLabels>>,
    c: &rbird_conf::ChannelConfig,
) -> Option<Arc<dyn rbird_core::mpls::Labels>> {
    let l = l.as_ref().filter(|_| c.mpls.is_none())?;
    Some(l.clone())
}

/// 带标签的地址族:`mpls` 通道要重来时,重来的是它们(`bgp_reload_routes`)。
fn labeled(c: &rbird_conf::ChannelConfig) -> bool {
    let af = c.bgp.as_ref().map(|b| rbird_bgp::types::af::Af(b.afi));
    af.and_then(|a| a.desc()).is_some_and(|d| d.mpls)
}

/// BGP 会话管的那些通道。
fn session_channels(
    p: &Conf,
    l: &Option<Arc<ProtoLabels>>,
    rid: RouterId,
) -> Vec<rbird_rib::ChannelConfig> {
    let one = |i: usize| {
        let c = &p.channels[i];
        let mut o = rib_channel(p, c, rid);
        // 不带标签的地址族也给:过滤器可以自己写 `mpls_policy`
        o.labels = channel_labels(l, c);
        o
    };
    crate::bgpconf::sessions(p).into_iter().map(one).collect()
}

fn rib_channel(p: &Conf, c: &rbird_conf::ChannelConfig, rid: RouterId) -> rbird_rib::ChannelConfig {
    let mut o = rbird_rib::ChannelConfig::new(c.id, p.id, c.name, c.table);
    o.router_id = p.router_id.unwrap_or(rid);
    o.in_filter = filter(&p.all, c.in_filter);
    o.out_filter = filter(&p.all, c.out_filter);
    o.limits = RibLimits {
        receive: rib_limit(&c.rx_limit),
        import: rib_limit(&c.in_limit),
        export: rib_limit(&c.out_limit),
    };
    o.keep_filtered = c.in_keep_filtered;
    if let Some(b) = &c.bgp {
        o.import_table = b.import_table;
        o.export_table = b.export_table;
    }
    o.recheck = !crate::recheck::tables(&p.all, c).is_empty();
    // 协议级和通道级的调试标志取并集
    let debug = c.debug | p.debug;
    o.trace_routes = debug & rbird_conf::debug::ROUTES != 0;
    o.trace_filters = debug & rbird_conf::debug::FILTERS != 0;
    if let ProtoKind::Kernel(_) = p.kind {
        if c.merge_limit > 0 {
            o.mode = ExportMode::Merged(c.merge_limit.min(255) as u8);
        }
        o.policy = Arc::new(KrtPolicy(p.id));
    }
    o
}

/// 停机时最多等 OSPF 多久。它只要发出空的 hello、关掉套接字。
const OSPF_STOP_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

impl Daemon {
    pub fn new(p: Parts) -> Self {
        let now = BTime::now();
        let gr = Gr {
            init: p.args.gr_recovery,
            ..Default::default()
        };
        Self {
            args: p.args,
            overload: Control::new(p.limits.refuse, p.limits.shed),
            losses: Default::default(),
            children: Children::new(p.limits.dynamic),
            report: None,
            txn: p.txn,
            planning: Vec::new(),
            changed: 0,
            settled: 0,
            waiter: Default::default(),
            backlog: p.backlog,
            kernel_seq: 0,
            kernel_last: Vec::new(),
            r: p.r,
            signals: p.signals,
            rib: p.rib,
            ifmon: p.ifmon,
            krt: p.krt,
            bgp: p.bgp,
            hub: p.hub,
            ospf: p.ospf,
            rpki: p.rpki,
            vpn: None,
            policy: p.policy,
            static_bfd: HashMap::new(),
            listeners: Listeners::default(),
            locks: Default::default(),
            clients: p.clients,
            domains: Default::default(),
            cfg: Arc::new(p.cfg),
            old: None,
            future: None,
            undo_available: false,
            configuring: false,
            shutting_down: false,
            all_quiet: false,
            gr_down: false,
            finished: false,
            router_id: RouterId(0),
            hostname: String::new(),
            boot: now,
            load: now,
            protos: Vec::new(),
            ifaces: Arc::default(),
            seen_ifaces: p.ifaces,
            sync: HashMap::new(),
            slots: vec![false; crate::krt::MAX_KRT],
            hits: Hits::default(),
            todo: VecDeque::new(),
            late: Vec::new(),
            refeed: Vec::new(),
            running: Default::default(),
            query: 0,
            stall: Default::default(),
            gr,
            recheck: Default::default(),
            conserve: Conserve::new(p.conservative, p.crashes, now, p.limits.crash_window),
            pressure: p.pressure,
        }
    }

    pub fn limits_pressure(&self) -> &Pressure {
        &self.pressure
    }

    // ---- 配置 ----

    /// 启动时提交第一份配置。
    pub fn boot(&mut self) -> Result<(), String> {
        self.configuring = true;
        let cfg = self.cfg.clone();
        self.apply_globals(&cfg);
        self.rib.set_starting(true);
        self.commit_mrtdump(&cfg);
        self.commit_tables(&cfg);
        self.commit_labels(&cfg);
        for i in 0..cfg.protos.len() {
            self.add_proto(Conf::new(&cfg, i));
        }
        // 先起 device,才有接口可以推路由器号
        for d in self.ids(|p| matches!(p.driver, Driver::Device)) {
            self.rethink(d);
        }
        self.drain();
        self.router_id = match cfg.router_id {
            Some(r) => r,
            None => self
                .choose_router_id(&cfg)
                .ok_or("Cannot determine router ID, please configure it manually")?,
        };
        self.recheck_boot(&cfg);
        for p in &self.protos {
            self.create_session(p);
        }
        for p in self.ids(|_| true) {
            self.rethink(p);
        }
        self.drain();
        self.end_starting();
        warn_ties(&cfg, true);
        if self.overload.may_lose() {
            log!(Warn, "{MAY_LOSE}");
        }
        self.configuring = false;
        if let Some(t) = self.conserve.until {
            self.r.timers.set(T_CONSERVE, t);
        }
        if self.gr.init {
            log!(Info, "Graceful restart started");
            self.gr.init = false;
            if self.gr_locks() == 0 {
                self.gr_done();
            } else {
                self.gr.active = true;
                self.gr.wait = cfg.gr_wait;
                self.after(T_GR, i64::from(cfg.gr_wait) * 1_000_000);
            }
        }
        Ok(())
    }

    /// 本地协议的第一批路由都交出去了:等它们和引出的后果都定下来,平局恢复先到先得,内核才开始对账:
    /// 早了的话,下一跳还没算出来的会先写成不可达,上一个进程留下的好路由会先删后加。
    /// 在别的线程里等,主线程照常工作。
    fn end_starting(&self) {
        let (rib, krt) = (self.rib.clone(), self.krt.clone());
        let wait = move || {
            if !rib.fence().wait(std::time::Duration::from_secs(10)) {
                log!(
                    Warn,
                    "Initial routes are still being processed, equal static routes are now chosen by arrival, and kernel routes are written now"
                );
            }
            rib.set_starting(false);
            let _ = krt.send_wait(Lane::Control, KrtMsg::Started);
        };
        let t = std::thread::Builder::new().name("starting".into());
        if let Err(e) = t.spawn(wait) {
            log!(Err, "Cannot start a thread: {e}");
            self.rib.set_starting(false);
            let _ = self.krt.send_wait(Lane::Control, KrtMsg::Started);
        }
    }

    pub fn after(&mut self, t: TimerId, us: i64) {
        self.r.timers.set(t, BTime(BTime::now().0 + us));
    }

    fn choose_router_id(&self, c: &Config) -> Option<RouterId> {
        let ok = |i: &Iface, a: &IfaceAddr| match &c.router_id_from {
            Some(p) => rbird_conf::iface::iface_match(p, &i.name, Some((a.ip, a.peer))),
            None => true,
        };
        let (ip, name) = rbird_sys::iface::choose_router_id(&self.ifaces, ok)?;
        let id = RouterId(ip.into());
        if id != self.router_id {
            log!(Info, "Chosen router ID {id} according to interface {name}");
        }
        Some(id)
    }

    fn apply_globals(&mut self, c: &Config) {
        self.hostname = c
            .hostname
            .clone()
            .or_else(rbird_sys::process::hostname)
            .unwrap_or_default();
        crate::logging::apply(&self.args, c, &self.hostname);
        self.clients.reconcile(&self.r, &c.clis);
        for w in &c.warnings {
            log!(Warn, "{}:{}:{}: {}", w.file, w.line, w.col, w.msg);
        }
        self.load = BTime::now();
    }

    /// `mrtdump` 的文件。读配置时已经试着打开过。
    fn commit_mrtdump(&mut self, c: &Config) {
        let f = c
            .mrtdump_file
            .as_ref()
            .and_then(|(name, _)| match crate::mrt::open(name) {
                Ok(f) => Some((name.clone(), f)),
                Err(e) => {
                    log!(Err, "Unable to open MRTDump file '{name}': {e}");
                    None
                }
            });
        crate::mrt::switch(f);
        for p in self.ids(|p| matches!(p.driver, Driver::Bgp)) {
            self.retap(p);
        }
    }

    fn commit_tables(&mut self, c: &Config) {
        for t in &c.tables {
            let us = |d: std::time::Duration| BTime(d.as_micros().min(i64::MAX as u128) as i64);
            let mut cfg = rbird_rib::TableConfig::new(&t.name, t.net_type);
            cfg.sorted = t.sorted;
            cfg.min_settle = us(t.min_settle_time);
            cfg.max_settle = us(t.max_settle_time);
            if let Err(e) = self.rib.create_table(t.id, cfg) {
                log!(Err, "Cannot create table {}: {e}", t.name);
            }
        }
    }

    pub fn commit(&mut self, c: Arc<Config>, how: Reconf, timeout: Option<u32>) -> Outcome {
        if self.shutting_down {
            return Outcome::Shutdown;
        }
        self.undo_available = true;
        match timeout {
            Some(t) => self.after(T_UNDO, i64::from(t) * 1_000_000),
            None => self.r.timers.cancel(T_UNDO),
        }
        if self.configuring {
            if self.future.is_some() {
                log!(
                    Info,
                    "Queueing new configuration, ignoring the one already queued"
                );
            } else {
                log!(Info, "Queueing new configuration");
            }
            self.future = Some((how, Some(c)));
            return Outcome::Queued;
        }
        self.do_commit(c, how)
    }

    /// 登记版本,然后应用。`plan` 是两段式提交的计划编号:存不进去就不应用。
    /// 其余途径照 BIRD:存不进去只记错误。
    pub fn apply(
        &mut self,
        c: Arc<Config>,
        how: Reconf,
        timeout: Option<u32>,
        origin: &str,
        plan: Option<u64>,
    ) -> Result<Outcome, String> {
        if self.shutting_down {
            return Ok(Outcome::Shutdown);
        }
        if plan.is_some() {
            // 退路必须是正在运行的这一份
            self.txn
                .ensure_base(&self.cfg.sources)
                .map_err(|e| format!("Running configuration cannot be stored, not applied: {e}"))?;
        }
        if let Err(e) = self.txn.record(&c.sources, origin, timeout.is_none()) {
            if plan.is_some() {
                return Err(format!(
                    "Configuration version cannot be stored, not applied: {e}"
                ));
            }
            log!(Err, "Cannot store configuration version: {e}");
            self.txn.lost_track();
        }
        self.txn.applied(plan);
        Ok(self.commit(c, how, timeout))
    }

    pub fn confirm(&mut self) -> Outcome {
        if self.r.timers.deadline(T_UNDO).is_none() {
            return Outcome::Nothing;
        }
        self.r.timers.cancel(T_UNDO);
        self.txn.confirmed();
        Outcome::Confirm
    }

    pub fn undo(&mut self) -> Outcome {
        if self.shutting_down {
            return Outcome::Shutdown;
        }
        let Some((old, how)) = self.old.clone().filter(|_| self.undo_available) else {
            return Outcome::Nothing;
        };
        self.undo_available = false;
        self.r.timers.cancel(T_UNDO);
        // 排着队的还没应用,撤掉它就等于退回正在换上的那份
        let to = if self.configuring && self.future.is_some() {
            self.cfg.clone()
        } else {
            old.clone()
        };
        // 先退回再记录:写磁盘可能很慢,不能拖住回退。中途崩溃时存档里还记着"没确认",
        // 重启后照样用确认过的版本
        let r = if self.configuring {
            if self.future.take().is_some() {
                log!(Info, "Removing queued configuration");
                Outcome::Unqueued
            } else {
                log!(Info, "Queueing undo configuration");
                self.future = Some((Reconf::Undo, None));
                Outcome::Queued
            }
        } else {
            self.do_commit(old, how)
        };
        self.txn.rolled_back(&to.sources, "undo");
        if let Some(d) = crate::txn::differs(&to) {
            log!(Warn, "{d}");
        }
        r
    }

    pub fn status(&self) -> Outcome {
        match (self.shutting_down, self.configuring, &self.future) {
            (true, ..) => Outcome::Shutdown,
            (_, true, Some(_)) => Outcome::Queued,
            (_, true, None) => Outcome::Progress,
            _ => Outcome::Done,
        }
    }

    fn do_commit(&mut self, c: Arc<Config>, how: Reconf) -> Outcome {
        self.changed += 1;
        let old = std::mem::replace(&mut self.cfg, c.clone());
        self.old = Some((old, how));
        self.configuring = true;
        log!(Info, "Reconfiguring");
        self.apply_globals(&c);
        let rid = match c.router_id {
            Some(r) => r,
            None if c.router_id_from.is_some() => self.choose_router_id(&c).unwrap_or_else(|| {
                log!(Warn, "Cannot determine router ID, using old one");
                self.router_id
            }),
            None => self.router_id,
        };
        self.router_id = rid;
        self.commit_tables(&c);
        self.commit_mrtdump(&c);
        self.commit_labels(&c);
        self.commit_protos(&c, how);
        self.drain();
        for (id, c) in std::mem::take(&mut self.refeed) {
            self.rib.reload_pipe(id, c.import, c.export);
        }
        warn_ties(&c, false);
        self.maybe_done();
        if self.configuring {
            Outcome::Progress
        } else {
            Outcome::Done
        }
    }

    /// 又有标签了:只补没分到的那几条。不重载,也不动上限的状态。
    fn retry_labels(&mut self, id: ProtoId) {
        if self
            .proto(id)
            .is_some_and(|p| matches!(p.driver, Driver::Bgp))
        {
            return self.bgp.send(id, BgpMsg::Labels(id));
        }
        if self
            .proto(id)
            .is_some_and(|p| matches!(p.driver, Driver::Vpn))
        {
            return self.send_vpn(VpnMsg::Labels(id));
        }
        let chans = self.proto(id).into_iter().flat_map(|p| &mut p.chans);
        for i in chans.filter_map(|c| c.importer.as_mut()) {
            if i.retry_labels() > 0 {
                i.flush_wait();
            }
        }
    }

    fn commit_labels(&mut self, c: &Config) {
        let had = !self.domains.ranges().is_empty();
        self.domains.commit(c);
        let v = self.domains.ranges();
        // 没用过标签的配置,一条消息都不多发
        if had || !v.is_empty() {
            let _ = self.krt.send_wait(Lane::Control, KrtMsg::Labels(v));
        }
    }

    fn commit_protos(&mut self, c: &Arc<Config>, how: Reconf) {
        self.children.counters.clear();
        for id in self.ids(|_| true) {
            let Some(at) = self.protos.iter().position(|p| p.id == id) else {
                continue;
            };
            let p = &self.protos[at];
            if p.conf.child.is_some() {
                let name = p.name.clone();
                let new = self.child_conf(c, &self.protos[at]);
                if !new.is_some_and(|n| self.reconfigure(id, &n, how)) {
                    log!(Info, "Removing protocol {name}");
                    self.replace(id, None, Down::CfRemove);
                }
                continue;
            }
            let new = c.protos.iter().position(|n| n.name == p.name);
            let Some(new) = new.map(|i| Conf::new(c, i)) else {
                log!(Info, "Removing protocol {}", p.name);
                self.replace(id, None, Down::CfRemove);
                continue;
            };
            if self.reconfigure(id, &new, how) {
                continue;
            }
            let p = &self.protos[at];
            match (p.disabled, new.disabled) {
                (false, false) => log!(Info, "Restarting protocol {}", p.name),
                (true, false) => log!(Info, "Enabling protocol {}", p.name),
                (false, true) => log!(Info, "Disabling protocol {}", p.name),
                _ => {}
            }
            let why = if new.disabled {
                Down::CfDisable
            } else {
                Down::CfRestart
            };
            self.replace(id, Some(new), why);
        }
        for i in 0..c.protos.len() {
            let same = |p: &Proto| p.conf.child.is_none() && p.name == c.protos[i].name;
            if !self.protos.iter().any(same) {
                log!(Info, "Adding protocol {}", c.protos[i].name);
                self.add_proto(Conf::new(c, i));
            }
        }
        // `show protocols` 按新配置的次序;要删的留在原处附近,停稳就没了
        let order: HashMap<&str, usize> = c
            .protos
            .iter()
            .enumerate()
            .map(|(i, p)| (&*p.name, i))
            .collect();
        self.protos
            .sort_by_key(|p| order.get(&*p.name).copied().unwrap_or(usize::MAX));
        for d in self.ids(|p| matches!(p.driver, Driver::Device)) {
            self.rethink(d);
        }
        for p in self.ids(|_| true) {
            self.rethink(p);
        }
    }

    /// 停下来换成 `new`;`None` 是删除。
    fn replace(&mut self, id: ProtoId, new: Option<Conf>, why: Down) {
        self.hits.void(id);
        if let Some(p) = self.proto(id) {
            p.reconfiguring = Some(new);
            p.down = Some(why);
        }
        self.rethink(id);
    }

    /// 原地换配置。返回假表示要重启(`proto_reconfigure`)。
    fn reconfigure(&mut self, id: ProtoId, new: &Conf, how: Reconf) -> bool {
        let rid = self.router_id;
        let ifaces = self.ifaces.clone();
        let soft = how == Reconf::Soft;
        let tap = self.tap_mask(new.mrtdump);
        let Some(p) = self.protos.iter_mut().find(|p| p.id == id) else {
            return false;
        };
        // 比的是现在实际开没开,不是旧配置里怎么写:中间可能用命令改过。要停着的不必原地换,停稳了再换上
        if p.state == ProtoState::Down || p.disabled || new.disabled || p.reconfiguring.is_some() {
            return false;
        }
        let ndiff = match proto_diff(&p.conf.all, &p.conf, &new.all, new) {
            ProtoDiff::Restart => {
                explain_restart(p, new, soft);
                return false;
            }
            ProtoDiff::Same => vec![Default::default(); new.channels.len()],
            ProtoDiff::Reconfigure { channels } => channels,
        };
        // 同名通道可能换了编号(先删后加),那就只能重启
        if p.chans.iter().map(|c| c.id).ne(chan_ids(new)) {
            return false;
        }
        // 入方向变了却没法请对端重发:不重启新过滤器就不会作用到已有路由。`soft` 除外
        let imports: Vec<_> = ndiff.iter().map(|d| d.reload_in).collect();
        if !soft && needs_restart(&p.chans, &imports) {
            explain_restart(p, new, soft);
            return false;
        }
        let old = std::mem::replace(&mut p.conf, new.clone());
        p.debug = new.debug;
        p.mrtdump = new.mrtdump;
        let name = p.name.clone();
        let mut reload: Vec<(bool, bool)> =
            ndiff.iter().map(|d| (d.reload_in, d.reload_out)).collect();
        let mut out = Vec::new();
        match (&mut p.driver, &new.kind) {
            (Driver::Bgp, ProtoKind::Bgp(b)) => {
                let Ok(cfg) = crate::bgpconf::convert(&new.all, new, b) else {
                    p.conf = old;
                    return false;
                };
                let (tx, rx) = channel();
                let channels = session_channels(new, &p.labels, rid);
                self.bgp.send(
                    id,
                    BgpMsg::Reconfigure {
                        proto: id,
                        cfg: Arc::new(cfg),
                        bfd: bfd_options(b),
                        router_id: new.router_id.unwrap_or(rid),
                        hostname: new.hostname.clone().unwrap_or(self.hostname.clone()),
                        channels,
                        reply: tx,
                    },
                );
                let Ok(Some(needs)) = rx.recv() else {
                    p.conf = old;
                    return false;
                };
                // `mpls` 通道不归会话:过滤器、上限在这里换
                for c in new.channels.iter().filter(|c| c.mpls.is_some()) {
                    if !(p.chans.iter()).any(|x| x.id == c.id && x.importer.is_some()) {
                        continue;
                    }
                    if let Err(e) = (self.rib).reconfigure_channel(rib_channel(new, c, rid), true) {
                        log!(Info, "Cannot reconfigure channel {name}.{}: {e}", c.name);
                        p.conf = old;
                        return false;
                    }
                }
                // 掩码可能被 `mrtdump` 命令改过,换配置就回到配置里的
                self.bgp.send(id, BgpMsg::Tap(id, tap));
                for (i, n) in crate::bgpconf::sessions(new).into_iter().zip(needs) {
                    if let Some(r) = reload.get_mut(i) {
                        *r = (r.0 || n.0, r.1 || n.1);
                    }
                }
            }
            (Driver::Ospf | Driver::Bfd | Driver::Rpki | Driver::Vpn, _) => {
                let debug = new.debug;
                let ok = self.reconfigure_remote(id, new, &old, rid);
                if !ok {
                    if let Some(p) = self.proto(id) {
                        p.conf = old;
                    }
                    return false;
                }
                self.debug_remote(id, debug);
            }
            (Driver::Pipe, ProtoKind::Pipe(k)) => {
                let Ok(changed) = self.rib.reconfigure_pipe(pipe_config(new, k, rid)) else {
                    p.conf = old;
                    return false;
                };
                if !soft {
                    self.refeed.push((id, changed));
                }
            }
            (d, k) => {
                for c in &new.channels {
                    if p.chans
                        .iter()
                        .any(|x| x.id == c.id && x.state == ChannelState::Up)
                    {
                        let mut cfg = rib_channel(new, c, rid);
                        cfg.labels = channel_labels(&p.labels, c);
                        if let Err(e) = self.rib.reconfigure_channel(cfg, true) {
                            log!(Info, "Cannot reconfigure channel {name}.{}: {e}", c.name);
                            p.conf = old;
                            return false;
                        }
                    }
                }
                match (d, k) {
                    (Driver::Static(s), ProtoKind::Static(n)) => {
                        s.preference = new.main_channel().map_or(200, |c| c.preference);
                        s.label_policy = label_policy(new);
                        let same = |a: &_, b: &_| route_same(&old.all, a, &new.all, b);
                        let up = bfd_up(&self.static_bfd, id);
                        out = s.reconfigure(n.clone(), same, &ifaces, &up);
                        s.warn_unlisted(&new.name);
                    }
                    (Driver::Direct(d), ProtoKind::Direct(_)) => {
                        let (a, b) = direct_prefs(new);
                        d.set_preference(a, b);
                    }
                    (Driver::Kernel(_), ProtoKind::Kernel(_)) => {
                        let v = new.main_channel().map_or(10, |c| c.preference);
                        let m = KrtMsg::Preference(id, v);
                        let _ = self.krt.send_wait(Lane::Control, m);
                    }
                    (Driver::Mrt(_), ProtoKind::Mrt(k)) => {
                        let was = match &old.kind {
                            ProtoKind::Mrt(o) => o.period,
                            _ => k.period,
                        };
                        if was != k.period {
                            if p.debug & rbird_conf::debug::EVENTS != 0 {
                                log!(
                                    Trace,
                                    "{name}: Changing period from {was} to {} s",
                                    k.period
                                );
                            }
                            let (t, now) = (mrt_timer(id), BTime::now());
                            let at = self.r.timers.deadline(t).unwrap_or(now);
                            let by = (i64::from(k.period) - i64::from(was)) * 1_000_000;
                            self.r.timers.set(t, BTime(now.0.max(at.0 + by)));
                        }
                    }
                    (Driver::Device, ProtoKind::Device(k)) => {
                        let _ = self.ifmon.send_wait(Lane::Control, device_msg(k));
                    }
                    _ => {}
                }
            }
        }
        // 上限的状态已经从头算了,通道没开时显示用的记号也跟着清;现在还超着的,回调随后就到
        for c in self.proto(id).iter_mut().flat_map(|p| &mut p.chans) {
            (c.hit, c.early) = ([false; 3], [false; 3]);
        }
        for (c, r) in new.channels.iter().zip(&mut reload) {
            let labels = self.proto(id).and_then(|p| p.labels.clone());
            let range = c.mpls.as_ref().and_then(|m| self.domains.find(m));
            if let (Some(l), Some((_, range))) = (labels, range) {
                r.0 |= l.reconfigure(range);
            }
        }
        let is_pipe = matches!(new.kind, ProtoKind::Pipe(_));
        let changed: Vec<_> = new
            .channels
            .iter()
            .zip(&reload)
            .filter(|(_, r)| r.0 || r.1)
            .map(|(c, _)| c.id)
            .collect();
        self.warn_roa(id, |c| {
            let up = |p: &Proto| {
                p.chans
                    .iter()
                    .any(|x| x.id == c && x.state == ChannelState::Up)
            };
            changed.contains(&c) && self.protos.iter().any(|p| p.id == id && up(p))
        });
        self.submit(id, out);
        for (k, (c, (i, o))) in new.channels.iter().zip(&reload).enumerate() {
            let up = self.proto(id).is_some_and(|p| {
                p.chans
                    .iter()
                    .any(|x| x.id == c.id && x.state == ChannelState::Up)
            });
            // (通道名,入方向变了,出方向变了)。pipe 的过滤都在出方向:导入那侧是 sec,导出那侧是 pri
            let sides = match is_pipe {
                true => vec![("pri", false, *o), ("sec", false, *i)],
                false => vec![(c.name, *i, *o)],
            };
            for (n, i, o) in sides {
                match soft {
                    _ if !up => {}
                    true => {
                        for (_, dir) in [(i, "import"), (o, "export")].iter().filter(|x| x.0) {
                            log!(Info, "Channel {name}.{n} changed {dir}");
                        }
                    }
                    false if i || o => {
                        log!(Info, "Reloading channel {name}.{n}");
                        let at = match n {
                            "sec" if is_pipe => 1,
                            _ => k,
                        };
                        self.request(id, at, i, o);
                    }
                    false => {}
                }
                if c.debug & rbird_conf::debug::STATES != 0 {
                    log!(Trace, "{name}.{n}: Reconfigured");
                }
            }
        }
        if new.debug & rbird_conf::debug::STATES != 0 {
            log!(Trace, "{name}: Reconfigured");
        }
        // pipe 换过滤器时路由表已经自己重灌了,不必再来一遍
        if !soft && !is_pipe {
            self.reload(id, &reload);
        }
        true
    }

    /// 在别的线程里跑的协议换配置。返回假:要重启,什么都没改。
    fn reconfigure_remote(&mut self, id: ProtoId, new: &Conf, old: &Conf, rid: RouterId) -> bool {
        let (tx, rx) = channel();
        match &new.kind {
            ProtoKind::Ospf(_) => {
                let Some((cfg, channel, preference)) = self.ospf_args(id, new) else {
                    return false;
                };
                self.send_ospf(OspfMsg::Reconfigure {
                    proto: id,
                    cfg,
                    channel,
                    preference,
                    reply: tx,
                });
                rx.recv().unwrap_or(false)
            }
            ProtoKind::Bfd(_) => {
                match rbird_bfd::from_conf::config(new, self.vrf_index(&new.vrf)) {
                    Some(c) => self.hub.reconfigure(id, c),
                    None => false,
                }
            }
            ProtoKind::L3vpn(k) => {
                let labels = self.proto(id).and_then(|p| p.labels.clone());
                for c in &new.channels {
                    let cfg = match c.mpls {
                        Some(_) => rib_channel(new, c, rid),
                        None => self.vpn_channel(new, k, c, &labels, rid),
                    };
                    if let Err(e) = self.rib.reconfigure_channel(cfg, true) {
                        log!(
                            Info,
                            "Cannot reconfigure channel {}.{}: {e}",
                            new.name,
                            c.name
                        );
                        return false;
                    }
                }
                let ProtoKind::L3vpn(was) = &old.kind else {
                    return false;
                };
                self.send_vpn(VpnMsg::Rules(id, self.vpn_rules(new, k)));
                // 收进目标变了,VPN 表重来;送出目标、标签策略变了,IP 表重来
                let vpn = was.import_target != k.import_target;
                let ip = was.export_target != k.export_target;
                if vpn || ip {
                    self.send_vpn(VpnMsg::Refeed(id, [ip, ip, vpn, vpn]));
                }
                true
            }
            ProtoKind::Rpki(k) => {
                let m = RpkiMsg::Reconfigure(id, Box::new(crate::rpkid::config(new, k)), tx);
                let _ = self.rpki.send_wait(Lane::Control, m);
                if !rx.recv().unwrap_or(false) {
                    return false;
                }
                // 通道的过滤器、限额
                for c in &new.channels {
                    if let Err(e) = self.rib.reconfigure_channel(rib_channel(new, c, rid), true) {
                        log!(
                            Info,
                            "Cannot reconfigure channel {}.{}: {e}",
                            new.name,
                            c.name
                        );
                        return false;
                    }
                }
                true
            }
            _ => false,
        }
    }

    pub fn debug_remote(&self, id: ProtoId, mask: u32) {
        match self.protos.iter().find(|p| p.id == id).map(|p| &p.driver) {
            Some(Driver::Ospf) => self.send_ospf(OspfMsg::Debug(id, mask)),
            Some(Driver::Bfd) => self.hub.debug(id, mask),
            Some(Driver::Rpki) => {
                let _ = self.rpki.send_wait(Lane::Control, RpkiMsg::Debug(id, mask));
            }
            _ => {}
        }
    }

    /// 逐通道重新来一遍:(入方向,出方向)。
    pub fn reload(&mut self, id: ProtoId, what: &[(bool, bool)]) {
        let ifaces = self.ifaces.clone();
        let Some(p) = self.protos.iter_mut().find(|p| p.id == id) else {
            return;
        };
        let (any_in, any_out) = what
            .iter()
            .fold((false, false), |a, w| (a.0 || w.0, a.1 || w.1));
        if !(any_in || any_out) {
            return;
        }
        for (c, w) in p.chans.iter_mut().zip(what) {
            if let Some(i) = c.importer.as_mut().filter(|_| w.0) {
                i.reset_limits();
            }
        }
        let mut out = Vec::new();
        match &mut p.driver {
            Driver::Bgp => {
                let real = crate::bgpconf::sessions(&p.conf);
                // `mpls` 通道要重来,就是收路由的那些都重来
                let all = (p.conf.channels.iter().zip(what)).any(|(c, w)| c.mpls.is_some() && w.0);
                let one = |i: usize| {
                    let w = what.get(i).copied().unwrap_or_default();
                    (w.0 || all && labeled(&p.conf.channels[i]), w.1)
                };
                let v = real.into_iter().map(one).collect();
                self.bgp.send(id, BgpMsg::Reload(id, v));
            }
            Driver::Pipe => self.rib.reload_pipe(id, any_in, any_out),
            Driver::Ospf => {
                let m = OspfMsg::Reload {
                    proto: id,
                    import: any_in,
                    export: any_out,
                };
                self.send_ospf(m);
            }
            Driver::Vpn => {
                // 入方向重来,就是对面重新送一遍;标签都是从 IP 表来的那些分的
                let mut v = [false; 4];
                for (c, w) in p.conf.channels.iter().zip(what) {
                    match SIDES.iter().position(|t| *t == c.net_type) {
                        Some(i) => {
                            v[i] |= w.1;
                            v[i ^ 2] |= w.0;
                        }
                        None => {
                            v[0] |= w.0;
                            v[1] |= w.0;
                        }
                    }
                }
                self.send_vpn(VpnMsg::Refeed(id, v));
            }
            Driver::Static(s) if any_in => {
                let up = bfd_up(&self.static_bfd, id);
                out = s.reload(&ifaces, &up);
            }
            Driver::Direct(d) if any_in => out = d.reload().into_iter().map(plain).collect(),
            Driver::Kernel(_) => {
                if any_out {
                    let _ = self.krt.send_wait(Lane::Control, KrtMsg::Refeed(id));
                }
                if any_in {
                    let _ = self.krt.send_wait(Lane::Control, KrtMsg::Relearn(id));
                }
            }
            _ => {}
        }
        self.submit(id, out);
    }

    /// 内存危急时限制 eBGP 收新路由,缓过来再一个一个放开。
    /// 因内存压力没进表、现在还缺着的:通道和条数。
    pub fn missing(&self) -> Vec<(ChannelId, u32)> {
        if !self.overload.may_lose() {
            return Vec::new();
        }
        let all = self.protos.iter().flat_map(|p| &p.chans).map(|c| c.id);
        all.filter_map(|c| {
            let n = self.rib.channel_stats(c)?.missing_routes;
            (n > 0).then_some((c, n))
        })
        .collect()
    }

    /// 缺着的条数怎么说:明细不全时只知道至少几条、大约几条。
    pub fn missing_text(&self, c: ChannelId, n: u32) -> String {
        match self.rib.channel_stats(c).map_or(0, |s| s.missing_partial) {
            0 => n.to_string(),
            more => format!("at least {n} (about {})", n.saturating_add(more)),
        }
    }
    /// 缺过的已经请对端重发,但对端没有标明到哪里为止,不能肯定补齐了。
    pub fn unsure(&self, c: ChannelId) -> bool {
        let is = |s: rbird_rib::ChannelStats| s.missing_unsure > 0 && s.missing_routes == 0;
        self.overload.may_lose() && self.rib.channel_stats(c).is_some_and(is)
    }
    pub fn all_unsure(&self) -> Vec<ChannelId> {
        let all = self.protos.iter().flat_map(|p| &p.chans).map(|c| c.id);
        all.filter(|c| self.unsure(*c)).collect()
    }

    /// 保守模式到时间了:压力不高就恢复平常的批量,否则过一秒再看。线程数要到下次启动才变。
    fn conserve_step(&mut self) {
        if self.conserve.over(BTime::now(), self.pressure.level()) {
            self.conserve.until = None;
            self.pressure.set_floor(rbird_core::PressureLevel::Normal);
            log!(
                Info,
                "Conservative mode ended, batch sizes are back to normal"
            );
        } else if self.conserve.until.is_some() {
            self.after(T_CONSERVE, 1_000_000);
        }
    }

    fn overload_step(&mut self) {
        let mem = self.pressure.parts().0;
        if mem == rbird_core::PressureLevel::Critical {
            // 没分到标签、留着等的放掉:没有新路由来时,导入的一侧自己不会醒
            for id in self.ids(|p| p.labels.is_some()) {
                self.retry_labels(id);
            }
        }
        let ebgp = |c: ChannelId| self.protos.iter().any(|p| sheddable(p, c));
        let list: Vec<_> = self
            .rib
            .channels_by_memory()
            .into_iter()
            .map(|c| c.0)
            .filter(|c| ebgp(*c))
            .collect();
        let lost = self.missing();
        for (c, n) in self.losses.update(&lost) {
            let Some((p, name)) = self.find_channel(c) else {
                continue;
            };
            let up = p
                .chans
                .iter()
                .any(|x| x.id == c && x.state == ChannelState::Up);
            let p = p.name.clone();
            match n {
                // 会话断了,不是补齐了
                0 if !up => {}
                0 if self.unsure(c) => log!(
                    Warn,
                    "{p}.{name}: Routes were sent again, but the peer does not mark the end: completeness is NOT CONFIRMED"
                ),
                0 => log!(Info, "{p}.{name}: Table is complete again"),
                n => log!(
                    Warn,
                    "{p}.{name}: Table is INCOMPLETE, {} routes refused or dropped under memory pressure",
                    self.missing_text(c, n)
                ),
            }
        }
        let of = |c: ChannelId| lost.iter().find(|x| x.0 == c).map_or(0, |x| x.1);
        for a in self.overload.step(BTime::now(), mem, &list, of) {
            let (Act::Close(c) | Act::Shed(c) | Act::Reopen(c)) = a;
            let found = self
                .protos
                .iter()
                .find_map(|p| Some((p.id, session_index(p, c)?)));
            match found {
                // 日志由会话写
                Some((id, i)) => self.bgp.send(id, BgpMsg::Limit(id, i, a)),
                // 没有会话替它做、也就没人答复:不记着,免得一直等它
                None => self.overload.gone(c),
            }
        }
        if self.overload.busy() || self.losses.any() {
            self.after(T_LOAD, 1_000_000);
        }
    }

    /// 已经没有协议在换了:这次重配置算完成。
    fn maybe_done(&mut self) {
        if !self.configuring || self.protos.iter().any(|p| p.reconfiguring.is_some()) {
            return;
        }
        if self.shutting_down {
            self.finished = true;
            return;
        }
        self.configuring = false;
        if let Some((old, _)) = &self.old {
            for t in &old.tables {
                if self.cfg.table(t.id).is_none() {
                    // 已经删过的会返回"没有这张表"
                    let _ = self.rib.delete_table(t.id);
                }
            }
        }
        log!(Info, "Reconfigured");
        if let Some((how, c)) = self.future.take() {
            log!(Info, "Reconfiguring to queued configuration");
            match (c, self.old.clone()) {
                (Some(c), _) => {
                    self.do_commit(c, how);
                }
                (None, Some((c, h))) => {
                    self.do_commit(c, h);
                }
                _ => {}
            }
        }
        if !self.configuring {
            self.start_waits();
        }
    }

    /// 次序:内核协议、OSPF(路由先留着)、BGP、放开 OSPF 的路由、其余的按配置里的先后。
    pub fn shutdown(&mut self, graceful: bool) {
        if self.shutting_down {
            return;
        }
        if graceful {
            log!(Info, "Shutting down for graceful restart");
        } else {
            log!(Info, "Shutting down");
        }
        self.shutting_down = true;
        self.gr_down = graceful;
        self.configuring = true;
        self.r.timers.cancel(T_UNDO);
        // 要在停任何协议之前:先停的一撤路由,后停的会话就会把撤销发给对端
        self.bgp.halt();
        let why = if graceful {
            Down::Graceful
        } else {
            Down::CmdShutdown
        };
        // 内核协议最先停:否则别的协议停下时的撤销会一条条写进内核,`persist` 也就没用了
        for k in self.ids(|p| matches!(p.driver, Driver::Kernel(_))) {
            self.replace(k, None, why);
        }
        // OSPF 接着停,并等它停好。官方是一口气停完全部协议才清路由表,OSPF 看不到清出来的撤销;
        // 放在 BGP 后面的话,邻居会先收到一条条外部 LSA 被冲掉,会话多时还要很久才知道我们停了。
        // 它算出来的路由先留着:这时就清,撤销会赶在断开之前发给 BGP 对端
        let igp = self.ids(|p| matches!(p.driver, Driver::Ospf));
        for o in &igp {
            self.replace(*o, None, why);
        }
        self.drain();
        if !igp.is_empty() {
            let (tx, rx) = channel();
            self.send_ospf(OspfMsg::Status(Vec::new(), tx));
            // 平常几毫秒。它要是卡住了就不等了,接着停别的:邻居晚一点知道,好过整机停不下来
            if rx.recv_timeout(OSPF_STOP_WAIT).is_err() {
                log!(Warn, "OSPF is slow to shut down, not waiting for it");
            }
        }
        // 会话接着停,并等它们处理完。别的协议先停的话:撤销会赶在断开之前发给对端,平滑重启时
        // 对端就不替我们留路由了;device 一停,会话又会以为是邻居没了,报错的原因就不对
        for b in self.ids(|p| matches!(p.driver, Driver::Bgp)) {
            self.replace(b, None, why);
        }
        self.drain();
        let (tx, rx) = channel();
        self.bgp
            .broadcast(|| BgpMsg::Status(Vec::new(), tx.clone()));
        drop(tx);
        while rx.recv().is_ok() {}
        self.send_ospf(OspfMsg::Release);
        for p in self.ids(|p| p.reconfiguring.as_ref().is_none_or(Option::is_some)) {
            self.replace(p, None, why);
        }
        self.drain();
        self.maybe_done();
    }

    // ---- 生命周期 ----

    pub fn ids(&self, f: impl Fn(&Proto) -> bool) -> Vec<ProtoId> {
        self.protos.iter().filter(|p| f(p)).map(|p| p.id).collect()
    }
    pub fn proto(&mut self, id: ProtoId) -> Option<&mut Proto> {
        self.protos.iter_mut().find(|p| p.id == id)
    }

    fn add_proto(&mut self, c: Conf) {
        let p = self.build(c);
        self.protos.push(p);
    }

    /// `proto_init`。`vrf` 设备的编号在这时定下。
    fn create_session(&self, p: &Proto) {
        if let ProtoKind::Bgp(b) = &p.conf.kind {
            match crate::bgpconf::convert(&p.conf.all, &p.conf, b) {
                Ok(cfg) => {
                    let params = SessionParams {
                        proto: p.id,
                        name: p.name.clone(),
                        router_id: p.conf.router_id.unwrap_or(self.router_id),
                        hostname: p.conf.hostname.clone().unwrap_or(self.hostname.clone()),
                        vrf: p.vrf,
                        dynamic_ip: p.conf.remote(),
                        seed: BTime::now().0 as u64
                            ^ (u64::from(p.id.0) << 40)
                            ^ u64::from(std::process::id()),
                        debug: p.debug,
                        tap: self.tap_mask(p.mrtdump),
                        tx_cap: rbird_bgp::session::DEFAULT_TX_CAP,
                        log_rate: rbird_bgp::session::DEFAULT_LOG_RATE,
                    };
                    let cfg = Arc::new(cfg);
                    self.bgp.send(
                        p.id,
                        BgpMsg::Add {
                            proto: p.id,
                            params,
                            cfg,
                            bfd: bfd_options(b),
                        },
                    );
                }
                // `check_supported` 已经转换过一次,不会走到这里
                Err(e) => log!(Bug, "{}: {e}", p.name),
            }
        }
    }

    pub fn build(&mut self, c: Conf) -> Proto {
        let main = c.main_channel().map_or(0, |c| c.preference);
        let driver = match &c.kind {
            ProtoKind::Direct(d) => {
                let (a, b) = direct_prefs(&c);
                Driver::Direct(Direct::new(d.clone(), a, b))
            }
            ProtoKind::Static(s) => Driver::Static(Static::new(s.clone(), main, label_policy(&c))),
            ProtoKind::Kernel(_) => Driver::Kernel(None),
            ProtoKind::Pipe(_) => Driver::Pipe,
            ProtoKind::Bgp(_) => Driver::Bgp,
            ProtoKind::Ospf(_) => Driver::Ospf,
            ProtoKind::Bfd(_) => Driver::Bfd,
            ProtoKind::Rpki(_) => Driver::Rpki,
            ProtoKind::L3vpn(_) => Driver::Vpn,
            ProtoKind::Mrt(_) => Driver::Mrt(None),
            // 其余类型在 `check_supported` 已经拒绝
            _ => Driver::Device,
        };
        let p = Proto {
            vrf: self.vrf(&c.vrf),
            id: c.id,
            name: c.name.clone(),
            state: ProtoState::Down,
            active: false,
            disabled: c.disabled,
            message: None,
            debug: c.debug,
            mrtdump: c.mrtdump,
            since: BTime::now(),
            labels: None,
            chans: chan_ids(&c)
                .map(|id| Chan {
                    id,
                    state: ChannelState::Down,
                    importer: None,
                    gr_lock: false,
                    feeding: false,
                    logged: "DOWN",
                    open: false,
                    // 别的协议没有 `reload_routes`
                    reloadable: matches!(
                        driver,
                        Driver::Static(_)
                            | Driver::Pipe
                            | Driver::Bgp
                            | Driver::Ospf
                            | Driver::Kernel(_)
                            | Driver::Vpn
                    ),
                    rate_only: false,
                    hit: [false; 3],
                    early: [false; 3],
                })
                .collect(),
            driver,
            down: None,
            reconfiguring: None,
            waiting: false,
            stopping: false,
            arrival: None,
            logged: "",
            conf: c,
        };
        self.rib.add_proto(p.id, &p.name, p.class());
        for c in chan_logs(&p.conf).iter().filter(|c| c.on) {
            let t = p.conf.all.table(c.table).map_or("?", |t| &t.name);
            log!(Trace, "{}.{}: Connected to table {t}", p.name, c.name);
        }
        if p.debug & rbird_conf::debug::STATES != 0 {
            let d = if p.disabled { " [disabled]" } else { "" };
            log!(Trace, "{}: Initializing{d}", p.name);
        }
        // 启动时路由器号要等 device 起来才定得下来,那时由 `boot` 补建会话
        if self.router_id.0 != 0 {
            self.create_session(&p);
        }
        p
    }

    fn vrf(&self, v: &Vrf) -> rbird_bgp::neigh::Vrf {
        match v {
            Vrf::NotSet => None,
            Vrf::Default => Some(None),
            // 设备还不存在时给一个匹配不到任何接口的编号
            Vrf::Iface(n) => Some(Some(
                self.ifaces
                    .iter()
                    .find(|i| i.name == *n)
                    .map_or(IfIndex(u32::MAX), |i| i.index),
            )),
        }
    }

    /// 让协议朝该去的状态走。真正的处理在 `drain`,这里只排队。
    pub fn rethink(&mut self, id: ProtoId) {
        if !self.todo.contains(&id) {
            self.todo.push_back(id);
        }
    }

    pub fn drain(&mut self) {
        while let Some(id) = self.todo.pop_front() {
            self.step(id);
        }
        for id in std::mem::take(&mut self.late) {
            self.refresh_local(id);
        }
    }

    /// `proto_rethink_goal`
    fn step(&mut self, id: ProtoId) {
        let Some(at) = self.protos.iter().position(|p| p.id == id) else {
            return;
        };
        // 关机时要等全部协议都清完才一起删:官方在关闭途中仍列出它们(flush)
        if self.shutting_down && !self.all_quiet {
            let quiet = |p: &Proto| p.state == ProtoState::Down && p.quiet();
            if quiet(&self.protos[at]) {
                if !self.protos.iter().all(quiet) {
                    return;
                }
                self.all_quiet = true;
                self.todo = self.ids(|_| true).into();
                return;
            }
        }
        // 停稳了:收尾
        if self.protos[at].active
            && self.protos[at].state == ProtoState::Down
            && self.protos[at].quiet()
        {
            let p = &mut self.protos[at];
            p.active = false;
            p.down = None;
            self.log_state(id);
        }
        if !self.protos[at].active {
            if let Some(new) = self.protos[at].reconfiguring.take() {
                self.log_chan(id, None, "Removed");
                let gone = &self.protos[at];
                if matches!(gone.driver, Driver::Bgp) {
                    self.bgp.send(id, BgpMsg::Remove(id));
                }
                match new {
                    None => {
                        self.rib.remove_proto(id);
                        self.hits.forget(id);
                        self.protos.remove(at);
                        return;
                    }
                    Some(c) => {
                        let p = self.build(c);
                        self.protos[at] = p;
                    }
                }
            }
        }
        let p = &mut self.protos[at];
        let up = !p.disabled && p.reconfiguring.is_none();
        if up && !p.active && !self.shutting_down {
            if p.debug & rbird_conf::debug::STATES != 0 {
                log!(Trace, "{}: Starting", p.name);
            }
            self.start(id);
        } else if !up && matches!(p.state, ProtoState::Start | ProtoState::Up) {
            if p.debug & rbird_conf::debug::STATES != 0 {
                log!(Trace, "{}: Shutting down", p.name);
            }
            self.stop(id);
        }
    }

    /// 给开了 `debug … { states }` 的通道写一行(`CD`)。`only`:只写第几个通道。
    fn log_chan(&mut self, id: ProtoId, only: Option<usize>, what: &str) {
        let Some(p) = self.proto(id) else { return };
        for (i, c) in chan_logs(&p.conf).iter().enumerate() {
            if c.on && only.is_none_or(|x| x == i) {
                log!(Trace, "{}.{}: {what}", p.name, c.name);
            }
        }
    }

    /// 通道状态和上次写的不一样就写一行(`channel_log_state_change`)。通道状态改完、协议状态那行
    /// 之前调:官方总是通道在先。
    fn log_chans(&mut self, id: ProtoId) {
        let Some(p) = self.proto(id) else { return };
        // 没有出方向的协议不分灌没灌完
        let export = !matches!(
            p.driver,
            Driver::Static(_) | Driver::Direct(_) | Driver::Rpki
        );
        for (c, l) in p.chans.iter_mut().zip(chan_logs(&p.conf)) {
            let s = match c.state {
                ChannelState::Up if !export => "UP",
                ChannelState::Up if c.feeding => "UP/FEEDING",
                ChannelState::Up => "UP/READY",
                s => s.as_str(),
            };
            // 没起来过的通道停下时什么都不写(`proto_stop_channels` 只管活动的)
            if s != c.logged && (c.logged, s) != ("DOWN", "FLUSHING") {
                c.logged = s;
                if l.on {
                    log!(Trace, "{}.{}: State changed to {s}", p.name, l.name);
                }
            }
        }
    }

    /// 请通道重新导入、重新灌(`channel_request_reload`、`channel_request_feeding`)。只写日志、
    /// 记下在灌,真正的活由调用者去做。
    fn request(&mut self, id: ProtoId, at: usize, import: bool, export: bool) {
        for (on, what) in [(import, "Reload requested"), (export, "Feeding requested")] {
            if on {
                self.log_chan(id, Some(at), what);
            }
        }
        if export {
            if let Some(c) = self.proto(id).and_then(|p| p.chans.get_mut(at)) {
                c.feeding = true;
            }
            self.log_chans(id);
        }
    }

    /// `reload` 命令(`proto_cmd_reload`):先全部通道重新导入,再全部重新灌。
    pub fn cmd_requests(&mut self, id: ProtoId, import: bool, export: bool) {
        let Some(p) = self.proto(id) else { return };
        let (n, pipe) = (p.chans.len(), matches!(p.driver, Driver::Pipe));
        let up: Vec<bool> = p
            .chans
            .iter()
            .map(|c| c.state == ChannelState::Up)
            .collect();
        for i in (0..n).filter(|i| import && up[*i]) {
            self.request(id, i, true, false);
            // pipe 的一头重新导入就是另一头重新灌(`pipe_reload_routes`)
            if pipe {
                self.request(id, 1 - i, false, true);
            }
        }
        for i in (0..n).filter(|i| export && up[*i]) {
            self.request(id, i, false, true);
        }
        if pipe {
            // 不管写的是哪个方向,两头都重灌。先要求的先灌完,日志的次序才对得上
            self.rib.reload_pipe(id, import, !import);
            self.rib.reload_pipe(id, !import, import);
        }
    }

    /// 某个通道灌完了。
    fn fed(&mut self, c: ChannelId) {
        let find = |p: &mut Proto| {
            let x = p.chan(c)?;
            x.feeding = false;
            Some(p.id)
        };
        // 停下来之后才轮到的旧消息:通道已经不是 up,不会写
        if let Some(id) = self.protos.iter_mut().find_map(find) {
            self.log_chans(id);
        }
    }

    fn log_state(&mut self, id: ProtoId) {
        self.log_chans(id);
        let Some(p) = self.proto(id) else { return };
        if p.debug & rbird_conf::debug::STATES == 0 {
            p.logged = "";
            return;
        }
        let s = p.state_name();
        if s != p.logged {
            p.logged = s;
            log!(Trace, "{}: State changed to {s}", p.name);
        }
    }

    pub fn set_state(&mut self, id: ProtoId, s: ProtoState) {
        let Some(p) = self.proto(id) else { return };
        if p.state == s {
            return;
        }
        p.state = s;
        p.since = BTime::now();
        if s != ProtoState::Down {
            p.active = true;
        }
        self.log_state(id);
        if let Some(why) = self.hits.state(BTime::now(), id, s) {
            self.limit_off(id, why);
        }
        self.hits_timer();
        if s == ProtoState::Down {
            self.rethink(id);
        }
    }

    fn start(&mut self, id: ProtoId) {
        self.changed += 1;
        self.hits.begin(id);
        let rid = self.router_id;
        let Some(p) = self.protos.iter_mut().find(|p| p.id == id) else {
            return;
        };
        let conf = p.conf.clone();
        let name = p.name.clone();
        p.active = true;
        match &conf.kind {
            ProtoKind::Device(d) => {
                self.set_state(id, ProtoState::Up);
                let _ = self.ifmon.send_wait(Lane::Control, device_msg(d));
                let all = self.seen_ifaces.clone();
                self.new_ifaces(all, None);
            }
            ProtoKind::Direct(_) | ProtoKind::Static(_) => {
                self.open_local(id, &conf);
                self.set_state(id, ProtoState::Up);
                if let Some(Driver::Static(s)) = self.proto(id).map(|p| &p.driver) {
                    for w in s.invalid() {
                        log!(Warn, "{w}");
                    }
                }
                self.warn_roa(id, |_| true);
                match conf.kind {
                    // BIRD 等这一轮都起来了才报接口地址:后面起来的协议把它当作变化,不是首次下发
                    ProtoKind::Direct(_) => self.late.push(id),
                    _ => self.refresh_local(id),
                }
            }
            ProtoKind::Kernel(k) => {
                self.start_kernel(id, &conf, k, rid);
                // 没起来的停在 start;起来的直接是 up,不露出中间的 start
                if self.proto(id).is_some_and(|p| p.state == ProtoState::Down) {
                    self.set_state(id, ProtoState::Start);
                }
            }
            ProtoKind::Pipe(k) => {
                // 上一次起来时到过上限的记号,这一次从头算
                for c in self.proto(id).iter_mut().flat_map(|p| &mut p.chans) {
                    c.hit = [false; 3];
                }
                match self.rib.open_pipe(pipe_config(&conf, k, rid)) {
                    Ok(()) => {
                        // 灌完由分片报([`Msg::Fed`])
                        self.all_channels(id, ChannelState::Up);
                        self.set_state(id, ProtoState::Up);
                    }
                    Err(e) => log!(Err, "{name}: Cannot start pipe: {e}"),
                }
            }
            ProtoKind::Bgp(b) => {
                let labels = self.open_mpls(id, &conf);
                let channels = session_channels(&conf, &labels, rid);
                // 设备可能在建会话之后才出现,或者删掉重建换了编号
                let vrf = self.vrf(&conf.vrf);
                if let Some(at) = self.protos.iter().position(|p| p.id == id && p.vrf != vrf) {
                    self.protos[at].vrf = vrf;
                    self.create_session(&self.protos[at]);
                }
                let gr_recovery = self.gr.init && conf.child.is_none();
                // 恢复期里每个通道都要等:收齐对端的路由,或者知道等不来了
                let lock = gr_recovery && b.gr_mode != rbird_conf::GrMode::Off;
                self.set_state(id, ProtoState::Start);
                if let Some(p) = self.proto(id) {
                    p.waiting = true;
                    for i in crate::bgpconf::sessions(&conf) {
                        p.chans[i].gr_lock = lock;
                    }
                }
                self.bgp.send(
                    id,
                    BgpMsg::Start {
                        proto: id,
                        channels,
                        gr_recovery,
                    },
                );
                // 赶在开始监听之前交出去,与官方一样等会话起好了才用
                if let Some(a) = self.proto(id).and_then(|p| p.arrival.take()) {
                    self.bgp.send(id, BgpMsg::Adopt(id, a));
                }
                // 在这里排队而不是等会话线程来要:先来后到按配置的次序,不看哪个线程快
                let held = match crate::bgpconf::convert(&conf.all, &conf, b) {
                    Ok(c) => self.locks.acquire(id, lock_key(&c, vrf, conf.remote())),
                    Err(_) => true,
                };
                if held {
                    self.bgp.send(id, BgpMsg::Acquired(id));
                }
            }
            ProtoKind::Ospf(_) => {
                // 官方缺省不等 OSPF,旧路由会被清掉再补回;这里等它头一次算完,上限同样是 `graceful restart wait`
                let recover = self.gr.init;
                let up = self
                    .ospf_args(id, &conf)
                    .is_some_and(|(cfg, channel, preference)| {
                        let (reply, rx) = std::sync::mpsc::channel();
                        self.send_ospf(OspfMsg::Start {
                            rib: self.rib.clone(),
                            proto: id,
                            cfg,
                            channel,
                            preference,
                            recover,
                            reply,
                        });
                        rx.recv().unwrap_or(false)
                    });
                if up {
                    self.all_channels(id, ChannelState::Up);
                    for c in self.proto(id).into_iter().flat_map(|p| &mut p.chans) {
                        c.gr_lock = recover;
                    }
                }
                self.waiting(id, ProtoState::Up);
                if up {
                    self.igp_notice(id, IgpNotice::Channel(ChannelState::Up));
                    self.send_ospf(OspfMsg::Run(id));
                } else {
                    self.igp_notice(id, IgpNotice::State(ProtoState::Down));
                }
            }
            ProtoKind::Bfd(_) => {
                let c = rbird_bfd::from_conf::config(&conf, self.vrf_index(&conf.vrf));
                let up = c.is_some_and(|c| self.hub.start(id, c));
                self.waiting(id, ProtoState::Up);
                if !up {
                    self.igp_notice(id, IgpNotice::State(ProtoState::Down));
                }
            }
            ProtoKind::Mrt(k) => {
                self.after(mrt_timer(id), i64::from(k.period) * 1_000_000);
                self.set_state(id, ProtoState::Up);
            }
            ProtoKind::Rpki(k) => {
                self.waiting(id, ProtoState::Start);
                let find = |t| conf.channels.iter().find(|c| c.net_type == t);
                let of = [
                    find(NetType::Roa4),
                    find(NetType::Roa6),
                    find(NetType::Aspa),
                ];
                let m = RpkiMsg::Start {
                    proto: id,
                    name,
                    cfg: Box::new(crate::rpkid::config(&conf, k)),
                    channels: of.map(|c| c.map(|c| Box::new(rib_channel(&conf, c, rid)))),
                    preference: of.map(|c| c.map_or(100, |c| c.preference)),
                    debug: conf.debug,
                    vrf: self.vrf_index(&conf.vrf).unwrap_or_default(),
                };
                let _ = self.rpki.send_wait(Lane::Control, m);
            }
            ProtoKind::L3vpn(k) => self.start_vpn(id, &conf, k, rid),
        }
    }

    /// 起停由别的线程报告的协议:先算 `first`,并等它的答复。`vrf` 设备的编号在这时定下。
    ///
    /// BIRD 的 `start` 钩子直接返回 up 的(BFD、OSPF),`first` 也是 up,不露出中间的 start。
    fn waiting(&mut self, id: ProtoId, first: ProtoState) {
        self.set_state(id, first);
        let vrf = self.proto(id).map(|p| p.conf.vrf.clone());
        let vrf = vrf.and_then(|v| self.vrf(&v));
        if let Some(p) = self.proto(id) {
            p.waiting = true;
            p.vrf = vrf;
        }
    }

    /// `None` 没设,`Some(0)` 默认 VRF。
    fn vrf_index(&self, v: &Vrf) -> Option<IfIndex> {
        self.vrf(v).map(Option::unwrap_or_default)
    }

    fn send_ospf(&self, m: OspfMsg) {
        if self.ospf.send_wait(Lane::Control, m).is_err() {
            log!(Bug, "OSPF thread is gone");
        }
    }

    #[allow(clippy::type_complexity)]
    fn ospf_args(
        &self,
        id: ProtoId,
        c: &Conf,
    ) -> Option<(
        Box<rbird_ospf::OspfConfig>,
        Box<rbird_rib::ChannelConfig>,
        u16,
    )> {
        let rid = self.router_id;
        let ch = c.main_channel()?;
        match rbird_ospf::from_conf::config(c, c.router_id.unwrap_or(rid), self.vrf_index(&c.vrf)) {
            Ok(o) => Some((
                Box::new(o),
                Box::new(rib_channel(c, ch, rid)),
                ch.preference,
            )),
            Err(e) => {
                // `check_supported` 已经换算过一次
                log!(Bug, "{}: {e} ({})", c.name, id.0);
                None
            }
        }
    }

    /// 停下之后各通道的状态:路由表里还开着的要等它清完。只看路由表,
    /// 清完的通知和协议线程的答复走两条路,先后不定。
    fn igp_flushing(&mut self, id: ProtoId) {
        let rib = self.rib.clone();
        for c in self.proto(id).iter_mut().flat_map(|p| &mut p.chans) {
            c.state = match rib.channel_config(c.id) {
                Some(_) => ChannelState::Flushing,
                None => ChannelState::Down,
            };
        }
    }

    fn igp_notice(&mut self, id: ProtoId, n: IgpNotice) {
        let active = self.gr.active;
        let Some(p) = self.proto(id) else { return };
        if n == IgpNotice::State(ProtoState::Down) {
            p.waiting = false;
            for c in &mut p.chans {
                c.gr_lock = false;
            }
            let vpn = matches!(p.driver, Driver::Vpn);
            if !std::mem::take(&mut p.stopping) {
                // 没叫它停:起不来(原因已经写进日志)。不能马上再起,否则一直空转
                p.disabled = true;
            }
            if vpn {
                self.close_mpls(id);
            }
            self.igp_flushing(id);
            self.set_state(id, ProtoState::Down);
            self.rethink(id);
            self.gr_check();
            return;
        }
        if p.stopping {
            // 叫它停之前发出的
            return;
        }
        match n {
            IgpNotice::Channel(s) => {
                for c in &mut p.chans {
                    c.state = s;
                }
                if s == ChannelState::Up {
                    self.warn_roa(id, |_| true);
                }
            }
            IgpNotice::Fed => {
                let c = p.chans.first().map(|c| c.id);
                c.into_iter().for_each(|c| self.fed(c));
            }
            IgpNotice::Learnt(ok) => {
                for c in &mut p.chans {
                    // 放开之后才送到的不算
                    c.gr_lock = active && !ok;
                }
                self.gr_check();
            }
            IgpNotice::State(s) => self.set_state(id, s),
        }
    }

    fn all_channels(&mut self, id: ProtoId, s: ChannelState) {
        if let Some(p) = self.proto(id) {
            for c in &mut p.chans {
                c.state = s;
                c.feeding = s == ChannelState::Up;
            }
        }
    }

    /// 给 static / direct 开通道。
    fn open_local(&mut self, id: ProtoId, conf: &Conf) {
        let labels = self.proto_labels(conf);
        if let Some(p) = self.proto(id) {
            p.labels = labels.clone();
        }
        for c in &conf.channels {
            let mut cfg = rib_channel(conf, c, self.router_id);
            cfg.labels = channel_labels(&labels, c);
            match self.rib.open_channel(cfg) {
                Ok(h) => {
                    if let (Some(l), true) = (&labels, c.mpls.is_some()) {
                        let mb = self.r.mailbox();
                        let mut i = h.importer();
                        i.set_waker(Arc::new(move || mb.set_flag(F_LABELS)));
                        l.attach(Some(i));
                    }
                    if let Some(x) = self.proto(id).and_then(|p| p.chan(c.id)) {
                        x.importer = Some(h.importer());
                        x.state = ChannelState::Up;
                    }
                }
                Err(e) => log!(Err, "{}.{}: Cannot open channel: {e}", conf.name, c.name),
            }
        }
    }

    fn send_vpn(&self, m: VpnMsg) {
        if let Some(v) = &self.vpn {
            if v.send_wait(Lane::Control, m).is_err() {
                log!(Bug, "L3VPN thread is gone");
            }
        }
    }

    /// 搬路由时要改的,都从配置来。
    fn vpn_rules(&self, conf: &Conf, k: &rbird_conf::L3vpnConfig) -> Rules {
        let pref = |t| conf.channels.iter().find(|c| c.net_type == t);
        Rules {
            rd: k.rd,
            // 写成范围的,官方只取下界
            export: k.export_target.iter().map(|t| t.from).collect(),
            policy: label_policy(conf).unwrap_or(0),
            vrf: self.vrf(&conf.vrf).flatten(),
            preference: SIDES.map(|t| pref(t).map_or(0, |c| c.preference)),
        }
    }

    /// L3VPN 的一条通道在路由表里的参数。
    fn vpn_channel(
        &self,
        conf: &Conf,
        k: &rbird_conf::L3vpnConfig,
        c: &rbird_conf::ChannelConfig,
        labels: &Option<Arc<ProtoLabels>>,
        rid: RouterId,
    ) -> rbird_rib::ChannelConfig {
        let mut o = rib_channel(conf, c, rid);
        o.labels = channel_labels(labels, c);
        let vpn = matches!(c.net_type, NetType::Vpn4 | NetType::Vpn6);
        o.policy = Arc::new(VpnPolicy {
            proto: conf.id,
            import: vpn.then(|| k.import_target.clone()),
        });
        o
    }

    fn start_vpn(&mut self, id: ProtoId, conf: &Conf, k: &rbird_conf::L3vpnConfig, rid: RouterId) {
        if self.vpn.is_none() {
            match crate::vpn::spawn(self.r.mailbox(), self.ifaces.clone(), self.policy) {
                Ok(v) => self.vpn = Some(v),
                Err(e) => {
                    log!(Err, "{}: Cannot start a thread: {e}", conf.name);
                    return;
                }
            }
        }
        let labels = self.open_mpls(id, conf);
        let mut channels = [None, None, None, None];
        for (at, t) in channels.iter_mut().zip(SIDES) {
            let Some(c) = conf.channels.iter().find(|c| c.net_type == t) else {
                continue;
            };
            let cfg = self.vpn_channel(conf, k, c, &labels, rid);
            match self.rib.open_channel(cfg) {
                Ok(h) => *at = Some(h),
                Err(e) => log!(Err, "{}.{}: Cannot open channel: {e}", conf.name, c.name),
            }
        }
        let rules = self.vpn_rules(conf, k);
        self.all_channels(id, ChannelState::Up);
        if let Some(p) = self.proto(id) {
            p.waiting = true;
            // `mpls` 通道不往外送
            for (x, c) in p.chans.iter_mut().zip(&conf.channels) {
                x.feeding &= c.mpls.is_none();
            }
        }
        self.set_state(id, ProtoState::Up);
        self.send_vpn(VpnMsg::Start(Box::new(crate::vpn::Start {
            proto: id,
            channels,
            rules,
        })));
        self.warn_roa(id, |_| true);
    }

    /// 会话的第 `i` 个通道。
    fn session_chan(&mut self, id: ProtoId, i: usize) -> Option<&mut Chan> {
        let p = self.proto(id)?;
        let at = *crate::bgpconf::sessions(&p.conf).get(i)?;
        p.chans.get_mut(at)
    }

    /// BGP 的 `mpls` 通道:协议起来时就在表里开好,会话一收到路由就能分标签。
    fn open_mpls(&mut self, id: ProtoId, conf: &Conf) -> Option<Arc<ProtoLabels>> {
        let labels = self.proto_labels(conf)?;
        let (c, _) = mpls_channel(conf)?;
        let h = match self.rib.open_channel(rib_channel(conf, c, self.router_id)) {
            Ok(h) => h,
            Err(e) => {
                log!(Err, "{}.{}: Cannot open channel: {e}", conf.name, c.name);
                return None;
            }
        };
        let mb = self.r.mailbox();
        let mut i = h.importer();
        i.set_waker(Arc::new(move || mb.set_flag(F_LABELS)));
        labels.attach(Some(i));
        let p = self.proto(id)?;
        p.labels = Some(labels.clone());
        if let Some(x) = p.chan(c.id) {
            x.importer = Some(h.importer());
            x.open = true;
        }
        Some(labels)
    }

    /// 会话停了:标签路由一起清掉。标签等路由表里的路由都没了再还。
    fn close_mpls(&mut self, id: ProtoId) {
        let Some(p) = self.proto(id) else { return };
        if let Some(l) = p.labels.take() {
            l.attach(None);
        }
        for i in p.chans.iter_mut().filter_map(|c| c.importer.take()) {
            let mut i = i;
            i.op(ChannelOp::Flush);
            i.flush_wait();
        }
    }

    /// 有 `mpls` 通道的协议才有:它手里的标签。
    fn proto_labels(&self, conf: &Conf) -> Option<Arc<ProtoLabels>> {
        let (_, m) = mpls_channel(conf)?;
        let range = self.domains.find(m)?;
        let mb = self.r.mailbox();
        Some(Arc::new(ProtoLabels::new(
            conf.name.clone(),
            match conf.kind {
                ProtoKind::Bgp(_) => RtsSource::Bgp,
                ProtoKind::L3vpn(_) => RtsSource::L3vpn,
                _ => RtsSource::Static,
            },
            range,
            match conf.kind {
                ProtoKind::L3vpn(_) => self.vrf(&conf.vrf).flatten(),
                _ => None,
            },
            move || mb.set_flag(F_LABELS),
        )))
    }

    fn start_kernel(
        &mut self,
        id: ProtoId,
        conf: &Conf,
        k: &rbird_conf::KernelConfig,
        rid: RouterId,
    ) {
        let name = &conf.name;
        let Some(c) = conf.main_channel() else { return };
        let Some(slot) = self.slots.iter().position(|s| !s) else {
            log!(Err, "{name}: Too many kernel protocols");
            return;
        };
        let ch = match self.rib.open_channel(rib_channel(conf, c, rid)) {
            Ok(ch) => ch,
            Err(e) => {
                log!(Err, "{name}: Cannot open channel: {e}");
                return;
            }
        };
        let mb = self.krt.clone();
        let exporter = ch.exporter(Arc::new(move || mb.set_flag(slot as u32)));
        let learn = match k.learn {
            KrtLearn::None => None,
            l => {
                let known = Learn::new(l == KrtLearn::All, c.preference);
                Some((known, ch.importer()))
            }
        };
        let handle = crate::krt::Handle::new(slot as u32);
        let (tx, rx) = channel();
        let family = Family::of(c.net_type).unwrap_or(Family::V4);
        let m = KrtMsg::Start(Box::new(Start {
            proto: id,
            name: name.clone(),
            cfg: KrtConfig {
                family,
                table: k.table_id,
            },
            metric: k.metric,
            scan_time: k.scan_time,
            handle: handle.clone(),
            debug: conf.debug,
            exporter,
            // 恢复结束才往内核写:在那之前表里还不全,对账会把旧路由删掉
            gr_wait: self.gr.init && k.graceful_restart,
            learn,
            reply: tx,
        }));
        let _ = self.krt.send_wait(Lane::Control, m);
        match rx.recv() {
            Ok(Ok(st)) => {
                self.slots[slot] = true;
                self.sync.insert(c.table, (id, st));
                if let Some(p) = self.proto(id) {
                    p.driver = Driver::Kernel(Some(handle));
                    p.waiting = true;
                    if let Some(x) = p.chan(c.id) {
                        x.state = ChannelState::Up;
                        x.feeding = true;
                    }
                }
                self.set_state(id, ProtoState::Up);
            }
            // 与 BIRD 相同:停在 start
            Ok(Err(other)) => {
                let by = self.proto(other).map_or("?".into(), |p| p.name.clone());
                log!(
                    Err,
                    "{name}: Kernel table {} already registered by {by}",
                    k.table_id
                );
                let _ = self.rib.close_channel(c.id);
            }
            Err(_) => log!(Bug, "kernel thread is gone"),
        }
    }

    fn stop(&mut self, id: ProtoId) {
        self.changed += 1;
        let Some(p) = self.protos.iter_mut().find(|p| p.id == id) else {
            return;
        };
        let why = p.down.unwrap_or(Down::CmdDisable);
        match &mut p.driver {
            Driver::Bgp => {
                let msg = p.message.clone();
                let s = match why {
                    Down::CfRemove | Down::CfDisable => Shutdown::ConfigRemoved,
                    Down::CfRestart => Shutdown::ConfigRestart,
                    Down::CmdDisable | Down::CmdShutdown => Shutdown::AdminDown(msg),
                    Down::CmdRestart => Shutdown::AdminRestart(msg),
                    Down::Graceful => Shutdown::Graceful,
                    Down::RxLimit { restart } | Down::InLimit { restart } => {
                        Shutdown::InLimit { restart }
                    }
                    Down::OutLimit { restart } => Shutdown::OutLimit { restart },
                };
                self.bgp.send(id, BgpMsg::Stop(id, s));
                for c in p.chans.iter_mut().filter(|c| c.open) {
                    c.state = ChannelState::Flushing;
                }
                // 会话线程随后报 down;在那之前就该显示正在停
                self.set_state(id, ProtoState::Stop);
                return;
            }
            Driver::Ospf | Driver::Bfd | Driver::Rpki | Driver::Vpn => {
                if p.stopping {
                    return;
                }
                p.stopping = true;
                match p.driver {
                    Driver::Ospf => self.send_ospf(OspfMsg::Stop {
                        proto: id,
                        graceful: why == Down::Graceful,
                        hold: self.shutting_down,
                    }),
                    Driver::Bfd => self.hub.stop(id),
                    Driver::Vpn => self.send_vpn(VpnMsg::Stop(id)),
                    _ => {
                        let _ = self.rpki.send_wait(Lane::Control, RpkiMsg::Stop(id));
                    }
                }
                self.igp_flushing(id);
                // 与 BIRD 相同:当场算 down,清完之前显示 flush
                self.set_state(id, ProtoState::Down);
                return;
            }
            Driver::Kernel(h) => {
                if let Some(h) = h {
                    for c in &mut p.chans {
                        c.state = ChannelState::Flushing;
                    }
                    let persist = matches!(&p.conf.kind, ProtoKind::Kernel(k) if k.persist);
                    let flush = !persist && why != Down::Graceful;
                    let hurry = matches!(why, Down::CmdShutdown);
                    h.stop(&self.krt, id, flush, hurry);
                }
            }
            Driver::Pipe => {
                for c in &mut p.chans {
                    c.state = ChannelState::Flushing;
                }
                if self.rib.close_pipe(id).is_err() {
                    self.all_channels(id, ChannelState::Down);
                }
            }
            Driver::Static(_) | Driver::Direct(_) => {
                // 标签路由由 `mpls` 通道统一清空;标签等路由表里的路由都没了再还
                if let Some(l) = p.labels.take() {
                    l.attach(None);
                }
                for c in &mut p.chans {
                    if let Some(mut i) = c.importer.take() {
                        c.state = ChannelState::Flushing;
                        i.op(ChannelOp::Flush);
                        i.flush_wait();
                    }
                }
                match &mut p.driver {
                    Driver::Static(s) => {
                        s.stop();
                        self.static_bfd.retain(|k, _| k.0 != id);
                    }
                    Driver::Direct(d) => {
                        d.update(&[]);
                    }
                    _ => {}
                }
            }
            Driver::Mrt(run) => {
                // 与官方相同:正在写的让它写完;关机时不等
                if let Some(c) = run {
                    if self.shutting_down {
                        c.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    self.r.timers.cancel(mrt_timer(id));
                    self.set_state(id, ProtoState::Stop);
                    return;
                }
                self.r.timers.cancel(mrt_timer(id));
            }
            Driver::Device => {
                self.set_state(id, ProtoState::Down);
                self.new_ifaces(Arc::default(), None);
                return;
            }
        }
        self.set_state(id, ProtoState::Down);
    }

    // ---- 本地协议 ----

    /// static / direct 按现在的接口重算。
    fn refresh_local(&mut self, id: ProtoId) {
        let ifs = self.ifaces.clone();
        let up = |p: &&mut Proto| p.id == id && p.state == ProtoState::Up;
        // 每次重查:设备可能后来才出现,或者删掉重建换了编号
        let vrf = (self.proto(id).map(|p| p.conf.vrf.clone())).and_then(|v| self.vrf(&v));
        let Some(p) = self.protos.iter_mut().find(up) else {
            return;
        };
        p.vrf = vrf;
        let out = match &mut p.driver {
            Driver::Static(s) => {
                s.set_vrf(vrf, &ifs);
                let want = s.bfd_wants(&ifs);
                let old = &mut self.static_bfd;
                old.retain(|k, _| k.0 != id || want.contains(&(k.1, k.2)));
                for (remote, iface) in want {
                    old.entry((id, remote, iface)).or_insert_with(|| {
                        let mb = self.r.mailbox();
                        let q = BfdRequest {
                            remote,
                            local: None,
                            iface: Some(iface),
                            vrf: p.vrf.map(Option::unwrap_or_default),
                            opts: Default::default(),
                        };
                        self.hub
                            .request(q, Arc::new(move || mb.set_flag(F_STATIC_BFD)))
                    });
                }
                s.warn_unlisted(&p.name);
                let up = bfd_up(&self.static_bfd, id);
                s.update(&ifs, &up)
            }
            Driver::Direct(d) => {
                d.vrf = vrf;
                d.update(&ifs).into_iter().map(plain).collect()
            }
            _ => return,
        };
        self.submit(id, out);
    }

    fn submit(&mut self, id: ProtoId, out: Vec<Announce>) {
        if out.is_empty() {
            return;
        }
        self.changed += 1;
        let env = self.rib.filter_env();
        let rid = self.router_id;
        let Some(p) = self.protos.iter_mut().find(|p| p.id == id) else {
            return;
        };
        let conf = p.conf.clone();
        for a in out {
            let Change {
                net,
                private,
                attrs,
            } = a.change;
            let t = net.net_type();
            let Some(i) = conf.channels.iter().position(|c| c.net_type == t) else {
                continue;
            };
            let Some(imp) = p.chans.get_mut(i).and_then(|c| c.importer.as_mut()) else {
                continue;
            };
            let src = imp.source(private);
            let mut attrs = attrs.map(Arc::new);
            // `take` 只能在确有附加语句时做,否则更新会变成撤销
            if let Some((f, x)) = a.cmds.and_then(|f| Some((f, attrs.take()?))) {
                // 语句的返回值没有意义,改动总是保留
                let mut r = Route {
                    net,
                    src,
                    sender: imp.channel(),
                    attrs: x,
                    lastmod: BTime::now(),
                    filtered: false,
                };
                let ctx = FilterCtx {
                    proto: id,
                    router_id: rid,
                    silent: false,
                    env: &env,
                };
                let _ = rbird_filter::compile(&conf.all, f).run(&ctx, &mut r);
                attrs = Some(r.attrs);
            }
            imp.update(RouteUpdate { net, src, attrs });
        }
        for c in &mut p.chans {
            if let Some(i) = &mut c.importer {
                i.flush_wait();
            }
        }
    }

    // ---- 事件 ----

    /// 换接口快照并告诉所有人。`notices` 为空时与旧快照逐个比。
    fn new_ifaces(&mut self, s: Snapshot, notices: Option<Vec<IfaceNotice>>) {
        let ev: Vec<IfaceEvent> = match notices {
            Some(n) => n
                .into_iter()
                .map(|n| match n {
                    IfaceNotice::Update(i, _) => IfaceEvent::Update(i),
                    IfaceNotice::Gone(i) => IfaceEvent::Gone(i.index),
                })
                .collect(),
            None => {
                let gone = self
                    .ifaces
                    .iter()
                    .filter(|o| !s.iter().any(|n| n.index == o.index))
                    .map(|o| IfaceEvent::Gone(o.index));
                gone.chain(s.iter().cloned().map(IfaceEvent::Update))
                    .collect()
            }
        };
        let up = |v: &Snapshot, i| v.iter().any(|x| x.index == i && x.flags.up);
        let down = self.ifaces.iter().any(|i| i.flags.up && !up(&s, i.index));
        // 刚出现的不算:没有路由经过它
        let was = |i| self.ifaces.iter().any(|x| x.index == i && !x.flags.up);
        let back: Vec<_> = s
            .iter()
            .filter(|i| i.flags.up && was(i.index))
            .map(|i| i.index)
            .collect();
        self.ifaces = s.clone();
        if down && self.protos.iter().any(learns) {
            let _ = self.krt.send_wait(Lane::Control, KrtMsg::IfaceDown);
        }
        for e in &ev {
            self.rib.iface_event(e);
        }
        for i in back {
            let _ = self.krt.send_wait(Lane::Control, KrtMsg::IfaceBack(i));
        }
        self.bgp.broadcast(|| BgpMsg::Ifaces(s.clone()));
        self.hub.ifaces(s.clone());
        self.send_ospf(OspfMsg::Ifaces(s.clone()));
        let _ = self
            .rpki
            .send_wait(Lane::Control, RpkiMsg::Ifaces(s.clone()));
        self.send_vpn(VpnMsg::Ifaces(s.clone()));
        // `vrf` 的设备出现了,或者删掉重建换了编号:这几种协议的套接字绑在旧编号上,只能重来
        let moved = self.ids(|p| {
            matches!(
                p.driver,
                Driver::Ospf | Driver::Bfd | Driver::Rpki | Driver::Vpn
            ) && matches!(p.conf.vrf, Vrf::Iface(_))
                && p.state != ProtoState::Down
                && p.vrf != self.vrf(&p.conf.vrf)
        });
        for id in moved {
            if let Some(p) = self.proto(id) {
                log!(Info, "{}: VRF device changed, restarting", p.name);
            }
            self.restart(id, Down::CmdRestart);
        }
        // 接口网段先报,静态路由后算:BIRD 的静态路由要等事件回调才重新宣告。同优先级时
        // 谁先进表谁是最优,次序不能反
        for p in self.ids(|p| matches!(p.driver, Driver::Direct(_))) {
            self.refresh_local(p);
        }
        for p in self.ids(|p| matches!(p.driver, Driver::Static(_))) {
            self.refresh_local(p);
        }
    }

    pub fn run(&mut self) {
        let mut ev = Vec::new();
        while !self.finished {
            if let Err(e) = self.r.poll(&mut ev) {
                log!(Fatal, "poll: {e}");
                return;
            }
            for e in ev.drain(..) {
                let from = BTime::now();
                let what = match &e {
                    Event::Msg(m) => m.name(),
                    Event::Timer(_) => "timer",
                    Event::Flag(F_LABELS) => "MPLS labels",
                    Event::Flag(_) => "BFD state",
                    Event::Io { .. } => "socket",
                };
                match e {
                    Event::Msg(m) => self.msg(m),
                    Event::Timer(t) => self.timer(t),
                    Event::Io {
                        token: TOK_SIGNAL, ..
                    } => self.signal(),
                    Event::Io {
                        token,
                        readable,
                        writable,
                    } => self.client_io(token, readable, writable),
                    Event::Flag(F_LABELS) => {
                        for l in self.protos.iter().filter_map(|p| p.labels.as_ref()) {
                            l.pump();
                        }
                        // 先全收下再看:一个协议放掉的,另一个可能正缺
                        let again = |p: &Proto| p.labels.as_ref().is_some_and(|l| l.retry());
                        for id in self.ids(again) {
                            self.retry_labels(id);
                        }
                    }
                    // 静态路由的 BFD 会话变了
                    Event::Flag(_) => {
                        let changed: HashSet<ProtoId> = self
                            .static_bfd
                            .iter()
                            .filter(|(_, s)| s.take().is_some())
                            .map(|(k, _)| k.0)
                            .collect();
                        for p in changed {
                            self.refresh_local(p);
                        }
                    }
                }
                self.drain();
                self.took(from, what);
            }
            self.maybe_done();
            self.serve_clients();
        }
    }

    /// 记下主线程最久的一次停顿:这期间谁的命令都不答。
    pub fn took(&mut self, from: BTime, what: &'static str) {
        let us = BTime::now().0 - from.0;
        if us > self.stall.0 {
            self.stall = (us, what);
        }
    }

    fn signal(&mut self) {
        while let Some(s) = self.signals.read() {
            match s {
                Signal::Shutdown => self.shutdown(false),
                Signal::Dump => log!(Info, "State dump is not supported"),
                Signal::Reconfigure => {
                    if self.txn.strict {
                        log!(Warn, "Reconfiguration requested by SIGHUP refused in strict mode, use `configure plan` and `configure commit`");
                        continue;
                    }
                    log!(Info, "Reconfiguration requested by SIGHUP");
                    self.forget_old();
                    match self.read_config(None) {
                        Ok(c) => {
                            let _ = self.apply(c, Reconf::Hard, None, "SIGHUP", None);
                        }
                        Err(e) => log!(Err, "{e}"),
                    }
                }
            }
        }
    }

    /// `config_free_old`:收到重配置命令、还没读文件时就丢掉旧配置。倒计时随之取消,
    /// 哪怕接下来读到的配置是错的。上一次还没换完时旧配置仍在用,不动它。
    pub fn forget_old(&mut self) {
        // 两段式提交说好了到时会退回,读到一份坏配置不能让它失效
        if self.old.is_some() && !self.configuring && self.txn.waiting().is_none() {
            self.r.timers.cancel(T_UNDO);
            self.undo_available = false;
            self.old = None;
            // 不会再自动退回了,现在这份就是要留下的:存档也要跟着改,
            // 否则以后重启会退回旧版本,而且再也没有办法确认它
            self.txn.confirmed();
        }
    }

    /// 读配置文件并检查。`None` 用启动时的文件名。
    pub fn read_config(&self, file: Option<&str>) -> Result<Arc<Config>, String> {
        let name = file.unwrap_or(&self.args.config);
        let c = rbird_conf::parse_with(name, Some(&self.cfg)).map_err(|e| e.to_string())?;
        check_supported(&c)?;
        Ok(Arc::new(c))
    }

    fn timer(&mut self, t: TimerId) {
        match t {
            TimerId(n) if n & T_MRT != 0 => self.mrt_timer(ProtoId(n as u32)),
            T_LOAD => self.overload_step(),
            T_CONSERVE => self.conserve_step(),
            T_RECHECK => self.recheck_step(),
            T_SETTLE => self.settle_late(),
            T_QUERY => self.start_queries(),
            T_KERNEL => self.kernel_silent(),
            T_ACCEPT => self.clients.retry_accept(&self.r),
            T_WAIT => self.start_waits(),
            T_PLAN => {
                // 试算早该到期了:不让发命令的人一直等
                for id in self.planning.iter().map(|w| w.plan).collect::<Vec<_>>() {
                    self.plan_done(id, None);
                }
            }
            T_UNDO => {
                log!(Info, "Config timeout expired, starting undo");
                self.clients.undo_notice();
                self.undo();
            }
            T_LIMIT => {
                for (id, why) in self.hits.take(BTime::now()) {
                    if crate::hits::restarts(&why) {
                        self.restart(id, why);
                    } else if let Some(p) = self.proto(id) {
                        p.disabled = true;
                        p.down = Some(why);
                        self.rethink(id);
                    }
                }
                self.hits_timer();
            }
            T_GR => {
                let l = self
                    .protos
                    .iter()
                    .filter(|p| p.chans.iter().any(|c| c.gr_lock));
                let l: Vec<&str> = l.map(|p| &*p.name).collect();
                if !l.is_empty() {
                    let l = l.join(", ");
                    log!(
                        Warn,
                        "Graceful restart wait time expired, not recovered: {l}"
                    );
                }
                self.gr_done();
            }
            _ => {}
        }
    }

    /// 停了再起(`proto_cmd_restart`)。
    pub fn restart(&mut self, id: ProtoId, why: Down) {
        if let Some(p) = self.proto(id) {
            p.disabled = true;
            p.down = Some(why);
        }
        self.step(id);
        if let Some(p) = self.proto(id) {
            p.disabled = false;
        }
        self.rethink(id);
    }

    fn msg(&mut self, m: Msg) {
        match m {
            Msg::Ifaces(s, n) => {
                self.seen_ifaces = s.clone();
                if self
                    .protos
                    .iter()
                    .any(|p| matches!(p.driver, Driver::Device) && p.state == ProtoState::Up)
                {
                    self.new_ifaces(s, Some(n));
                }
            }
            Msg::Fed(c) => self.fed(c),
            Msg::Flushed(c) => {
                let _ = self.rib.close_channel(c);
                self.overload.gone(c);
                let mut owner = None;
                for p in &mut self.protos {
                    if let Some(x) = p.chan(c) {
                        // 重连后对端不再支持的地址族:通道清了,协议还在,显示 start
                        x.state = match x.state {
                            ChannelState::Start => ChannelState::Start,
                            _ => ChannelState::Down,
                        };
                        x.open = false;
                        owner = Some(p.id);
                    }
                }
                if let Some(id) = owner {
                    // 协议已经 down 的,等都清完了一起写
                    if self.proto(id).is_some_and(|p| p.state != ProtoState::Down) {
                        self.log_chans(id);
                    }
                    self.rethink(id);
                }
            }
            Msg::KrtStopped(id) => {
                let mut free = None;
                if let Some(p) = self.proto(id) {
                    p.waiting = false;
                    if let Driver::Kernel(s) = &mut p.driver {
                        free = s.take();
                    }
                    let learn = learns(p);
                    let ids: Vec<_> = p.chans.iter().map(|c| c.id).collect();
                    if !learn {
                        for c in ids {
                            let _ = self.rib.close_channel(c);
                        }
                    }
                    // 学来的路由要等路由表报告清完
                    self.igp_flushing(id);
                }
                if let Some(s) = free.and_then(|h| self.slots.get_mut(h.slot as usize)) {
                    *s = false;
                }
                self.sync.retain(|_, v| v.0 != id);
                self.rethink(id);
            }
            Msg::LimitHit(c, dir, l) => self.limit_hit(c, dir, l),
            Msg::RoaChanged(t) => self.roa_changed(t),
            Msg::GrSettled => self.gr_settled(),
            Msg::RoaLoaded(p) => self.roa_loaded(p),
            Msg::RoaSettled(t) => self.roa_settled(t),
            Msg::Rechecked(c) => self.rechecked(c),
            Msg::Settled(n) => {
                self.settled = self.settled.max(n);
                let n = self.settled;
                self.release_held(|h| h.change <= n);
                if let Some(x) = self.waiter.done() {
                    self.wait_for(x);
                }
            }
            Msg::Mark(_) => {}
            Msg::Rows {
                client,
                query,
                lines,
                last,
            } => self.rows(client, query, lines, last),
            Msg::QueryEnded(s) => self.query_ended(s),
            Msg::KernelWaited(id, r) => self.kernel_waited(id, r),
            Msg::KernelProgress(n, v) => self.kernel_progress(n, v),
            Msg::Dumped(w, e) => self.mrt_done(w, e),
            Msg::Trial(plan, r) => self.plan_done(plan, Some(r)),
            Msg::Pressure(r) => {
                let level = r.mem.0.max(r.cpu.0);
                let s = &r.sample;
                log!(
                    Warn,
                    "Load level {}: memory {} ({}), {}; cpu {} ({}), queue delay {} ms",
                    level.as_str(),
                    r.mem.0.as_str(),
                    r.mem.1.as_str(),
                    crate::overload::usage(s),
                    r.cpu.0.as_str(),
                    r.cpu.1.as_str(),
                    s.queue_delay / 1000
                );
                self.report = Some(r);
                self.overload_step();
            }
            Msg::Trace {
                channel,
                export,
                text,
                net,
                src,
                dest,
            } => {
                if let Some((p, c)) = self.find_channel(channel) {
                    let dir = if export { "<" } else { ">" };
                    log!(
                        Trace,
                        "{}.{c} {dir} {text} {net} {}L {}G {dest}",
                        p.name,
                        src.private,
                        src.global
                    );
                }
            }
            Msg::Echo(class, text) => self.clients.echo(class, &text),
            Msg::Igp(id, n) => self.igp_notice(id, n),
            Msg::Bgp(id, n) => self.bgp_notice(id, n),
        }
    }

    fn bgp_notice(&mut self, id: ProtoId, n: BgpNotice) {
        match n {
            BgpNotice::State(s) => {
                // 叫它停之前发出的,过时了
                let stopping = self.proto(id).is_some_and(|p| p.state == ProtoState::Stop);
                if stopping && matches!(s, ProtoState::Start | ProtoState::Up) {
                    return;
                }
                if s == ProtoState::Start {
                    // 对端平滑重启:路由留着,通道退回 start(`proto_pause_channels`)
                    for c in self.proto(id).iter_mut().flat_map(|p| &mut p.chans) {
                        if c.state == ChannelState::Up {
                            c.state = ChannelState::Start;
                        }
                    }
                }
                if s == ProtoState::Up {
                    // `mpls` 通道跟着协议走,不跟着哪个地址族
                    for c in self.proto(id).iter_mut().flat_map(|p| &mut p.chans) {
                        if c.importer.is_some() {
                            c.state = ChannelState::Up;
                        }
                    }
                }
                if s == ProtoState::Down {
                    self.close_mpls(id);
                    for next in self.locks.release(id) {
                        self.bgp.send(next, BgpMsg::Acquired(next));
                    }
                    if let Some(p) = self.proto(id) {
                        p.waiting = false;
                        // 出过错又没被停用的会话会自己再起来
                        for c in &mut p.chans {
                            c.gr_lock = false;
                            c.early = [false; 3];
                            c.state = match c.open {
                                true => ChannelState::Flushing,
                                false => ChannelState::Down,
                            };
                        }
                    }
                    self.gr_check();
                }
                self.set_state(id, s);
            }
            BgpNotice::Channels(up) => {
                let mut opened = Vec::new();
                if let Some(p) = self.proto(id) {
                    let real = crate::bgpconf::sessions(&p.conf);
                    for (i, o) in real.into_iter().zip(up).filter(|x| x.1.active) {
                        let Some(c) = p.chans.get_mut(i) else {
                            continue;
                        };
                        c.state = ChannelState::Up;
                        c.feeding = true;
                        c.open = true;
                        c.reloadable = o.reloadable;
                        // 会话重新建立,对端会从头发一遍
                        c.rate_only = false;
                        // 上次的清掉;这次的可能比"通道开了"先到
                        c.hit = std::mem::take(&mut c.early);
                        opened.push((c.id, o.limited));
                    }
                }
                self.warn_roa(id, |c| opened.iter().any(|o| o.0 == c));
                for (c, limited) in opened {
                    self.overload.gone(c);
                    if limited {
                        self.overload.opened_closed(c);
                        self.after(T_LOAD, 1_000_000);
                    }
                }
            }
            BgpNotice::Recovered(i) => {
                if let Some(c) = self.session_chan(id, i).map(|c| c.id) {
                    self.overload.recovered(BTime::now(), c);
                    self.after(T_LOAD, 1_000_000);
                }
            }
            BgpNotice::Resent(i, r) => {
                if let Some(c) = self.session_chan(id, i).map(|c| c.id) {
                    self.resent(c, r);
                }
            }
            BgpNotice::ShedRefused(i) => {
                if let Some(c) = self.session_chan(id, i) {
                    c.rate_only = true;
                    let c = c.id;
                    self.overload.gone(c);
                }
            }
            BgpNotice::Disabled => {
                if let Some(p) = self.proto(id) {
                    p.disabled = true;
                }
            }
            BgpNotice::Listen(l) => match self.listeners.add(&self.r, id, &l, &self.ifaces) {
                Ok(early) => self.offer(early),
                Err((auth, e)) => {
                    let what = match (auth, e.raw_os_error()) {
                        (true, _) => "TCP_MD5SIG",
                        (_, Some(19)) => "SO_BINDTODEVICE",
                        _ => "bind",
                    };
                    let name = self.proto(id).map_or("?".into(), |p| p.name.clone());
                    let e = rbird_sys::process::strerror(&e);
                    log!(Err, "{name}: Socket error: {what}: {e}");
                    self.bgp.send(id, BgpMsg::ListenFailed(id, auth));
                }
            },
            BgpNotice::Unlisten(l) => self.listeners.remove(id, &l),
            BgpNotice::Unclaimed(i) => {
                log!(
                    Warn,
                    "BGP: Unexpected connect from unknown address {} (port {})",
                    i.remote,
                    i.remote_port
                );
            }
            BgpNotice::Spawn(a) => self.spawn_child(id, a),
            BgpNotice::GrUnlock(c) => {
                if let Some(x) = self.session_chan(id, c) {
                    x.gr_lock = false;
                }
                self.gr_check();
            }
        }
    }

    /// 哪个协议的哪个通道。按 `chans` 找而不是按配置里写的找:pipe 有两头,配置里只写着一头,
    /// 查不到的话,另一头到了上限没人停协议,跟踪也没有。
    pub fn find_channel(&self, c: ChannelId) -> Option<(&Proto, &'static str)> {
        self.protos.iter().find_map(|p| {
            let i = p.chans.iter().position(|x| x.id == c)?;
            Some((p, chan_logs(&p.conf).get(i)?.name))
        })
    }

    fn limit_hit(&mut self, c: ChannelId, dir: LimitDir, l: Limit) {
        let Some((p, _)) = self.find_channel(c) else {
            return;
        };
        let (id, state) = (p.id, p.state);
        let act = l.action.as_str();
        log!(
            Warn,
            "Protocol {} hits route {} limit ({}), action: {act}",
            p.name,
            dir.as_str(),
            l.max
        );
        let restart = l.action == LimitAction::Restart;
        if let Some(x) = self.proto(id).and_then(|p| p.chan(c)) {
            let i = match dir {
                LimitDir::Receive => 0,
                LimitDir::Import => 1,
                LimitDir::Export => 2,
            };
            x.hit[i] = true;
            x.early[i] |= x.state != ChannelState::Up;
        }
        if !(restart || l.action == LimitAction::Disable) {
            return;
        }
        let why = match dir {
            LimitDir::Receive => Down::RxLimit { restart },
            LimitDir::Import => Down::InLimit { restart },
            LimitDir::Export => Down::OutLimit { restart },
        };
        if let Some(why) = self.hits.hit(BTime::now(), id, state, why) {
            self.limit_off(id, why);
        }
        self.hits_timer();
    }

    /// 灌超了又自己断开的:停用,不让它自动重连再灌一遍。
    fn limit_off(&mut self, id: ProtoId, why: Down) {
        let Some(p) = self.proto(id).filter(|p| !p.disabled) else {
            return;
        };
        p.disabled = true;
        p.down = Some(why);
        let name = p.name.clone();
        log!(
            Warn,
            "{name}: Disabled because of a route limit, although the session has already ended"
        );
        self.rethink(id);
    }

    fn hits_timer(&mut self) {
        if let Some(t) = self.hits.next() {
            self.r.timers.set(T_LIMIT, t);
        }
    }

    /// 过滤器用到 ROA 表、要求自动重载,而通道做不到时提醒一句(`channel_roa_subscribe_filter`)。
    fn warn_roa(&self, id: ProtoId, which: impl Fn(ChannelId) -> bool) {
        let Some(p) = self.protos.iter().find(|p| p.id == id) else {
            return;
        };
        let is_bgp = matches!(p.driver, Driver::Bgp);
        for c in p
            .conf
            .channels
            .iter()
            .filter(|c| c.rpki_reload && which(c.id))
        {
            let b = c.bgp.as_deref();
            let can_in = match is_bgp {
                true => b.is_some_and(|b| b.import_table),
                false => p.chans.iter().any(|x| x.id == c.id && x.reloadable),
            };
            let can_out = !is_bgp || b.is_some_and(|b| b.export_table);
            for (can, f, dir) in [
                (can_in, c.in_filter, "import"),
                (can_out, c.out_filter, "export"),
            ] {
                if !can && !filter(&p.conf.all, f).roa_tables().is_empty() {
                    log!(
                        Warn,
                        "{}.{}: Automatic RPKI reload not active for {dir}",
                        p.name,
                        c.name
                    );
                }
            }
        }
    }

    /// ROA 表变了:用到它的通道重新来一遍。
    fn roa_changed(&mut self, t: TableId) {
        // 还没听说起来的也要:会话可能已经建立、按旧的 ROA 判过一批了,漏掉就再也不会重判。真没
        // 建立的,那边会忽略
        for id in self.ids(|p| matches!(p.state, ProtoState::Start | ProtoState::Up)) {
            let Some(p) = self.proto(id) else { continue };
            let conf = p.conf.clone();
            let is_bgp = matches!(p.driver, Driver::Bgp);
            let uses = |f| filter(&conf.all, f).roa_tables().contains(&t);
            let what: Vec<_> = conf
                .channels
                .iter()
                .map(|c| {
                    // BGP 没有 import / export table 时,BIRD 不自动重载
                    let on = |t: fn(&rbird_conf::BgpChannelConfig) -> bool| {
                        c.rpki_reload && (!is_bgp || c.bgp.as_deref().is_some_and(t))
                    };
                    (
                        on(|b| b.import_table) && uses(c.in_filter),
                        on(|b| b.export_table) && uses(c.out_filter),
                    )
                })
                .collect();
            self.reload(id, &what);
        }
    }

    // ---- 平滑重启恢复 ----

    fn gr_locks(&self) -> usize {
        self.protos
            .iter()
            .flat_map(|p| &p.chans)
            .filter(|c| c.gr_lock)
            .count()
    }
    /// 平滑重启恢复还没结束。
    pub(crate) fn gr_recovering(&self) -> bool {
        self.gr.active
    }
    /// 没有要等的了,恢复提前结束。先等首次 ROA 收齐后的重判(最多等 10 秒,见 `hold_recovery()`),再等已经送进
    /// 路由表的都处理完、下一跳也重算完:内核协议放开时照当时的表整张下发,早了会把旧路由先写成别的下一跳再改回来。
    /// 次序不能反:重判要撤的那些,也得处理完才放开。
    pub fn gr_check(&mut self) {
        if !self.gr.active || self.gr.settling || self.gr_locks() > 0 {
            return;
        }
        if self.hold_recovery() {
            return;
        }
        let (fence, mb) = (self.rib.fence(), self.r.mailbox());
        let r = std::thread::Builder::new()
            .name("gr-settle".into())
            .spawn(move || {
                while !fence.wait(std::time::Duration::from_secs(10)) {}
                let _ = mb.send_wait(Lane::Control, Msg::GrSettled);
            });
        match r {
            Ok(_) => self.gr.settling = true,
            Err(_) => self.gr_settled(),
        }
    }
    /// 等的时候可能已经到时限放开了,也可能又有了要等的(那就等它解开时重来)。
    fn gr_settled(&mut self) {
        self.gr.settling = false;
        if self.gr.active && self.gr_locks() == 0 {
            self.r.timers.cancel(T_GR);
            self.gr_done();
        }
    }
    fn gr_done(&mut self) {
        log!(Info, "Graceful restart done");
        self.gr.active = false;
        for c in self.protos.iter_mut().flat_map(|p| &mut p.chans) {
            c.gr_lock = false;
        }
        self.bgp.broadcast(|| BgpMsg::GrDone);
        self.send_ospf(OspfMsg::GrDone);
        let _ = self.krt.send_wait(Lane::Control, KrtMsg::GrDone);
    }
    /// `show status` 里的几行。
    pub fn gr_status(&self) -> Option<(usize, i64, u32)> {
        let left = self
            .r
            .timers
            .deadline(T_GR)
            .map_or(0, |t| t.0 - BTime::now().0);
        self.gr
            .active
            .then(|| (self.gr_locks(), left, self.gr.wait))
    }
}

/// 因为通道而要重启时,照官方说明是哪个通道(`proto_configure_channel`)。
fn explain_restart(p: &Proto, new: &Conf, soft: bool) {
    let old = &p.conf;
    let other = std::mem::discriminant(&old.kind) != std::mem::discriminant(&new.kind)
        || old.vrf != new.vrf
        || (old.router_id.or(old.all.router_id)) != (new.router_id.or(new.all.router_id));
    // 官方在比较通道之前就返回了
    if other || matches!(new.kind, ProtoKind::Pipe(_)) {
        return;
    }
    let is_bgp = matches!(p.driver, Driver::Bgp);
    let state = |id| p.chans.iter().find(|x| x.id == id);
    for c in &new.channels {
        let Some(o) = old.channels.iter().find(|o| o.name == c.name) else {
            log!(Info, "Cannot add channel {}.{}", p.name, c.name);
            continue;
        };
        let d = rbird_conf::diff::channel_diff(&old.all, o, &new.all, c);
        let x = state(o.id).filter(|x| x.state == ChannelState::Up);
        if d.restart || !soft && d.reload_in && x.is_some_and(|x| !x.reloadable) {
            log!(Info, "Cannot reconfigure channel {}.{}", p.name, c.name);
            if !is_bgp {
                return;
            }
        } else if !soft && x.is_some() && (d.reload_in || d.reload_out) {
            log!(Info, "Reloading channel {}.{}", p.name, c.name);
        }
    }
    for o in &old.channels {
        let gone = !new.channels.iter().any(|c| c.name == o.name);
        if gone && state(o.id).is_some_and(|x| x.state != ChannelState::Down) {
            log!(Info, "Cannot remove channel {}.{}", p.name, o.name);
        }
    }
}

/// 静态路由的 BFD 会话是不是通的。
fn bfd_up(
    m: &HashMap<(ProtoId, IpAddr, IfIndex), BfdSub>,
    id: ProtoId,
) -> impl Fn(IpAddr, IfIndex) -> Option<bool> + '_ {
    move |ip, i| {
        m.get(&(id, ip, i))
            .map(|s| s.state() == rbird_bfd::State::Up)
    }
}

/// 会话里的第几个通道;`mpls` 通道不归会话,没有。
pub(crate) fn session_index(p: &Proto, c: ChannelId) -> Option<usize> {
    let i = p.chans.iter().position(|x| x.id == c)?;
    let all = crate::bgpconf::sessions(&p.conf);
    all.iter().position(|k| *k == i)
}

/// 内存危急时可以限制的:开着的、没拒绝过的 eBGP 会话通道。
fn sheddable(p: &Proto, c: ChannelId) -> bool {
    let ProtoKind::Bgp(b) = &p.conf.kind else {
        return false;
    };
    let on = |x: &Chan| x.id == c && x.state == ChannelState::Up && !x.rate_only;
    b.local_as != b.remote_as && p.chans.iter().any(on) && session_index(p, c).is_some()
}

/// 有没有开着的通道入方向要重来、却又重来不了(`channel_reconfigure` 返回 0 的那种情形)。
pub fn needs_restart(chans: &[Chan], imports: &[bool]) -> bool {
    chans
        .iter()
        .zip(imports)
        .any(|(c, i)| *i && c.state == ChannelState::Up && !c.reloadable)
}

fn bfd_options(b: &rbird_conf::BgpConfig) -> rbird_bfd::RequestOptions {
    b.bfd
        .as_ref()
        .map(rbird_bfd::from_conf::request_options)
        .unwrap_or_default()
}

/// 放标签路由的 `mpls` 通道(`p->mpls_channel`)。协议只有这一个通道时它是主通道,放的是协议自己的
/// 路由,不分配标签。
fn mpls_channel(c: &Conf) -> Option<(&rbird_conf::ChannelConfig, &rbird_conf::MplsChannelConfig)> {
    let main = c.net_type == Some(NetType::Mpls);
    let mut v = c.channels.iter().filter(|_| !main);
    v.find_map(|c| Some((c, c.mpls.as_ref()?)))
}

/// 静态路由没写标签时用的策略(`static_announce_rte` 里的 `mc->label_policy`)。
fn label_policy(c: &Conf) -> Option<u32> {
    Some(mpls_channel(c)?.1.policy as u32)
}

fn plain(change: Change) -> Announce {
    Announce { cmds: None, change }
}

fn direct_prefs(c: &Conf) -> (u16, u16) {
    let of = |t| {
        c.channels
            .iter()
            .find(|c| c.net_type == t)
            .map_or(240, |c| c.preference)
    };
    (of(NetType::Ip4), of(NetType::Ip6))
}

/// pipe 的配置只有一个通道,路由表里却是两边各一个;另一边的编号放在高位,不会和配置分配的相撞。
fn peer_channel(c: ChannelId) -> ChannelId {
    ChannelId(c.0 | PEER_BIT)
}
const PEER_BIT: u32 = 1 << 14;

fn chan_ids(c: &Conf) -> Box<dyn Iterator<Item = ChannelId> + '_> {
    let own = c.channels.iter().map(|c| c.id);
    match c.kind {
        ProtoKind::Pipe(_) => Box::new(own.take(1).flat_map(|i| [i, peer_channel(i)])),
        _ => Box::new(own),
    }
}

/// 各通道写日志用的名字、所挂的表,以及开没开 `debug { states }`。次序与 [`chan_ids`] 相同。
struct ChanLog {
    name: &'static str,
    table: TableId,
    on: bool,
}

fn chan_logs(c: &Conf) -> Vec<ChanLog> {
    let one = |name, table, debug| ChanLog {
        name,
        table,
        on: debug & rbird_conf::debug::STATES != 0,
    };
    match (&c.kind, c.channels.first()) {
        (ProtoKind::Pipe(k), Some(h)) => {
            vec![one("pri", h.table, h.debug), one("sec", k.peer, h.debug)]
        }
        _ => {
            let v = c.channels.iter();
            v.map(|h| one(h.name, h.table, h.debug)).collect()
        }
    }
}

fn pipe_config(c: &Conf, k: &rbird_conf::PipeConfig, rid: RouterId) -> rbird_rib::PipeConfig {
    let ch = &c.channels[0];
    rbird_rib::PipeConfig {
        proto: c.id,
        router_id: c.router_id.unwrap_or(rid),
        primary: ch.id,
        primary_table: ch.table,
        peer: peer_channel(ch.id),
        peer_table: k.peer,
        import: filter(&c.all, ch.in_filter),
        export: filter(&c.all, ch.out_filter),
        import_limit: rib_limit(&ch.in_limit),
        export_limit: rib_limit(&ch.out_limit),
        trace_routes: (ch.debug | c.debug) & rbird_conf::debug::ROUTES != 0,
        trace_filters: (ch.debug | c.debug) & rbird_conf::debug::FILTERS != 0,
    }
}

fn device_msg(d: &rbird_conf::DeviceConfig) -> IfMsg {
    let ifs = d.ifaces.clone();
    IfMsg::Device {
        scan_time: d.scan_time,
        preferred: Box::new(move |name| {
            ifs.iter()
                .find(|i| rbird_conf::iface::iface_match(&i.patterns, name, None))
                .map_or(Preferred::default(), |i| Preferred {
                    v4: i.preferred_v4,
                    v6: i.preferred_v6,
                    ll: i.preferred_ll,
                })
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_import_change_restarts_only_when_it_cannot_be_reloaded() {
        let ch = |state, reloadable| Chan {
            id: ChannelId(1),
            state,
            importer: None,
            gr_lock: false,
            feeding: false,
            logged: "DOWN",
            open: false,
            reloadable,
            rate_only: false,
            hit: [false; 3],
            early: [false; 3],
        };
        let up = ChannelState::Up;
        assert!(needs_restart(
            &[ch(up, true), ch(up, false)],
            &[false, true]
        ));
        assert!(!needs_restart(
            &[ch(up, true), ch(up, false)],
            &[true, false]
        ));
        // 没开着的通道没有路由,不必重启
        assert!(!needs_restart(&[ch(ChannelState::Down, false)], &[true]));
    }
}
