//! 对外的配置、回调和统计类型。

use rbird_core::mpls::Labels;
use rbird_core::*;
use std::sync::atomic::{AtomicU32, AtomicU8, Ordering::Relaxed};
use std::sync::Arc;

/// 路由表参数。
#[derive(Clone, Debug)]
pub struct TableConfig {
    pub name: Arc<str>,
    pub net_type: NetType,
    /// 同一前缀的路由全部按优劣排好(配置里的 `sorted`)。`ExportMode::Accepted` 要求它。
    pub sorted: bool,
    /// 配置里的 `trie`(BIRD 默认关)。这里不建前缀树,只影响 `show route in` 的输出次序。
    pub trie: bool,
    /// ROA 表变化后,安静多久才通知(`min settle time`),以及最多拖多久(`max settle time`)。
    pub min_settle: BTime,
    pub max_settle: BTime,
}

impl TableConfig {
    pub fn new(name: &str, net_type: NetType) -> Self {
        Self {
            name: name.into(),
            net_type,
            sorted: false,
            trie: false,
            min_settle: BTime::from_secs(1),
            max_settle: BTime::from_secs(20),
        }
    }
}

/// 通道上挂的过滤器。
#[derive(Clone)]
pub enum FilterSpec {
    Accept,
    Reject,
    Filter(Arc<dyn RouteFilter>),
}

impl FilterSpec {
    pub fn name(&self) -> &str {
        match self {
            Self::Accept => "ACCEPT",
            Self::Reject => "REJECT",
            Self::Filter(f) => f.name(),
        }
    }
    /// 见 [`RouteFilter::clues`]。
    pub fn clues(&self, v6: bool) -> Option<Vec<Clue>> {
        match self {
            Self::Accept => None,
            Self::Reject => Some(Vec::new()),
            Self::Filter(f) => f.clues(v6),
        }
    }
    /// 见 [`RouteFilter::rejects_source`]。
    pub fn rejects_source(&self, s: RtsSource) -> bool {
        match self {
            Self::Accept => false,
            Self::Reject => true,
            Self::Filter(f) => f.rejects_source(s),
        }
    }
    pub fn same(&self, o: &Self) -> bool {
        match (self, o) {
            (Self::Accept, Self::Accept) | (Self::Reject, Self::Reject) => true,
            (Self::Filter(a), Self::Filter(b)) => Arc::ptr_eq(a, b) || a.same(&**b),
            _ => false,
        }
    }
    pub fn roa_tables(&self) -> &[TableId] {
        match self {
            Self::Filter(f) => f.roa_tables(),
            _ => &[],
        }
    }
}
impl std::fmt::Debug for FilterSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// 协议在出方向过滤器之前的检查(BIRD 的 `preexport` 钩子,RIC_*)。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PreExport {
    /// 直接接受,不过过滤器。
    Accept,
    /// 交给过滤器。
    Process,
    /// 协议拒绝,计入 rejected。
    Reject,
    /// 同上,但不写跟踪日志。
    Drop,
}

/// 通道所属协议的出方向规则。`show route export` 也会在别的线程里调它。
pub trait ExportPolicy: Send + Sync {
    fn preexport(&self, _route: &Route) -> PreExport {
        PreExport::Process
    }
    /// 只凭来历就能断定 [`preexport`](Self::preexport) 必定返回 `Reject` 的:本协议自己送来的、
    /// iBGP 不转给 iBGP 的。为真时路由表线程就地计数,不拼属性、不往外送;原来宣告过的照样撤销。
    ///
    /// 答案只能由参数和这份配置决定,而且宁可答假:答假只是慢一点,答错会少宣告路由。
    fn never(&self, _src: ProtoId, _peer: Option<&PeerRef>) -> bool {
        false
    }
    /// 真:`never` 为假的,[`preexport`](Self::preexport) 必定返回 `Process`,也就是只看来历。
    /// 这样的通道,过滤器凭来源就必拒的路由也由路由表线程就地计数,不把协议线程叫醒。
    fn origin_only(&self) -> bool {
        false
    }
    /// `never` 已经答过假的:[`preexport`](Self::preexport) 会不会返回 `Process`,也就是要不要过
    /// 过滤器。路由表线程用它给就地挡下的路由分清是协议拒绝还是过滤器拒绝,拿不准就答假。
    fn passes(&self, _src: ProtoId, _attrs: &RouteAttrs) -> bool {
        self.origin_only()
    }
    /// 真:保守模式不收小它的批量,只有真的有压力才收。写内核的用:路由晚到内核,断的时间就更长。
    fn prompt(&self) -> bool {
        false
    }
}

/// 没有特别规则的协议用它。
#[derive(Debug)]
pub struct NoPolicy;
impl ExportPolicy for NoPolicy {
    fn origin_only(&self) -> bool {
        true
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LimitAction {
    Warn,
    Block,
    Restart,
    Disable,
}

impl LimitAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Warn => "warn",
            Self::Block => "block",
            Self::Restart => "restart",
            Self::Disable => "disable",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limit {
    pub max: u32,
    pub action: LimitAction,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LimitDir {
    Receive,
    Import,
    Export,
}

impl LimitDir {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Receive => "receive",
            Self::Import => "import",
            Self::Export => "export",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Limits {
    pub receive: Option<Limit>,
    pub import: Option<Limit>,
    pub export: Option<Limit>,
}

/// 一个通道(协议 × 表)的参数。
#[derive(Clone)]
pub struct ChannelConfig {
    pub id: ChannelId,
    pub proto: ProtoId,
    /// 通道名(`ipv4`),日志用。
    pub name: Arc<str>,
    pub table: TableId,
    pub router_id: RouterId,
    pub mode: ExportMode,
    pub in_filter: FilterSpec,
    pub out_filter: FilterSpec,
    pub limits: Limits,
    /// `import keep filtered`。
    pub keep_filtered: bool,
    /// `import table`:另存一份过滤前的路由,换过滤器时不用请对端重发。
    pub import_table: bool,
    /// 首次 ROA 收齐后重判一次(见 `recheck.rs`)。开了 `import_table` 的不看它。
    pub recheck: bool,
    /// `export table`:存一份过滤后宣告出去的路由;算出来和上次一样就不再发。
    pub export_table: bool,
    pub policy: Arc<dyn ExportPolicy>,
    /// 协议有 `mpls` 通道时才有:收下的路由要分标签,没了要还。通道开着时不能换。
    pub labels: Option<Arc<dyn Labels>>,
    /// `debug { routes, filters }`:逐条调 [`RibHooks::trace`]。
    pub trace_routes: bool,
    pub trace_filters: bool,
}

impl ChannelConfig {
    pub fn new(id: ChannelId, proto: ProtoId, name: &str, table: TableId) -> Self {
        Self {
            id,
            proto,
            name: name.into(),
            table,
            router_id: RouterId(0),
            mode: ExportMode::Optimal,
            in_filter: FilterSpec::Accept,
            out_filter: FilterSpec::Reject,
            limits: Limits::default(),
            keep_filtered: false,
            import_table: false,
            recheck: false,
            export_table: false,
            policy: Arc::new(NoPolicy),
            labels: None,
            trace_routes: false,
            trace_filters: false,
        }
    }
}

/// pipe:两张表之间直接转手。两个通道编号由调用方分配。
#[derive(Clone)]
pub struct PipeConfig {
    pub proto: ProtoId,
    pub router_id: RouterId,
    /// 主表一侧(`table`)。
    pub primary: ChannelId,
    pub primary_table: TableId,
    /// 对端表一侧(`peer table`)。
    pub peer: ChannelId,
    pub peer_table: TableId,
    /// 对端表 → 主表(配置里的 `import`)。
    pub import: FilterSpec,
    /// 主表 → 对端表(配置里的 `export`)。
    pub export: FilterSpec,
    pub import_limit: Option<Limit>,
    pub export_limit: Option<Limit>,
    pub trace_routes: bool,
    pub trace_filters: bool,
}

/// 路由表通知外面的事。从分片线程或协议线程里调,**不得阻塞**。
pub trait RibHooks: Send + Sync {
    /// 要写进日志的警告(BIRD 的 `L_WARN` / `L_ERR` 文本)。
    fn warn(&self, msg: &str);
    /// 路由条数到了上限。`Restart` / `Disable` 由外面去停协议;之前的新路由已经挡住。
    /// 日志文本是 `Protocol %s hits route %s limit (%d), action: %s`。
    fn limit_hit(&self, channel: ChannelId, dir: LimitDir, limit: Limit);
    /// `ChannelOp::Flush` 在所有分片都做完了。
    fn flushed(&self, channel: ChannelId);
    /// pipe 从这一侧的表往对端表灌的一遍,在所有分片都做完了:开 pipe 时的首灌、换过滤器和
    /// `reload` 引起的重灌都报,表空也报。灌到一半又重灌的,只在最后一遍做完时报;停了就不报。
    fn pipe_fed(&self, _from: ChannelId) {}
    /// ROA 表有变化并且已经安静下来(`rpki reload`)。
    fn roa_changed(&self, table: TableId);
    /// 首次 ROA 收齐后的重判在所有分片都做完、留的都释放了,见 `Rib::recheck_report`。
    fn rechecked(&self, _channel: ChannelId) {}
    /// `debug routes / filters` 的逐条跟踪。
    fn trace(&self, _t: &Trace<'_>) {}
}

/// 一行路由跟踪。官方的写法是 `%s.%s %c %s %N %luL %uG %s`:协议、通道、`>` 导入或 `<` 导出、
/// `text`、前缀、`src.private`、`src.global`、`dest`。
#[derive(Clone, Copy, Debug)]
pub struct Trace<'a> {
    pub channel: ChannelId,
    pub export: bool,
    /// 如 `added [best]`、`filtered out`。
    pub text: &'a str,
    pub net: &'a Net,
    pub src: RouteSrc,
    /// 目的类型(`unicast`、`unreachable` ……)。
    pub dest: &'static str,
}

macro_rules! stats {
    ($($(#[$m:meta])* $f:ident),* $(,)?) => {
        /// 通道统计,含义与 BIRD 的 `struct proto_stats` 逐项相同。
        #[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
        pub struct ChannelStats { $($(#[$m])* pub $f: u32,)* }

        /// 一个写者各写各的,读的人相加;没有共享计数器的争抢。
        #[derive(Debug, Default)]
        #[repr(align(128))]
        pub(crate) struct StatCell { $(pub $f: AtomicU32,)* }

        impl StatCell {
            pub fn add_to(&self, s: &mut ChannelStats) {
                $(s.$f = s.$f.wrapping_add(self.$f.load(Relaxed));)*
            }
            pub fn reset(&self) { $(self.$f.store(0, Relaxed);)* }
        }
    };
}
stats! {
    imp_routes,
    filt_routes,
    pref_routes,
    imp_updates_received,
    imp_updates_invalid,
    imp_updates_filtered,
    imp_updates_ignored,
    imp_updates_accepted,
    imp_withdraws_received,
    imp_withdraws_invalid,
    imp_withdraws_ignored,
    imp_withdraws_accepted,
    exp_routes,
    exp_updates_received,
    exp_updates_rejected,
    exp_updates_filtered,
    exp_updates_accepted,
    exp_withdraws_received,
    exp_withdraws_accepted,
    /// `import table` 里的条数(BIRD 没有这一项;接收上限数的就是它)。
    raw_routes,
    /// 因内存压力拒收或丢掉过多少次(BIRD 没有这一项)。只增不减。
    shed_routes,
    /// 其中现在还缺着的条数:对端宣告着、表里却没有。补齐、对端撤销、会话断开都会减下来。
    missing_routes,
    /// 不是 0:缺得太多没有逐条记,`missing_routes` 是"至少这么多",这里是另外大约还有多少
    /// (后来撤销的不减)。对端完整重发一遍才会清掉。
    missing_partial,
    /// 不是 0:缺得太多没有逐条记,对端已经重发过,但没有标明到哪里为止,不能肯定补齐了。
    /// 会话重建,或者有一遍标明了起止的重发才会清掉。
    missing_unsure,
}

/// 只有一个写者的计数:读改写不用原子指令。
#[inline]
pub(crate) fn inc(c: &AtomicU32) {
    c.store(c.load(Relaxed).wrapping_add(1), Relaxed);
}
#[inline]
pub(crate) fn dec(c: &AtomicU32) {
    c.store(c.load(Relaxed).wrapping_sub(1), Relaxed);
}

/// 内存紧张时,对一个通道收路由的限制。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum Intake {
    #[default]
    Open = 0,
    /// 不收新路由;已有路由的更新和撤销照常。
    KnownOnly = 1,
}

/// 可以在线程间共享的 [`Intake`]。
#[derive(Debug, Default)]
pub(crate) struct IntakeCell(AtomicU8);
impl IntakeCell {
    pub fn get(&self) -> Intake {
        match self.0.load(Relaxed) {
            0 => Intake::Open,
            _ => Intake::KnownOnly,
        }
    }
    pub fn set(&self, v: Intake) {
        self.0.store(v as u8, Relaxed)
    }
}

/// 可调参数。默认值适合生产;测试里调小以便触发边界。
#[derive(Clone, Copy, Debug)]
pub struct Tuning {
    /// 每个分片收件队列最多排多少条路由更新;满了不再收,由导入句柄告诉会话先别读。
    pub inbox_limit: usize,
    /// 各分片收件队列里的更新连同属性合计最多占多少字节,按分片数平分;满了同上。
    ///
    /// 64 MB 的由来:平常一条连属性五六百字节,上面那个条数占满也就二十来兆,三个分片以内碰不到这里
    /// (分片再多就是字节先到:十六个时每片 4 MB,约七千条,照样够周转)。一份属性
    /// 能有 4 KB(开了扩展报文是 64 KB),只限条数的话最多能攒 128 MB(2 GB)。分片正在处理的另有
    /// 最多八分之一,所以最坏约 72 MB,不随分片数、会话数变:2 GB 内存的机器上占不到 4%。
    pub inbox_bytes: usize,
    /// 导入句柄攒多少条发一批。
    pub import_batch: usize,
    /// 每个导出通道每个分片,已发出还没取走的批数上限;满了就留在待发集合里合并。
    pub export_window: u32,
    /// 一批导出事件的条数。
    pub export_batch: usize,
    /// 后台工作(完整下发、清理、重算)每次做多少个前缀,之后先看有没有新消息。
    pub quantum: usize,
    /// 零散更新不超过这么多条、分片又闲着时,由投递的线程当场处理(见 [`Owed`](crate::Owed));
    /// 0 表示一律交给分片线程。
    pub direct: usize,
    /// 因内存压力没进表的路由,每个通道每个分片最多逐条记多少;再多只记"至少这么多、明细不全"。
    pub max_missing: usize,
    /// 等首次 ROA 收齐期间,全部通道一共最多留多少字节的过滤前路由;0 是不留。
    pub max_recheck: usize,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            inbox_limit: 32 * 1024,
            inbox_bytes: 64 << 20,
            import_batch: 128,
            export_window: 8,
            export_batch: 128,
            quantum: 512,
            direct: 64,
            // 散列表正好 4096 格
            max_missing: 3584,
            max_recheck: 256 << 20,
        }
    }
}
