//! 解析并做完语义检查之后的配置。字段名和默认值以 BIRD 2.17.5 的各个 `struct *_config` 为准。
//!
//! 约定:
//! - 模板已经展开,这里只有真正的协议。
//! - `*Id` 是编号:协议、通道、表跨配置按名字沿用(见 [`crate::parse_with`]);过滤器编号只在本配置内有效。
//! - 单位写在字段注释里;没写的整数时间都是秒。

use crate::lang::program::Program;
use crate::lang::value::Value;
use crate::parser::Symbol;
use rbird_core::{ChannelId, FilterId, Net, NetType, ProtoId, RouterId, TableId};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// `import all` / `export all`。
pub const FILTER_ACCEPT: FilterId = FilterId(0);
/// `import none` / `export none`。
pub const FILTER_REJECT: FilterId = FilterId(1);

pub struct Config {
    pub file_name: String,
    /// `router id X;`。没写时为 `None`,由接口地址推出。
    pub router_id: Option<RouterId>,
    pub router_id_from: Option<Vec<IfacePattern>>,
    pub hostname: Option<String>,
    /// `graceful restart wait`。
    pub gr_wait: u32,
    /// 含自动建的 `master4` / `master6`。
    pub tables: Vec<TableConfig>,
    /// 按出现顺序。
    pub protos: Vec<ProtoConfig>,
    /// 静态路由里写的 flowspec 规则:配置还在,编号就有效。
    pub flows: Vec<rbird_core::flow::FlowPin>,
    pub logs: Vec<LogConfig>,
    pub clis: Vec<CliConfig>,
    pub timeformat: TimeFormats,
    /// `mrtdump "文件"`,以及写在哪里(`文件:行:列`),打不开时报错用。
    pub mrtdump_file: Option<(String, String)>,
    pub cli_debug: u32,
    pub latency_debug: bool,
    pub latency_limit: Duration,
    pub watchdog_warning: Duration,
    /// 0 表示不启用。
    pub watchdog_timeout: u32,
    pub mpls_domains: Vec<MplsDomain>,
    /// 所有函数、命名过滤器和匿名过滤器的字节码。用 `rbird_filter::compile` 取可执行的过滤器。
    pub program: Arc<Program>,
    pub warnings: Vec<Warning>,
    /// 解析期求值时 `print` 的输出和运行时错误(BIRD 写进日志)。
    pub messages: Vec<String>,
    /// 顶层符号,供 `show symbols` 和控制口里的过滤器表达式用。
    pub symbols: Arc<HashMap<Arc<str>, Symbol>>,
    /// 顶层符号的定义顺序。
    pub symbol_order: Vec<Arc<str>>,
    /// 这次解析读过的全部文件。可能含口令,不要整份打进日志。
    pub sources: crate::Sources,
    pub(crate) ids: Ids,
    #[doc(hidden)]
    pub tests: crate::testing::TestData,
}

/// 不列符号和解析期输出:`define` 的常量可能就是口令。
impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("file_name", &self.file_name)
            .field("router_id", &self.router_id)
            .field("tables", &self.tables)
            .field("protos", &self.protos)
            .field("warnings", &self.warnings)
            .field("sources", &self.sources)
            .finish_non_exhaustive()
    }
}

/// 名字 → 编号,换配置时沿用。
#[derive(Clone, Default, Debug)]
pub(crate) struct Ids {
    pub protos: HashMap<Arc<str>, u32>,
    pub channels: HashMap<Arc<str>, u32>,
    pub tables: HashMap<Arc<str>, u32>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Warning {
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub msg: String,
}

/// 接口匹配式的一项:`"eth*"`、`-"lo"`、`192.0.2.0/24`、`"eth*" 192.0.2.0/24`。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IfacePattern {
    /// `-` 开头时为 `false`。
    pub positive: bool,
    pub name: Option<String>,
    /// 单个地址存成 /32 或 /128。
    pub prefix: Option<Net>,
}

/// `struct rtable_config`。
#[derive(Clone, PartialEq, Debug)]
pub struct TableConfig {
    pub id: TableId,
    pub name: Arc<str>,
    pub net_type: NetType,
    pub sorted: bool,
    pub trie: bool,
    pub debug: u32,
    pub gc_threshold: u32,
    pub gc_period: Duration,
    pub min_settle_time: Duration,
    pub max_settle_time: Duration,
}

/// 调试标志,取值同 BIRD。
pub mod debug {
    pub const STATES: u32 = 1;
    pub const ROUTES: u32 = 2;
    pub const FILTERS: u32 = 4;
    pub const IFACES: u32 = 8;
    pub const EVENTS: u32 = 16;
    pub const PACKETS: u32 = 32;
    pub const ALL: u32 = !0;
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub enum Vrf {
    #[default]
    NotSet,
    /// `vrf default;`
    Default,
    Iface(String),
}

#[derive(Clone, PartialEq, Debug)]
pub struct ProtoConfig {
    pub id: ProtoId,
    pub name: Arc<str>,
    /// 直接来源的模板或协议(`from X`)。
    pub template: Option<Arc<str>>,
    pub description: Option<String>,
    pub disabled: bool,
    pub debug: u32,
    pub mrtdump: u32,
    /// 协议自己的 router id,没写为 `None`。
    pub router_id: Option<RouterId>,
    pub hostname: Option<String>,
    pub vrf: Vrf,
    /// 主通道的网络类型;多通道协议为 `None`。
    pub net_type: Option<NetType>,
    pub channels: Vec<ChannelConfig>,
    pub kind: ProtoKind,
    /// 定义结束处的文件名与行号。
    pub location: (String, u32),
}

/// 运行中生成的协议(动态邻居)的编号从这里起,协议、通道都是。解析时分配的一律比它小:
/// 生成之后才应用的配置可能是生成之前解析的,不分开就会撞号。
pub const SPAWNED_IDS: u32 = 1 << 14;

impl ProtoConfig {
    /// 照这一份生成一个协议(`proto_clone_config`):只换名字和编号。`chan` 按通道名给编号。
    pub fn spawned(
        &self,
        id: ProtoId,
        name: Arc<str>,
        mut chan: impl FnMut(&str) -> ChannelId,
    ) -> Self {
        let mut p = self.clone();
        (p.id, p.name) = (id, name);
        for c in &mut p.channels {
            c.id = chan(c.name);
        }
        p
    }
    /// BIRD 里的协议类型名,`show protocols` 的 Proto 列。
    pub fn type_name(&self) -> &'static str {
        self.kind.type_name()
    }
    /// 主通道(`proto_cf_main_channel`):第一个不是 MPLS 的通道;只有 `mpls` 通道的协议就是它。
    pub fn main_channel(&self) -> Option<&ChannelConfig> {
        let mpls = self.net_type == Some(NetType::Mpls);
        self.channels.iter().find(|c| c.mpls.is_some() == mpls)
    }
    pub fn channel(&self, name: &str) -> Option<&ChannelConfig> {
        self.channels.iter().find(|c| c.name == name)
    }
}

#[derive(Clone, PartialEq, Debug)]
pub enum ProtoKind {
    Device(DeviceConfig),
    Direct(DirectConfig),
    Static(StaticConfig),
    Kernel(KernelConfig),
    Pipe(PipeConfig),
    Bgp(Box<BgpConfig>),
    Bfd(BfdConfig),
    Ospf(OspfConfig),
    Rpki(RpkiConfig),
    Mrt(MrtConfig),
    L3vpn(L3vpnConfig),
}

impl ProtoKind {
    pub fn type_name(&self) -> &'static str {
        match self {
            ProtoKind::Device(_) => "Device",
            ProtoKind::Direct(_) => "Direct",
            ProtoKind::Static(_) => "Static",
            ProtoKind::Kernel(_) => "Kernel",
            ProtoKind::Pipe(_) => "Pipe",
            ProtoKind::Bgp(_) => "BGP",
            ProtoKind::Bfd(_) => "BFD",
            ProtoKind::Ospf(_) => "OSPF",
            ProtoKind::Rpki(_) => "RPKI",
            ProtoKind::Mrt(_) => "MRT",
            ProtoKind::L3vpn(_) => "L3VPN",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum LimitAction {
    #[default]
    None,
    Warn,
    Block,
    Restart,
    Disable,
}

/// `action` 为 `None` 表示没有限额。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Limit {
    pub limit: u32,
    pub action: LimitAction,
}

/// `struct channel_config`。
#[derive(Clone, PartialEq, Debug)]
pub struct ChannelConfig {
    pub id: ChannelId,
    /// `ipv4`、`ipv6-mpls`……;pipe 的通道没有名字,为空串。
    pub name: &'static str,
    pub net_type: NetType,
    pub table: TableId,
    /// 路由表 ← 协议。[`FILTER_ACCEPT`] / [`FILTER_REJECT`] 或 [`Config::program`] 里的过滤器。
    pub in_filter: FilterId,
    /// 路由表 → 协议。
    pub out_filter: FilterId,
    pub rx_limit: Limit,
    pub in_limit: Limit,
    pub out_limit: Limit,
    pub preference: u16,
    pub in_keep_filtered: bool,
    pub rpki_reload: bool,
    pub debug: u32,
    /// `merge paths` 的上限,0 表示不合并(RA_OPTIMAL)。
    pub merge_limit: u32,
    pub bgp: Option<Box<BgpChannelConfig>>,
    pub mpls: Option<MplsChannelConfig>,
}

/// `protocol mrt`:定时把路由表写成文件。
#[derive(Clone, PartialEq, Debug)]
pub struct MrtConfig {
    pub tables: MrtTables,
    pub filter: FilterId,
    /// 可以带 `%N`(表名)和 `strftime` 的记号。
    pub filename: String,
    /// 秒。
    pub period: u32,
    pub always_add_path: bool,
}

#[derive(Clone, PartialEq, Debug)]
pub enum MrtTables {
    One(TableId),
    /// 表名的通配符。
    Match(String),
}

#[derive(Clone, PartialEq, Debug)]
pub struct DeviceConfig {
    /// 0 表示只在启动时扫描。
    pub scan_time: u32,
    pub ifaces: Vec<DeviceIface>,
}

#[derive(Clone, PartialEq, Debug)]
pub struct DeviceIface {
    pub patterns: Vec<IfacePattern>,
    pub preferred_v4: Option<IpAddr>,
    pub preferred_v6: Option<IpAddr>,
    pub preferred_ll: Option<IpAddr>,
}

#[derive(Clone, PartialEq, Debug, Default)]
pub struct DirectConfig {
    /// 一条 `interface` 语句一项;空表示所有接口。
    pub ifaces: Vec<Vec<IfacePattern>>,
    pub check_link: bool,
}

#[derive(Clone, PartialEq, Debug, Default)]
pub struct StaticConfig {
    pub routes: Vec<StaticRoute>,
    pub check_link: bool,
    pub igp_table4: Option<TableId>,
    pub igp_table6: Option<TableId>,
}

#[derive(Clone, PartialEq, Debug)]
pub struct StaticRoute {
    pub net: Net,
    pub dest: StaticDest,
    /// 路由自己的 MPLS 标签。
    pub mpls_label: Option<u32>,
    /// `{ … }` 里的语句。用 `rbird_filter::compile` 取出后执行;
    /// 不论结果如何都保留改动(BIRD 不看返回值)。
    pub cmds: Option<FilterId>,
}

#[derive(Clone, PartialEq, Debug)]
pub enum StaticDest {
    /// 没写去向,只用于 ROA 等没有下一跳的表。
    None,
    /// ASPA 的提供者;`transit` 是单独一个 0。
    Aspa(Vec<u32>),
    Nexthops(Vec<StaticNexthop>),
    Recursive {
        via: IpAddr,
        labels: Vec<u32>,
    },
    Blackhole,
    Unreachable,
    Prohibit,
}

#[derive(Clone, PartialEq, Debug, Default)]
pub struct StaticNexthop {
    /// `via "接口"` 时为 `None`。
    pub via: Option<IpAddr>,
    pub iface: Option<String>,
    pub labels: Vec<u32>,
    pub onlink: bool,
    /// BIRD 语义:写的值减 1。
    pub weight: u8,
    pub bfd: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum KrtLearn {
    #[default]
    None,
    /// `learn;`:学别的程序写的,不学内核自己的。
    Alien,
    All,
}

#[derive(Clone, PartialEq, Debug)]
pub struct KernelConfig {
    pub persist: bool,
    pub scan_time: u32,
    pub learn: KrtLearn,
    pub graceful_restart: bool,
    /// 0 表示不合并。
    pub merge_paths: u32,
    /// 默认 254(main)。
    pub table_id: u32,
    /// 默认 32。
    pub metric: u32,
    pub netlink_rx_buffer: u32,
}

/// 通道的 `table` 是主表;`in_filter` 管 对端表 → 主表,`out_filter` 管 主表 → 对端表。
#[derive(Clone, PartialEq, Debug)]
pub struct PipeConfig {
    pub peer: TableId,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PeerType {
    Internal,
    External,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BgpRole {
    Provider = 0,
    RsServer = 1,
    RsClient = 2,
    Customer = 3,
    Peer = 4,
}

/// 平滑重启 / 长效平滑重启模式。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GrMode {
    Off,
    Able,
    Aware,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BgpAuth {
    None,
    Md5,
    Ao,
}

/// 密钥。`Debug` 不输出内容,避免进日志。
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(pub Vec<u8>);
impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secret({} B)", self.0.len())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MacAlg {
    Md5 = 0x01,
    Sha1 = 0x02,
    Sha256 = 0x04,
    Sha384 = 0x05,
    Sha512 = 0x06,
    Blake2s128 = 0x07,
    Blake2s256 = 0x08,
    Blake2b256 = 0x09,
    Blake2b512 = 0x0a,
    CmacAes128 = 0x0b,
    HmacMd5 = 0x11,
    HmacSha1 = 0x12,
    HmacSha256 = 0x14,
    HmacSha384 = 0x15,
    HmacSha512 = 0x16,
}

/// `struct password_item`。时间是 UNIX 微秒,0 / `i64::MAX` 表示不限。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Password {
    pub key: Secret,
    pub id: u8,
    pub alg: Option<MacAlg>,
    pub gen_from: i64,
    pub gen_to: i64,
    pub acc_from: i64,
    pub acc_to: i64,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AoKey {
    pub send_id: u8,
    pub recv_id: u8,
    pub alg: MacAlg,
    pub key: Secret,
    /// 1 优先,-1 弃用,0 未指定。
    pub preference: i8,
}

/// `struct bgp_config`,已做完 `bgp_postconfig`。
#[derive(Clone, PartialEq, Debug)]
pub struct BgpConfig {
    pub local_as: u32,
    /// 0 表示不限(只写了 `external`)。
    pub remote_as: u32,
    pub local_ip: Option<IpAddr>,
    pub remote_ip: Option<IpAddr>,
    /// `neighbor range`。
    pub remote_range: Option<Net>,
    pub iface: Option<String>,
    pub local_port: u16,
    pub remote_port: u16,
    pub peer_type: Option<PeerType>,
    /// 0 表示直连。
    pub multihop: u32,
    pub strict_bind: bool,
    pub free_bind: bool,
    pub ttl_security: bool,
    pub check_link: bool,
    pub compare_path_lengths: bool,
    pub med_metric: bool,
    pub igp_metric: bool,
    pub prefer_older: bool,
    pub deterministic_med: bool,
    pub default_local_pref: u32,
    pub default_med: u32,
    pub capabilities: bool,
    pub enable_refresh: bool,
    pub enable_enhanced_refresh: bool,
    pub enable_as4: bool,
    pub enable_extended_messages: bool,
    pub enable_hostname: bool,
    pub require_refresh: bool,
    pub require_enhanced_refresh: bool,
    pub require_as4: bool,
    pub require_extended_messages: bool,
    pub require_hostname: bool,
    pub require_gr: bool,
    pub require_llgr: bool,
    pub require_roles: bool,
    /// 0 表示用 router id。
    pub rr_cluster_id: u32,
    pub rr_client: bool,
    pub rs_client: bool,
    pub confederation: u32,
    pub confederation_member: bool,
    pub passive: bool,
    pub interpret_communities: bool,
    /// 允许 AS 路径里出现几次本地 ASN;-1 表示不限。
    pub allow_local_as: i32,
    pub allow_local_pref: bool,
    pub allow_med: bool,
    pub allow_as_sets: bool,
    pub enforce_first_as: bool,
    pub gr_mode: GrMode,
    pub gr_time: u32,
    pub min_gr_time: u32,
    pub max_gr_time: u32,
    pub llgr_mode: GrMode,
    pub llgr_time: u32,
    pub min_llgr_time: u32,
    pub max_llgr_time: u32,
    pub auth: BgpAuth,
    pub password: Option<Secret>,
    pub ao_keys: Vec<AoKey>,
    pub setkey: bool,
    pub local_role: Option<BgpRole>,
    pub hold_time: u32,
    pub min_hold_time: u32,
    pub startup_hold_time: u32,
    /// 0 表示取 hold time 的三分之一。
    pub keepalive_time: u32,
    pub min_keepalive_time: u32,
    /// `None` 表示没写,取 hold time 的两倍。
    pub send_hold_time: Option<u32>,
    pub connect_delay_time: u32,
    pub connect_retry_time: u32,
    pub error_forget_time: u32,
    pub error_wait_time_min: u32,
    pub error_wait_time_max: u32,
    pub disable_after_error: bool,
    /// 位图,位序同 BIRD 的 `bgp_cease_flag`。
    pub disable_after_cease: u32,
    pub disable_rx: bool,
    pub dynamic_name: String,
    pub dynamic_name_digits: u32,
    pub bfd: Option<BfdOptions>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum NextHopMode {
    #[default]
    No,
    All,
    Ibgp,
    Ebgp,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GwMode {
    Direct,
    Recursive,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NextHopPrefer {
    Global,
    Local,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum LlnhFormat {
    #[default]
    Native,
    Single,
    Double,
}

/// 位 1 = 收,位 2 = 发。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct AddPath {
    pub rx: bool,
    pub tx: bool,
}

/// `struct bgp_channel_config` 里通道公共部分以外的字段,已做完 `bgp_postconfig`。
#[derive(Clone, PartialEq, Debug)]
pub struct BgpChannelConfig {
    /// `AFI << 16 | SAFI`。
    pub afi: u32,
    pub next_hop_addr: Option<IpAddr>,
    pub next_hop_self: NextHopMode,
    pub next_hop_keep: NextHopMode,
    pub next_hop_prefer: NextHopPrefer,
    pub llnh_format: LlnhFormat,
    pub mandatory: bool,
    pub gw_mode: GwMode,
    pub secondary: bool,
    pub gr_able: bool,
    pub llgr_able: bool,
    pub llgr_time: u32,
    pub min_llgr_time: u32,
    pub max_llgr_time: u32,
    pub ext_next_hop: bool,
    pub require_ext_next_hop: bool,
    pub add_path: AddPath,
    pub require_add_path: bool,
    pub aigp: bool,
    pub aigp_originate: bool,
    pub cost: u32,
    pub import_table: bool,
    pub export_table: bool,
    pub igp_table4: Option<TableId>,
    pub igp_table6: Option<TableId>,
    /// flowspec 要不要照 RFC 8955 第 6 节校验,拿哪张表校验。
    pub validate: bool,
    pub base_table: Option<TableId>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum BfdAuth {
    #[default]
    None = 0,
    Simple = 1,
    KeyedMd5 = 2,
    MeticulousKeyedMd5 = 3,
    KeyedSha1 = 4,
    MeticulousKeyedSha1 = 5,
}

/// 协议里 `bfd { … }` 的选项。`None` 表示没写,用 BFD 协议里接口的设置。
#[derive(Clone, PartialEq, Debug, Default)]
pub struct BfdOptions {
    pub min_rx: Option<Duration>,
    pub min_tx: Option<Duration>,
    pub idle_tx: Option<Duration>,
    pub multiplier: Option<u8>,
    pub passive: Option<bool>,
    /// `bfd graceful`。
    pub graceful: bool,
    pub auth: BfdAuth,
    pub passwords: Vec<Password>,
}

#[derive(Clone, PartialEq, Debug)]
pub struct BfdConfig {
    pub ifaces: Vec<BfdIface>,
    pub multihop: Option<BfdIface>,
    pub neighbors: Vec<BfdNeighbor>,
    pub accept_ipv4: bool,
    pub accept_ipv6: bool,
    pub accept_direct: bool,
    pub accept_multihop: bool,
    pub strict_bind: bool,
    pub zero_udp6_checksum_rx: bool,
}

#[derive(Clone, PartialEq, Debug)]
pub struct BfdIface {
    /// `multihop` 时为空。
    pub patterns: Vec<IfacePattern>,
    pub min_rx: Duration,
    pub min_tx: Duration,
    pub idle_tx: Duration,
    pub multiplier: u8,
    pub passive: bool,
    pub auth: BfdAuth,
    pub passwords: Vec<Password>,
}

impl Default for BfdIface {
    fn default() -> Self {
        BfdIface {
            patterns: Vec::new(),
            min_rx: Duration::from_millis(10),
            min_tx: Duration::from_millis(100),
            idle_tx: Duration::from_secs(1),
            multiplier: 5,
            passive: false,
            auth: BfdAuth::None,
            passwords: Vec::new(),
        }
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct BfdNeighbor {
    pub addr: IpAddr,
    pub local: Option<IpAddr>,
    pub iface: Option<String>,
    pub multihop: bool,
}

/// `struct ospf_config`,已做完 `ospf_proto_finish`。
#[derive(Clone, PartialEq, Debug)]
pub struct OspfConfig {
    pub v3: bool,
    /// 骨干在需要时自动补在最前面。
    pub areas: Vec<OspfArea>,
    pub vlinks: Vec<OspfIface>,
    pub tick: u32,
    pub instance_id: Option<u8>,
    pub rfc1583: bool,
    /// RFC 5838,仅 v3,默认开。
    pub af_ext: bool,
    pub af_mc: bool,
    pub vpn_pe: bool,
    pub stub_router: bool,
    pub merge_external: bool,
    pub gr_mode: GrMode,
    pub gr_time: u32,
    /// 0 表示关。
    pub ecmp: u32,
    pub abr: bool,
    pub asbr: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OspfAreaType {
    Normal,
    Stub,
    Nssa,
}

#[derive(Clone, PartialEq, Debug)]
pub struct OspfArea {
    pub id: u32,
    pub kind: OspfAreaType,
    /// 末梢区域默认路由的开销;最高位(0x01000000)表示二类。
    pub default_cost: u32,
    pub summary: bool,
    pub default_nssa: bool,
    pub translator: bool,
    pub transint: u32,
    pub networks: Vec<OspfNetwork>,
    pub externals: Vec<OspfNetwork>,
    pub stubnets: Vec<OspfStubnet>,
    pub ifaces: Vec<OspfIface>,
}

#[derive(Clone, PartialEq, Debug)]
pub struct OspfNetwork {
    pub prefix: Net,
    pub hidden: bool,
    pub tag: u32,
}

#[derive(Clone, PartialEq, Debug)]
pub struct OspfStubnet {
    pub prefix: Net,
    pub hidden: bool,
    pub summary: bool,
    pub cost: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OspfIfaceType {
    Broadcast,
    Nbma,
    Ptp,
    Ptmp,
    Vlink,
    /// 没写,按接口标志判断。
    Auto,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OspfAuth {
    None,
    Simple,
    Cryptographic,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TtlSecurity {
    Off,
    On,
    TxOnly,
}

#[derive(Clone, PartialEq, Debug)]
pub struct OspfIface {
    /// 虚链路为空。
    pub patterns: Vec<IfacePattern>,
    pub kind: OspfIfaceType,
    pub nbma: Vec<OspfNbma>,
    pub cost: u32,
    pub hello: u32,
    pub poll: u32,
    pub retransmit: u32,
    pub transmit_delay: u32,
    pub priority: u8,
    /// 已按 `dead count` 算好。
    pub wait: u32,
    pub dead_count: u32,
    pub dead: u32,
    pub stub: bool,
    pub strict_nbma: bool,
    pub real_bcast: bool,
    pub auth: OspfAuth,
    pub passwords: Vec<Password>,
    pub check_link: bool,
    /// 写的值减 1。
    pub ecmp_weight: u8,
    pub link_lsa_suppression: bool,
    /// `None` 表示没写。
    pub ptp_netmask: Option<bool>,
    pub ptp_address: Option<bool>,
    pub tx_tos: u8,
    pub tx_priority: u32,
    /// 0 表示按 MTU。
    pub tx_length: u32,
    /// 0 表示按 MTU。
    pub rx_buffer: u32,
    pub ttl_security: TtlSecurity,
    pub bfd: bool,
    pub instance_id: Option<u8>,
    /// 虚链路:经过的区域与对端路由器号。
    pub vlink: Option<(u32, u32)>,
}

#[derive(Clone, PartialEq, Debug)]
pub struct OspfNbma {
    pub ip: IpAddr,
    pub eligible: bool,
}

#[derive(Clone, PartialEq, Debug)]
pub struct RpkiConfig {
    /// 主机名,或地址的文本形式。
    pub hostname: String,
    pub ip: Option<IpAddr>,
    pub port: u16,
    pub local_ip: Option<IpAddr>,
    pub password: Option<Secret>,
    pub ssh: Option<RpkiSsh>,
    pub retry: u32,
    pub refresh: u32,
    pub expire: u32,
    pub keep_retry: bool,
    pub keep_refresh: bool,
    pub keep_expire: bool,
    pub ignore_max_length: bool,
    pub min_version: u8,
    pub max_version: u8,
}

/// `transport ssh`
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct RpkiSsh {
    pub user: String,
    pub private_key: Option<String>,
    /// `remote public key`:known_hosts 格式的文件。
    pub remote_key: Option<String>,
}

#[derive(Clone, PartialEq, Debug)]
pub struct MplsDomain {
    pub name: Arc<str>,
    /// 前两个固定是 `static` 与 `dynamic`。
    pub ranges: Vec<MplsRange>,
}

#[derive(Clone, PartialEq, Debug)]
pub struct MplsRange {
    pub name: Arc<str>,
    pub start: u32,
    pub length: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MplsPolicy {
    Static = 1,
    Prefix = 2,
    Aggregate = 3,
    Vrf = 4,
}

/// `protocol l3vpn`:在一对 IP 表与一对 VPN 表之间搬路由。通道齐不齐、RD 和路由目标有没有写,
/// 解析时都查过了。
#[derive(Clone, PartialEq, Debug)]
pub struct L3vpnConfig {
    pub rd: rbird_core::Rd,
    /// 从 VPN 表收进来的路由至少要带其中一个。
    pub import_target: Vec<TargetRange>,
    /// 送进 VPN 表时打上的。写成范围的,官方只取每段的下界。
    pub export_target: Vec<TargetRange>,
}

/// 路由目标(扩展团体)的一段,两端都含;单个值两端相同。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TargetRange {
    pub from: u64,
    pub to: u64,
}

#[derive(Clone, PartialEq, Debug)]
pub struct MplsChannelConfig {
    /// [`Config::mpls_domains`] 的下标。
    pub domain: usize,
    /// 域内标签段的下标。
    pub range: usize,
    pub policy: MplsPolicy,
}

/// 日志类别,位序同 BIRD(`L_DEBUG` 起)。
pub mod log_class {
    pub const DEBUG: u32 = 1 << 1;
    pub const TRACE: u32 = 1 << 2;
    pub const INFO: u32 = 1 << 3;
    pub const REMOTE: u32 = 1 << 4;
    pub const WARNING: u32 = 1 << 5;
    pub const ERROR: u32 = 1 << 6;
    pub const AUTH: u32 = 1 << 7;
    pub const FATAL: u32 = 1 << 8;
    pub const BUG: u32 = 1 << 9;
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LogConfig {
    pub target: LogTarget,
    /// [`log_class`] 的位或。
    pub mask: u32,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum LogTarget {
    /// 解析时不打开文件。
    File {
        path: String,
        /// 大小上限与轮转后的文件名。
        limit: Option<(u32, String)>,
    },
    /// `None` 表示用默认名字。
    Syslog(Option<String>),
    Stderr,
    Udp {
        host: String,
        port: u16,
    },
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CliConfig {
    pub path: String,
    pub restricted: bool,
}

/// `struct timeformat`:早于 `limit` 的时间用 `fmt2`。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TimeFormat {
    pub fmt1: String,
    pub fmt2: Option<String>,
    pub limit: Duration,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TimeFormats {
    pub route: TimeFormat,
    pub protocol: TimeFormat,
    pub base: TimeFormat,
    pub log: TimeFormat,
}

impl Config {
    pub fn table(&self, id: TableId) -> Option<&TableConfig> {
        self.tables.iter().find(|t| t.id == id)
    }
    pub fn table_by_name(&self, name: &str) -> Option<&TableConfig> {
        self.tables.iter().find(|t| &*t.name == name)
    }
    pub fn proto(&self, name: &str) -> Option<&ProtoConfig> {
        self.protos.iter().find(|p| &*p.name == name)
    }
    /// 顶层命名过滤器。
    pub fn filter_by_name(&self, name: &str) -> Option<FilterId> {
        match self.symbols.get(name) {
            Some(Symbol::Filter(id)) => Some(*id),
            _ => None,
        }
    }
    /// 顶层常量。
    pub fn constant(&self, name: &str) -> Option<&Value<'static>> {
        match self.symbols.get(name) {
            Some(Symbol::Const(v)) => Some(v),
            _ => None,
        }
    }
}
