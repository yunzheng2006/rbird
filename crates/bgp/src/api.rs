//! 会话与外界交换的数据。

use crate::af::Af;
use crate::config::{BfdMode, IpRange};
use crate::msg::Caps;
use rbird_core::flow::Pins;
use rbird_core::*;
use std::net::IpAddr;
use std::sync::Arc;

/// 一条 TCP 连接的编号,一个会话内不重复。过期编号的事件会被忽略。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct SockId(pub u64);

/// 日志级别,对应 BIRD 的 `<TRACE>` 等。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LogClass {
    Trace,
    Info,
    /// 对端造成的错误(`<RMT>`)。
    Remote,
    Warn,
    Error,
}

/// `debug` 语句的位,与 BIRD 的 D_* 相同。
pub const D_EVENTS: u32 = 16;
pub const D_PACKETS: u32 = 32;

/// 监听要求。多个会话条件相同就共用一个监听套接字(由系统侧计数)。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ListenSpec {
    /// `strict bind` 时是具体地址,否则是 `0.0.0.0` 或 `::`。
    pub addr: IpAddr,
    pub port: u16,
    /// 只在 `strict bind` 时有。
    pub iface: Option<String>,
    /// 0 是没有。
    pub vrf: IfIndex,
    pub free_bind: bool,
    /// 要在监听套接字上给这个对端(或地址段)设 TCP MD5。
    pub md5: Option<Md5Spec>,
}
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Md5Spec {
    pub local: Option<IpAddr>,
    pub peer: IpRange,
    pub iface: Option<String>,
    pub key: Secret,
}

/// 主动连接的参数。ToS 固定为 0xc0(网络控制)。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ConnectSpec {
    pub local: Option<IpAddr>,
    pub remote: IpAddr,
    pub port: u16,
    /// 单跳会话绑定的接口。
    pub iface: Option<IfIndex>,
    /// 0 是没有。
    pub vrf: IfIndex,
    pub free_bind: bool,
    pub md5: Option<Secret>,
    pub sock: SockOpts,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SockOpts {
    pub ttl: u8,
    /// `ttl security` 时允许的最小接收 TTL。
    pub min_ttl: Option<u8>,
}

/// 一条进来的连接。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Incoming {
    pub remote: IpAddr,
    pub remote_port: u16,
    pub local: IpAddr,
    pub local_port: u16,
    /// 两端任一地址是本地链路时必须填。
    pub iface: IfIndex,
    /// 0 是没有。
    pub vrf: IfIndex,
}

/// [`crate::Session::accept`] 的结果。
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Accept {
    /// 接受:按 `SockOpts` 设套接字,此后用这个编号。
    Yes(SockId, SockOpts),
    /// 关掉。
    No,
    /// 动态邻居:新建一个子会话(`SessionParams::dynamic_ip` 填对端地址),
    /// 走完 `start` / `acquired`,再对它调 `accept`。
    Spawn(SockOpts),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BfdSpec {
    pub remote: IpAddr,
    pub local: Option<IpAddr>,
    /// 多跳时没有。
    pub iface: Option<IfIndex>,
    /// 0 是没有。
    pub vrf: IfIndex,
    pub mode: BfdMode,
}

/// 收到的一批路由,来自同一条 UPDATE,属性相同。
#[derive(Clone, PartialEq, Debug)]
pub struct RouteBatch {
    /// 配置里第几个通道。
    pub channel: usize,
    /// `None` 是撤销。
    pub attrs: Option<Arc<RouteAttrs>>,
    /// 前缀和对端的 path id(没协商 add-path 时为 0),用它向路由表要 `RouteSrc`。
    pub nets: Vec<(Net, u32)>,
    pub pins: Pins,
}

/// 会话对外的要求和通知。按产生次序处理。
#[derive(Clone, Debug)]
pub enum Output {
    /// 协议状态变化。`Up` 时通道要按 `ChannelInfo` 起来;`Up` 变回 `Start` 是平滑重启,路由保留。
    State(ProtoState),
    /// 因错误停用协议(`disabled = 1`):`Down` 之后不要自动重启。
    Disabled,
    Listen(ListenSpec),
    /// 不再需要监听(连同 MD5)。
    Unlisten(ListenSpec),
    Connect(SockId, ConnectSpec),
    /// 关掉套接字。NOTIFICATION 已经写完,不要再发东西。
    Close(SockId),
    /// 有东西要发:可写时调 `transmit`。
    WantWrite(SockId),
    /// `None` 取消。
    Bfd(Option<BfdSpec>),
    /// 会话建立,给出协商结果。总在 `State(Up)` 之前。
    Established(Arc<BgpPeer>, Vec<ChannelInfo>),
    Routes(RouteBatch),
    /// 与 `Routes` 保序送进路由表。
    Channel(usize, ChannelOp),
    /// 请从头下发这个通道(对端要求刷新、发送队列溢出后补发)。
    RequestFeed(usize),
    /// 本机平滑重启恢复:这个通道不用再等(`channel_graceful_restart_unlock`)。
    GrUnlock(usize),
    /// `shed` 过的通道不再有缺口:取回完了,或者会话断开、重连了。每次 `shed` 对应一次。
    Recovered(usize),
    /// 为了重判请对端重发的那一遍怎么样了,见 [`Session::resend`](crate::Session::resend)。
    Resent(usize, Resent),
    Log(LogClass, String),
    /// 旁听到的,只在 [`crate::Session::set_tap`] 开了才有。
    Tap(Box<Tap>),
}

/// 旁听一个会话要什么;数值与配置里的 `mrtdump` 掩码相同。
pub mod tap {
    pub const STATES: u32 = 1;
    /// 收到的报文。
    pub const MESSAGES: u32 = 2;
}

/// 旁听到的一件事:原样的报文或状态变化,连同当时的会话情况。MRT 用它写文件;BMP 要的也是这些。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Tap {
    pub peer_as: u32,
    pub local_as: u32,
    /// 直连邻居所在的接口,没有是 0。
    pub iface: IfIndex,
    /// 会话是不是 IPv4 的;两个地址可能还没有。
    pub v4: bool,
    /// 这条连接两头的地址;没有连接时没有。
    pub peer_ip: Option<IpAddr>,
    pub local_ip: Option<IpAddr>,
    pub what: Tapped,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Tapped {
    /// 状态机的状态,按 RFC 6396 的编号(1 是 Idle,6 是 Established)。
    State { old: u8, new: u8 },
    /// 收到的整条报文,连报文头。`as4`:双方都用四字节 AS 号;`add_path`:前缀带路径号。
    Received {
        message: Vec<u8>,
        as4: bool,
        add_path: bool,
    },
}

/// 会话建立后一个通道的情况。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ChannelInfo {
    /// 对端没有这个地址族时为假,通道保持 DOWN。
    pub active: bool,
    /// 能不能 `reload in`。
    pub reloadable: bool,
    pub export_mode: ExportMode,
    /// 本机平滑重启恢复时要等它收完(`gr_wait`)。
    pub gr_wait: bool,
}

/// 停协议的原因,决定发什么 Cease。
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Shutdown {
    /// 配置里删掉或停用。
    ConfigRemoved,
    /// 配置改了要重启。
    ConfigRestart,
    /// `disable`、关机;可带说明(RFC 9003)。
    AdminDown(Option<String>),
    /// `restart`。
    AdminRestart(Option<String>),
    /// `graceful restart`:不发 NOTIFICATION,直接断。
    Graceful,
    /// 收到的路由超过 `receive limit` / `import limit`。`restart` 是动作。
    InLimit { restart: bool },
    /// 超过 `export limit`。
    OutLimit { restart: bool },
}

/// [`crate::Session::reconfigure`] 的结果。
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Reconfigure {
    /// 原地生效。每个通道一项:要不要重收、要不要重发。
    Applied(Vec<ReloadNeed>),
    /// 得重启会话:用 `shutdown(ConfigRestart)`,停稳后换新配置再起。
    Restart,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ReloadNeed {
    pub import: bool,
    pub export: bool,
}

/// [`crate::Session::transmit`] 的结果。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Transmit {
    /// 写了数据;发完再来调一次。
    Data,
    /// 写了数据,而且后面没有了。当场全部写进套接字的话不用再来,等下一个 `WantWrite`;
    /// 没写完的,写完后仍要再来调一次。
    Last,
    /// 暂时没有要发的,等下一个 `WantWrite`。
    Idle,
}

/// 过载时收到的路由处于什么情况。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Intake {
    Full,
    /// 路由表丢了一部分(或拒收过新前缀),还没取回。
    Shed,
    /// 正在用路由刷新取回。
    Recovering,
    /// 没有缺口,只是请对端重发一遍,好把路由重判一次。
    Resending,
}

/// 请对端重发的结果。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Resent {
    /// 对端标明了头尾,整张收过一遍;没再说起的已经清掉。
    Done,
    /// 收到过重发,后来静下来了,但没有标明到哪里为止:可能只发了一部分,不能当成收完。
    Unmarked,
    /// 对端会标头尾,但上一遍一直没说发完,这一遍的和它分不清。再请一次多半就清楚了。
    Mixed,
    /// 到时限还没收完,或者对端没理会。
    Timeout,
    /// 会话断了。
    Closed,
    /// 中途过载,要丢收到的路由:这一遍不算数。
    Shed,
}

/// 现在不能请对端重发。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ResendRefused {
    /// 对端头一遍还没发完、正在重发,或者过载那边正在取回:过一会儿再问。
    Busy,
    NoRefresh,
    NotEstablished,
}

/// 为什么不能丢弃。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ShedRefused {
    /// iBGP 不丢。
    Internal,
    /// 对端不支持路由刷新:丢了就取不回来,只有断会话才能补齐。
    NoRefresh,
    NotEstablished,
}

/// 计时器:剩余微秒(`None` 是没在走)和总秒数。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TimerInfo {
    pub remains: Option<i64>,
    pub total: u32,
}

/// `show protocols all` 里 BGP 部分的全部字段,次序同 `bgp_show_proto_info()`。
/// 值为 `None` / 假的行不显示。
#[derive(Clone, PartialEq, Debug)]
pub struct BgpInfo {
    /// `BGP state:`
    pub state: &'static str,
    pub neighbor: NeighborInfo,
    /// `Neighbor port:`,只在主动连接且不是 179 时有。
    pub neighbor_port: Option<u16>,
    pub neighbor_as: u32,
    pub local_as: u32,
    /// `Neighbor graceful restart active`
    pub gr_active: bool,
    /// `Error wait:`
    pub error_wait: Option<TimerInfo>,
    /// `Connect delay:`
    pub connect_delay: Option<TimerInfo>,
    /// `Restart timer:`,总数显示为 `-`。
    pub restart_timer: Option<TimerInfo>,
    /// 协议处于 up 时才有。
    pub up: Option<UpInfo>,
    /// `Last error:`,已经拼好(如 `Socket: Connection closed`)。
    pub last_error: Option<String>,
    pub channels: Vec<BgpChannelInfo>,
    pub stats: Stats,
}
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum NeighborInfo {
    /// `Neighbor range:`
    Range(IpRange),
    /// `Neighbor address:`,本地链路地址后面接 `%接口`。
    Address(IpAddr, Option<String>),
}
#[derive(Clone, PartialEq, Debug)]
pub struct UpInfo {
    pub neighbor_id: RouterId,
    pub local_caps: Caps,
    pub neighbor_caps: Caps,
    /// `Session:` 一行:`external`、`internal multihop route-reflector AS4` 等。
    pub session: String,
    pub source_address: Option<IpAddr>,
    pub hold: TimerInfo,
    pub keepalive: TimerInfo,
    pub send_hold: TimerInfo,
}
/// 接在通用通道信息后面的几行。
#[derive(Clone, PartialEq, Debug)]
pub struct BgpChannelInfo {
    pub af: Af,
    /// `Neighbor GR:` 的 `None` / `Regular` / `Long-lived`;没有平滑重启时不显示。
    pub neighbor_gr: Option<&'static str>,
    /// `LL stale timer:`
    pub stale_timer: Option<TimerInfo>,
    /// `BGP Next hop:`,通道 up 时才显示;两个地址时空格分开。
    pub next_hop: Option<(IpAddr, Option<IpAddr>)>,
    /// `IGP IPv4 table:` / `IGP IPv6 table:`
    pub igp_table_ip4: Option<TableId>,
    pub igp_table_ip6: Option<TableId>,
    /// `Base table:`
    pub base_table: Option<TableId>,
    // 以下 BIRD 没有,给过载保护的状态命令用
    pub intake: Intake,
    pub tx_pending: (usize, usize),
}
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Stats {
    pub rx_messages: u64,
    pub tx_messages: u64,
    pub rx_updates: u64,
    pub tx_updates: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub established: u32,
}
