//! 路由,以及协议与路由表之间传的消息。

use crate::attrs::RouteAttrs;
use crate::ids::{ChannelId, ProtoId, SrcId};
use crate::net::Net;
use crate::time::BTime;
use std::sync::Arc;

/// 对应 Bird 的 RTS_*。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum RtsSource {
    Static = 1,
    Inherit = 2,
    Device = 3,
    StaticDevice = 4,
    Redirect = 5,
    Ospf = 7,
    OspfIa = 8,
    OspfExt1 = 9,
    OspfExt2 = 10,
    Bgp = 11,
    Pipe = 12,
    Rpki = 14,
    L3vpn = 16,
}

/// 一条路由由谁发来。同一 (`net`, `origin`) 只会有一条。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct RouteOrigin {
    pub proto: ProtoId,
    pub channel: ChannelId,
    pub src: SrcId,
}

#[derive(Clone, Debug)]
pub struct Route {
    pub net: Net,
    pub origin: RouteOrigin,
    pub attrs: Arc<RouteAttrs>,
    pub preference: u16,
    /// 最近一次变化的时刻。
    pub lastmod: BTime,
    /// 被入方向过滤器拒绝、只因 `import keep filtered` 留着。
    pub filtered: bool,
}

/// 协议 → 路由表。`route` 为 `None` 表示撤销。
#[derive(Clone, Debug)]
pub struct RouteUpdate {
    pub net: Net,
    pub origin: RouteOrigin,
    pub route: Option<Route>,
}

/// 路由表 → 通道。同一前缀的事件保证有序;不同前缀之间不保证。
#[derive(Clone, Debug)]
pub enum ExportEvent {
    /// 最优路由变化。两者都有 = 替换,只有 `old` = 撤销。
    Best {
        net: Net,
        new: Option<Route>,
        old: Option<Route>,
    },
    /// 一次完整下发(启动、重载)里属于某个分片的部分已经发完。
    FeedEnd { shard: u16, shards: u16 },
}
