//! 各模块共用的类型与接口。这里只放数据和约定,不放协议逻辑,也不碰套接字和内核。
//! 改动这个 crate 会影响所有人:只由路由表负责人合入。

pub mod attrs;
pub mod filter;
pub mod ids;
pub mod iface;
pub mod net;
pub mod nexthop;
pub mod proto;
pub mod route;
pub mod time;

pub use attrs::{AttrCode, AttrValue, RouteAttrs};
pub use filter::{FilterCtx, RouteFilter, Verdict};
pub use ids::*;
pub use iface::{Iface, IfaceAddr, IfaceEvent, IfaceFlags};
pub use net::{Net, NetType, Prefix4, Prefix6};
pub use nexthop::{Dest, Label, NextHop, NextHops};
pub use proto::{ChannelState, ProtoState};
pub use route::{ExportEvent, Route, RouteOrigin, RouteUpdate, RtsSource};
