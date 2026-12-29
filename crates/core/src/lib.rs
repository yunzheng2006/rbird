//! 各模块共用的类型与接口。这里只放数据和约定,不放协议逻辑,也不碰套接字和内核。
//! 改动这个 crate 会影响所有人:只由路由表负责人合入。

pub mod attrs;
pub mod ext;
pub mod filter;
pub mod flow;
pub mod ids;
pub mod iface;
pub mod mpls;
pub mod net;
pub mod nexthop;
pub mod pressure;
pub mod proto;
pub mod route;
pub mod secret;
pub mod select;
pub mod time;

pub use attrs::{
    AttrCode, BgpPeer, FlowRule, Mpls, PeerRef, Recursive, RouteAttrs, RtsSource,
    IGP_METRIC_UNKNOWN,
};
pub use ext::{AttrFlags, AttrRef, AttrValue, Bare, EcSlice, ExtAttr, ExtAttrs, ExtBuilder};
pub use filter::{
    AspaTable, Clue, ClueSet, FilterCtx, FilterEnv, NoAspa, RoaResult, RouteFilter, Verdict,
};
pub use ids::*;
pub use iface::{AddrKind, Iface, IfaceAddr, IfaceEvent, IfaceFlags};
pub use net::{Net, NetType, Prefix4, Prefix6, Rd, Scope};
pub use nexthop::{Dest, Label, NextHop, NextHops};
pub use pressure::{MemAccount, Pressure, PressureLevel};
pub use proto::{ChannelState, ProtoClass, ProtoState};
pub use route::{
    ChannelOp, ExportEvent, ExportMode, NhGroup, Route, RouteChange, RouteSrc, RouteUpdate,
};
pub use secret::Secret;
pub use select::{Brief, RouteOps, RouteView, StaleAction};
pub use time::BTime;

#[cfg(test)]
mod tests {
    /// 每份属性都要付的固定开销;变大要有理由。
    ///
    /// 136 加上 `Arc` 的两个计数是 152,glibc 按"申请量加 8、向上取整到 16"给 160,和 128 时同一档。
    /// 现在各字段合计 129;超过 136 就跳到 176,每份都多付 16 字节。
    #[test]
    fn attrs_stay_small() {
        assert!(std::mem::size_of::<super::RouteAttrs>() <= 136);
    }
}
