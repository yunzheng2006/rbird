//! 下一跳。标签栈从一开始就在类型里,MPLS 功能后做。

use crate::ids::IfIndex;
use smallvec::SmallVec;
use std::net::IpAddr;

/// MPLS 标签,只用低 20 位。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Label(pub u32);

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct NextHop {
    /// `None` 表示直连。
    pub gw: Option<IpAddr>,
    pub iface: IfIndex,
    pub onlink: bool,
    /// Bird 语义:实际权重减 1。
    pub weight: u8,
    pub labels: SmallVec<[Label; 2]>,
}

/// 多数路由只有一个下一跳。
pub type NextHops = SmallVec<[NextHop; 1]>;

/// 对应 Bird 的 RTD_*。
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum Dest {
    None,
    Unicast(NextHops),
    Blackhole,
    Unreachable,
    Prohibit,
}
