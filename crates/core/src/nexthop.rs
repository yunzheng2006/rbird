//! 下一跳。标签栈从一开始就在类型里,MPLS 功能后做。

use crate::ids::IfIndex;
use smallvec::SmallVec;
use std::cmp::Ordering;
use std::net::IpAddr;

/// MPLS 标签,只用低 20 位。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Label(pub u32);

#[derive(PartialEq, Eq, Hash, Debug)]
pub struct NextHop {
    /// `None` 表示直连。
    pub gw: Option<IpAddr>,
    pub iface: IfIndex,
    pub onlink: bool,
    /// Bird 语义:实际权重减 1。
    pub weight: u8,
    pub labels: SmallVec<[Label; 2]>,
}

// 每条宣告出去的路由都要复制几回属性,连带复制下一跳。`SmallVec` 自带的复制走通用的逐个追加,
// 只有一个元素、或者空着的时候要多花一百多条指令,所以这两处自己写。
impl Clone for NextHop {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            gw: self.gw,
            iface: self.iface,
            onlink: self.onlink,
            weight: self.weight,
            labels: match self.labels.as_slice() {
                [] => SmallVec::new(),
                l => SmallVec::from_slice(l),
            },
        }
    }
}

impl NextHop {
    pub fn new(gw: Option<IpAddr>, iface: IfIndex) -> Self {
        Self {
            gw,
            iface,
            onlink: false,
            weight: 0,
            labels: SmallVec::new(),
        }
    }

    /// 多下一跳的规定次序(`nest/rt-attr.c`:`nexthop_compare_node()`):
    /// 权重大的在前,再按网关、标签、接口编号。
    pub fn order(&self, o: &Self) -> Ordering {
        fn key(a: &Option<IpAddr>) -> [u8; 16] {
            // BIRD 里 IPv4 地址以映射形式存放,没有网关是全 0
            match a {
                None => [0; 16],
                Some(IpAddr::V4(a)) => a.to_ipv6_mapped().octets(),
                Some(IpAddr::V6(a)) => a.octets(),
            }
        }
        o.weight
            .cmp(&self.weight)
            .then_with(|| key(&self.gw).cmp(&key(&o.gw)))
            .then_with(|| o.labels.len().cmp(&self.labels.len()))
            .then_with(|| o.labels.cmp(&self.labels))
            .then_with(|| self.iface.cmp(&o.iface))
    }
}

/// 多数路由只有一个下一跳。
pub type NextHops = SmallVec<[NextHop; 1]>;

/// 对应 Bird 的 RTD_*。
#[derive(PartialEq, Eq, Hash, Debug, Default)]
pub enum Dest {
    /// 没有下一跳:ROA 一类的表,以及还没解析的递归路由。
    #[default]
    None,
    Unicast(NextHops),
    Blackhole,
    Unreachable,
    Prohibit,
}

impl Clone for Dest {
    #[inline]
    fn clone(&self) -> Self {
        match self {
            Self::None => Self::None,
            Self::Unicast(n) => Self::Unicast(match n.as_slice() {
                [one] => NextHops::from_buf([one.clone()]),
                more => more.iter().cloned().collect(),
            }),
            Self::Blackhole => Self::Blackhole,
            Self::Unreachable => Self::Unreachable,
            Self::Prohibit => Self::Prohibit,
        }
    }
}

impl Dest {
    /// 单个下一跳。
    pub fn via(gw: IpAddr, iface: IfIndex) -> Self {
        Self::Unicast(NextHops::from_iter([NextHop::new(Some(gw), iface)]))
    }
    /// 直连。
    pub fn device(iface: IfIndex) -> Self {
        Self::Unicast(NextHops::from_iter([NextHop::new(None, iface)]))
    }
    /// 多下一跳:按规定次序排好、去重。空的变成 `Unreachable`。
    pub fn multipath(mut nhs: NextHops) -> Self {
        nhs.sort_by(|a, b| a.order(b));
        nhs.dedup_by(|a, b| a.order(b).is_eq());
        if nhs.is_empty() {
            Self::Unreachable
        } else {
            Self::Unicast(nhs)
        }
    }
    /// 每个下一跳的标签栈后面都接上 `extra`;没有标签时就是普通的复制。
    pub fn labelled(&self, extra: &[Label]) -> Self {
        let mut d = self.clone();
        if let (Self::Unicast(v), false) = (&mut d, extra.is_empty()) {
            v.iter_mut().for_each(|h| h.labels.extend_from_slice(extra));
        }
        d
    }
    pub fn next_hops(&self) -> &[NextHop] {
        match self {
            Self::Unicast(n) => n,
            _ => &[],
        }
    }
    /// 有可用的下一跳(`rte_is_reachable`)。
    pub fn is_reachable(&self) -> bool {
        matches!(self, Self::Unicast(_))
    }
    /// `show route` 里的字样(`rta_dest_names`)。
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "",
            Self::Unicast(_) => "unicast",
            Self::Blackhole => "blackhole",
            Self::Unreachable => "unreachable",
            Self::Prohibit => "prohibited",
        }
    }
}
