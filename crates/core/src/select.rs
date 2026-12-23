//! 协议特有的选路规则接入点。路由表只认这个接口,不认识具体协议。
//!
//! 通用规则在路由表里:先比优先级,再比协议类别([`ProtoClass`](crate::ProtoClass) 的
//! 大小),都相同才用这里的规则。

use crate::attrs::{BgpPeer, RouteAttrs, IGP_METRIC_UNKNOWN};
use crate::nexthop::Dest;
use crate::route::RouteSrc;

/// 选路时看到的一条路由。
///
/// **下一跳和 IGP 开销看 `dest`、`igp_metric`,不要看 `attrs` 里的同名字段**:递归路由的
/// 解析结果是分片内共用的,存在路由表里的那份属性没有填。
#[derive(Clone, Copy, Debug)]
pub struct RouteView<'a> {
    pub src: RouteSrc,
    pub attrs: &'a RouteAttrs,
    pub dest: &'a Dest,
    pub igp_metric: u32,
    /// 协议自用的 8 个标志位(BIRD 的 `rte.pflags`),跟着单条路由存,新路由为 0。
    /// 只有 [`RouteOps::recalculate`] 能改。
    pub pflags: u8,
}

/// 不看属性就能拿到的比较依据,见 [`RouteOps::quick`]。
#[derive(Clone, Copy, Debug)]
pub struct Brief<'a> {
    pub rank: u64,
    pub pflags: u8,
    /// 下一跳解析不到。递归路由才填;别的路由由 [`RouteOps::rank`] 给 0,不走捷径。
    pub unreachable: bool,
    /// 解析出来的 IGP 开销。只有递归路由填,别的为 0。
    pub igp_metric: u32,
    /// 来自哪个 BGP 会话。
    pub peer: Option<&'a BgpPeer>,
}

/// `modify_stale` 的结果。
#[derive(Clone, Debug)]
pub enum StaleAction {
    Keep,
    Drop,
    Replace(RouteAttrs),
}

/// 一类协议的选路规则,每个 [`ProtoClass`](crate::ProtoClass) 注册一份;各会话的参数从
/// `attrs.bgp` 之类的地方取。在分片线程里跑,不得阻塞。
pub trait RouteOps: Send + Sync {
    /// `new` 比 `old` 好。一样好时返回假。
    fn better(&self, new: &RouteView<'_>, old: &RouteView<'_>) -> bool;

    /// 把选路最先看的几项压成一个数(只用低 48 位),每份属性只算一次,和属性存在一起。
    /// 0 表示没有。同样的属性必须得到同样的数。不靠递归解析、而下一跳不可达的,必须给 0。
    fn rank(&self, _attrs: &RouteAttrs) -> u64 {
        0
    }

    /// 只凭 [`Brief`] 分得出胜负就给出 [`better`](Self::better) 会给的答案,分不出为 `None`。
    /// 一次更新要比好几回,不必每回把两边的属性都翻出来。
    fn quick(&self, _new: &Brief<'_>, _old: &Brief<'_>) -> Option<bool> {
        None
    }

    /// [`quick`](Self::quick) 分不出时接着比,答案与 [`better`](Self::better) 相同。压好的数打平
    /// 说明前几步都相等,可以从后面接着来。
    fn settle(
        &self,
        new: &RouteView<'_>,
        old: &RouteView<'_>,
        _n: &Brief<'_>,
        _o: &Brief<'_>,
    ) -> bool {
        self.better(new, old)
    }

    /// 两条能不能合并成多下一跳。
    fn mergable(&self, _pri: &RouteView<'_>, _sec: &RouteView<'_>) -> bool {
        false
    }

    /// 作为别的路由的 IGP 时的开销(`rte_igp_metric`)。
    /// 扩展属性 `igp_metric` 和直连路由由路由表先处理。
    fn igp_metric(&self, _r: &RouteView<'_>) -> u32 {
        IGP_METRIC_UNKNOWN
    }

    /// 这条路由变化时要不要调 [`recalculate`](Self::recalculate)。只能看扩展属性以外的部分:
    /// 给的那份里扩展属性不全。
    fn needs_recalculate(&self, _attrs: &RouteAttrs) -> bool {
        false
    }

    /// 比较前的整组预处理(BGP `deterministic med`),对应 `rte_recalculate` 钩子。
    ///
    /// `routes` 是该前缀现有的有效路由,按次序,不含 `new` 和 `old`;`old` 是刚摘下的旧路由。
    /// `pflags` 的改动会写回。返回真表示不能走捷径,必须整组重选。
    fn recalculate(
        &self,
        _routes: &mut [RouteView<'_>],
        _new: Option<&mut RouteView<'_>>,
        _old: Option<&mut RouteView<'_>>,
        _old_best: Option<&RouteView<'_>>,
    ) -> bool {
        false
    }

    /// LLGR:陈旧路由怎么处理。
    fn modify_stale(&self, _attrs: &RouteAttrs) -> StaleAction {
        StaleAction::Keep
    }
}
