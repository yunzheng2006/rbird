//! 路由,以及协议与路由表之间传的消息。
//!
//! 这些是传递用的类型;路由表内部另有紧凑的存法(见 `docs/modules/rib.md`)。

use crate::attrs::RouteAttrs;
use crate::flow::FlowPin;
use crate::ids::{ChannelId, ProtoId};
use crate::net::Net;
use crate::time::BTime;
use std::sync::Arc;

/// 路由来源(BIRD 的 `struct rte_src`):最初产生这条路由的协议,加上协议内部的编号。
///
/// 路由表里 (`net`, `src`) 是唯一的键。经 pipe 进别的表时来源不变,只有
/// [`Route::sender`] 变成 pipe 的通道。
///
/// 协议不要自己编 `global`,用 `rbird_rib` 导入句柄的 `source(private)` 取。
#[derive(Clone, Copy, Debug)]
pub struct RouteSrc {
    pub proto: ProtoId,
    /// 协议自定:BGP add-path 收到的 path id,静态路由的序号,其余为 0。
    pub private: u32,
    /// 全局唯一,从 1 开始。BGP add-path 发送时就用它作 path id(与 BIRD 相同)。
    pub global: u32,
}

// `global` 与 (proto, private) 一一对应,只比它就够了。
impl PartialEq for RouteSrc {
    fn eq(&self, o: &Self) -> bool {
        self.global == o.global
    }
}
impl Eq for RouteSrc {}
impl std::hash::Hash for RouteSrc {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        self.global.hash(h)
    }
}

#[derive(Clone, Debug)]
pub struct Route {
    pub net: Net,
    pub src: RouteSrc,
    /// 把它送进这张表的通道。不经 pipe 时就是来源协议自己的通道。
    pub sender: ChannelId,
    /// 含优先级(`attrs.preference`)。
    pub attrs: Arc<RouteAttrs>,
    /// 最近一次变化的时刻。
    pub lastmod: BTime,
    /// 被入方向过滤器拒绝、只因 `import keep filtered` 留着。
    pub filtered: bool,
}

/// 协议 → 路由表。`attrs` 为 `None` 表示撤销。
#[derive(Clone, Debug)]
pub struct RouteUpdate {
    pub net: Net,
    pub src: RouteSrc,
    pub attrs: Option<Arc<RouteAttrs>>,
}

/// 通道要收什么样的变化(BIRD 的 RA_*)。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ExportMode {
    /// 只要最优路由(RA_OPTIMAL)。
    #[default]
    Optimal,
    /// 按优劣次序第一条能过出方向过滤器的(RA_ACCEPTED,BGP `secondary`;要求表 `sorted`)。
    Accepted,
    /// 每条路由(RA_ANY,BGP add-path 发送)。
    Any,
    /// 最优路由合并等价路由的下一跳(RA_MERGED,内核 `merge paths`),参数是下一跳数上限。
    Merged(u8),
}

/// 路由表 → 通道,**已经过出方向过滤器**。
///
/// 同一条目(前缀;`Any` 模式下是前缀加来源)的事件有序。通道处理得慢时,多次变化会合并成
/// 最后一次,所以不带旧路由:要按旧属性去删的(内核的 metric)自己记。
#[derive(Clone, Debug)]
pub struct RouteChange {
    pub net: Net,
    /// 只在 `Any` 模式下有:这个前缀下的哪一条(add-path 用 `src.global` 作 path id)。
    /// 其余模式每个前缀只宣告一条,为 `None`。
    pub path: Option<RouteSrc>,
    /// 要宣告的路由;`None` 是撤销。
    pub new: Option<Route>,
    /// 这一条之前宣告过:与 `new` 同时成立是替换。撤销时必为真。
    pub replaces: bool,
    /// `new` 的下一跳来自哪个共享解析结果,见 [`NhGroup`]。
    pub nh_group: Option<NhGroup>,
    /// flowspec 的 `net` 靠它有效。
    pub pin: Option<FlowPin>,
}

/// 同一编号的路由下一跳必然相同,而且会一起变:内核侧可以据此共用一个下一跳对象。
/// `version` 每变一次加一。过滤器改过下一跳的路由不带编号。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct NhGroup {
    pub id: u32,
    pub version: u32,
}

#[derive(Clone, Debug)]
pub enum ExportEvent {
    Route(RouteChange),
    /// 一次完整下发开始。`initial` 为假表示这是重发(`reload out`、对端要求刷新)。
    FeedBegin {
        feed: u32,
        initial: bool,
    },
    /// 编号为 `feed` 的完整下发已在**所有**分片完成;此后才能发 End-of-RIB。
    /// 下发途中又要求重发时,旧编号不会再有 `FeedEnd`,只有新编号的。
    FeedEnd {
        feed: u32,
    },
}

/// 对一个通道已在表里的路由做的整批操作。和路由更新走同一条队列,先后次序有保证。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ChannelOp {
    /// 开始一轮刷新(`rt_refresh_begin`)。
    RefreshBegin,
    /// 刷新结束:这一轮里没有重新出现过的路由删掉(`rt_refresh_end`)。
    RefreshEnd,
    /// 对这一轮里没有重新出现过的路由调用 `RouteOps::modify_stale`(LLGR,`rt_modify_stale`)。
    ModifyStale,
    /// 已经请对端把路由整份重发,而对端不标明起止(不支持增强刷新)。不影响已有路由,
    /// 只用来判断因内存压力没收的那些补齐了没有。
    ResendBegin,
    /// 整份重发收完了。
    ResendEnd,
    /// 协议停止:删掉这个通道的全部路由。所有分片删完后通知一次。
    Flush,
}
