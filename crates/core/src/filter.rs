//! 过滤器的执行接口。实现放在 rbird-filter,路由表和协议只依赖这里。

use crate::ids::{ProtoId, RouterId};
use crate::route::Route;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    Accept,
    Reject,
    /// 运行时错误。Bird 的处理是当作拒绝,并记日志。
    Error,
}

/// 过滤器运行时能看到的环境。
#[derive(Clone, Copy, Debug)]
pub struct FilterCtx {
    pub proto: ProtoId,
    pub router_id: RouterId,
}

/// 必须能被多个线程同时调用,不得阻塞、不得做 I/O。
pub trait RouteFilter: Send + Sync {
    /// 可以改 `route` 的属性(写时复制)。返回 `Reject` / `Error` 时,调用方必须丢弃改动。
    fn run(&self, ctx: &FilterCtx, route: &mut Route) -> Verdict;
    /// 两个过滤器是否等价:重配置时等价就不重载。
    fn same(&self, other: &dyn RouteFilter) -> bool;
    fn as_any(&self) -> &dyn std::any::Any;
    /// `show protocols all` 里显示的名字(ACCEPT / REJECT / (unnamed) / 过滤器名)。
    fn name(&self) -> &str;
}
