//! 过滤器的执行接口。实现放在 rbird-filter,路由表和协议只依赖这里。

use crate::attrs::RtsSource;
use crate::ids::{IfIndex, ProtoId, RouterId, TableId};
use crate::iface::Iface;
use crate::net::Net;
use crate::route::Route;
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    Accept,
    Reject,
    /// 运行时错误。BIRD 的处理是当作拒绝,并记日志。
    Error,
}

/// `roa_check()` 的结果,数值与 BIRD 的 ROA_* 相同。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum RoaResult {
    Unknown = 0,
    Valid = 1,
    Invalid = 2,
}

/// 过滤器要查的外部状态。全部是读快照,不得等锁太久、不得做 I/O。
///
/// 每个线程各有自己的实例(里面有缓存),所以不要求 `Sync`。
pub trait FilterEnv {
    /// `net` 必须是 `Ip4` / `Ip6`;表类型不符或表不存在时返回 `Unknown`。
    fn roa_check(&self, table: TableId, net: &Net, asn: u32) -> RoaResult;
    /// 过滤器里的 `proto`:路由最初来源协议的名字。
    fn proto_name(&self, proto: ProtoId) -> Option<Arc<str>>;
    fn iface(&self, index: IfIndex) -> Option<Arc<Iface>>;
    fn iface_by_name(&self, name: &str) -> Option<Arc<Iface>>;
    /// 过滤器给 `gw` 赋值时找出接口,对应 `neigh_find()`:地址落在哪个接口的直连网段。
    /// `iface` 为 `Some` 时只看这个接口(本地链路地址、`onlink`)。
    /// 找不到,或者是本机自己的地址,返回 `None`。
    fn neighbor(&self, ip: IpAddr, iface: Option<IfIndex>, onlink: bool) -> Option<IfIndex>;
}

/// 过滤器运行时能看到的环境。
#[derive(Clone, Copy)]
pub struct FilterCtx<'a> {
    /// 过滤器所属通道的协议(日志里用;路由来源协议看 `route.src.proto`)。
    pub proto: ProtoId,
    pub router_id: RouterId,
    /// `show route` 等场合:不输出 `print`、不记运行时错误(BIRD 的 `FF_SILENT`)。
    pub silent: bool,
    pub env: &'a dyn FilterEnv,
}

/// 必须能被多个线程同时调用,不得阻塞、不得做 I/O。
pub trait RouteFilter: Send + Sync {
    /// 可以改 `route.attrs`(`Arc::make_mut`,写时复制);其余字段不得改。
    /// 返回 `Reject` 时也要把已经做的改动留在 `route` 里:`import keep filtered` 存的就是
    /// 改过的样子(`rte_update2()` 把 `&new` 交给 `f_run()`,之后只加 `REF_FILTERED`)。
    /// 其余场合由调用方丢弃。
    fn run(&self, ctx: &FilterCtx<'_>, route: &mut Route) -> Verdict;
    /// 两个过滤器是否等价:重配置时等价就不重载。
    fn same(&self, other: &dyn RouteFilter) -> bool;
    fn as_any(&self) -> &dyn std::any::Any;
    /// `show protocols all` 里显示的名字(ACCEPT / REJECT / (unnamed) / 过滤器名)。
    fn name(&self) -> &str;
    /// 用到哪些 ROA 表:这些表变了,要重载用到它的通道(`rpki reload`)。
    fn roa_tables(&self) -> &[TableId] {
        &[]
    }
    /// 只凭 `source` 是 `s` 就能断定必被拒绝,而且过程中不写日志、不会出错。
    /// 宁可答假:答假只是慢一点,答错会少宣告路由。
    fn rejects_source(&self, _s: RtsSource) -> bool {
        false
    }
}
