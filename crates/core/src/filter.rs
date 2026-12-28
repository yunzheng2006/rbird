//! 过滤器的执行接口。实现放在 rbird-filter,路由表和协议只依赖这里。

use crate::attrs::{AttrCode, RtsSource};
use crate::ext::{AttrRef, ExtAttrs};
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

/// 一张 ASPA 表此刻的样子。
pub trait AspaTable {
    /// `asn` 登记的提供者逐份交给 `each`(每个来源一份,从小到大);一份登记也没有返回假。
    fn providers(&self, asn: u32, each: &mut dyn FnMut(&[u32])) -> bool;
}

/// 空表。
pub struct NoAspa;
impl AspaTable for NoAspa {
    fn providers(&self, _: u32, _: &mut dyn FnMut(&[u32])) -> bool {
        false
    }
}

/// 过滤器要查的外部状态。全部是读快照,不得等锁太久、不得做 I/O。
///
/// 每个线程各有自己的实例(里面有缓存),所以不要求 `Sync`。
pub trait FilterEnv {
    /// `net` 必须是 `Ip4` / `Ip6`;表类型不符或表不存在时返回 `Unknown`。
    fn roa_check(&self, table: TableId, net: &Net, asn: u32) -> RoaResult;
    /// 拿 ASPA 表来判一条 AS 路径。`judge` 从头到尾看的是同一份表;表不存在时给空表。
    /// 结果的数值与 BIRD 的 `ASPA_*` 相同,正好和 [`RoaResult`] 一样。
    fn with_aspa(
        &self,
        _table: TableId,
        judge: &mut dyn FnMut(&dyn AspaTable) -> RoaResult,
    ) -> RoaResult {
        judge(&NoAspa)
    }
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
    /// 路由至少要中其中一条才可能被收下;一条都不中的必定被拒绝,而且过程中不写日志、不会出错,
    /// 与下一跳、度量、ROA 都无关。空的表示什么都不收。说不准时答 `None`。
    /// `v6`:只用在 IPv6 路由上,否则只用在 IPv4 上。
    fn clues(&self, _v6: bool) -> Option<Vec<Clue>> {
        None
    }
    /// 只凭 `source` 是 `s` 就能断定必被拒绝,而且过程中不写日志、不会出错。
    /// 宁可答假:答假只是慢一点,答错会少宣告路由。
    fn rejects_source(&self, _s: RtsSource) -> bool {
        false
    }
}

/// 前缀集合。
pub trait ClueSet: Send + Sync {
    fn has(&self, n: &Net) -> bool;
}

/// 见 [`RouteFilter::clues`]。
#[derive(Clone)]
pub enum Clue {
    /// 属性里有这个团体。
    Community(AttrCode, u32),
    Ext(AttrCode, u64),
    Large(AttrCode, [u32; 3]),
    /// 前缀在集合里。
    Set(Arc<dyn ClueSet>),
    Net(Net),
}
impl Clue {
    pub fn same(&self, o: &Self) -> bool {
        match (self, o) {
            (Self::Community(a, x), Self::Community(b, y)) => (a, x) == (b, y),
            (Self::Ext(a, x), Self::Ext(b, y)) => (a, x) == (b, y),
            (Self::Large(a, x), Self::Large(b, y)) => (a, x) == (b, y),
            // 只认同一块内存,不逐项比
            (Self::Set(a), Self::Set(b)) => std::ptr::addr_eq(Arc::as_ptr(a), Arc::as_ptr(b)),
            (Self::Net(a), Self::Net(b)) => a == b,
            _ => false,
        }
    }
    /// 路由中了没有。
    pub fn hits(&self, n: &Net, a: &ExtAttrs) -> bool {
        match self {
            Self::Community(c, x) => {
                matches!(a.get(*c), Some(AttrRef::Clist(l)) if l.contains(x))
            }
            Self::Ext(c, x) => {
                matches!(a.get(*c), Some(AttrRef::Eclist(l)) if l.iter().any(|y| y == *x))
            }
            Self::Large(c, x) => {
                matches!(a.get(*c), Some(AttrRef::Lclist(l)) if l.contains(x))
            }
            Self::Set(s) => s.has(n),
            Self::Net(x) => x == n,
        }
    }
}
impl std::fmt::Debug for Clue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Community(_, x) => write!(f, "({},{})", x >> 16, x & 0xffff),
            Self::Ext(_, x) => write!(f, "ec {x:x}"),
            Self::Large(_, [a, b, c]) => write!(f, "({a},{b},{c})"),
            Self::Set(s) => write!(f, "net in {:p}", Arc::as_ptr(s)),
            Self::Net(n) => write!(f, "net {n}"),
        }
    }
}
