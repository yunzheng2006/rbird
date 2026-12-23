//! 路由属性。多条路由共用同一份(`Arc`),由路由表侧去重。

use crate::nexthop::Dest;
use crate::route::RtsSource;
use std::net::IpAddr;
use std::sync::Arc;

/// 扩展属性编号,取值与 Bird 的 `EA_CODE(proto, id)` 相同,便于对照。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct AttrCode(pub u16);

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum AttrValue {
    U32(u32),
    Ip(IpAddr),
    RouterId(crate::ids::RouterId),
    /// AS 路径,线路格式(4 字节 ASN)。
    AsPath(Arc<[u8]>),
    /// 普通团体。
    Clist(Arc<[u32]>),
    /// 扩展团体。
    Eclist(Arc<[u64]>),
    /// 大团体。
    Lclist(Arc<[[u32; 3]]>),
    Opaque(Arc<[u8]>),
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct RouteAttrs {
    pub source: RtsSource,
    pub dest: Dest,
    /// 学到这条路由的邻居。
    pub from: Option<IpAddr>,
    /// 递归下一跳算出的 IGP 开销;`u32::MAX` 表示未知。
    pub igp_metric: u32,
    /// 需要按另一张表解析的下一跳;解析结果写在 `dest`。
    pub recursive_via: Option<IpAddr>,
    /// 按编号升序,不重复。
    pub ext: Vec<(AttrCode, AttrValue)>,
}

impl RouteAttrs {
    pub fn get(&self, code: AttrCode) -> Option<&AttrValue> {
        self.ext
            .binary_search_by_key(&code, |e| e.0)
            .ok()
            .map(|i| &self.ext[i].1)
    }
    pub fn set(&mut self, code: AttrCode, v: AttrValue) {
        match self.ext.binary_search_by_key(&code, |e| e.0) {
            Ok(i) => self.ext[i].1 = v,
            Err(i) => self.ext.insert(i, (code, v)),
        }
    }
    pub fn unset(&mut self, code: AttrCode) {
        if let Ok(i) = self.ext.binary_search_by_key(&code, |e| e.0) {
            self.ext.remove(i);
        }
    }
}
