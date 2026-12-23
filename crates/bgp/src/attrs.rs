//! BGP 对 core 扩展属性表的薄封装:按线路类型号存取。

use rbird_bgp_types::attr;
use rbird_core::*;
use std::net::{IpAddr, Ipv6Addr};

/// 下一跳:主地址和可选的本地链路地址。只有本地链路时主地址是 `::`。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Nh {
    pub addr: IpAddr,
    pub ll: Option<Ipv6Addr>,
}
pub const ZERO6: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);

/// 标准标志加上 `extra` 里的 PARTIAL。
pub fn flags(id: u8, extra: u8) -> AttrFlags {
    let std = attr::known(id).map_or(attr::OPTIONAL | attr::TRANSITIVE, |k| k.1);
    AttrFlags((std | extra & attr::PARTIAL) as u16)
}

pub trait BgpExt {
    fn find(&self, id: u8) -> Option<ExtAttr<'_>>;
    fn put_bgp(&mut self, id: u8, v: AttrRef<'_>);
    fn has(&self, id: u8) -> bool {
        self.find(id).is_some()
    }
    fn u32(&self, id: u8) -> Option<u32> {
        self.find(id)?.value.as_u32()
    }
    fn path(&self) -> Option<&[u8]> {
        match self.find(attr::AS_PATH)?.value {
            AttrRef::AsPath(p) => Some(p),
            _ => None,
        }
    }
    fn clist(&self, id: u8) -> Option<&[u32]> {
        match self.find(id)?.value {
            AttrRef::Clist(l) => Some(l),
            _ => None,
        }
    }
    fn opaque(&self, id: u8) -> Option<&[u8]> {
        match self.find(id)?.value {
            AttrRef::Opaque(b) => Some(b),
            _ => None,
        }
    }
    fn next_hop(&self) -> Option<Nh> {
        nh_get(self.find(attr::NEXT_HOP)?.value)
    }
}

pub fn nh_get(v: AttrRef<'_>) -> Option<Nh> {
    match v {
        AttrRef::NextHop(addr, ll) => Some(Nh { addr, ll }),
        AttrRef::Ip(addr) => Some(Nh { addr, ll: None }),
        _ => None,
    }
}
impl From<Nh> for AttrRef<'_> {
    fn from(n: Nh) -> Self {
        AttrRef::NextHop(n.addr, n.ll)
    }
}

impl BgpExt for ExtAttrs {
    fn find(&self, id: u8) -> Option<ExtAttr<'_>> {
        self.entry(attr::code(id))
    }
    fn put_bgp(&mut self, id: u8, v: AttrRef<'_>) {
        self.put(attr::code(id), flags(id, 0), v)
    }
}
