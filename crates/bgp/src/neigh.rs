//! 在接口快照里找直连邻居(参照 `nest/neighbor.c`)和地址分类(`lib/ip.c`)。

use rbird_core::net::{host_scope4, host_scope6};
use rbird_core::{AddrKind, IfIndex, Iface, Scope};
use std::net::IpAddr;
use std::sync::Arc;

/// 全部接口的只读快照。接口线程整体替换它。
pub type Ifaces = Arc<[Arc<Iface>]>;

pub fn is_link_local(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(a) if a.segments()[0] & 0xffc0 == 0xfe80)
}

pub(crate) fn in_prefix(ip: IpAddr, net: IpAddr, len: u8) -> bool {
    fn same(a: u128, b: u128, bits: u32, len: u8) -> bool {
        len as u32 <= bits && (len == 0 || (a ^ b) >> (bits - len as u32) == 0)
    }
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => same(u32::from(a).into(), u32::from(b).into(), 32, len),
        (IpAddr::V6(a), IpAddr::V6(b)) => same(a.into(), b.into(), 128, len),
        _ => false,
    }
}

/// 可以当邻居的单播地址返回范围;组播、广播、非法地址返回 `None`。
pub fn classify_host(ip: IpAddr) -> Option<Scope> {
    match ip {
        IpAddr::V4(a) => host_scope4(a),
        IpAddr::V6(a) => host_scope6(a),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Neighbor {
    pub iface: IfIndex,
    pub link_up: bool,
    /// 这个地址是本机自己的。
    pub is_local: bool,
    /// 我方在这个网段上的地址。
    pub local_addr: IpAddr,
}

/// `if_connected()`:地址在这个接口上是否直连。返回匹配的地址下标和它的前缀长度。
fn connected(a: IpAddr, i: &Iface) -> Option<(usize, u8, bool)> {
    if let Some(n) = i.addrs.iter().position(|b| b.ip == a) {
        return Some((n, i.addrs[n].plen, true));
    }
    if !i.flags.up {
        return None;
    }
    let mut best: Option<(usize, u8, bool)> = None;
    for (n, b) in i.addrs.iter().enumerate() {
        let hit = match b.kind {
            AddrKind::Peer => b.peer == Some(a),
            _ => b.contains(a),
        };
        if !hit || best.is_some_and(|x| b.plen <= x.1) {
            continue;
        }
        // IPv4 的网络地址和广播地址不能当邻居
        if a.is_ipv4() && b.plen < 31 && (a == b.prefix || Some(a) == b.brd) {
            return None;
        }
        best = Some((n, b.plen, false));
    }
    best
}

/// 会话所属 VRF:外层 `None` 是没配置(不限),`Some(None)` 是 `vrf default`。
pub type Vrf = Option<Option<IfIndex>>;

/// 找直连邻居。`iface` 给定时只看那个接口;没给接口时按 `vrf` 限制。
pub fn find(
    ifaces: &[Arc<Iface>],
    vrf: Vrf,
    a: IpAddr,
    iface: Option<IfIndex>,
) -> Option<Neighbor> {
    match classify_host(a)? {
        Scope::Host => return None,
        Scope::Link if iface.is_none() => return None,
        _ => {}
    }
    let mut best: Option<(&Iface, (usize, u8, bool))> = None;
    for i in ifaces {
        match iface {
            Some(x) if x != i.index => continue,
            None if vrf.is_some_and(|v| !i.in_vrf(v)) => continue,
            _ => {}
        }
        let Some(m) = connected(a, i) else { continue };
        // 本机地址优先,其次前缀更长的
        if best.is_none_or(|(_, b)| (m.2, m.1) > (b.2, b.1)) {
            best = Some((i, m));
        }
    }
    best.map(|(i, m)| Neighbor {
        iface: i.index,
        link_up: i.flags.link_up,
        is_local: m.2,
        local_addr: i.addrs[m.0].ip,
    })
}

pub fn by_name<'a>(ifaces: &'a [Arc<Iface>], name: &str) -> Option<&'a Arc<Iface>> {
    ifaces.iter().find(|i| i.name == name)
}
pub fn by_index(ifaces: &[Arc<Iface>], ix: IfIndex) -> Option<&Arc<Iface>> {
    ifaces.iter().find(|i| i.index == ix)
}
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rbird_core::{IfaceAddr, IfaceFlags};

    pub fn iface(ix: u32, name: &str, addrs: &[(&str, u8)]) -> Arc<Iface> {
        let one = |(a, l): &(&str, u8)| {
            let mut a = IfaceAddr::new(a.parse().unwrap(), *l, None);
            if let IpAddr::V4(x) = a.prefix {
                a.brd = Some(std::net::Ipv4Addr::from(u32::from(x) | u32::MAX >> *l).into());
            }
            a.primary = true;
            a
        };
        let up = IfaceFlags {
            up: true,
            admin_up: true,
            link_up: true,
            ..Default::default()
        };
        Arc::new(Iface {
            index: IfIndex(ix),
            name: name.into(),
            flags: up,
            addrs: addrs.iter().map(one).collect(),
            ..Default::default()
        })
    }

    #[test]
    fn lookup() {
        let l = [
            iface(1, "eth0", &[("192.0.2.1", 24), ("fe80::1", 64)]),
            iface(2, "eth1", &[("192.0.2.129", 25)]),
        ];
        let f = |a: &str, i: Option<u32>| find(&l, None, a.parse().unwrap(), i.map(IfIndex));
        assert_eq!(f("192.0.2.2", None).unwrap().iface, IfIndex(1));
        assert_eq!(f("192.0.2.130", None).unwrap().iface, IfIndex(2));
        assert!(f("192.0.2.1", None).unwrap().is_local);
        assert!(f("192.0.2.0", None).is_none());
        assert!(f("192.0.2.255", Some(1)).is_none());
        assert!(f("198.51.100.1", None).is_none());
        assert!(f("fe80::2", None).is_none());
        assert_eq!(f("fe80::2", Some(1)).unwrap().iface, IfIndex(1));
        assert!(f("127.0.0.1", None).is_none());
    }
}
