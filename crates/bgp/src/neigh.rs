//! 在接口快照里找直连邻居(参照 `nest/neighbor.c`)和地址分类(`lib/ip.c`)。

use rbird_core::{IfIndex, Iface};
use std::net::IpAddr;
use std::sync::Arc;

/// 全部接口的只读快照。接口线程整体替换它。
pub type Ifaces = Arc<[Arc<Iface>]>;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Scope {
    Host,
    Link,
    Site,
    Universe,
    Undefined,
}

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
        IpAddr::V4(a) => {
            let [b0, b1, ..] = a.octets();
            match b0 {
                0 => None,
                127 => Some(Scope::Host),
                10 => Some(Scope::Site),
                192 if b1 == 168 => Some(Scope::Site),
                172 if b1 & 0xf0 == 16 => Some(Scope::Site),
                1..=223 => Some(Scope::Universe),
                224..=239 => None,
                _ if a.is_broadcast() => None,
                _ => Some(Scope::Site),
            }
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            match s[0] {
                x if x & 0xe000 == 0x2000 => Some(Scope::Universe),
                x if x & 0xffc0 == 0xfe80 => Some(Scope::Link),
                x if x & 0xffc0 == 0xfec0 || x & 0xfe00 == 0xfc00 => Some(Scope::Site),
                x if x & 0xff00 == 0xff00 => None,
                _ if a.is_loopback() => Some(Scope::Host),
                _ => match a.to_ipv4_mapped().or_else(|| a.to_ipv4()) {
                    Some(v4) => classify_host(IpAddr::V4(v4)),
                    None if s[..4] == [0; 4] => None,
                    None => Some(Scope::Undefined),
                },
            }
        }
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
    if !i.flags.admin_up {
        return None;
    }
    let mut best: Option<(usize, u8, bool)> = None;
    for (n, b) in i.addrs.iter().enumerate() {
        let better = best.is_none_or(|x| b.plen > x.1);
        match b.peer {
            Some(p) if p == a && better => best = Some((n, b.plen, false)),
            Some(_) => {}
            None if in_prefix(a, b.ip, b.plen) && better => {
                if let (IpAddr::V4(x), true) = (a, b.plen < 31) {
                    let host = u32::MAX >> b.plen;
                    let h = u32::from(x) & host;
                    if h == 0 || h == host {
                        return None;
                    }
                }
                best = Some((n, b.plen, false));
            }
            None => {}
        }
    }
    best
}

/// 找直连邻居。`iface` 给定时只看那个接口;`vrf` 非 0 时只看属于它的接口。
pub fn find(
    ifaces: &[Arc<Iface>],
    vrf: IfIndex,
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
            None if vrf != IfIndex(0) && i.master != vrf && i.index != vrf => continue,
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
/// 接口上首选的地址:非本地链路、非辅助地址优先(BIRD 的 `addr4` / `addr6`)。
pub fn preferred(i: &Iface, v4: bool) -> Option<IpAddr> {
    let fits = |a: &&rbird_core::IfaceAddr| a.ip.is_ipv4() == v4 && !is_link_local(a.ip);
    i.addrs
        .iter()
        .find(|a| fits(a) && !a.secondary)
        .or_else(|| i.addrs.iter().find(fits))
        .map(|a| a.ip)
}
pub fn link_local(i: &Iface) -> Option<IpAddr> {
    i.addrs.iter().map(|a| a.ip).find(|a| is_link_local(*a))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rbird_core::{IfaceAddr, IfaceFlags};

    pub fn iface(ix: u32, name: &str, addrs: &[(&str, u8)]) -> Arc<Iface> {
        Arc::new(Iface {
            index: IfIndex(ix),
            name: name.into(),
            mtu: 1500,
            flags: IfaceFlags {
                admin_up: true,
                link_up: true,
                ..Default::default()
            },
            master: IfIndex(0),
            addrs: addrs
                .iter()
                .map(|(a, l)| IfaceAddr {
                    ip: a.parse().unwrap(),
                    plen: *l,
                    peer: None,
                    secondary: false,
                })
                .collect(),
        })
    }

    #[test]
    fn lookup() {
        let l = [
            iface(1, "eth0", &[("192.0.2.1", 24), ("fe80::1", 64)]),
            iface(2, "eth1", &[("192.0.2.129", 25)]),
        ];
        let f = |a: &str, i: Option<u32>| find(&l, IfIndex(0), a.parse().unwrap(), i.map(IfIndex));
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
