//! 同一个对端同时只能有一个 BGP 会话在跑(`nest/locks.c`)。后来的等着,前一个停下才轮到它,先来先得。

use rbird_bgp::config::{BgpConfig, IpRange};
use rbird_bgp::neigh::Vrf;
use rbird_core::{IfIndex, ProtoId};
use std::net::IpAddr;

/// 对端或地址段、本地地址、端口、接口、VRF、是不是动态邻居(只有一个地址的地址段不能与它生成的会话相争)。
pub type Key = (
    Option<IpRange>,
    Option<IpAddr>,
    u16,
    Option<String>,
    IfIndex,
    bool,
);

/// 会话的键(`bgp_start`)。写了接口就不看 VRF。`remote`:动态邻居生成的会话的对端。
pub fn lock_key(c: &BgpConfig, vrf: Vrf, remote: Option<IpAddr>) -> Key {
    let remote = remote.or(c.remote_ip);
    let host = |a: IpAddr| IpRange {
        addr: a,
        len: if a.is_ipv4() { 32 } else { 128 },
    };
    let vrf = match c.iface {
        Some(_) => IfIndex(0),
        None => vrf.map(Option::unwrap_or_default).unwrap_or_default(),
    };
    (
        remote.map(host).or(c.remote_range),
        c.local_ip,
        c.remote_port,
        c.iface.clone(),
        vrf,
        remote.is_none(),
    )
}

struct Lock {
    who: ProtoId,
    key: Key,
    held: bool,
}

#[derive(Default)]
pub struct Locks(Vec<Lock>);

/// 本地地址有一边没写就算相同(`ipa_equal_wildcard`),其余要一样。
fn same(a: &Key, b: &Key) -> bool {
    a.0 == b.0
        && (a.1 == b.1 || a.1.is_none() || b.1.is_none())
        && a.2 == b.2
        && a.3 == b.3
        && a.4 == b.4
        && a.5 == b.5
}

impl Locks {
    /// 返回真:马上就拿到了。
    pub fn acquire(&mut self, who: ProtoId, key: Key) -> bool {
        self.0.retain(|l| l.who != who);
        let held = !self.0.iter().any(|l| same(&l.key, &key));
        self.0.push(Lock { who, key, held });
        held
    }

    /// 返回因此轮到的会话。
    pub fn release(&mut self, who: ProtoId) -> Vec<ProtoId> {
        let n = self.0.len();
        self.0.retain(|l| l.who != who);
        let mut next = Vec::new();
        if self.0.len() == n {
            return next;
        }
        for i in 0..self.0.len() {
            let (before, rest) = self.0.split_at_mut(i);
            let Some(l) = rest.first_mut() else { break };
            if !l.held && !before.iter().any(|b| same(&b.key, &l.key)) {
                l.held = true;
                next.push(l.who);
            }
        }
        next
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(remote: &str, local: Option<&str>) -> Key {
        let addr: IpAddr = remote.parse().unwrap();
        let r = IpRange { addr, len: 32 };
        let local = local.map(|l| l.parse().unwrap());
        (Some(r), local, 179, None, IfIndex(0), false)
    }

    #[test]
    fn one_session_per_peer_in_order_of_arrival() {
        let (a, b, c, d) = (ProtoId(1), ProtoId(2), ProtoId(3), ProtoId(4));
        let mut l = Locks::default();
        assert!(l.acquire(a, key("192.0.2.1", None)));
        assert!(!l.acquire(b, key("192.0.2.1", Some("192.0.2.9"))));
        assert!(!l.acquire(c, key("192.0.2.1", None)));
        assert!(l.acquire(d, key("192.0.2.2", None)), "不同对端互不相干");
        assert!(l.release(d).is_empty());
        // 等着的放弃了,不影响拿着的
        assert!(l.release(b).is_empty());
        assert_eq!(l.release(a), [c]);
        assert!(l.release(a).is_empty());
        assert!(l.release(c).is_empty());
    }

    #[test]
    fn different_local_addresses_can_coexist() {
        let mut l = Locks::default();
        assert!(l.acquire(ProtoId(1), key("192.0.2.1", Some("192.0.2.8"))));
        assert!(l.acquire(ProtoId(2), key("192.0.2.1", Some("192.0.2.9"))));
        assert!(!l.acquire(ProtoId(3), key("192.0.2.1", None)));
        assert!(l.release(ProtoId(1)).is_empty(), "还和第二个冲突");
        assert_eq!(l.release(ProtoId(2)), [ProtoId(3)]);
    }
}
