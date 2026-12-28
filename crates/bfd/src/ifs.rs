//! 接口表与接口匹配,BFD 与 OSPF 共用。对照 bird 的 `nest/iface.c`、`nest/neighbor.c`、`lib/ip.c`。

use rbird_core::net::{host_scope4, host_scope6};
use rbird_core::{IfIndex, Iface, IfaceAddr, IfaceEvent, Net, Prefix4, Prefix6};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

pub const SCOPE_HOST: i32 = 0;
pub const SCOPE_LINK: i32 = 1;

/// 地址的范围;不能当主机地址用的(0/8、组播、广播)返回 `None`。
pub fn scope(a: IpAddr) -> Option<i32> {
    match a {
        IpAddr::V4(a) => host_scope4(a),
        IpAddr::V6(a) => host_scope6(a),
    }
    .map(|s| s as i32)
}

pub fn is_link_local(a: IpAddr) -> bool {
    matches!(a, IpAddr::V6(a) if a.segments()[0] & 0xffc0 == 0xfe80)
}

fn max_len(a: IpAddr) -> u8 {
    if a.is_ipv4() {
        32
    } else {
        128
    }
}

/// 由地址和长度得到网段,主机位清零。
pub fn net_of(a: IpAddr, len: u8) -> Option<Net> {
    match a {
        IpAddr::V4(a) => Prefix4::masked(a, len).map(Net::Ip4),
        IpAddr::V6(a) => Prefix6::masked(a, len).map(Net::Ip6),
    }
}

pub fn net_addr(n: &Net) -> IpAddr {
    match n {
        Net::Ip4(p) => p.addr().into(),
        Net::Ip6(p) => p.addr().into(),
        _ => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
    }
}

pub fn net_len(n: &Net) -> u8 {
    match n {
        Net::Ip4(p) => p.plen(),
        Net::Ip6(p) => p.plen(),
        _ => 0,
    }
}

/// `a` 是否在 `n` 里;地址族不同为否。
pub fn in_net(a: IpAddr, n: &Net) -> bool {
    match (a, n) {
        (IpAddr::V4(a), Net::Ip4(p)) => Prefix4::masked(a, 32).is_some_and(|x| p.contains(x)),
        (IpAddr::V6(a), Net::Ip6(p)) => Prefix6::masked(a, 128).is_some_and(|x| p.contains(x)),
        _ => false,
    }
}

/// bird 从 netlink 地址推出来的那些性质(`nl_parse_addr4/6`)。
pub trait AddrExt {
    /// IA_PEER:/32(/128)且对端与本端不同。
    fn is_peer(&self) -> bool;
    /// IA_HOST:/32(/128)且没有对端。
    fn is_host(&self) -> bool;
    /// 所在网段;对端地址的网段是"对端/32"。
    fn prefix(&self) -> Net;
    /// 对端地址:IA_PEER 的对端,或 /30、/31、/127 里的另一个地址。
    fn opposite(&self) -> Option<IpAddr>;
    fn scope(&self) -> i32;
}

impl AddrExt for IfaceAddr {
    fn is_peer(&self) -> bool {
        self.plen >= max_len(self.ip) && self.peer.is_some_and(|p| p != self.ip)
    }
    fn is_host(&self) -> bool {
        self.plen >= max_len(self.ip) && !self.is_peer()
    }
    fn prefix(&self) -> Net {
        let a = match self.peer {
            Some(p) if self.is_peer() => p,
            _ => self.ip,
        };
        net_of(a, self.plen.min(max_len(a))).unwrap_or(Net::Mpls(0))
    }
    fn opposite(&self) -> Option<IpAddr> {
        if self.is_peer() {
            return self.peer;
        }
        match self.ip {
            IpAddr::V4(a) if self.plen == 31 => Some(IpAddr::V4((u32::from(a) ^ 1).into())),
            IpAddr::V4(a) if self.plen == 30 => Some(IpAddr::V4((u32::from(a) ^ 3).into())),
            IpAddr::V6(a) if self.plen == 127 => Some(IpAddr::V6((u128::from(a) ^ 1).into())),
            _ => None,
        }
    }
    fn scope(&self) -> i32 {
        scope(self.ip).unwrap_or(-1)
    }
}

/// 地址有没有变(`ifa_update()`);是不是首选不算。
fn same_addr(a: &IfaceAddr, b: &IfaceAddr) -> bool {
    let k = |a: &IfaceAddr| (a.ip, a.plen, a.prefix, a.peer, a.brd, a.secondary);
    k(a) == k(b)
}

/// 一次接口事件拆成的单步变化,次序与 bird 的 `if_notify_change` 一致。
#[derive(Clone, Debug)]
pub enum IfChange {
    AddrDown(IfIndex, IfaceAddr),
    Down(IfIndex),
    Up(IfIndex),
    Mtu(IfIndex),
    Link(IfIndex),
    AddrUp(IfIndex, IfaceAddr),
}

/// 本模块自己的一份接口表(只含所属 VRF 内的接口)。
#[derive(Default, Debug)]
pub struct IfTable {
    ifs: BTreeMap<IfIndex, Arc<Iface>>,
    vrf: Option<IfIndex>,
}

impl IfTable {
    /// `vrf`:`None` 不限;`Some(0)` 只用默认 VRF;其余是 VRF 主设备编号。
    pub fn new(vrf: Option<IfIndex>) -> Self {
        IfTable {
            ifs: BTreeMap::new(),
            vrf,
        }
    }

    pub fn get(&self, i: IfIndex) -> Option<&Arc<Iface>> {
        self.ifs.get(&i)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Arc<Iface>> {
        self.ifs.values()
    }

    pub fn name(&self, i: IfIndex) -> &str {
        self.ifs.get(&i).map_or("?", |i| &i.name)
    }

    /// 更新接口表并给出要按次序处理的变化。返回时表里已是新状态。
    pub fn apply(&mut self, ev: &IfaceEvent) -> Vec<IfChange> {
        let mut out = Vec::new();
        let new = match ev {
            IfaceEvent::ScanEnd => return out,
            IfaceEvent::Gone(i) => {
                if let Some(old) = self.ifs.remove(i) {
                    Self::down(&old, &mut out);
                }
                return out;
            }
            IfaceEvent::Update(n) => n,
        };
        // VRF 设备只属于它自己那个 VRF,不属于默认的
        let other = |v: IfIndex| !new.in_vrf(Some(v).filter(|v| v.0 != 0));
        if self.vrf.is_some_and(other) {
            if let Some(old) = self.ifs.remove(&new.index) {
                Self::down(&old, &mut out);
            }
            return out;
        }
        let ix = new.index;
        let Some(old) = self.ifs.insert(ix, new.clone()) else {
            Self::up(new, &mut out);
            return out;
        };
        let mut f = old.flags;
        f.up = new.flags.up;
        f.admin_up = new.flags.admin_up;
        f.link_up = new.flags.link_up;
        if f != new.flags || old.name != new.name || old.master != new.master {
            // IF_CHANGE_TOO_MUCH:当作先下线再上线
            Self::down(&old, &mut out);
            Self::up(new, &mut out);
            return out;
        }
        match (old.flags.up, new.flags.up) {
            (true, false) => {
                Self::down(&old, &mut out);
                return out;
            }
            (false, true) => {
                Self::up(new, &mut out);
                return out;
            }
            (false, false) => return out,
            _ => {}
        }
        if old.mtu != new.mtu {
            out.push(IfChange::Mtu(ix));
        }
        if old.flags.link_up != new.flags.link_up {
            out.push(IfChange::Link(ix));
        }
        let gone = |a: &&IfaceAddr| !new.addrs.iter().any(|b| same_addr(a, b));
        for a in old.addrs.iter().filter(gone) {
            out.push(IfChange::AddrDown(ix, a.clone()));
        }
        let fresh = |a: &&IfaceAddr| !old.addrs.iter().any(|b| same_addr(a, b));
        for a in new.addrs.iter().filter(fresh) {
            out.push(IfChange::AddrUp(ix, a.clone()));
        }
        out
    }

    fn down(i: &Iface, out: &mut Vec<IfChange>) {
        if i.flags.up {
            out.extend(
                i.addrs
                    .iter()
                    .map(|a| IfChange::AddrDown(i.index, a.clone())),
            );
            out.push(IfChange::Down(i.index));
        }
    }

    fn up(i: &Iface, out: &mut Vec<IfChange>) {
        if i.flags.up {
            out.push(IfChange::Up(i.index));
            out.extend(i.addrs.iter().map(|a| IfChange::AddrUp(i.index, a.clone())));
        }
    }

    /// `a` 是否直连在接口 `i` 上:返回范围(本机地址为 [`SCOPE_HOST`])和所属的接口地址。
    /// 对照 `if_connected()`。
    pub fn connected(
        &self,
        a: IpAddr,
        i: &Iface,
        onlink: bool,
    ) -> Option<(i32, Option<IfaceAddr>)> {
        if let Some(b) = i.addrs.iter().find(|b| b.ip == a) {
            return Some((SCOPE_HOST, Some(b.clone())));
        }
        if !i.flags.up {
            return None;
        }
        let mut best: Option<&IfaceAddr> = None;
        for b in &i.addrs {
            let hit = if b.is_peer() {
                b.peer == Some(a)
            } else {
                in_net(a, &b.prefix())
            };
            if !hit || best.is_some_and(|x| b.plen <= x.plen) {
                continue;
            }
            if let (IpAddr::V4(x), Net::Ip4(p), false) = (a, b.prefix(), b.is_peer()) {
                // 网络号和广播地址不能当邻居
                let bits = u32::from(x);
                let host = !(u32::MAX.checked_shl(32 - p.plen() as u32).unwrap_or(0));
                if p.plen() < 31 && (bits & host == 0 || b.brd == Some(a)) {
                    return None;
                }
            }
            best = Some(b);
        }
        match best {
            Some(b) => Some((b.scope(), Some(b.clone()))),
            None if onlink => Some((scope(a)?, None)),
            None => None,
        }
    }

    /// 对照 `neigh_find()`:`iface` 为 `None` 时在所有接口里找。
    pub fn neigh(
        &self,
        a: IpAddr,
        iface: Option<IfIndex>,
        onlink: bool,
    ) -> Option<(IfIndex, i32, Option<IfaceAddr>)> {
        let s = scope(a)?;
        if s == SCOPE_HOST || (s == SCOPE_LINK && iface.is_none()) {
            return None;
        }
        if let Some(ix) = iface {
            let (s, b) = self.connected(a, self.get(ix)?, onlink)?;
            return Some((ix, s, b));
        }
        // 与 bird 相同:先看是不是本机地址,再取前缀最长的
        let mut best: Option<(IfIndex, i32, Option<IfaceAddr>)> = None;
        for i in self.ifs.values() {
            if let Some((s, b)) = self.connected(a, i, false) {
                let better = match &best {
                    None => true,
                    Some((_, bs, bb)) => {
                        (s == SCOPE_HOST && *bs != SCOPE_HOST)
                            || (s != SCOPE_HOST
                                && *bs != SCOPE_HOST
                                && b.as_ref().map(|x| x.plen) > bb.as_ref().map(|x| x.plen))
                    }
                };
                if better {
                    best = Some((i.index, s, b));
                }
            }
        }
        best
    }
}

/// `interface` 语句里逗号分隔的一项。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PatternItem {
    /// 前面带 `-` 为 `false`。
    pub positive: bool,
    /// 接口名通配(`*`、`?`)。首字符为 `-` 时取反,与 bird 一致。
    pub name: Option<String>,
    pub prefix: Option<Net>,
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct IfacePattern(pub Vec<PatternItem>);

impl IfacePattern {
    pub fn name(s: &str) -> Self {
        IfacePattern(vec![PatternItem {
            positive: true,
            name: Some(s.into()),
            prefix: None,
        }])
    }

    /// 对照 `iface_patt_match()`。`a` 为 `None` 时带前缀的项不匹配。
    pub fn matches(&self, i: &Iface, a: Option<&IfaceAddr>) -> bool {
        for p in &self.0 {
            let mut pos = p.positive;
            if let Some(t) = &p.name {
                let t = match t.strip_prefix('-') {
                    Some(r) => {
                        pos = !pos;
                        r
                    }
                    None => t,
                };
                if !patmatch(t.as_bytes(), i.name.as_bytes()) {
                    continue;
                }
            }
            let Some(px) = p.prefix.as_ref().filter(|n| net_len(n) != 0) else {
                return pos;
            };
            let Some(a) = a else { continue };
            if in_net(a.ip, px) || (a.is_peer() && a.peer.is_some_and(|o| in_net(o, px))) {
                return pos;
            }
        }
        false
    }
}

/// 对照 `lib/patmatch.c`:`*`、`?`、反斜杠转义。迭代实现,不会因为恶意模式指数级回溯。
pub fn patmatch(p: &[u8], s: &[u8]) -> bool {
    let (mut i, mut j) = (0, 0);
    let mut back: Option<(usize, usize)> = None;
    loop {
        if i < p.len() && p[i] == b'*' {
            back = Some((i + 1, j));
            i += 1;
            continue;
        }
        if j == s.len() {
            return i == p.len();
        }
        let (lit, step) = match p.get(i) {
            Some(b'?') => (None, 1),
            Some(b'\\') if i + 1 < p.len() => (Some(p[i + 1]), 2),
            Some(&c) => (Some(c), 1),
            None => (Some(s[j].wrapping_add(1)), 0),
        };
        if lit.is_none_or(|c| c == s[j]) {
            i += step;
            j += 1;
            continue;
        }
        match back {
            Some((bi, bj)) => {
                i = bi;
                j = bj + 1;
                back = Some((bi, bj + 1));
            }
            None => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbird_core::IfaceFlags;

    fn addr(s: &str, plen: u8, peer: Option<&str>) -> IfaceAddr {
        let mut a = IfaceAddr::new(s.parse().unwrap(), plen, peer.map(|p| p.parse().unwrap()));
        if plen == 24 {
            a.brd = Some("192.0.2.255".parse().unwrap());
        }
        a
    }
    fn iface(ix: u32, name: &str, addrs: Vec<IfaceAddr>) -> Arc<Iface> {
        Arc::new(Iface {
            index: IfIndex(ix),
            name: name.into(),
            mtu: 1500,
            flags: IfaceFlags {
                up: true,
                admin_up: true,
                link_up: true,
                broadcast: true,
                multicast: true,
                multiaccess: true,
                ..Default::default()
            },
            addrs,
            ..Default::default()
        })
    }

    #[test]
    fn a_vrf_device_belongs_to_itself_only() {
        let mut red = (*iface(9, "red", vec![])).clone();
        red.flags.vrf = true;
        let mut member = (*iface(2, "a", vec![])).clone();
        member.master = IfIndex(9);
        let all = [red, member, (*iface(3, "b", vec![])).clone()];
        for (vrf, want) in [
            (None, vec![2, 3, 9]),
            (Some(0), vec![3]),
            (Some(9), vec![2, 9]),
        ] {
            let mut t = IfTable::new(vrf.map(IfIndex));
            for i in &all {
                t.apply(&IfaceEvent::Update(Arc::new(i.clone())));
            }
            let got: Vec<_> = t.iter().map(|i| i.index.0).collect();
            assert_eq!(got, want, "{vrf:?}");
        }
    }

    #[test]
    fn patterns() {
        assert!(patmatch(b"wg*", b"wg10"));
        assert!(patmatch(b"*", b""));
        assert!(patmatch(b"a*b*c", b"axxbyyc"));
        assert!(!patmatch(b"a*b*c", b"axxbyy"));
        assert!(patmatch(b"e?h\\*", b"eth*"));
        assert!(!patmatch(b"eth", b"eth0"));
        assert!(!patmatch(b"eth0", b"eth"));
        let p = IfacePattern(vec![
            PatternItem {
                positive: true,
                name: Some("-eth1".into()),
                prefix: None,
            },
            PatternItem {
                positive: true,
                name: Some("eth*".into()),
                prefix: None,
            },
        ]);
        assert!(p.matches(&iface(1, "eth0", vec![]), None));
        assert!(!p.matches(&iface(1, "eth1", vec![]), None));
    }

    #[test]
    fn address_kinds() {
        let a = addr("192.0.2.1", 32, Some("192.0.2.9"));
        assert!(a.is_peer() && !a.is_host());
        assert_eq!(a.prefix().to_string(), "192.0.2.9/32");
        let a = addr("192.0.2.1", 32, None);
        assert!(a.is_host());
        let a = addr("192.0.2.1", 30, None);
        assert_eq!(a.opposite(), Some("192.0.2.2".parse().unwrap()));
        assert!(!a.is_peer());
    }

    #[test]
    fn neighbours_and_changes() {
        let mut t = IfTable::default();
        let c = t.apply(&IfaceEvent::Update(iface(
            1,
            "a",
            vec![addr("192.0.2.1", 24, None)],
        )));
        assert!(matches!(c[..], [IfChange::Up(_), IfChange::AddrUp(..)]));
        let n = |t: &IfTable, s: &str| t.neigh(s.parse().unwrap(), None, false).map(|x| x.1);
        assert_eq!(n(&t, "192.0.2.7"), Some(4));
        assert_eq!(n(&t, "192.0.2.1"), Some(SCOPE_HOST));
        assert_eq!(n(&t, "192.0.2.255"), None);
        assert_eq!(n(&t, "198.51.100.1"), None);
        let c = t.apply(&IfaceEvent::Update(iface(
            1,
            "a",
            vec![addr("192.0.2.2", 24, None)],
        )));
        assert!(matches!(
            c[..],
            [IfChange::AddrDown(..), IfChange::AddrUp(..)]
        ));
        let c = t.apply(&IfaceEvent::Gone(IfIndex(1)));
        assert!(matches!(c[..], [IfChange::AddrDown(..), IfChange::Down(_)]));
    }
}
