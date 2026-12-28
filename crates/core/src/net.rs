//! 网络地址。显示格式与 Bird 2 的 `net_format()` 一致。

use crate::flow::{self, FlowId};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// IPv4 前缀。主机位必须为 0,由构造函数保证。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Prefix4 {
    addr: u32,
    len: u8,
}

/// IPv6 前缀。主机位必须为 0,由构造函数保证。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Prefix6 {
    hi: u64,
    lo: u64,
    len: u8,
}

#[inline]
fn mask4(len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        u32::MAX << (32 - len as u32)
    }
}
#[inline]
fn mask6(len: u8) -> u128 {
    if len == 0 {
        0
    } else {
        u128::MAX << (128 - len as u32)
    }
}

impl Prefix4 {
    /// 0.0.0.0/0
    pub const DEFAULT: Self = Self { addr: 0, len: 0 };
    /// 主机位不为 0 或长度越界时返回 `None`。
    pub fn new(addr: Ipv4Addr, len: u8) -> Option<Self> {
        let a = u32::from(addr);
        (len <= 32 && a & !mask4(len) == 0).then_some(Self { addr: a, len })
    }
    /// 把主机位清零。长度越界时返回 `None`。
    pub fn masked(addr: Ipv4Addr, len: u8) -> Option<Self> {
        (len <= 32).then(|| Self {
            addr: u32::from(addr) & mask4(len),
            len,
        })
    }
    pub fn addr(self) -> Ipv4Addr {
        self.addr.into()
    }
    pub fn bits(self) -> u32 {
        self.addr
    }
    pub fn plen(self) -> u8 {
        self.len
    }
    pub fn contains(self, o: Self) -> bool {
        o.len >= self.len && (o.addr ^ self.addr) & mask4(self.len) == 0
    }
}

impl Prefix6 {
    /// ::/0
    pub const DEFAULT: Self = Self {
        hi: 0,
        lo: 0,
        len: 0,
    };
    pub fn new(addr: Ipv6Addr, len: u8) -> Option<Self> {
        let a = u128::from(addr);
        (len <= 128 && a & !mask6(len) == 0).then(|| Self::raw(a, len))
    }
    pub fn masked(addr: Ipv6Addr, len: u8) -> Option<Self> {
        (len <= 128).then(|| Self::raw(u128::from(addr) & mask6(len), len))
    }
    fn raw(a: u128, len: u8) -> Self {
        Self {
            hi: (a >> 64) as u64,
            lo: a as u64,
            len,
        }
    }
    pub fn addr(self) -> Ipv6Addr {
        self.bits().into()
    }
    pub fn bits(self) -> u128 {
        (self.hi as u128) << 64 | self.lo as u128
    }
    pub fn plen(self) -> u8 {
        self.len
    }
    pub fn contains(self, o: Self) -> bool {
        o.len >= self.len && (o.bits() ^ self.bits()) & mask6(self.len) == 0
    }
}

/// 路由区分符(RFC 4364)。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Rd(pub u64);

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(u8)]
pub enum NetType {
    Ip4 = 1,
    Ip6 = 2,
    Vpn4 = 3,
    Vpn6 = 4,
    Roa4 = 5,
    Roa6 = 6,
    Flow4 = 7,
    Flow6 = 8,
    Mpls = 10,
    Aspa = 11,
}

/// 路由表的键。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Net {
    Ip4(Prefix4),
    Ip6(Prefix6),
    Vpn4(Rd, Prefix4),
    Vpn6(Rd, Prefix6),
    Roa4 {
        prefix: Prefix4,
        max_len: u8,
        asn: u32,
    },
    Roa6 {
        prefix: Prefix6,
        max_len: u8,
        asn: u32,
    },
    /// flowspec:目的前缀(没写的是 0/0)和规则的编号,正文见 [`crate::flow`]。
    Flow4(Prefix4, FlowId),
    Flow6(Prefix6, FlowId),
    Mpls(u32),
    /// 客户 AS;它的提供者在属性 `ASPA_PROVIDERS` 里。
    Aspa(u32),
}

impl Net {
    pub fn net_type(&self) -> NetType {
        match self {
            Net::Ip4(_) => NetType::Ip4,
            Net::Ip6(_) => NetType::Ip6,
            Net::Vpn4(..) => NetType::Vpn4,
            Net::Vpn6(..) => NetType::Vpn6,
            Net::Roa4 { .. } => NetType::Roa4,
            Net::Roa6 { .. } => NetType::Roa6,
            Net::Flow4(..) => NetType::Flow4,
            Net::Flow6(..) => NetType::Flow6,
            Net::Mpls(_) => NetType::Mpls,
            Net::Aspa(_) => NetType::Aspa,
        }
    }
}

/// 地址或前缀的作用范围,数值与 BIRD 的 SCOPE_* 相同。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Default)]
#[repr(u8)]
pub enum Scope {
    Host = 0,
    Link = 1,
    Site = 2,
    Organization = 3,
    #[default]
    Universe = 4,
    Undefined = 5,
}

impl Scope {
    /// `ip_scope_text()`。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Link => "link",
            Self::Site => "site",
            Self::Organization => "org",
            Self::Universe => "univ",
            Self::Undefined => "undef",
        }
    }
}

/// 单播地址的作用范围;组播、广播、无效地址返回 `None`(`lib/ip.c`:`ip4_classify()`)。
pub fn host_scope4(a: Ipv4Addr) -> Option<Scope> {
    let a = u32::from(a);
    let b = a >> 24;
    match b {
        0 | 0xe0..=0xef => None,
        127 => Some(Scope::Host),
        10 => Some(Scope::Site),
        _ if a >> 16 == 0xc0a8 || a >> 20 == 0xac1 => Some(Scope::Site),
        _ if a == u32::MAX => None,
        0xf0..=0xff => Some(Scope::Site),
        _ => Some(Scope::Universe),
    }
}

/// 同上,IPv6(`ip6_classify()`)。
pub fn host_scope6(a: Ipv6Addr) -> Option<Scope> {
    let v = u128::from(a);
    let x = (v >> 96) as u32;
    if x & 0xe000_0000 == 0x2000_0000 {
        return Some(Scope::Universe);
    }
    if x & 0xffc0_0000 == 0xfe80_0000 {
        return Some(Scope::Link);
    }
    if x & 0xffc0_0000 == 0xfec0_0000 || x & 0xfe00_0000 == 0xfc00_0000 {
        return Some(Scope::Site);
    }
    if x & 0xff00_0000 == 0xff00_0000 {
        return None;
    }
    if v >> 64 == 0 {
        let (a2, a3) = ((v >> 32) as u32, v as u32);
        return match (a2, a3) {
            (0, 1) => Some(Scope::Host),
            (0, _) | (0xffff, _) => host_scope4(a3.into()),
            _ => None,
        };
    }
    Some(Scope::Undefined)
}

impl Net {
    /// 能不能进路由表(`rte_validate()` 里对前缀的检查):长度合法,且不是组播、本地链路、
    /// 回环一类。默认路由可以。
    pub fn is_routable(&self) -> bool {
        let ok4 =
            |p: &Prefix4| p.bits() == 0 || host_scope4(p.addr()).is_some_and(|s| s > Scope::Link);
        let ok6 =
            |p: &Prefix6| p.bits() == 0 || host_scope6(p.addr()).is_some_and(|s| s > Scope::Link);
        match self {
            Net::Ip4(p) | Net::Vpn4(_, p) => ok4(p),
            Net::Ip6(p) | Net::Vpn6(_, p) => ok6(p),
            Net::Roa4 {
                prefix, max_len, ..
            } => ok4(prefix) && (prefix.plen()..=32).contains(max_len),
            Net::Roa6 {
                prefix, max_len, ..
            } => ok6(prefix) && (prefix.plen()..=128).contains(max_len),
            // 目的前缀是什么都行(`rte_validate()` 对它们不看范围)
            Net::Flow4(..) | Net::Flow6(..) => true,
            Net::Mpls(l) => *l < 1 << 20,
            Net::Aspa(a) => *a > 0,
        }
    }
    /// 单个地址:`/32` 或 `/128`。
    pub fn host(a: IpAddr) -> Self {
        match a {
            IpAddr::V4(a) => Net::Ip4(Prefix4 {
                addr: a.into(),
                len: 32,
            }),
            IpAddr::V6(a) => Net::Ip6(Prefix6::raw(a.into(), 128)),
        }
    }
    /// 前缀长度;MPLS 标签是 20,ASPA 是 32。
    pub fn plen(&self) -> u8 {
        match self {
            Net::Ip4(p) | Net::Vpn4(_, p) | Net::Flow4(p, _) => p.len,
            Net::Ip6(p) | Net::Vpn6(_, p) | Net::Flow6(p, _) => p.len,
            Net::Roa4 { prefix, .. } => prefix.len,
            Net::Roa6 { prefix, .. } => prefix.len,
            Net::Mpls(_) => 20,
            Net::Aspa(_) => 32,
        }
    }
    /// `o` 落在自己之内(`net_in_netX`)。只看地址部分;地址族不同时为假。
    pub fn covers(&self, o: &Net) -> bool {
        fn p4(n: &Net) -> Option<Prefix4> {
            match n {
                Net::Ip4(p) | Net::Vpn4(_, p) | Net::Roa4 { prefix: p, .. } => Some(*p),
                _ => None,
            }
        }
        fn p6(n: &Net) -> Option<Prefix6> {
            match n {
                Net::Ip6(p) | Net::Vpn6(_, p) | Net::Roa6 { prefix: p, .. } => Some(*p),
                _ => None,
            }
        }
        if let (Some(a), Some(b)) = (p4(self), p4(o)) {
            return a.contains(b);
        }
        if let (Some(a), Some(b)) = (p6(self), p6(o)) {
            return a.contains(b);
        }
        false
    }
}

impl From<Prefix4> for Net {
    fn from(p: Prefix4) -> Self {
        Net::Ip4(p)
    }
}
impl From<Prefix6> for Net {
    fn from(p: Prefix6) -> Self {
        Net::Ip6(p)
    }
}

impl fmt::Display for Prefix4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr(), self.len)
    }
}
impl fmt::Display for Prefix6 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr(), self.len)
    }
}
impl fmt::Display for Rd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let v = self.0;
        match v >> 48 {
            0 => write!(f, "{}:{}", (v >> 32) & 0xffff, v & 0xffff_ffff),
            1 => write!(f, "{}:{}", Ipv4Addr::from((v >> 16) as u32), v & 0xffff),
            2 => write!(f, "{}:{}", (v >> 16) & 0xffff_ffff, v & 0xffff),
            t => write!(f, "{}:{:x}:{:x}", t, (v >> 32) & 0xffff, v & 0xffff_ffff),
        }
    }
}
impl fmt::Display for Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Net::Ip4(p) => p.fmt(f),
            Net::Ip6(p) => p.fmt(f),
            Net::Vpn4(rd, p) => write!(f, "{rd} {p}"),
            Net::Vpn6(rd, p) => write!(f, "{rd} {p}"),
            Net::Roa4 {
                prefix,
                max_len,
                asn,
            } => write!(f, "{prefix}-{max_len} AS{asn}"),
            Net::Roa6 {
                prefix,
                max_len,
                asn,
            } => write!(f, "{prefix}-{max_len} AS{asn}"),
            Net::Flow4(_, id) | Net::Flow6(_, id) => match flow::flows().get(*id) {
                Some(x) => x.fmt(f),
                None => f.write_str("flow (gone)"),
            },
            Net::Mpls(l) => l.fmt(f),
            Net::Aspa(a) => a.fmt(f),
        }
    }
}
macro_rules! debug_as_display {
    ($($t:ty),*) => {$(impl fmt::Debug for $t {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(self, f) }
    })*};
}
debug_as_display!(Prefix4, Prefix6, Net);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_bits_rejected() {
        assert!(Prefix4::new("192.0.2.1".parse().unwrap(), 24).is_none());
        assert_eq!(
            Prefix4::masked("192.0.2.1".parse().unwrap(), 24)
                .unwrap()
                .to_string(),
            "192.0.2.0/24"
        );
        assert!(Prefix4::new("0.0.0.0".parse().unwrap(), 33).is_none());
        assert!(Prefix6::new("2001:db8::1".parse().unwrap(), 64).is_none());
        assert_eq!(
            Prefix6::masked("2001:db8::1".parse().unwrap(), 32)
                .unwrap()
                .to_string(),
            "2001:db8::/32"
        );
    }

    #[test]
    fn containment() {
        let p = |s: &str, l| Prefix4::masked(s.parse().unwrap(), l).unwrap();
        assert!(p("0.0.0.0", 0).contains(p("192.0.2.0", 24)));
        assert!(p("192.0.2.0", 24).contains(p("192.0.2.128", 25)));
        assert!(!p("192.0.2.0", 24).contains(p("192.0.3.0", 24)));
        assert!(!p("192.0.2.0", 25).contains(p("192.0.2.0", 24)));
    }

    #[test]
    fn routable() {
        let n4 = |s: &str, l| Net::Ip4(Prefix4::masked(s.parse().unwrap(), l).unwrap());
        let n6 = |s: &str, l| Net::Ip6(Prefix6::masked(s.parse().unwrap(), l).unwrap());
        for (n, ok) in [
            (n4("0.0.0.0", 0), true),
            (n4("0.1.0.0", 16), false),
            (n4("127.0.0.0", 8), false),
            (n4("10.0.0.0", 8), true),
            (n4("224.0.0.0", 4), false),
            (n4("240.0.0.0", 4), true),
            (n4("255.255.255.255", 32), false),
            (n4("192.0.2.0", 24), true),
            (n6("::", 0), true),
            (n6("2001:db8::", 32), true),
            (n6("fe80::", 10), false),
            (n6("fc00::", 7), true),
            (n6("ff02::", 16), false),
            (n6("::1", 128), false),
            (n6("::ffff:192.0.2.1", 128), true),
        ] {
            assert_eq!(n.is_routable(), ok, "{n}");
        }
    }

    #[test]
    fn sizes_stay_small() {
        assert_eq!(std::mem::size_of::<Prefix4>(), 8);
        assert_eq!(std::mem::size_of::<Net>(), 40);
    }
}
