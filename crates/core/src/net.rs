//! 网络地址。显示格式与 Bird 2 的 `net_format()` 一致。

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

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
    Mpls = 10,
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
    Mpls(u32),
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
            Net::Mpls(_) => NetType::Mpls,
        }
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
            Net::Mpls(l) => l.fmt(f),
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
    fn sizes_stay_small() {
        assert_eq!(std::mem::size_of::<Prefix4>(), 8);
        assert!(std::mem::size_of::<Net>() <= 40);
    }
}
