//! 语言里的 `prefix` 值。比 `rbird_core::Net` 多出路由表不支持的几种:flowspec、SADR。

use super::flow::Flow;
use rbird_core::net::Rd;
use rbird_core::{Net, NetType, Prefix4, Prefix6};
use std::cmp::Ordering;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;

/// `NET_*`,取值同 BIRD。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum NetKind {
    Ip4 = 1,
    Ip6 = 2,
    Vpn4 = 3,
    Vpn6 = 4,
    Roa4 = 5,
    Roa6 = 6,
    Flow4 = 7,
    Flow6 = 8,
    Ip6Sadr = 9,
    Mpls = 10,
    Aspa = 11,
}

impl NetKind {
    /// 通道与表的显示名(`net_label`)。
    pub fn label(self) -> &'static str {
        match self {
            NetKind::Ip4 => "ipv4",
            NetKind::Ip6 => "ipv6",
            NetKind::Vpn4 => "vpn4",
            NetKind::Vpn6 => "vpn6",
            NetKind::Roa4 => "roa4",
            NetKind::Roa6 => "roa6",
            NetKind::Flow4 => "flow4",
            NetKind::Flow6 => "flow6",
            NetKind::Ip6Sadr => "ipv6-sadr",
            NetKind::Mpls => "mpls",
            NetKind::Aspa => "aspa",
        }
    }
    pub fn from_core(t: NetType) -> NetKind {
        match t {
            NetType::Ip4 => NetKind::Ip4,
            NetType::Ip6 => NetKind::Ip6,
            NetType::Vpn4 => NetKind::Vpn4,
            NetType::Vpn6 => NetKind::Vpn6,
            NetType::Roa4 => NetKind::Roa4,
            NetType::Roa6 => NetKind::Roa6,
            NetType::Flow4 => NetKind::Flow4,
            NetType::Flow6 => NetKind::Flow6,
            NetType::Mpls => NetKind::Mpls,
            NetType::Aspa => NetKind::Aspa,
        }
    }
    /// 路由表支持的类型。
    pub fn core(self) -> Option<NetType> {
        Some(match self {
            NetKind::Ip4 => NetType::Ip4,
            NetKind::Ip6 => NetType::Ip6,
            NetKind::Vpn4 => NetType::Vpn4,
            NetKind::Vpn6 => NetType::Vpn6,
            NetKind::Roa4 => NetType::Roa4,
            NetKind::Roa6 => NetType::Roa6,
            NetKind::Mpls => NetType::Mpls,
            NetKind::Aspa => NetType::Aspa,
            NetKind::Flow4 => NetType::Flow4,
            NetKind::Flow6 => NetType::Flow6,
            NetKind::Ip6Sadr => return None,
        })
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum FNet {
    /// flowspec 除外:它的键里只有编号,语言里要看正文。换过来用 [`FNet::of`]。
    Core(Net),
    Flow(Arc<Flow>),
    Sadr {
        dst: Prefix6,
        src: Prefix6,
    },
}

/// IPv4 / IPv6 前缀部分。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Px {
    V4(Prefix4),
    V6(Prefix6),
}

/// BIRD 的 `ip_addr`:IPv4 一律存成 `::ffff:a.b.c.d`,比较时就是 128 位无符号数。
pub fn to_v6(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(a) => a.to_ipv6_mapped(),
        IpAddr::V6(a) => a,
    }
}
pub fn from_v6(ip: Ipv6Addr) -> IpAddr {
    match ip.to_ipv4_mapped() {
        Some(a) => IpAddr::V4(a),
        None => IpAddr::V6(ip),
    }
}
/// 全零地址(IPA_NONE)当作没有。
pub fn opt_ip(ip: Ipv6Addr) -> Option<IpAddr> {
    (!ip.is_unspecified()).then(|| from_v6(ip))
}

/// `ip6_ntop()`。与标准库只差一处:前 96 位全零、第 7 组不为零时写成 `::a.b.c.d`。
pub fn fmt_ip6(ip: Ipv6Addr) -> String {
    let v = u128::from(ip);
    if v >> 32 == 0 && v >> 16 != 0 {
        format!("::{}", std::net::Ipv4Addr::from(v as u32))
    } else {
        ip.to_string()
    }
}

/// 按 BIRD 的规则显示地址:`::ffff:a.b.c.d` 按 IPv4 显示。
pub fn fmt_ip(ip: Ipv6Addr) -> String {
    match ip.to_ipv4_mapped() {
        Some(a) => a.to_string(),
        None => fmt_ip6(ip),
    }
}

pub fn fmt_rd(rd: u64) -> String {
    let (hi, lo) = (((rd >> 16) & 0xffff_ffff) as u32, rd & 0xffff);
    match rd >> 48 {
        0 => format!("{}:{}", (rd >> 32) as u32, rd as u32),
        1 => format!("{}:{lo}", std::net::Ipv4Addr::from(hi)),
        2 if hi >> 16 != 0 => format!("{hi}:{lo}"),
        2 => format!("2:{hi}:{lo}"),
        _ => format!("X:{:08x}:{:08x}", (rd >> 32) as u32, rd as u32),
    }
}

fn px((ip, len): (IpAddr, u8)) -> Px {
    match ip {
        IpAddr::V4(a) => Px::V4(Prefix4::masked(a, len).unwrap_or(Prefix4::DEFAULT)),
        IpAddr::V6(a) => Px::V6(Prefix6::masked(a, len).unwrap_or(Prefix6::DEFAULT)),
    }
}

impl FNet {
    /// 路由表的键换成语言里的值。
    #[inline]
    pub fn of(n: Net) -> FNet {
        match n {
            Net::Flow4(_, id) | Net::Flow6(_, id) => match rbird_core::flow::flows().get(id) {
                Some(f) => FNet::Flow(f),
                None => FNet::Core(n),
            },
            n => FNet::Core(n),
        }
    }
    pub fn kind(&self) -> NetKind {
        match self {
            FNet::Core(n) => NetKind::from_core(n.net_type()),
            FNet::Flow(f) if f.ipv6() => NetKind::Flow6,
            FNet::Flow(_) => NetKind::Flow4,
            FNet::Sadr { .. } => NetKind::Ip6Sadr,
        }
    }
    /// 前缀部分(`net_prefix` / `net_pxlen`);MPLS、ASPA 没有。
    #[inline]
    pub fn px(&self) -> Option<Px> {
        match self {
            FNet::Core(n) => match *n {
                Net::Ip4(p) | Net::Vpn4(_, p) | Net::Roa4 { prefix: p, .. } => Some(Px::V4(p)),
                Net::Ip6(p) | Net::Vpn6(_, p) | Net::Roa6 { prefix: p, .. } => Some(Px::V6(p)),
                Net::Mpls(_) | Net::Aspa(_) | Net::Flow4(..) | Net::Flow6(..) => None,
            },
            FNet::Flow(f) => Some(px(f.dst())),
            FNet::Sadr { dst, .. } => Some(Px::V6(*dst)),
        }
    }
    pub fn plen(&self) -> u32 {
        match self.px() {
            Some(Px::V4(p)) => p.plen() as u32,
            Some(Px::V6(p)) => p.plen() as u32,
            None if self.kind() == NetKind::Aspa => 32,
            None => 0,
        }
    }
    pub fn ip(&self) -> Ipv6Addr {
        match self.px() {
            Some(Px::V4(p)) => p.addr().to_ipv6_mapped(),
            Some(Px::V6(p)) => p.addr(),
            None => Ipv6Addr::UNSPECIFIED,
        }
    }
    pub fn rd(&self) -> Option<Rd> {
        match self {
            FNet::Core(Net::Vpn4(rd, _) | Net::Vpn6(rd, _)) => Some(*rd),
            _ => None,
        }
    }
    /// `(maxlen, asn)`。
    pub fn roa(&self) -> Option<(u32, u32)> {
        match self {
            FNet::Core(Net::Roa4 { max_len, asn, .. } | Net::Roa6 { max_len, asn, .. }) => {
                Some((*max_len as u32, *asn))
            }
            _ => None,
        }
    }
    /// 源、目的前缀,只有 flowspec 和 SADR 有。
    pub fn src_dst(&self) -> Option<(Px, Px)> {
        match self {
            FNet::Flow(f) => Some((px(f.src()), px(f.dst()))),
            FNet::Sadr { dst, src } => Some((Px::V6(*src), Px::V6(*dst))),
            _ => None,
        }
    }
    /// `net_compare()`:先比类型,再按各类型的字段次序比。
    pub fn compare(&self, o: &FNet) -> Ordering {
        let (a, b) = (self.kind(), o.kind());
        if a != b {
            return a.cmp(&b);
        }
        match (self, o) {
            (FNet::Core(a), FNet::Core(b)) => a.cmp(b),
            (FNet::Flow(a), FNet::Flow(b)) => a.compare(b),
            (FNet::Sadr { dst, src }, FNet::Sadr { dst: d2, src: s2 }) => {
                dst.cmp(d2).then(src.cmp(s2))
            }
            _ => Ordering::Equal,
        }
    }
}

impl From<Px> for FNet {
    fn from(p: Px) -> Self {
        FNet::Core(match p {
            Px::V4(p) => Net::Ip4(p),
            Px::V6(p) => Net::Ip6(p),
        })
    }
}

impl Px {
    pub fn contains_ip(self, ip: Ipv6Addr) -> bool {
        match (self, ip.to_ipv4_mapped()) {
            (Px::V4(p), Some(a)) => Prefix4::new(a, 32).is_some_and(|x| p.contains(x)),
            (Px::V6(p), None) => Prefix6::new(ip, 128).is_some_and(|x| p.contains(x)),
            _ => false,
        }
    }
    pub fn contains(self, o: Px) -> bool {
        match (self, o) {
            (Px::V4(a), Px::V4(b)) => a.contains(b),
            (Px::V6(a), Px::V6(b)) => a.contains(b),
            _ => false,
        }
    }
}

impl fmt::Display for Px {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Px::V4(p) => p.fmt(f),
            Px::V6(p) => write!(f, "{}/{}", fmt_ip6(p.addr()), p.plen()),
        }
    }
}

impl fmt::Display for FNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let px = self.px();
        match (self, px) {
            (FNet::Flow(x), _) => x.fmt(f),
            (FNet::Sadr { src, .. }, Some(d)) => write!(f, "{d} from {}", Px::V6(*src)),
            (FNet::Core(Net::Vpn4(rd, _) | Net::Vpn6(rd, _)), Some(p)) => {
                write!(f, "{} {p}", fmt_rd(rd.0))
            }
            (
                FNet::Core(Net::Roa4 { max_len, asn, .. } | Net::Roa6 { max_len, asn, .. }),
                Some(p),
            ) => write!(f, "{p}-{max_len} AS{asn}"),
            (_, Some(p)) => p.fmt(f),
            (FNet::Core(n), _) => n.fmt(f),
            (FNet::Sadr { .. }, None) => Ok(()),
        }
    }
}
