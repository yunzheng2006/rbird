//! 路由报文,对应 `netlink.c` 的 `nl_send_route` / `nl_parse_route`。

use super::{link::ip, u16_at, u32_at, Attrs, Builder, Msg};
use crate::fd::Af;
use rbird_core::{Dest, IfIndex, Label, Net, NetType, NextHop, NextHops, Prefix4, Prefix6};
use smallvec::SmallVec;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const RTPROT_BIRD: u8 = 12;

const RTA_DST: u16 = 1;
const RTA_SRC: u16 = 2;
const RTA_IIF: u16 = 3;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_PREFSRC: u16 = 7;
const RTA_METRICS: u16 = 8;
const RTA_MULTIPATH: u16 = 9;
const RTA_FLOW: u16 = 11;
const RTA_TABLE: u16 = 15;
const RTA_VIA: u16 = 18;
const RTA_NEWDST: u16 = 19;
const RTA_ENCAP_TYPE: u16 = 21;
const RTA_ENCAP: u16 = 22;
const LWTUNNEL_ENCAP_MPLS: u16 = 1;
const RTNH_F_DEAD: u8 = 1;
const RTNH_F_ONLINK: u8 = 4;
const RTM_F_CLONED: u32 = 0x200;

pub const RTAX_LOCK: u8 = 1;
pub const RTAX_FEATURES: u8 = 12;
pub const RTAX_CC_ALGO: u8 = 16;
/// `RTAX_FASTOPEN_NO_COOKIE + 1`
pub const RTAX_MAX: u8 = 18;

/// `RTA_METRICS` 里的一项。
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum Metric {
    Num(u8, u32),
    /// 拥塞控制算法名。
    CcAlgo(String),
}

/// 内核路由除了前缀和表号以外的内容。
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct KAttrs {
    /// `Dest::None` 不会出现。
    pub dest: Dest,
    /// `RTA_PRIORITY`,0 表示没带。
    pub metric: u32,
    pub prefsrc: Option<IpAddr>,
    pub realm: u32,
    /// `None` 按默认:直连下一跳是 link,其余 universe。
    pub scope: Option<u8>,
    /// 按编号升序。
    pub metrics: Vec<Metric>,
}

impl KAttrs {
    pub fn new(dest: Dest, metric: u32) -> Self {
        Self {
            dest,
            metric,
            prefsrc: None,
            realm: 0,
            scope: None,
            metrics: Vec::new(),
        }
    }
    /// 发给内核时实际用的 scope。
    pub fn effective_scope(&self) -> u8 {
        self.scope.unwrap_or(match &self.dest {
            Dest::Unicast(n) if n.first().is_some_and(|n| n.gw.is_none()) => libc::RT_SCOPE_LINK,
            _ => libc::RT_SCOPE_UNIVERSE,
        })
    }
}

/// 内核路由表按地址族分开,同一个表号在各族里是不同的表。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Family {
    V4,
    V6,
    Mpls,
}

impl Family {
    /// 内核协议不支持的网络类型返回 `None`。
    pub fn of(t: NetType) -> Option<Self> {
        Some(match t {
            NetType::Ip4 => Self::V4,
            NetType::Ip6 => Self::V6,
            NetType::Mpls => Self::Mpls,
            _ => return None,
        })
    }
    fn raw(self) -> u8 {
        (match self {
            Self::V4 => libc::AF_INET,
            Self::V6 => libc::AF_INET6,
            Self::Mpls => libc::AF_MPLS,
        }) as u8
    }
}

/// 从内核读到的一条路由。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct KRoute {
    pub new: bool,
    pub net: Net,
    pub table: u32,
    pub protocol: u8,
    pub attrs: KAttrs,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    /// 已有同键路由时报错(`NLM_F_CREATE | NLM_F_EXCL`)。
    Add,
    Replace,
    Delete,
}

fn octets(ip: IpAddr) -> ([u8; 16], usize) {
    let mut b = [0; 16];
    let n = match ip {
        IpAddr::V4(a) => {
            b[..4].copy_from_slice(&a.octets());
            4
        }
        IpAddr::V6(a) => {
            b = a.octets();
            16
        }
    };
    (b, n)
}

fn attr_ip(b: &mut Builder, ty: u16, a: IpAddr) {
    let (o, n) = octets(a);
    b.attr(ty, &o[..n]);
}

/// 标签栈:每个 4 字节,最后一个带栈底标志。
fn attr_labels(b: &mut Builder, ty: u16, labels: &[Label]) {
    let mut v = SmallVec::<[u8; 16]>::new();
    for (i, l) in labels.iter().enumerate() {
        let bottom = u32::from(i + 1 == labels.len()) << 8;
        v.extend_from_slice(&((l.0 & 0xf_ffff) << 12 | bottom).to_be_bytes());
    }
    b.attr(ty, &v);
}

fn labels_of(v: &[u8]) -> SmallVec<[Label; 2]> {
    let one = |c: &[u8; 4]| Label(u32::from_be_bytes(*c) >> 12);
    v.as_chunks::<4>().0.iter().map(one).collect()
}

fn put_nexthop(b: &mut Builder, fam: Family, n: &NextHop) {
    if !n.labels.is_empty() {
        if fam == Family::Mpls {
            attr_labels(b, RTA_NEWDST, &n.labels);
        } else {
            b.attr(RTA_ENCAP_TYPE, &LWTUNNEL_ENCAP_MPLS.to_ne_bytes());
            let at = b.open(RTA_ENCAP);
            attr_labels(b, RTA_DST, &n.labels);
            b.close(at);
        }
    }
    if let Some(gw) = n.gw {
        let same = match fam {
            Family::V4 => gw.is_ipv4(),
            Family::V6 => gw.is_ipv6(),
            Family::Mpls => false,
        };
        if same {
            attr_ip(b, RTA_GATEWAY, gw);
        } else {
            let (o, len) = octets(gw);
            let mut v = Vec::with_capacity(18);
            v.extend((Af::of(gw).raw() as u16).to_ne_bytes());
            v.extend(&o[..len]);
            b.attr(RTA_VIA, &v);
        }
    }
}

/// 追加一条路由请求。内核没有的网络类型返回 `false`,什么都不写。
///
/// 标签路由内核挑剔些:类型和 scope 必须总是 unicast、universe(删除时也是),不能带 metric。
pub fn put_route(b: &mut Builder, seq: u32, op: Op, net: &Net, table: u32, a: &KAttrs) -> bool {
    let (fam, dst, plen) = match net {
        Net::Ip4(p) => (Family::V4, Ok(IpAddr::V4(p.addr())), p.plen()),
        Net::Ip6(p) => (Family::V6, Ok(IpAddr::V6(p.addr())), p.plen()),
        Net::Mpls(l) => (Family::Mpls, Err(Label(*l)), 20),
        _ => return false,
    };
    let mpls = fam == Family::Mpls;
    let (ty, fl) = match op {
        Op::Add => (libc::RTM_NEWROUTE, libc::NLM_F_CREATE | libc::NLM_F_EXCL),
        Op::Replace => (libc::RTM_NEWROUTE, libc::NLM_F_CREATE | libc::NLM_F_REPLACE),
        Op::Delete => (libc::RTM_DELROUTE, 0),
    };
    let del = op == Op::Delete;
    let rtn = match a.dest {
        _ if del && !mpls => 0,
        _ if del => libc::RTN_UNICAST,
        Dest::None | Dest::Unicast(_) => libc::RTN_UNICAST,
        Dest::Blackhole => libc::RTN_BLACKHOLE,
        Dest::Unreachable => libc::RTN_UNREACHABLE,
        Dest::Prohibit => libc::RTN_PROHIBIT,
    };
    let scope = if mpls {
        libc::RT_SCOPE_UNIVERSE
    } else if del {
        libc::RT_SCOPE_NOWHERE
    } else {
        a.effective_scope()
    };
    let single = match &a.dest {
        Dest::Unicast(n) if n.len() == 1 && !del => n.first(),
        _ => None,
    };
    let flags = match single {
        Some(n) if n.onlink => u32::from(RTNH_F_ONLINK),
        _ => 0,
    };
    b.begin(ty, (fl | libc::NLM_F_REQUEST) as u16, seq);
    let t8 = u8::try_from(table).unwrap_or(0);
    let mut h = [
        fam.raw(),
        plen,
        0,
        0,
        t8,
        RTPROT_BIRD,
        scope,
        rtn,
        0,
        0,
        0,
        0,
    ];
    h[8..].copy_from_slice(&flags.to_ne_bytes());
    b.raw(&h);
    match dst {
        Ok(ip) => attr_ip(b, RTA_DST, ip),
        Err(l) => attr_labels(b, RTA_DST, &[l]),
    }
    if table > 255 {
        b.attr_u32(RTA_TABLE, table);
    }
    if a.metric != 0 && !mpls {
        b.attr_u32(RTA_PRIORITY, a.metric);
    }
    if !del {
        if let Some(s) = a.prefsrc {
            attr_ip(b, RTA_PREFSRC, s);
        }
        if a.realm != 0 {
            b.attr_u32(RTA_FLOW, a.realm);
        }
        if !a.metrics.is_empty() {
            let at = b.open(RTA_METRICS);
            for m in &a.metrics {
                match m {
                    Metric::Num(k, v) => b.attr_u32((*k).into(), *v),
                    Metric::CcAlgo(s) => {
                        let mut v = s.clone().into_bytes();
                        v.push(0);
                        b.attr(RTAX_CC_ALGO.into(), &v);
                    }
                }
            }
            b.close(at);
        }
        match (&a.dest, single) {
            (_, Some(n)) => {
                b.attr_u32(RTA_OIF, n.iface.0);
                put_nexthop(b, fam, n);
            }
            (Dest::Unicast(v), None) => {
                let at = b.open(RTA_MULTIPATH);
                for n in v {
                    let nh = b.len();
                    let fl = if n.onlink { RTNH_F_ONLINK } else { 0 };
                    b.raw(&[0, 0, fl, n.weight]);
                    b.raw(&n.iface.0.to_ne_bytes());
                    put_nexthop(b, fam, n);
                    if a.realm != 0 {
                        b.attr_u32(RTA_FLOW, a.realm);
                    }
                    b.close(nh);
                }
                b.close(at);
            }
            _ => {}
        }
    }
    b.end();
    true
}

pub fn dump_routes(b: &mut Builder, seq: u32, fam: Family, table: u32) {
    b.clear();
    b.begin(
        libc::RTM_GETROUTE,
        (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16,
        seq,
    );
    let t8 = u8::try_from(table).unwrap_or(0);
    b.raw(&[fam.raw(), 0, 0, 0, t8, 0, 0, 0, 0, 0, 0, 0]);
    if table > 255 {
        b.attr_u32(RTA_TABLE, table);
    }
    b.end();
}

#[derive(Default)]
struct Hop {
    gw: Option<IpAddr>,
    flow: Option<u32>,
    labels: SmallVec<[Label; 2]>,
    encap: Option<u16>,
}

impl Hop {
    fn attr(&mut self, t: u16, v: &[u8], want: usize) -> Option<()> {
        match t {
            RTA_GATEWAY => {
                if v.len() != want {
                    return None;
                }
                self.gw = ip(v);
            }
            RTA_VIA => self.gw = ip(v.get(2..)?),
            RTA_FLOW => self.flow = Some(u32_at(v, 0)?),
            RTA_ENCAP_TYPE => self.encap = Some(u16_at(v, 0)?),
            RTA_ENCAP => {
                for (_, v) in Attrs(v).filter(|a| a.0 == RTA_DST) {
                    self.labels = labels_of(v);
                }
            }
            RTA_NEWDST => self.labels = labels_of(v),
            _ => {}
        }
        Some(())
    }
    fn finish(self, iface: u32, onlink: bool, weight: u8) -> Option<NextHop> {
        // 不认识的封装不能当普通路由看待
        if self.encap.is_some_and(|e| e != LWTUNNEL_ENCAP_MPLS) {
            return None;
        }
        Some(NextHop {
            gw: self.gw,
            iface: IfIndex(iface),
            onlink,
            weight,
            labels: self.labels,
        })
    }
}

/// 解析一条路由。与 BIRD 一样跳过:缓存项、带入接口或 TOS 的、throw / local 等类型、
/// 本地链路和组播前缀、proto unspec。`None` 就是跳过。
pub fn parse_route(m: &Msg<'_>) -> Option<KRoute> {
    let new = match m.ty {
        libc::RTM_NEWROUTE => true,
        libc::RTM_DELROUTE => false,
        _ => return None,
    };
    let h: &[u8; 12] = m.body.first_chunk()?;
    let (family, plen, src_len, tos, t8, protocol, scope, rtn) =
        (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
    let flags = u32_at(m.body, 8)?;
    let want = match family as i32 {
        libc::AF_INET => 4,
        libc::AF_INET6 => 16,
        libc::AF_MPLS => 0,
        _ => return None,
    };
    let mpls = want == 0;
    if flags & RTM_F_CLONED != 0 || tos != 0 || src_len != 0 || protocol == 0 {
        return None;
    }
    let (mut dst, mut label) = (None, None);
    let mut table = u32::from(t8);
    let mut oif = 0;
    let mut a = KAttrs::new(Dest::None, 0);
    let mut hop = Hop::default();
    let mut multi = None;
    for (t, v) in Attrs(m.body.get(12..)?) {
        match t {
            // 目的是一串标签的不认识,跳过
            RTA_DST if mpls && v.len() == 4 => label = labels_of(v).first().copied(),
            RTA_DST if v.len() == want && !mpls => dst = ip(v),
            RTA_DST | RTA_SRC | RTA_IIF => return None,
            RTA_OIF => oif = u32_at(v, 0)?,
            RTA_PRIORITY => a.metric = u32_at(v, 0)?,
            RTA_PREFSRC => a.prefsrc = Some(ip(v)?),
            RTA_TABLE => table = u32_at(v, 0)?,
            RTA_METRICS => a.metrics = parse_metrics(v)?,
            RTA_MULTIPATH => multi = Some(v),
            t => hop.attr(t, v, want)?,
        }
    }
    let net = match (want, dst) {
        (0, _) => Net::Mpls(label?.0),
        (4, Some(IpAddr::V4(d))) => Net::Ip4(Prefix4::new(d, plen)?),
        (4, None) => Net::Ip4(Prefix4::new(Ipv4Addr::UNSPECIFIED, plen)?),
        (16, Some(IpAddr::V6(d))) => Net::Ip6(Prefix6::new(d, plen)?),
        (16, None) => Net::Ip6(Prefix6::new(Ipv6Addr::UNSPECIFIED, plen)?),
        _ => return None,
    };
    if !net.is_routable() {
        return None;
    }
    a.realm = hop.flow.unwrap_or(0);
    if scope != libc::RT_SCOPE_UNIVERSE {
        a.scope = Some(scope);
    }
    let ours = protocol == RTPROT_BIRD;
    a.dest = match rtn {
        libc::RTN_BLACKHOLE => Dest::Blackhole,
        libc::RTN_UNREACHABLE => Dest::Unreachable,
        libc::RTN_PROHIBIT => Dest::Prohibit,
        libc::RTN_UNICAST => {
            let mut v = NextHops::new();
            if let Some(mut p) = multi {
                while !p.is_empty() {
                    let len = u16_at(p, 0)? as usize;
                    let (&fl, &w, ifi) = (p.get(2)?, p.get(3)?, u32_at(p, 4)?);
                    let mut h = Hop::default();
                    for (t, x) in Attrs(p.get(8..len)?) {
                        h.attr(t, x, want)?;
                    }
                    p = p.get(super::align(len)..).unwrap_or(&[]);
                    if fl & RTNH_F_DEAD != 0 && !ours {
                        continue;
                    }
                    a.realm = h.flow.unwrap_or(a.realm);
                    v.push(h.finish(ifi, fl & RTNH_F_ONLINK != 0, w)?);
                }
            } else {
                if flags as u8 & RTNH_F_DEAD != 0 && !ours {
                    return None;
                }
                v.push(hop.finish(oif, flags as u8 & RTNH_F_ONLINK != 0, 0)?);
            }
            if v.is_empty() {
                return None;
            }
            Dest::Unicast(v)
        }
        _ => return None,
    };
    Some(KRoute {
        new,
        net,
        table,
        protocol,
        attrs: a,
    })
}

fn parse_metrics(v: &[u8]) -> Option<Vec<Metric>> {
    let mut r = Vec::new();
    for (t, v) in Attrs(v) {
        match u8::try_from(t) {
            Ok(RTAX_CC_ALGO) => {
                let s = v.strip_suffix(&[0])?;
                r.push(Metric::CcAlgo(String::from_utf8(s.to_vec()).ok()?));
            }
            Ok(k) if k > 0 && k < RTAX_MAX => {
                if v.len() != 4 {
                    return None;
                }
                r.push(Metric::Num(k, u32_at(v, 0)?));
            }
            _ => {}
        }
    }
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nl::{testutil, Msgs};
    use smallvec::smallvec;

    fn hop(gw: Option<&str>, i: u32) -> NextHop {
        NextHop {
            gw: gw.map(|g| g.parse().unwrap()),
            iface: IfIndex(i),
            onlink: false,
            weight: 0,
            labels: smallvec![],
        }
    }
    fn p4(s: &str, l: u8) -> Net {
        Net::Ip4(Prefix4::new(s.parse().unwrap(), l).unwrap())
    }
    fn p6(s: &str, l: u8) -> Net {
        Net::Ip6(Prefix6::new(s.parse().unwrap(), l).unwrap())
    }

    fn samples() -> Vec<(Net, u32, KAttrs)> {
        let mut full = KAttrs::new(Dest::Unicast(smallvec![hop(Some("192.0.2.1"), 3)]), 32);
        full.prefsrc = Some("198.51.100.1".parse().unwrap());
        full.realm = 5;
        full.metrics = vec![
            Metric::Num(2, 1400),
            Metric::Num(8, 1360),
            Metric::CcAlgo("bbr".into()),
        ];
        let mut a = hop(Some("2001:db8::1"), 3);
        a.weight = 9;
        a.onlink = true;
        let mut b = hop(Some("2001:db8::2"), 4);
        b.labels = smallvec![Label(100), Label(200)];
        let mut on = hop(Some("203.0.113.1"), 7);
        on.onlink = true;
        let mut swap = hop(Some("192.0.2.1"), 3);
        swap.labels = smallvec![Label(200), Label(300)];
        let pop = hop(Some("2001:db8::1"), 4);
        let mpls = |v| KAttrs::new(Dest::Unicast(v), 0);
        vec![
            (p4("198.51.100.0", 24), 254, full),
            (
                p6("2001:db8:1::", 48),
                1000,
                KAttrs::new(Dest::Unicast(smallvec![a, b]), 0),
            ),
            (
                p4("0.0.0.0", 0),
                1001,
                KAttrs::new(Dest::Unicast(smallvec![on]), 7),
            ),
            (p4("203.0.113.0", 24), 100, KAttrs::new(Dest::Blackhole, 32)),
            (
                p6("2001:db8::", 32),
                100,
                KAttrs::new(Dest::Unreachable, 32),
            ),
            (p4("203.0.113.8", 29), 100, KAttrs::new(Dest::Prohibit, 32)),
            // IPv4 走 IPv6 网关
            (
                p4("203.0.113.16", 29),
                100,
                KAttrs::new(Dest::Unicast(smallvec![hop(Some("fe80::1"), 3)]), 32),
            ),
            // 标签路由:换标签、弹出后转发、多路
            (Net::Mpls(100), 254, mpls(smallvec![swap.clone()])),
            (Net::Mpls(0xf_ffff), 254, mpls(smallvec![pop.clone()])),
            (Net::Mpls(16), 254, mpls(smallvec![swap, pop])),
        ]
    }

    #[test]
    fn round_trip() {
        for (net, table, a) in samples() {
            let mut b = Builder::default();
            assert!(put_route(&mut b, 1, Op::Replace, &net, table, &a));
            let r = parse_route(&Msgs(b.bytes()).next().unwrap()).unwrap();
            assert_eq!(
                r,
                KRoute {
                    new: true,
                    net,
                    table,
                    protocol: RTPROT_BIRD,
                    attrs: a
                }
            );
        }
    }

    #[test]
    fn device_route_defaults_to_link_scope_and_delete_is_bare() {
        let a = KAttrs::new(Dest::Unicast(smallvec![hop(None, 3)]), 32);
        let mut b = Builder::default();
        put_route(&mut b, 1, Op::Add, &p4("192.0.2.0", 24), 254, &a);
        let r = parse_route(&Msgs(b.bytes()).next().unwrap()).unwrap();
        assert_eq!(r.attrs.scope, Some(libc::RT_SCOPE_LINK));
        b.clear();
        put_route(&mut b, 1, Op::Delete, &p4("192.0.2.0", 24), 254, &a);
        let m = Msgs(b.bytes()).next().unwrap();
        let t: Vec<u16> = Attrs(&m.body[12..]).map(|a| a.0).collect();
        assert_eq!(t, [RTA_DST, RTA_PRIORITY]);
        assert_eq!(m.body[5], RTPROT_BIRD);
    }

    #[test]
    fn mpls_requests_are_what_the_kernel_accepts() {
        let mut n = hop(Some("192.0.2.1"), 3);
        n.labels = smallvec![Label(200)];
        // 出口是直连、又带 metric:内核对标签路由两样都不收
        for a in [
            KAttrs::new(Dest::Unicast(smallvec![n]), 32),
            KAttrs::new(Dest::Unicast(smallvec![hop(None, 3)]), 32),
        ] {
            for op in [Op::Add, Op::Replace, Op::Delete] {
                let mut b = Builder::default();
                assert!(put_route(&mut b, 1, op, &Net::Mpls(100), 254, &a));
                let m = Msgs(b.bytes()).next().unwrap();
                assert_eq!(m.body[..2], [libc::AF_MPLS as u8, 20]);
                assert_eq!(m.body[6], libc::RT_SCOPE_UNIVERSE);
                assert_eq!(m.body[7], libc::RTN_UNICAST);
                let t: Vec<u16> = Attrs(&m.body[12..]).map(|a| a.0).collect();
                assert!(!t.contains(&RTA_PRIORITY) && !t.contains(&RTA_GATEWAY));
                let dst = Attrs(&m.body[12..]).find(|a| a.0 == RTA_DST).unwrap().1;
                assert_eq!(dst, (100u32 << 12 | 1 << 8).to_be_bytes());
            }
        }
    }

    #[test]
    fn skips_what_bird_skips() {
        let a = KAttrs::new(Dest::Unicast(smallvec![hop(None, 3)]), 0);
        for n in [
            p6("fe80::", 64),
            p6("ff00::", 8),
            p4("224.0.0.0", 4),
            p4("127.0.0.0", 8),
        ] {
            let mut b = Builder::default();
            put_route(&mut b, 1, Op::Add, &n, 254, &a);
            assert!(
                parse_route(&Msgs(b.bytes()).next().unwrap()).is_none(),
                "{n}"
            );
        }
    }

    #[test]
    fn fuzz_never_panics() {
        for (net, table, a) in samples() {
            let mut b = Builder::default();
            put_route(&mut b, 1, Op::Replace, &net, table, &a);
            testutil::mutate(b.bytes(), 30_000, |b| {
                for m in Msgs(b) {
                    let _ = parse_route(&m);
                }
            });
        }
    }
}
