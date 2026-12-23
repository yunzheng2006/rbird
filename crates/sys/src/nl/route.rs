//! 路由报文,对应 `netlink.c` 的 `nl_send_route` / `nl_parse_route`。

use super::{link::ip, u16_at, u32_at, Attrs, Builder, Msg};
use crate::fd::Af;
use rbird_core::{Dest, IfIndex, Label, Net, NextHop, NextHops, Prefix4, Prefix6};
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

fn put_nexthop(b: &mut Builder, af: Af, n: &NextHop) {
    if !n.labels.is_empty() {
        b.attr(RTA_ENCAP_TYPE, &LWTUNNEL_ENCAP_MPLS.to_ne_bytes());
        let at = b.open(RTA_ENCAP);
        let mut v = Vec::with_capacity(n.labels.len() * 4);
        for (i, l) in n.labels.iter().enumerate() {
            let bottom = u32::from(i + 1 == n.labels.len()) << 8;
            v.extend(((l.0 & 0xf_ffff) << 12 | bottom).to_be_bytes());
        }
        b.attr(RTA_DST, &v);
        b.close(at);
    }
    if let Some(gw) = n.gw {
        if Af::of(gw) == af {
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

/// 追加一条路由请求。不是 IPv4 / IPv6 前缀时返回 `false`,什么都不写。
pub fn put_route(b: &mut Builder, seq: u32, op: Op, net: &Net, table: u32, a: &KAttrs) -> bool {
    let (af, dst, plen) = match net {
        Net::Ip4(p) => (Af::V4, IpAddr::V4(p.addr()), p.plen()),
        Net::Ip6(p) => (Af::V6, IpAddr::V6(p.addr()), p.plen()),
        _ => return false,
    };
    let (ty, fl) = match op {
        Op::Add => (libc::RTM_NEWROUTE, libc::NLM_F_CREATE | libc::NLM_F_EXCL),
        Op::Replace => (libc::RTM_NEWROUTE, libc::NLM_F_CREATE | libc::NLM_F_REPLACE),
        Op::Delete => (libc::RTM_DELROUTE, 0),
    };
    let del = op == Op::Delete;
    let rtn = match a.dest {
        _ if del => 0,
        Dest::None | Dest::Unicast(_) => libc::RTN_UNICAST,
        Dest::Blackhole => libc::RTN_BLACKHOLE,
        Dest::Unreachable => libc::RTN_UNREACHABLE,
        Dest::Prohibit => libc::RTN_PROHIBIT,
    };
    let scope = if del {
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
        af.raw() as u8,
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
    attr_ip(b, RTA_DST, dst);
    if table > 255 {
        b.attr_u32(RTA_TABLE, table);
    }
    if a.metric != 0 {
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
                put_nexthop(b, af, n);
            }
            (Dest::Unicast(v), None) => {
                let at = b.open(RTA_MULTIPATH);
                for n in v {
                    let nh = b.len();
                    let fl = if n.onlink { RTNH_F_ONLINK } else { 0 };
                    b.raw(&[0, 0, fl, n.weight]);
                    b.raw(&n.iface.0.to_ne_bytes());
                    put_nexthop(b, af, n);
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

pub fn dump_routes(b: &mut Builder, seq: u32, af: Af, table: u32) {
    b.clear();
    b.begin(
        libc::RTM_GETROUTE,
        (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16,
        seq,
    );
    let t8 = u8::try_from(table).unwrap_or(0);
    b.raw(&[af.raw() as u8, 0, 0, 0, t8, 0, 0, 0, 0, 0, 0, 0]);
    if table > 255 {
        b.attr_u32(RTA_TABLE, table);
    }
    b.end();
}

#[derive(Default)]
struct Hop {
    gw: Option<IpAddr>,
    flow: Option<u32>,
    labels: smallvec::SmallVec<[Label; 2]>,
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
                    self.labels = v
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .map(|c| Label(u32::from_be_bytes(*c) >> 12))
                        .collect();
                }
            }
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
        _ => return None,
    };
    if flags & RTM_F_CLONED != 0 || tos != 0 || src_len != 0 || protocol == 0 {
        return None;
    }
    let mut dst = None;
    let mut table = u32::from(t8);
    let mut oif = 0;
    let mut a = KAttrs::new(Dest::None, 0);
    let mut hop = Hop::default();
    let mut multi = None;
    for (t, v) in Attrs(m.body.get(12..)?) {
        match t {
            RTA_DST if v.len() == want => dst = ip(v),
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
