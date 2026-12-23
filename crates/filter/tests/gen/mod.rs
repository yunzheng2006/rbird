//! 随机的路由和过滤器,`tests/equiv.rs` 与 `examples/dump.rs` 共用。

use rbird_bgp_types::util::Rng;
use rbird_core::*;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::IpAddr;
use std::sync::Arc;

pub fn mix(x: impl Hash) -> u64 {
    let mut h = DefaultHasher::new();
    x.hash(&mut h);
    h.finish()
}

/// 答案由问题算出来,前后一致。`salt` 变了答案就变,模拟 ROA 表、接口的变化。
pub struct Env {
    pub salt: u64,
}
impl FilterEnv for Env {
    fn roa_check(&self, t: TableId, net: &Net, asn: u32) -> RoaResult {
        match mix((self.salt, t.0, format!("{net:?}"), asn)) % 4 {
            0 => RoaResult::Valid,
            1 => RoaResult::Invalid,
            _ => RoaResult::Unknown,
        }
    }
    fn proto_name(&self, p: ProtoId) -> Option<Arc<str>> {
        (!p.0.is_multiple_of(3)).then(|| format!("dyn{}", self.salt % 2).into())
    }
    fn iface(&self, _: IfIndex) -> Option<Arc<Iface>> {
        None
    }
    fn iface_by_name(&self, _: &str) -> Option<Arc<Iface>> {
        None
    }
    fn neighbor(&self, ip: IpAddr, _: Option<IfIndex>, _: bool) -> Option<IfIndex> {
        let h = mix((self.salt, ip));
        h.is_multiple_of(2)
            .then_some(IfIndex(1 + (h >> 8) as u32 % 3))
    }
}

/// 配置里出现过的团体、ASN、前缀:随机路由从里面取,才走得到各个分支。
#[derive(Default)]
pub struct Pool {
    lc: Vec<[u32; 3]>,
    pair: Vec<u32>,
    asn: Vec<u32>,
    v4: Vec<Prefix4>,
    v6: Vec<Prefix6>,
}

pub fn pool(text: &str) -> Pool {
    let mut p = Pool::default();
    let mut own = 64500;
    for part in text.split('(').skip(1) {
        let Some((inner, _)) = part.split_once(')') else {
            continue;
        };
        let nums: Vec<Option<u32>> = inner.split(',').map(|x| x.trim().parse().ok()).collect();
        match nums[..] {
            [Some(a), Some(b), c] => {
                own = a;
                p.lc.push([a, b, c.unwrap_or(7)]);
            }
            [Some(a), Some(b)] if a < 65536 && b < 65536 => p.pair.push(a << 16 | b),
            _ => {}
        }
    }
    for w in text.split(|c: char| !(c.is_ascii_alphanumeric() || ":./".contains(c))) {
        if let Some((a, l)) = w.split_once('/') {
            let Ok(l) = l.parse::<u8>() else { continue };
            match a.parse::<IpAddr>() {
                Ok(IpAddr::V4(a)) => p.v4.extend(Prefix4::masked(a, l)),
                Ok(IpAddr::V6(a)) => p.v6.extend(Prefix6::masked(a, l)),
                _ => {}
            }
        } else if let Ok(n) = w.parse::<u32>() {
            if n > 1000 {
                p.asn.push(n);
            }
        }
    }
    p.lc.extend([[own, 1, 1], [own, 8, 1], [64511, 2, 3]]);
    p.pair
        .extend([64500 << 16 | 1, 65535 << 16 | 666, 65535 << 16 | 65281]);
    p.asn.extend([own, 64501, 65536, 13]);
    p.v4.extend(Prefix4::masked([198, 51, 100, 0].into(), 24));
    p.v6.extend(Prefix6::masked("2001:db8::".parse().unwrap(), 32));
    p
}

pub fn one<T: Copy>(r: &mut Rng, v: &[T]) -> T {
    v[r.below(v.len() as u64) as usize]
}
fn some<T>(r: &mut Rng, max: u64, mut f: impl FnMut(&mut Rng) -> T) -> Vec<T> {
    (0..r.below(max + 1)).map(|_| f(r)).collect()
}

pub fn attrs(r: &mut Rng, p: &Pool, bgp: bool) -> Arc<RouteAttrs> {
    let src = if bgp {
        RtsSource::Bgp
    } else {
        one(
            r,
            &[
                RtsSource::Static,
                RtsSource::Device,
                RtsSource::Ospf,
                RtsSource::OspfExt1,
            ],
        )
    };
    let dest = match r.below(4) {
        0 => Dest::Blackhole,
        1 => Dest::Unreachable,
        _ => Dest::via(
            [192, 0, 2, r.below(9) as u8].into(),
            IfIndex(r.below(3) as u32),
        ),
    };
    let mut a = RouteAttrs::new(src, dest, 100);
    if r.below(2) == 0 {
        a.from = Some([192, 0, 2, r.below(9) as u8].into());
    }
    let f = [
        AttrFlags::NONE,
        AttrFlags(0x40),
        AttrFlags(0xc0),
        AttrFlags::ORIGINATED,
    ];
    let asn = |r: &mut Rng| {
        if r.below(2) == 0 {
            one(r, &p.asn)
        } else {
            1 + r.below(70_000) as u32
        }
    };
    let mut path = Vec::new();
    for _ in 0..r.below(3) {
        let l = some(r, 5, asn);
        if !l.is_empty() {
            path.extend([1 + r.below(2) as u8, l.len() as u8]);
            path.extend(l.iter().flat_map(|x| x.to_be_bytes()));
        }
    }
    if bgp || r.below(4) == 0 {
        a.ext
            .put(AttrCode::BGP_AS_PATH, one(r, &f), AttrRef::AsPath(&path));
    }
    if r.below(3) > 0 {
        let l = some(r, 6, |r| one(r, &p.pair));
        a.ext
            .put(AttrCode::BGP_COMMUNITY, one(r, &f), AttrRef::Clist(&l));
    }
    if r.below(3) > 0 {
        let l = some(r, 18, |r| match r.below(4) {
            0 => [one(r, &p.asn), r.below(15) as u32, r.below(4) as u32],
            _ => one(r, &p.lc),
        });
        a.ext.put(
            AttrCode::BGP_LARGE_COMMUNITY,
            one(r, &f),
            AttrRef::Lclist(&l),
        );
    }
    if r.below(4) == 0 {
        let l: Vec<u64> = some(r, 10, |r| {
            0x0002_0000_0000_0000 | one(r, &p.asn) as u64 & 0xffff
        });
        a.ext.put(
            AttrCode::BGP_EXT_COMMUNITY,
            one(r, &f),
            AttrValue::Eclist(l.into()).as_ref(),
        );
    }
    if r.below(3) == 0 {
        a.ext.put(
            AttrCode::BGP_LOCAL_PREF,
            one(r, &f),
            AttrRef::U32(r.below(400) as u32),
        );
    }
    if r.below(5) == 0 {
        // 留一个"已删除"的记号:BGP 解码、静态路由自己的语句会这样
        a.ext.put(AttrCode::BGP_MED, one(r, &f), AttrRef::U32(5));
        if r.below(2) == 0 {
            a.unset(AttrCode::BGP_MED);
        }
    }
    Arc::new(a)
}

pub fn net(r: &mut Rng, p: &Pool, v6: bool) -> Net {
    if v6 {
        let b = one(r, &p.v6);
        let l = (b.plen() as i32 + r.below(24) as i32 - 6).clamp(0, 128) as u8;
        let noise = if b.plen() < 128 {
            (r.next() as u128) << 48 >> b.plen()
        } else {
            0
        };
        Net::Ip6(Prefix6::masked((b.bits() | noise).into(), l).unwrap())
    } else if r.below(4) == 0 {
        let l = 1 + r.below(32) as u8;
        Net::Ip4(Prefix4::masked((r.next() as u32).into(), l).unwrap())
    } else {
        let b = one(r, &p.v4);
        let l = (b.plen() as i32 + r.below(10) as i32 - 3).clamp(0, 32) as u8;
        let noise = (r.next() as u32).checked_shr(b.plen() as u32).unwrap_or(0);
        Net::Ip4(Prefix4::masked((b.bits() | noise).into(), l).unwrap())
    }
}

/// 随机拼的过滤器:重点是列表连着改、属性读写交错、与前缀有关的条件。
pub fn random_filter(r: &mut Rng) -> String {
    fn cond(r: &mut Rng) -> String {
        let n = r.below(33);
        match r.below(26) {
            0 => format!("net.len > {n}"),
            1 => format!("net.len <= {n}"),
            2 => format!("{n} < net.len"),
            3 => format!("net.len = {n}"),
            4 => "net ~ PS".into(),
            5 => "net !~ PS".into(),
            6 => "net.type = NET_IP4".into(),
            7 => "net = 198.51.100.0/24".into(),
            8 => "net != 198.51.100.0/25".into(),
            9 => "(64500, 1, 1) ~ bgp_large_community".into(),
            10 => "bgp_large_community ~ [(64500, *, *)]".into(),
            11 => "bgp_path ~ [= * 64501 * =]".into(),
            12 => "roa_check(r4, net, bgp_path.last) = ROA_INVALID".into(),
            13 => "roa_check(r4) = ROA_VALID".into(),
            14 => "defined(bgp_large_community)".into(),
            15 => "defined(bgp_community)".into(),
            16 => "bgp_community ~ [(64500, *)]".into(),
            17 => "n > 3".into(),
            18 => "source = RTS_BGP".into(),
            19 => "proto ~ \"dyn1*\"".into(),
            24 => "net.ip ~ 198.51.0.0/16".into(),
            20 => "has(bgp_large_community, 5)".into(),
            21 => format!("pick({n}, 3)"),
            22 => format!("tag_is({k})", k = n % 4),
            23 => "deep(2)".into(),
            _ => "kind(net.len, 4) > 2".into(),
        }
    }
    fn stmt(r: &mut Rng, deep: u32) -> String {
        let k = r.below(4);
        match r.below(if deep > 3 { 24 } else { 31 }) {
            0 | 1 => format!("bgp_large_community.add((64500, {k}, {k}));"),
            2 => format!("bgp_large_community.delete((64500, {k}, {k}));"),
            3 => format!("bgp_large_community.delete([(64500, {k}, *)]);"),
            4 => format!("bgp_large_community.filter([(64500, 0..{k}, *)]);"),
            5 => format!("bgp_community.add((64500, {k}));"),
            6 => format!("bgp_community.delete([(64500, 1..{k}), (65535, *)]);"),
            7 => format!("bgp_community.delete((64500, {k}));"),
            8 => format!("bgp_ext_community.add((rt, 64500, {k}));"),
            9 => format!("bgp_ext_community.delete([(rt, 64500, 0..{k})]);"),
            10 => format!("bgp_path.prepend(6450{k});"),
            11 => format!("bgp_local_pref = {k}; bgp_med = net.len;"),
            12 => "unset(bgp_med);".into(),
            13 => "unset(bgp_large_community);".into(),
            14 => "n = n + bgp_large_community.len;".into(),
            15 => "l = bgp_large_community; l.add((9,9,9)); bgp_large_community = l;".into(),
            16 => "print net, \" \", bgp_large_community;".into(),
            17 => format!("bgp_large_community.add((64500, n, {k}));"),
            18 => "bgp_community = -empty-;".into(),
            19 => "bump();".into(),
            20 => format!("bgp_large_community.add(mark({k}));"),
            21 => "preference = 100 + net.len; my = n;".into(),
            22 => "gw = 192.0.2.7;".into(),
            23 => format!("n = 10 / (net.len - {});", 20 + k),
            24 => "accept;".into(),
            25 => format!("n = kind(net.len, {k}); bgp_large_community.add((64500, 8, n));"),
            26 => "reject;".into(),
            _ => {
                let (c, d) = (cond(r), cond(r));
                let op = one(r, &["&&", "||"]);
                let a = block(r, deep + 1);
                if r.below(2) == 0 {
                    format!("if {c} {op} {d} then {{ {a} }}")
                } else {
                    let b = block(r, deep + 1);
                    format!("if {c} then {{ {a} }} else {{ {b} }}")
                }
            }
        }
    }
    fn block(r: &mut Rng, deep: u32) -> String {
        (0..1 + r.below(5)).map(|_| stmt(r, deep) + "\n").collect()
    }
    let b = block(r, 0) + &block(r, 0);
    let end = if r.below(5) == 0 { "" } else { "accept;" };
    format!("filter {{ int n = 0; lclist l;\n{b}{end} }}")
}

pub const HEAD: &str = "roa4 table r4;\nattribute int my;\n\
define PS = [198.51.100.0/22{22,30}, 203.0.113.0/24, 10.0.0.0/8+];\n\
function has(lclist x; int k) -> bool { return (64500, k, k) ~ x; }\n\
function tag_is(int k) -> bool { return (64500, 1, k) ~ bgp_large_community; }\n\
function pick(int a; int b) -> bool { if a > b then return net.len > a; a = a + 1; return tag_is(a) || tag_is(1); }\n\
function deep(int a) -> bool { int c = a; if c = 0 then return true; { int c = 7; c = c + a; if tag_is(c) then return false; } if a > 1 then return tag_is(a) && !pick(a, a); return false; }\n\
function kind(int l; int m) -> int { case l { 8..16: return m; 24: return m / (l - 23); 25..32: { if tag_is(m) then return 1; print \"k\", l; } } return 10 / m; }\n\
function bump() { bgp_large_community.add((64500, 7, net.len)); bgp_med = 7; }\n\
function mark(int k) -> lc { bgp_large_community.add((64500, 6, k)); return (64500, 5, k); }\n\
protocol device {}\n";
