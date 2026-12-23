//! 出方向:能不能发(`bgp_preexport`)、发之前怎么改属性(`bgp_update_attrs`)。

use crate::af::Af;
use crate::aspath;
use crate::attrs::*;
use crate::community as com;
use crate::config::*;
use rbird_bgp_types::attr::{self, *};
use rbird_core::*;
use std::borrow::Cow;
use std::net::IpAddr;
use std::sync::Arc;

/// 出方向要用到的会话状态。会话建立时算好,之后只读。
#[derive(Clone, Debug)]
pub struct ExportCtx {
    pub proto: ProtoId,
    pub is_interior: bool,
    pub public_as: u32,
    pub rr_cluster_id: u32,
    pub remote_ip: IpAddr,
    /// 单跳会话所在接口。
    pub iface: Option<IfIndex>,
    pub as4: bool,
    pub peer_llgr_aware: bool,
}

/// 出方向要用到的通道状态。
#[derive(Clone, Debug)]
pub struct ExportChan {
    pub af: Af,
    pub ext_next_hop: bool,
    /// 自己当下一跳时用的地址。
    pub next_hop: Nh,
}

const ORIGIN_INCOMPLETE: u32 = 2;

/// 过滤器之前的检查:返回假就不发(BIRD 的 preexport)。
pub fn preexport(x: &ExportCtx, cf: &BgpConfig, af: Af, r: &Route, src: Option<&BgpPeer>) -> bool {
    if r.src.proto == x.proto {
        return false;
    }
    let Some(src) = src else { return true };
    let a = &r.attrs.ext;
    let internal = cf.is_internal();
    if internal && src.is_internal && cf.local_as == src.local_as {
        if !cf.rr_client && !src.rr_client {
            return false;
        }
        if x.rr_cluster_id != 0
            && a.clist(CLUSTER_LIST)
                .is_some_and(|l| l.contains(&x.rr_cluster_id))
        {
            return false;
        }
    }
    if let (true, Some(l)) = (cf.interpret_communities, a.clist(COMMUNITY)) {
        if l.contains(&com::NO_ADVERTISE)
            || (!internal && l.contains(&com::NO_EXPORT_SUBCONFED))
            || (!cf.is_interior() && l.contains(&com::NO_EXPORT))
            || (!x.peer_llgr_aware && l.contains(&com::LLGR_STALE))
        {
            return false;
        }
    }
    let upstream = matches!(
        cf.local_role,
        Some(Role::Customer | Role::Peer | Role::RsClient)
    );
    !(af.role_applicable() && upstream && a.find(OTC).is_some())
}

fn mode_matches(m: NhMode, src: Option<&BgpPeer>) -> bool {
    match m {
        NhMode::No => false,
        NhMode::All => true,
        NhMode::Ibgp => src.is_some_and(|s| s.is_internal),
        NhMode::Ebgp => src.is_some_and(|s| !s.is_internal),
    }
}

/// 路由自己的 IGP 开销(`rt_get_igp_metric`)。
fn own_igp_metric(r: &RouteAttrs) -> Option<u32> {
    r.get_u32(AttrCode::IGP_METRIC)
        .or_else(|| (r.source == RtsSource::Device).then_some(0))
        .or_else(|| r.get_u32(AttrCode::OSPF_METRIC1))
        .filter(|m| *m < IGP_METRIC_UNKNOWN)
}

fn set_aigp(old: &[u8], metric: u64) -> Vec<u8> {
    let mut o = vec![1, 0, 11];
    o.extend_from_slice(&metric.to_be_bytes());
    let mut d = old;
    let mut dropped = false;
    // 度量是类型 1,排最前;其余 TLV 照抄
    while let &[t, h, l, ..] = d {
        let n = u16::from_be_bytes([h, l]) as usize;
        if n < 3 || n > d.len() {
            break;
        }
        if t != 1 || dropped {
            o.extend_from_slice(&d[..n]);
        }
        dropped |= t == 1;
        d = &d[n..];
    }
    o
}

/// 算出要发的属性。`Err` 是写日志的原因,此时这条路由改为撤销。
pub fn update_attrs(
    x: &ExportCtx,
    cf: &BgpConfig,
    cc: &BgpChannelConfig,
    ch: &ExportChan,
    r: &RouteAttrs,
    src: Option<&BgpPeer>,
) -> Result<ExtAttrs, String> {
    let a0 = &r.ext;
    let mut a = a0.clone();
    let internal = cf.is_internal();
    let interior = cf.is_interior();

    if a0.find(ORIGIN).is_none() {
        let v = if src.is_some() { ORIGIN_INCOMPLETE } else { 0 };
        a.put_bgp(ORIGIN, AttrRef::U32(v));
    }

    let mut path = Cow::Borrowed(a0.path().unwrap_or(&[]));
    if (cf.confederation == 0 || !interior) && aspath::contains_confed(&path) {
        path = aspath::strip_confed(&path).into();
    }
    if internal || cf.rs_client {
        if a0.path().is_none() {
            a.put_bgp(AS_PATH, AttrRef::AsPath(&[]));
        }
    } else {
        let kind = if interior {
            aspath::CONFED_SEQUENCE
        } else {
            aspath::SEQUENCE
        };
        let p = aspath::prepend_kind(&path, kind, x.public_as);
        a.put_bgp(AS_PATH, AttrRef::AsPath(&p));
        // 别人给的 MED 不往外传,出方向过滤器刚设的除外
        let fresh = a0
            .find(MED)
            .is_some_and(|e| e.flags.contains(AttrFlags::FRESH));
        if !interior && !fresh && !cf.allow_med {
            a.unset(code(MED));
        }
    }

    let local_nh = next_hop(x, cc, ch, r, src, a0, &mut a)?;

    if interior && a0.find(LOCAL_PREF).is_none() {
        a.put_bgp(LOCAL_PREF, AttrRef::U32(cf.default_local_pref));
    }

    if local_nh {
        let old = a0.opaque(AIGP);
        let base = old.and_then(aigp_metric);
        let step = match r.igp_metric {
            _ if r.dest == Dest::Unreachable => u64::MAX,
            m if m >= IGP_METRIC_UNKNOWN => u64::MAX,
            m => m.max(1) as u64,
        };
        let m = match base {
            Some(b) => Some(b.saturating_add(step)),
            None if cc.aigp_originate && r.source != RtsSource::Bgp => {
                own_igp_metric(r).map(u64::from)
            }
            None => None,
        };
        if let Some(m) = m {
            let old = old.filter(|_| base.is_some()).unwrap_or(&[]);
            a.put_bgp(AIGP, AttrRef::Opaque(&set_aigp(old, m)));
        }
    }

    if let Some(s) = src.filter(|s| s.is_internal && internal && s.local_as == cf.local_as) {
        if a0.find(ORIGINATOR_ID).is_none() {
            a.put_bgp(ORIGINATOR_ID, AttrRef::RouterId(s.remote_id));
        }
        let mut l: Arc<[u32]> = a0.clist(CLUSTER_LIST).unwrap_or(&[]).into();
        if s.rr_cluster_id != 0 {
            l = com::prepend(&l, s.rr_cluster_id);
        }
        if x.rr_cluster_id != 0 && s.rr_cluster_id != x.rr_cluster_id {
            l = com::prepend(&l, x.rr_cluster_id);
        }
        a.put_bgp(CLUSTER_LIST, AttrRef::Clist(&l));
    }

    if !x.as4 {
        if let Some(p) = a
            .path()
            .filter(|p| aspath::contains_as4(p))
            .map(<[u8]>::to_vec)
        {
            a.put_bgp(AS_PATH, AttrRef::AsPath(&aspath::to_old(&p)));
            a.put_bgp(AS4_PATH, AttrRef::AsPath(&aspath::strip_confed(&p)));
        }
        let agg = a
            .opaque(AGGREGATOR)
            .filter(|g| g.len() == 8 && g[..2] != [0, 0]);
        if let Some(g) = agg.map(<[u8]>::to_vec) {
            let mut old = g.clone();
            old[..4].copy_from_slice(&aspath::AS_TRANS.to_be_bytes());
            a.put_bgp(AGGREGATOR, AttrRef::Opaque(&old));
            a.put_bgp(AS4_AGGREGATOR, AttrRef::Opaque(&g));
        }
    }

    let downstream = matches!(
        cf.local_role,
        Some(Role::Provider | Role::Peer | Role::RsServer)
    );
    if ch.af.role_applicable() && downstream && a.find(OTC).is_none() {
        a.put_bgp(OTC, AttrRef::U32(x.public_as));
    }

    normalize(cf, cc, src.is_some(), &a)
}

/// 逐个属性的检查、排序和取舍(`bgp_export_attrs`)。
fn normalize(
    cf: &BgpConfig,
    cc: &BgpChannelConfig,
    from_bgp: bool,
    a: &ExtAttrs,
) -> Result<ExtAttrs, String> {
    const OT: u8 = OPTIONAL | TRANSITIVE;
    let internal = cf.is_internal();
    let interior = cf.is_interior();
    let mut out = ExtBuilder::new();
    for e in a.iter() {
        let Some(id) = attr::id(e.code) else { continue };
        let mut f = e.flags.wire();
        if let Some((_, std)) = attr::known(id) {
            f = std | f & PARTIAL;
            if from_bgp && e.flags.contains(AttrFlags::ORIGINATED) && std & OT == OT {
                f |= PARTIAL;
            }
        } else if f & TRANSITIVE == 0 {
            continue;
        } else {
            f |= PARTIAL;
        }
        let f = AttrFlags(f as u16);
        let mut put = |v: AttrRef<'_>| out.push(e.code, f, v);
        match (e.value, id) {
            (AttrRef::U32(v), ORIGIN) if v > 2 => {
                return Err(format!("Malformed ORIGIN attribute - invalid value ({v})"));
            }
            (_, LOCAL_PREF) if !interior && !cf.allow_local_pref => {}
            (_, ORIGINATOR_ID | CLUSTER_LIST) if !internal => {}
            (_, AIGP) if cc.aigp != Some(true) => {}
            (AttrRef::Clist([]) | AttrRef::Lclist([]), _) => {}
            (AttrRef::Clist(l), COMMUNITY) if !l.is_sorted() => {
                let mut v = l.to_vec();
                v.sort_unstable();
                put(AttrRef::Clist(&v));
            }
            (AttrRef::Lclist(l), _) if !l.is_sorted() => {
                let mut v = l.to_vec();
                v.sort_unstable();
                put(AttrRef::Lclist(&v));
            }
            (AttrRef::Eclist(l), _) => {
                let keep = |c: &u64| interior || c & com::EC_NONTRANSITIVE == 0;
                let mut v: Vec<u64> = l.iter().filter(keep).collect();
                v.sort_unstable();
                if !v.is_empty() {
                    put(AttrRef::Eclist(EcSlice::Plain(&v)));
                }
            }
            (v, _) => put(v),
        }
    }
    Ok(out.finish())
}

/// 决定下一跳。返回真表示用了本机地址。
fn next_hop(
    x: &ExportCtx,
    cc: &BgpChannelConfig,
    ch: &ExportChan,
    r: &RouteAttrs,
    src: Option<&BgpPeer>,
    a0: &ExtAttrs,
    a: &mut ExtAttrs,
) -> Result<bool, String> {
    let v4 = ch.af.is_ipv4();
    let force_self = mode_matches(cc.next_hop_self, src);
    let af_ok = |ip: IpAddr| ip.is_ipv4() == v4 || ch.ext_next_hop;
    let same_iface = |i: IfIndex| x.iface == Some(i) && i != IfIndex(0);
    let cur = a0.find(NEXT_HOP);
    let use_attr = cur.is_some_and(|e| {
        let Some(nh) = nh_get(e.value) else {
            return false;
        };
        if force_self {
            return false;
        }
        if mode_matches(cc.next_hop_keep.unwrap_or_default(), src)
            || e.flags.contains(AttrFlags::FRESH)
        {
            return true;
        }
        if !af_ok(nh.addr) {
            return false;
        }
        // 和 BIRD 一样只看主地址:只有本地链路的下一跳不传给内部邻居
        (x.is_interior && nh.addr != ZERO6) || src.is_some_and(|s| same_iface(s.iface))
    });
    let mut local = false;
    if !use_attr {
        let gw = match &r.dest {
            Dest::Unicast(n) if n.len() == 1 && !force_self => n[0]
                .gw
                .filter(|g| !crate::neigh::is_link_local(*g) && af_ok(*g))
                .filter(|_| x.is_interior || same_iface(n[0].iface)),
            _ => None,
        };
        local = gw.is_none();
        let nh = gw.map_or(ch.next_hop, |addr| Nh { addr, ll: None });
        a.put_bgp(NEXT_HOP, nh.into());
    }

    let Some(nh) = a.next_hop() else {
        return Err("Missing NEXT_HOP attribute".into());
    };
    let bad = |s: String| Err(format!("Invalid NEXT_HOP attribute - {s}"));
    if nh.addr.is_unspecified() && nh.ll.is_none() {
        return bad("zero address".into());
    }
    if nh.addr == x.remote_ip || nh.ll.map(IpAddr::V6) == Some(x.remote_ip) {
        return bad(format!("neighbor address {}", x.remote_ip));
    }
    if !af_ok(nh.addr) {
        let name = ch.af.desc().map_or("?", |d| d.name);
        return bad(format!(
            "mismatched address family ({} for {name})",
            nh.addr
        ));
    }
    Ok(local)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::{base, T};
    use rbird_bgp_types::aspath::{CONFED_SEQUENCE, SEQUENCE};

    fn export(cf: &mut BgpConfig, path: &[u8]) -> String {
        cf.finalize(&T).unwrap();
        let x = ExportCtx {
            proto: ProtoId(1),
            is_interior: cf.is_interior(),
            public_as: 64496,
            rr_cluster_id: 0,
            remote_ip: "192.0.2.2".parse().unwrap(),
            iface: None,
            as4: true,
            peer_llgr_aware: true,
        };
        let nh = Nh {
            addr: "192.0.2.1".parse().unwrap(),
            ll: None,
        };
        let ch = ExportChan {
            af: Af::IPV4,
            ext_next_hop: false,
            next_hop: nh,
        };
        let mut r = RouteAttrs::new(RtsSource::Bgp, Dest::Blackhole, 100);
        r.put(
            AttrCode::BGP_AS_PATH,
            AttrFlags(0x40),
            AttrRef::AsPath(path),
        );
        let a = update_attrs(&x, cf, &cf.channels[0], &ch, &r, None).unwrap();
        aspath::format(a.path().unwrap())
    }

    /// 联盟段出联盟时的处理,逐种会话对照 `bgp_update_attrs()`。
    #[test]
    fn confederation_segments() {
        let p = aspath::prepend_kind(&[], SEQUENCE, 64510);
        let p = aspath::prepend_kind(&p, CONFED_SEQUENCE, 64505);
        assert_eq!(
            export(&mut base(64496, 64497), &p),
            "64496 64510",
            "普通 eBGP 去掉"
        );
        let mut member = base(64506, 64507);
        member.confederation = 64496;
        member.confederation_member = true;
        assert_eq!(export(&mut member, &p), "(64496 64505) 64510");
        // BIRD 2.17.5 算出了剥掉联盟段的路径却没写回属性(attrs.c 的 bgp_update_attrs),
        // 所以发给 rs client 的路径里带着联盟内部的 AS。以 BIRD 为准,见 docs/modules/bgp.md
        let mut rs = base(64496, 64497);
        rs.rs_client = true;
        assert_eq!(export(&mut rs, &p), "(64505) 64510");
    }
}
