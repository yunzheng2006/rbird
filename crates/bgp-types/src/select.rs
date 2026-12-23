//! BGP 选路(参照 `attrs.c` 的 `bgp_rte_better` / `bgp_rte_mergable` / `bgp_rte_recalculate`)。

use crate::attr::{self, code};
use crate::{aspath, community as com};
use rbird_core::*;

/// `RouteView::pflags`:`deterministic med` 组内落选(BIRD 的 `BGP_REF_SUPPRESSED`)。
pub const SUPPRESSED: u8 = 1;

/// 注册给路由表的 BGP 选路规则。
#[derive(Clone, Copy, Debug, Default)]
pub struct BgpOps;

fn path(a: &RouteAttrs) -> Option<&[u8]> {
    match a.get(AttrCode::BGP_AS_PATH)? {
        AttrRef::AsPath(p) => Some(p),
        _ => None,
    }
}
fn clist(a: &RouteAttrs, id: u8) -> Option<&[u32]> {
    match a.get(code(id))? {
        AttrRef::Clist(l) => Some(l),
        _ => None,
    }
}
/// 是否带 LLGR_STALE 团体。
pub fn is_stale(a: &RouteAttrs) -> bool {
    clist(a, attr::COMMUNITY).is_some_and(|l| l.contains(&com::LLGR_STALE))
}

/// 路由来自哪个邻居 AS;没有 AS 路径时算本机产生。
pub fn neighbor_as(a: &RouteAttrs) -> u32 {
    path(a)
        .and_then(aspath::first_regular)
        .unwrap_or_else(|| match &a.bgp {
            Some(p) if p.confederation != 0 => p.confederation,
            Some(p) => p.local_as,
            None => 0,
        })
}

/// 路由上 AIGP 度量加到下一跳的开销;没有 AIGP 为 `None`。
/// 与 BIRD 一样,饱和到最大值也算没有。
pub fn total_aigp(a: &RouteAttrs, dest: &Dest, igp_metric: u32) -> Option<u64> {
    let AttrRef::Opaque(b) = a.get(AttrCode::BGP_AIGP)? else {
        return None;
    };
    let base = attr::aigp_metric(b)?;
    let step = if *dest == Dest::Unreachable || igp_metric >= IGP_METRIC_UNKNOWN {
        u64::MAX
    } else {
        igp_metric.max(1) as u64
    };
    Some(base.saturating_add(step)).filter(|m| *m < u64::MAX)
}

/// 决定优劣的各项,越小越好,依次比较。`mergable` 要求它们全都相等。
struct Key {
    suppressed: bool,
    unresolvable: bool,
    stale: bool,
    local_pref: std::cmp::Reverse<u32>,
    aigp: u64,
    path_len: u32,
    origin: u32,
    med: u32,
    interior: bool,
    igp: u32,
}

fn key(r: &RouteView<'_>) -> Key {
    let a = r.attrs;
    let p = a.bgp.as_deref();
    Key {
        suppressed: r.pflags & SUPPRESSED != 0,
        unresolvable: *r.dest == Dest::Unreachable,
        stale: is_stale(a),
        local_pref: std::cmp::Reverse(
            a.get_u32(AttrCode::BGP_LOCAL_PREF)
                .unwrap_or(p.map_or(100, |p| p.default_local_pref)),
        ),
        aigp: total_aigp(a, r.dest, r.igp_metric).unwrap_or(u64::MAX),
        path_len: path(a).map_or(aspath::MAXLEN, aspath::length),
        origin: a.get_u32(AttrCode::BGP_ORIGIN).unwrap_or(2),
        med: a
            .get_u32(AttrCode::BGP_MED)
            .unwrap_or(p.map_or(0, |p| p.default_med)),
        interior: p.is_some_and(|p| p.is_interior),
        igp: if p.is_none_or(|p| p.igp_metric) {
            r.igp_metric
        } else {
            0
        },
    }
}

/// 两边任一会话打开了某选项。
fn either(a: &RouteView<'_>, b: &RouteView<'_>, f: fn(&BgpPeer) -> bool) -> bool {
    [a, b].iter().any(|r| r.attrs.bgp.as_deref().is_some_and(f))
}

/// 比到 IGP 开销为止(`e)` 步)。相等说明只差路由器号之类的末位条件。
/// `with_aigp` 为假时跳过 AIGP(BIRD 的 mergable 不比它)。
fn compare(a: &RouteView<'_>, b: &RouteView<'_>, with_aigp: bool) -> std::cmp::Ordering {
    let (x, y) = (key(a), key(b));
    let lens = !with_lengths(a, b);
    let med = either(a, b, |p| p.med_metric) || neighbor_as(a.attrs) == neighbor_as(b.attrs);
    x.suppressed
        .cmp(&y.suppressed)
        .then(x.unresolvable.cmp(&y.unresolvable))
        .then(x.stale.cmp(&y.stale))
        .then(x.local_pref.cmp(&y.local_pref))
        .then(if with_aigp {
            x.aigp.cmp(&y.aigp)
        } else {
            std::cmp::Ordering::Equal
        })
        .then(if lens {
            std::cmp::Ordering::Equal
        } else {
            x.path_len.cmp(&y.path_len)
        })
        .then(x.origin.cmp(&y.origin))
        .then(if med {
            x.med.cmp(&y.med)
        } else {
            std::cmp::Ordering::Equal
        })
        .then(x.interior.cmp(&y.interior))
        .then(x.igp.cmp(&y.igp))
}
fn with_lengths(a: &RouteView<'_>, b: &RouteView<'_>) -> bool {
    either(a, b, |p| p.compare_path_lengths)
}

impl RouteOps for BgpOps {
    fn better(&self, new: &RouteView<'_>, old: &RouteView<'_>) -> bool {
        let c = compare(new, old, true);
        if c.is_ne() {
            return c.is_lt();
        }
        let id = |r: &RouteView<'_>| {
            r.attrs
                .get_u32(AttrCode::BGP_ORIGINATOR_ID)
                .unwrap_or(r.attrs.bgp.as_ref().map_or(0, |p| p.remote_id.0))
        };
        let (n, o) = (id(new), id(old));
        // RFC 5004:都是外部路由时保留老的
        let internal = new.attrs.bgp.as_ref().is_some_and(|p| p.is_internal);
        if either(new, old, |p| p.prefer_older) && !internal && n != o {
            return false;
        }
        let cl = |r: &RouteView<'_>| clist(r.attrs, attr::CLUSTER_LIST).map_or(0, <[u32]>::len);
        // BIRD 的 ip_addr 把 IPv4 存成映射地址,比大小时也按那个
        let ip = |r: &RouteView<'_>| {
            r.attrs.bgp.as_ref().map(|p| match p.remote_ip {
                std::net::IpAddr::V4(a) => a.to_ipv6_mapped(),
                std::net::IpAddr::V6(a) => a,
            })
        };
        n.cmp(&o)
            .then_with(|| cl(new).cmp(&cl(old)))
            .then_with(|| ip(new).cmp(&ip(old)))
            .is_lt()
    }

    fn mergable(&self, pri: &RouteView<'_>, sec: &RouteView<'_>) -> bool {
        compare(pri, sec, false).is_eq()
    }

    fn igp_metric(&self, r: &RouteView<'_>) -> u32 {
        let m = total_aigp(r.attrs, r.dest, r.igp_metric).unwrap_or(u64::MAX);
        m.min(IGP_METRIC_UNKNOWN as u64) as u32
    }

    fn needs_recalculate(&self, a: &RouteAttrs) -> bool {
        a.bgp.as_ref().is_some_and(|p| p.deterministic_med)
    }

    /// 在同一邻居 AS、同一优先级的一组里先选出最好的,其余打上 [`SUPPRESSED`]。
    fn recalculate(
        &self,
        routes: &mut [RouteView<'_>],
        mut new: Option<&mut RouteView<'_>>,
        mut old: Option<&mut RouteView<'_>>,
        old_best: Option<&RouteView<'_>>,
    ) -> bool {
        let group = |a: &RouteAttrs| (a.preference, neighbor_as(a));
        if let (Some(n), Some(o)) = (&mut new, &mut old) {
            if group(n.attrs) != group(o.attrs) {
                // 换了组:当成一次撤销加一次新增
                let a = self.recalculate(routes, None, Some(o), old_best);
                let b = self.recalculate(routes, Some(n), None, old_best);
                return a || b;
            }
        }
        let Some(g) = new.as_deref().or(old.as_deref()).map(|r| group(r.attrs)) else {
            return false;
        };
        let old_suppressed = old.as_ref().is_some_and(|o| o.pflags & SUPPRESSED != 0);
        if let Some(n) = &mut new {
            n.pflags |= SUPPRESSED;
        }
        if let Some(o) = &mut old {
            o.pflags |= SUPPRESSED;
            if old_suppressed && !new.as_deref().is_some_and(|n| self.better(n, o)) {
                return false;
            }
        }
        let member = |r: &RouteView<'_>| self.needs_recalculate(r.attrs) && group(r.attrs) == g;
        // `None` 表示目前最好的是 new
        let mut best: Option<usize> = None;
        for i in 0..routes.len() {
            if !member(&routes[i]) {
                continue;
            }
            routes[i].pflags |= SUPPRESSED;
            let cur = best.map(|b| &routes[b]).or(new.as_deref());
            if cur.is_none_or(|c| self.better(&routes[i], c)) {
                best = Some(i);
            }
        }
        let Some(r) = best.map(|b| routes[b]).or(new.as_deref().copied()) else {
            return false;
        };
        let new_is_best = best.is_none();
        if let Some(n) = &mut new {
            if new_is_best || self.mergable(&r, n) {
                n.pflags &= !SUPPRESSED;
            }
        }
        for (i, s) in routes.iter_mut().enumerate() {
            if member(s) && (best == Some(i) || self.mergable(&r, s)) {
                s.pflags &= !SUPPRESSED;
            }
        }
        if new_is_best {
            old_best.is_some_and(|b| group(b.attrs) == g)
        } else {
            !old_suppressed
        }
    }

    fn modify_stale(&self, a: &RouteAttrs) -> StaleAction {
        let l = clist(a, attr::COMMUNITY).unwrap_or(&[]);
        if l.contains(&com::NO_LLGR) {
            return StaleAction::Drop;
        }
        if l.contains(&com::LLGR_STALE) {
            return StaleAction::Keep;
        }
        let flags = a
            .entry(AttrCode::BGP_COMMUNITY)
            .map_or(AttrFlags(0xe0), |e| e.flags);
        let v: Vec<u32> = l.iter().copied().chain([com::LLGR_STALE]).collect();
        let mut a = a.clone();
        a.put(AttrCode::BGP_COMMUNITY, flags, AttrRef::Clist(&v));
        StaleAction::Replace(a)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn peer(id: u32, internal: bool, det: bool) -> PeerRef {
        PeerRef(Arc::new(BgpPeer {
            proto: ProtoId(id),
            remote_ip: std::net::Ipv4Addr::from(0xc0000200 + id).into(),
            iface: IfIndex(0),
            local_as: 64496,
            remote_as: if internal { 64496 } else { 64500 },
            confederation: 0,
            remote_id: RouterId(id),
            rr_cluster_id: 0,
            is_internal: internal,
            is_interior: internal,
            rr_client: false,
            rs_client: false,
            default_local_pref: 100,
            default_med: 0,
            compare_path_lengths: true,
            med_metric: false,
            igp_metric: true,
            prefer_older: false,
            deterministic_med: det,
        }))
    }
    fn route(p: &PeerRef, path: &[u32], med: u32) -> RouteAttrs {
        let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::via(p.remote_ip, IfIndex(1)), 100);
        let mut w = vec![2, path.len() as u8];
        path.iter().for_each(|x| w.extend(x.to_be_bytes()));
        a.put(AttrCode::BGP_ORIGIN, AttrFlags(0x40), AttrRef::U32(0));
        a.put(AttrCode::BGP_AS_PATH, AttrFlags(0x40), AttrRef::AsPath(&w));
        a.put(AttrCode::BGP_MED, AttrFlags(0x80), AttrRef::U32(med));
        a.bgp = Some(p.clone());
        a
    }
    fn view(a: &RouteAttrs, n: u32) -> RouteView<'_> {
        let src = RouteSrc {
            proto: ProtoId(n),
            private: 0,
            global: n,
        };
        RouteView {
            src,
            attrs: a,
            dest: &a.dest,
            igp_metric: a.igp_metric,
            pflags: 0,
        }
    }

    #[test]
    fn order_of_rules() {
        let (e1, e2, i) = (
            peer(1, false, false),
            peer(2, false, false),
            peer(3, true, false),
        );
        let better = |a: &RouteAttrs, b: &RouteAttrs| {
            let (x, y) = (
                BgpOps.better(&view(a, 1), &view(b, 2)),
                BgpOps.better(&view(b, 2), &view(a, 1)),
            );
            assert!(!(x && y));
            x
        };
        let base = route(&e1, &[64500, 64501], 10);
        assert!(
            better(&base, &route(&e2, &[64500, 64501], 10)),
            "路由器号小"
        );
        assert!(
            better(&route(&e2, &[64500, 64501], 5), &base),
            "同邻居 AS 比 MED"
        );
        assert!(
            better(&base, &route(&e2, &[64510, 64501], 5)),
            "不同邻居 AS 不比 MED"
        );
        assert!(better(&base, &route(&i, &[64500, 64501], 10)), "外部优先");
        assert!(better(&route(&i, &[64500], 10), &base), "路径短");
        let mut lp = route(&i, &[1, 2, 3, 4], 10);
        lp.put(AttrCode::BGP_LOCAL_PREF, AttrFlags(0x40), AttrRef::U32(200));
        assert!(better(&lp, &base));
        let StaleAction::Replace(stale) = BgpOps.modify_stale(&lp) else {
            panic!()
        };
        assert!(better(&base, &stale), "陈旧的排最后");
        let mut far = route(&e2, &[64500, 64501], 10);
        far.igp_metric = 5;
        assert!(BgpOps.mergable(&view(&base, 1), &view(&route(&e2, &[64500, 64501], 10), 2)));
        assert!(!BgpOps.mergable(&view(&base, 1), &view(&far, 2)));
    }

    #[test]
    fn deterministic_med_groups() {
        let (p1, p2, p3) = (
            peer(1, false, true),
            peer(2, false, true),
            peer(3, false, true),
        );
        let (a, b, c) = (
            route(&p1, &[10, 1], 20),
            route(&p2, &[20, 1], 0),
            route(&p3, &[10, 1], 5),
        );
        let mut routes = [view(&a, 1), view(&b, 2)];
        let mut n = view(&c, 3);
        BgpOps.recalculate(&mut routes, Some(&mut n), None, None);
        assert_eq!(n.pflags, 0);
        assert_eq!((routes[0].pflags, routes[1].pflags), (SUPPRESSED, 0));
        // 组内最好的撤掉:剩下的恢复,而且必须整组重选
        let mut o = n;
        let full = BgpOps.recalculate(&mut routes, None, Some(&mut o), None);
        assert!(full);
        assert_eq!(routes[0].pflags, 0);
    }
}
