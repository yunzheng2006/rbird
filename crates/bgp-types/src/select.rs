//! BGP 选路(参照 `attrs.c` 的 `bgp_rte_better` / `bgp_rte_mergable` / `bgp_rte_recalculate`)。

use crate::attr::{self, code};
use crate::{aspath, community as com};
use rbird_core::*;
use std::cmp::Ordering;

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
    neighbor(path(a), a)
}
fn neighbor(path: Option<&[u8]>, a: &RouteAttrs) -> u32 {
    path.and_then(aspath::first_regular)
        .unwrap_or_else(|| match &a.bgp {
            Some(p) if p.confederation != 0 => p.confederation,
            Some(p) => p.local_as,
            None => 0,
        })
}

/// 路由上 AIGP 度量加到下一跳的开销;没有 AIGP 为 `None`。
/// 与 BIRD 一样,饱和到最大值也算没有。
pub fn total_aigp(a: &RouteAttrs, dest: &Dest, igp_metric: u32) -> Option<u64> {
    aigp_total(a.get(AttrCode::BGP_AIGP)?, dest, igp_metric)
}
fn aigp_total(v: AttrRef<'_>, dest: &Dest, igp_metric: u32) -> Option<u64> {
    let AttrRef::Opaque(b) = v else {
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

/// 选路要看的属性,一趟走完,只留原始的值,用到才算。
struct Picked<'a> {
    r: &'a RouteView<'a>,
    peer: Option<&'a BgpPeer>,
    origin: Option<u32>,
    path: Option<&'a [u8]>,
    local_pref: Option<u32>,
    community: &'a [u32],
    aigp: bool,
}

/// 起源之后几步要看的。前面打平了才用得上,一次更新要比好几回,所以只看各项的头。
struct Late<'a> {
    r: &'a RouteView<'a>,
    peer: Option<&'a BgpPeer>,
    med: u32,
    id: u32,
    clusters: usize,
}
impl<'a> Late<'a> {
    #[inline(always)]
    fn new(r: &'a RouteView<'a>) -> Self {
        const CLUSTERS: AttrCode = code(attr::CLUSTER_LIST);
        let peer = r.attrs.bgp.as_deref();
        let mut p = Self {
            r,
            peer,
            med: peer.map_or(0, |p| p.default_med),
            id: peer.map_or(0, |p| p.remote_id.0),
            clusters: 0,
        };
        r.attrs.ext.heads(CLUSTERS, |c, v, n| match (c, v) {
            (AttrCode::BGP_MED, Some(v)) => p.med = v,
            (AttrCode::BGP_ORIGINATOR_ID, Some(v)) => p.id = v,
            (CLUSTERS, _) => p.clusters = n,
            _ => {}
        });
        p
    }
    fn interior(&self) -> bool {
        self.peer.is_some_and(|p| p.is_interior)
    }
    fn igp(&self) -> u32 {
        if self.peer.is_none_or(|p| p.igp_metric) {
            self.r.igp_metric
        } else {
            0
        }
    }
}

impl<'a> Picked<'a> {
    #[inline]
    fn new(r: &'a RouteView<'a>) -> Self {
        let mut p = Self {
            r,
            peer: r.attrs.bgp.as_deref(),
            origin: None,
            path: None,
            local_pref: None,
            community: &[],
            aigp: false,
        };
        for (c, v) in r.attrs.ext.bare() {
            match (c, v) {
                (AttrCode::BGP_ORIGIN, Bare::Int(v)) => p.origin = Some(v),
                (AttrCode::BGP_AS_PATH, Bare::Path(b)) => p.path = Some(b),
                (AttrCode::BGP_LOCAL_PREF, Bare::Int(v)) => p.local_pref = Some(v),
                (AttrCode::BGP_COMMUNITY, Bare::List(l)) => p.community = l,
                (AttrCode::BGP_AIGP, _) => p.aigp = true,
                // 按编号升序,后面没有选路要看的了
                _ if c.0 > AttrCode::BGP_AIGP.0 => break,
                _ => {}
            }
        }
        p
    }
    fn stale(&self) -> bool {
        self.community.contains(&com::LLGR_STALE)
    }
    fn local_pref(&self) -> u32 {
        self.local_pref
            .unwrap_or(self.peer.map_or(100, |p| p.default_local_pref))
    }
    fn aigp(&self) -> u64 {
        let r = self.r;
        let m = self.aigp.then(|| total_aigp(r.attrs, r.dest, r.igp_metric));
        m.flatten().unwrap_or(u64::MAX)
    }
    fn path_len(&self) -> u32 {
        self.path.map_or(aspath::MAXLEN, aspath::length)
    }
    fn origin(&self) -> u32 {
        self.origin.unwrap_or(2)
    }
}

/// 两边任一会话打开了某选项。
#[inline(always)]
fn either(a: Option<&BgpPeer>, b: Option<&BgpPeer>, f: fn(&BgpPeer) -> bool) -> bool {
    a.is_some_and(f) || b.is_some_and(f)
}

/// 最先比的两项,不用读属性。
fn low(r: &RouteView<'_>) -> (bool, bool) {
    (r.pflags & SUPPRESSED != 0, *r.dest == Dest::Unreachable)
}

/// 比到 IGP 开销为止(`e)` 步),各项越小越好,分出胜负就不再往下算。
/// 相等说明只差路由器号之类的末位条件;`mergable` 要求的正是这个。
/// `with_aigp` 为假时跳过 AIGP(BIRD 的 mergable 不比它)。
fn compare(a: &RouteView<'_>, b: &RouteView<'_>, with_aigp: bool) -> Ordering {
    let c = low(a).cmp(&low(b));
    if c.is_ne() {
        return c;
    }
    compare_early(&Picked::new(a), &Picked::new(b), with_aigp)
        .then_with(|| compare_late(&Late::new(a), &Late::new(b)))
}
/// 到起源为止。
fn compare_early(x: &Picked<'_>, y: &Picked<'_>, with_aigp: bool) -> Ordering {
    let skip = |on: bool, f: &dyn Fn() -> Ordering| if on { f() } else { Ordering::Equal };
    x.stale()
        .cmp(&y.stale())
        .then_with(|| y.local_pref().cmp(&x.local_pref()))
        .then_with(|| skip(with_aigp, &|| x.aigp().cmp(&y.aigp())))
        .then_with(|| {
            let on = either(x.peer, y.peer, |p| p.compare_path_lengths);
            skip(on, &|| x.path_len().cmp(&y.path_len()))
        })
        .then_with(|| x.origin().cmp(&y.origin()))
}
/// 起源之后的几步。
#[inline(always)]
fn compare_late(x: &Late<'_>, y: &Late<'_>) -> Ordering {
    let med = x.med.cmp(&y.med);
    // 只有同一邻居 AS 的才比;MED 本就相等时不必去查
    if med.is_ne()
        && (either(x.peer, y.peer, |p| p.med_metric)
            || neighbor_as(x.r.attrs) == neighbor_as(y.r.attrs))
    {
        return med;
    }
    x.interior()
        .cmp(&y.interior())
        .then_with(|| x.igp().cmp(&y.igp()))
}
/// BIRD 的 ip_addr 把 IPv4 存成映射地址,比大小时也按那个。
fn mapped(p: &BgpPeer) -> std::net::Ipv6Addr {
    match p.remote_ip {
        std::net::IpAddr::V4(a) => a.to_ipv6_mapped(),
        std::net::IpAddr::V6(a) => a,
    }
}
/// 全都打平之后的末位条件。
#[inline(always)]
fn compare_last(x: &Late<'_>, y: &Late<'_>) -> bool {
    let (n, o) = (x.id, y.id);
    // RFC 5004:都是外部路由时保留老的
    let internal = x.peer.is_some_and(|p| p.is_internal);
    if n != o && !internal && either(x.peer, y.peer, |p| p.prefer_older) {
        return false;
    }
    let ip = |r: &Late<'_>| r.peer.map(mapped);
    n.cmp(&o)
        .then_with(|| x.clusters.cmp(&y.clusters))
        .then_with(|| ip(x).cmp(&ip(y)))
        .is_lt()
}

/// 到起源为止都打平了,接着分出胜负。
fn settled(new: &RouteView<'_>, old: &RouteView<'_>) -> bool {
    let (x, y) = (Late::new(new), Late::new(old));
    match compare_late(&x, &y) {
        Ordering::Equal => compare_last(&x, &y),
        c => c.is_lt(),
    }
}

/// 压好的数,从高到低:不是陈旧的 1 位,本地优先级 20 位,路径短的程度 11 位和起源 2 位,[`ODD`] 1 位,
/// MED 13 位。前四项大的好,后两项不能直接比大小。
///
/// 放不下的一律走逐项比的老路,不截断:本地优先级太大时整个数给 0;路径太长、带 AIGP、会话不比
/// 路径长度时路径和起源合起来给 0;MED 太大时给 [`BIG`]。
const MED: u32 = 13;
const BIG: u64 = (1 << MED) - 1;
/// 末位条件不能只凭会话算出来:带起源者号或反射簇,或者属性里自带 IGP 开销。
const ODD: u64 = 1 << MED;
const LATE: u32 = MED + 1;
const TAIL: u32 = 13;
const LONGEST: u32 = 2047;
const PREFS: u32 = 1 << 20;

fn tail(rank: u64) -> u64 {
    rank >> LATE & ((1 << TAIL) - 1)
}
/// MED 之后的几步,同 [`compare_late`]、[`compare_last`],只凭会话和 IGP 开销:用在没有起源者号、
/// 没有反射簇的路由上。
fn by_peer((x, xm): (&BgpPeer, u32), (y, ym): (&BgpPeer, u32)) -> bool {
    let igp = |p: &BgpPeer, v| if p.igp_metric { v } else { 0 };
    let c = x.is_interior.cmp(&y.is_interior);
    let c = c.then_with(|| igp(x, xm).cmp(&igp(y, ym)));
    if c.is_ne() {
        return c.is_lt();
    }
    let (a, b) = (x.remote_id.0, y.remote_id.0);
    if a != b {
        return a < b && (x.is_internal || !(x.prefer_older || y.prefer_older));
    }
    mapped(x) < mapped(y)
}
/// 到起源为止确实全都相等,不是有哪项没压进去。
fn tied(n: &Brief<'_>, o: &Brief<'_>) -> bool {
    n.rank >> LATE == o.rank >> LATE && tail(n.rank) != 0
}

impl RouteOps for BgpOps {
    fn rank(&self, a: &RouteAttrs) -> u64 {
        let p = a.bgp.as_deref();
        let mut stale = false;
        let mut pref = p.map_or(100, |p| p.default_local_pref);
        let mut med = p.map_or(0, |p| p.default_med);
        let (mut len, mut origin) = (aspath::MAXLEN, 2);
        let mut plain = p.is_some_and(|p| p.compare_path_lengths);
        let mut odd = p.is_none() || a.igp_metric != 0;
        for (code, v) in a.ext.bare() {
            match (code, v) {
                (AttrCode::BGP_ORIGIN, Bare::Int(v)) => origin = v,
                (AttrCode::BGP_LOCAL_PREF, Bare::Int(v)) => pref = v,
                (AttrCode::BGP_MED, Bare::Int(v)) => med = v,
                (AttrCode::BGP_AS_PATH, Bare::Path(b)) => len = aspath::length(b),
                (AttrCode::BGP_COMMUNITY, Bare::List(l)) => stale = l.contains(&com::LLGR_STALE),
                (AttrCode::BGP_AIGP, _) => plain = false,
                (AttrCode::BGP_ORIGINATOR_ID | AttrCode::BGP_CLUSTER_LIST, _) => odd = true,
                _ => {}
            }
        }
        if pref >= PREFS || a.dest == Dest::Unreachable {
            return 0;
        }
        plain &= len < LONGEST && origin <= 2;
        let tail = match plain {
            true => (LONGEST - len) << 2 | (2 - origin),
            false => 0,
        };
        let head = (!stale as u64) << 20 | pref as u64;
        (head << TAIL | tail as u64) << LATE | (odd as u64 * ODD) | (med as u64).min(BIG)
    }

    #[inline]
    fn quick(&self, n: &Brief<'_>, o: &Brief<'_>) -> Option<bool> {
        if n.rank == 0 || o.rank == 0 {
            return None;
        }
        let low = |b: &Brief<'_>| (b.pflags & SUPPRESSED != 0, b.unreachable);
        // 这两项小的好
        let c = low(o).cmp(&low(n));
        if c.is_ne() {
            return Some(c.is_gt());
        }
        // 后面大的好
        let (a, b) = (n.rank >> LATE, o.rank >> LATE);
        let c = (a >> TAIL).cmp(&(b >> TAIL));
        if c.is_ne() {
            return Some(c.is_gt());
        }
        if tail(n.rank) == 0 || tail(o.rank) == 0 {
            return None;
        }
        if a != b {
            return Some(a > b);
        }
        let (x, y) = (n.peer?, o.peer?);
        if (n.rank | o.rank) & ODD != 0 {
            return None;
        }
        let (a, b) = (n.rank & BIG, o.rank & BIG);
        if a != b && (x.med_metric || y.med_metric) {
            return Some(a < b);
        }
        // 要看邻居 AS 是否相同,或者两边都没压进去
        if a != b || a == BIG {
            return None;
        }
        Some(by_peer((x, n.igp_metric), (y, o.igp_metric)))
    }

    fn better(&self, new: &RouteView<'_>, old: &RouteView<'_>) -> bool {
        let c = low(new).cmp(&low(old));
        if c.is_ne() {
            return c.is_lt();
        }
        let c = compare_early(&Picked::new(new), &Picked::new(old), true);
        match c {
            Ordering::Equal => settled(new, old),
            c => c.is_lt(),
        }
    }

    fn settle(
        &self,
        new: &RouteView<'_>,
        old: &RouteView<'_>,
        n: &Brief<'_>,
        o: &Brief<'_>,
    ) -> bool {
        if !tied(n, o) {
            return self.better(new, old);
        }
        let (a, b) = (n.rank & BIG, o.rank & BIG);
        match (n.peer, o.peer) {
            // 多数情况只差一问:MED 不同,邻居 AS 是不是同一个
            (Some(x), Some(y)) if (n.rank | o.rank) & ODD == 0 && a != b => {
                // `quick` 见到它就已经答了
                debug_assert!(!x.med_metric && !y.med_metric);
                match neighbor_as(new.attrs) == neighbor_as(old.attrs) {
                    true => a < b,
                    false => by_peer((x, n.igp_metric), (y, o.igp_metric)),
                }
            }
            _ => settled(new, old),
        }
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
            vrf: None,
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

    /// 逐项算完再比的直白写法,当参照:取属性的方式和次序怎么改,结果都得与它相同。
    mod plain {
        fn either(a: &RouteView<'_>, b: &RouteView<'_>, f: fn(&BgpPeer) -> bool) -> bool {
            [a, b].iter().any(|r| r.attrs.bgp.as_deref().is_some_and(f))
        }
        use super::super::{is_stale, neighbor_as, path, total_aigp, SUPPRESSED};
        use crate::aspath;
        use rbird_core::*;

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

        /// 比到 IGP 开销为止(`e)` 步)。相等说明只差路由器号之类的末位条件。
        /// `with_aigp` 为假时跳过 AIGP(BIRD 的 mergable 不比它)。
        pub fn compare(
            a: &RouteView<'_>,
            b: &RouteView<'_>,
            with_aigp: bool,
        ) -> std::cmp::Ordering {
            let (x, y) = (key(a), key(b));
            let lens = !with_lengths(a, b);
            let med =
                either(a, b, |p| p.med_metric) || neighbor_as(a.attrs) == neighbor_as(b.attrs);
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
        /// 末位条件,`compare` 打平才看。
        fn last(new: &RouteView<'_>, old: &RouteView<'_>) -> bool {
            let id = |r: &RouteView<'_>| {
                r.attrs
                    .get_u32(AttrCode::BGP_ORIGINATOR_ID)
                    .unwrap_or(r.attrs.bgp.as_ref().map_or(0, |p| p.remote_id.0))
            };
            let (n, o) = (id(new), id(old));
            let internal = new.attrs.bgp.as_ref().is_some_and(|p| p.is_internal);
            if either(new, old, |p| p.prefer_older) && !internal && n != o {
                return false;
            }
            let cl = |r: &RouteView<'_>| match r.attrs.get(AttrCode::BGP_CLUSTER_LIST) {
                Some(AttrRef::Clist(l)) => l.len(),
                _ => 0,
            };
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
        pub fn better(new: &RouteView<'_>, old: &RouteView<'_>) -> bool {
            match compare(new, old, true) {
                std::cmp::Ordering::Equal => last(new, old),
                c => c.is_lt(),
            }
        }
        fn with_lengths(a: &RouteView<'_>, b: &RouteView<'_>) -> bool {
            either(a, b, |p| p.compare_path_lengths)
        }
    }

    /// 随机路由两两比较,与直白写法逐一对照;取值范围故意很小,各步都常打平。压好的数放不下的
    /// (本地优先级、MED、路径长度的临界值)也混在里面。
    ///
    /// 改动 `rank`、`quick`、`settle` 时故意改坏过一遍,这里都抓得到,只有两处例外,是因为改了也不影响
    /// 结果,不是漏测:
    /// - 只有一边的 MED 压不下(记成 `BIG`)时照样直接比大小:压得下的都小于 `BIG`,压不下的都不小于它,
    ///   谁大谁小不会错。两边都压不下才分不出,那时要读原值。
    /// - 路径刚好 `LONGEST` 那么长时压进去也行:路径那一段是 0,起源那两位不为 0 就仍排在更短的后面、
    ///   彼此按起源分先后;起源也是 0 就等于"没压进去",走老路。
    #[test]
    fn same_as_the_plain_version() {
        let mut r = crate::util::Rng::new(7);
        let peers: Vec<PeerRef> = (0..96)
            .map(|i| {
                let mut p = (*peer(i, r.below(2) == 0, false).0).clone();
                p.local_as = 64496 + r.below(2) as u32;
                p.confederation = [0, 0, 64510][r.below(3) as usize];
                p.is_interior = p.is_internal || r.below(3) == 0;
                p.default_local_pref = 100 + r.below(2) as u32;
                p.default_med = r.below(2) as u32;
                p.compare_path_lengths = r.below(3) > 0;
                p.med_metric = r.below(3) == 0;
                p.igp_metric = r.below(3) > 0;
                p.prefer_older = r.below(4) == 0;
                p.remote_id = RouterId(r.below(4) as u32);
                if r.below(4) == 0 {
                    p.remote_ip = std::net::Ipv6Addr::from(i as u128).into();
                }
                PeerRef(Arc::new(p))
            })
            .collect();
        type Far = Option<(Dest, u32)>;
        let routes: Vec<(RouteAttrs, u8, Far)> = (0..1500)
            .map(|_| {
                let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::Blackhole, 100);
                if r.below(6) == 0 {
                    a.dest = Dest::Unreachable;
                }
                let igp = [0, 0, 1, 5, IGP_METRIC_UNKNOWN][r.below(5) as usize];
                // 一半当作递归路由:解析结果不在属性里
                let far = (r.below(2) == 0).then(|| {
                    let gone = r.below(6) == 0;
                    a.dest = Dest::None;
                    (
                        if gone {
                            Dest::Unreachable
                        } else {
                            Dest::Blackhole
                        },
                        igp,
                    )
                });
                if far.is_none() {
                    a.igp_metric = igp;
                }
                if r.below(8) > 0 {
                    a.bgp = Some(peers[r.below(96) as usize].clone());
                }
                let mut put = |c, v: AttrRef<'_>| a.put(c, AttrFlags(0x40), v);
                if r.below(5) > 0 {
                    put(AttrCode::BGP_ORIGIN, AttrRef::U32(r.below(3) as u32));
                }
                if r.below(8) > 0 {
                    // 段的种类:集合、序列、联盟序列、联盟集合
                    let mut w = vec![];
                    for _ in 0..r.below(3) {
                        let n = 1 + r.below(2) as u8;
                        w.extend([1 + r.below(4) as u8, n]);
                        (0..n).for_each(|_| w.extend((10 + r.below(2) as u32).to_be_bytes()));
                    }
                    put(AttrCode::BGP_AS_PATH, AttrRef::AsPath(&w));
                }
                if r.below(3) > 0 {
                    let v = [0, 1, 2, 8190, 8191, 8192, u32::MAX]
                        [(r.below(12) as usize).min(6) * (r.below(3) == 0) as usize];
                    put(
                        AttrCode::BGP_MED,
                        AttrRef::U32(if v == 0 { r.below(3) as u32 } else { v }),
                    );
                }
                if r.below(2) == 0 {
                    put(
                        AttrCode::BGP_LOCAL_PREF,
                        AttrRef::U32(match r.below(12) {
                            0 => (1 << 20) - 1 + r.below(2) as u32,
                            1 => u32::MAX,
                            _ => 100 + r.below(2) as u32,
                        }),
                    );
                }
                if r.below(2) == 0 {
                    let l = [[7, com::LLGR_STALE], [7, 8]][(r.below(4) > 0) as usize];
                    put(AttrCode::BGP_COMMUNITY, AttrRef::Clist(&l));
                }
                if r.below(3) == 0 {
                    let mut b = vec![1, 0, 11];
                    b.extend([u64::MAX, 1, 2, 6][r.below(4) as usize].to_be_bytes());
                    b.truncate(if r.below(6) == 0 { 5 } else { 11 });
                    put(AttrCode::BGP_AIGP, AttrRef::Opaque(&b));
                }
                if r.below(4) == 0 {
                    put(
                        AttrCode::BGP_ORIGINATOR_ID,
                        AttrRef::RouterId(RouterId(r.below(4) as u32)),
                    );
                }
                if r.below(4) == 0 {
                    let l = [7, 8, 9];
                    put(
                        AttrCode::BGP_CLUSTER_LIST,
                        AttrRef::Clist(&l[..r.below(4) as usize]),
                    );
                }
                if r.below(20) == 0 {
                    // 2046、2047 个 AS:刚好放得下、刚好放不下
                    let n = 2046 + r.below(2) as usize;
                    let mut w = vec![];
                    for k in (0..n).step_by(255) {
                        let m = (n - k).min(255);
                        w.extend([2, m as u8]);
                        w.extend([0, 0, 0, 10].repeat(m));
                    }
                    put(AttrCode::BGP_AS_PATH, AttrRef::AsPath(&w));
                }
                if r.below(10) == 0 {
                    a.unset(AttrCode::BGP_MED);
                }
                if r.below(2) == 0 {
                    // 一半的路由前几步全都一样,专看后面几步
                    let t = AttrFlags(0x40);
                    let path = [2, 1, 0, 0, 0, 10 + r.below(2) as u8];
                    a.put(AttrCode::BGP_AS_PATH, t, AttrRef::AsPath(&path));
                    a.put(AttrCode::BGP_ORIGIN, t, AttrRef::U32(0));
                    a.put(AttrCode::BGP_LOCAL_PREF, t, AttrRef::U32(100));
                    a.unset(AttrCode::BGP_COMMUNITY);
                    a.unset(AttrCode::BGP_AIGP);
                    if r.below(2) == 0 {
                        // 再一半只差在会话和压不下的 MED 上
                        match r.below(2) {
                            0 => a.unset(AttrCode::BGP_MED),
                            _ => {
                                let v = [8190, 8191, 8192, u32::MAX][r.below(4) as usize];
                                a.put(AttrCode::BGP_MED, t, AttrRef::U32(v));
                            }
                        }
                        a.unset(AttrCode::BGP_ORIGINATOR_ID);
                        a.unset(AttrCode::BGP_CLUSTER_LIST);
                        a.igp_metric = 0;
                    }
                }
                (a, (r.below(6) == 0) as u8 * SUPPRESSED, far)
            })
            .collect();
        let (mut equal, mut seen) = (0, [0; 3]);
        let (mut all, mut quick, mut late, mut at_once) = (0, 0, 0, 0);
        for (i, (a, fa, da)) in routes.iter().enumerate() {
            for (b, fb, db) in routes.iter().skip(i % 7).step_by(7) {
                let (mut x, mut y) = (view(a, 1), view(b, 2));
                (x.pflags, y.pflags) = (*fa, *fb);
                for (v, d) in [(&mut x, da), (&mut y, db)] {
                    if let Some((d, m)) = d {
                        (v.dest, v.igp_metric) = (d, *m);
                    }
                }
                let want = plain::better(&x, &y);
                assert_eq!(BgpOps.better(&x, &y), want, "{x:?}\n{y:?}");
                let brief = |v: &RouteView<'_>, d: &Far| {
                    (
                        BgpOps.rank(v.attrs),
                        d.as_ref()
                            .map_or((false, 0), |d| (d.0 == Dest::Unreachable, d.1)),
                    )
                };
                let one = |(rank, (unreachable, igp_metric)), v: &RouteView<'_>| Brief {
                    rank,
                    pflags: v.pflags,
                    unreachable,
                    igp_metric,
                    peer: None,
                };
                let mut n = one(brief(&x, da), &x);
                let mut o = one(brief(&y, db), &y);
                (n.peer, o.peer) = (a.bgp.as_deref(), b.bgp.as_deref());
                assert!((n.rank | o.rank) >> 48 == 0);
                all += 1;
                match BgpOps.quick(&n, &o) {
                    Some(q) => {
                        quick += 1;
                        at_once += tied(&n, &o) as u32;
                        assert_eq!(q, want, "{n:?} {o:?}\n{x:?}\n{y:?}");
                    }
                    None => {
                        late += tied(&n, &o) as u32;
                        let q = BgpOps.settle(&x, &y, &n, &o);
                        assert_eq!(q, want, "{n:?} {o:?}\n{x:?}\n{y:?}");
                    }
                }
                for aigp in [true, false] {
                    let want = plain::compare(&x, &y, aigp);
                    assert_eq!(compare(&x, &y, aigp), want, "{aigp}\n{a:?}\n{b:?}");
                    seen[(want as i8 + 1) as usize] += 1;
                    equal += want.is_eq() as u32;
                }
            }
        }
        assert!(seen.iter().all(|n| *n > 4_000), "{seen:?} {equal}");
        println!("共 {all},一眼看出 {quick}(其中到起源都打平的 {at_once}),打平后接着比 {late}");
        assert!(quick * 2 > all && late > 5_000 && at_once > 5_000);
    }
}
