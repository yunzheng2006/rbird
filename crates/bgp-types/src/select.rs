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

/// 选路要看的属性,一次取完。
struct Picked<'a> {
    r: &'a RouteView<'a>,
    peer: Option<&'a BgpPeer>,
    origin: Option<AttrRef<'a>>,
    path: Option<&'a [u8]>,
    med: Option<AttrRef<'a>>,
    local_pref: Option<AttrRef<'a>>,
    community: Option<AttrRef<'a>>,
    aigp: Option<AttrRef<'a>>,
}

impl<'a> Picked<'a> {
    fn new(r: &'a RouteView<'a>) -> Self {
        let [origin, path, med, local_pref, community, aigp] = r.attrs.ext.get_many([
            AttrCode::BGP_ORIGIN,
            AttrCode::BGP_AS_PATH,
            AttrCode::BGP_MED,
            AttrCode::BGP_LOCAL_PREF,
            AttrCode::BGP_COMMUNITY,
            AttrCode::BGP_AIGP,
        ]);
        let path = match path {
            Some(AttrRef::AsPath(p)) => Some(p),
            _ => None,
        };
        Self {
            r,
            peer: r.attrs.bgp.as_deref(),
            origin,
            path,
            med,
            local_pref,
            community,
            aigp,
        }
    }
    fn stale(&self) -> bool {
        matches!(self.community, Some(AttrRef::Clist(l)) if l.contains(&com::LLGR_STALE))
    }
    fn local_pref(&self) -> u32 {
        let v = self.local_pref.and_then(|v| v.as_u32());
        v.unwrap_or(self.peer.map_or(100, |p| p.default_local_pref))
    }
    fn aigp(&self) -> u64 {
        let m = self
            .aigp
            .and_then(|v| aigp_total(v, self.r.dest, self.r.igp_metric));
        m.unwrap_or(u64::MAX)
    }
    fn path_len(&self) -> u32 {
        self.path.map_or(aspath::MAXLEN, aspath::length)
    }
    fn origin(&self) -> u32 {
        self.origin.and_then(|v| v.as_u32()).unwrap_or(2)
    }
    fn med(&self) -> u32 {
        let v = self.med.and_then(|v| v.as_u32());
        v.unwrap_or(self.peer.map_or(0, |p| p.default_med))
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

/// 两边任一会话打开了某选项。
fn either(a: &RouteView<'_>, b: &RouteView<'_>, f: fn(&BgpPeer) -> bool) -> bool {
    [a, b].iter().any(|r| r.attrs.bgp.as_deref().is_some_and(f))
}

/// 比到 IGP 开销为止(`e)` 步),各项越小越好,分出胜负就不再往下算。
/// 相等说明只差路由器号之类的末位条件;`mergable` 要求的正是这个。
/// `with_aigp` 为假时跳过 AIGP(BIRD 的 mergable 不比它)。
fn compare(a: &RouteView<'_>, b: &RouteView<'_>, with_aigp: bool) -> Ordering {
    let suppressed = |r: &RouteView<'_>| r.pflags & SUPPRESSED != 0;
    let unresolvable = |r: &RouteView<'_>| *r.dest == Dest::Unreachable;
    // 这两项不用读属性
    let c = suppressed(a)
        .cmp(&suppressed(b))
        .then_with(|| unresolvable(a).cmp(&unresolvable(b)));
    if c.is_ne() {
        return c;
    }
    let (x, y) = (Picked::new(a), Picked::new(b));
    let skip = |on: bool, f: &dyn Fn() -> Ordering| if on { f() } else { Ordering::Equal };
    x.stale()
        .cmp(&y.stale())
        .then_with(|| y.local_pref().cmp(&x.local_pref()))
        .then_with(|| skip(with_aigp, &|| x.aigp().cmp(&y.aigp())))
        .then_with(|| {
            let on = either(a, b, |p| p.compare_path_lengths);
            skip(on, &|| x.path_len().cmp(&y.path_len()))
        })
        .then_with(|| x.origin().cmp(&y.origin()))
        .then_with(|| {
            let c = x.med().cmp(&y.med());
            // 只有同一邻居 AS 的才比;MED 本就相等时不必去查
            let on = c.is_ne()
                && (either(a, b, |p| p.med_metric)
                    || neighbor(x.path, a.attrs) == neighbor(y.path, b.attrs));
            if on {
                c
            } else {
                Ordering::Equal
            }
        })
        .then_with(|| x.interior().cmp(&y.interior()))
        .then_with(|| x.igp().cmp(&y.igp()))
}

/// 低位:路径长度和起源各几位。
const TAIL: u32 = 14;
const LONGEST: u32 = 4095;

impl RouteOps for BgpOps {
    /// 从高到低:有效位、不是陈旧的、本地优先级、路径短的程度、起源。后两项合起来为 0 表示不能
    /// 只看它们:带 AIGP、会话不比路径长度,或者值超出了范围。
    fn rank(&self, a: &RouteAttrs) -> u64 {
        let p = a.bgp.as_deref();
        let mut stale = false;
        let mut pref = p.map_or(100, |p| p.default_local_pref);
        let (mut len, mut origin) = (aspath::MAXLEN, 2);
        let mut plain = p.is_some_and(|p| p.compare_path_lengths);
        for (code, v) in a.ext.bare() {
            match (code, v) {
                (AttrCode::BGP_ORIGIN, Bare::Int(v)) => origin = v,
                (AttrCode::BGP_LOCAL_PREF, Bare::Int(v)) => pref = v,
                (AttrCode::BGP_AS_PATH, Bare::Path(b)) => len = aspath::length(b),
                (AttrCode::BGP_COMMUNITY, Bare::List(l)) => stale = l.contains(&com::LLGR_STALE),
                (AttrCode::BGP_AIGP, _) => plain = false,
                _ => {}
            }
        }
        let head = 2 | !stale as u64;
        plain &= len < LONGEST && origin <= 2;
        let tail = match plain {
            true => (LONGEST - len) << 2 | (2 - origin),
            false => 0,
        };
        (head << 32 | pref as u64) << TAIL | tail as u64
    }

    fn quick(&self, new: Brief, old: Brief) -> Option<bool> {
        if new.rank == 0 || old.rank == 0 {
            return None;
        }
        let low = |b: Brief| (b.pflags & SUPPRESSED != 0, b.unreachable);
        let tail = |b: Brief| b.rank & ((1 << TAIL) - 1);
        let (n, o) = (new.rank >> TAIL, old.rank >> TAIL);
        // 前两项是小的好,后面是大的好
        let c =
            low(old)
                .cmp(&low(new))
                .then(n.cmp(&o))
                .then_with(|| match (tail(new), tail(old)) {
                    (0, _) | (_, 0) => Ordering::Equal,
                    (n, o) => n.cmp(&o),
                });
        c.is_ne().then_some(c.is_gt())
    }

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

    /// 只看压好的数就下结论的,必须和逐项比的一样。
    #[test]
    fn quick_agrees_with_full() {
        let mut x = 7u64;
        let mut rnd = |n: u64| {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (x >> 33) % n
        };
        let mut peers = Vec::new();
        for k in 0..6 {
            let mut p = (*peer(k, k % 2 == 0, false).0).clone();
            p.compare_path_lengths = k != 5;
            p.default_local_pref = 100 + k / 3;
            p.prefer_older = k == 4;
            peers.push(PeerRef(Arc::new(p)));
        }
        let mut one = |bare: bool| {
            let path: Vec<u32> = (0..rnd(4)).map(|_| 64500 + rnd(2) as u32).collect();
            let mut a = route(&peers[rnd(6) as usize], &path, rnd(2) as u32);
            let t = AttrFlags(0x40);
            if rnd(2) == 0 {
                a.put(
                    AttrCode::BGP_LOCAL_PREF,
                    t,
                    AttrRef::U32(99 + rnd(3) as u32),
                );
            }
            a.put(AttrCode::BGP_ORIGIN, t, AttrRef::U32(rnd(4) as u32));
            match rnd(12) {
                0 => a.put(
                    AttrCode::BGP_COMMUNITY,
                    t,
                    AttrRef::Clist(&[1, com::LLGR_STALE]),
                ),
                1 => {
                    let mut b = vec![1, 0, 11];
                    b.extend(rnd(3).to_be_bytes());
                    a.put(AttrCode::BGP_AIGP, t, AttrRef::Opaque(&b));
                }
                2 => a.dest = Dest::Unreachable,
                3 => {
                    let long: Vec<u8> = [[2u8, 255].to_vec(), vec![0; 1020]].concat().repeat(17);
                    a.put(AttrCode::BGP_AS_PATH, t, AttrRef::AsPath(&long));
                }
                4 if bare => a = RouteAttrs::new(RtsSource::Bgp, Dest::None, 100),
                _ => {}
            }
            (a, rnd(5) as u8 / 4)
        };
        let (mut sure, mut all) = (0, 0);
        for _ in 0..200_000 {
            let ((a, p), (b, q)) = (one(true), one(true));
            let mut v = [view(&a, 1), view(&b, 2)];
            (v[0].pflags, v[1].pflags) = (p, q);
            let [n, o] = v.map(|v| Brief {
                rank: BgpOps.rank(v.attrs),
                pflags: v.pflags,
                unreachable: *v.dest == Dest::Unreachable,
            });
            assert!(n.rank >> 48 == 0 && n.rank != 0);
            all += 1;
            if let Some(q) = BgpOps.quick(n, o) {
                sure += 1;
                assert_eq!(q, BgpOps.better(&v[0], &v[1]), "{v:?}");
            }
        }
        assert!(sure * 2 > all, "{sure} / {all}");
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
        use super::super::{either, is_stale, neighbor_as, path, total_aigp, SUPPRESSED};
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
        fn with_lengths(a: &RouteView<'_>, b: &RouteView<'_>) -> bool {
            either(a, b, |p| p.compare_path_lengths)
        }
    }

    /// 随机路由两两比较,与直白写法逐一对照;取值范围故意很小,各步都常打平。
    #[test]
    fn same_as_the_plain_version() {
        let mut r = crate::util::Rng::new(7);
        let peers: Vec<PeerRef> = (0..24)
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
                PeerRef(Arc::new(p))
            })
            .collect();
        let routes: Vec<(RouteAttrs, u8)> = (0..1500)
            .map(|_| {
                let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::Blackhole, 100);
                if r.below(6) == 0 {
                    a.dest = Dest::Unreachable;
                }
                a.igp_metric = [0, 1, 5, IGP_METRIC_UNKNOWN][r.below(4) as usize];
                if r.below(8) > 0 {
                    a.bgp = Some(peers[r.below(24) as usize].clone());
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
                    put(AttrCode::BGP_MED, AttrRef::U32(r.below(3) as u32));
                }
                if r.below(2) == 0 {
                    put(
                        AttrCode::BGP_LOCAL_PREF,
                        AttrRef::U32(100 + r.below(2) as u32),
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
                if r.below(10) == 0 {
                    a.unset(AttrCode::BGP_MED);
                }
                (a, (r.below(6) == 0) as u8 * SUPPRESSED)
            })
            .collect();
        let (mut equal, mut seen) = (0, [0; 3]);
        for (i, (a, fa)) in routes.iter().enumerate() {
            for (b, fb) in routes.iter().skip(i % 7).step_by(7) {
                let (mut x, mut y) = (view(a, 1), view(b, 2));
                (x.pflags, y.pflags) = (*fa, *fb);
                for aigp in [true, false] {
                    let want = plain::compare(&x, &y, aigp);
                    assert_eq!(compare(&x, &y, aigp), want, "{aigp}\n{a:?}\n{b:?}");
                    seen[(want as i8 + 1) as usize] += 1;
                    equal += want.is_eq() as u32;
                }
            }
        }
        assert!(seen.iter().all(|n| *n > 5_000), "{seen:?} {equal}");
    }
}
