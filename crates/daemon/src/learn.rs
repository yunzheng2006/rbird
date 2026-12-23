//! 内核协议的 `learn`:把别的程序写进内核的路由学进路由表(`krt_learn_*`)。
//!
//! 同一前缀按 metric 各记一条,只把 metric 最小的那条报给路由表。平常靠内核通知,
//! 定期扫描兜底:扫描里没再出现的就是没了。

use rbird_core::*;
use rbird_sys::krt::ScanRequest;
use rbird_sys::nl::route::{KAttrs, KRoute, Metric, RTAX_CC_ALGO, RTAX_FEATURES, RTAX_LOCK};
use std::collections::HashMap;
use std::sync::Arc;

const RTPROT_REDIRECT: u8 = 1;
const RTPROT_KERNEL: u8 = 2;

/// 报给路由表的变化;`None` 是撤销。
pub type Change = (Net, Option<Arc<RouteAttrs>>);

struct Known {
    metric: u32,
    attrs: Arc<RouteAttrs>,
    /// 最近一次出现在第几轮扫描。
    seen: u64,
    /// 现在报给路由表的就是它。
    told: bool,
}

pub struct Learn {
    /// 连内核自己的(接口地址带来的)也学。
    all: bool,
    pub preference: u16,
    nets: HashMap<Net, Vec<Known>>,
    round: u64,
    /// 这一轮扫描后全部重报:入方向过滤器换了。
    pub reload: bool,
}

/// 一次内核通知的结果,`debug packets` 时写日志。
pub type What = &'static str;

impl Learn {
    pub fn new(all: bool, preference: u16) -> Self {
        Self {
            all,
            preference,
            nets: HashMap::new(),
            round: 0,
            reload: false,
        }
    }

    fn wants(&self, r: &KRoute) -> bool {
        match r.protocol {
            RTPROT_REDIRECT => false,
            RTPROT_KERNEL => self.all,
            _ => true,
        }
    }

    fn convert(&self, r: &KRoute) -> Arc<RouteAttrs> {
        Arc::new(route_attrs(&r.attrs, r.protocol, self.preference))
    }

    pub fn begin(&mut self) {
        self.round += 1;
    }

    /// 扫描到的一条。先记着,扫完由 [`end`](Self::end) 一起报。
    pub fn scanned(&mut self, r: &KRoute) -> What {
        if !self.wants(r) {
            return "ignored";
        }
        let attrs = self.convert(r);
        let (metric, seen) = (r.attrs.metric, self.round);
        let v = self.nets.entry(r.net).or_default();
        let new = Known {
            metric,
            attrs,
            seen,
            told: false,
        };
        match v.iter_mut().find(|k| k.metric == metric) {
            Some(k) if k.attrs == new.attrs => {
                k.seen = seen;
                "[alien] seen"
            }
            Some(k) => {
                *k = new;
                "[alien] updated"
            }
            None => {
                v.push(new);
                "[alien] created"
            }
        }
    }

    /// 完整扫完一轮:这一轮没出现的删掉,报出变化。没扫完整的不要调。
    pub fn end(&mut self, out: &mut Vec<Change>) {
        let (round, reload) = (self.round, std::mem::take(&mut self.reload));
        self.nets.retain(|n, v| {
            let had = v.iter().any(|k| k.told);
            v.retain(|k| k.seen == round);
            tell(n, v, had, reload, out);
            !v.is_empty()
        });
    }

    /// 内核通知的一条变化。
    pub fn changed(&mut self, r: &KRoute, out: &mut Vec<Change>) -> What {
        if !self.wants(r) {
            return "ignored";
        }
        let attrs = self.convert(r);
        let (metric, seen) = (r.attrs.metric, self.round);
        let v = self.nets.entry(r.net).or_default();
        // 正在换的那条可能就是报出去的,先记住
        let had = v.iter().any(|k| k.told);
        let at = v.iter().position(|k| k.metric == metric);
        let what = match (r.new, at) {
            (true, Some(i)) if v[i].attrs == attrs => return "[alien async] same",
            (true, _) => {
                if let Some(i) = at {
                    v.remove(i);
                }
                v.push(Known {
                    metric,
                    attrs,
                    seen,
                    told: false,
                });
                match at {
                    Some(_) => "[alien async] updated",
                    None => "[alien async] created",
                }
            }
            (false, Some(i)) => {
                v.remove(i);
                "[alien async] removed"
            }
            (false, None) => "[alien async] delete failed",
        };
        tell(&r.net, v, had, false, out);
        if v.is_empty() {
            self.nets.remove(&r.net);
        }
        what
    }
}

/// metric 最小的那条不是已经报出去的那条,就报它。
fn tell(n: &Net, v: &mut [Known], had: bool, again: bool, out: &mut Vec<Change>) {
    let Some(best) = (0..v.len()).min_by_key(|i| v[*i].metric) else {
        if had {
            out.push((*n, None));
        }
        return;
    };
    if v[best].told && !again {
        return;
    }
    for (i, k) in v.iter_mut().enumerate() {
        k.told = i == best;
    }
    out.push((*n, Some(v[best].attrs.clone())));
}

/// 内核路由转成路由属性(`nl_parse_route`)。
fn route_attrs(k: &KAttrs, protocol: u8, preference: u16) -> RouteAttrs {
    let mut a = RouteAttrs::new(RtsSource::Inherit, k.dest.clone(), preference);
    let mut put = |c, v: AttrRef<'_>| a.put(c, AttrFlags::NONE, v);
    put(AttrCode::KRT_SOURCE, AttrRef::U32(protocol.into()));
    put(AttrCode::KRT_METRIC, AttrRef::U32(k.metric));
    if let Some(s) = k.scope {
        put(AttrCode::KRT_SCOPE, AttrRef::U32(s.into()));
    }
    if let Some(ip) = k.prefsrc {
        put(AttrCode::KRT_PREFSRC, AttrRef::Ip(ip));
    }
    if k.realm != 0 {
        put(AttrCode::KRT_REALM, AttrRef::U32(k.realm));
    }
    for m in &k.metrics {
        let code = |id: u8| AttrCode(AttrCode::KRT_METRICS.0 + u16::from(id));
        match m {
            Metric::CcAlgo(s) => put(code(RTAX_CC_ALGO), AttrRef::Str(s)),
            Metric::Num(id @ (RTAX_LOCK | RTAX_FEATURES), v) => {
                put(code(*id), AttrRef::Bitfield(*v))
            }
            Metric::Num(id, v) => put(code(*id), AttrRef::U32(*v)),
        }
    }
    a
}

/// 扫描线程要做的事。
pub enum ScanMsg {
    Scan(ScanRequest),
    /// 要不要收内核的路由通知:没有协议在学就不收,免得自己写全表时白收一遍回声。
    Watch(bool),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(new: bool, metric: u32, protocol: u8, dest: Dest) -> KRoute {
        let p = Prefix4::new([192, 0, 2, 0].into(), 24).unwrap();
        KRoute {
            new,
            net: Net::Ip4(p),
            table: 254,
            protocol,
            attrs: KAttrs::new(dest, metric),
        }
    }
    /// 报出来的变化:撤销记 -1,否则记 metric。
    fn told(out: &mut Vec<Change>) -> Vec<i64> {
        let v = out.iter().map(|(_, a)| match a {
            Some(a) => a.get_u32(AttrCode::KRT_METRIC).unwrap().into(),
            None => -1,
        });
        let v = v.collect();
        out.clear();
        v
    }

    #[test]
    fn lowest_metric_wins_and_disappearing_routes_are_withdrawn() {
        let mut l = Learn::new(false, 10);
        let mut out = Vec::new();
        let scan = |l: &mut Learn, v: &[KRoute], out: &mut Vec<Change>| {
            l.begin();
            for x in v {
                l.scanned(x);
            }
            l.end(out);
        };
        let (a, b) = (
            r(true, 20, 4, Dest::Blackhole),
            r(true, 10, 3, Dest::Prohibit),
        );
        // 内核自己的不学
        let own = r(true, 0, RTPROT_KERNEL, Dest::Blackhole);
        scan(&mut l, &[a.clone(), b.clone(), own], &mut out);
        assert_eq!(told(&mut out), [10]);
        scan(&mut l, &[b.clone(), a.clone()], &mut out);
        assert_eq!(told(&mut out), []);
        // 内容变了、消失了
        scan(
            &mut l,
            &[a.clone(), r(true, 10, 3, Dest::Blackhole)],
            &mut out,
        );
        assert_eq!(told(&mut out), [10]);
        scan(&mut l, std::slice::from_ref(&a), &mut out);
        assert_eq!(told(&mut out), [20]);
        // 过滤器换了:一字未变也要重报
        l.reload = true;
        scan(&mut l, std::slice::from_ref(&a), &mut out);
        assert_eq!(told(&mut out), [20]);
        scan(&mut l, &[], &mut out);
        assert_eq!(told(&mut out), [-1]);
        assert!(l.nets.is_empty());
    }

    #[test]
    fn notifications_follow_the_kernel() {
        let mut l = Learn::new(true, 10);
        let mut out = Vec::new();
        let x = |new, m, d| r(new, m, RTPROT_KERNEL, d);
        assert_eq!(
            l.changed(&x(true, 5, Dest::Blackhole), &mut out),
            "[alien async] created"
        );
        l.changed(&x(true, 7, Dest::Blackhole), &mut out);
        assert_eq!(told(&mut out), [5]);
        l.changed(&x(true, 5, Dest::Blackhole), &mut out);
        l.changed(&x(true, 7, Dest::Prohibit), &mut out);
        l.changed(&x(false, 9, Dest::Blackhole), &mut out);
        assert_eq!(told(&mut out), []);
        l.changed(&x(true, 5, Dest::Prohibit), &mut out);
        l.changed(&x(false, 5, Dest::Prohibit), &mut out);
        l.changed(&x(false, 7, Dest::Prohibit), &mut out);
        assert_eq!(told(&mut out), [5, 7, -1]);
        assert!(l.nets.is_empty());
        // 重定向来的不是谁配的
        l.changed(&r(true, 1, RTPROT_REDIRECT, Dest::Blackhole), &mut out);
        assert_eq!((told(&mut out), l.nets.len()), (vec![], 0));
    }

    #[test]
    fn attributes_survive_the_round_trip() {
        let mut k = KAttrs::new(Dest::Unreachable, 77);
        k.prefsrc = Some([192, 0, 2, 1].into());
        k.scope = Some(253);
        k.realm = 9;
        k.metrics = vec![
            Metric::Num(RTAX_LOCK, 4),
            Metric::Num(2, 1400),
            Metric::CcAlgo("bbr".into()),
        ];
        let a = route_attrs(&k, 4, 10);
        assert_eq!(a.get_u32(AttrCode::KRT_SOURCE), Some(4));
        assert_eq!(crate::krt::kernel_attrs(&a, 0), k);
    }
}
