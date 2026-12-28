//! flowspec 的来源校验(RFC 8955 第 6 节、RFC 9117;`rt_flowspec_check()`)。
//!
//! 一条规则能不能用,要看单播表里管着它目的前缀的那条路由是谁给的,那条路由一变就要重算。这和递归下一跳是
//! 同一回事,所以直接借用那一套:同样条件的规则登记成一个 [`Host`],"解析结果"是没有去向(通过)或不可达
//! (不通过),变了照样广播给各分片、改掉用着它的路由。第一次的结果没出来之前按不通过算。
//!
//! 重算要看的不止一条:更具体的前缀也都得是同一个 AS 给的。所以被拿来校验的表,后台线程自己留一份底:每个前缀的
//! 最优路由里用得着的几样。没人校验就没有这份。

use crate::export::SubQueue;
use crate::host::{aux_waker, Host, HostState};
use crate::rib::Inner;
use crate::shard::{Msg, Urgent};
use rbird_core::*;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// 地址左对齐成 128 位。一张表里只有一种地址族,不会混。
type Px = (u128, u8);

fn px(n: &Net) -> Option<Px> {
    match n {
        Net::Ip4(p) => Some(((p.bits() as u128) << 96, p.plen())),
        Net::Ip6(p) => Some((p.bits(), p.plen())),
        _ => None,
    }
}
fn cut(a: u128, l: u8) -> u128 {
    match l {
        0 => 0,
        l => a & (u128::MAX << (128 - l.min(128) as u32)),
    }
}
/// `p` 里头(含它自己)的,从哪儿到哪儿。
fn inside((a, l): Px) -> std::ops::RangeInclusive<Px> {
    let last = a | !cut(u128::MAX, l);
    (a, l)..=(last, u8::MAX)
}

/// 一个前缀的最优路由里,校验要看的几样。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Base {
    /// 不是 BGP 学来的为假,后面几样没有意义。
    bgp: bool,
    /// 第一个正常段的第一个 AS(`as_path_get_first_regular()`);没有是 0。
    asn: u32,
    originator: u32,
    /// 谁给的;IPv4 存成映射地址。
    from: Ipv6Addr,
}
fn v6(a: Option<IpAddr>) -> Ipv6Addr {
    match a {
        Some(IpAddr::V4(a)) => a.to_ipv6_mapped(),
        Some(IpAddr::V6(a)) => a,
        None => Ipv6Addr::UNSPECIFIED,
    }
}
/// 同上,从属性里取。路径是线路格式:每段类型、个数,再是 4 字节的 AS。
fn first_asn(a: &RouteAttrs) -> u32 {
    let Some(AttrRef::AsPath(mut p)) = a.get(AttrCode::BGP_AS_PATH) else {
        return 0;
    };
    while let [kind, n, rest @ ..] = p {
        match kind {
            2 if *n == 0 => return 0,
            3 | 4 => p = rest.get(*n as usize * 4..).unwrap_or(&[]),
            2 => return rest.first_chunk().map_or(0, |b| u32::from_be_bytes(*b)),
            _ => return 0,
        }
    }
    0
}
impl Base {
    fn of(a: &RouteAttrs) -> Self {
        Self {
            bgp: a.source == RtsSource::Bgp,
            asn: first_asn(a),
            originator: a.get_u32(AttrCode::BGP_ORIGINATOR_ID).unwrap_or(0),
            from: v6(a.from),
        }
    }
}

/// 一轮最多算这么久:这个线程还管着所有下一跳。
const ROUND: Duration = Duration::from_millis(20);

/// 拿来校验的一张表。
pub(crate) struct Table {
    id: TableId,
    q: Arc<SubQueue>,
    base: BTreeMap<Px, Base>,
    /// 还差几个分片没下发完。
    missing: usize,
    /// 各目的前缀的规则。
    rules: BTreeMap<Px, Vec<Arc<Host>>>,
    /// 刚登记的,有人等着第一次的结果。
    fresh: Vec<Arc<Host>>,
    /// 要重算的。
    dirty: BTreeSet<Px>,
    /// 上次没算完,从这里接着:不然排在前头的变个不停,后面的永远轮不到。
    next: Px,
    /// 最早什么时候再算:目的前缀很短的规则一次要看半张表,变化不停时按上次花的功夫歇着。
    rest: Instant,
}

impl Table {
    pub fn new(rib: &Arc<Inner>, id: TableId) -> Self {
        let q = Arc::new(SubQueue::new(
            rib.new_sub(),
            rib.shards.len(),
            rib.tuning.export_window,
            false,
        ));
        q.set_waker(Some(aux_waker(rib.aux.clone())));
        let gen = rib.next_gen();
        rib.control(|| Msg::SubStart {
            q: q.clone(),
            table: id,
            mode: ExportMode::Optimal,
            gen,
            feed: 1,
            ch: None,
        });
        Self {
            id,
            q,
            base: BTreeMap::new(),
            missing: rib.shards.len(),
            rules: BTreeMap::new(),
            fresh: Vec::new(),
            dirty: BTreeSet::new(),
            next: (0, 0),
            rest: Instant::now(),
        }
    }
    pub fn stop(&self, rib: &Inner) {
        let id = self.q.id;
        rib.control(|| Msg::SubStop(id, None));
        rib.free_sub(id);
    }

    /// 这个编号上换了一张新表:重新订阅,规则都重算。
    pub fn renew(self, rib: &Arc<Inner>) -> Self {
        self.stop(rib);
        let mut t = Self::new(rib, self.id);
        t.dirty = self.rules.keys().copied().collect();
        t.fresh = self.fresh;
        t.rules = self.rules;
        t
    }

    pub fn register(&mut self, h: Arc<Host>) {
        let Some(p) = h.key.flow.as_ref().and_then(|f| px(&f.dst)) else {
            return;
        };
        self.rules.entry(p).or_default().push(h.clone());
        self.fresh.push(h);
    }
    /// 去掉没人用的。返回真表示一条规则也不剩。
    pub fn forget(&mut self, dead: impl Fn(u32) -> bool) -> bool {
        self.rules.retain(|_, v| {
            v.retain(|h| !dead(h.id));
            !v.is_empty()
        });
        self.rules.is_empty()
    }

    /// 取走变化,记下哪些规则受影响。
    pub fn take(&mut self, rib: &Inner) {
        while let Some((shard, b, wake, _)) = self.q.pop() {
            if wake {
                rib.shards[shard].push_urgent(Urgent::Ready(self.q.id));
            }
            self.q.taken(b.items.len());
            for n in &b.items {
                let Some(p) = px(&n.net) else { continue };
                let new = (n.routes.first())
                    .and_then(|r| b.attrs.get(r.at as usize))
                    .map(|a| Base::of(&a.0));
                let old = match new {
                    Some(x) => self.base.insert(p, x),
                    None => self.base.remove(&p),
                };
                if old != new {
                    self.touch(p);
                }
            }
            if b.feed_end.is_some() {
                self.missing = self.missing.saturating_sub(1);
            }
        }
    }
    /// `p` 变了:管着它的、它里头的规则都要重算。
    fn touch(&mut self, p: Px) {
        if self.rules.is_empty() {
            return;
        }
        for l in 0..p.1 {
            let up = (cut(p.0, l), l);
            if self.rules.contains_key(&up) {
                self.dirty.insert(up);
            }
        }
        self.dirty.extend(self.rules.range(inside(p)).map(|r| *r.0));
    }

    /// 还有要算的,最早什么时候算。
    pub fn deadline(&self) -> Option<Instant> {
        (self.missing == 0 && !self.dirty.is_empty()).then_some(self.rest)
    }
    /// 新登记的马上算,要重算的到时候了才算;结果变了的交给 `out`。
    pub fn check(&mut self, version: &mut u32, out: &mut Vec<(Arc<Host>, Arc<HostState>)>) {
        if self.missing > 0 {
            return;
        }
        let mut one = |h: &Arc<Host>| {
            let dest = match self.passes(h) {
                true => Dest::None,
                false => Dest::Unreachable,
            };
            let next = version.wrapping_add(1).max(1);
            if let Some(s) = h.settle(next, dest) {
                *version = next;
                out.push((h.clone(), s));
            }
        };
        self.fresh.iter().for_each(&mut one);
        let now = Instant::now();
        let mut done = Vec::new();
        if self.rest <= now {
            let after = self.dirty.range(self.next..);
            for p in after.chain(self.dirty.range(..self.next)) {
                self.rules.get(p).into_iter().flatten().for_each(&mut one);
                done.push(*p);
                if now.elapsed() > ROUND {
                    break;
                }
            }
        }
        self.fresh.clear();
        let Some(last) = done.last() else { return };
        self.next = (last.0, last.1.saturating_add(1));
        for p in &done {
            self.dirty.remove(p);
        }
        let end = Instant::now();
        self.rest = end + ((end - now) * 10).min(Duration::from_secs(5));
    }

    fn passes(&self, h: &Host) -> bool {
        let f = h.key.flow.as_ref();
        f.is_some_and(|f| px(&f.dst).is_some_and(|p| self.valid(p, f)))
    }
    /// `rt_flowspec_check()`,目的前缀写了、也不是本 AS 自己发起的那部分。
    fn valid(&self, dst: Px, f: &FlowRule) -> bool {
        let best = (0..=dst.1)
            .rev()
            .find_map(|l| self.base.get(&(cut(dst.0, l), l)));
        let Some(best) = best.filter(|b| b.bgp) else {
            return false;
        };
        let same = match (f.originator, best.originator) {
            (0, 0) => v6(f.from) == best.from,
            (a, b) => a == b,
        };
        if !same || best.asn == 0 || !f.interior && f.asn != best.asn {
            return false;
        }
        self.base
            .range(inside(dst))
            .all(|(_, b)| b.bgp && b.asn == best.asn)
    }
    pub fn id(&self) -> TableId {
        self.id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n4(s: &str, l: u8) -> Net {
        Net::Ip4(Prefix4::masked(s.parse().unwrap(), l).unwrap())
    }
    #[test]
    fn ranges() {
        let all: BTreeSet<Px> = [
            n4("0.0.0.0", 0),
            n4("198.51.100.0", 22),
            n4("198.51.100.0", 24),
            n4("198.51.100.128", 25),
            n4("198.51.101.0", 24),
            n4("198.51.103.255", 32),
            n4("198.51.104.0", 24),
            n4("255.255.255.255", 32),
        ]
        .iter()
        .filter_map(px)
        .collect();
        let count = |s, l| all.range(inside(px(&n4(s, l)).unwrap())).count();
        assert_eq!(count("0.0.0.0", 0), 8);
        assert_eq!(count("198.51.100.0", 22), 5);
        assert_eq!(count("198.51.100.0", 23), 3);
        assert_eq!(count("198.51.100.0", 24), 2);
        assert_eq!(count("198.51.103.255", 32), 1);
        assert_eq!(count("192.0.2.0", 24), 0);
    }

    #[test]
    fn first_as_in_the_path() {
        let a = |p: &[u8]| {
            let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::None, 100);
            let f = AttrFlags(0x40);
            a.put(AttrCode::BGP_AS_PATH, f, AttrRef::AsPath(p));
            first_asn(&a)
        };
        assert_eq!(a(&[2, 2, 0, 0, 0, 7, 0, 0, 0, 8]), 7);
        assert_eq!(a(&[3, 1, 0, 0, 0, 9, 2, 1, 0, 0, 0, 7]), 7);
        assert_eq!(a(&[1, 1, 0, 0, 0, 9, 2, 1, 0, 0, 0, 7]), 0);
        assert_eq!((a(&[]), a(&[2, 1, 0])), (0, 0));
    }
}
