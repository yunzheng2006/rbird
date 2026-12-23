//! ROA 表的只读快照,给过滤器里的 `roa_check()` 用。
//!
//! 按前缀的高位分成许多小桶,改动只复制碰到的桶,读的一方拿着整份 `Arc` 不用锁。

use crate::api::{RibHooks, TableConfig};
use crate::export::SubQueue;
use crate::mailbox::Mailbox;
use crate::shard::{Msg, Urgent};
use crate::slab::PagedBits;
use crate::wave::Tagged;
use rbird_core::*;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::*};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

const BUCKETS: usize = 1024;

/// 地址左对齐成 4 个字,IPv4 只用第一个。
type Addr = [u32; 4];

/// 一条 ROA:(前缀长度, 地址, AS 号, 最大长度)。桶里按这个次序排。
type Roa<A> = (u8, A, u32, u8);

/// 一百万条常驻,所以分三列存,v4 每条 9 字节、v6 13 字节,每列只比需要的略长。
#[derive(Clone)]
struct Bucket<A> {
    /// 各种前缀长度到哪儿为止:(长度, 这一段的末尾),按长度升序,没有空段。
    /// 查的时候只在一段的地址列里二分,不必每种长度都把整桶找一遍。
    ends: Vec<(u8, u32)>,
    addr: Vec<A>,
    asn: Vec<u32>,
    max: Vec<u8>,
}
impl<A> Default for Bucket<A> {
    fn default() -> Self {
        Self {
            ends: Vec::new(),
            addr: Vec::new(),
            asn: Vec::new(),
            max: Vec::new(),
        }
    }
}
impl<A: RoaAddr> Bucket<A> {
    /// 第 `s` 段从哪儿开始。
    fn start(&self, s: usize) -> usize {
        s.checked_sub(1).map_or(0, |p| self.ends[p].1 as usize)
    }
    fn set(&mut self, (l, a, asn, max): Roa<A>, on: bool) {
        let seg = self.ends.binary_search_by_key(&l, |e| e.0);
        let (Ok(s) | Err(s)) = seg;
        let from = self.start(s);
        let to = seg.map_or(from, |s| self.ends[s].1 as usize);
        let mut i = from + self.addr[from..to].partition_point(|x| *x < a);
        while i < to && self.addr[i] == a && (self.asn[i], self.max[i]) < (asn, max) {
            i += 1;
        }
        let here = i < to && (self.addr[i], self.asn[i], self.max[i]) == (a, asn, max);
        match (here, on) {
            (false, true) => {
                self.insert(i, (l, a, asn, max));
                if seg.is_err() {
                    self.ends.insert(s, (l, from as u32));
                }
                self.ends[s..].iter_mut().for_each(|e| e.1 += 1);
            }
            (true, false) => {
                self.addr.remove(i);
                self.asn.remove(i);
                self.max.remove(i);
                self.ends[s..].iter_mut().for_each(|e| e.1 -= 1);
                if to - from == 1 {
                    self.ends.remove(s);
                }
            }
            _ => {}
        }
    }
    fn insert(&mut self, i: usize, (_, a, asn, max): Roa<A>) {
        let n = self.addr.len();
        if n == self.addr.capacity() {
            // 逐条加进来也不每次搬家,又不像翻倍那样空出一半
            let more = 8 + n / 16;
            self.addr.reserve_exact(more);
            self.asn.reserve_exact(more);
            self.max.reserve_exact(more);
        }
        self.addr.insert(i, a);
        self.asn.insert(i, asn);
        self.max.insert(i, max);
    }
}

pub(crate) trait RoaAddr: Copy + Ord {
    /// 桶按这么多高位分;更短的前缀单独放一桶。
    const SPLIT: u8;
    fn top(self) -> u32;
    fn mask(self, l: u8) -> Self;
}
impl RoaAddr for u32 {
    const SPLIT: u8 = 16;
    fn top(self) -> u32 {
        self >> 16
    }
    fn mask(self, l: u8) -> Self {
        if l == 0 {
            0
        } else {
            self & (u32::MAX << (32 - l as u32))
        }
    }
}
/// 不长于 /64 的 IPv6,只要前 64 位。
impl RoaAddr for u64 {
    const SPLIT: u8 = 32;
    fn top(self) -> u32 {
        (self >> 32) as u32
    }
    fn mask(self, l: u8) -> Self {
        match l {
            0 => 0,
            l => self & (u64::MAX << (64 - l.min(64) as u32)),
        }
    }
}
impl RoaAddr for Addr {
    const SPLIT: u8 = 32;
    fn top(self) -> u32 {
        self[0]
    }
    fn mask(self, l: u8) -> Self {
        let mut a = self;
        for (i, w) in a.iter_mut().enumerate() {
            *w = w.mask((l as usize).saturating_sub(i * 32).min(32) as u8);
        }
        a
    }
}

#[derive(Clone)]
struct Set<A> {
    short: Arc<Bucket<A>>,
    b: Box<[Arc<Bucket<A>>]>,
}

impl<A: RoaAddr> Default for Set<A> {
    fn default() -> Self {
        let e = Arc::new(Bucket::default());
        Self {
            b: vec![e.clone(); BUCKETS].into(),
            short: e,
        }
    }
}

fn bucket(top: u32) -> usize {
    (top.wrapping_mul(0x9e37_79b1) >> 22) as usize
}

impl<A: RoaAddr> Set<A> {
    fn slot(&mut self, a: A, l: u8) -> &mut Bucket<A> {
        Arc::make_mut(if l < A::SPLIT {
            &mut self.short
        } else {
            &mut self.b[bucket(a.top())]
        })
    }
    fn set(&mut self, r: Roa<A>, on: bool) {
        self.slot(r.1, r.0).set(r, on);
    }
    /// `net_roa_check()`
    fn check(&self, a: A, plen: u8, asn: u32) -> RoaResult {
        let mut any = false;
        for b in [&*self.short, &*self.b[bucket(a.top())]] {
            let mut from = 0;
            for &(l, to) in b.ends.iter().take_while(|e| e.0 <= plen) {
                let (m, to) = (a.mask(l), to as usize);
                let at = from + b.addr[from..to].partition_point(|x| *x < m);
                from = to;
                for i in (at..to).take_while(|i| b.addr[*i] == m) {
                    any = true;
                    if asn != 0 && b.asn[i] == asn && b.max[i] >= plen {
                        return RoaResult::Valid;
                    }
                }
            }
        }
        if any {
            RoaResult::Invalid
        } else {
            RoaResult::Unknown
        }
    }
}

#[derive(Clone)]
pub(crate) enum RoaSnap {
    V4(SetV4),
    V6(SetV6),
}
#[derive(Clone, Default)]
pub(crate) struct SetV4(Set<u32>);
#[derive(Clone, Default)]
pub(crate) struct SetV6 {
    s: Set<u64>,
    /// 长于 /64 的,很少见。
    long: Set<Addr>,
}

fn words(p: &Prefix6) -> Addr {
    let v = p.bits();
    [
        (v >> 96) as u32,
        (v >> 64) as u32,
        (v >> 32) as u32,
        v as u32,
    ]
}

fn high(p: &Prefix6) -> u64 {
    (p.bits() >> 64) as u64
}

impl RoaSnap {
    fn new(t: NetType) -> Self {
        match t {
            NetType::Roa6 => Self::V6(SetV6::default()),
            _ => Self::V4(SetV4::default()),
        }
    }
    fn set(&mut self, n: &Net, on: bool) {
        match (self, n) {
            (
                Self::V4(s),
                Net::Roa4 {
                    prefix,
                    max_len,
                    asn,
                },
            ) => s.0.set((prefix.plen(), prefix.bits(), *asn, *max_len), on),
            (
                Self::V6(s),
                Net::Roa6 {
                    prefix,
                    max_len,
                    asn,
                },
            ) => match prefix.plen() {
                l @ 0..=64 => s.s.set((l, high(prefix), *asn, *max_len), on),
                l => s.long.set((l, words(prefix), *asn, *max_len), on),
            },
            _ => {}
        }
    }
    pub fn check(&self, n: &Net, asn: u32) -> RoaResult {
        match (self, n) {
            (Self::V4(s), Net::Ip4(p)) => s.0.check(p.bits(), p.plen(), asn),
            (Self::V6(s), Net::Ip6(p)) => {
                let a = s.s.check(high(p), p.plen(), asn);
                if p.plen() <= 64 || a == RoaResult::Valid {
                    return a;
                }
                match s.long.check(words(p), p.plen(), asn) {
                    RoaResult::Unknown => a,
                    b => b,
                }
            }
            _ => RoaResult::Unknown,
        }
    }
}

/// 发布出去的快照。
pub(crate) struct RoaTable {
    pub version: AtomicU64,
    cur: RwLock<Arc<RoaSnap>>,
    pub closed: AtomicBool,
}

impl RoaTable {
    pub fn get(&self) -> Arc<RoaSnap> {
        self.cur
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// 后台线程手里正在改的那份。它就是 ROA 表的一个普通导出订阅。
pub(crate) struct RoaBuild {
    id: TableId,
    cfg: Arc<TableConfig>,
    work: RoaSnap,
    out: Arc<RoaTable>,
    q: Arc<SubQueue>,
    shards: Vec<Arc<Mailbox<Tagged<Urgent>, Tagged<Msg>>>>,
    /// 每个分片里哪些编号现在是有效的 ROA:撤销事件只带前缀,这里只防重复。
    seen: Vec<PagedBits>,
    dirty: bool,
    /// 变化开始、最近一次变化的时刻,算安静期用。
    first: Option<Instant>,
    last: Instant,
    /// 栅栏放的标记:(编号, 还在等的人)。
    marks: Vec<(u64, std::sync::mpsc::Sender<()>)>,
    next_mark: u64,
    passed: Box<[u64]>,
}

impl RoaBuild {
    pub fn new(
        id: TableId,
        cfg: Arc<TableConfig>,
        q: Arc<SubQueue>,
        shards: Vec<Arc<Mailbox<Tagged<Urgent>, Tagged<Msg>>>>,
    ) -> (Self, Arc<RoaTable>) {
        let work = RoaSnap::new(cfg.net_type);
        let out = Arc::new(RoaTable {
            version: AtomicU64::new(1),
            cur: RwLock::new(Arc::new(work.clone())),
            closed: AtomicBool::new(false),
        });
        let b = Self {
            id,
            cfg,
            work,
            out: out.clone(),
            q,
            seen: shards.iter().map(|_| PagedBits::default()).collect(),
            marks: Vec::new(),
            next_mark: 0,
            passed: vec![0; shards.len()].into(),
            shards,
            dirty: false,
            first: None,
            last: Instant::now(),
        };
        (b, out)
    }

    pub fn closed(&self) -> bool {
        self.out.closed.load(Relaxed)
    }

    /// 什么时候该再来看一次。
    pub fn deadline(&self) -> Option<Instant> {
        let first = self.first?;
        Some((self.last + dur(self.cfg.min_settle)).min(first + dur(self.cfg.max_settle)))
    }

    /// 此刻排着的变化都进了快照,而且该通知的也通知过了,就放掉 `s`。
    pub fn mark(&mut self, s: std::sync::mpsc::Sender<()>) {
        self.next_mark += 1;
        self.marks.push((self.next_mark, s));
        for x in &self.shards {
            x.push_control(Msg::Mark(self.q.id, self.next_mark));
        }
    }

    pub fn poll(&mut self, hooks: &dyn RibHooks) {
        while let Some((shard, b, wake, _)) = self.q.pop() {
            if wake {
                self.shards[shard].push_urgent(Urgent::Ready(self.q.id));
            }
            if let Some(m) = b.mark {
                self.passed[shard] = m;
            }
            self.q.taken(b.items.len());
            for n in b.items {
                let on = !n.routes.is_empty();
                let moved = if on {
                    self.seen[shard].set(n.id)
                } else {
                    self.seen[shard].clear(n.id)
                };
                if moved {
                    self.work.set(&n.net, on);
                    self.dirty = true;
                }
            }
        }
        if self.dirty {
            self.dirty = false;
            *self.out.cur.write().unwrap_or_else(PoisonError::into_inner) =
                Arc::new(self.work.clone());
            self.out.version.fetch_add(1, Release);
            self.last = Instant::now();
            self.first.get_or_insert(self.last);
        }
        let passed = self.passed.iter().copied().min().unwrap_or(0);
        let waited = self.marks.iter().any(|m| m.0 <= passed);
        // 有人在等就不再等安静期
        if self.first.is_some() && waited || self.deadline().is_some_and(|t| t <= Instant::now()) {
            self.first = None;
            hooks.roa_changed(self.id);
        }
        self.marks.retain(|m| m.0 > passed);
    }
}

fn dur(t: BTime) -> Duration {
    Duration::from_micros(t.0.max(0) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roa(s: &str, l: u8, max: u8, asn: u32) -> Net {
        match s.parse().unwrap() {
            std::net::IpAddr::V4(a) => Net::Roa4 {
                prefix: Prefix4::masked(a, l).unwrap(),
                max_len: max,
                asn,
            },
            std::net::IpAddr::V6(a) => Net::Roa6 {
                prefix: Prefix6::masked(a, l).unwrap(),
                max_len: max,
                asn,
            },
        }
    }
    fn net(s: &str, l: u8) -> Net {
        match s.parse().unwrap() {
            std::net::IpAddr::V4(a) => Net::Ip4(Prefix4::masked(a, l).unwrap()),
            std::net::IpAddr::V6(a) => Net::Ip6(Prefix6::masked(a, l).unwrap()),
        }
    }

    #[test]
    fn check() {
        use RoaResult::*;
        let mut s = RoaSnap::new(NetType::Roa4);
        s.set(&roa("192.0.0.0", 8, 24, 64496), true);
        s.set(&roa("192.0.2.0", 24, 24, 64497), true);
        for (n, l, asn, want) in [
            ("192.0.2.0", 24, 64496, Valid),
            ("192.0.2.0", 24, 64497, Valid),
            ("192.0.2.0", 25, 64497, Invalid),
            ("192.0.2.0", 24, 64498, Invalid),
            ("192.0.2.0", 24, 0, Invalid),
            ("198.51.100.0", 24, 64496, Unknown),
            ("0.0.0.0", 0, 64496, Unknown),
        ] {
            assert_eq!(s.check(&net(n, l), asn), want, "{n}/{l} {asn}");
        }
        s.set(&roa("192.0.0.0", 8, 24, 64496), false);
        assert_eq!(s.check(&net("192.168.3.0", 24), 1), Unknown);

        let mut s = RoaSnap::new(NetType::Roa6);
        s.set(&roa("2001:db8::", 32, 48, 64496), true);
        s.set(&roa("::", 0, 0, 0), true);
        assert_eq!(s.check(&net("2001:db8:1::", 48), 64496), Valid);
        assert_eq!(s.check(&net("2001:db8:1::", 49), 64496), Invalid);
        assert_eq!(s.check(&net("2001:db9::", 32), 64496), Invalid);
        assert_eq!(s.check(&net("192.0.2.0", 24), 64496), Unknown);
    }

    /// 随机增删,与逐条比对的笨办法一致;长短前缀、几条盖住同一地址、长于 /64 的都有。
    #[test]
    fn agrees_with_a_plain_list() {
        let mut x = 7u64;
        let mut below = |n: u32| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as u32 % n
        };
        for v6 in [false, true] {
            let mut s = RoaSnap::new(if v6 { NetType::Roa6 } else { NetType::Roa4 });
            let mut all: Vec<(Net, u8, u8, u32)> = Vec::new();
            for step in 0..6000 {
                let l = match (v6, below(6)) {
                    (false, _) => 6 + below(27) as u8,
                    (true, 0) => 60 + below(69) as u8,
                    (true, _) => 20 + below(45) as u8,
                };
                // 地址挤在一起,好让它们互相盖住
                let a = (0x2001_0db8 + below(3)) as u128;
                let a = a << 96
                    | (below(4) as u128) << 80
                    | (below(2) as u128) << 62
                    | below(4) as u128;
                let addr: std::net::IpAddr = if v6 {
                    std::net::Ipv6Addr::from(a).into()
                } else {
                    std::net::Ipv4Addr::from(0xc000_0000 | below(3) << 16 | below(8) << 7).into()
                };
                let (asn, name) = (below(4), addr.to_string());
                let top = if v6 { 128 } else { 32 };
                if step % 3 == 0 {
                    let n = net(&name, l);
                    let cover: Vec<_> = all.iter().filter(|r| covers(&r.0, &n)).collect();
                    let want = match cover.iter().any(|r| asn != 0 && r.3 == asn && r.2 >= l) {
                        true => RoaResult::Valid,
                        _ if cover.is_empty() => RoaResult::Unknown,
                        _ => RoaResult::Invalid,
                    };
                    assert_eq!(s.check(&n, asn), want, "{n:?} {asn}");
                    continue;
                }
                let max = (l as u32 + below(5)).min(top) as u8;
                let (n, r) = (net(&name, l), roa(&name, l, max, asn));
                let at = all.iter().position(|x| *x == (n, l, max, asn));
                let on = below(5) > 0 || all.len() < 50;
                s.set(&r, on);
                match (at, on) {
                    (None, true) => all.push((n, l, max, asn)),
                    (Some(i), false) => drop(all.swap_remove(i)),
                    _ => {}
                }
            }
            assert!(all.len() > 100, "{}", all.len());
        }
    }
    fn covers(a: &Net, b: &Net) -> bool {
        match (a, b) {
            (Net::Ip4(a), Net::Ip4(b)) => a.contains(*b),
            (Net::Ip6(a), Net::Ip6(b)) => a.contains(*b),
            _ => false,
        }
    }
}
