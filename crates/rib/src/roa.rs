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

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct Roa<A> {
    len: u8,
    addr: A,
    asn: u32,
    max: u8,
}

#[derive(Clone)]
struct Bucket<A> {
    /// 出现过哪些前缀长度(只增不减,多查几次无妨)。
    lens: u128,
    /// 有序。
    v: Vec<Roa<A>>,
}
impl<A> Default for Bucket<A> {
    fn default() -> Self {
        Self {
            lens: 0,
            v: Vec::new(),
        }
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
        let b = self.slot(r.addr, r.len);
        match (b.v.binary_search(&r), on) {
            (Err(i), true) => {
                b.lens |= 1 << r.len.min(127);
                b.v.insert(i, r);
            }
            (Ok(i), false) => {
                b.v.remove(i);
            }
            _ => {}
        }
    }
    /// `net_roa_check()`
    fn check(&self, a: A, plen: u8, asn: u32) -> RoaResult {
        let mut any = false;
        let long = &*self.b[bucket(a.top())];
        for (b, lo, hi) in [(&*self.short, 0, A::SPLIT - 1), (long, A::SPLIT, u8::MAX)] {
            for l in lo..=hi.min(plen) {
                if b.lens & (1 << l.min(127)) == 0 {
                    continue;
                }
                let m = a.mask(l);
                let i = b.v.partition_point(|r| (r.len, r.addr) < (l, m));
                for r in b.v[i..].iter().take_while(|r| (r.len, r.addr) == (l, m)) {
                    any = true;
                    if asn != 0 && r.asn == asn && r.max >= plen {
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
pub(crate) struct SetV6(Set<Addr>);

fn words(p: &Prefix6) -> Addr {
    let v = p.bits();
    [
        (v >> 96) as u32,
        (v >> 64) as u32,
        (v >> 32) as u32,
        v as u32,
    ]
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
            ) => s.0.set(
                Roa {
                    len: prefix.plen(),
                    addr: prefix.bits(),
                    asn: *asn,
                    max: *max_len,
                },
                on,
            ),
            (
                Self::V6(s),
                Net::Roa6 {
                    prefix,
                    max_len,
                    asn,
                },
            ) => s.0.set(
                Roa {
                    len: prefix.plen(),
                    addr: words(prefix),
                    asn: *asn,
                    max: *max_len,
                },
                on,
            ),
            _ => {}
        }
    }
    pub fn check(&self, n: &Net, asn: u32) -> RoaResult {
        match (self, n) {
            (Self::V4(s), Net::Ip4(p)) => s.0.check(p.bits(), p.plen(), asn),
            (Self::V6(s), Net::Ip6(p)) => s.0.check(words(p), p.plen(), asn),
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
}
