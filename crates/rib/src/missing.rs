//! 因内存压力没进表的路由(拒收、丢弃)记到什么程度。
//!
//! 前 `cap` 条逐条记:缺几条数得准,对端撤销、重发时划掉。再多就不逐条记了,否则对端不停宣告新前缀,
//! 这份记录自己就把内存吃光。超出的只留两个固定大小的去重计数,用来估一个**不会偏多**的条数:
//! 接收上限靠它照样能触发,又不会因为对端反复更新同一批前缀而误触发。
//!
//! 超出过就一直算"明细不全",直到对端完整重发一遍、这一遍里没有再漏记的。

use ahash::AHashMap;
use rbird_core::Net;

/// 一条路由:前缀和来源的私有编号。
pub(crate) type Key = (Net, u32);

const REGS: usize = 4096;

/// 去重计数(HyperLogLog):4 KB,标准差约 1.6%。
#[derive(Clone)]
struct Distinct {
    regs: Box<[u8; REGS]>,
    /// 各格 2^-值 之和。
    sum: f64,
    zeros: u32,
}

impl Distinct {
    fn new() -> Self {
        Self {
            regs: Box::new([0; REGS]),
            sum: REGS as f64,
            zeros: REGS as u32,
        }
    }
    fn is_empty(&self) -> bool {
        self.zeros == REGS as u32
    }
    fn add(&mut self, hash: u64) {
        let r = &mut self.regs[hash as usize % REGS];
        let rank = ((hash >> 12) | 1 << 52).trailing_zeros() as u8 + 1;
        if rank > *r {
            self.zeros -= u32::from(*r == 0);
            self.sum += 0.5f64.powi(rank.into()) - 0.5f64.powi((*r).into());
            *r = rank;
        }
    }
    fn count(&self) -> f64 {
        let m = REGS as f64;
        let n = 0.7213 / (1.0 + 1.079 / m) * m * m / self.sum;
        if n <= 2.5 * m && self.zeros > 0 {
            m * (m / f64::from(self.zeros)).ln()
        } else {
            n
        }
    }
}

/// 没有逐条记的那些:没收下过哪些,其中哪些后来又收下、撤销了。
#[derive(Clone)]
struct Tally {
    lost: Distinct,
    gone: Distinct,
}

impl Tally {
    fn new() -> Self {
        Self {
            lost: Distinct::new(),
            gone: Distinct::new(),
        }
    }
    /// 至少还缺几条。两边各让出十二分之一(约五倍标准差),宁可少算。
    /// 同一条缺了、补上、又缺,也只会少算。
    fn at_least(&self) -> u32 {
        let n = self.lost.count() * (11.0 / 12.0) - self.gone.count() * (13.0 / 12.0);
        n.max(0.0) as u32
    }
}

struct Over {
    all: Tally,
    /// 对端正在从头重发:这一遍里又漏记的。重发完只剩它们还缺着。
    round: Option<Tally>,
    count: u32,
}

/// 一个通道在一个分片里缺着的路由。
pub(crate) struct Missing {
    /// 最后一次见到它是哪一轮。
    known: AHashMap<Key, u8>,
    over: Option<Box<Over>>,
    cap: usize,
}

impl Missing {
    pub fn new(cap: usize) -> Self {
        Self {
            known: AHashMap::new(),
            over: None,
            cap,
        }
    }
    /// 缺几条;明细不全时是"至少几条"。不是 0 就一定缺着,反过来也成立。
    pub fn count(&self) -> u32 {
        self.at_least().max(self.partial().into())
    }
    /// 肯定缺着的条数,接收上限数这个。
    pub fn at_least(&self) -> u32 {
        self.known.len() as u32 + self.over.as_ref().map_or(0, |o| o.count)
    }
    /// 明细不全。
    pub fn partial(&self) -> bool {
        self.over.is_some()
    }
    pub fn bytes(&self) -> usize {
        let slot = std::mem::size_of::<(Key, u8)>() + 1;
        let tally = 2 * (REGS + std::mem::size_of::<Distinct>());
        self.known.capacity() * slot * 8 / 7
            + self
                .over
                .as_ref()
                .map_or(0, |o| tally * (1 + usize::from(o.round.is_some())))
    }

    /// 没收下,或者收下过又丢了。
    pub fn lost(&mut self, k: Key, epoch: u8) {
        if let Some(e) = self.known.get_mut(&k) {
            *e = epoch;
            return;
        }
        if self.over.is_none() && self.known.len() < self.cap {
            self.known.insert(k, epoch);
            return;
        }
        let h = self.known.hasher().hash_one(k);
        let o = self.over.get_or_insert_with(|| {
            Box::new(Over {
                all: Tally::new(),
                round: None,
                count: 0,
            })
        });
        o.all.lost.add(h);
        if let Some(r) = &mut o.round {
            r.lost.add(h);
        }
        o.count = o.all.at_least();
    }

    /// 对端又提到它了,先从明细里划掉;本来在明细里返回真。
    pub fn mentioned(&mut self, k: &Key) -> bool {
        if self.known.is_empty() || self.known.remove(k).is_none() {
            return false;
        }
        self.release();
        true
    }
    /// 空了就还内存。散列种子要留着:去重计数靠同一条每次算出同一个值。
    fn release(&mut self) {
        if self.known.is_empty() {
            self.known = AHashMap::with_hasher(self.known.hasher().clone());
        }
    }

    /// 明细不全时:这条收下了,或者对端撤销了。
    pub fn gone(&mut self, k: Key) {
        let h = self.known.hasher().hash_one(k);
        if let Some(o) = &mut self.over {
            o.all.gone.add(h);
            if let Some(r) = &mut o.round {
                r.gone.add(h);
            }
            o.count = o.all.at_least();
        }
    }

    /// 对端要从头重发了。
    pub fn resend_begin(&mut self) {
        if let Some(o) = &mut self.over {
            o.round = Some(Tally::new());
        }
    }
    /// 从头重发完了。没有开头的结尾不算:之前漏记的不知道补上没有。
    pub fn resend_end(&mut self) {
        let Some(o) = &mut self.over else {
            return;
        };
        match o.round.take() {
            Some(r) if r.lost.is_empty() => self.over = None,
            Some(r) => {
                o.count = r.at_least();
                o.all = r;
            }
            None => {}
        }
    }
    /// 明细里最后一次出现不在 `epoch` 这一轮的,对端已经没有了。
    pub fn keep_only(&mut self, epoch: u8) {
        if self.known.is_empty() {
            return;
        }
        self.known.retain(|_, e| *e == epoch);
        self.release();
    }
    pub fn clear(&mut self) {
        *self = Self::new(self.cap);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbird_core::Prefix4;

    fn key(k: u32) -> Key {
        (Net::Ip4(Prefix4::masked(k.into(), 32).unwrap()), 0)
    }

    /// 估出来的条数从不超过真的,也不会少太多;反复更新、反复撤销都不会虚高。
    #[test]
    fn estimate_never_exceeds_the_truth() {
        for n in [1, 50, 3000, 9000, 11_000, 13_000, 20_000, 300_000] {
            for _ in 0..20 {
                // 每次的散列种子不同
                let mut m = Missing::new(0);
                for _ in 0..2 {
                    (0..n).for_each(|k| m.lost(key(k), 0));
                }
                assert!(m.count() <= n, "{} > {n}", m.count());
                assert!(m.count() >= n * 4 / 5 || n == 1, "{} << {n}", m.count());
                (0..n / 2).for_each(|k| m.gone(key(k)));
                assert!(m.count() <= (n - n / 2).max(1), "{} {n}", m.count());
            }
        }
    }

    #[test]
    fn only_a_clean_resend_ends_it() {
        let mut m = Missing::new(2);
        (0..2).for_each(|k| m.lost(key(k), 0));
        assert!(!m.partial() && m.count() == 2, "刚好到上限还是准的");
        m.lost(key(1), 0);
        assert!(!m.partial(), "已经记着的不占新名额");
        m.lost(key(2), 0);
        assert!(m.partial());
        // 明细里的、超出的都撤回了,仍不知道是不是全了
        (0..3).for_each(|k| {
            if !m.mentioned(&key(k)) {
                m.gone(key(k));
            }
        });
        assert!(m.partial() && m.count() == 1);
        // 没有开头的结尾
        m.resend_end();
        assert!(m.partial());
        // 重发途中又漏了一条
        m.resend_begin();
        m.lost(key(9), 1);
        m.resend_end();
        assert!(m.partial());
        m.resend_begin();
        m.resend_end();
        assert!(!m.partial() && m.count() == 0);
    }

    /// 明细清空过一次,超出的那些再来一遍也不能重复计数。
    #[test]
    fn hashes_stay_the_same_when_the_list_empties() {
        let mut m = Missing::new(1);
        m.lost(key(0), 0);
        (1..5000).for_each(|k| m.lost(key(k), 0));
        assert!(m.mentioned(&key(0)));
        (1..5000).for_each(|k| m.lost(key(k), 0));
        assert!(m.count() < 5000, "{}", m.count());
    }

    #[test]
    fn size_is_bounded() {
        let mut m = Missing::new(3584);
        (0..200_000).for_each(|k| m.lost(key(k), 0));
        m.resend_begin();
        assert!(m.bytes() < 256 << 10, "{}", m.bytes());
    }
}
