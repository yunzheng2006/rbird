//! 因内存压力没进表的路由(拒收、丢弃)记到什么程度。
//!
//! 前 `cap` 条逐条记:缺几条数得准,对端撤销、重发时划掉。再多就不逐条记了,否则对端不停宣告新前缀,
//! 这份记录自己就把内存吃光。超出的只用一个固定大小的去重计数,记"拒收以来没收下过多少条不同的"。
//!
//! 这个估数**只增不减**:收下、撤销都不减,因为不知道那条在不在里面。减了的话,夹带不相干的更新和撤销,
//! 或者把同一批撤了再宣告,就能一直把它压在接收上限以下。同一条反复来只算一次。
//!
//! 超出过就一直算"明细不全",直到对端完整重发一遍、这一遍里没有再漏记的。对端不标明重发到哪里为止时
//! 只算"已重发,未确认",直到会话重建或者有一遍标明了起止的。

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

struct Over {
    /// 这次拒收以来没有逐条记的。
    all: Distinct,
    /// 其中对端正在从头重发的这一遍里的。重发完只剩它们还缺着。
    round: Option<Distinct>,
    /// `all` 的条数,让出十二分之一(约五倍标准差),不会偏多。
    count: u32,
}

impl Over {
    fn new() -> Self {
        Self {
            all: Distinct::new(),
            round: None,
            count: 0,
        }
    }
    fn recount(&mut self) {
        self.count = (self.all.count() * (11.0 / 12.0)) as u32;
    }
}

/// 一个通道在一个分片里缺着的路由。
pub(crate) struct Missing {
    /// 最后一次见到它是哪一轮。
    known: AHashMap<Key, u8>,
    over: Option<Box<Over>>,
    /// 正在拒收。放开以后收下的都进了表,估数不能再算进接收上限,否则同一条数了两次。
    refusing: bool,
    /// 重发过了,但对端没有标明到哪里为止:不能肯定补齐了。
    unsure: bool,
    /// 标明了起止的重发正在进行。
    marked: bool,
    cap: usize,
}

impl Missing {
    pub fn new(cap: usize) -> Self {
        Self {
            known: AHashMap::new(),
            over: None,
            refusing: false,
            unsure: false,
            marked: false,
            cap,
        }
    }
    /// 肯定缺着的条数。明细不全时至少是 1:不是 0 就是不完整。
    pub fn count(&self) -> u32 {
        (self.known.len() as u32).max(self.over.is_some().into())
    }
    /// 明细不全时,另外大约还有多少条(至少是 1);0 表示明细是全的。
    pub fn beyond(&self) -> u32 {
        self.over.as_ref().map_or(0, |o| o.count.max(1))
    }
    /// 接收上限要加上的条数。
    pub fn counted(&self) -> u32 {
        let over = self.over.as_ref().filter(|_| self.refusing);
        self.known.len() as u32 + over.map_or(0, |o| o.count)
    }
    /// 按条数已经不缺,但没有得到确认。
    pub fn unsure(&self) -> bool {
        self.unsure && self.over.is_none()
    }
    pub fn bytes(&self) -> usize {
        let slot = std::mem::size_of::<(Key, u8)>() + 1;
        let one = REGS + std::mem::size_of::<Distinct>();
        self.known.capacity() * slot * 8 / 7
            + self
                .over
                .as_ref()
                .map_or(0, |o| one * (1 + usize::from(o.round.is_some())))
    }

    /// 现在是不是在拒收。放开过又停收的,估数从头数:其中多少已经补上了不知道。
    pub fn set_refusing(&mut self, on: bool) {
        if on && !self.refusing {
            if let Some(o) = &mut self.over {
                o.all = Distinct::new();
                o.count = 0;
            }
        }
        self.refusing = on;
    }

    /// 没收下,或者收下过又丢了。`again`:刚从明细里划掉的,放回去。
    pub fn lost(&mut self, k: Key, epoch: u8, again: bool) {
        if let Some(e) = self.known.get_mut(&k) {
            *e = epoch;
            return;
        }
        if again || self.over.is_none() && self.known.len() < self.cap {
            self.known.insert(k, epoch);
            return;
        }
        let h = self.known.hasher().hash_one(k);
        let o = self.over.get_or_insert_with(|| Box::new(Over::new()));
        o.all.add(h);
        if let Some(r) = &mut o.round {
            r.add(h);
        }
        o.recount();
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

    /// 对端要从头重发了。上一遍没完又来一次的,从这一次算起。`marked`:对端自己标明了起止。
    pub fn resend_begin(&mut self, marked: bool) {
        self.marked = marked;
        if let Some(o) = &mut self.over {
            o.round = Some(Distinct::new());
        }
    }
    /// 从头重发完了。没有开头的结尾不算:之前漏记的不知道补上没有。
    pub fn resend_end(&mut self, marked: bool) {
        let marked = std::mem::take(&mut self.marked) && marked;
        self.unsure &= !marked;
        let Some(o) = &mut self.over else {
            return;
        };
        match o.round.take() {
            Some(r) if r.is_empty() => {
                self.over = None;
                self.unsure = !marked;
            }
            Some(r) => {
                // 途中没放开过,这一遍的是 `all` 的一部分;放开过又停收,`all` 是从那时数起的,反而更少:
                // 之前漏的可能已经补进表了,换回去就数了两次
                if r.count() < o.all.count() {
                    o.all = r;
                }
                o.recount();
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
        *self = Self {
            refusing: self.refusing,
            ..Self::new(self.cap)
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbird_core::Prefix4;

    fn key(k: u32) -> Key {
        (Net::Ip4(Prefix4::masked(k.into(), 32).unwrap()), 0)
    }

    /// 估出来的条数从不超过真的,也不会少太多;反复更新不会虚高。
    #[test]
    fn estimate_never_exceeds_the_truth() {
        for n in [1, 50, 3000, 9000, 11_000, 13_000, 20_000, 300_000] {
            for _ in 0..20 {
                // 每次的散列种子不同
                let mut m = Missing::new(0);
                m.set_refusing(true);
                for _ in 0..2 {
                    (0..n).for_each(|k| m.lost(key(k), 0, false));
                }
                assert!(m.counted() <= n, "{} > {n}", m.counted());
                assert!(m.counted() >= n * 4 / 5 || n == 1, "{} << {n}", m.counted());
            }
        }
    }

    #[test]
    fn only_a_clean_resend_ends_it() {
        let mut m = Missing::new(2);
        (0..2).for_each(|k| m.lost(key(k), 0, false));
        assert_eq!((m.count(), m.beyond()), (2, 0), "刚好到上限还是准的");
        m.lost(key(1), 0, false);
        assert_eq!(m.beyond(), 0, "已经记着的不占新名额");
        m.lost(key(2), 0, false);
        assert!(m.beyond() > 0);
        // 明细里的撤回再来,仍在明细里
        assert!(m.mentioned(&key(0)));
        m.lost(key(0), 0, true);
        assert_eq!(m.count(), 2);
        // 明细里的都撤回了,仍不知道是不是全了
        (0..2).for_each(|k| assert!(m.mentioned(&key(k))));
        assert!(m.count() == 1 && m.beyond() > 0);
        // 没有开头的结尾
        m.resend_end(true);
        assert!(m.beyond() > 0);
        // 重发途中又漏了一条
        m.resend_begin(true);
        m.lost(key(9), 1, false);
        m.resend_end(true);
        assert!(m.beyond() > 0);
        // 取回途中又停收,之后重新取:只看后一遍
        m.resend_begin(true);
        m.lost(key(8), 1, false);
        m.resend_begin(true);
        m.resend_end(true);
        assert_eq!((m.count(), m.beyond(), m.unsure()), (0, 0, false));
    }

    /// 对端不标明起止的,收完也只算未确认;有一遍标明了起止的才算数。
    #[test]
    fn unmarked_resend_stays_unconfirmed() {
        let mut m = Missing::new(1);
        (0..2).for_each(|k| m.lost(key(k), 0, false));
        m.resend_begin(false);
        assert!(m.mentioned(&key(0)));
        m.resend_end(false);
        assert_eq!((m.count(), m.beyond(), m.unsure()), (0, 0, true));
        // 没有开头的结尾、又一遍不标明的,都不算
        m.resend_end(true);
        m.resend_begin(false);
        m.resend_end(false);
        assert!(m.unsure());
        m.resend_begin(true);
        m.resend_end(true);
        assert!(!m.unsure());
    }

    /// 放开以后估数不算进上限;又停收时从头数。
    #[test]
    fn estimate_counts_only_while_refusing() {
        let mut m = Missing::new(0);
        m.set_refusing(true);
        (0..1000).for_each(|k| m.lost(key(k), 0, false));
        assert!(m.counted() > 800);
        m.set_refusing(false);
        assert_eq!(m.counted(), 0);
        m.set_refusing(true);
        assert!(m.counted() == 0 && m.beyond() > 0);
    }

    /// 一遍重发途中放开过又停收:先漏的那些已经进了表,收尾时不能再数回来。
    #[test]
    fn reopening_within_a_resend_does_not_count_twice() {
        let mut m = Missing::new(0);
        m.set_refusing(true);
        m.resend_begin(true);
        m.lost(key(0), 0, false);
        m.resend_begin(true);
        (0..3000).for_each(|k| m.lost(key(k), 1, false));
        m.set_refusing(false);
        m.set_refusing(true);
        m.resend_end(true);
        assert_eq!(m.counted(), 0);
        assert!(m.beyond() > 0, "仍是不完整");
        // 没放开过的照旧只留这一遍漏的
        (0..3000).for_each(|k| m.lost(key(k), 1, false));
        m.resend_begin(true);
        (0..100).for_each(|k| m.lost(key(k), 2, false));
        m.resend_end(true);
        assert!((80..=100).contains(&m.counted()), "{}", m.counted());
    }

    /// 明细清空过一次,超出的那些再来一遍也不能重复计数。
    #[test]
    fn hashes_stay_the_same_when_the_list_empties() {
        let mut m = Missing::new(1);
        m.set_refusing(true);
        m.lost(key(0), 0, false);
        (1..5000).for_each(|k| m.lost(key(k), 0, false));
        assert!(m.mentioned(&key(0)));
        (1..5000).for_each(|k| m.lost(key(k), 0, false));
        assert!(m.counted() < 5000, "{}", m.counted());
    }

    #[test]
    fn size_is_bounded() {
        let mut m = Missing::new(3584);
        (0..200_000).for_each(|k| m.lost(key(k), 0, false));
        m.resend_begin(true);
        assert!(m.bytes() < 256 << 10, "{}", m.bytes());
    }
}
