//! 哈希 → 编号的索引,大表用。内容另存,这里只有 4 字节编号。
//!
//! 直接用一张 `HashTable` 有两个毛病:
//! - 满了要整张翻倍。全表时一次要几 MB 到十几 MB,搬完之前新旧两份都在。
//! - 删除常常只能留下占着空位的标记。不停增删时,哪怕条数一直不变,空位迟早用完,活着的又超过
//!   一半,就翻倍,于是常驻内存慢慢变成需要的两倍。
//!
//! 这里切成 [`BLOCKS`] 块,各自长大;空位被标记占完时只把那一块照原来的大小重建。
//! 哈希是均匀的,各块平分的话会同时填满、同时翻倍,总量照样一下跳上去;所以有意不平分,最多的
//! 约是最少的两倍,各块长大的时刻就错开了。

use hashbrown::HashTable;

const BLOCKS: usize = 64;
const SLOTS: usize = 1024;

/// 哈希的十位 → 第几块。第 `k` 块占 11 到 21 份。
const WHERE: [u8; SLOTS] = {
    let mut t = [BLOCKS as u8 - 1; SLOTS];
    let (mut k, mut at) = (0, 0);
    while k < BLOCKS {
        let mut n = 11 + k * 11 / BLOCKS;
        while n > 0 && at < SLOTS {
            t[at] = k as u8;
            at += 1;
            n -= 1;
        }
        k += 1;
    }
    t
};

/// 块里用低位找位置、最高 7 位做标签,分片号用 32 到 47 位;这里用别的位,互不影响。
#[inline(always)]
fn block(h: u64) -> usize {
    WHERE[(h >> 22) as usize & (SLOTS - 1)] as usize
}

pub(crate) struct Index {
    blocks: Box<[HashTable<u32>]>,
}

impl Default for Index {
    fn default() -> Self {
        Self {
            blocks: (0..BLOCKS).map(|_| HashTable::new()).collect(),
        }
    }
}

impl Index {
    #[inline(always)]
    pub fn find(&self, h: u64, eq: impl FnMut(&u32) -> bool) -> Option<u32> {
        self.blocks[block(h)].find(h, eq).copied()
    }
    /// 每个编号来一次。
    pub fn each(&self, mut f: impl FnMut(u32)) {
        self.blocks.iter().flatten().for_each(|i| f(*i));
    }
    /// 放进去;调用者保证原来没有。`hash` 由编号算出放进来时用的那个哈希。
    pub fn insert(&mut self, h: u64, i: u32, hash: impl Fn(u32) -> u64) {
        let t = &mut self.blocks[block(h)];
        // 一个空位都没有了。留足九分之一,免得没几次又要重建
        if t.len() == t.capacity() {
            let n = t.len();
            rebuild(t, n + n / 8 + 1, &hash);
        }
        t.insert_unique(h, i, |&j| hash(j));
    }
    pub fn remove(&mut self, h: u64, i: u32, hash: impl Fn(u32) -> u64) {
        let t = &mut self.blocks[block(h)];
        let Ok(e) = t.find_entry(h, |&j| j == i) else {
            return;
        };
        e.remove();
        // 大量撤销之后缩回去
        // 每格约 5 字节
        let had = t.allocation_size();
        if had > 512 && t.len() * 5 < had / 8 {
            let n = t.len() * 2;
            rebuild(t, n, &hash);
        }
    }
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.blocks.iter().map(HashTable::len).sum()
    }
    pub fn bytes(&self) -> usize {
        self.blocks
            .iter()
            .map(HashTable::allocation_size)
            .sum::<usize>()
            + size_of_val(&*self.blocks)
    }
}

/// 换一张放得下 `n` 条的,只搬活着的。
#[cold]
fn rebuild(t: &mut HashTable<u32>, n: usize, hash: &impl Fn(u32) -> u64) {
    let mut new = HashTable::with_capacity(n);
    for &j in t.iter() {
        new.insert_unique(hash(j), j, |&j| hash(j));
    }
    *t = new;
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() >> 32) as usize % n
        }
    }
    fn h(x: u32) -> u64 {
        // 与属性表展开 32 位哈希的办法一样
        let x = x.wrapping_mul(0x85eb_ca6b) ^ x >> 13;
        (x as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
    }

    #[test]
    fn shares_are_uneven_and_complete() {
        let mut n = [0; BLOCKS];
        WHERE.iter().for_each(|k| n[*k as usize] += 1);
        let (a, b) = (*n.iter().min().unwrap(), *n.iter().max().unwrap());
        assert!(a == 11 && (20..=26).contains(&b), "{a} {b}");
    }

    /// 随机增删,与普通的集合对照;有的哈希整个相同。
    #[test]
    fn behaves_like_a_set() {
        for seed in 1..=6u64 {
            let mut r = Rng(seed * 7919);
            let weak = seed % 2 == 0;
            let h = |x: u32| if weak { h(x / 3) } else { h(x) };
            let (mut t, mut want) = (Index::default(), std::collections::BTreeSet::new());
            for step in 0..200_000 {
                let grow = step / 40_000 % 2 == 0;
                let x = r.below(20_000) as u32;
                match r.below(10) {
                    0..=5 if grow || r.below(4) == 0 => {
                        if want.insert(x) {
                            t.insert(h(x), x, h);
                        }
                    }
                    0..=7 => {
                        want.remove(&x);
                        t.remove(h(x), x, h);
                    }
                    _ => assert_eq!(t.find(h(x), |&j| j == x).is_some(), want.contains(&x)),
                }
                if step % 1000 == 0 {
                    assert_eq!(t.len(), want.len());
                }
            }
            assert!((0..20_000).all(|x| t.find(h(x), |&j| j == x).is_some() == want.contains(&x)));
        }
    }

    /// 条数不变、不停换:内存不涨。直接用一张哈希表的话,41.7 万条换掉约 28 万条就翻一倍。
    #[test]
    fn steady_churn_does_not_grow_it() {
        for live in [417_000u32, 300_000] {
            let mut r = Rng(5);
            let mut t = Index::default();
            let mut v: Vec<u32> = (0..live).collect();
            v.iter().for_each(|&x| t.insert(h(x), x, h));
            let (before, mut top) = (t.bytes(), 0);
            for x in live..live + 3_000_000 {
                t.insert(h(x), x, h);
                let old = std::mem::replace(&mut v[r.below(live as usize)], x);
                t.remove(h(old), old, h);
                if x % 1000 == 0 {
                    top = top.max(t.bytes());
                }
            }
            println!("{live} 条:{} → 最多 {} KB", before / 1024, top / 1024);
            assert!(top < before * 5 / 4, "{before} {top}");
        }
    }

    /// 一直加:每一步多要的内存都很小,每条平均占的也稳定。
    #[test]
    fn grows_in_small_steps() {
        let mut t = Index::default();
        let (mut last, mut step, mut worst) = (0, 0, 0f64);
        for x in 0..1_500_000u32 {
            t.insert(h(x), x, h);
            if x % 16 == 0 {
                let b = t.bytes();
                step = step.max(b - last);
                last = b;
                if x > 50_000 {
                    worst = worst.max(b as f64 / x as f64);
                }
            }
        }
        println!("一步最多多要 {} KB,每条最多 {worst:.1} 字节", step / 1024);
        assert!(step <= 512 << 10 && worst < 9.5, "{step} {worst}");
        // 撤掉九成五,地方要还
        for x in 0..1_425_000 {
            t.remove(h(x), x, h);
        }
        assert!(t.bytes() < 3 << 20, "{}", t.bytes());
    }
}
