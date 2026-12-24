//! 分块数组。编号稳定,长大时不搬动已有数据(整块 `Vec` 翻倍会让常驻内存冲高一倍)。

pub(crate) const NONE: u32 = u32::MAX;
const SHIFT: u32 = 10;
/// 代数的位。
pub(crate) const GEN: u8 = 31;
const CHUNK: usize = 1 << SHIFT;

/// 空闲项借自己的一个字段串成空闲链。
pub(crate) trait Slot: Default {
    fn link(&self) -> u32;
    fn set_link(&mut self, v: u32);
    /// 是不是空闲项。
    fn dead(&self) -> bool;
    /// 有没有下面的代数。
    const GENS: bool = false;
    /// 这一格换过几次主人(5 位,绕回),给编号防悬空用;不需要的不必实现。
    fn gen(&self) -> u8 {
        0
    }
    fn set_gen(&mut self, _: u8) {}
}

#[derive(Debug)]
pub(crate) struct Slab<T> {
    chunks: Vec<Box<[T]>>,
    free: u32,
    /// 已归还内存的块(长度为 0 的占位)。
    holes: Vec<u32>,
    /// 各块从第几代开始。块归还、整个清空之后还留着(每块一个字节):再分配时接着往下数,
    /// 不然刚作废的编号马上又会原样发出来。
    births: Vec<u8>,
    /// 用过的最大编号 + 1。
    top: u32,
    len: u32,
}

impl<T: Slot> Default for Slab<T> {
    fn default() -> Self {
        Self {
            chunks: Vec::new(),
            free: NONE,
            holes: Vec::new(),
            births: Vec::new(),
            top: 0,
            len: 0,
        }
    }
}

impl<T: Slot> Slab<T> {
    /// 编号所在的块还在。
    pub fn present(&self, i: u32) -> bool {
        i < self.top && !self.chunks[(i >> SHIFT) as usize].is_empty()
    }
    /// 空了四分之一以上时,把整块空着的归还,其余空闲项重新串起来。编号不变。
    pub fn compact(&mut self) {
        if self.len as usize >= self.top as usize / 4 * 3 {
            return;
        }
        self.free = NONE;
        for c in (0..self.chunks.len()).rev() {
            if self.chunks[c].is_empty() {
                continue;
            }
            let base = (c as u32) << SHIFT;
            // 最后一块里还没用过的部分不进空闲链
            let used = ((self.top - base) as usize).min(CHUNK);
            // 最后一块留着:`top` 还指着它
            if used == CHUNK && self.chunks[c].iter().all(T::dead) {
                self.retire(c);
                self.chunks[c] = Box::default();
                self.holes.push(c as u32);
                continue;
            }
            for k in (0..used).rev() {
                if self.chunks[c][k].dead() {
                    self.chunks[c][k].set_link(self.free);
                    self.free = base | k as u32;
                }
            }
        }
    }
    /// 这一块要归还了:记下下一代从哪里开始。
    fn retire(&mut self, c: usize) {
        if T::GENS {
            let b = self.births[c];
            let age = |x: &T| x.gen().wrapping_sub(b) & GEN;
            let old = self.chunks[c].iter().map(age).max().unwrap_or(0);
            self.births[c] = b.wrapping_add(old) & GEN;
        }
    }
    fn chunk(&mut self, c: usize) -> Box<[T]> {
        if T::GENS && c >= self.births.len() {
            self.births.resize(c + 1, 0);
        }
        let b = self.births.get(c).copied().unwrap_or(0);
        let new = || {
            let mut x = T::default();
            x.set_gen(b);
            x
        };
        (0..CHUNK).map(|_| new()).collect()
    }
    /// 重新分配一块归还过的,全部串进空闲链。
    fn refill(&mut self) {
        let Some(c) = self.holes.pop() else {
            return;
        };
        let base = c << SHIFT;
        let mut v = self.chunk(c as usize);
        for (k, x) in v.iter_mut().enumerate().rev() {
            x.set_link(self.free);
            self.free = base | k as u32;
        }
        self.chunks[c as usize] = v;
    }

    #[inline(always)]
    pub fn get(&self, i: u32) -> &T {
        &self.chunks[(i >> SHIFT) as usize][i as usize & (CHUNK - 1)]
    }
    #[inline(always)]
    pub fn get_mut(&mut self, i: u32) -> &mut T {
        &mut self.chunks[(i >> SHIFT) as usize][i as usize & (CHUNK - 1)]
    }
    pub fn insert(&mut self, mut v: T) -> u32 {
        self.len += 1;
        if self.free == NONE {
            self.refill();
        }
        if self.free != NONE {
            let i = self.free;
            self.free = self.get(i).link();
            v.set_gen(self.get(i).gen());
            *self.get_mut(i) = v;
            return i;
        }
        let i = self.top;
        if (i >> SHIFT) as usize == self.chunks.len() {
            let v = self.chunk(self.chunks.len());
            self.chunks.push(v);
        }
        self.top += 1;
        v.set_gen(self.get(i).gen());
        *self.get_mut(i) = v;
        i
    }
    pub fn remove(&mut self, i: u32) -> T {
        let mut dead = T::default();
        dead.set_link(self.free);
        dead.set_gen(self.get(i).gen().wrapping_add(1));
        let v = std::mem::replace(self.get_mut(i), dead);
        self.free = i;
        self.len -= 1;
        if self.len == 0 {
            // 全空就整个归还
            for c in 0..self.chunks.len() {
                self.retire(c);
            }
            let births = std::mem::take(&mut self.births);
            *self = Self {
                births,
                ..Self::default()
            };
        }
        v
    }
    pub fn len(&self) -> usize {
        self.len as usize
    }
    /// 遍历的上界。
    pub fn top(&self) -> u32 {
        self.top
    }
    pub fn bytes(&self) -> usize {
        (self.chunks.len() - self.holes.len()) * CHUNK * std::mem::size_of::<T>()
    }
}

/// 分页位图:全 0 的页不占内存。
#[derive(Debug, Default)]
pub(crate) struct PagedBits {
    pages: Vec<Option<Box<Page>>>,
    /// 刚空出来的几页(已经全 0),下次直接用。待发集合平时只有一两个前缀,来一条置一位、发完
    /// 又清掉,每次都申请、清零、释放一页的话,比记这一位本身贵几十倍。
    #[allow(clippy::vec_box)] // 整页在两处之间换手,不能拆了盒子复制
    spare: Vec<Box<Page>>,
}

/// 至多留几页备用,每页约 500 字节。
const SPARE: usize = 4;

#[derive(Debug)]
struct Page {
    bits: [u64; 64],
    ones: u32,
}

impl PagedBits {
    #[inline]
    fn split(i: u32) -> (usize, usize, u64) {
        ((i >> 12) as usize, (i >> 6) as usize & 63, 1 << (i & 63))
    }
    #[inline]
    pub fn test(&self, i: u32) -> bool {
        let (p, w, m) = Self::split(i);
        matches!(self.pages.get(p), Some(Some(pg)) if pg.bits[w] & m != 0)
    }
    /// 置位;原来是 0 返回真。
    #[inline]
    pub fn set(&mut self, i: u32) -> bool {
        let (p, w, m) = Self::split(i);
        if p >= self.pages.len() {
            self.pages.resize_with(p + 1, || None);
        }
        let spare = &mut self.spare;
        let pg = self.pages[p].get_or_insert_with(|| {
            spare.pop().unwrap_or_else(|| {
                Box::new(Page {
                    bits: [0; 64],
                    ones: 0,
                })
            })
        });
        let was = pg.bits[w] & m != 0;
        if !was {
            pg.bits[w] |= m;
            pg.ones += 1;
        }
        !was
    }
    /// 清位;原来是 1 返回真。
    #[inline]
    pub fn clear(&mut self, i: u32) -> bool {
        let (p, w, m) = Self::split(i);
        let Some(Some(pg)) = self.pages.get_mut(p) else {
            return false;
        };
        if pg.bits[w] & m == 0 {
            return false;
        }
        pg.bits[w] &= !m;
        pg.ones -= 1;
        if pg.ones == 0 {
            let page = self.pages[p].take();
            self.spare.extend(page.filter(|_| self.spare.len() < SPARE));
        }
        true
    }
    pub fn iter(&self) -> impl Iterator<Item = u32> + '_ {
        self.pages.iter().enumerate().flat_map(|(p, pg)| {
            pg.iter().flat_map(move |pg| {
                pg.bits.iter().enumerate().flat_map(move |(w, &b)| {
                    let mut b = b;
                    std::iter::from_fn(move || {
                        (b != 0).then(|| {
                            let t = b.trailing_zeros();
                            b &= b - 1;
                            (p as u32) << 12 | (w as u32) << 6 | t
                        })
                    })
                })
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq)]
    struct V(u32, bool);
    impl Default for V {
        fn default() -> Self {
            V(0, true)
        }
    }
    impl Slot for V {
        fn link(&self) -> u32 {
            self.0
        }
        fn set_link(&mut self, v: u32) {
            self.0 = v
        }
        fn dead(&self) -> bool {
            self.1
        }
    }
    #[allow(non_snake_case)]
    fn L(v: u32) -> V {
        V(v, false)
    }

    /// 归还之后:活着的不动,归还过的编号能重新用上,互不重复。
    #[test]
    fn compact_returns_whole_chunks() {
        let mut s = Slab::default();
        for i in 0..5 * CHUNK as u32 {
            assert_eq!(s.insert(L(i)), i);
        }
        let keep = |i: u32| i < 10 || i % 1500 == 7;
        let full = s.bytes();
        (0..s.top()).filter(|i| !keep(*i)).for_each(|i| {
            s.remove(i);
        });
        s.compact();
        assert!(s.bytes() < full);
        let mut seen = std::collections::BTreeSet::new();
        for i in (0..5 * CHUNK as u32).filter(|i| keep(*i)) {
            assert!(s.present(i));
            assert_eq!(*s.get(i), L(i));
            seen.insert(i);
        }
        let n = 5 * CHUNK - seen.len();
        for _ in 0..n {
            assert!(seen.insert(s.insert(L(1))));
        }
        assert_eq!((seen.len(), s.top() as usize), (5 * CHUNK, 5 * CHUNK));
        assert_eq!(s.insert(L(1)) as usize, 5 * CHUNK);
    }

    /// 清空、整块归还之后,代数接着往下数,刚作废的编号不会马上原样发出来。
    ///
    /// 只保证不与上一次的相同:一块只记一个起点,各格换主人的次数差得多时,更早的可能重复。
    /// 所以它只是多一道防线,认主人靠的是属性表自己的序号。
    #[test]
    fn generations_outlive_returned_chunks() {
        #[derive(Default)]
        struct G(u32, u8, bool);
        impl Slot for G {
            const GENS: bool = true;
            fn link(&self) -> u32 {
                self.0
            }
            fn set_link(&mut self, v: u32) {
                self.0 = v
            }
            fn dead(&self) -> bool {
                !self.2
            }
            fn gen(&self) -> u8 {
                self.1
            }
            fn set_gen(&mut self, g: u8) {
                self.1 = g & GEN
            }
        }
        let mut s = Slab::default();
        // 每个编号最近发过的代数
        let mut seen = std::collections::HashMap::<u32, u8>::new();
        let mut live = Vec::new();
        let mut x = 7u32;
        for round in 0..300 {
            for _ in 0..[1, 1500, 3000][round % 3] {
                let i = s.insert(G(0, 0, true));
                let g = s.get(i).gen();
                assert_ne!(seen.insert(i, g), Some(g), "{i} 的代数 {g} 刚用过");
                live.push(i);
            }
            // 有时全清空,有时只留几个再压实
            let keep = [0, 0, 5, 1][round % 4].min(live.len());
            while live.len() > keep {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                let i = live.swap_remove((x >> 8) as usize % live.len());
                s.remove(i);
            }
            s.compact();
        }
    }

    #[test]
    fn slab_reuses_and_returns_memory() {
        let mut s = Slab::default();
        let ids: Vec<u32> = (0..3000).map(|i| s.insert(L(i))).collect();
        assert_eq!(s.top(), 3000);
        assert_eq!(s.remove(ids[7]), L(7));
        assert_eq!(s.remove(ids[9]), L(9));
        assert_eq!(
            (s.insert(L(1)), s.insert(L(2)), s.insert(L(3))),
            (9, 7, 3000)
        );
        for i in 0..3001 {
            s.remove(i);
        }
        assert_eq!((s.len(), s.bytes(), s.top()), (0, 0, 0));
    }

    #[test]
    fn bits() {
        let mut b = PagedBits::default();
        assert!(b.set(5) && !b.set(5) && b.set(70_000));
        assert!(b.test(70_000) && !b.test(70_001) && !b.test(9_999_999));
        assert_eq!(b.iter().collect::<Vec<_>>(), [5, 70_000]);
        assert!(b.clear(5) && !b.clear(5) && !b.clear(1 << 30));
        assert!(b.pages[0].is_none());
    }
}
