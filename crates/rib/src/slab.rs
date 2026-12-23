//! 分块数组。编号稳定,长大时不搬动已有数据(整块 `Vec` 翻倍会让常驻内存冲高一倍)。

pub(crate) const NONE: u32 = u32::MAX;
const SHIFT: u32 = 10;
const CHUNK: usize = 1 << SHIFT;

/// 空闲项借自己的一个字段串成空闲链。
pub(crate) trait Slot: Default {
    fn link(&self) -> u32;
    fn set_link(&mut self, v: u32);
}

#[derive(Debug)]
pub(crate) struct Slab<T> {
    chunks: Vec<Box<[T]>>,
    free: u32,
    /// 用过的最大编号 + 1。
    top: u32,
    len: u32,
}

impl<T: Slot> Default for Slab<T> {
    fn default() -> Self {
        Self {
            chunks: Vec::new(),
            free: NONE,
            top: 0,
            len: 0,
        }
    }
}

impl<T: Slot> Slab<T> {
    #[inline]
    pub fn get(&self, i: u32) -> &T {
        &self.chunks[(i >> SHIFT) as usize][i as usize & (CHUNK - 1)]
    }
    #[inline]
    pub fn get_mut(&mut self, i: u32) -> &mut T {
        &mut self.chunks[(i >> SHIFT) as usize][i as usize & (CHUNK - 1)]
    }
    pub fn insert(&mut self, v: T) -> u32 {
        self.len += 1;
        if self.free != NONE {
            let i = self.free;
            self.free = self.get(i).link();
            *self.get_mut(i) = v;
            return i;
        }
        let i = self.top;
        if (i >> SHIFT) as usize == self.chunks.len() {
            self.chunks.push((0..CHUNK).map(|_| T::default()).collect());
        }
        self.top += 1;
        *self.get_mut(i) = v;
        i
    }
    pub fn remove(&mut self, i: u32) -> T {
        let mut dead = T::default();
        dead.set_link(self.free);
        let v = std::mem::replace(self.get_mut(i), dead);
        self.free = i;
        self.len -= 1;
        if self.len == 0 {
            // 全空就整个归还
            *self = Self::default();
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
        self.chunks.len() * CHUNK * std::mem::size_of::<T>()
    }
}

/// 分页位图:全 0 的页不占内存。
#[derive(Debug, Default)]
pub(crate) struct PagedBits {
    pages: Vec<Option<Box<Page>>>,
}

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
        let pg = self.pages[p].get_or_insert_with(|| {
            Box::new(Page {
                bits: [0; 64],
                ones: 0,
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
            self.pages[p] = None;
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

    #[derive(Default, Debug, PartialEq)]
    struct V(u32);
    impl Slot for V {
        fn link(&self) -> u32 {
            self.0
        }
        fn set_link(&mut self, v: u32) {
            self.0 = v
        }
    }

    #[test]
    fn slab_reuses_and_returns_memory() {
        let mut s = Slab::default();
        let ids: Vec<u32> = (0..3000).map(|i| s.insert(V(i))).collect();
        assert_eq!(s.top(), 3000);
        assert_eq!(s.remove(ids[7]), V(7));
        assert_eq!(s.remove(ids[9]), V(9));
        assert_eq!(
            (s.insert(V(1)), s.insert(V(2)), s.insert(V(3))),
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
