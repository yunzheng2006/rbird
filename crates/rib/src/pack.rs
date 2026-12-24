//! 属性的紧凑存放:字节块的分级内存,和各属性共享的团体列表。
//!
//! 都归单个分片线程,没有锁也没有原子操作。这里的编号全部带代数或能核对,指向已经释放的
//! 内容时给出 `None`,不会拿到别人的数据。

use crate::index::Index;
use crate::slab::{Slab, Slot, GEN};

/// 编号的低 26 位是格子,往上 5 位是那一格的代数:旧编号碰上换过主人的格子能查出来。最高位留给
/// 还没压的(见 `warm`)。
pub(crate) const INDEX_BITS: u32 = 26;
const INDEX: u32 = (1 << INDEX_BITS) - 1;

/// 拼出编号。格子数超出范围返回 `None`,由调用者当作放不下处理。
pub(crate) fn handle(i: u32, gen: u8) -> Option<u32> {
    // 全 1 留给 NONE
    (i < INDEX).then_some(((gen & GEN) as u32) << INDEX_BITS | i)
}
pub(crate) fn index(h: u32) -> u32 {
    h & INDEX
}
pub(crate) fn gen_of(h: u32) -> u8 {
    (h >> INDEX_BITS) as u8 & GEN
}

/// 引用数加一。到顶之后不再变动,那一份就永远留着:宁可漏掉一份内存,不能回绕成提前释放。
pub(crate) fn up(refs: &mut u32) {
    *refs = refs.saturating_add(1);
}
/// 引用数减一。返回真:没人用了。
pub(crate) fn down(refs: &mut u32) -> bool {
    if *refs == u32::MAX || *refs == 0 {
        return false;
    }
    *refs -= 1;
    *refs == 0
}

// ---- 分级内存 ----

/// 一块内容的位置:高 6 位是级别,低 26 位是级内的格子。
pub(crate) type Place = u32;
const BIG: u32 = 63;

/// 第 `c` 级每格几个 4 字节。
const fn width(c: usize) -> usize {
    match c {
        0..32 => c + 1,
        32..40 => 32 + (c - 31) * 4,
        40..48 => 64 + (c - 39) * 8,
        48..56 => 128 + (c - 47) * 16,
        _ => 256 + (c - 55) * 32,
    }
}
const CLASSES: usize = 63;
fn class(n: usize) -> Option<usize> {
    (n <= width(CLASSES - 1)).then(|| match n {
        0..=32 => n.max(1) - 1,
        33..=64 => 31 + (n - 32).div_ceil(4),
        65..=128 => 39 + (n - 64).div_ceil(8),
        129..=256 => 47 + (n - 128).div_ceil(16),
        _ => 55 + (n - 256).div_ceil(32),
    })
}
/// 每块多少格(以 2 为底):大的少放些,免得一块太大。
fn shift(c: usize) -> u32 {
    if width(c) <= 64 {
        8
    } else {
        5
    }
}

struct Chunk {
    data: Box<[u32]>,
    used: [u64; 4],
    live: u32,
    /// 正在往外搬,不再往里放。
    leaving: bool,
}

#[derive(Default)]
struct Class {
    chunks: Vec<Option<Chunk>>,
    /// 可能还有空格的块;取用时再核对。
    open: Vec<u32>,
    holes: Vec<u32>,
    live: u32,
}

pub(crate) struct Arena {
    classes: Box<[Class]>,
    /// 超出分级的,单独存。
    big: Vec<Option<Box<[u8]>>>,
    big_free: Vec<u32>,
    /// 占着的字节数。
    pub bytes: usize,
    leaving: u32,
}

impl Default for Arena {
    fn default() -> Self {
        Self {
            classes: (0..CLASSES).map(|_| Class::default()).collect(),
            big: Vec::new(),
            big_free: Vec::new(),
            bytes: 0,
            leaving: 0,
        }
    }
}

impl Arena {
    /// 编号用尽时返回 `None`。
    pub fn put(&mut self, w: &[u8]) -> Option<Place> {
        let Some(c) = class(w.len().div_ceil(4)) else {
            let i = match self.big_free.pop() {
                Some(i) => i,
                None => {
                    self.big.push(None);
                    self.big.len() as u32 - 1
                }
            };
            if i >= INDEX {
                return None;
            }
            self.bytes += w.len();
            self.big[i as usize] = Some(w.into());
            return Some(BIG << INDEX_BITS | i);
        };
        let (sh, wide) = (shift(c), width(c) * 4);
        let k = &mut self.classes[c];
        let at = loop {
            match k.open.last() {
                Some(&i) => {
                    let ok =
                        matches!(&k.chunks[i as usize], Some(x) if !x.leaving && x.live < 1 << sh);
                    if ok {
                        break i;
                    }
                    k.open.pop();
                }
                None => {
                    let x = Chunk {
                        data: vec![0; (wide / 4) << sh].into(),
                        used: [0; 4],
                        live: 0,
                        leaving: false,
                    };
                    let i = match k.holes.pop() {
                        Some(i) => i,
                        None => {
                            if k.chunks.len() as u32 >= INDEX >> sh {
                                return None;
                            }
                            k.chunks.push(None);
                            k.chunks.len() as u32 - 1
                        }
                    };
                    self.bytes += wide << sh;
                    k.chunks[i as usize] = Some(x);
                    k.open.push(i);
                    break i;
                }
            }
        };
        let x = k.chunks[at as usize].as_mut()?;
        let (g, free) = x.used.iter().enumerate().find(|(_, u)| **u != u64::MAX)?;
        let slot = g as u32 * 64 + free.trailing_ones();
        x.used[g] |= 1 << (slot & 63);
        x.live += 1;
        k.live += 1;
        let from = slot as usize * wide;
        bytemuck::cast_slice_mut(&mut x.data)[from..from + w.len()].copy_from_slice(w);
        Some((c as u32) << INDEX_BITS | at << sh | slot)
    }

    /// 取前 `len` 个字节。位置不对、那一格没人用,都返回 `None`。
    pub fn get(&self, p: Place, len: usize) -> Option<&[u8]> {
        let (c, i) = (p >> INDEX_BITS, index(p));
        if c == BIG {
            return self.big.get(i as usize)?.as_deref()?.get(..len);
        }
        let (sh, wide) = (shift(c as usize), width(c as usize) * 4);
        let x = self.classes[c as usize]
            .chunks
            .get((i >> sh) as usize)?
            .as_ref()?;
        let slot = i & ((1 << sh) - 1);
        if x.used[slot as usize / 64] >> (slot & 63) & 1 == 0 || len > wide {
            return None;
        }
        let from = slot as usize * wide;
        bytemuck::cast_slice(&x.data).get(from..from + len)
    }

    pub fn free(&mut self, p: Place) {
        let (c, i) = (p >> INDEX_BITS, index(p));
        if c == BIG {
            if let Some(b) = self.big.get_mut(i as usize).and_then(Option::take) {
                self.bytes -= b.len();
                self.big_free.push(i);
            }
            return;
        }
        let sh = shift(c as usize);
        let k = &mut self.classes[c as usize];
        let (at, slot) = (i >> sh, i & ((1 << sh) - 1));
        let Some(Some(x)) = k.chunks.get_mut(at as usize) else {
            return;
        };
        let bit = 1 << (slot & 63);
        if x.used[slot as usize / 64] & bit == 0 {
            return;
        }
        x.used[slot as usize / 64] &= !bit;
        let full = x.live == 1 << sh;
        x.live -= 1;
        k.live -= 1;
        if x.live == 0 {
            // 整块空了就还给分配器
            self.leaving -= x.leaving as u32;
            k.chunks[at as usize] = None;
            k.holes.push(at);
            self.bytes -= (width(c as usize) * 4) << sh;
        } else if full && !x.leaving {
            k.open.push(at);
        }
    }

    /// 挑出值得搬空的块:一级里空了一半以上时,把不到半满的都标上。返回有没有。
    pub fn plan(&mut self) -> bool {
        for (c, k) in self.classes.iter_mut().enumerate() {
            let sh = shift(c);
            let n = k.chunks.iter().flatten().count() as u32;
            if n < 2 || k.live >= n << sh >> 1 {
                continue;
            }
            for x in k.chunks.iter_mut().flatten() {
                if !x.leaving && x.live <= 1 << sh >> 1 {
                    x.leaving = true;
                    self.leaving += 1;
                }
            }
        }
        self.leaving > 0
    }
    /// 内容所在的块要搬空就挪走,返回新位置。
    pub fn relocate(&mut self, p: Place, len: usize) -> Option<Place> {
        let (c, i) = (p >> INDEX_BITS, index(p));
        if c == BIG || self.leaving == 0 {
            return None;
        }
        let k = &self.classes[c as usize];
        let x = k.chunks.get((i >> shift(c as usize)) as usize)?.as_ref()?;
        if !x.leaving {
            return None;
        }
        let w: smallvec::SmallVec<[u8; 256]> = self.get(p, len)?.into();
        let q = self.put(&w)?;
        self.free(p);
        Some(q)
    }
    /// 搬完一轮:没搬空的(编号用尽之类)恢复正常使用。
    pub fn settle(&mut self) {
        for k in self.classes.iter_mut() {
            for (i, x) in k.chunks.iter_mut().enumerate() {
                if let Some(x) = x.as_mut().filter(|x| x.leaving) {
                    x.leaving = false;
                    k.open.push(i as u32);
                }
            }
        }
        self.leaving = 0;
    }

    #[cfg(test)]
    pub fn poke(&mut self, p: Place) {
        let (c, i) = ((p >> INDEX_BITS) as usize, index(p));
        let sh = shift(c);
        let slot = (i & ((1 << sh) - 1)) as usize;
        let x = self.classes[c].chunks[(i >> sh) as usize].as_mut().unwrap();
        bytemuck::cast_slice_mut::<u32, u8>(&mut x.data)[slot * width(c) * 4 + 2] ^= 0x10;
        // 第一项的内容(前面是种类和长度)
    }
}

// ---- 共享的团体列表 ----

/// 一份列表(连同它的头:编号、标志位都算内容,所以还原出来一字不差)。
#[derive(Default)]
pub(crate) struct Part {
    place: Place,
    hash: u32,
    refs: u32,
    /// 几个字。
    len: u16,
    gen: u8,
}
impl Slot for Part {
    const GENS: bool = true;
    fn link(&self) -> u32 {
        self.hash
    }
    fn set_link(&mut self, v: u32) {
        self.hash = v
    }
    fn dead(&self) -> bool {
        self.len == 0
    }
    fn gen(&self) -> u8 {
        self.gen
    }
    fn set_gen(&mut self, g: u8) {
        self.gen = g & GEN
    }
}

/// 32 位哈希展开成哈希表要的 64 位。
pub(crate) fn spread(h: u32) -> u64 {
    (h as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

#[derive(Default)]
pub(crate) struct Parts {
    idx: Index,
    ents: Slab<Part>,
    pub mem: Arena,
}

impl Parts {
    /// 找到或放入,引用数加一。
    pub fn intern(&mut self, w: &[u32], hash: u32) -> Option<u32> {
        let len = u16::try_from(w.len()).ok().filter(|n| *n > 0)?;
        let found = self.idx.find(spread(hash), |&i| {
            let e = self.ents.get(i);
            e.hash == hash && e.len == len && self.words(e) == Some(w)
        });
        if let Some(i) = found {
            let e = self.ents.get_mut(i);
            up(&mut e.refs);
            return handle(i, e.gen);
        }
        let place = self.mem.put(bytemuck::cast_slice(w))?;
        let i = self.ents.insert(Part {
            place,
            hash,
            refs: 1,
            len,
            gen: 0,
        });
        let Some(h) = handle(i, self.ents.get(i).gen) else {
            self.ents.remove(i);
            self.mem.free(place);
            return None;
        };
        let ents = &self.ents;
        self.idx
            .insert(spread(hash), i, |j| spread(ents.get(j).hash));
        Some(h)
    }
    fn ent(&self, h: u32) -> Option<&Part> {
        let i = index(h);
        self.ents
            .present(i)
            .then(|| self.ents.get(i))
            .filter(|e| !e.dead() && e.gen == gen_of(h))
    }
    pub fn get(&self, h: u32) -> Option<&[u32]> {
        self.words(self.ent(h)?)
    }
    /// 每格都从 4 字节边界开始,块也按 4 字节对齐地申请,转换不会失败。
    fn words(&self, e: &Part) -> Option<&[u32]> {
        bytemuck::try_cast_slice(self.mem.get(e.place, e.len as usize * 4)?).ok()
    }
    pub fn release(&mut self, h: u32) {
        if self.ent(h).is_none() {
            return;
        }
        let i = index(h);
        if !down(&mut self.ents.get_mut(i).refs) {
            return;
        }
        let e = self.ents.remove(i);
        let ents = &self.ents;
        self.idx
            .remove(spread(e.hash), i, |j| spread(ents.get(j).hash));
        self.mem.free(e.place);
    }
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.ents.len()
    }
    pub fn bytes(&self) -> usize {
        self.idx.bytes() + self.ents.bytes() + self.mem.bytes
    }
    pub fn compact(&mut self) {
        self.ents.compact();
    }
    /// 从第 `at` 格起搬 `n` 格。返回下次从哪开始,走完了返回 `None`。
    pub fn relocate(&mut self, at: u32, n: u32) -> Option<u32> {
        let end = (at + n).min(self.ents.top());
        for i in at..end {
            if !self.ents.present(i) || self.ents.get(i).dead() {
                continue;
            }
            let (p, l) = (self.ents.get(i).place, self.ents.get(i).len);
            if let Some(q) = self.mem.relocate(p, l as usize * 4) {
                self.ents.get_mut(i).place = q;
            }
        }
        (end < self.ents.top()).then_some(end)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn classes_are_consistent() {
        for n in 1..=width(CLASSES - 1) {
            let c = class(n).unwrap();
            assert!(width(c) >= n && (c == 0 || width(c - 1) < n), "{n}");
        }
        assert_eq!(class(width(CLASSES - 1) + 1), None);
    }

    /// 随机放、取、删,中途反复挑块分步搬:内容始终不变,删光后一字节不留。
    #[test]
    fn arena_keeps_content_while_moving() {
        let mut a = Arena::default();
        let mut live: Vec<(Place, Vec<u8>)> = Vec::new();
        let mut x = 7u64;
        let mut rnd = |n: u64| {
            x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            (x >> 33) % n
        };
        let mut at = None;
        for step in 0..200_000u32 {
            // 先涨后落,来回几遍
            let grow = step / 25_000 % 2 == 0;
            if rnd(10) < if grow { 7 } else { 3 } || live.is_empty() {
                let n = if rnd(200) == 0 { 3000 } else { 1 + rnd(300) };
                let v: Vec<u8> = (0..n).map(|k| (step ^ k as u32) as u8).collect();
                live.push((a.put(&v).unwrap(), v));
            } else {
                let (p, _) = live.swap_remove(rnd(live.len() as u64) as usize);
                a.free(p);
                a.free(p); // 重复释放无害
                assert!(live.iter().all(|l| l.0 != p));
            }
            match at {
                None if step % 5000 == 0 && a.plan() => at = Some(0),
                Some(i) if i < live.len() => {
                    let (p, v) = &mut live[i];
                    if let Some(q) = a.relocate(*p, v.len()) {
                        *p = q;
                    }
                    at = Some(i + 1);
                }
                Some(_) => {
                    a.settle();
                    at = None;
                }
                None => {}
            }
            if step % 9973 == 0 {
                for (p, v) in &live {
                    assert_eq!(a.get(*p, v.len()), Some(&v[..]));
                }
            }
        }
        for (p, _) in live.drain(..) {
            a.free(p);
        }
        assert_eq!(a.bytes, 0);
    }

    #[test]
    fn stale_handles_are_noticed() {
        let mut p = Parts::default();
        let keep = p.intern(&[9, 9], 1).unwrap();
        let old = p.intern(&[1, 2, 3], 5).unwrap();
        assert_eq!(p.intern(&[1, 2, 3], 5), Some(old));
        p.release(old);
        assert_eq!(p.get(old), Some(&[1, 2, 3][..]));
        p.release(old);
        assert_eq!(p.get(old), None);
        let new = p.intern(&[4, 5, 6], 6).unwrap();
        assert_eq!(index(new), index(old), "同一格");
        assert_eq!((p.get(old), p.get(new)), (None, Some(&[4, 5, 6][..])));
        p.release(old); // 旧编号的释放碰不到新主人
        assert_eq!(p.get(new), Some(&[4, 5, 6][..]));
        assert_eq!(p.get(keep), Some(&[9, 9][..]));
    }

    #[test]
    fn saturated_counts_never_free() {
        let mut r = u32::MAX - 1;
        up(&mut r);
        up(&mut r);
        assert_eq!(r, u32::MAX);
        assert!(!down(&mut r));
        assert_eq!(r, u32::MAX);
    }
}
