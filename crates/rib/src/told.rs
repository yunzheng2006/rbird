//! 逐条导出(`Any`)时宣告过哪些来源。
//!
//! 每个这样的通道一份、每个前缀都有,所以只记来源编号:一个前缀多半只有一条,占 4 字节。
//! 变没变由分片标在每条路由上([`RouteOut::fresh`](crate::export)),这里不留属性。

use rbird_core::RouteSrc;
use smallvec::SmallVec;
use std::collections::hash_map::Entry;
use std::collections::HashMap;

/// 前缀所在的分片和编号。
type Key = (u16, u32);
pub(crate) type Srcs = SmallVec<[RouteSrc; 2]>;

const PAGE: usize = 1024;
/// 不止一条,去 `many` 里找。全局编号从 1 开始,0 是没有。
const MANY: u32 = u32::MAX;

struct Page {
    one: [u32; PAGE],
    used: u32,
}

#[derive(Default)]
pub(crate) struct ToldSrcs {
    /// 各分片一份,按前缀编号分页;整页空了就还掉。
    pages: Vec<Vec<Option<Box<Page>>>>,
    many: HashMap<Key, SmallVec<[u32; 4]>, ahash::RandomState>,
    /// 编号对应的来源,和正用着它的条数:撤销时要报出完整的来源。
    srcs: HashMap<u32, (RouteSrc, u32), ahash::RandomState>,
}

impl ToldSrcs {
    pub fn is_empty(&self) -> bool {
        self.srcs.is_empty()
    }

    fn cell(&self, k: Key) -> u32 {
        let page = self.pages.get(k.0 as usize);
        match page.and_then(|p| p.get(k.1 as usize / PAGE)) {
            Some(Some(p)) => p.one[k.1 as usize % PAGE],
            _ => 0,
        }
    }

    pub fn get(&self, k: Key) -> Srcs {
        let of = |g: &u32| self.srcs.get(g).map(|s| s.0);
        match self.cell(k) {
            0 => Srcs::new(),
            MANY => self
                .many
                .get(&k)
                .into_iter()
                .flatten()
                .filter_map(of)
                .collect(),
            g => of(&g).into_iter().collect(),
        }
    }

    /// 换成 `new`。`old` 是 [`get`](Self::get) 刚取出来的。
    pub fn replace(&mut self, k: Key, old: &[RouteSrc], new: &[RouteSrc]) {
        if old == new {
            return;
        }
        for s in new {
            self.srcs.entry(s.global).or_insert((*s, 0)).1 += 1;
        }
        for s in old {
            if let Entry::Occupied(mut e) = self.srcs.entry(s.global) {
                e.get_mut().1 -= 1;
                if e.get().1 == 0 {
                    e.remove();
                }
            }
        }
        if self.cell(k) == MANY {
            self.many.remove(&k);
        }
        let v = match new {
            [] => 0,
            // 编号到不了这么大;真到了就走另一张表,不当成记号
            [s] if s.global != MANY && s.global != 0 => s.global,
            _ => {
                self.many.insert(k, new.iter().map(|s| s.global).collect());
                MANY
            }
        };
        self.put(k, v);
    }

    fn put(&mut self, k: Key, v: u32) {
        let (shard, p, i) = (k.0 as usize, k.1 as usize / PAGE, k.1 as usize % PAGE);
        if self.pages.len() <= shard {
            self.pages.resize_with(shard + 1, Vec::new);
        }
        let pages = &mut self.pages[shard];
        if pages.len() <= p {
            if v == 0 {
                return;
            }
            pages.resize_with(p + 1, || None);
        }
        let page = pages[p].get_or_insert_with(|| {
            Box::new(Page {
                one: [0; PAGE],
                used: 0,
            })
        });
        let was = std::mem::replace(&mut page.one[i], v);
        page.used += (v != 0) as u32;
        page.used -= (was != 0) as u32;
        if page.used == 0 {
            pages[p] = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbird_core::ProtoId;

    /// 随机换来换去,与普通的表一致;全撤掉以后什么也不剩。
    #[test]
    fn agrees_with_a_plain_map() {
        let mut x = 11u64;
        let mut below = |n: u32| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as u32 % n
        };
        let src = |g: u32| RouteSrc {
            proto: ProtoId(g % 3),
            private: g.wrapping_mul(7),
            global: g,
        };
        let mut t = ToldSrcs::default();
        let mut all: HashMap<Key, Srcs> = HashMap::new();
        for step in 0..60_000 {
            let k = (below(3) as u16, below(3000));
            let old = t.get(k);
            assert_eq!(old, all.get(&k).cloned().unwrap_or_default());
            let mut new = Srcs::new();
            let most = if step > 40_000 { 1 } else { 5 };
            for _ in 0..below(most) {
                let mut s = src(1 + below(9));
                if below(50) == 0 {
                    s = src(MANY); // 和记号同值也不能混
                }
                if !new.contains(&s) {
                    new.push(s);
                }
            }
            for (a, b) in new.iter().zip(&t.get(k)) {
                assert!(a != b || (a.proto, a.private) == (b.proto, b.private));
            }
            t.replace(k, &old, &new);
            if new.is_empty() {
                all.remove(&k);
            } else {
                all.insert(k, new);
            }
        }
        let left: Vec<Key> = all.keys().copied().collect();
        for k in left {
            let old = t.get(k);
            t.replace(k, &old, &[]);
        }
        assert!(t.is_empty() && t.many.is_empty());
        assert!(t.pages.iter().flatten().all(Option::is_none));
    }
}
