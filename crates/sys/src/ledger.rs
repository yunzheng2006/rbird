//! 一个内核协议"应该在内核里的路由":每条是哪个前缀、用哪份属性、同步到哪一步。
//!
//! 全表时有一百多万条,而且与上游有几路无关,所以只求小。按(地址, 长度)排好序,切成几百条一段,
//! 各段按实际条数分配:v4 每条 8 字节,v6 12 字节,没有哈希表按 2 的幂翻倍留下的空格。
//! 排着序还有两个好处:走到哪了只要记一个前缀,途中增删都不受影响;键由对端决定,也没有碰撞可凑。
//!
//! 长于 /64 的 v6、编号太大放不下的属性很少见,另放一张普通的表。

use rbird_core::{Net, Prefix4, Prefix6};
use std::collections::BTreeMap;

/// 每条带的标志。
pub(crate) type Flags = u32;
/// 扫描途中:这一轮里写过,扫到的可能是写之前的样子,不参加对账。补缺途中:还没轮到补它。
pub(crate) const DIRTY: Flags = 1;
/// 这一轮扫描里见到了。
pub(crate) const SEEN: Flags = 2;
/// 内核里确实是这个样子。
pub(crate) const SYNCED: Flags = 4;

/// 前缀以外的都在这一个数里:高 7 位长度,3 位标志,低 22 位属性编号。
const LEN: u32 = 25;
const FLAG: u32 = 22;
const ATTRS: u32 = (1 << FLAG) - 1;

fn cell(len: u8, attrs: u32, f: Flags) -> u32 {
    (len as u32) << LEN | f << FLAG | attrs
}
fn flags(c: u32) -> Flags {
    c >> FLAG & 7
}
fn with(c: u32, f: Flags) -> u32 {
    c & !(7 << FLAG) | f << FLAG
}

/// 一段满了就对半拆开;少于 `FEW` 条才找相邻的并,并完不超过一半。拆开的要再增减两百条以上才会
/// 并或再拆,挑着地址来回增删也不能让它反复拆合。
const FULL: usize = 512;
const FEW: usize = 64;
/// 每次多要这么多条的地方:空着的平均不到一成。
const GROW: usize = 32;

struct Run<K> {
    keys: Vec<K>,
    cells: Vec<u32>,
}

/// 同一地址族的,`K` 是地址。
struct Runs<K> {
    /// 各段的下界:不大于这一段的任何一条,大于前一段的每一条。
    first: Vec<(K, u8)>,
    runs: Vec<Run<K>>,
    len: usize,
}

/// 第几段、段内第几条。
type At = (usize, usize);

impl<K: Copy + Ord> Runs<K> {
    fn new() -> Self {
        Self {
            first: Vec::new(),
            runs: Vec::new(),
            len: 0,
        }
    }
    /// 有就给位置,没有就给该插在哪。
    fn find(&self, k: K, len: u8) -> Result<At, At> {
        let r = self.first.partition_point(|f| *f <= (k, len));
        let r = r.saturating_sub(1);
        let Some(run) = self.runs.get(r) else {
            return Err((0, 0));
        };
        let mut i = run.keys.partition_point(|x| *x < k);
        // 地址相同、长度不同的最多几十条
        while run.keys.get(i) == Some(&k) {
            let l = (run.cells[i] >> LEN) as u8;
            if l >= len {
                return if l == len { Ok((r, i)) } else { Err((r, i)) };
            }
            i += 1;
        }
        Err((r, i))
    }
    fn cell(&self, (r, i): At) -> u32 {
        self.runs[r].cells[i]
    }
    fn cell_mut(&mut self, (r, i): At) -> &mut u32 {
        &mut self.runs[r].cells[i]
    }
    fn insert(&mut self, (mut r, mut i): At, k: K, c: u32) {
        let key = (k, (c >> LEN) as u8);
        if self.runs.is_empty() {
            self.runs.push(Run {
                keys: Vec::new(),
                cells: Vec::new(),
            });
            self.first.push(key);
        }
        if self.runs[r].keys.len() >= FULL {
            let run = &mut self.runs[r];
            let new = Run {
                keys: run.keys.split_off(FULL / 2),
                cells: run.cells.split_off(FULL / 2),
            };
            run.keys.shrink_to_fit();
            run.cells.shrink_to_fit();
            self.first
                .insert(r + 1, (new.keys[0], (new.cells[0] >> LEN) as u8));
            self.runs.insert(r + 1, new);
            // 正好在分界上的归后一段还是前一段都对得上下界,归前一段
            if i > FULL / 2 {
                (r, i) = (r + 1, i - FULL / 2);
            }
        }
        let run = &mut self.runs[r];
        if run.keys.len() == run.keys.capacity() {
            run.keys.reserve_exact(GROW);
            run.cells.reserve_exact(GROW);
        }
        run.keys.insert(i, k);
        run.cells.insert(i, c);
        if i == 0 && key < self.first[r] {
            self.first[r] = key;
        }
        self.len += 1;
    }
    fn remove(&mut self, (r, i): At) -> u32 {
        let run = &mut self.runs[r];
        run.keys.remove(i);
        let c = run.cells.remove(i);
        self.len -= 1;
        let n = run.keys.len();
        if n >= FEW {
            // 撤掉很多时把地方还回去
            if run.keys.capacity() > n + 4 * GROW {
                run.keys.shrink_to(n + GROW);
                run.cells.shrink_to(n + GROW);
            }
            return c;
        }
        // 先看前一段,再看后一段
        let len = |i: usize| self.runs.get(i).map_or(FULL, |r| r.keys.len());
        let before = r.checked_sub(1).filter(|p| len(*p) + n <= FULL / 2);
        if let Some(a) = before.or((n + len(r + 1) <= FULL / 2).then_some(r)) {
            let b = self.runs.remove(a + 1);
            self.first.remove(a + 1);
            let run = &mut self.runs[a];
            run.keys.reserve_exact(b.keys.len());
            run.cells.reserve_exact(b.cells.len());
            run.keys.extend(b.keys);
            run.cells.extend(b.cells);
        } else if n == 0 {
            self.runs.remove(r);
            self.first.remove(r);
        }
        c
    }
    fn iter(&self) -> impl Iterator<Item = (K, u32)> + '_ {
        self.runs
            .iter()
            .flat_map(|r| r.keys.iter().copied().zip(r.cells.iter().copied()))
    }
    fn each(&mut self, mut f: impl FnMut(&mut u32)) {
        self.runs
            .iter_mut()
            .for_each(|r| r.cells.iter_mut().for_each(&mut f))
    }
    /// 从 `after` 之后接着走,把标了 [`DIRTY`] 的取出来、去掉标记。走完返回真。
    fn take_dirty(
        &mut self,
        after: &mut Option<(K, u8)>,
        q: &mut Quota<'_>,
        net: fn(K, u8) -> Net,
        mine: impl Fn(K) -> bool,
    ) -> bool {
        let (mut r, mut i) = match *after {
            None => (0, 0),
            Some((k, l)) => match self.find(k, l) {
                Ok((r, i)) => (r, i + 1),
                Err(at) => at,
            },
        };
        while let Some(run) = self.runs.get_mut(r) {
            while let (Some(k), Some(c)) = (run.keys.get(i), run.cells.get_mut(i)) {
                if q.look == 0 || q.out.len() >= q.max {
                    return false;
                }
                q.look -= 1;
                let l = (*c >> LEN) as u8;
                if flags(*c) & DIRTY != 0 && mine(*k) {
                    *c = with(*c, flags(*c) & !DIRTY);
                    q.out.push(net(*k, l));
                }
                *after = Some((*k, l));
                i += 1;
            }
            (r, i) = (r + 1, 0);
        }
        true
    }
}

/// 分几遍走完,2 的幂。
///
/// 按地址从小到大往内核里写,正撞上它的路由树反复撑大同一处:全表补一遍慢一半,同机别的程序改
/// 一条路由最长要等一秒半。每遍只取散列落在这一份里的,就稀疏地铺满整个地址空间,近似乱序;
/// 归哪一份由地址定,途中怎么增删都不漏不重。多看的那些条合计几十毫秒。
const ROUNDS: u32 = 32;
fn round(k: u64) -> u32 {
    // 乘一次不够:相邻的地址会隔三四个就落进同一份
    let h = (k ^ k >> 29).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let h = (h ^ h >> 32).wrapping_mul(0xd6e8_feb8_6659_fd93);
    (h >> 40) as u32 & (ROUNDS - 1)
}

/// 一步最多看多少条、取多少条。
struct Quota<'a> {
    look: usize,
    max: usize,
    out: &'a mut Vec<Net>,
}

/// [`Ledger::take_dirty`] 走到哪了。
#[derive(Default)]
pub(crate) struct Cursor {
    v4: Option<(u32, u8)>,
    v6: Option<(u64, u8)>,
    rest: Option<Net>,
    /// 第几遍;走到 `ROUNDS` 就剩 `rest` 了。
    round: u32,
    /// 这一遍的 v4 走完了。
    six: bool,
}

pub(crate) struct Ledger {
    v4: Runs<u32>,
    v6: Runs<u64>,
    rest: BTreeMap<Net, (u32, Flags)>,
}

enum Key {
    V4(u32, u8),
    /// 只有前 64 位。
    V6(u64, u8),
    Rest,
}
fn key(n: &Net) -> Key {
    match n {
        Net::Ip4(p) => Key::V4(p.bits(), p.plen()),
        Net::Ip6(p) if p.plen() <= 64 => Key::V6((p.bits() >> 64) as u64, p.plen()),
        _ => Key::Rest,
    }
}
fn net4(a: u32, l: u8) -> Net {
    Prefix4::masked(a.into(), l).map_or(Net::Ip4(Prefix4::DEFAULT), Net::Ip4)
}
fn net6(a: u64, l: u8) -> Net {
    let a = u128::from(a) << 64;
    Prefix6::masked(a.into(), l).map_or(Net::Ip6(Prefix6::DEFAULT), Net::Ip6)
}

impl Ledger {
    pub fn new() -> Self {
        Self {
            v4: Runs::new(),
            v6: Runs::new(),
            rest: BTreeMap::new(),
        }
    }
    pub fn len(&self) -> usize {
        self.v4.len + self.v6.len + self.rest.len()
    }
    /// (属性编号, 标志)
    pub fn get(&self, n: &Net) -> Option<(u32, Flags)> {
        let c = match key(n) {
            Key::V4(a, l) => self.v4.find(a, l).ok().map(|at| self.v4.cell(at)),
            Key::V6(a, l) => self.v6.find(a, l).ok().map(|at| self.v6.cell(at)),
            Key::Rest => None,
        };
        match c {
            Some(c) => Some((c & ATTRS, flags(c))),
            None if self.rest.is_empty() => None,
            None => self.rest.get(n).copied(),
        }
    }
    /// 换掉标志。没有这一条就什么也不做。
    pub fn mark(&mut self, n: &Net, f: Flags) {
        let c = match key(n) {
            Key::V4(a, l) => self.v4.find(a, l).ok().map(|at| self.v4.cell_mut(at)),
            Key::V6(a, l) => self.v6.find(a, l).ok().map(|at| self.v6.cell_mut(at)),
            Key::Rest => None,
        };
        if let Some(c) = c {
            *c = with(*c, f);
        } else if let Some(e) = self.rest.get_mut(n) {
            e.1 = f;
        }
    }
    /// 放入或换掉,返回原来的属性编号。
    pub fn put(&mut self, n: &Net, attrs: u32, f: Flags) -> Option<u32> {
        fn one<K: Copy + Ord>(t: &mut Runs<K>, k: K, l: u8, c: u32) -> Option<u32> {
            match t.find(k, l) {
                Ok(at) => Some(std::mem::replace(t.cell_mut(at), c) & ATTRS),
                Err(at) => {
                    t.insert(at, k, c);
                    None
                }
            }
        }
        let (old, new) = match key(n) {
            Key::V4(a, l) if attrs <= ATTRS => {
                let c = cell(l, attrs, f);
                (self.out_of_rest(n), one(&mut self.v4, a, l, c))
            }
            Key::V6(a, l) if attrs <= ATTRS => {
                let c = cell(l, attrs, f);
                (self.out_of_rest(n), one(&mut self.v6, a, l, c))
            }
            _ => {
                let old = self.take(n);
                (old, self.rest.insert(*n, (attrs, f)).map(|e| e.0))
            }
        };
        old.or(new)
    }
    /// 编号由大变小的才会在那边;别的前缀多半一条都不在,不去翻。
    fn out_of_rest(&mut self, n: &Net) -> Option<u32> {
        if self.rest.is_empty() {
            return None;
        }
        self.rest.remove(n).map(|e| e.0)
    }
    /// 去掉,返回它的属性编号。
    pub fn take(&mut self, n: &Net) -> Option<u32> {
        let c = match key(n) {
            Key::V4(a, l) => self.v4.find(a, l).ok().map(|at| self.v4.remove(at)),
            Key::V6(a, l) => self.v6.find(a, l).ok().map(|at| self.v6.remove(at)),
            Key::Rest => None,
        };
        match c {
            Some(c) => Some(c & ATTRS),
            None => self.rest.remove(n).map(|e| e.0),
        }
    }
    /// 按地址从小到大,(前缀, 属性编号, 标志)。
    pub fn iter(&self) -> impl Iterator<Item = (Net, u32, Flags)> + '_ {
        let v4 = self.v4.iter().map(|(k, c)| (net4(k, (c >> LEN) as u8), c));
        let v6 = self.v6.iter().map(|(k, c)| (net6(k, (c >> LEN) as u8), c));
        v4.chain(v6)
            .map(|(n, c)| (n, c & ATTRS, flags(c)))
            .chain(self.rest.iter().map(|(n, e)| (*n, e.0, e.1)))
    }
    /// 没带这个标志的有几条。
    pub fn without(&self, f: Flags) -> usize {
        fn one<K: Copy + Ord>(t: &Runs<K>, f: Flags) -> usize {
            let c = t.runs.iter().flat_map(|r| &r.cells);
            c.filter(|c| flags(**c) & f == 0).count()
        }
        let rest = self.rest.values().filter(|e| e.1 & f == 0).count();
        one(&self.v4, f) + one(&self.v6, f) + rest
    }
    /// 逐条换标志。
    pub fn remark(&mut self, mut f: impl FnMut(Flags) -> Flags) {
        let mut one = |c: &mut u32| *c = with(*c, f(flags(*c)));
        self.v4.each(&mut one);
        self.v6.each(&mut one);
        self.rest.values_mut().for_each(|e| e.1 = f(e.1));
    }
    /// 属性编号合条件的,标上 [`DIRTY`]、去掉 [`SYNCED`];返回有几条。
    pub fn stale_attrs(&mut self, want: impl Fn(u32) -> bool) -> usize {
        let mut n = 0;
        let mut one = |c: &mut u32| {
            if want(*c & ATTRS) {
                *c = with(*c, (flags(*c) | DIRTY) & !SYNCED);
                n += 1;
            }
        };
        self.v4.each(&mut one);
        self.v6.each(&mut one);
        for e in self.rest.values_mut().filter(|e| want(e.0)) {
            e.1 = (e.1 | DIRTY) & !SYNCED;
            n += 1;
        }
        n
    }
    /// 接着上次走,把标了 [`DIRTY`] 的取到 `out` 里、去掉标记;`out` 够 `max` 条或看过 `look` 条就停。
    /// 走完了返回真。途中加进来、改过的由放入的人决定带不带标记。
    pub fn take_dirty(
        &mut self,
        at: &mut Cursor,
        look: usize,
        max: usize,
        out: &mut Vec<Net>,
    ) -> bool {
        let mut q = Quota { look, max, out };
        while at.round < ROUNDS {
            let n = at.round;
            if !at.six {
                let mine = |k: u32| round(k as u64) == n;
                if !self.v4.take_dirty(&mut at.v4, &mut q, net4, mine) {
                    return false;
                }
                at.six = true;
            }
            if !self
                .v6
                .take_dirty(&mut at.v6, &mut q, net6, |k| round(k) == n)
            {
                return false;
            }
            (at.v4, at.v6, at.six, at.round) = (None, None, false, n + 1);
        }
        use std::ops::Bound::{Excluded, Unbounded};
        let from = at.rest.map_or(Unbounded, Excluded);
        for (n, e) in self.rest.range_mut((from, Unbounded)) {
            if q.look == 0 || q.out.len() >= q.max {
                return false;
            }
            q.look -= 1;
            if e.1 & DIRTY != 0 {
                e.1 &= !DIRTY;
                q.out.push(*n);
            }
            at.rest = Some(*n);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32) % n
        }
    }
    /// 地址有意挤在一起:同一地址好几种长度,也常落在段的边界上。
    fn net(r: &mut Rng, span: u64) -> Net {
        let a = r.below(span) as u32;
        match r.below(8) {
            0..=4 => Net::Ip4(Prefix4::masked((a << 8).into(), 20 + r.below(13) as u8).unwrap()),
            5 | 6 => net6((a as u64) << 20, 40 + r.below(25) as u8),
            _ => {
                let a = (a as u128) << 60;
                Net::Ip6(Prefix6::masked(a.into(), 60 + r.below(69) as u8).unwrap())
            }
        }
    }
    impl<K: Copy + Ord> Runs<K> {
        fn check(&self) {
            assert_eq!(self.first.len(), self.runs.len());
            assert_eq!(
                self.runs.iter().map(|r| r.keys.len()).sum::<usize>(),
                self.len
            );
            let v: Vec<_> = self.iter().map(|(k, c)| (k, c >> LEN)).collect();
            assert!(v.windows(2).all(|w| w[0] < w[1]));
            for (i, r) in self.runs.iter().enumerate() {
                assert!((1..=FULL).contains(&r.keys.len()) && r.keys.len() == r.cells.len());
                assert!(self.first[i] <= (r.keys[0], (r.cells[0] >> LEN) as u8));
                if i > 0 {
                    let p = &self.runs[i - 1];
                    let last = p.keys.len() - 1;
                    assert!((p.keys[last], (p.cells[last] >> LEN) as u8) < self.first[i]);
                    assert!(p.keys.len() + r.keys.len() > FULL / 4, "段太碎");
                }
            }
        }
        fn bytes(&self) -> usize {
            let one = |r: &Run<K>| r.keys.capacity() * size_of::<K>() + r.cells.capacity() * 4;
            self.runs.iter().map(one).sum::<usize>()
                + self.runs.capacity() * size_of::<Run<K>>()
                + self.first.capacity() * size_of::<(K, u8)>()
        }
    }

    /// 随机增、改、撤、换标志,与普通的有序表对照。
    #[test]
    fn behaves_like_a_plain_map() {
        for seed in 1..=12u64 {
            let mut r = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let (mut t, mut want) = (Ledger::new(), BTreeMap::<Net, (u32, Flags)>::new());
            // 有的种子里混着放不下的编号
            let big = seed % 3 == 0;
            for step in 0..60_000u32 {
                // 一阵多增、一阵多撤,段才会又拆又并
                let grow = step / 10_000 % 2 == 0;
                let n = net(&mut r, 3000);
                match r.below(10) {
                    0..=6 if grow || r.below(5) == 0 => {
                        let mut a = r.below(ATTRS as u64 + 1) as u32;
                        if big && r.below(4) == 0 {
                            a |= 1 << (FLAG + r.below(10) as u32);
                        }
                        let f = r.below(8) as Flags;
                        let old = want.insert(n, (a, f)).map(|e| e.0);
                        assert_eq!(t.put(&n, a, f), old);
                    }
                    0..=7 => assert_eq!(t.take(&n), want.remove(&n).map(|e| e.0)),
                    8 => {
                        let f = r.below(8) as Flags;
                        t.mark(&n, f);
                        if let Some(e) = want.get_mut(&n) {
                            e.1 = f;
                        }
                    }
                    _ => assert_eq!(t.get(&n), want.get(&n).copied()),
                }
                if step % 2000 == 0 {
                    t.v4.check();
                    t.v6.check();
                    assert_eq!(t.len(), want.len());
                    let no = want.values().filter(|e| e.1 & SYNCED == 0).count();
                    assert_eq!(t.without(SYNCED), no);
                    let mut got: Vec<_> = t.iter().map(|(n, a, f)| (n, (a, f))).collect();
                    got.sort_unstable_by_key(|x| x.0);
                    assert!(got.into_iter().eq(want.iter().map(|(n, e)| (*n, *e))));
                }
            }
        }
    }

    /// 走的途中不停增删改:一直带着标记没动过的一条不漏、每条只给一次,后来放进来的不给。
    #[test]
    fn walking_survives_changes() {
        for seed in 1..=8u64 {
            let mut r = Rng(seed * 77 + 1);
            let mut t = Ledger::new();
            for k in 0..20_000 {
                let n = net(&mut r, 4000);
                t.put(&n, if k % 50 == 0 { ATTRS + 1 } else { k }, 0);
            }
            t.remark(|_| DIRTY);
            let mut left: std::collections::BTreeSet<Net> = t.iter().map(|x| x.0).collect();
            let (mut at, mut out) = (Cursor::default(), Vec::new());
            loop {
                let end = t.take_dirty(&mut at, 150, 40, &mut out);
                assert!(out.len() <= 40);
                for n in out.drain(..) {
                    assert!(left.remove(&n), "{n:?} 多给了");
                }
                if end {
                    break;
                }
                for _ in 0..30 {
                    let n = net(&mut r, 4000);
                    match r.below(3) {
                        0 => drop(t.take(&n)),
                        _ => drop(t.put(&n, 7, SYNCED)),
                    }
                    left.remove(&n);
                }
            }
            assert!(left.is_empty(), "漏了 {} 条", left.len());
            assert!(t.iter().all(|x| x.2 & DIRTY == 0));
        }
    }

    /// 给出的次序不能沿着地址走:每一批都要散布在整个范围里,相邻两条也不能挨着。
    #[test]
    fn the_walk_is_scattered() {
        let mut t = Ledger::new();
        let n = 200_000u32;
        for k in 0..n {
            t.put(&net4(0x0100_0000 + (k << 8), 24), 1, 0);
            t.put(&net6(0x2001_0000_0000_0000 + ((k as u64) << 16), 48), 1, 0);
        }
        t.remark(|_| DIRTY);
        let (mut at, mut all) = (Cursor::default(), Vec::new());
        let mut out = Vec::new();
        for _ in 0..1_000_000 {
            let end = t.take_dirty(&mut at, 1000, 200, &mut out);
            all.append(&mut out);
            if end {
                break;
            }
        }
        assert_eq!(all.len(), 2 * n as usize);
        let v4 = |x: &[Net]| -> Vec<u32> {
            let k = x.iter().filter_map(|x| match x {
                Net::Ip4(p) => Some((p.bits() - 0x0100_0000) >> 8),
                _ => None,
            });
            k.collect()
        };
        let all = v4(&all);
        // 走完一遍(三十二分之一)就已经铺满全程
        let first = &all[..n as usize / 25];
        let mut seen = [false; 100];
        first
            .iter()
            .for_each(|k| seen[*k as usize * 100 / n as usize] = true);
        assert!(seen.iter().all(|x| *x));
        let close = all.windows(2).filter(|w| w[0].abs_diff(w[1]) < 4).count();
        assert!(close * 4 < all.len(), "{close}");
    }

    /// 真全表的条数:v4 每条不超过 10 字节、v6 14 字节,不管按什么次序放进来。
    #[test]
    fn full_table_is_small() {
        for order in 0..2 {
            let mut t = Ledger::new();
            let (n4, n6) = (1_085_000u32, 268_000u32);
            let mix = |k: u32, n: u32| {
                if order == 0 {
                    k
                } else {
                    (k as u64 * 611_953 % n as u64) as u32
                }
            };
            for k in 0..n4 {
                t.put(&net4(0x0100_0000 + (mix(k, n4) << 8), 24), k % 300, 0);
            }
            for k in 0..n6 {
                t.put(
                    &net6(0x2001_0000_0000_0000 + ((mix(k, n6) as u64) << 16), 48),
                    k % 300,
                    0,
                );
            }
            assert_eq!(t.len(), (n4 + n6) as usize);
            let (a, b) = (
                t.v4.bytes() as f64 / n4 as f64,
                t.v6.bytes() as f64 / n6 as f64,
            );
            println!("次序 {order}:v4 每条 {a:.1} 字节,v6 {b:.1}");
            assert!(a < 10.0 && b < 14.0, "{a} {b}");
            let from = std::time::Instant::now();
            t.remark(|_| DIRTY);
            println!("  逐条换一遍标志 {:?}", from.elapsed());
            let from = std::time::Instant::now();
            let (mut at, mut out, mut got) = (Cursor::default(), Vec::new(), 0);
            while !t.take_dirty(&mut at, 20_000, 512, &mut out) {
                got += out.len();
                out.clear();
            }
            assert_eq!(got + out.len(), t.len());
            println!("  取一遍 {:?}", from.elapsed());
            // 撤掉九成之后不留着
            for k in 0..n4 {
                if mix(k, n4) % 10 != 0 {
                    t.take(&net4(0x0100_0000 + (mix(k, n4) << 8), 24));
                }
            }
            t.v4.check();
            assert!(t.v4.bytes() < 3_000_000, "{}", t.v4.bytes());
        }
    }
}
