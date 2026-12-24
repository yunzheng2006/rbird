//! 分片内的两张去重表:属性、路由来源。

use crate::hash::Seeds;
use crate::host::{Host, HostState};
use crate::index::Index;
use crate::pack::{self, Arena, Parts, Place};
use crate::slab::{Slab, Slot, GEN, NONE};
use crate::sync::{lock, read, write, Mutex};
use hashbrown::HashTable;
use rbird_core::*;
use smallvec::SmallVec;
use std::cell::RefCell;
use std::collections::HashSet;
use std::hash::{BuildHasher, Hash, Hasher};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::*};
use std::sync::{Arc, RwLock, RwLockReadGuard};

/// 一份属性(36 字节 + 哈希表里约 7 字节 + 内容块)。
///
/// 递归路由存的是**没填解析结果**的那份(`dest` 为 `None`、`igp_metric` 为 0),
/// 解析结果按下一跳共用。IGP 变化时属性表不用动。
///
/// 三部分拼起来才是完整的属性:公共部分 [`Frame`](来源、下一跳这类一个对端只有几种的),
/// 共享的团体列表 [`Parts`],其余各项紧凑地编在内容块里(格式见 `enc`)。
/// 还原出来与原来逐字节相同。
#[derive(Default)]
pub(crate) struct AttrEnt {
    frame: u32,
    hash: u32,
    /// 拿着读锁就能加减;减到 0 的那个再拿写锁来收,收之前重新看一眼。
    refs: AtomicU32,
    /// 所用下一跳的编号;不是递归路由为 `NONE`。
    host: u32,
    /// 记在哪个通道账上。
    owner: u32,
    /// 选路用:高 16 位是优先级,其余见 [`RouteOps::rank`]。拆成两半,免得为对齐多占 4 字节。
    rank: [u32; 2],
    place: Place,
    /// 第几个放进这一段的。编号会给别人再用,代数只有 5 位,同样的哈希和下一跳也可能再来一次;
    /// 各分片靠它认出手边记着的还是不是这一份。
    serial: u32,
    /// 内容块的字节数。
    len: u16,
    gen: u8,
    /// [`LIVE`] 等。
    bits: u8,
}
/// 这一格有人用。
const LIVE: u8 = 1;
/// 目的不可达(不是递归路由时才看它)。
const LOST: u8 = 2;
/// 选路要先整组看一遍([`RouteOps::needs_recalculate`])。
const GROUP: u8 = 4;
impl Slot for AttrEnt {
    const GENS: bool = true;
    fn link(&self) -> u32 {
        self.hash
    }
    fn set_link(&mut self, v: u32) {
        self.hash = v
    }
    fn dead(&self) -> bool {
        self.bits & LIVE == 0
    }
    fn gen(&self) -> u8 {
        self.gen
    }
    fn set_gen(&mut self, g: u8) {
        #[cfg(test)]
        let g = if NO_GENS.get() { 0 } else { g };
        self.gen = g & GEN
    }
}
#[cfg(test)]
thread_local! {
    /// 代数不动:刚作废的编号立刻原样发出来,只能靠序号认。
    static NO_GENS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
impl AttrEnt {
    fn rank(&self) -> u64 {
        (self.rank[0] as u64) << 32 | self.rank[1] as u64
    }
    fn known(&self) -> Known {
        Known {
            serial: self.serial,
            hash: self.hash,
            host: self.host,
            pick: self.pick(),
        }
    }
    fn pick(&self) -> Picked {
        Picked {
            rank: self.rank(),
            lost: self.bits & LOST != 0,
            group: self.bits & GROUP != 0,
        }
    }
    /// 大约占多少内存,不含共享的列表。
    fn cost(&self) -> usize {
        std::mem::size_of::<Self>() + 7 + self.len as usize
    }
}

/// 公共部分:扩展属性以外的全部字段,加上 [`FEW`] 里那几项。
#[derive(Default)]
struct Frame {
    attrs: Option<Arc<RouteAttrs>>,
    hash: u32,
    refs: u32,
    gen: u8,
}
impl Slot for Frame {
    const GENS: bool = true;
    fn link(&self) -> u32 {
        self.hash
    }
    fn set_link(&mut self, v: u32) {
        self.hash = v
    }
    fn dead(&self) -> bool {
        self.attrs.is_none()
    }
    fn gen(&self) -> u8 {
        self.gen
    }
    fn set_gen(&mut self, g: u8) {
        self.gen = g & GEN
    }
}

/// 一个对端发来的路由里只有几种取值的属性:起源、下一跳、本地优先级、原子聚合。
fn few(head: u32) -> bool {
    [
        AttrCode::BGP_ORIGIN,
        AttrCode::BGP_NEXT_HOP,
        AttrCode::BGP_LOCAL_PREF,
        AttrCode::BGP_ATOMIC_AGGR,
    ]
    .iter()
    .any(|c| c.0 as u32 == head >> 16)
}

#[derive(Default)]
struct Frames {
    idx: Index,
    ents: Slab<Frame>,
    bytes: usize,
    /// 上次用的编号:一批更新的公共部分多半相同,省得每次算哈希。释放后靠代数认出来。
    last: Option<u32>,
}
impl Frames {
    fn cost(a: &RouteAttrs) -> usize {
        std::mem::size_of::<RouteAttrs>() + 32 + a.ext.heap_bytes() + 16
    }
    fn intern(&mut self, a: &RouteAttrs, hasher: &ahash::RandomState) -> Option<u32> {
        let items = || a.ext.items().map(|x| x.1).filter(|x| few(x[0]));
        let same = |f: &RouteAttrs| f.same_but_ext(a) && f.ext.items().map(|x| x.1).eq(items());
        if let Some(h) = self.last.filter(|h| self.get(*h).is_some_and(|f| same(f))) {
            pack::up(&mut self.ents.get_mut(pack::index(h)).refs);
            return Some(h);
        }
        let mut h = hasher.build_hasher();
        a.hash_but_ext(&mut h);
        items().for_each(|x| x.hash(&mut h));
        let hash = h.finish() as u32;
        let found = self.idx.find(pack::spread(hash), |&i| {
            let e = self.ents.get(i);
            e.hash == hash && e.attrs.as_ref().is_some_and(|f| same(f))
        });
        if let Some(i) = found {
            let e = self.ents.get_mut(i);
            pack::up(&mut e.refs);
            self.last = pack::handle(i, e.gen);
            return self.last;
        }
        let mut w: SmallVec<[u32; 32]> = SmallVec::new();
        items().for_each(|x| w.extend_from_slice(x));
        let f = RouteAttrs {
            ext: ExtAttrs::from_items(&w)?,
            ..a.clone()
        };
        let cost = Self::cost(&f);
        let i = self.ents.insert(Frame {
            attrs: Some(Arc::new(f)),
            hash,
            refs: 1,
            gen: 0,
        });
        let Some(h) = pack::handle(i, self.ents.get(i).gen) else {
            self.ents.remove(i);
            return None;
        };
        self.bytes += cost;
        let ents = &self.ents;
        self.idx
            .insert(pack::spread(hash), i, |j| pack::spread(ents.get(j).hash));
        self.last = Some(h);
        Some(h)
    }
    fn get(&self, h: u32) -> Option<&Arc<RouteAttrs>> {
        let i = pack::index(h);
        let e = self.ents.present(i).then(|| self.ents.get(i))?;
        e.attrs.as_ref().filter(|_| e.gen == pack::gen_of(h))
    }
    fn release(&mut self, h: u32) {
        if self.get(h).is_none() {
            return;
        }
        let i = pack::index(h);
        if !pack::down(&mut self.ents.get_mut(i).refs) {
            return;
        }
        let e = self.ents.remove(i);
        let ents = &self.ents;
        self.idx
            .remove(pack::spread(e.hash), i, |j| pack::spread(ents.get(j).hash));
        self.bytes -= e.attrs.as_deref().map_or(0, Self::cost);
    }
}

/// 引用数过了这么多就不再变动,那一份永远留着:宁可漏掉一份内存,不能回绕成提前释放。
const PINNED: u32 = 1 << 31;
fn up(refs: &AtomicU32, n: u32) {
    if refs.load(Relaxed) < PINNED {
        refs.fetch_add(n, Relaxed);
    }
}
/// 返回真:减到 0 了。
fn down(refs: &AtomicU32, n: u32) -> bool {
    let v = refs.load(Relaxed);
    v < PINNED && v >= n && refs.fetch_sub(n, Release) == n
}

/// 解开的一份。
pub(crate) type Open = Arc<RouteAttrs>;

/// 全进程共用的解开结果:有固定上限,各分片、各通道拿到的是同一份 `Arc`。
///
/// 省的不只是重复解开:会话和过滤器靠"是不是同一个 `Arc`"认出相邻路由属性相同,各解各的就
/// 认不出来了。只是缓存,随时可以清空。
///
/// 按编号存。拿着编号来取、来放的都占着引用,而最后一个引用放掉时先从这里抹掉,编号才会给
/// 别人,所以取到的内容一定对,不用再核对。
pub(crate) struct Shared {
    slots: Box<[Mutex<Option<Held>>]>,
    /// 内存紧张:不再往里放。
    tight: AtomicBool,
}
struct Held {
    h: u32,
    base: Option<Arc<RouteAttrs>>,
    /// 填好下一跳解析结果的。按"是不是同一份结果"认:下一跳的编号会回收再用,光比编号和版本
    /// 会拿错。
    full: Option<(Arc<HostState>, Arc<RouteAttrs>)>,
}
/// 约 8 千份,一份几百字节,合计几百万字节。
const SHARED: usize = 8192;

impl Default for Shared {
    fn default() -> Self {
        Self {
            slots: (0..SHARED).map(|_| Mutex::new(None)).collect(),
            tight: AtomicBool::new(false),
        }
    }
}
impl Shared {
    fn slot(&self, h: u32) -> &Mutex<Option<Held>> {
        &self.slots[pack::index(h) as usize % SHARED]
    }
    fn with<R>(&self, h: u32, f: impl FnOnce(&Held) -> R) -> Option<R> {
        lock(self.slot(h)).as_ref().filter(|x| x.h == h).map(f)
    }
    fn put(&self, h: u32, hop: Option<&Arc<HostState>>, attrs: &Arc<RouteAttrs>) {
        if self.tight.load(Relaxed) {
            return;
        }
        let mut g = lock(self.slot(h));
        let old = match &mut *g {
            Some(x) if x.h == h => None,
            x => x.replace(Held {
                h,
                base: None,
                full: None,
            }),
        };
        let mut old2 = None;
        if let Some(x) = &mut *g {
            match hop {
                Some(hop) => old2 = x.full.replace((hop.clone(), attrs.clone())),
                None => x.base = Some(attrs.clone()),
            }
        }
        drop(g);
        drop((old, old2)); // 可能要释放一大块,别占着锁
    }
    fn forget(&self, h: u32) {
        let mut g = lock(self.slot(h));
        let old = g.take_if(|x| x.h == h);
        drop(g);
        drop(old);
    }
    /// 内存紧张时清空并停用,缓过来再启用。
    pub fn tighten(&self, on: bool) {
        if self.tight.swap(on, Relaxed) != on && on {
            for s in &self.slots {
                let old = lock(s).take();
                drop(old);
            }
        }
    }
}

/// 内容块里放标签的那一项:编号和标志位都是全 1,真的属性用不到。
const LABELS: u32 = u32::MAX;

/// 每条路由各不相同的标签(递归路由自带的,或唯一那个下一跳的)和去掉它之后的样子。
///
/// 标签留在公共部分里的话,每条路由都要单独存一份公共部分,三百多字节。没有标签时什么也不做。
fn split_labels(a: &RouteAttrs) -> Option<(SmallVec<[u32; 8]>, RouteAttrs)> {
    let one = match (&a.recursive, a.dest.next_hops()) {
        (Some(r), _) => &r.labels,
        (None, [h]) => &h.labels,
        _ => return None,
    };
    if one.is_empty() {
        return None;
    }
    let words = [LABELS, one.len() as u32 * 4].into_iter();
    let item = words.chain(one.iter().map(|l| l.0)).collect();
    Some((item, with_labels(a, &[])))
}
/// 换上这些标签,位置与 [`split_labels`] 取的相同。
fn with_labels(a: &RouteAttrs, l: &[u32]) -> RouteAttrs {
    let labels = l.iter().map(|x| Label(*x)).collect();
    let mut a = a.clone();
    if let Some(r) = &mut a.recursive {
        Arc::make_mut(r).labels = labels;
    } else if let Dest::Unicast(v) = &mut a.dest {
        if let [h] = v.as_mut_slice() {
            h.labels = labels;
        }
    }
    a
}

fn fill(a: &RouteAttrs, ext: ExtAttrs, st: &HostState) -> RouteAttrs {
    RouteAttrs {
        dest: st.dest.labelled(a.own_labels()),
        igp_metric: st.igp_metric,
        ext,
        recursive: a.recursive.clone(),
        bgp: a.bgp.clone(),
        ..*a
    }
}

/// 收回的一份:原来记在谁账上。
#[derive(Debug, PartialEq)]
pub(crate) struct Freed {
    pub owner: u32,
    pub cost: usize,
}

/// 各分片手边留多少份;内存紧张时只留这么多。
const NEAR: usize = 1024;
const NEAR_TIGHT: usize = 32;

/// 全进程的属性表,分成若干段,各有一把读写锁,按内容的哈希分。只有放进新内容、收回和整理要
/// 独占;查、解开、加减引用都是共享的,很多路由属性相同时各分片也不会互相堵住。
///
/// 同样的属性会分到好几个分片的前缀上,各存一份的话分片越多越占内存,也要多编几遍。
/// 锁的次序:先段,后共享列表的段;持锁期间不碰别的锁(`Shared` 的除外,它不再往下锁)。
pub(crate) struct Store {
    segs: Box<[RwLock<Seg>]>,
    parts: PartSet,
    hasher: ahash::RandomState,
    pub shared: Shared,
    /// 哈希只留这几位,专门造冲突。
    #[cfg(test)]
    pub mask: u32,
}

/// 分段的共享列表。编号的低几位是段号。
struct PartSet(Box<[RwLock<Parts>]>);
impl PartSet {
    fn seg(&self, h: u32) -> (&RwLock<Parts>, u32) {
        let (seg, h) = split(h, self.0.len());
        (&self.0[seg], h)
    }
    fn intern(&self, w: &[u32], hash: u32) -> Option<u32> {
        let seg = hash as usize & (self.0.len() - 1);
        let mut g = write(&self.0[seg]);
        let h = g.intern(w, hash)?;
        let r = join(h, seg, self.0.len());
        if r.is_none() {
            g.release(h);
        }
        r
    }
    fn release(&self, h: u32) {
        let (g, h) = self.seg(h);
        write(g).release(h);
    }
    fn with<R>(&self, h: u32, f: impl FnOnce(&[u32]) -> R) -> Option<R> {
        let (g, h) = self.seg(h);
        read(g).get(h).map(f)
    }
}

/// 段内编号拼上段号;放不下返回 `None`。`n` 是段数,2 的幂。
fn join(h: u32, seg: usize, n: usize) -> Option<u32> {
    let i = pack::index(h).checked_mul(n as u32)? + seg as u32;
    pack::handle(i, pack::gen_of(h))
}
/// 拆成(段号, 段内编号)。
fn split(h: u32, n: usize) -> (usize, u32) {
    let i = pack::index(h);
    let local = (i >> n.trailing_zeros()) | ((pack::gen_of(h) as u32) << pack::INDEX_BITS);
    (i as usize & (n - 1), local)
}

impl Store {
    pub fn new(hasher: ahash::RandomState, shards: usize) -> Self {
        // 一个分片时用不着分段;多了再多也没用,每段都有固定开销
        let n = match shards {
            0 | 1 => 1,
            k => (k * 4).next_power_of_two().min(64),
        };
        Self {
            segs: (0..n).map(|_| RwLock::default()).collect(),
            parts: PartSet((0..n).map(|_| RwLock::default()).collect()),
            hasher,
            shared: Shared::default(),
            #[cfg(test)]
            mask: u32::MAX,
        }
    }
    pub fn hash(&self, a: &RouteAttrs) -> u32 {
        let h = self.hasher.hash_one(a) as u32;
        #[cfg(test)]
        let h = h & self.mask;
        h
    }
    fn seg(&self, h: u32) -> (RwLockReadGuard<'_, Seg>, u32) {
        let (seg, h) = split(h, self.segs.len());
        (read(&self.segs[seg]), h)
    }
}

/// 属性表的一段。编号带代数(见 `pack`),旧编号查得出来。
#[derive(Default)]
struct Seg {
    idx: Index,
    ents: Slab<AttrEnt>,
    text: Arena,
    frames: Frames,
    dict: enc::Dict,
    buf: Vec<u8>,
    /// 放进来过多少份。
    count: u32,
}

impl Seg {
    fn ent(&self, h: u32) -> Option<&AttrEnt> {
        let i = pack::index(h);
        self.ents
            .present(i)
            .then(|| self.ents.get(i))
            .filter(|e| !e.dead() && e.gen == pack::gen_of(h))
    }

    /// 找到就把引用数加 `n`,返回段内编号。`known`:不用逐项比就知道相同的。
    fn find(
        &self,
        st: &Store,
        a: &RouteAttrs,
        (hash, host, n): (u32, u32, u32),
        known: impl Fn(u32, u32) -> bool,
    ) -> Option<(u32, Known)> {
        let found = self.idx.find(pack::spread(hash), |&i| {
            let e = self.ents.get(i);
            let known = || pack::handle(i, e.gen).is_some_and(|h| known(h, e.serial));
            e.hash == hash && e.host == host && (known() || self.same(st, e, a))
        });
        let e = self.ents.get(found?);
        up(&e.refs, n);
        Some((pack::handle(found?, e.gen)?, e.known()))
    }

    fn insert(
        &mut self,
        st: &Store,
        a: &RouteAttrs,
        (hash, host, n): (u32, u32, u32),
        owner: u32,
        pick: Picked,
    ) -> Option<(u32, Known)> {
        let split = split_labels(a);
        let (labels, plain) = match &split {
            Some((l, b)) => (Some(&l[..]), b),
            None => (None, a),
        };
        let frame = self.frames.intern(plain, &st.hasher)?;
        let Some((place, len)) = self.encode(st, a, labels) else {
            self.frames.release(frame);
            return None;
        };
        let i = self.ents.insert(AttrEnt {
            frame,
            hash,
            refs: AtomicU32::new(n),
            host,
            owner,
            rank: [(pick.rank >> 32) as u32, pick.rank as u32],
            place,
            serial: self.count,
            len,
            gen: 0,
            bits: LIVE | if pick.lost { LOST } else { 0 } | if pick.group { GROUP } else { 0 },
        });
        self.count = self.count.wrapping_add(1);
        // 拼上段号之后也要放得下
        let h = pack::handle(i, self.ents.get(i).gen);
        let Some(h) = h.filter(|h| join(*h, 0, st.segs.len()).is_some()) else {
            let e = self.ents.remove(i);
            self.drop_text(st, &e);
            return None;
        };
        let ents = &self.ents;
        self.idx
            .insert(pack::spread(hash), i, |j| pack::spread(ents.get(j).hash));
        Some((h, self.ents.get(i).known()))
    }

    /// 公共部分以外的扩展属性编进内存块。没有就不占。
    fn encode(
        &mut self,
        st: &Store,
        a: &RouteAttrs,
        labels: Option<&[u32]>,
    ) -> Option<(Place, u16)> {
        let mut w = std::mem::take(&mut self.buf);
        w.clear();
        for (list, x) in a.ext.items().filter(|x| !few(x.1[0])) {
            // 短的不值得:共享一份另要 20 多字节的表项
            let h = (list && x.len() >= SHARE_MIN)
                .then(|| st.parts.intern(x, st.hasher.hash_one(x) as u32))
                .flatten();
            self.dict.write(&mut w, x, h);
        }
        if let Some(x) = labels {
            self.dict.write(&mut w, x, None);
        }
        if !w.is_empty() {
            let c = enc::check(&w);
            w.extend(c.to_le_bytes());
        }
        let r = u16::try_from(w.len()).ok().and_then(|n| match n {
            0 => Some((0, 0)),
            n => self.text.put(&w).map(|p| (p, n)),
        });
        if r.is_none() {
            self.drop_shared(st, enc::body(&w).0);
        }
        self.buf = w;
        r
    }
    fn drop_shared(&self, st: &Store, w: &[u8]) {
        self.dict.walk(w, |x| {
            if let enc::Item::Shared(h) = x {
                st.parts.release(h);
            }
            true
        });
    }

    /// 内容和校验。
    fn text(&self, e: &AttrEnt) -> Option<(&[u8], u16)> {
        if e.len == 0 {
            return Some((&[], enc::check(&[])));
        }
        self.text.get(e.place, e.len as usize).map(enc::body)
    }
    fn drop_text(&mut self, st: &Store, e: &AttrEnt) {
        self.frames.release(e.frame);
        if e.len == 0 {
            return;
        }
        if let Some(w) = self.text.get(e.place, e.len as usize) {
            self.drop_shared(st, enc::body(w).0);
        }
        self.text.free(e.place);
    }

    /// 与 `a` 内容相同。不解开,逐项比。
    fn same(&self, st: &Store, e: &AttrEnt, a: &RouteAttrs) -> bool {
        let (Some(f), Some((w, _))) = (self.frames.get(e.frame), self.text(e)) else {
            return false;
        };
        let split = split_labels(a);
        let (labels, plain) = match &split {
            Some((l, b)) => (Some(&l[..]), b),
            None => (None, a),
        };
        let rest = a.ext.items().map(|x| x.1).filter(|x| !few(x[0]));
        let mut rest = rest.chain(labels);
        f.same_but_ext(plain)
            && f.ext
                .items()
                .map(|x| x.1)
                .eq(a.ext.items().map(|x| x.1).filter(|x| few(x[0])))
            && self.dict.walk(w, |x| {
                rest.next().is_some_and(|y| match x {
                    enc::Item::Shared(h) => st.parts.with(h, |w| w == y) == Some(true),
                    enc::Item::Plain(p) => p.is(y),
                })
            })
            && rest.next().is_none()
    }

    /// 解开一份。编号已经作废、内容还原不出来或与当初的校验对不上,都返回 `None`。
    /// `hop`:顺便填上下一跳的解析结果。
    /// `out` 是反复用的缓冲。
    fn decode(
        &self,
        st: &Store,
        h: u32,
        hop: Option<&HostState>,
        out: &mut Vec<u32>,
    ) -> Option<RouteAttrs> {
        let e = self.ent(h)?;
        let f = self.frames.get(e.frame)?;
        let (text, sum) = self.text(e)?;
        if enc::check(text) != sum {
            return None;
        }
        out.clear();
        // 两边各自按编号升序,归并起来
        let mut few = f.ext.items().map(|x| x.1).peekable();
        let mut before = |out: &mut Vec<u32>, head: u32| {
            while let Some(x) = few.next_if(|x| x[0] >> 16 < head >> 16) {
                out.extend_from_slice(x);
            }
        };
        let mut labels: SmallVec<[u32; 8]> = SmallVec::new();
        let ok = self.dict.walk(text, |x| match x {
            enc::Item::Shared(h) => {
                let done = st.parts.with(h, |w| {
                    before(out, w[0]);
                    out.extend_from_slice(w);
                });
                done.is_some()
            }
            enc::Item::Plain(p) if p.head == LABELS => {
                let from = out.len();
                p.write(out);
                labels.extend_from_slice(&out[from + 2..]);
                out.truncate(from);
                true
            }
            enc::Item::Plain(p) => {
                before(out, p.head);
                p.write(out);
                true
            }
        });
        before(out, u32::MAX);
        let ext = ok.then(|| ExtAttrs::from_items(out)).flatten()?;
        let relabelled;
        let f = match labels.is_empty() {
            true => &**f,
            false => {
                relabelled = with_labels(f, &labels);
                &relabelled
            }
        };
        if let Some(hop) = hop {
            debug_assert!(self.decode(st, h, None, &mut Vec::new()).is_some());
            return Some(fill(f, ext, hop));
        }
        let a = RouteAttrs { ext, ..f.clone() };
        // 整份再算一遍哈希要贵好几倍;校验和代数已经挡住内容坏和编号错,这一道留给测试
        (!cfg!(debug_assertions) || st.hash(&a) == e.hash).then_some(a)
    }

    /// 收回没人用的。放锁再拿锁的空当里可能又有人用上、或已经被别的分片收走了,那就什么也不做。
    fn reap(&mut self, st: &Store, h: u32) -> Option<Freed> {
        if self.ent(h)?.refs.load(Acquire) != 0 {
            return None;
        }
        let i = pack::index(h);
        let e = self.ents.remove(i);
        let ents = &self.ents;
        self.idx
            .remove(pack::spread(e.hash), i, |j| pack::spread(ents.get(j).hash));
        self.drop_text(st, &e);
        let owner = e.owner;
        let cost = e.cost();
        Some(Freed { owner, cost })
    }

    fn compact(&mut self) -> bool {
        self.ents.compact();
        self.frames.ents.compact();
        self.text.plan()
    }
    fn relocate(&mut self, at: u32, n: u32) -> Option<u32> {
        let end = (at + n).min(self.ents.top());
        for i in at..end {
            if !self.ents.present(i) || self.ents.get(i).dead() {
                continue;
            }
            let e = self.ents.get(i);
            if e.len > 0 {
                if let Some(q) = self.text.relocate(e.place, e.len as usize) {
                    self.ents.get_mut(i).place = q;
                }
            }
        }
        if end < self.ents.top() {
            return Some(end);
        }
        self.text.settle();
        None
    }
    fn bytes(&self) -> usize {
        self.ents.bytes()
            + self.idx.bytes()
            + self.frames.idx.bytes()
            + self.frames.bytes
            + self.text.bytes
    }
}

/// 手边的一份。
///
/// 手里没有引用时,别的分片可能收回了这个编号、又给了别的内容(连哈希都相同也说不定)。所以
/// 每次 `intern` 都按 [`Known::serial`] 重新认一遍,不是同一份就整个换掉;本分片只有经 `intern`
/// 才会拿到编号,拿着引用期间编号不会换主人,于是用着的编号对应的内容总是对的。
#[derive(Clone)]
struct Near {
    h: u32,
    known: Known,
    base: Option<Arc<RouteAttrs>>,
    /// 给会话用的那份([`Cold::open_with`]),以及填的是哪份解析结果。
    full: Option<(Option<Arc<HostState>>, Arc<RouteAttrs>)>,
    /// 手里攥着、还没用掉的引用。
    credit: u32,
}
impl Near {
    fn new(h: u32, known: Known) -> Self {
        Self {
            h,
            known,
            base: None,
            full: None,
            credit: 0,
        }
    }
}
/// 选路每次都要看的几样。放进来时算好,之后不用再去翻属性。
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) struct Picked {
    /// 高 16 位是优先级,其余见 [`RouteOps::rank`]。
    pub rank: u64,
    /// 目的不可达。递归路由要看下一跳的解析结果,不看它。
    pub lost: bool,
    /// 见 [`RouteOps::needs_recalculate`]。
    pub group: bool,
}
/// 编号作废的当作最差的。
const WORST: Picked = Picked {
    rank: 0,
    lost: true,
    group: false,
};
/// 不用解开就知道的。
#[derive(Clone, Copy, PartialEq, Debug)]
struct Known {
    /// 见 [`AttrEnt::serial`]。
    serial: u32,
    hash: u32,
    /// 所用下一跳。
    host: u32,
    pick: Picked,
}

/// 一次多拿这么多个引用。
const CREDIT: u32 = 64;

/// 分片看到的压过的属性(还没压的在 `warm`,两边合起来是 [`AttrTab`](crate::warm::AttrTab))。
///
/// 引用在本分片里攒着加减:要用时一次多拿一些,放掉的先留在手里,每一步末尾由
/// [`flush`](Self::flush) 一并结清。路由的属性大多相邻相同,逐条去加减共用的计数,几个分片会来回
/// 争同一个缓存行。
pub(crate) struct Cold {
    store: Arc<Store>,
    /// 第几个分片、共几个:各管几段的整理和记账。
    me: (usize, usize),
    /// 最近用过的,按编号取模。
    near: RefCell<Vec<Option<Near>>>,
    /// 内容哈希(取模)→ 编号,只供在 `near` 里找。
    by_hash: Vec<u32>,
    /// `near` 里攥着引用的;被挤出去的攥着多少。
    touched: RefCell<Vec<u32>>,
    owed: RefCell<Vec<(u32, u32)>>,
    /// 解不开的编号。用着它们的路由一律当作不可用,由分片清掉。
    lost: RefCell<HashSet<u32, ahash::RandomState>>,
    /// 解开时用的缓冲。
    words: RefCell<Vec<u32>>,
}

/// 搬到哪了:(第几段, 段内位置)。
pub(crate) type Cursor = (usize, u32);

impl Cold {
    pub fn new(store: Arc<Store>, me: usize, shards: usize) -> Self {
        Self {
            store,
            me: (me, shards.max(1)),
            near: RefCell::new(vec![None; NEAR]),
            by_hash: vec![NONE; NEAR],
            touched: RefCell::default(),
            owed: RefCell::default(),
            lost: RefCell::default(),
            words: RefCell::default(),
        }
    }

    fn slot(&self, h: u32) -> usize {
        // 长度是 2 的幂
        pack::index(h) as usize & (self.near.borrow().len() - 1)
    }
    fn near<R>(&self, h: u32, f: impl FnOnce(&Near) -> R) -> Option<R> {
        let g = self.near.borrow();
        let k = pack::index(h) as usize & (g.len() - 1);
        g[k].as_ref().filter(|n| n.h == h).map(f)
    }

    /// 找到或放入,引用数加一。返回(编号,是不是新放入的);编号用尽或太大时返回 `None`。
    pub fn intern(
        &mut self,
        a: Arc<RouteAttrs>,
        hash: u32,
        host: u32,
        owner: u32,
        pick: impl Fn(&RouteAttrs) -> Picked,
    ) -> Option<(u32, bool)> {
        // 手边就有:内容相同,编号也还有效(手里没有引用时 `take` 会去核对)
        let h = self.by_hash[hash as usize % NEAR];
        let same = |n: &Near| {
            let eq = |b: &Arc<RouteAttrs>| Arc::ptr_eq(b, &a) || **b == *a;
            n.known.hash == hash && n.known.host == host && n.base.as_ref().is_some_and(eq)
        };
        if self.near(h, same) == Some(true) && self.take(h) {
            return Some((h, false));
        }
        let st = &*self.store;
        let n = st.segs.len();
        let seg = hash as usize & (n - 1);
        let key = (hash, host, CREDIT);
        // 手边正好有它解开的样子,就不用去比编过的
        let near = |h, serial| {
            let same = |b: &Arc<RouteAttrs>| Arc::ptr_eq(b, &a) || **b == *a;
            let same = |x: &Near| x.known.serial == serial && x.base.as_ref().is_some_and(same);
            join(h, seg, n).and_then(|h| self.near(h, same)) == Some(true)
        };
        let old = read(&st.segs[seg]).find(st, &a, key, near);
        let (h, fresh, known) = match old {
            Some((h, r)) => (h, false, r),
            None => {
                let mut g = write(&st.segs[seg]);
                // 等锁的时候可能别的分片放进去了
                match g.find(st, &a, key, near) {
                    Some((h, r)) => (h, false, r),
                    None => {
                        let r = pick(&a);
                        let (h, r) = g.insert(st, &a, key, owner, r)?;
                        (h, true, r)
                    }
                }
            }
        };
        let h = join(h, seg, n)?;
        if fresh {
            self.store.shared.put(h, None, &a);
        }
        self.by_hash[hash as usize % NEAR] = h;
        self.lost.get_mut().remove(&h);
        self.remember(h, known, |n| {
            n.base = Some(a);
            if n.credit == 0 {
                self.touched.borrow_mut().push(h);
            }
            n.credit += CREDIT - 1;
        });
        Some((h, fresh))
    }

    /// 与 `a` 内容相同。
    pub fn same(&self, h: u32, a: &Arc<RouteAttrs>) -> bool {
        let known = |n: &Near| n.base.as_ref().is_some_and(|b| Arc::ptr_eq(b, a));
        if self.near(h, known) == Some(true) {
            return true;
        }
        let (g, h) = self.store.seg(h);
        g.ent(h).is_some_and(|e| g.same(&self.store, e, a))
    }

    fn lose(&self, h: u32) {
        self.lost.borrow_mut().insert(h);
    }

    /// 解开一份(没填下一跳的解析结果)。解不开的记下来,返回 `None`。
    pub fn open(&self, h: u32) -> Option<Open> {
        if let Some(a) = self.near(h, |n| n.base.clone()).flatten() {
            return Some(a);
        }
        let (g, k) = self.store.seg(h);
        let Some(e) = g.ent(k) else {
            drop(g);
            self.lose(h);
            return None;
        };
        let known = e.known();
        let a = match self.store.shared.with(h, |x| x.base.clone()).flatten() {
            Some(a) => a,
            None => {
                let a = g.decode(&self.store, k, None, &mut self.words.borrow_mut());
                drop(g);
                let Some(a) = a else {
                    self.lose(h);
                    return None;
                };
                Arc::new(a)
            }
        };
        self.remember(h, known, |n| n.base = Some(a.clone()));
        Some(a)
    }
    fn remember(&self, h: u32, known: Known, f: impl FnOnce(&mut Near)) {
        let k = self.slot(h);
        let slot = &mut self.near.borrow_mut()[k];
        // 编号换过主人的,原来记着的一样都不能留
        if slot
            .as_ref()
            .is_none_or(|n| n.h != h || n.known.serial != known.serial)
        {
            self.evict(slot);
            *slot = Some(Near::new(h, known));
        }
        if let Some(n) = slot {
            f(n);
        }
    }
    /// 腾出一格;手里攥着的引用留到结清时放。
    fn evict(&self, slot: &mut Option<Near>) {
        if let Some(n) = slot.take().filter(|n| n.credit > 0) {
            self.owed.borrow_mut().push((n.h, n.credit));
        }
    }
    /// 手边没有就去认一下,放进来。编号作废返回假。
    fn bring(&self, h: u32) -> bool {
        if self.near(h, |_| ()).is_some() {
            return true;
        }
        let (g, k) = self.store.seg(h);
        let Some(known) = g.ent(k).map(AttrEnt::known) else {
            return false;
        };
        drop(g);
        self.remember(h, known, |_| ());
        true
    }

    /// 引用数加一。返回假:编号作废。
    pub fn take(&self, h: u32) -> bool {
        if !self.bring(h) {
            return false;
        }
        let k = self.slot(h);
        let mut g = self.near.borrow_mut();
        let Some(n) = &mut g[k] else {
            return false;
        };
        if n.credit == 0 {
            let (g, k) = self.store.seg(h);
            let Some(e) = g.ent(k).filter(|e| e.serial == n.known.serial) else {
                return false;
            };
            up(&e.refs, CREDIT);
            n.credit = CREDIT;
            self.touched.borrow_mut().push(h);
        }
        n.credit -= 1;
        true
    }
    /// 引用数减一,返回所用的下一跳。作废的编号什么也不做:那一格已经是别人的了。
    pub fn release(&self, h: u32) -> u32 {
        if !self.bring(h) {
            return NONE;
        }
        let k = self.slot(h);
        let mut g = self.near.borrow_mut();
        let Some(n) = &mut g[k] else {
            return NONE;
        };
        if n.credit == 0 {
            self.touched.borrow_mut().push(h);
        }
        n.credit += 1;
        n.known.host
    }
    /// 结清手里攥着的引用,给出因此收回的。每一步末尾都要调。
    pub fn flush(&mut self, mut freed: impl FnMut(Freed)) {
        let touched = std::mem::take(self.touched.get_mut());
        for &h in &touched {
            let k = self.slot(h);
            if let Some(n) = self.near.get_mut()[k].as_mut().filter(|n| n.h == h) {
                let n = std::mem::take(&mut n.credit);
                if n > 0 {
                    self.settle(h, n).map(&mut freed);
                }
            }
        }
        let mut owed = std::mem::take(self.owed.get_mut());
        for (h, n) in owed.drain(..) {
            self.settle(h, n).map(&mut freed);
        }
        // 缓冲留着下次用
        let mut touched = touched;
        touched.clear();
        (*self.touched.get_mut(), *self.owed.get_mut()) = (touched, owed);
    }

    /// 给会话用的样子:解开,有递归下一跳的填上解析结果。各分片、各通道拿到的是同一份。
    pub fn open_with(&self, h: u32, hop: Option<&Arc<HostState>>) -> Option<Arc<RouteAttrs>> {
        let ready = |n: &Near| {
            let same = |f: &&(Option<Arc<HostState>>, _)| {
                f.0.as_ref().map(Arc::as_ptr) == hop.map(Arc::as_ptr)
            };
            Some(n.full.as_ref().filter(same)?.1.clone())
        };
        if let Some(a) = self.near(h, ready).flatten() {
            return Some(a);
        }
        let st = &*self.store;
        let base = self.near(h, |n| n.base.clone()).flatten();
        let (g, k) = st.seg(h);
        let Some(e) = g.ent(k) else {
            drop(g);
            self.lose(h);
            return None;
        };
        let known = e.known();
        let held = |x: &Held| match hop {
            None => (x.base.clone(), None),
            Some(p) => {
                let f = x.full.as_ref().filter(|f| Arc::ptr_eq(&f.0, p));
                let f = f.map(|f| f.1.clone());
                let b = x.base.as_ref().filter(|_| f.is_none()).cloned();
                (f, b)
            }
        };
        let (done, spare) = st.shared.with(h, held).unwrap_or_default();
        let hit = done.is_some();
        let a = match (done, base.or(spare), hop) {
            (Some(a), ..) => a,
            (None, Some(a), None) => a,
            (None, Some(a), Some(hop)) => {
                drop(g);
                Arc::new(fill(&a, a.ext.clone(), hop))
            }
            (None, None, _) => {
                let a = g.decode(st, k, hop.map(|s| &**s), &mut self.words.borrow_mut());
                drop(g);
                let Some(a) = a else {
                    self.lose(h);
                    return None;
                };
                Arc::new(a)
            }
        };
        if !hit {
            st.shared.put(h, hop, &a);
        }
        self.remember(h, known, |n| {
            if hop.is_none() && n.base.is_none() {
                n.base = Some(a.clone());
            }
            n.full = Some((hop.cloned(), a.clone()));
        });
        Some(a)
    }

    /// 有没有解不开的。
    pub fn has_lost(&self) -> bool {
        !self.lost.borrow().is_empty()
    }
    pub fn is_lost(&self, h: u32) -> bool {
        self.lost.borrow().contains(&h)
    }
    /// 清理完一遍之后调:编号本身作废的不会经 `release` 消掉。
    pub fn forget_lost(&mut self) {
        self.lost.get_mut().clear();
    }

    /// (内容的哈希, 所用下一跳)。
    pub fn known(&self, h: u32) -> Option<(u32, u32)> {
        let k = self.near(h, |n| (n.known.hash, n.known.host));
        k.or_else(|| {
            let (g, h) = self.store.seg(h);
            g.ent(h).map(|e| (e.hash, e.host))
        })
    }
    /// 选路要看的和所用下一跳的编号。
    #[inline]
    pub fn brief(&self, h: u32) -> (Picked, u32) {
        self.near(h, |n| (n.known.pick, n.known.host))
            .unwrap_or_else(|| {
                let (g, h) = self.store.seg(h);
                g.ent(h).map_or((WORST, NONE), |e| (e.pick(), e.host))
            })
    }
    /// 所用下一跳的编号;没有,或者编号作废,为 `NONE`。
    #[inline]
    pub fn host(&self, h: u32) -> u32 {
        self.near(h, |n| n.known.host).unwrap_or_else(|| {
            let (g, h) = self.store.seg(h);
            g.ent(h).map_or(NONE, |e| e.host)
        })
    }
    /// 多半只有一条路由在用。别的分片手里预支的引用扣不掉,会答成"不是"。
    pub fn lonely(&self, h: u32) -> bool {
        let mine = self.near(h, |n| n.credit).unwrap_or(0);
        let (g, h) = self.store.seg(h);
        g.ent(h)
            .is_none_or(|e| e.refs.load(Relaxed).saturating_sub(mine) < 2)
    }
    /// 扩展属性以外的部分(给出的那份里扩展属性不全)。不解开。编号作废时为 `None`。
    pub fn frame<R>(&self, h: u32, f: impl FnOnce(Option<&RouteAttrs>) -> R) -> R {
        let g = self.near.borrow();
        let k = pack::index(h) as usize & (g.len() - 1);
        if let Some(a) = g[k]
            .as_ref()
            .filter(|n| n.h == h)
            .and_then(|n| n.base.as_ref())
        {
            return f(Some(a));
        }
        let (g, h) = self.store.seg(h);
        f(g.ent(h).and_then(|e| g.frames.get(e.frame)).map(|a| &**a))
    }
    /// 路由来自哪个 BGP 对端。
    pub fn peer<R>(&self, h: u32, f: impl FnOnce(Option<&PeerRef>) -> R) -> R {
        self.frame(h, |a| f(a.and_then(|a| a.bgp.as_ref())))
    }
    pub fn cost(&self, h: u32) -> usize {
        let (g, h) = self.store.seg(h);
        g.ent(h).map_or(0, AttrEnt::cost)
    }

    /// 共用的引用数减 `n`;没人用了就收回。
    fn settle(&mut self, h: u32, n: u32) -> Option<Freed> {
        let st = &*self.store;
        let (g, k) = st.seg(h);
        let last = g.ent(k).is_some_and(|e| down(&e.refs, n));
        drop(g);
        let freed = if last {
            let mut g = write(&st.segs[split(h, st.segs.len()).0]);
            let r = g.reap(st, k);
            if r.is_some() {
                // 还占着段的锁:编号给别人之前抹掉
                st.shared.forget(h);
            }
            r
        } else {
            None
        };
        if freed.is_some() {
            let k = self.slot(h);
            if let Some(n) = self.near.get_mut().get_mut(k) {
                if n.as_ref().is_some_and(|n| n.h == h) {
                    *n = None;
                }
            }
            self.lost.get_mut().remove(&h);
        }
        freed
    }

    /// 内存紧张时少留几份解开的,放在手里的都丢掉。
    pub fn tighten(&mut self, on: bool) {
        let n = if on { NEAR_TIGHT } else { NEAR };
        if self.near.get_mut().len() != n {
            let mut old = std::mem::replace(self.near.get_mut(), vec![None; n]);
            old.iter_mut().for_each(|x| self.evict(x));
        }
        if self.me.0 == 0 {
            self.store.shared.tighten(on);
        }
    }

    /// 归本分片管的段。
    fn mine(&self) -> impl Iterator<Item = usize> + '_ {
        (self.me.0..self.store.segs.len()).step_by(self.me.1)
    }
    /// 大批删除之后:归还空的,挑出要搬空的内存块。返回真:接着要反复调
    /// [`relocate`](Self::relocate) 直到返回 `None`。各分片只管自己那几段。
    pub fn compact(&mut self) -> bool {
        let mut any = false;
        for i in self.mine() {
            any |= write(&self.store.segs[i]).compact();
            let mut p = write(&self.store.parts.0[i]);
            p.compact();
            any |= p.mem.plan();
        }
        any
    }
    /// 从头搬起的位置。
    pub fn start(&self) -> Option<Cursor> {
        self.mine().next().map(|i| (i, 0))
    }
    /// 搬一小步:从 `at` 起看 `n` 份。中途照常增删查。搬完返回 `None`。
    pub fn relocate(&mut self, at: Cursor, n: u32) -> Option<Cursor> {
        let (seg, at) = at;
        // 段号接着往后数,就是共享列表那一半
        let all = self.store.segs.len();
        let next = match seg.checked_sub(all) {
            None => write(&self.store.segs[seg]).relocate(at, n),
            Some(k) => {
                let mut p = write(&self.store.parts.0[k]);
                let r = p.relocate(at, n);
                if r.is_none() {
                    p.mem.settle();
                }
                r
            }
        };
        if let Some(at) = next {
            return Some((seg, at));
        }
        let (k, half) = (seg % all, seg / all * all);
        match self.mine().find(|i| *i > k) {
            Some(i) => Some((half + i, 0)),
            None if half == 0 => self.mine().next().map(|i| (all + i, 0)),
            None => None,
        }
    }

    /// 归本分片管的那几段占的内存。
    pub fn bytes(&self) -> usize {
        self.mine()
            .map(|i| read(&self.store.segs[i]).bytes() + read(&self.store.parts.0[i]).bytes())
            .sum()
    }
    /// (份数, 共享列表份数)
    #[cfg(test)]
    pub fn len(&self) -> (usize, usize) {
        let s = self.store.segs.iter().map(|s| read(s).ents.len()).sum();
        let p = self.store.parts.0.iter().map(|s| read(s).len()).sum();
        (s, p)
    }

    #[cfg(test)]
    pub fn corrupt(&mut self, h: u32) {
        let (seg, k) = split(h, self.store.segs.len());
        let mut g = write(&self.store.segs[seg]);
        let p = g.ent(k).unwrap().place;
        g.text.poke(p);
        drop(g);
        let mut old = self.near.replace(vec![None; NEAR]);
        old.iter_mut().for_each(|x| self.evict(x));
        self.store.shared.tighten(true);
        self.store.shared.tighten(false);
    }
}

/// 列表连头至少这么多个字才共享。
const SHARE_MIN: usize = 5;

/// 内容块的编码。一项接一项:一个字节的种类(查 [`Dict`]:编号、标志位、类型、怎么存),
/// 然后按种类:共享的是 4 字节编号;AS 路径把每个号码写成变长数;其余是变长的长度加原样数据。
mod enc {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum How {
        Plain,
        Path,
        Shared,
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    struct Kind {
        head: u32,
        /// 第二个字的高 8 位。
        ty: u8,
        how: How,
    }
    /// 见过的种类。同一分片里通常十几种;多到放不下的,用转义写全。
    #[derive(Default)]
    pub struct Dict(Vec<Kind>);
    const ESCAPE: u8 = 255;

    pub enum Item<'a> {
        Shared(u32),
        Plain(Plain<'a>),
    }
    pub struct Plain<'a> {
        pub head: u32,
        ty: u8,
        /// 原来的字节数。
        len: u32,
        path: bool,
        data: &'a [u8],
    }

    /// 内容的校验,接在末尾两个字节。
    pub fn check(b: &[u8]) -> u16 {
        let mix = |h: u64, v: u64| {
            let h = (h ^ v).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            h ^ h >> 29
        };
        let (words, rest) = b.as_chunks::<8>();
        let h = words
            .iter()
            .fold(b.len() as u64, |h, w| mix(h, u64::from_le_bytes(*w)));
        let mut w = [0; 8];
        w[..rest.len()].copy_from_slice(rest);
        (mix(h, u64::from_le_bytes(w)) >> 40) as u16
    }
    /// 拆成内容和校验。
    pub fn body(b: &[u8]) -> (&[u8], u16) {
        let Some((body, c)) = b.split_last_chunk::<2>() else {
            return (&[], 0);
        };
        (body, u16::from_le_bytes(*c))
    }

    fn put(out: &mut Vec<u8>, mut v: u32) {
        while v >= 128 {
            out.push(v as u8 | 128);
            v >>= 7;
        }
        out.push(v as u8);
    }
    #[inline]
    fn get(b: &mut &[u8]) -> Option<u32> {
        let mut v = 0u32;
        for k in 0..5 {
            let (x, rest) = b.split_first()?;
            *b = rest;
            v |= u32::from(x & 127).checked_shl(7 * k)?;
            if x & 128 == 0 {
                // 只认最短写法之外也不会溢出的;第五个字节最多 4 位
                return (k < 4 || *x < 16).then_some(v);
            }
        }
        None
    }

    /// AS 路径逐段写:类型、个数、各号码。格式不规整的返回假,照原样存。
    fn path(out: &mut Vec<u8>, mut d: &[u8]) -> bool {
        while let [t, n, rest @ ..] = d {
            let Some((asns, rest)) = rest.split_at_checked(*n as usize * 4) else {
                return false;
            };
            out.extend([*t, *n]);
            let (asns, _) = asns.as_chunks::<4>();
            asns.iter().for_each(|a| put(out, u32::from_be_bytes(*a)));
            d = rest;
        }
        d.is_empty()
    }

    impl Dict {
        fn kind(&mut self, k: Kind) -> u8 {
            match self.0.iter().position(|x| *x == k) {
                Some(i) => i as u8,
                None if self.0.len() < ESCAPE as usize => {
                    self.0.push(k);
                    self.0.len() as u8 - 1
                }
                None => ESCAPE,
            }
        }
        /// `x` 是带两个字的头的一项。`shared`:共享编号。
        pub fn write(&mut self, out: &mut Vec<u8>, x: &[u32], shared: Option<u32>) {
            let (head, ty, len) = (x[0], (x[1] >> 24) as u8, x[1] & 0xff_ffff);
            let mut tag = |out: &mut Vec<u8>, how| {
                let t = self.kind(Kind { head, ty, how });
                out.push(t);
                if t == ESCAPE {
                    out.extend(head.to_le_bytes());
                    out.extend([ty, how as u8]);
                }
            };
            if let Some(h) = shared {
                tag(out, How::Shared);
                out.extend(h.to_le_bytes());
                return;
            }
            let data = &bytemuck::cast_slice::<u32, u8>(&x[2..])[..len as usize];
            let from = out.len();
            if head >> 16 == rbird_core::AttrCode::BGP_AS_PATH.0 as u32 {
                tag(out, How::Path);
                put(out, len);
                let n = out.len();
                // 先占一个字节放编码后的长度,超过一个字节能表示的就照原样存
                out.push(0);
                if path(out, data) && out.len() - n - 1 < 256 {
                    out[n] = (out.len() - n - 1) as u8;
                    return;
                }
                out.truncate(from);
            }
            tag(out, How::Plain);
            put(out, len);
            out.extend_from_slice(data);
        }

        /// 逐项走一遍。`f` 返回假就停;整块走完、长度正好才返回真。
        pub fn walk(&self, mut b: &[u8], mut f: impl FnMut(Item<'_>) -> bool) -> bool {
            while !b.is_empty() {
                let Some(x) = self.next(&mut b) else {
                    return false;
                };
                if !f(x) {
                    return false;
                }
            }
            true
        }
        fn next<'a>(&self, b: &mut &'a [u8]) -> Option<Item<'a>> {
            let (t, rest) = b.split_first()?;
            *b = rest;
            let k = if *t == ESCAPE {
                let (h, rest) = b.split_first_chunk::<4>()?;
                let ([ty, how], rest) = rest.split_first_chunk::<2>()?;
                *b = rest;
                Kind {
                    head: u32::from_le_bytes(*h),
                    ty: *ty,
                    how: *[How::Plain, How::Path, How::Shared].get(*how as usize)?,
                }
            } else {
                *self.0.get(*t as usize)?
            };
            if k.how == How::Shared {
                let (h, rest) = b.split_first_chunk::<4>()?;
                *b = rest;
                return Some(Item::Shared(u32::from_le_bytes(*h)));
            }
            let len = get(b)?;
            let n = if k.how == How::Path {
                let (n, rest) = b.split_first()?;
                *b = rest;
                // 每个字节最多还原成 4 个;坏内容不能让还原时申请一大块
                if len > *n as u32 * 4 {
                    return None;
                }
                *n as usize
            } else {
                len as usize
            };
            let (data, rest) = b.split_at_checked(n)?;
            *b = rest;
            Some(Item::Plain(Plain {
                head: k.head,
                ty: k.ty,
                len,
                path: k.how == How::Path,
                data,
            }))
        }
    }

    impl Plain<'_> {
        /// 还原成带头的字,接在 `out` 后面。编码坏了写出来的内容也是坏的,由校验挡住。
        pub fn write(&self, out: &mut Vec<u32>) {
            out.extend([self.head, (self.ty as u32) << 24 | self.len]);
            // 段头两个字节使号码不在字的边界上,按字节写进预先留好的地方
            let from = out.len();
            out.resize(from + self.len.div_ceil(4) as usize, 0);
            let mut o = bytemuck::cast_slice_mut::<u32, u8>(&mut out[from..]);
            if !self.path {
                if let Some(o) = o.get_mut(..self.data.len()) {
                    o.copy_from_slice(self.data);
                }
                return;
            }
            let mut d = self.data;
            while let [t, n, rest @ ..] = d {
                let Some((x, r)) = o.split_first_chunk_mut::<2>() else {
                    return;
                };
                *x = [*t, *n];
                (d, o) = (rest, r);
                for _ in 0..*n {
                    let Some(a) = get(&mut d) else { return };
                    let Some((x, r)) = o.split_first_chunk_mut::<4>() else {
                        return;
                    };
                    *x = a.to_be_bytes();
                    o = r;
                }
            }
        }
        /// 还原出来正好是 `y`。
        pub fn is(&self, y: &[u32]) -> bool {
            if y[0] != self.head || y[1] != ((self.ty as u32) << 24 | self.len) {
                return false;
            }
            let raw = bytemuck::cast_slice::<u32, u8>(&y[2..]).get(..self.len as usize);
            let Some(raw) = raw else { return false };
            if !self.path {
                return raw == self.data;
            }
            let (mut d, mut r) = (self.data, raw);
            while let [t, n, rest @ ..] = d {
                let Some(x) = r.strip_prefix(&[*t, *n]) else {
                    return false;
                };
                (d, r) = (rest, x);
                for _ in 0..*n {
                    let (Some(a), Some((x, rest))) = (get(&mut d), r.split_first_chunk::<4>())
                    else {
                        return false;
                    };
                    if u32::from_be_bytes(*x) != a {
                        return false;
                    }
                    r = rest;
                }
            }
            r.is_empty()
        }
    }
}

/// 来源 × 发送通道。每条路由只存 4 字节编号。
pub(crate) struct SrcEnt {
    pub src: RouteSrc,
    pub sender: ChannelId,
    /// 发送通道所属的协议:pipe 防环、冲突检测用。
    pub sender_proto: ProtoId,
    pub class: ProtoClass,
    /// 哪个 BGP 对端。属性里也有,放在这里是因为每个订阅都要问一遍,不必为此去翻属性。
    pub peer: Option<PeerRef>,
    pub refs: u32,
}
impl Default for SrcEnt {
    fn default() -> Self {
        Self {
            src: RouteSrc {
                proto: ProtoId(0),
                private: 0,
                global: 0,
            },
            sender: ChannelId(0),
            sender_proto: ProtoId(0),
            class: ProtoClass::None,
            peer: None,
            refs: 0,
        }
    }
}
impl SrcEnt {
    /// 不带对端的一份,用来放进表里。
    pub fn bare(&self) -> Self {
        Self {
            peer: None,
            refs: 0,
            ..*self
        }
    }
}
impl Slot for SrcEnt {
    fn link(&self) -> u32 {
        self.refs
    }
    fn set_link(&mut self, v: u32) {
        self.refs = v
    }
    fn dead(&self) -> bool {
        self.class == ProtoClass::None
    }
}

pub(crate) struct SrcTab {
    idx: HashTable<u32>,
    pub ents: Slab<SrcEnt>,
    seeds: Seeds,
    /// 上次用的:一批更新多半来自同一来源。
    last: u32,
}

impl SrcTab {
    pub fn new(seeds: Seeds) -> Self {
        Self {
            idx: HashTable::new(),
            ents: Slab::default(),
            seeds,
            last: NONE,
        }
    }
    fn hash(s: &Seeds, g: u32, c: ChannelId) -> u64 {
        s.h1((g as u64) << 32 | c.0 as u64)
    }
    /// 找到或放入,引用数加一。第二个返回值:是不是新放入的。
    ///
    /// 会话重建后来源不变而对端换了一份,那是另一项:旧路由留着旧的。
    pub fn intern(&mut self, e: SrcEnt, peer: Option<&PeerRef>) -> (u32, bool) {
        let same = |x: &SrcEnt| x.src == e.src && x.sender == e.sender && x.peer.as_ref() == peer;
        if self.last != NONE && self.ents.get(self.last).refs > 0 && same(self.ents.get(self.last))
        {
            self.ents.get_mut(self.last).refs += 1;
            return (self.last, false);
        }
        let h = Self::hash(&self.seeds, e.src.global, e.sender);
        let found = self.idx.find(h, |&i| same(self.ents.get(i))).copied();
        if let Some(i) = found {
            self.ents.get_mut(i).refs += 1;
            self.last = i;
            return (i, false);
        }
        let i = self.ents.insert(SrcEnt {
            refs: 1,
            peer: peer.cloned(),
            ..e
        });
        let (ents, s) = (&self.ents, &self.seeds);
        self.idx.insert_unique(h, i, |&j| {
            let x = ents.get(j);
            Self::hash(s, x.src.global, x.sender)
        });
        self.last = i;
        (i, true)
    }
    pub fn release(&mut self, i: u32) -> Option<SrcEnt> {
        let e = self.ents.get_mut(i);
        e.refs -= 1;
        if e.refs > 0 {
            return None;
        }
        let h = Self::hash(&self.seeds, e.src.global, e.sender);
        if let Ok(o) = self.idx.find_entry(h, |&j| j == i) {
            o.remove();
        }
        self.last = NONE;
        Some(self.ents.remove(i))
    }
}

/// 用着某个下一跳的前缀(一张表里的)。
///
/// 只加不减的编号列表,每条递归路由约 4 字节,路由条目本身不用变大。路由删掉后编号留着,
/// 用的时候再核对;作废的超过一半就整理一次。所以列表里可能有多余的,但不会漏。
///
/// 重算进行中,开头 `pinned` 个是这一轮要走的,位置不能动;之后挂上来的路由用的已经是新结果,
/// 这一轮不用走,照常整理。对端在重算期间反复增删,列表也不会一直变长。
pub(crate) struct Users {
    pub table: TableId,
    /// 现有路由条数。
    pub live: u32,
    pub nets: Vec<u32>,
    pub pinned: usize,
    /// 表里大部分前缀都用它:不记清单,重算时走整张表(BIRD 一直是这样)。
    pub whole: bool,
    /// 正走着整张表,顺手重新收集;收完很少就换回清单,见 [`Users::settle`]。
    pub gather: bool,
}

/// 清单有这么长,才考虑换成走整张表。
const WIDE: usize = if cfg!(test) { 256 } else { 64 * 1024 };

impl Users {
    /// 作废的太多,该整理了。
    pub fn crowded(&self) -> bool {
        if self.whole && self.live == 0 {
            return true;
        }
        self.nets.len() - self.pinned > 2 * self.live as usize + 64
    }
    /// 占到表的一半以上就不记了。走清单的那一轮没完时不换。
    fn widen(&mut self, size: usize) {
        if self.nets.len() >= WIDE && self.pinned == 0 && self.live as usize * 2 > size {
            self.whole = true;
            self.nets = Vec::new();
        }
    }
    /// 走整张表时看到一个用着它的前缀。已经超过八分之一就不收了。
    pub fn collect(&mut self, net: u32, size: usize) {
        if self.gather {
            self.nets.push(net);
            self.settle(size, false);
        }
    }
    /// 不到八分之一才换回清单,离换出去的界线远,不会来回换。`done`:整张表走完了。
    pub fn settle(&mut self, size: usize, done: bool) {
        if !self.gather {
            return;
        }
        if self.nets.len() * 8 > size.max(WIDE) {
            self.gather = false;
            self.nets = Vec::new();
        } else if done {
            self.gather = false;
            self.whole = false;
        }
    }
}

/// 分片对一个递归下一跳的了解。
#[derive(Default)]
pub(crate) struct HostSlot {
    /// 本分片有属性用着它时持有。
    pub host: Option<Arc<Host>>,
    pub state: Option<Arc<HostState>>,
    /// 这一轮重算之前的结果,只给 `deterministic med` 比较旧路由用。
    pub prev: Option<Arc<HostState>>,
    /// 本分片用着它的路由条数。
    pub routes: u32,
    /// 结果变了,还没轮到重算。
    pub dirty: bool,
    /// 正在重算的这一轮包含它。
    pub active: bool,
    /// 下一跳 → 前缀的索引,按表分。
    pub users: SmallVec<[Users; 1]>,
}

impl HostSlot {
    /// 多了一条路由。`known`:这个前缀刚才就在列表里(同一来源换了属性)。
    /// `size`:这张表有多少前缀。
    pub fn link(&mut self, table: TableId, net: u32, known: bool, size: usize) {
        match self.users.iter_mut().find(|u| u.table == table) {
            Some(u) => {
                u.live += 1;
                if !known && (!u.whole || u.gather) {
                    u.nets.push(net);
                }
                if !u.whole {
                    u.widen(size);
                }
            }
            None => self.users.push(Users {
                table,
                live: 1,
                nets: vec![net],
                pinned: 0,
                whole: false,
                gather: false,
            }),
        }
    }
    /// 少了一条。返回真:作废的太多,该整理了。
    pub fn unlink(&mut self, table: TableId) -> bool {
        let Some(u) = self.users.iter_mut().find(|u| u.table == table) else {
            return false;
        };
        u.live -= 1;
        u.crowded()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::sync::taken;
    use std::net::Ipv4Addr;

    struct Rnd(u64);
    impl Rnd {
        fn n(&mut self, n: u64) -> u64 {
            self.0 = self.0.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            (self.0 >> 33) % n
        }
        fn words(&mut self, n: u64) -> Vec<u32> {
            // 取值范围小,好让列表重复
            (0..n).map(|_| self.n(3) as u32).collect()
        }
        fn attrs(&mut self) -> Arc<RouteAttrs> {
            let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::Blackhole, self.n(3) as u16);
            a.from = Some(Ipv4Addr::from(0xc000_0200 + self.n(4) as u32).into());
            let mut b = ExtBuilder::new();
            let bgp = |c| AttrCode::new(ProtoClass::Bgp, c);
            let raw: Vec<u8> = (0..self.n(40)).map(|_| self.n(4) as u8).collect();
            // 标志位各不相同,含未知属性常见的"可选、传递、不完整"
            let mut fl = || AttrFlags([0x40, 0x80, 0xc0, 0xe0][self.n(4) as usize]);
            let f: Vec<AttrFlags> = (0..8).map(|_| fl()).collect();
            let (len, lcs, ecs) = (self.n(9), self.n(7), self.n(7));
            b.push(bgp(1), f[0], AttrRef::U32(self.n(3) as u32));
            // 一半是规整的路径,一半是乱的(也得原样还回来)
            let mut path = Vec::new();
            for _ in 0..self.n(3) {
                let n = self.n(5);
                path.extend([1 + self.n(4) as u8, n as u8]);
                for _ in 0..n {
                    let bits = self.n(33) as u32;
                    let a = (u32::MAX as u64 >> (32 - bits.min(32))) as u32;
                    path.extend(
                        (a & 0x9e37_79b9u32.wrapping_mul(1 + self.n(3) as u32)).to_be_bytes(),
                    );
                }
            }
            let path = if self.n(2) == 0 { &raw } else { &path };
            b.push(bgp(2), f[1], AttrRef::AsPath(path));
            if self.n(4) == 0 {
                b.push(bgp(5), f[6], AttrRef::U32(100));
            }
            if self.n(4) > 0 {
                b.push(bgp(8), f[2], AttrRef::Clist(&self.words(len)));
            }
            if self.n(3) == 0 {
                let w: Vec<u64> = self.words(ecs).iter().map(|x| *x as u64).collect();
                b.push(bgp(16), f[3], AttrRef::Eclist(EcSlice::Plain(&w)));
            }
            if self.n(3) == 0 {
                let w: Vec<[u32; 3]> = self.words(lcs).iter().map(|x| [*x; 3]).collect();
                b.push(bgp(32), f[4], AttrRef::Lclist(&w));
            }
            for c in [77, 200] {
                if self.n(3) == 0 {
                    b.push(bgp(c), f[5], AttrRef::Opaque(&raw[..raw.len() / 2]));
                }
            }
            a.ext = b.finish();
            Arc::new(a)
        }
    }

    /// 逐字节相同:值、次序、标志位。
    /// 放掉一个引用并当场结清。
    fn drop_one(t: &mut Cold, h: u32) -> (u32, Option<Freed>) {
        let host = t.release(h);
        let mut freed = None;
        t.flush(|f| freed = Some(f));
        (host, freed)
    }
    fn exact(a: &RouteAttrs, b: &RouteAttrs) {
        assert_eq!(a, b);
        assert!(a.ext.items().eq(b.ext.items()));
    }

    /// 随机增删查,中途反复挑块搬紧、换缓存大小:取出来的始终与放进去的一字不差,
    /// 相同内容只存一份,删光后内容块和共享列表一点不剩。
    /// 每条路由一个标签栈时,公共部分照样只有一份,每条多占的只是标签本身;没有标签的一字节不多。
    #[test]
    fn labels_do_not_multiply_frames() {
        let hop = |labels: &[u32]| {
            let mut h = NextHop::new(Some("198.51.100.1".parse().unwrap()), IfIndex(1));
            h.labels = labels.iter().map(|l| Label(*l)).collect();
            h
        };
        let make = |k: u32, own: &[u32], recursive: bool| {
            let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::None, 100);
            if recursive {
                a.recursive = Some(Arc::new(Recursive {
                    table: TableId(0),
                    via: "203.0.113.1".parse().unwrap(),
                    ll: None,
                    labels: own.iter().map(|l| Label(*l)).collect(),
                }));
            } else {
                a.dest = Dest::Unicast([hop(own)].into_iter().collect());
            }
            a.put(AttrCode::BGP_MED, AttrFlags(0x80), AttrRef::U32(k));
            Arc::new(a)
        };
        const N: u32 = 20_000;
        for recursive in [false, true] {
            let mut size = Vec::new();
            for depth in [0usize, 1, 3, 10] {
                let store = Arc::new(Store::new(ahash::RandomState::new(), 1));
                let mut t = Cold::new(store.clone(), 0, 1);
                let own = |k: u32| {
                    (0..depth as u32)
                        .map(|d| (k * 7 + d) & 0xf_ffff)
                        .collect::<Vec<_>>()
                };
                let mut hs = Vec::new();
                for k in 0..N {
                    let a = make(k, &own(k), recursive);
                    let (h, fresh) = t
                        .intern(a.clone(), store.hash(&a), NONE, 0, |_| WORST)
                        .unwrap();
                    assert!(fresh);
                    // 再放一次认得出是同一份;标签差一点就不是
                    assert!(
                        !t.intern(a.clone(), store.hash(&a), NONE, 0, |_| WORST)
                            .unwrap()
                            .1
                    );
                    hs.push(h);
                }
                assert_eq!(read(&store.segs[0]).frames.ents.len(), 1, "{depth} 层");
                size.push(t.bytes());
                store.shared.tighten(true);
                let mut fresh = Cold::new(store.clone(), 0, 1);
                for (k, h) in hs.iter().enumerate() {
                    let want = make(k as u32, &own(k as u32), recursive);
                    assert_eq!(*fresh.open(*h).unwrap(), *want);
                    assert!(fresh.same(*h, &want));
                    if depth > 0 {
                        let mut other = own(k as u32);
                        other[depth - 1] ^= 1;
                        assert!(!fresh.same(*h, &make(k as u32, &other, recursive)));
                    }
                }
                fresh.flush(|_| {});
            }
            let per = |i: usize| (size[i] - size[0]) as f64 / N as f64;
            assert!(per(1) < 16.0 && per(2) < 24.0 && per(3) < 56.0, "{size:?}");
        }
    }

    /// 大量路由属性相同时,各分片不为每条路由去碰共用的锁和计数。
    ///
    /// 碰一次就要抢一次缓存行,分片越多越慢;曾因此让四个分片互相堵住几秒。量时间在忙的机器上
    /// 不准,所以数拿锁的次数。没有递归下一跳的单独算一种:漏掉的就是它。
    #[test]
    fn same_attrs_do_not_contend() {
        const SHARDS: usize = 4;
        const STEPS: u64 = 50;
        const ROUTES: u64 = 1024;
        let store = Arc::new(Store::new(ahash::RandomState::new(), SHARDS));
        let hop = Arc::new(HostState {
            version: 1,
            dest: Dest::Blackhole,
            igp_metric: 7,
        });
        for (host, hop) in [(NONE, None), (3, Some(&hop))] {
            let a = Arc::new(RouteAttrs::new(RtsSource::Bgp, Dest::None, 100));
            let hash = store.hash(&a);
            std::thread::scope(|s| {
                for me in 0..SHARDS {
                    let (store, a) = (store.clone(), &a);
                    s.spawn(move || {
                        let mut t = Cold::new(store, me, SHARDS);
                        // 属性一直有人用,步与步之间不会收回
                        let (keep, _) = t.intern(a.clone(), hash, host, 0, |_| WORST).unwrap();
                        let sent = t.open_with(keep, hop).unwrap();
                        let from = taken::get();
                        for _ in 0..STEPS {
                            for _ in 0..ROUTES {
                                // 换一份内容相同的:会话各自解析出来的不是同一个 Arc
                                let (h, fresh) = t
                                    .intern(Arc::new((**a).clone()), hash, host, 0, |_| WORST)
                                    .unwrap();
                                assert!(!fresh && h == keep);
                                assert!(t.take(h));
                                assert_eq!(t.host(h), host);
                                assert!(t.open(h).is_some());
                                assert!(Arc::ptr_eq(&t.open_with(h, hop).unwrap(), &sent));
                                t.release(h);
                            }
                            // 每条路由留着一个引用,这一步末尾才放
                            for _ in 0..ROUTES {
                                t.release(keep);
                            }
                            t.flush(|_| panic!("还有人用着"));
                        }
                        let per_step = (taken::get() - from) / STEPS;
                        let most = ROUTES / CREDIT as u64 + 4;
                        assert!(per_step <= most, "每步 {ROUTES} 条路由拿了 {per_step} 次锁");
                        t.release(keep);
                        t.flush(|_| {});
                    });
                }
            });
        }
        assert_eq!(Cold::new(store, 0, SHARDS).len(), (0, 0));
    }

    #[test]
    fn packed_attributes_survive_churn_and_moves() {
        packed_churn(1);
        packed_churn(4);
    }
    /// `n` 个分片轮流动手:一个放进去,由另一个放掉,编号换主人之后谁都不能拿到旧内容。
    fn packed_churn(n: usize) {
        let store = Arc::new(Store::new(ahash::RandomState::new(), n));
        let mut ts: Vec<Cold> = (0..n).map(|k| Cold::new(store.clone(), k, n)).collect();
        let mut r = Rnd(11);
        let mut live: Vec<(u32, Arc<RouteAttrs>, usize)> = Vec::new();
        let mut moving = vec![None; n];
        for step in 0..150_000u32 {
            let who = r.n(n as u64) as usize;
            let grow = step / 20_000 % 2 == 0;
            if live.is_empty() || r.n(10) < if grow { 7 } else { 3 } {
                let a = r.attrs();
                let hash = store.hash(&a);
                let (h, fresh) = ts[who].intern(a.clone(), hash, NONE, 0, |_| WORST).unwrap();
                exact(&ts[who].open(h).unwrap(), &a);
                exact(&ts[who].open_with(h, None).unwrap(), &a);
                if step % 64 == 0 {
                    assert_eq!(fresh, live.iter().all(|x| *x.1 != *a));
                }
                live.push((h, a, who));
            } else {
                let (h, _, by) = live.swap_remove(r.n(live.len() as u64) as usize);
                drop_one(&mut ts[by], h);
            }
            if let Some((h, a, by)) = live.get(r.n(live.len().max(1) as u64) as usize) {
                exact(&ts[*by].open(*h).unwrap(), a);
            }
            let t = &mut ts[who];
            match moving[who] {
                None if step % 3000 < n as u32 && t.compact() => moving[who] = t.start(),
                None => {}
                Some(at) => moving[who] = t.relocate(at, 7),
            }
            if step % 7000 == 0 {
                t.tighten(step % 2 == 0);
            }
            if step % 9973 == 0 {
                live.iter()
                    .for_each(|(h, a, by)| exact(&ts[*by].open(*h).unwrap(), a));
            }
        }
        assert!(ts.iter().all(|t| !t.has_lost()));
        for (h, _, by) in live.drain(..) {
            drop_one(&mut ts[by], h);
        }
        assert_eq!(ts[0].len(), (0, 0));
        for (s, p) in store.segs.iter().zip(&store.parts.0) {
            let (s, p) = (read(s), read(p));
            assert_eq!((s.text.bytes, p.mem.bytes), (0, 0));
            assert_eq!((s.frames.ents.len(), s.frames.bytes), (0, 0));
        }
    }

    /// 编号换过主人之后,谁都不能还拿着原来那份的属性、下一跳或选路用的数。
    ///
    /// 专挑最容易出错的样子:内容只有几种、哈希几乎都冲突、同样的内容配不同的下一跳,表反复清空、
    /// 压实(同一个编号马上又发出来),而且放掉它的和还记着它的不是同一个分片。
    #[test]
    fn reused_handles_never_show_the_old_owner() {
        for gens in [true, false] {
            NO_GENS.set(!gens);
            for mask in [0, 1, 7, u32::MAX] {
                for n in [1, 2, 4] {
                    reuse(mask, n);
                }
            }
        }
        NO_GENS.set(false);
    }
    fn reuse(mask: u32, n: usize) {
        let mut store = Store::new(ahash::RandomState::new(), n);
        store.mask = mask;
        let store = Arc::new(store);
        let mut ts: Vec<Cold> = (0..n).map(|k| Cold::new(store.clone(), k, n)).collect();
        let mut r = Rnd(mask as u64 * 31 + n as u64);
        let pool: Vec<_> = (0..6).map(|_| r.attrs()).collect();
        let hops: Vec<_> = (0..4)
            .map(|k| {
                Arc::new(HostState {
                    version: 1,
                    dest: Dest::Blackhole,
                    igp_metric: 100 + k,
                })
            })
            .collect();
        let pick = |a: &RouteAttrs| {
            let k = pool.iter().position(|x| **x == *a).unwrap() as u64;
            Picked {
                rank: k + 1,
                lost: k & 1 == 0,
                group: k & 2 == 0,
            }
        };
        // 对照:(编号, 内容, 下一跳, 归谁)
        type Live = (u32, Arc<RouteAttrs>, u32, usize);
        let check = |ts: &[Cold], x: &Live| {
            let (h, a, host, by) = x;
            let t = &ts[*by];
            assert_eq!(t.host(*h), *host, "下一跳");
            assert_eq!(t.brief(*h), (pick(a), *host), "选路用的数");
            exact(&t.open(*h).unwrap(), a);
            let hop = hops.get(*host as usize);
            let got = t.open_with(*h, hop).unwrap();
            assert!(got.ext.items().eq(a.ext.items()), "发出去的属性");
            assert_eq!(got.igp_metric, hop.map_or(a.igp_metric, |s| s.igp_metric));
        };
        let mut live: Vec<Live> = Vec::new();
        for step in 0..30_000u32 {
            let who = r.n(n as u64) as usize;
            // 每隔一阵清空一次;平时也只有几份
            let grow = step % 64 < 40;
            if grow && r.n(8) < 5 {
                let a = &pool[r.n(6) as usize];
                let host = [0, 1, 2, 3, NONE][r.n(5) as usize];
                let same = r.n(2) == 0;
                let given = if same {
                    a.clone()
                } else {
                    Arc::new((**a).clone())
                };
                let hash = store.hash(a);
                let (h, fresh) = ts[who].intern(given, hash, host, 0, pick).unwrap();
                let twin = live.iter().find(|x| *x.1 == **a && x.2 == host);
                assert_eq!(fresh, twin.is_none());
                assert!(twin.is_none_or(|x| x.0 == h));
                let x = (h, a.clone(), host, who);
                check(&ts, &x);
                live.push(x);
            } else if !live.is_empty() {
                let (h, _, host, by) = live.swap_remove(r.n(live.len() as u64) as usize);
                assert_eq!(drop_one(&mut ts[by], h).0, host);
            }
            if r.n(16) == 0 {
                live.iter().for_each(|x| check(&ts, x));
            }
            if r.n(32) == 0 && ts[who].compact() {
                let mut at = ts[who].start();
                while let Some(x) = at {
                    at = ts[who].relocate(x, 3);
                }
            }
        }
        assert!(ts.iter().all(|t| !t.has_lost()));
        // 各分片真的同时动手,各自核对自己的
        for x in live.drain(..) {
            drop_one(&mut ts[x.3], x.0);
        }
        std::thread::scope(|s| {
            for (me, mut t) in ts.drain(..).enumerate() {
                let (pool, store, check, pick) = (&pool, &store, &check, &pick);
                s.spawn(move || {
                    let mut r = Rnd(me as u64 + 77);
                    let mut live: Vec<Live> = Vec::new();
                    for step in 0..6_000u32 {
                        if step % 64 < 40 && live.len() < 24 {
                            let a = &pool[r.n(6) as usize];
                            let host = [0, 1, 2, 3, NONE][r.n(5) as usize];
                            let hash = store.hash(a);
                            let (h, _) = t.intern(a.clone(), hash, host, 0, pick).unwrap();
                            live.push((h, a.clone(), host, 0));
                        } else if !live.is_empty() {
                            let x = live.swap_remove(r.n(live.len() as u64) as usize);
                            assert_eq!(t.release(x.0), x.2);
                        }
                        if step % 8 == 0 {
                            t.flush(|_| ());
                            let one = std::slice::from_ref(&t);
                            live.iter().for_each(|x| check(one, x));
                        }
                    }
                    live.iter().for_each(|x| {
                        t.release(x.0);
                    });
                    t.flush(|_| ());
                });
            }
        });
        assert_eq!(Cold::new(store, 0, n).len(), (0, 0));
    }

    /// 两个分片只存一份,解开之后是同一个 `Arc`;哈希相同而内容不同的不会混。
    #[test]
    fn shards_share_decoded_attributes() {
        let store = Arc::new(Store::new(ahash::RandomState::new(), 2));
        let sh = &store.shared;
        let mut t: Vec<Cold> = (0..2).map(|k| Cold::new(store.clone(), k, 2)).collect();
        let mut r = Rnd(3);
        let a = r.attrs();
        let hash = store.hash(&a);
        let hs: Vec<u32> = t
            .iter_mut()
            .map(|t| t.intern(a.clone(), hash, NONE, 0, |_| WORST).unwrap().0)
            .collect();
        assert_eq!((hs[0], t[0].len().0), (hs[1], 1), "只存一份");
        let open = |t: &Cold, h| t.open_with(h, None).unwrap();
        let (x, y) = (open(&t[0], hs[0]), open(&t[1], hs[1]));
        assert!(Arc::ptr_eq(&x, &y));
        let st = || {
            Arc::new(HostState {
                version: 1,
                dest: Dest::Blackhole,
                igp_metric: 7,
            })
        };
        let (one, two) = (st(), st());
        let f = |t: &Cold, h, s| t.open_with(h, Some(s)).unwrap();
        let (p, q) = (f(&t[0], hs[0], &one), f(&t[1], hs[1], &one));
        assert!(Arc::ptr_eq(&p, &q) && p.igp_metric == 7);
        assert!(
            !Arc::ptr_eq(&p, &f(&t[0], hs[0], &two)),
            "版本号一样也不是同一份结果"
        );
        // 内存紧张:清空,照样能用
        sh.tighten(true);
        assert!(sh.slots.iter().all(|s| lock(s).is_none()));
        t[1].tighten(true);
        exact(&open(&t[1], hs[1]), &x);
        assert!(sh.slots.iter().all(|s| lock(s).is_none()));
        assert_eq!(drop_one(&mut t[0], hs[0]).1, None);
        assert!(drop_one(&mut t[1], hs[1]).1.is_some());
        // 最后一个引用放掉,缓存里也不留:编号马上会给别人
        sh.tighten(false);
        t[1].tighten(false);
        let (h, _) = t[0].intern(x.clone(), hash, NONE, 0, |_| WORST).unwrap();
        f(&t[0], h, &one);
        assert!(sh
            .with(h, |x| x.base.is_some() && x.full.is_some())
            .unwrap());
        drop_one(&mut t[0], h);
        assert!(sh.with(h, |_| ()).is_none());
    }

    /// 内容坏了、编号作废了,都给不出属性,而不是给出别的东西。
    #[test]
    fn unreadable_attributes_are_never_guessed() {
        let mut t = Cold::new(Arc::new(Store::new(ahash::RandomState::new(), 1)), 0, 1);
        let mut r = Rnd(5);
        let mut add = |t: &mut Cold| {
            let a = r.attrs();
            let hash = t.store.hash(&a);
            (t.intern(a.clone(), hash, NONE, 0, |_| WORST).unwrap().0, a)
        };
        let (bad, _) = add(&mut t);
        let (good, a) = add(&mut t);
        t.corrupt(bad);
        assert!(t.open(bad).is_none() && t.is_lost(bad));
        exact(&t.open(good).unwrap(), &a);
        // 释放之后同一格给了别人:旧编号仍然取不到,放一次也碰不到新主人
        drop_one(&mut t, good);
        let (new, b) = add(&mut t);
        assert_eq!(pack::index(new), pack::index(good));
        assert!(t.open(good).is_none());
        assert_eq!(drop_one(&mut t, good), (NONE, None));
        exact(&t.open(new).unwrap(), &b);
    }
}
