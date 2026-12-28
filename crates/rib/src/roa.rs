//! ROA 表的只读快照,给过滤器里的 `roa_check()` 用。
//!
//! 按前缀的高位分成许多小桶,改动只复制碰到的桶,读的一方拿着整份 `Arc` 不用锁。
//!
//! 分两层。底层跟着表走,由后台线程维护。可是 ROA 要在分片里排队,路由却是一收到就过滤:只有底层的话,
//! 先收到的 ROA 会赶不上后收到的路由;没开 `import table` 的通道又不会重判,放过去的无效路由就一直留着。
//! 所以新增的 ROA 在收下的那一刻先放进上层,当场生效(BIRD 也是收到就进表)。等它们走完原路、进了底层,
//! 上层整代丢掉,不必逐条核对:该在的底层已经有了,没被收下的、又撤掉的自然就没了。
//!
//! 撤销只走原路,所以会晚一点生效。
//!
//! ASPA 表(`aspa_check()`)也走这一套,只是快照里存的不一样,见 [`crate::aspa`]。

use crate::api::{RibHooks, TableConfig};
use crate::aspa::{AspaLayers, AspaMap, AspaRec};
use crate::export::{RouteOut, SubQueue};
use crate::mailbox::Mailbox;
use crate::shard::{Msg, Urgent};
use crate::slab::PagedBits;
use crate::sync::{lock, Mutex};
use crate::wave::Tagged;
use rbird_core::*;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::*};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

const BUCKETS: usize = 1024;
/// 估内存时一条按这么多字节算(IPv6 的)。
const COST: usize = 13;

/// 地址左对齐成 4 个字,IPv4 只用第一个。
type Addr = [u32; 4];

/// 一条 ROA:(前缀长度, 地址, AS 号, 最大长度)。桶里按这个次序排。
type Roa<A> = (u8, A, u32, u8);

/// 一百万条常驻,所以分三列存,v4 每条 9 字节、v6 13 字节,每列只比需要的略长。
#[derive(Clone)]
struct Bucket<A> {
    /// 各种前缀长度到哪儿为止:(长度, 这一段的末尾),按长度升序,没有空段。
    /// 查的时候只在一段的地址列里二分,不必每种长度都把整桶找一遍。
    ends: Vec<(u8, u32)>,
    addr: Vec<A>,
    asn: Vec<u32>,
    max: Vec<u8>,
}
impl<A> Default for Bucket<A> {
    fn default() -> Self {
        Self {
            ends: Vec::new(),
            addr: Vec::new(),
            asn: Vec::new(),
            max: Vec::new(),
        }
    }
}
impl<A: RoaAddr> Bucket<A> {
    /// 第 `s` 段从哪儿开始。
    fn start(&self, s: usize) -> usize {
        s.checked_sub(1).map_or(0, |p| self.ends[p].1 as usize)
    }
    /// 一条在哪儿:(属于第几段或该插在第几段, 那段的起止, 位置, 在不在)。
    fn find(&self, (l, a, asn, max): Roa<A>) -> (Result<usize, usize>, usize, usize, usize, bool) {
        let seg = self.ends.binary_search_by_key(&l, |e| e.0);
        let (Ok(s) | Err(s)) = seg;
        let from = self.start(s);
        let to = seg.map_or(from, |s| self.ends[s].1 as usize);
        let mut i = from + self.addr[from..to].partition_point(|x| *x < a);
        while i < to && self.addr[i] == a && (self.asn[i], self.max[i]) < (asn, max) {
            i += 1;
        }
        let here = i < to && (self.addr[i], self.asn[i], self.max[i]) == (a, asn, max);
        (seg, from, to, i, here)
    }
    /// 这里有的,`o` 里都有。
    fn within(&self, o: &Self) -> bool {
        let mut from = 0;
        self.ends.iter().all(|&(l, to)| {
            let mut run = from..to as usize;
            from = to as usize;
            run.all(|i| o.find((l, self.addr[i], self.asn[i], self.max[i])).4)
        })
    }
    fn set(&mut self, r: Roa<A>, on: bool) {
        let (l, a, asn, max) = r;
        let (seg, from, to, i, here) = self.find(r);
        let (Ok(s) | Err(s)) = seg;
        match (here, on) {
            (false, true) => {
                self.insert(i, (l, a, asn, max));
                if seg.is_err() {
                    self.ends.insert(s, (l, from as u32));
                }
                self.ends[s..].iter_mut().for_each(|e| e.1 += 1);
            }
            (true, false) => {
                self.addr.remove(i);
                self.asn.remove(i);
                self.max.remove(i);
                self.ends[s..].iter_mut().for_each(|e| e.1 -= 1);
                if to - from == 1 {
                    self.ends.remove(s);
                }
            }
            _ => {}
        }
    }
    fn insert(&mut self, i: usize, (_, a, asn, max): Roa<A>) {
        let n = self.addr.len();
        if n == self.addr.capacity() {
            // 逐条加进来也不每次搬家,又不像翻倍那样空出一半
            let more = 8 + n / 16;
            self.addr.reserve_exact(more);
            self.asn.reserve_exact(more);
            self.max.reserve_exact(more);
        }
        self.addr.insert(i, a);
        self.asn.insert(i, asn);
        self.max.insert(i, max);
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
/// 不长于 /64 的 IPv6,只要前 64 位。
impl RoaAddr for u64 {
    const SPLIT: u8 = 32;
    fn top(self) -> u32 {
        (self >> 32) as u32
    }
    fn mask(self, l: u8) -> Self {
        match l {
            0 => 0,
            l => self & (u64::MAX << (64 - l.min(64) as u32)),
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
        self.slot(r.1, r.0).set(r, on);
    }
    fn within(&self, o: &Self) -> bool {
        let same = |a: &Arc<Bucket<A>>, b: &Arc<Bucket<A>>| Arc::ptr_eq(a, b) || a.within(b);
        same(&self.short, &o.short) && self.b.iter().zip(&o.b).all(|(a, b)| same(a, b))
    }
    /// `net_roa_check()`
    fn check(&self, a: A, plen: u8, asn: u32) -> RoaResult {
        let mut any = false;
        for b in [&*self.short, &*self.b[bucket(a.top())]] {
            let mut from = 0;
            for &(l, to) in b.ends.iter().take_while(|e| e.0 <= plen) {
                let (m, to) = (a.mask(l), to as usize);
                let at = from + b.addr[from..to].partition_point(|x| *x < m);
                from = to;
                for i in (at..to).take_while(|i| b.addr[*i] == m) {
                    any = true;
                    if asn != 0 && b.asn[i] == asn && b.max[i] >= plen {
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
    Aspa(AspaMap),
}
#[derive(Clone, Default)]
pub(crate) struct SetV4(Set<u32>);
#[derive(Clone, Default)]
pub(crate) struct SetV6 {
    s: Set<u64>,
    /// 长于 /64 的,很少见。
    long: Set<Addr>,
}

fn words(p: &Prefix6) -> Addr {
    let v = p.bits();
    [
        (v >> 96) as u32,
        (v >> 64) as u32,
        (v >> 32) as u32,
        v as u32,
    ]
}

fn high(p: &Prefix6) -> u64 {
    (p.bits() >> 64) as u64
}

impl RoaSnap {
    fn new(t: NetType) -> Self {
        match t {
            NetType::Roa6 => Self::V6(SetV6::default()),
            NetType::Aspa => Self::Aspa(AspaMap::default()),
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
            ) => s.0.set((prefix.plen(), prefix.bits(), *asn, *max_len), on),
            (
                Self::V6(s),
                Net::Roa6 {
                    prefix,
                    max_len,
                    asn,
                },
            ) => match prefix.plen() {
                l @ 0..=64 => s.s.set((l, high(prefix), *asn, *max_len), on),
                l => s.long.set((l, words(prefix), *asn, *max_len), on),
            },
            _ => {}
        }
    }
    /// 这里有的,`o` 里都有。
    fn within(&self, o: &Self) -> bool {
        match (self, o) {
            (Self::V4(a), Self::V4(b)) => a.0.within(&b.0),
            (Self::V6(a), Self::V6(b)) => a.s.within(&b.s) && a.long.within(&b.long),
            (Self::Aspa(a), Self::Aspa(b)) => a.within(b),
            _ => false,
        }
    }
    fn aspa(&self) -> Option<&AspaMap> {
        match self {
            Self::Aspa(m) => Some(m),
            _ => None,
        }
    }
    pub fn check(&self, n: &Net, asn: u32) -> RoaResult {
        match (self, n) {
            (Self::V4(s), Net::Ip4(p)) => s.0.check(p.bits(), p.plen(), asn),
            (Self::V6(s), Net::Ip6(p)) => {
                let a = s.s.check(high(p), p.plen(), asn);
                if p.plen() <= 64 || a == RoaResult::Valid {
                    return a;
                }
                match s.long.check(words(p), p.plen(), asn) {
                    RoaResult::Unknown => a,
                    b => b,
                }
            }
            _ => RoaResult::Unknown,
        }
    }
}

/// 过滤器看的:底层,加上提前生效的两代。
pub(crate) struct RoaView {
    base: RoaSnap,
    early: [Option<RoaSnap>; 2],
}
impl RoaView {
    /// 不是 ASPA 表时是空的。
    pub fn aspa(&self) -> AspaLayers<'_> {
        let [now, old] = &self.early;
        AspaLayers([
            now.as_ref().and_then(RoaSnap::aspa),
            old.as_ref().and_then(RoaSnap::aspa),
            self.base.aspa(),
        ])
    }
    /// 各层合起来看:哪层说有效就是有效,有一层盖得住就不算未知。
    pub fn check(&self, n: &Net, asn: u32) -> RoaResult {
        let mut r = self.base.check(n, asn);
        for e in self.early.iter().flatten() {
            if r == RoaResult::Valid {
                break;
            }
            match e.check(n, asn) {
                RoaResult::Unknown => {}
                x => r = x,
            }
        }
        r
    }
}

/// 提前生效的一代。
struct Gen {
    snap: RoaSnap,
    /// 往里放过、还没送完的那几轮。
    open: Vec<u64>,
    /// 送完的各轮里最晚的标记:过了它,这一代就都在底层里了。
    mark: u64,
    /// 往里放过多少条,估内存用(重复的也算)。
    len: usize,
}
impl Gen {
    fn new(snap: RoaSnap) -> Self {
        Self {
            snap,
            open: Vec::new(),
            mark: 0,
            len: 0,
        }
    }
    fn unused(&self) -> bool {
        self.mark == 0 && self.open.is_empty()
    }
}

struct Layers {
    base: RoaSnap,
    /// 正在攒的,和等着标记过去的。只留两代:标记一直有新的来,攒在一起就永远丢不掉。
    now: Gen,
    old: Option<Gen>,
    /// 发到第几轮、第几个标记。
    round: u64,
    mark: u64,
    empty: RoaSnap,
    mem: Arc<MemAccount>,
    /// 表删了。订阅编号会给别人用,再放标记就放到别人那里去了。
    closed: bool,
}
impl Layers {
    fn view(&self) -> RoaView {
        let of = |g: &Gen| (!g.unused()).then(|| g.snap.clone());
        RoaView {
            base: self.base.clone(),
            early: [of(&self.now), self.old.as_ref().and_then(of)],
        }
    }
    /// 往正在攒的这一代里放之前:记下是哪一轮的,还没有编号就给一个。
    fn join(&mut self, round: &mut Option<u64>) -> u64 {
        let r = round.unwrap_or(self.round + 1);
        // 新的一轮肯定不在里头,不用找
        if round.is_none() || !self.now.open.contains(&r) {
            self.now.open.push(r);
        }
        self.round = self.round.max(r);
        *round = Some(r);
        r
    }
    fn account(&self) {
        let n = self.now.len + self.old.as_ref().map_or(0, |g| g.len);
        self.mem.store(n * COST);
    }
    /// 前一代没了,正在攒的接上,开始等标记。
    fn turn(&mut self) {
        if self.old.is_none() && !self.now.unused() {
            let next = Gen::new(self.empty.clone());
            self.old = Some(std::mem::replace(&mut self.now, next));
        }
    }
    /// 各分片都过了第 `m` 个标记。返回(丢掉过没有, 丢掉的里有没有底层没有的)。
    fn passed(&mut self, m: u64) -> (bool, bool) {
        let (mut any, mut lost) = (false, false);
        while let Some(g) = self.old.take_if(|g| g.open.is_empty() && g.mark <= m) {
            any = true;
            lost |= !g.snap.within(&self.base);
            self.turn();
        }
        (any, lost)
    }
}

type Shards = [Arc<Mailbox<Tagged<Urgent>, Tagged<Msg>>>];

/// 发布出去的快照。
pub(crate) struct RoaTable {
    pub version: AtomicU64,
    cur: RwLock<Arc<RoaView>>,
    /// 改的一方在这把锁里算好新的一份,再换上去:过滤的线程只在换的那一下碰得到锁。
    layers: Mutex<Layers>,
    pub closed: AtomicBool,
    /// 起动以来首次还没收齐,见 `recheck.rs`。
    pub filling: AtomicBool,
    net_type: NetType,
}

impl RoaTable {
    fn new(net_type: NetType, mem: Arc<MemAccount>) -> Self {
        let empty = RoaSnap::new(net_type);
        let l = Layers {
            base: empty.clone(),
            now: Gen::new(empty.clone()),
            old: None,
            round: 0,
            mark: 0,
            empty,
            mem,
            closed: false,
        };
        Self {
            version: AtomicU64::new(1),
            cur: RwLock::new(Arc::new(l.view())),
            layers: Mutex::new(l),
            closed: AtomicBool::new(false),
            filling: AtomicBool::new(false),
            net_type,
        }
    }
    /// 拿 `net` 来查,答案会不会随表变。地址族对不上的永远是"未知"。
    pub fn answers(&self, net: &Net) -> bool {
        !matches!(
            (net, self.net_type),
            (Net::Ip4(_), NetType::Roa6) | (Net::Ip6(_), NetType::Roa4)
        )
    }
    pub fn get(&self) -> Arc<RoaView> {
        self.cur
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
    fn show(&self, l: &Layers) {
        let v = Arc::new(l.view());
        // 旧的那份可能要释放一大片,放开锁再做
        let old = std::mem::replace(
            &mut *self.cur.write().unwrap_or_else(PoisonError::into_inner),
            v,
        );
        self.version.fetch_add(1, Release);
        drop(old);
    }
    /// 排着等进表的能不能压紧了放,见 [`crate::ahead`]。
    pub fn packs(&self) -> bool {
        self.net_type != NetType::Aspa
    }
    /// 同 [`early`](Self::early),ASPA 的。
    pub fn early_aspa(&self, mut round: Option<u64>, new: Vec<AspaRec>) -> u64 {
        let mut g = lock(&self.layers);
        let l = &mut *g;
        let r = l.join(&mut round);
        l.now.len += new.iter().map(AspaRec::weight).sum::<usize>();
        if let RoaSnap::Aspa(m) = &mut l.now.snap {
            new.into_iter().for_each(|x| m.put(x));
        }
        l.account();
        self.show(l);
        r
    }
    /// 这些 ROA 当场生效。`round` 是上次给的那一轮,头一次给 `None`;返回这一轮的编号,
    /// 送完之后用它放标记([`hand_in`](Self::hand_in))。
    pub fn early(&self, round: Option<u64>, nets: &[Net]) -> u64 {
        let mut r = round;
        self.early_all([(&mut r, nets)].into_iter());
        r.unwrap_or_default()
    }
    /// 同上,几轮一起换上去。
    pub fn early_all<'a>(&self, new: impl Iterator<Item = (&'a mut Option<u64>, &'a [Net])>) {
        let mut g = lock(&self.layers);
        let l = &mut *g;
        for (round, nets) in new {
            l.join(round);
            for n in nets {
                l.now.snap.set(n, true);
            }
            l.now.len += nets.len();
        }
        l.account();
        self.show(l);
    }
    /// 第 `round` 轮都送进分片了。
    pub fn hand_in(&self, shards: &Shards, sub: u32, round: u64) {
        let mut l = lock(&self.layers);
        let m = Self::put_mark(&mut l, shards, sub);
        let Layers { now, old, .. } = &mut *l;
        for g in [Some(now), old.as_mut()].into_iter().flatten() {
            if let Some(i) = g.open.iter().position(|x| *x == round) {
                g.open.swap_remove(i);
                g.mark = m;
            }
        }
        l.turn();
    }
    /// 放一个标记,返回编号。
    fn mark(&self, shards: &Shards, sub: u32) -> u64 {
        Self::put_mark(&mut lock(&self.layers), shards, sub)
    }
    /// 编号的次序和放进各分片的次序必须一致,所以要拿着锁放。
    fn put_mark(l: &mut Layers, shards: &Shards, sub: u32) -> u64 {
        if l.closed {
            return l.mark;
        }
        l.mark += 1;
        for s in shards {
            s.push_control(Msg::Mark(sub, l.mark));
        }
        l.mark
    }
    /// 底层换新(没变就是 `None`),各分片都过了第 `m` 个标记:过了的那代在同一次发布里丢掉,
    /// 中间不会漏一下。
    ///
    /// 返回过滤器看到的有没有少掉什么:加了马上又撤的,底层从头到尾没变过,这期间收到的路由却已经
    /// 照它判了,要和底层变了一样通知。
    fn settle(&self, base: Option<RoaSnap>, m: u64) -> bool {
        let mut l = lock(&self.layers);
        let new = base.is_some();
        if let Some(b) = base {
            l.base = b;
        }
        let (any, lost) = l.passed(m);
        if new || any {
            l.account();
            self.show(&l);
        }
        lost
    }
    /// 删表。
    pub fn close(&self) {
        lock(&self.layers).closed = true;
        self.closed.store(true, Relaxed);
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
    passed: Box<[u64]>,
}

impl RoaBuild {
    pub fn new(
        id: TableId,
        cfg: Arc<TableConfig>,
        q: Arc<SubQueue>,
        shards: Vec<Arc<Mailbox<Tagged<Urgent>, Tagged<Msg>>>>,
        mem: Arc<MemAccount>,
    ) -> (Self, Arc<RoaTable>) {
        let work = RoaSnap::new(cfg.net_type);
        let out = Arc::new(RoaTable::new(cfg.net_type, mem));
        let b = Self {
            id,
            cfg,
            work,
            out: out.clone(),
            q,
            seen: shards.iter().map(|_| PagedBits::default()).collect(),
            marks: Vec::new(),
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
        let m = self.out.mark(&self.shards, self.q.id);
        self.marks.push((m, s));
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
                if let (Net::Aspa(asn), RoaSnap::Aspa(m)) = (n.net, &mut self.work) {
                    let of = |r: &RouteOut| {
                        let a = &b.attrs.get(r.at as usize)?.0;
                        AspaRec::of(asn, (r.sender, r.src.global), a)
                    };
                    self.dirty |= m.replace(asn, n.routes.iter().filter_map(of).collect());
                    continue;
                }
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
        // 提前生效的那些放的标记也在里头。它们不算有人在等:不然每收一轮 ROA,开了 `import table`
        // 的通道就要跳过安静期重载一次
        let passed = self.passed.iter().copied().min().unwrap_or(0);
        let dirty = std::mem::take(&mut self.dirty);
        let lost = self.out.settle(dirty.then(|| self.work.clone()), passed);
        if dirty || lost {
            self.last = Instant::now();
            self.first.get_or_insert(self.last);
        }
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

    /// 提前生效的走完原路才丢;丢掉和底层换新是同一次发布。慢的一轮没送完,它放的不能丢;快的一轮
    /// 不停地来,前面那代也丢得掉。
    #[test]
    fn early_ones_stay_until_the_table_has_them() {
        use RoaResult::*;
        let r = |k: u8| roa(&format!("198.51.{k}.0"), 24, 24, 1);
        let n = |k: u8| net(&format!("198.51.{k}.0"), 24);
        let t = RoaTable::new(NetType::Roa4, Arc::default());
        let at = |k: u8| t.get().check(&n(k), 1);
        let slow = t.early(None, &[r(1)]);
        assert_eq!((at(1), at(2)), (Valid, Unknown));
        let fast = t.early(None, &[r(2)]);
        assert_ne!(slow, fast);
        t.hand_in(&[], 0, fast);
        t.settle(None, 1);
        assert_eq!((at(1), at(2)), (Valid, Valid), "同一代里还有没送完的");
        t.early(Some(slow), &[r(3)]);
        t.hand_in(&[], 0, slow);
        // 底层只收下了 1、3;2 没被收下
        let mut base = RoaSnap::new(NetType::Roa4);
        base.set(&r(1), true);
        base.set(&r(3), true);
        t.settle(Some(base.clone()), 1);
        assert_eq!((at(1), at(2), at(3)), (Valid, Valid, Valid));
        t.settle(None, 2);
        assert_eq!((at(1), at(2), at(3)), (Valid, Unknown, Valid));
        // 迟到的撤销只动底层,碰不到后来提前生效的
        let again = t.early(None, &[r(1)]);
        base.set(&r(1), false);
        t.settle(Some(base.clone()), 2);
        assert_eq!(at(1), Valid);
        t.hand_in(&[], 0, again);
        base.set(&r(1), true);
        t.settle(Some(base), 3);
        assert_eq!(at(1), Valid);
        // 后来的不停,先来的也丢得掉
        for k in 0..50 {
            let x = t.early(None, &[r(100 + k)]);
            t.hand_in(&[], 0, x);
            t.settle(None, u64::from(k) + 3);
        }
        assert_eq!((at(100), at(140)), (Unknown, Unknown));
        t.settle(None, 53);
        let v = t.get();
        assert!(v.early.iter().all(Option::is_none), "全走完了,上层是空的");
    }

    /// 一轮跨着两代:两代记的是同一个标记,前一代丢了也要发布,没被收下的才会从过滤器眼前消失。
    #[test]
    fn a_round_across_two_generations_is_dropped_and_shown() {
        use RoaResult::*;
        let r = |k: u8| roa(&format!("198.51.{k}.0"), 24, 24, 1);
        let t = RoaTable::new(NetType::Roa4, Arc::default());
        let at = |k: u8| t.get().check(&net(&format!("198.51.{k}.0"), 24), 1);
        let long = t.early(None, &[r(1)]);
        // 别人送完一轮,把攒着的这一代推成"等标记的"
        let other = t.early(None, &[r(2)]);
        t.hand_in(&[], 0, other);
        t.early(Some(long), &[r(3)]);
        t.hand_in(&[], 0, long);
        assert_eq!((at(1), at(2), at(3)), (Valid, Valid, Valid));
        assert!(t.settle(None, 2), "丢掉的底层都没有,要当成变了");
        assert_eq!((at(1), at(2), at(3)), (Unknown, Unknown, Unknown));
        assert!(!t.settle(None, 2));
        // 底层已经有的,丢掉不算变
        let x = t.early(None, &[r(4)]);
        t.hand_in(&[], 0, x);
        let mut base = RoaSnap::new(NetType::Roa4);
        base.set(&r(4), true);
        assert!(!t.settle(Some(base), 3));
        assert_eq!(at(4), Valid);
    }

    /// 表删了以后才放手的句柄,不能往分片里放标记:编号可能已经是别人的。
    #[test]
    fn a_deleted_table_sends_no_marks() {
        let mb = [Arc::new(Mailbox::new(8))];
        let t = RoaTable::new(NetType::Roa4, Arc::default());
        let x = t.early(None, &[roa("198.51.100.0", 24, 24, 1)]);
        t.close();
        t.hand_in(&mb, 7, x);
        t.mark(&mb, 7);
        assert!(mb[0].is_empty());
    }

    /// 两层分别只知道一部分时,合起来的结果与放在一层里一样。
    #[test]
    fn layers_answer_like_one_table() {
        let mut x = 11u64;
        let mut below = |n: u32| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as u32 % n
        };
        for _ in 0..300 {
            let new = || RoaSnap::new(NetType::Roa4);
            let mut one = new();
            let mut v = RoaView {
                base: new(),
                early: [Some(new()), Some(new())],
            };
            for _ in 0..8 {
                let l = 20 + below(5) as u8;
                let a = std::net::Ipv4Addr::from(0xc633_0000 | below(16) << 8);
                let r = roa(&a.to_string(), l, l + below(3) as u8, 1 + below(3));
                one.set(&r, true);
                let [a, b] = &mut v.early;
                let to = match below(3) {
                    0 => &mut v.base,
                    1 => a.as_mut().unwrap(),
                    _ => b.as_mut().unwrap(),
                };
                to.set(&r, true);
            }
            for k in 0..16u32 {
                let a = std::net::Ipv4Addr::from(0xc633_0000 | k << 8);
                for (l, asn) in [(24, 0), (24, 1), (24, 2), (25, 3), (22, 1)] {
                    let n = net(&a.to_string(), l);
                    assert_eq!(v.check(&n, asn), one.check(&n, asn), "{n} {asn}");
                }
            }
        }
    }

    /// 随机增删,与逐条比对的笨办法一致;长短前缀、几条盖住同一地址、长于 /64 的都有。
    #[test]
    fn agrees_with_a_plain_list() {
        let mut x = 7u64;
        let mut below = |n: u32| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as u32 % n
        };
        for v6 in [false, true] {
            let mut s = RoaSnap::new(if v6 { NetType::Roa6 } else { NetType::Roa4 });
            let mut all: Vec<(Net, u8, u8, u32)> = Vec::new();
            for step in 0..6000 {
                let l = match (v6, below(6)) {
                    (false, _) => 6 + below(27) as u8,
                    (true, 0) => 60 + below(69) as u8,
                    (true, _) => 20 + below(45) as u8,
                };
                // 地址挤在一起,好让它们互相盖住
                let a = (0x2001_0db8 + below(3)) as u128;
                let a = a << 96
                    | (below(4) as u128) << 80
                    | (below(2) as u128) << 62
                    | below(4) as u128;
                let addr: std::net::IpAddr = if v6 {
                    std::net::Ipv6Addr::from(a).into()
                } else {
                    std::net::Ipv4Addr::from(0xc000_0000 | below(3) << 16 | below(8) << 7).into()
                };
                let (asn, name) = (below(4), addr.to_string());
                let top = if v6 { 128 } else { 32 };
                if step % 3 == 0 {
                    let n = net(&name, l);
                    let cover: Vec<_> = all.iter().filter(|r| covers(&r.0, &n)).collect();
                    let want = match cover.iter().any(|r| asn != 0 && r.3 == asn && r.2 >= l) {
                        true => RoaResult::Valid,
                        _ if cover.is_empty() => RoaResult::Unknown,
                        _ => RoaResult::Invalid,
                    };
                    assert_eq!(s.check(&n, asn), want, "{n:?} {asn}");
                    continue;
                }
                let max = (l as u32 + below(5)).min(top) as u8;
                let (n, r) = (net(&name, l), roa(&name, l, max, asn));
                let at = all.iter().position(|x| *x == (n, l, max, asn));
                let on = below(5) > 0 || all.len() < 50;
                s.set(&r, on);
                match (at, on) {
                    (None, true) => all.push((n, l, max, asn)),
                    (Some(i), false) => drop(all.swap_remove(i)),
                    _ => {}
                }
            }
            assert!(all.len() > 100, "{}", all.len());
        }
    }
    fn covers(a: &Net, b: &Net) -> bool {
        match (a, b) {
            (Net::Ip4(a), Net::Ip4(b)) => a.contains(*b),
            (Net::Ip6(a), Net::Ip6(b)) => a.contains(*b),
            _ => false,
        }
    }
}
