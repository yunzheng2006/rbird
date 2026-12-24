//! 分片的属性表:刚来的原样放着,一阵子没变的才压。
//!
//! 整表装入、整表换属性时每份属性都是新的,边收边压要多花近一倍的时间;零散更新改到的也多半是
//! 刚改过的那些前缀。所以新来的按原样放在本分片(查重、比较、取用都不用解),过了
//! [`Tuning::pack_after`](crate::Tuning) 还在用的,由分片线程闲着时搬进压过的那份
//! ([`Cold`](crate::tabs::Cold)),引用着它的路由跟着换编号。
//!
//! 同一份内容可能两边各有一份(压过之后对端又原样发来),所以判断"没变"不能只比编号,要用
//! [`AttrTab::equal`]。

use crate::host::HostState;
use crate::index::Index;
use crate::slab::{Slab, Slot, NONE};
use crate::tabs::{Cold, Cursor, Freed, Open, Picked, Store};
use rbird_core::*;
use std::cell::RefCell;
use std::sync::Arc;

/// 编号带这一位的是还没压的。
const WARM: u32 = 1 << 31;
pub(crate) fn is_warm(h: u32) -> bool {
    h & WARM != 0 && h != NONE
}

/// 一份没压的属性。递归路由存的是没填解析结果的那份。
#[derive(Default)]
struct Ent {
    arc: Option<Arc<RouteAttrs>>,
    hash: u32,
    refs: u32,
    host: u32,
    owner: u32,
    rank: [u32; 2],
    /// 已经压好的那份,替它拿着一个引用;还没压为 `NONE`。
    to: u32,
    lost: bool,
    group: bool,
}
impl Ent {
    fn pick(&self) -> Picked {
        Picked {
            rank: (self.rank[0] as u64) << 32 | self.rank[1] as u64,
            lost: self.lost,
            group: self.group,
        }
    }
}
impl Slot for Ent {
    fn link(&self) -> u32 {
        self.hash
    }
    fn set_link(&mut self, v: u32) {
        self.hash = v
    }
    fn dead(&self) -> bool {
        self.arc.is_none()
    }
}

/// 一份属性大约占多少内存:本体、`Arc` 头、扩展属性块、分配器开销、表项。
fn cost(a: &RouteAttrs) -> usize {
    std::mem::size_of::<RouteAttrs>() + 16 + a.ext.heap_bytes() + 16 + 47
}
fn spread(h: u32) -> u64 {
    crate::pack::spread(h)
}

/// 填好解析结果的几份,按编号取模。
struct Full {
    base: Arc<RouteAttrs>,
    hop: Arc<HostState>,
    full: Arc<RouteAttrs>,
}
const FULL: usize = 256;

pub(crate) struct AttrTab {
    idx: Index,
    ents: Slab<Ent>,
    /// 没压的本体占用的估计值。
    held: usize,
    full: RefCell<Vec<Option<Full>>>,
    freed: Vec<Freed>,
    cold: Cold,
}

impl AttrTab {
    pub fn new(store: Arc<Store>, me: usize, shards: usize) -> Self {
        Self {
            idx: Index::default(),
            ents: Slab::default(),
            held: 0,
            full: RefCell::default(),
            freed: Vec::new(),
            cold: Cold::new(store, me, shards),
        }
    }
    fn ent(&self, h: u32) -> &Ent {
        self.ents.get(h & !WARM)
    }
    fn arc(&self, h: u32) -> &Arc<RouteAttrs> {
        match &self.ent(h).arc {
            Some(a) => a,
            None => unreachable!("引用着的属性不会被回收"),
        }
    }

    /// 找到或放入,引用数加一。返回(编号,是不是新放入的)。只在没压的里面找:压过的不去翻,
    /// 重复的那份过一阵压的时候自然合上。
    pub fn intern(
        &mut self,
        a: Arc<RouteAttrs>,
        hash: u32,
        host: u32,
        owner: u32,
        pick: impl Fn(&RouteAttrs) -> Picked,
    ) -> Option<(u32, bool)> {
        let found = self.idx.find(spread(hash), |&i| {
            let e = self.ents.get(i);
            let same = |x: &Arc<RouteAttrs>| Arc::ptr_eq(x, &a) || **x == *a;
            e.hash == hash && e.host == host && e.arc.as_ref().is_some_and(same)
        });
        if let Some(i) = found {
            self.ents.get_mut(i).refs += 1;
            return Some((i | WARM, false));
        }
        self.held += cost(&a);
        let p = pick(&a);
        let i = self.ents.insert(Ent {
            hash,
            refs: 1,
            host,
            owner,
            rank: [(p.rank >> 32) as u32, p.rank as u32],
            to: NONE,
            lost: p.lost,
            group: p.group,
            arc: Some(a),
        });
        debug_assert!(i < WARM - 1);
        let ents = &self.ents;
        self.idx
            .insert(spread(hash), i, |j| spread(ents.get(j).hash));
        Some((i | WARM, true))
    }

    /// 把这份压好,返回压过的编号。`None`:没压成(表满了、太大),照原样留着。
    /// 引用不动,由调用者逐条搬。
    /// 第二个返回值:新压进去的那份记在谁账上、多少。
    pub fn chill(&mut self, h: u32) -> Option<(u32, Option<Freed>)> {
        let e = self.ent(h);
        if e.to != NONE {
            return Some((e.to, None));
        }
        let (a, hash, host, owner, p) = (self.arc(h).clone(), e.hash, e.host, e.owner, e.pick());
        let (to, fresh) = self.cold.intern(a, hash, host, owner, |_| p)?;
        self.ents.get_mut(h & !WARM).to = to;
        let cost = self.cold.cost(to);
        Some((to, fresh.then_some(Freed { owner, cost })))
    }
    pub fn cost(&self, h: u32) -> usize {
        match is_warm(h) {
            true => cost(self.arc(h)),
            false => self.cold.cost(h),
        }
    }

    /// 与 `a` 内容相同。
    pub fn same(&self, h: u32, a: &Arc<RouteAttrs>) -> bool {
        match is_warm(h) {
            true => Arc::ptr_eq(self.arc(h), a) || **self.arc(h) == **a,
            false => self.cold.same(h, a),
        }
    }
    /// 两个编号是同样的内容、同样的下一跳。
    pub fn equal(&self, x: u32, y: u32) -> bool {
        let (warm, cold) = match (is_warm(x), is_warm(y)) {
            _ if x == y => return true,
            // 同一边的不会重复放
            (true, true) | (false, false) => return false,
            (true, false) => (x, y),
            (false, true) => (y, x),
        };
        let e = self.ent(warm);
        self.cold.known(cold) == Some((e.hash, e.host)) && self.cold.same(cold, self.arc(warm))
    }

    /// 解开一份(没填下一跳的解析结果)。解不开的记下来,返回 `None`。
    pub fn open(&self, h: u32) -> Option<Open> {
        match is_warm(h) {
            true => Some(self.arc(h).clone()),
            false => self.cold.open(h),
        }
    }
    /// 引用数加一。返回假:编号作废。
    pub fn take(&mut self, h: u32) -> bool {
        self.take_many(h, 1)
    }
    pub fn take_many(&mut self, h: u32, n: u32) -> bool {
        if is_warm(h) {
            self.ents.get_mut(h & !WARM).refs += n;
            return true;
        }
        (0..n).all(|_| self.cold.take(h))
    }
    /// 引用数减一,返回所用的下一跳。
    pub fn release(&mut self, h: u32) -> u32 {
        self.release_many(h, 1)
    }
    pub fn release_many(&mut self, h: u32, n: u32) -> u32 {
        if !is_warm(h) {
            return (0..n).fold(NONE, |_, _| self.cold.release(h));
        }
        let i = h & !WARM;
        let e = self.ents.get_mut(i);
        e.refs -= n;
        let host = e.host;
        if e.refs > 0 {
            return host;
        }
        let key = spread(e.hash);
        let ents = &self.ents;
        self.idx.remove(key, i, |j| spread(ents.get(j).hash));
        let e = self.ents.remove(i);
        if self.ents.len() == 0 && self.idx.bytes() > 64 << 10 {
            self.idx = Index::default();
        }
        if e.to != NONE {
            self.cold.release(e.to);
        }
        if let Some(a) = &e.arc {
            let cost = cost(a);
            self.held -= cost;
            self.freed.push(Freed {
                owner: e.owner,
                cost,
            });
        }
        host
    }
    /// 结清手里攥着的引用,给出因此收回的。每一步末尾都要调。
    pub fn flush(&mut self, mut freed: impl FnMut(Freed)) {
        self.freed.drain(..).for_each(&mut freed);
        self.cold.flush(freed);
    }

    /// 给会话用的样子:有递归下一跳的填上解析结果。
    pub fn open_with(&self, h: u32, hop: Option<&Arc<HostState>>) -> Option<Arc<RouteAttrs>> {
        if !is_warm(h) {
            return self.cold.open_with(h, hop);
        }
        let base = self.arc(h);
        let Some(hop) = hop else {
            return Some(base.clone());
        };
        let mut v = self.full.borrow_mut();
        if v.is_empty() {
            v.resize_with(FULL, || None);
        }
        let slot = &mut v[(h & !WARM) as usize % FULL];
        if let Some(f) = slot {
            if Arc::ptr_eq(&f.base, base) && Arc::ptr_eq(&f.hop, hop) {
                return Some(f.full.clone());
            }
        }
        let full = Arc::new(base.resolved(&hop.dest, hop.igp_metric));
        *slot = Some(Full {
            base: base.clone(),
            hop: hop.clone(),
            full: full.clone(),
        });
        Some(full)
    }

    pub fn has_lost(&self) -> bool {
        self.cold.has_lost()
    }
    pub fn is_lost(&self, h: u32) -> bool {
        !is_warm(h) && self.cold.is_lost(h)
    }
    pub fn forget_lost(&mut self) {
        self.cold.forget_lost()
    }

    /// 选路要看的和所用下一跳的编号。
    #[inline]
    pub fn brief(&self, h: u32) -> (Picked, u32) {
        match is_warm(h) {
            true => (self.ent(h).pick(), self.ent(h).host),
            false => self.cold.brief(h),
        }
    }
    #[inline]
    pub fn host(&self, h: u32) -> u32 {
        match is_warm(h) {
            true => self.ent(h).host,
            false => self.cold.host(h),
        }
    }
    /// 多半只有一条路由在用。
    pub fn lonely(&self, h: u32) -> bool {
        match is_warm(h) {
            true => self.ent(h).refs < 2,
            false => self.cold.lonely(h),
        }
    }
    /// 路由来自哪个 BGP 对端。
    pub fn peer<R>(&self, h: u32, f: impl FnOnce(Option<&PeerRef>) -> R) -> R {
        match is_warm(h) {
            true => f(self.arc(h).bgp.as_ref()),
            false => self.cold.peer(h, f),
        }
    }

    /// 扩展属性以外的部分。不解开。编号作废时为 `None`。
    pub fn frame<R>(&self, h: u32, f: impl FnOnce(Option<&RouteAttrs>) -> R) -> R {
        match is_warm(h) {
            true => f(Some(self.arc(h))),
            false => self.cold.frame(h, f),
        }
    }

    pub fn tighten(&mut self, on: bool) {
        self.cold.tighten(on)
    }
    pub fn compact(&mut self) -> bool {
        self.ents.compact();
        self.cold.compact()
    }
    pub fn start(&self) -> Option<Cursor> {
        self.cold.start()
    }
    pub fn relocate(&mut self, at: Cursor, n: u32) -> Option<Cursor> {
        self.cold.relocate(at, n)
    }
    pub fn bytes(&self) -> usize {
        self.held + self.ents.bytes() + self.idx.bytes() + self.cold.bytes()
    }
    /// (没压的, 压过的, 共享列表)各几份。
    #[cfg(test)]
    pub fn len(&self) -> (usize, usize, usize) {
        let (a, b) = self.cold.len();
        (self.ents.len(), a, b)
    }
    #[cfg(test)]
    pub fn corrupt(&mut self, h: u32) {
        self.cold.corrupt(h)
    }
}

/// 有没压过的路由的前缀,按来的先后排着,到点了去看一眼。
///
/// 一条路由 12 字节,整表装入时不值得逐条记:排得太长就只记"等安静了整个走一遍"。
#[derive(Default)]
pub(crate) struct Fresh {
    list: std::collections::VecDeque<(u32, Home, u32)>,
    /// 上次报过"攒了一批"之后又来了几个。
    since: u32,
    /// 排不下了:最后一次是什么时候(秒)、第一次是什么时候。
    over: Option<(u32, u32)>,
}
/// 前缀在哪份里:某张表,或某个通道的 `import table`。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Home {
    Table(TableId),
    Raw(ChannelId),
}
/// 最多逐条记这么多。
const MOST: usize = 32 * 1024;
/// 每攒这么多个叫分片线程一次。
const PILE: u32 = 1024;
/// 一直不安静,最多拖几倍的时间。
const LATEST: u32 = 6;

/// 该做什么。
#[derive(PartialEq, Debug)]
pub(crate) enum Due {
    /// 看这个前缀。
    Net(Home, u32),
    /// 整个走一遍。
    All,
    /// 过这么多秒再来。
    Wait(u32),
    Nothing,
}

impl Fresh {
    pub fn add(&mut self, now: u32, home: Home, net: u32) {
        if let Some((last, _)) = &mut self.over {
            *last = now;
            return;
        }
        // 一个前缀接连变几次只记一次
        if self.list.back().is_some_and(|x| (x.1, x.2) == (home, net)) {
            return;
        }
        if self.list.len() == MOST {
            self.list = Default::default();
            self.over = Some((now, now));
            return;
        }
        self.list.push_back((now, home, net));
        self.since += 1;
    }
    pub fn next(&mut self, now: u32, after: u32) -> Due {
        if let Some((last, first)) = self.over {
            let quiet = last.saturating_add(after);
            let due = quiet.min(first.saturating_add(after.saturating_mul(LATEST)));
            if now < due {
                return Due::Wait(due - now);
            }
            self.over = None;
            return Due::All;
        }
        match self.list.front() {
            None => {
                self.list.shrink_to(1024);
                Due::Nothing
            }
            Some((t, ..)) if now < t.saturating_add(after) => Due::Wait(t + after - now),
            Some(&(_, home, net)) => {
                self.list.pop_front();
                Due::Net(home, net)
            }
        }
    }
    /// 又攒了一批,只报一次。
    pub fn piled(&mut self) -> bool {
        let yes = self.since >= PILE;
        if yes {
            self.since = 0;
        }
        yes
    }
    pub fn bytes(&self) -> usize {
        self.list.capacity() * std::mem::size_of::<(u32, Home, u32)>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_prefixes_come_due_in_order() {
        let (t, mut f) = (Home::Table(TableId(0)), Fresh::default());
        f.add(100, t, 1);
        f.add(100, t, 1);
        f.add(105, Home::Raw(ChannelId(3)), 2);
        assert_eq!(f.next(104, 10), Due::Wait(6));
        assert_eq!(f.next(110, 10), Due::Net(t, 1));
        assert_eq!(f.next(110, 10), Due::Wait(5));
        assert_eq!(f.next(115, 10), Due::Net(Home::Raw(ChannelId(3)), 2));
        assert_eq!(f.next(115, 10), Due::Nothing);
        // 排不下:等安静了整个走一遍;一直不安静也不会永远拖着
        (0..MOST as u32 + 1).for_each(|k| f.add(200, t, k));
        assert_eq!(f.next(209, 10), Due::Wait(1));
        f.add(209, t, 7);
        assert_eq!(f.next(210, 10), Due::Wait(9));
        (210..259).for_each(|now| f.add(now, t, now));
        assert_eq!(f.next(259, 10), Due::Wait(1));
        assert_eq!(f.next(260, 10), Due::All);
        assert_eq!(f.next(260, 10), Due::Nothing);
    }
}
