//! 查询(`show route`)。分批向分片取,过滤和格式化在调用方线程里做。

use crate::api::*;
use crate::channel::ChannelShared;
use crate::env::RibEnv;
use crate::export::{OutRules, OutVerdict};
use crate::rib::Inner;
use crate::shard::Urgent;
use crate::sieve::Sieve;
use crate::sync::lock;
use rbird_core::*;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::{channel, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// 查哪些前缀。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Pick {
    /// 正好这个前缀。
    Exact(Net),
    /// 覆盖它的最长前缀(`for`)。
    Longest(Net),
    /// 落在范围内的(`in`);`None` 是全部。
    Within(Option<Net>),
}

/// `export / preexport / noexport / exported <协议>`
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExportView {
    /// 过了协议检查、过滤之前。
    PreExport,
    /// 现在能过出方向过滤器的。
    Export,
    /// 过不了出方向过滤器的。
    NoExport,
    /// 实际宣告着的。
    Exported,
}

/// 查哪一份。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Store {
    /// 路由表本身。
    #[default]
    Table,
    /// 通道的 `import table`:过滤前的样子。
    Import(ChannelId),
    /// 通道的 `export table`:宣告出去的样子。
    Export(ChannelId),
}

#[derive(Clone)]
pub struct Query {
    /// `store` 不是 `Table` 时不看它。
    pub table: TableId,
    pub store: Store,
    pub pick: Pick,
    /// 只看这个协议产生的。
    pub proto: Option<ProtoId>,
    /// 只看最优的。
    pub primary: bool,
    /// 看被入方向过滤器拒绝而留着的。
    pub filtered: bool,
    pub export: Option<(ChannelId, ExportView)>,
    /// `where` / `filter`。
    pub filter: Option<Arc<dyn RouteFilter>>,
    pub router_id: RouterId,
    /// 前缀之间按 BIRD 的次序给出:固定哈希升序;`in` 查询在有 `trie` 的表里按前缀次序。只对不超过 [`BIRD_ORDER_MAX`] 个前缀的表
    /// 有效;更大的表次序不定——要先收齐再排,太占内存。
    pub bird_order: bool,
    /// 置位就停:下一批(最多 256 个前缀)之前看一眼,当作遍历结束。给别的线程中途取消用。
    pub cancel: Option<Arc<AtomicBool>>,
    /// 每条都送到调用方再判,不在分片里提前断定。结果一样,只慢;对照测试用。
    #[doc(hidden)]
    pub plain: bool,
}

/// 见 [`Query::bird_order`]。
pub const BIRD_ORDER_MAX: u64 = 16 * 1024;

impl Query {
    pub fn all(table: TableId) -> Self {
        Self {
            table,
            store: Store::Table,
            pick: Pick::Within(None),
            proto: None,
            primary: false,
            filtered: false,
            export: None,
            filter: None,
            router_id: RouterId(0),
            bird_order: false,
            cancel: None,
            plain: false,
        }
    }
}

/// 查询结果里的一条。
#[derive(Clone, Debug)]
pub struct Shown {
    /// 过滤器可能改过属性(与 BIRD 一样,显示改过的)。
    pub route: Route,
    /// 表里的最优路由(`*`)。
    pub best: bool,
    /// 协议自用的标志位(见 [`RouteView::pflags`]),只供显示:BGP 的组内落选要在优先级后加 `-`。
    pub pflags: u8,
}

#[derive(Clone, Debug)]
pub struct ShownNet {
    pub net: Net,
    /// 按表内次序,最优在前。
    pub routes: Vec<Shown>,
}

/// `show route count` 的三个数:`shown of routes for networks`。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Totals {
    pub shown: u64,
    pub routes: u64,
    pub networks: u64,
}

/// 一批最多带回多少个前缀。
const BATCH: usize = 256;

/// 不会再出现;等调用方改完就去掉。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Overloaded;

// ---- 分片一侧 ----

pub(crate) struct Scan {
    pub table: TableId,
    pub pick: Pick,
    pub at: u32,
    pub max: usize,
    pub proto: Option<ProtoId>,
    pub primary: bool,
    pub filtered: bool,
    pub count_only: bool,
    pub store: Store,
    /// 只要经这条 pipe 送到了对端表的:(pipe 在那一侧的通道)。
    pub piped: Option<ChannelId>,
    /// 给出存着的那份属性(没填递归解析结果),重放用。
    pub base: bool,
    /// 一定不显示的只计数,不带回来。
    pub sieve: Option<Arc<Sieve>>,
    /// 只带回这里面有的前缀,其余只计数。管 `at` 所在的那 4096 个编号,走到头就回。
    pub only: Option<Box<[u64; 64]>>,
    pub to: Sender<ScanReply>,
}
impl Scan {
    pub fn reply(&self, r: ScanReply) {
        // 查询方可能已经放弃
        let _ = self.to.send(r);
    }
}

#[derive(Default)]
pub(crate) struct ScanReply {
    pub shard: usize,
    pub nets: Vec<NetView>,
    /// 还没走完时,下次从哪开始。
    pub next: Option<u32>,
    pub shown: u64,
    pub routes: u64,
    pub networks: u64,
}

pub(crate) struct NetView {
    pub shard: u16,
    pub id: u32,
    pub net: Net,
    /// 这个前缀下符合 `filtered` 的条数,包括没带回来的。
    pub total: u32,
    pub routes: Vec<Found>,
}

pub(crate) struct Found {
    pub route: Route,
    pub best: bool,
    pub pflags: u8,
    pub mergable: bool,
    #[allow(dead_code)]
    pub nh_group: Option<NhGroup>,
}

// ---- 调用方一侧 ----

/// 逐个前缀给出结果。随时可以丢掉,分片上不留任何东西。
pub struct QueryIter {
    rib: Arc<Inner>,
    q: Query,
    env: RibEnv,
    export: Option<(Arc<ChannelShared>, Arc<ChannelConfig>, ExportView)>,
    /// `exported` 问的是 pipe:它不记宣告过什么,看对端表里有没有。
    piped: Option<ChannelId>,
    shard: usize,
    at: u32,
    ready: VecDeque<NetView>,
    totals: Totals,
    done: bool,
    sort: bool,
    /// `show route in` 在有 `trie` 的表里按前缀次序走。
    by_prefix: bool,
    /// 上一批从什么时候开始的。
    since: Option<Instant>,
    sieve: Option<Arc<Sieve>>,
}

/// 压力大时两批之间歇多久。`worked`:上一批连等分片带过滤用了多久。
///
/// 按干活的时间折算,查询因此最多慢一倍。原来每批固定歇 5 或 20 毫秒,一百万个前缀约四千批,
/// 光歇就要 20 到 80 秒,而最需要看清状况的正是这时候。查询本身几乎不占内存,只是占处理器。
fn pause(level: PressureLevel, worked: Duration) -> Duration {
    let (part, most) = match level {
        PressureLevel::Normal | PressureLevel::Elevated => return Duration::ZERO,
        PressureLevel::High => (2, 5),
        PressureLevel::Critical => (1, 20),
    };
    (worked / part).min(Duration::from_millis(most))
}

/// BIRD 的 `net_hash()`(`lib/net.h`)。只用来排输出次序,不用来建表。
fn bird_hash(n: &Net) -> u32 {
    const P: u64 = 2_902_958_171;
    let fold = |v: u64| (v >> 32) as u32 ^ v as u32;
    let mul = |v: u32| v.wrapping_mul(P as u32);
    let w6 = |p: &Prefix6| {
        let v = p.bits();
        [
            (v >> 96) as u32,
            (v >> 64) as u32,
            (v >> 32) as u32,
            v as u32,
        ]
    };
    // 逐字累乘:`((a0*P + a1)*P + ...)*P`
    let acc = |ws: &[u32], a: u64| {
        ws.iter()
            .fold(a, |a, w| a.wrapping_add(*w as u64).wrapping_mul(P))
    };
    let len = |l: u8| (l as u32) << 26;
    let h4 = |p: &Prefix4| mul(p.bits()) ^ len(p.plen());
    let h6 = |p: &Prefix6| fold(acc(&w6(p), 0)) ^ len(p.plen());
    let rd = |r: &Rd, a: u64| fold(acc(&[r.0 as u32, (r.0 >> 32) as u32], a));
    match n {
        Net::Ip4(p) | Net::Roa4 { prefix: p, .. } | Net::Flow4(p, _) => h4(p),
        Net::Ip6(p) | Net::Roa6 { prefix: p, .. } | Net::Flow6(p, _) => h6(p),
        Net::Vpn4(r, p) => rd(r, acc(&[p.bits()], 0) ^ len(p.plen()) as u64),
        Net::Vpn6(r, p) => rd(r, acc(&w6(p), 0) ^ len(p.plen()) as u64),
        Net::Mpls(l) => mul(*l),
        Net::Aspa(a) => mul(*a),
    }
}

impl QueryIter {
    pub(crate) fn new(rib: Arc<Inner>, q: Query) -> Self {
        let export = q
            .export
            .and_then(|(c, v)| rib.channel(c).map(|s| (s.clone(), s.cfg(), v)));
        let sort = q.bird_order
            && matches!(q.pick, Pick::Within(_))
            && match q.store {
                Store::Export(c) => rib.channel(c).map_or(0, |c| lock(&c.sent).table_len()),
                s => rib.table_len(q.table, s),
            } <= BIRD_ORDER_MAX;
        let by_prefix = q.store == Store::Table
            && matches!(q.pick, Pick::Within(Some(_)))
            && rib
                .table(q.table)
                .is_some_and(|t| t.trie && matches!(t.net_type, NetType::Ip4 | NetType::Ip6));
        let piped = match &export {
            Some((c, _, ExportView::Exported)) => rib.pipe_other_side(c.id),
            _ => None,
        };
        let by = export.as_ref().map(|(_, cfg, view)| (&**cfg, *view));
        let sieve = Sieve::new(&rib, &q, by).map(Arc::new);
        Self {
            piped,
            sieve,
            sort,
            by_prefix,
            since: None,
            env: RibEnv::new(rib.clone()),
            // 指定了通道而通道不在,就什么也不显示
            done: q.export.is_some() && export.is_none(),
            rib,
            q,
            export,
            shard: 0,
            at: 0,
            ready: VecDeque::new(),
            totals: Totals::default(),
        }
    }

    /// 到目前为止的三个数;遍历完才是最终值。
    pub fn totals(&self) -> Totals {
        self.totals
    }

    fn request(&self, shard: usize, at: u32, to: Sender<ScanReply>, count_only: bool) -> bool {
        self.rib.shards[shard].push_urgent(Urgent::Scan(Scan {
            table: self.q.table,
            pick: self.q.pick,
            at,
            max: BATCH,
            // 指定通道时要看到全部,才知道"第一条"是哪条
            // 最长匹配则要先定前缀,再看协议
            proto: self
                .q
                .proto
                .filter(|_| self.export.is_none() && !matches!(self.q.pick, Pick::Longest(_))),
            primary: self.q.primary,
            filtered: self.q.filtered,
            count_only,
            store: self.q.store,
            piped: self.piped,
            base: false,
            sieve: self.sieve.clone(),
            only: self.announced(shard, at),
            to,
        }))
    }

    /// `exported` 走整张表时,这一页里宣告着哪些。只是少搬:收到以后还要逐条核对([`show`](Self::show))。
    fn announced(&self, shard: usize, at: u32) -> Option<Box<[u64; 64]>> {
        let (ch, cfg, view) = self.export.as_ref()?;
        let all = *view != ExportView::Exported
            || self.piped.is_some()
            || self.q.plain
            || !matches!(self.q.pick, Pick::Within(_));
        (!all).then(|| lock(&ch.sent).page(cfg.mode, shard as u16, at))
    }

    /// 收下一批。整个被分片按协议或筛子滤掉的前缀不会带回来,但要算进总数:`show route` 靠
    /// "看过几条"区分"没有这个前缀"和"有,只是不符合条件"。
    fn absorb(&mut self, r: ScanReply) {
        let sent: u64 = r.nets.iter().map(|n| n.total as u64).sum();
        self.totals.routes += r.routes - sent;
        self.totals.networks += r.networks - r.nets.len() as u64;
        self.ready.extend(r.nets);
    }

    /// 宣告表归导出方,不在分片里:锁着它一小批一小批地拷,两批之间放开,不挡着往外发。
    fn fetch_exported(&mut self, c: ChannelId) {
        let Some(ch) = self.rib.channel(c) else {
            self.done = true;
            return;
        };
        // 宣告出去的没有"被过滤的"
        if self.q.filtered {
            self.done = true;
            return;
        }
        let pick = self.q.pick;
        let hit = |n: &Net| match pick {
            Pick::Exact(x) => *n == x,
            Pick::Longest(x) => n.covers(&x),
            Pick::Within(r) => r.is_none_or(|r| r.covers(n)),
        };
        let batch = |s: usize, at: u32| lock(&ch.sent).table_nets(s as u16, at, BATCH, hit);
        let shards = self.rib.shards.len();
        let which = match pick {
            Pick::Within(_) => {
                let (v, next) = batch(self.shard, self.at);
                self.ready.extend(v);
                match next {
                    Some(at) => self.at = at,
                    None => {
                        self.at = 0;
                        self.shard += 1;
                        self.done = self.shard >= shards;
                    }
                }
                return;
            }
            Pick::Exact(x) => {
                let s = self.rib.shard_of(&x);
                s..s + 1
            }
            Pick::Longest(_) => 0..shards,
        };
        self.done = true;
        let mut best: Option<NetView> = None;
        for s in which {
            let mut at = Some(0);
            while let Some(from) = at.filter(|_| !self.cancelled()) {
                let (v, next) = batch(s, from);
                at = next;
                for n in v {
                    if best.as_ref().is_none_or(|b| n.net.plen() > b.net.plen()) {
                        best = Some(n);
                    }
                }
            }
        }
        self.ready.extend(best);
    }

    fn cancelled(&self) -> bool {
        let c = self.q.cancel.as_ref();
        c.is_some_and(|c| c.load(Relaxed))
    }

    /// 压力大时,遍历的各批之间歇一会儿,把分片和处理器让给收发路由。
    fn pace(&mut self) {
        let worked = self.since.map_or(Duration::ZERO, |t| t.elapsed());
        let d = pause(self.rib.pressure.level(), worked);
        if !d.is_zero() {
            std::thread::sleep(d);
        }
        self.since = Some(Instant::now());
    }

    fn fetch(&mut self) {
        if matches!(self.q.pick, Pick::Within(_)) && (self.shard, self.at) != (0, 0) {
            self.pace();
        }
        if self.cancelled() {
            self.done = true;
            self.ready.clear();
            return;
        }
        if let Store::Export(c) = self.q.store {
            return self.fetch_exported(c);
        }
        let (tx, rx) = channel();
        match self.q.pick {
            Pick::Exact(n) => {
                self.done = true;
                self.request(self.rib.shard_of(&n), 0, tx, false);
                if let Ok(r) = rx.recv() {
                    self.absorb(r);
                }
            }
            Pick::Longest(_) => {
                self.done = true;
                for s in 0..self.rib.shards.len() {
                    self.request(s, 0, tx.clone(), false);
                }
                drop(tx);
                let best = rx.iter().flat_map(|r| r.nets).max_by_key(|n| n.net.plen());
                self.ready.extend(best);
            }
            Pick::Within(_) => {
                self.request(self.shard, self.at, tx, false);
                let next = match rx.recv() {
                    Ok(r) => {
                        let next = r.next;
                        self.absorb(r);
                        next
                    }
                    Err(_) => {
                        self.done = true;
                        None
                    }
                };
                match next {
                    Some(at) => self.at = at,
                    None => {
                        self.at = 0;
                        self.shard += 1;
                        self.done |= self.shard >= self.rib.shards.len();
                    }
                }
            }
        }
    }

    /// 只要三个数。没有过滤条件时在分片里数,不搬路由。
    pub(crate) fn count(mut self) -> Totals {
        let plain = self.export.is_none()
            && self.q.filter.is_none()
            && !matches!(self.q.store, Store::Export(_))
            && matches!(self.q.pick, Pick::Within(_));
        if !plain || self.done {
            while self.next().is_some() {}
            return self.totals;
        }
        let (tx, rx) = channel();
        let mut left = self.rib.shards.len();
        // 各分片同时数,每个同一时刻只有一个请求
        for s in 0..self.rib.shards.len() {
            left -= !self.request(s, 0, tx.clone(), true) as usize;
        }
        let mut t = Totals::default();
        while left > 0 {
            let Ok(r) = rx.recv() else {
                break;
            };
            if r.next.is_some() {
                self.pace();
            }
            t.shown += r.shown;
            t.routes += r.routes;
            t.networks += r.networks;
            match r.next {
                Some(at) if !self.cancelled() && self.request(r.shard, at, tx.clone(), true) => {}
                _ => left -= 1,
            }
        }
        t
    }

    /// `rt_show_net()`
    fn show(&mut self, n: NetView) -> Option<ShownNet> {
        self.totals.routes += n.total as u64;
        self.totals.networks += (n.total > 0) as u64;
        let mut out = Vec::new();
        let mut pass = false;
        for i in 0..n.routes.len() {
            if pass {
                break;
            }
            let f = &n.routes[i];
            let mut r = f.route.clone();
            if let Some((ch, cfg, view)) = &self.export {
                let rules = OutRules {
                    cfg,
                    env: &self.env,
                    silent: true,
                };
                match view {
                    ExportView::Exported if self.piped.is_some() => {}
                    ExportView::Exported => {
                        if !lock(&ch.sent).has(cfg.mode, n.shard, n.id, r.src, f.best) {
                            continue;
                        }
                    }
                    ExportView::Export if matches!(cfg.mode, ExportMode::Merged(_)) => {
                        let ExportMode::Merged(limit) = cfg.mode else {
                            continue;
                        };
                        pass = true;
                        let OutVerdict::Pass = rules.run(&mut r) else {
                            continue;
                        };
                        let rest = n.routes[i + 1..]
                            .iter()
                            .filter(|x| x.mergable)
                            .map(|x| x.route.clone());
                        rules.merge(&mut r, rest, limit);
                    }
                    _ => {
                        if matches!(cfg.mode, ExportMode::Optimal | ExportMode::Merged(_)) {
                            pass = true;
                        }
                        let pre = cfg.policy.preexport(&r);
                        if matches!(pre, PreExport::Reject | PreExport::Drop) {
                            continue;
                        }
                        if *view != ExportView::PreExport {
                            let orig = r.clone();
                            let ok = matches!(rules.run(&mut r), OutVerdict::Pass);
                            if !ok {
                                r = orig;
                            }
                            if ok != (*view == ExportView::Export) {
                                continue;
                            }
                            if ok && cfg.mode == ExportMode::Accepted {
                                pass = true;
                            }
                        }
                    }
                }
            }
            if self.q.proto.is_some_and(|p| p != r.src.proto) {
                continue;
            }
            if let Some(f) = &self.q.filter {
                let ctx = FilterCtx {
                    proto: r.src.proto,
                    router_id: self.q.router_id,
                    silent: false,
                    env: &self.env,
                };
                if f.run(&ctx, &mut r) != Verdict::Accept {
                    continue;
                }
            }
            out.push(Shown {
                route: r,
                best: f.best,
                pflags: f.pflags,
            });
        }
        self.totals.shown += out.len() as u64;
        (!out.is_empty()).then_some(ShownNet {
            net: n.net,
            routes: out,
        })
    }
}

impl Iterator for QueryIter {
    type Item = ShownNet;
    fn next(&mut self) -> Option<ShownNet> {
        loop {
            while let Some(n) = self.ready.pop_front() {
                if let Some(s) = self.show(n) {
                    return Some(s);
                }
            }
            if self.done {
                return None;
            }
            self.fetch();
            if std::mem::take(&mut self.sort) {
                while !self.done {
                    self.fetch();
                }
                let nets = self.ready.make_contiguous();
                if self.by_prefix {
                    nets.sort_by_key(|n| n.net);
                } else {
                    nets.sort_by_cached_key(|n| bird_hash(&n.net));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 压力大时歇的时间不超过干活的时间,总共最多慢一倍:一批很快就歇得很短。
    #[test]
    fn pauses_follow_the_work() {
        let us = Duration::from_micros;
        for (level, want) in [
            (PressureLevel::Normal, [0, 0, 0]),
            (PressureLevel::Elevated, [0, 0, 0]),
            (PressureLevel::High, [100, 2000, 5000]),
            (PressureLevel::Critical, [200, 4000, 20_000]),
        ] {
            let got = [200, 4000, 900_000].map(|w| pause(level, us(w)));
            assert_eq!(got, want.map(us), "{level:?}");
        }
    }
}
