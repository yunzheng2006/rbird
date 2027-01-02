//! 导出:分片 → 通道的有限队列,以及通道一侧的过滤和"宣告过什么"的记录。

use crate::api::*;
use crate::channel::{ChannelShared, LimitSet};
use crate::env::RibEnv;
use crate::mailbox::Waker;
use crate::query::{Found, NetView};
use crate::rib::Inner;
use crate::shard::{Msg, Urgent};
use crate::slab::PagedBits;
use crate::sync::{lock, Mutex};
use crate::wave::Tagged;
use rbird_core::flow::{FlowPin, Pins};
use rbird_core::*;
use smallvec::SmallVec;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering::*};
use std::sync::Arc;

pub(crate) struct RouteOut {
    /// 属性在这一批的 [`Batch::attrs`] 里排第几。
    pub at: u32,
    pub src: RouteSrc,
    pub sender: ChannelId,
    pub lastmod: BTime,
    /// 上次发完之后改过,或来自完整下发。只供计数和跟踪:没改过的不再数一遍。
    pub fresh: bool,
}

/// 一个前缀此刻的样子。`Optimal` 最多一条;其余模式是全部有效(或可合并)的,最优在前。
pub(crate) struct NetState {
    /// 分片内的编号。
    pub id: u32,
    pub net: Net,
    pub routes: SmallVec<[RouteOut; 1]>,
    /// 来自完整下发:内容没变也要重发。
    pub feed: bool,
    /// 最优路由必定过不了协议检查(见 [`ExportPolicy::never`]),没带来;宣告过的要撤销。
    pub blocked: Pass,
}

/// 一批里用到的属性,各带下一跳组。
pub(crate) type SentAttrs = SmallVec<[(Arc<RouteAttrs>, Option<NhGroup>); 1]>;

pub(crate) struct Batch {
    pub gen: u32,
    /// 平时一批只有一条,就放在消息里,见 `shard::Items`。
    pub items: SmallVec<[NetState; 1]>,
    /// 用到的属性和各自的下一跳组。相邻路由的属性多半相同,一批里只带一份:引用计数由分片和
    /// 发送线程共用,逐条加减就要来回争同一个缓存行。
    pub attrs: SentAttrs,
    pub feed_end: Option<u32>,
    /// 放这个编号的标记时已经在排队的,到这一批为止都发完了。
    pub mark: Option<u64>,
    /// 到了隔断(`shard::Mark::bar`),这个分片先不发了;各分片都到了就换上这份上限。
    pub bar: Option<Arc<LimitSet>>,
    /// 这期间有几条路由被撤销(`Any` 模式,含从没宣告过的),计数用。
    pub gone: u32,
    /// 整批都是完整下发的,从表里第几个走起;夹着别的为 `None`。还没取走就能收回,退到这里以后再发。
    pub from: Option<u32>,
    pub pins: Pins,
}

struct QueueInner<B> {
    /// (哪个分片压的,几条,内容)
    q: VecDeque<(usize, usize, B)>,
    out: Box<[u32]>,
    stalled: Box<[bool]>,
    /// 各分片排着几条。
    items: Box<[usize]>,
    /// 各分片压的一共取走过几批。
    popped: Box<[u64]>,
    /// 取的一方正歇着,自己会回来看([`Queue::rest`])。
    resting: bool,
    /// 歇着时某个分片攒到这么多条就叫;`None` 是从不歇。各分片分开算:被挡住的分片靠自己那几批
    /// 取走时叫醒,合着算的话,一批都没有的也会被挡住,就没人叫它了。
    gather: Option<usize>,
}

/// 歇着的那一段里,零散变化一条一批,窗口要放宽才攒得下;总条数另有上限,占用不变。
const GATHER_WINDOW: u32 = 16;

/// 每个分片最多压几批:`tight` 时少压。
pub(crate) fn in_flight(window: u32, tight: bool) -> u32 {
    // 收小后不会大于醒来的界线(平常的一半),所以挡住的一定叫得醒
    (window / if tight { 4 } else { 1 }).max(1)
}

/// 一个订阅的队列。每个分片最多压 `window` 批,满了分片就不再取,变化留在它的待发集合里合并。
pub(crate) struct Queue<B> {
    inner: Mutex<QueueInner<B>>,
    window: u32,
    waker: Mutex<Option<Waker>>,
}

impl<B> Queue<B> {
    pub fn new(shards: usize, window: u32) -> Self {
        Self {
            inner: Mutex::new(QueueInner {
                q: VecDeque::new(),
                out: vec![0; shards].into(),
                stalled: vec![false; shards].into(),
                items: vec![0; shards].into(),
                popped: vec![0; shards].into(),
                resting: false,
                gather: None,
            }),
            window: window.max(1),
            waker: Mutex::new(None),
        }
    }
    pub fn set_waker(&self, w: Option<Waker>) {
        *lock(&self.waker) = w;
    }
    /// 准许取的一方歇着:每个分片攒到 `items` 条之前,普通变化不去叫它。
    pub fn gather(&self, items: usize) {
        lock(&self.inner).gather = Some(items.max(1));
    }
    /// 取的一方要歇一会儿,到时自己回来看。返回假:又有了,先别歇。
    pub fn rest(&self) -> bool {
        let mut g = lock(&self.inner);
        debug_assert!(g.gather.is_some(), "没先调 `gather`");
        g.resting = g.gather.is_some() && g.q.is_empty();
        g.resting
    }
    /// 分片问还能不能放。不能时记下来,有空位了由 [`pop`](Self::pop) 的调用者去叫。
    /// `tight`:内存紧,少压几批。
    pub fn credit(&self, shard: usize, tight: bool) -> bool {
        self.credit_times(shard, tight, 1)
    }
    /// 同 [`credit`](Self::credit),窗口放宽到 `times` 倍;内存紧时不放宽。
    pub fn credit_times(&self, shard: usize, tight: bool, times: u32) -> bool {
        let mut g = lock(&self.inner);
        let (cut, times) = if tight { (4, 1) } else { (1, times) };
        let ok = match g.gather {
            None => g.out[shard] < in_flight(self.window, tight) * times,
            Some(n) => {
                g.out[shard] < self.window * GATHER_WINDOW / cut
                    && g.items[shard] < (2 * n / cut as usize).max(1)
            }
        };
        g.stalled[shard] = !ok;
        ok
    }
    /// `items`:这一批几条。`urgent`:取的一方歇着也要马上叫。
    /// 返回(这个分片之前压的都取走了, 取的一方还歇着)。
    pub fn push(&self, shard: usize, b: B, items: usize, urgent: bool) -> (bool, bool) {
        let mut g = lock(&self.inner);
        let first = g.out[shard] == 0;
        g.out[shard] += 1;
        g.items[shard] += items;
        let wake = match g.resting {
            // 批数也要看:分片一被挡住,急的就压不进来了,得在那之前叫
            true => {
                let full = g.out[shard] >= self.window * GATHER_WINDOW / 2;
                urgent || full || g.gather.is_none_or(|n| g.items[shard] >= n)
            }
            false => g.q.is_empty(),
        };
        g.resting &= !wake;
        g.q.push_back((shard, items, b));
        let resting = g.resting;
        drop(g);
        if wake {
            let w = lock(&self.waker).clone();
            if let Some(w) = w {
                w();
            }
        }
        (first, resting)
    }
    /// 取一批。后两个返回值:要不要去叫醒那个分片,后面还有没有。
    pub fn pop(&self) -> Option<(usize, B, bool, bool)> {
        let mut g = lock(&self.inner);
        // 回来看了,就不算歇着
        g.resting = false;
        let (s, n, b) = g.q.pop_front()?;
        g.out[s] -= 1;
        g.items[s] -= n;
        g.popped[s] += 1;
        let low = match g.gather {
            None => g.out[s] <= self.window / 2,
            Some(n) => g.out[s] <= self.window * GATHER_WINDOW / 2 && g.items[s] <= n,
        };
        let wake = g.stalled[s] && low;
        if wake {
            g.stalled[s] = false;
        }
        Some((s, b, wake, !g.q.is_empty()))
    }
    pub fn is_empty(&self) -> bool {
        lock(&self.inner).q.is_empty()
    }
    /// 这个分片比平常的窗口多压了几批、一共被取走过几批。
    pub fn extra(&self, shard: usize) -> (u32, u64) {
        let g = lock(&self.inner);
        let over = match g.gather {
            None => g.out[shard].saturating_sub(self.window),
            Some(_) => 0,
        };
        (over, g.popped[shard])
    }
    /// 从队尾收回这个分片多压的,最多 `most` 批;遇到 `can` 说不行的就停,次序不变。
    pub fn take_back(&self, shard: usize, most: u32, can: impl Fn(&B) -> bool) -> Vec<B> {
        let mut g = lock(&self.inner);
        let mut out = Vec::new();
        while out.len() < most as usize {
            let Some(i) = g.q.iter().rposition(|x| x.0 == shard) else {
                break;
            };
            if !can(&g.q[i].2) {
                break;
            }
            if let Some((_, n, b)) = g.q.remove(i) {
                g.out[shard] -= 1;
                g.items[shard] -= n;
                out.push(b);
            }
        }
        out
    }
}

pub(crate) struct SubQueue {
    pub id: u32,
    /// 见 [`ExportPolicy::prompt`]。
    pub prompt: bool,
    q: Queue<Batch>,
    /// 各分片待发集合里有多少条;最后一格是已经发出、还没取走的。只供显示。
    waiting: Box<[Padded]>,
}
/// 各线程各写各的,别挤在一个缓存行里。
#[derive(Default)]
#[repr(align(128))]
struct Padded(AtomicUsize);
impl std::ops::Deref for SubQueue {
    type Target = Queue<Batch>;
    fn deref(&self) -> &Queue<Batch> {
        &self.q
    }
}
impl SubQueue {
    pub fn new(id: u32, shards: usize, window: u32, prompt: bool) -> Self {
        Self {
            id,
            prompt,
            q: Queue::new(shards, window),
            waiting: (0..=shards).map(|_| Padded::default()).collect(),
        }
    }
    pub fn set_waiting(&self, shard: usize, n: usize) {
        self.waiting[shard].0.store(n, Release);
    }
    pub fn sent(&self, n: usize) {
        self.waiting[self.waiting.len() - 1].0.fetch_add(n, Relaxed);
    }
    pub fn taken(&self, n: usize) {
        self.waiting[self.waiting.len() - 1].0.fetch_sub(n, Release);
    }
    pub fn waiting(&self) -> usize {
        self.waiting.iter().map(|x| x.0.load(Acquire)).sum()
    }
}

/// `Any` / `Accepted` 模式下宣告过的一条:来源,以及过滤前的属性(判断变没变)。
type Sent = SmallVec<[(RouteSrc, Arc<RouteAttrs>); 2]>;

/// 宣告过什么。`Optimal` / `Merged` 每个前缀只要 1 位。
#[derive(Default)]
pub(crate) struct Exported {
    bits: Vec<PagedBits>,
    many: HashMap<(u16, u32), Sent>,
    table: OutTable,
    /// 正在导出的那个 [`Exporter`] 的代号;停着时为空。与通道参数一起在这把锁里改,
    /// 这样"停着才许换导出方式"和"开始时取最新参数"之间没有空隙。
    running: Option<u32>,
}

type OutNet = (Net, SmallVec<[Told; 1]>);
struct Told {
    attrs: Arc<RouteAttrs>,
    src: RouteSrc,
    sender: ChannelId,
    lastmod: BTime,
}

/// `export table`:每个前缀宣告出去的样子。没开就一直是空的。
#[derive(Default)]
struct OutTable {
    on: bool,
    /// 键是(分片, 前缀在分片里的编号)。
    nets: HashMap<(u16, u32), OutNet>,
    /// 各分片放进来过的最大编号加一,逐个走时到这里为止。
    top: Vec<u32>,
}
/// 查宣告表时一次最多看多少个编号,没有路由的也算。
const LOOK: u32 = 4096;

fn view(k: (u16, u32), net: &Net, v: &[Told]) -> NetView {
    let found = |(i, r): (usize, &Told)| Found {
        route: Route {
            net: *net,
            src: r.src,
            sender: r.sender,
            attrs: r.attrs.clone(),
            lastmod: r.lastmod,
            filtered: false,
        },
        best: i == 0,
        pflags: 0,
        mergable: false,
        nh_group: None,
    };
    NetView {
        shard: k.0,
        id: k.1,
        net: *net,
        total: v.len() as u32,
        routes: v.iter().enumerate().map(found).collect(),
    }
}

impl OutTable {
    /// `rte_update_out()`。返回假:和上次宣告的一样,不用再发。
    fn update(
        &mut self,
        key: (u16, u32),
        net: Net,
        path: Option<RouteSrc>,
        new: Option<&Route>,
        feed: bool,
    ) -> bool {
        if !self.on {
            return true;
        }
        let e = self
            .nets
            .entry(key)
            .or_insert_with(|| (net, SmallVec::new()));
        let i = e.1.iter().position(|r| path.is_none_or(|p| p == r.src));
        let mut fresh = true;
        match (new, i) {
            (None, Some(i)) => {
                e.1.remove(i);
            }
            (None, None) => {}
            (Some(r), i) => {
                // 存进去的不带"刚设过"之类的标记
                let mut attrs = r.attrs.clone();
                let mut ext = attrs.ext.clone();
                ext.normalize();
                if !ext.ptr_eq(&attrs.ext) {
                    Arc::make_mut(&mut attrs).ext = ext;
                }
                let r = Told {
                    attrs,
                    src: r.src,
                    sender: r.sender,
                    lastmod: BTime::now(),
                };
                match i.map(|i| &mut e.1[i]) {
                    Some(o) if o.src == r.src && o.attrs == r.attrs => fresh = feed,
                    Some(o) => *o = r,
                    None => {
                        e.1.push(r);
                        let s = key.0 as usize;
                        if self.top.len() <= s {
                            self.top.resize(s + 1, 0);
                        }
                        self.top[s] = self.top[s].max(key.1 + 1);
                    }
                }
            }
        }
        if e.1.is_empty() {
            self.nets.remove(&key);
        }
        fresh
    }
}

impl Exported {
    /// `show route exported`
    pub fn has(&self, mode: ExportMode, shard: u16, id: u32, src: RouteSrc, best: bool) -> bool {
        match mode {
            ExportMode::Any | ExportMode::Accepted => self
                .many
                .get(&(shard, id))
                .is_some_and(|v| v.iter().any(|x| x.0 == src)),
            _ => best && self.bits.get(shard as usize).is_some_and(|b| b.test(id)),
        }
    }
    /// 从 `at` 所在那一页起,4096 个编号里哪些前缀宣告着。查询用,拿着锁,所以只抄位、不做别的。
    pub fn page(&self, mode: ExportMode, shard: u16, at: u32) -> Box<[u64; 64]> {
        let mut v = Box::new([0; 64]);
        match mode {
            ExportMode::Any | ExportMode::Accepted if self.many.is_empty() => {}
            ExportMode::Any | ExportMode::Accepted => {
                for i in 0..LOOK {
                    let has = self.many.contains_key(&(shard, at / LOOK * LOOK + i));
                    v[i as usize >> 6] |= (has as u64) << (i & 63);
                }
            }
            _ => {
                let b = self.bits.get(shard as usize);
                if let Some(p) = b.and_then(|b| b.page((at / LOOK) as usize)) {
                    *v = *p;
                }
            }
        }
        v
    }
    /// `Any` / `Accepted` 模式下这个前缀宣告着哪几条的来源。
    pub fn sources(&self, shard: u16, id: u32) -> SmallVec<[RouteSrc; 2]> {
        let v = self.many.get(&(shard, id));
        v.into_iter().flatten().map(|x| x.0).collect()
    }
    /// `Optimal` / `Merged` 模式下这个前缀宣告着没有。
    pub fn single(&self, shard: u16, id: u32) -> bool {
        self.bits.get(shard as usize).is_some_and(|b| b.test(id))
    }
    pub fn is_running(&self) -> bool {
        self.running.is_some()
    }
    pub fn table_len(&self) -> u64 {
        self.table.nets.len() as u64
    }
    /// `show route export table`:某个分片里从第 `at` 个前缀起符合条件的,最多 `max` 个;还没走完时给出下次从哪起。
    ///
    /// 拿着锁,这期间这个通道发不出去,所以每次看过的格子也有限,一个都不符合也会回来。按前缀编号走,
    /// 编号在分片里是连着的,不必另记次序;两次之间表变了,就看各前缀轮到时的样子,和查路由表一样。
    pub fn table_nets(
        &self,
        shard: u16,
        at: u32,
        max: usize,
        hit: impl Fn(&Net) -> bool,
    ) -> (Vec<NetView>, Option<u32>) {
        let top = self.table.top.get(shard as usize).copied().unwrap_or(0);
        let end = at.saturating_add(LOOK).min(top);
        let (mut id, mut v) = (at, Vec::new());
        while id < end && v.len() < max {
            if let Some((net, r)) = self.table.nets.get(&(shard, id)).filter(|x| hit(&x.0)) {
                v.push(view((shard, id), net, r));
            }
            id += 1;
        }
        (v, (id < top).then_some(id))
    }
    fn any(&self) -> bool {
        !self.many.is_empty() || self.bits.iter().any(|b| b.iter().next().is_some())
    }
}

/// 出方向的规则:协议检查加过滤器。`show route export` 也用它。
pub(crate) struct OutRules<'a> {
    pub cfg: &'a ChannelConfig,
    pub env: &'a RibEnv,
    pub silent: bool,
}

/// 只凭来历看,最优路由过不过得了出方向。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Pass {
    /// 说不准,要送过去细看。
    Unknown,
    /// 协议检查必拒。
    Rejected,
    /// 过得了协议检查,但过滤器必拒。
    Filtered,
}
impl Pass {
    /// 挡下一条更新时该记的数。
    pub fn count(self, st: &StatCell) {
        inc(&st.exp_updates_received);
        match self {
            Pass::Unknown => {}
            Pass::Rejected => inc(&st.exp_updates_rejected),
            Pass::Filtered => inc(&st.exp_updates_filtered),
        }
    }
}

pub(crate) enum OutVerdict {
    Pass,
    /// 协议拒绝;参数是要不要写跟踪。
    Rejected(bool),
    Filtered,
}

impl OutRules<'_> {
    /// 过滤器可能改动 `r`。
    pub fn run(&self, r: &mut Route) -> OutVerdict {
        match self.cfg.policy.preexport(r) {
            PreExport::Accept => return OutVerdict::Pass,
            PreExport::Reject => return OutVerdict::Rejected(true),
            PreExport::Drop => return OutVerdict::Rejected(false),
            PreExport::Process => {}
        }
        match &self.cfg.out_filter {
            FilterSpec::Accept => OutVerdict::Pass,
            FilterSpec::Reject => OutVerdict::Filtered,
            FilterSpec::Filter(f) => {
                let ctx = FilterCtx {
                    proto: self.cfg.proto,
                    router_id: self.cfg.router_id,
                    silent: self.silent,
                    env: self.env,
                };
                match f.run(&ctx, r) {
                    Verdict::Accept => OutVerdict::Pass,
                    _ => OutVerdict::Filtered,
                }
            }
        }
    }

    /// `rt_export_merged()`:`best` 已经通过;把其余可合并、也能通过的下一跳并进来。
    pub fn merge(&self, best: &mut Route, rest: impl Iterator<Item = Route>, limit: u8) {
        if !best.attrs.dest.is_reachable() {
            return;
        }
        let mut nhs: NextHops = NextHops::new();
        let silent = OutRules {
            silent: true,
            ..*self
        };
        for mut r in rest {
            if let OutVerdict::Pass = silent.run(&mut r) {
                merge_hops(&mut nhs, r.attrs.dest.next_hops(), limit);
            }
        }
        if nhs.is_empty() {
            return;
        }
        merge_hops(&mut nhs, best.attrs.dest.next_hops(), limit);
        if nhs.len() > 1 {
            let a = Arc::make_mut(&mut best.attrs);
            a.dest = Dest::Unicast(nhs);
        }
    }
}

/// `nexthop_merge()`:两个有序表归并、去重,最多留 `limit` 个。
fn merge_hops(a: &mut NextHops, b: &[NextHop], limit: u8) {
    a.extend(b.iter().cloned());
    a.sort_by(|x, y| x.order(y));
    a.dedup_by(|x, y| x.order(y).is_eq());
    a.truncate(limit as usize);
}

/// 通道的导出一侧,归发报文的线程所有。
pub struct Exporter {
    rib: Arc<Inner>,
    ch: Arc<ChannelShared>,
    cfg: Arc<ChannelConfig>,
    /// 照哪一份上限挡。换配置时等排着的发完才换,见 `shard::Mark::bar`。
    lim: Arc<LimitSet>,
    version: u32,
    q: Arc<SubQueue>,
    sent: Arc<Mutex<Exported>>,
    env: RibEnv,
    gen: u32,
    feed: u32,
    /// 这次下发还差几个分片。
    feed_left: usize,
    running: bool,
    /// 还没报出去的 `FeedBegin`。
    begin: Option<ExportEvent>,
    /// 最近放的标记;各分片过了哪个标记;停过,之前的都不算数了。
    mark: u64,
    passed: Box<[u64]>,
    /// 几个分片到了隔断。
    barred: usize,
    void: u64,
}

impl Exporter {
    pub(crate) fn new(rib: Arc<Inner>, ch: Arc<ChannelShared>, waker: Waker) -> Self {
        let sent = ch.sent.clone();
        {
            let mut g = lock(&sent);
            *g = Exported::default();
            g.bits.resize_with(rib.shards.len(), PagedBits::default);
            g.table.on = ch.cfg().export_table;
        }
        let q = Arc::new(SubQueue::new(
            ch.sub,
            rib.shards.len(),
            rib.tuning.export_window,
            ch.cfg().policy.prompt(),
        ));
        q.set_waker(Some(waker));
        Self {
            env: RibEnv::new(rib.clone()),
            version: ch.version.load(Acquire),
            cfg: ch.cfg(),
            lim: ch.limits(),
            gen: rib.next_gen(),
            mark: 0,
            passed: vec![0; rib.shards.len()].into(),
            barred: 0,
            void: 0,
            rib,
            ch,
            q,
            sent,
            feed: 0,
            feed_left: 0,
            running: false,
            begin: None,
        }
    }

    pub fn channel(&self) -> ChannelId {
        self.ch.id
    }

    /// 之后可以用 [`rest`](Self::rest) 攒小批。
    pub fn gather(&self) {
        let t = &self.rib.tuning;
        self.q.gather(t.export_window as usize * t.export_batch / 2);
    }
    /// 都取完了,歇一会儿再来:歇着时普通变化不叫醒,攒着等下一次 [`poll`](Self::poll)。
    /// 原来的最优没了、下一跳重算、默认路由、完整下发的收尾,以及攒得多了,照样马上叫。
    /// 返回假:没歇成,要接着 `poll`。返回真之后调用者必须自己定时回来。
    pub fn rest(&self) -> bool {
        self.q.rest()
    }

    /// 开始导出:先完整下发一遍,之后跟着变化。已经开始了就等于 [`refeed`](Self::refeed)。
    pub fn start(&mut self) {
        let initial = !self.running;
        self.feed += 1;
        self.feed_left = self.rib.shards.len();
        self.running = true;
        // 拿到都通知完为止:换参数的也拿着它通知,各分片看到的先后才一样
        let sent = self.sent.clone();
        let mut g = lock(&sent);
        // 停着的时候参数可能换过,连导出方式都可能变了
        g.running = Some(self.gen);
        self.version = self.ch.version.load(Acquire);
        self.cfg = self.ch.cfg();
        if initial {
            self.lim = self.ch.limits();
            self.lim.checked.store(true, Relaxed);
        }
        self.lim.export.reset();
        self.begin = Some(ExportEvent::FeedBegin {
            feed: self.feed,
            initial,
        });
        for s in &self.rib.shards {
            s.push_control(Tagged {
                m: Msg::SubStart {
                    q: self.q.clone(),
                    table: self.cfg.table,
                    mode: self.cfg.mode,
                    gen: self.gen,
                    feed: self.feed,
                    ch: Some(self.ch.id),
                },
                waves: self.rib.clock.now(),
            });
        }
    }

    /// 重新下发:内容没变也再报一次;现在过不了过滤器的会撤销。
    pub fn refeed(&mut self) {
        if self.running {
            self.start();
        }
    }

    /// 重发单个前缀的当前状态。表里没有时也会给一个撤销(如果宣告过)。
    pub fn resend(&mut self, net: Net) {
        if !self.running {
            return;
        }
        let s = self.rib.shard_of(&net);
        self.rib.shards[s].push_control(Msg::Resend {
            sub: self.ch.sub,
            net,
        });
    }

    /// 停止导出,忘掉宣告过什么;不发撤销(会话断了,对端自己会清)。
    pub fn stop(&mut self) {
        if !self.running {
            return;
        }
        self.running = false;
        let old = self.gen;
        self.gen = self.rib.next_gen();
        self.begin = None;
        self.barred = 0;
        self.feed_left = 0;
        for s in &self.rib.shards {
            s.push_control(Msg::SubStop(self.ch.sub, Some(old)));
        }
        while let Some((_, b, ..)) = self.q.pop() {
            self.q.taken(b.items.len());
        }
        self.void = self.mark;
        let mut g = lock(&self.sent);
        if g.running == Some(old) {
            g.running = None;
        }
        // 还没到的隔断不会来了;一条都没发着,没有什么要核的
        self.ch.limits().checked.store(true, Relaxed);
        g.many.clear();
        g.table.nets.clear();
        g.table.top.clear();
        for b in &mut g.bits {
            *b = PagedBits::default();
        }
        self.ch.exp().exp_routes.store(0, Relaxed);
    }

    /// 放一个标记。此刻已经在排队的(含完整下发还没发的部分)都从 [`poll`](Self::poll)
    /// 取走之后,[`passed`](Self::passed) 为真;之后才排进来的不影响,所以更新源源不断也
    /// 一定会过。同一前缀被后来的变化合并掉的,取走合并后的就算。
    ///
    /// 要等"到现在为止提交的更新都导出了",先等 [`Rib::fence`](crate::Rib::fence),再放标记。
    pub fn mark(&mut self) -> u64 {
        self.mark += 1;
        if self.running {
            for s in &self.rib.shards {
                s.push_control(Msg::Mark(self.ch.sub, self.mark));
            }
        } else {
            self.void = self.mark;
        }
        self.mark
    }

    /// 标记过了没有。放标记之后停过导出的也算过:那些变化不再需要发了。
    pub fn passed(&self, mark: u64) -> bool {
        mark <= self.void || self.passed.iter().all(|p| *p >= mark)
    }

    /// 大约还有多少条没取走。同一前缀的几次变化合并成一条。
    pub fn pending(&self) -> usize {
        self.q.waiting()
    }

    /// 正在完整下发。
    pub fn is_feeding(&self) -> bool {
        self.feed_left > 0
    }

    /// 有事件等着取(取出来过滤之后可能一条也不剩)。
    pub fn has_pending(&self) -> bool {
        self.begin.is_some() || !self.q.is_empty()
    }

    /// 取事件追加到 `out`,凑到 `max` 条左右为止(按批取,可能略多)。返回真表示还有,应再调。
    pub fn poll(&mut self, max: usize, out: &mut Vec<ExportEvent>) -> bool {
        if !self.running {
            return false;
        }
        let v = self.ch.version.load(Acquire);
        if v != self.version {
            self.version = v;
            self.cfg = self.ch.cfg();
        }
        out.extend(self.begin.take());
        let base = out.len();
        let sent = self.sent.clone();
        // 取走最后一批时就知道后面没有了;再放进来的那一批会来叫,不用再空问一次
        let mut more = true;
        while more && out.len() - base < max {
            let Some((shard, b, wake, left)) = self.q.pop() else {
                return false;
            };
            more = left;
            if wake {
                self.rib.shards[shard].push_urgent(Urgent::Ready(self.ch.sub));
            }
            if b.gen != self.gen {
                self.q.taken(b.items.len());
                continue;
            }
            if let Some(m) = b.mark {
                self.passed[shard] = m;
            }
            if b.gone > 0 {
                let c = &self.ch.exp().exp_withdraws_received;
                c.store(c.load(Relaxed).wrapping_add(b.gone), Relaxed);
            }
            {
                let mut g = lock(&sent);
                for n in &b.items {
                    self.net(&mut g, shard, n, &b.attrs, out);
                }
            }
            // 条数改完了才算取走,见 `Msg::Refresh`
            self.q.taken(b.items.len());
            if let Some(lim) = b.bar {
                self.unbar(lim);
            }
            if b.feed_end == Some(self.feed) && self.feed_left > 0 {
                self.feed_left -= 1;
                if self.feed_left == 0 {
                    out.push(ExportEvent::FeedEnd { feed: self.feed });
                }
            }
        }
        more
    }

    /// 又一个分片到了隔断。都到了:换之前排着的都发完了,之后的一条都还没发,现在的条数正好用来核。
    fn unbar(&mut self, lim: Arc<LimitSet>) {
        self.barred += 1;
        if self.barred < self.rib.shards.len() {
            return;
        }
        self.barred = 0;
        let n = self.ch.exp().exp_routes.load(Relaxed);
        self.rib.verify_export(self.ch.id, &lim, n);
        self.lim = lim;
        for s in &self.rib.shards {
            s.push_urgent(Urgent::Unbar(self.ch.sub, self.gen));
        }
    }

    fn net(
        &self,
        g: &mut Exported,
        shard: usize,
        n: &NetState,
        attrs: &[(Arc<RouteAttrs>, Option<NhGroup>)],
        out: &mut Vec<ExportEvent>,
    ) {
        let of = |r: &RouteOut| &attrs[r.at as usize];
        let st = self.ch.exp();
        let route = |r: &RouteOut| Route {
            net: n.net,
            src: r.src,
            sender: r.sender,
            attrs: of(r).0.clone(),
            lastmod: r.lastmod,
            filtered: false,
        };
        let key = (shard as u16, n.id);
        match self.cfg.mode {
            ExportMode::Optimal | ExportMode::Merged(_) => {
                let had = g.bits[shard].test(n.id);
                let mut nh = None;
                let new = match n.routes.first() {
                    None if n.blocked != Pass::Unknown => {
                        n.blocked.count(st);
                        None
                    }
                    None => {
                        inc(&st.exp_withdraws_received);
                        None
                    }
                    Some(r) => {
                        inc(&st.exp_updates_received);
                        let mut x = route(r);
                        let ok = self.filter(&mut x, true);
                        if ok {
                            if let ExportMode::Merged(limit) = self.cfg.mode {
                                let rest = n.routes[1..].iter().map(route);
                                self.rules().merge(&mut x, rest, limit);
                            }
                            nh = same_hops(of(r), &x);
                        }
                        ok.then_some(x)
                    }
                };
                match self.notify(&mut g.table, (key, n.feed), n.net, None, new, had, nh, out) {
                    Some(true) => {
                        g.bits[shard].set(n.id);
                    }
                    Some(false) => {
                        g.bits[shard].clear(n.id);
                    }
                    None => {}
                }
            }
            ExportMode::Accepted => {
                inc(if n.routes.is_empty() {
                    &st.exp_withdraws_received
                } else {
                    &st.exp_updates_received
                });
                let old = g.many.get(&key).and_then(|v| v.first()).cloned();
                let mut new = None;
                for r in &n.routes {
                    if !n.feed && old.as_ref().is_some_and(|o| unchanged(o, r.src, &of(r).0)) {
                        return; // 仍是原来那条
                    }
                    let mut p = route(r);
                    if self.filter(&mut p, true) {
                        new = Some((same_hops(of(r), &p), (r.src, of(r).0.clone()), p));
                        break;
                    }
                }
                let (nh, mark, new) = match new {
                    Some((nh, m, p)) => (nh, Some(m), Some(p)),
                    None => (None, None, None),
                };
                let had = old.is_some();
                match self.notify(&mut g.table, (key, n.feed), n.net, None, new, had, nh, out) {
                    Some(true) => {
                        g.many.insert(key, mark.into_iter().collect());
                    }
                    Some(false) => {
                        g.many.remove(&key);
                    }
                    None => {}
                }
            }
            ExportMode::Any => {
                let mut olds = g.many.remove(&key).unwrap_or_default();
                let mut now = Sent::new();
                for r in &n.routes {
                    let i = olds.iter().position(|o| o.0 == r.src);
                    let old = i.map(|i| olds.swap_remove(i));
                    if let Some(o) = &old {
                        if !n.feed && unchanged(o, r.src, &of(r).0) {
                            now.extend(old);
                            continue;
                        }
                    }
                    if r.fresh {
                        inc(&st.exp_updates_received);
                    }
                    let mut x = route(r);
                    let new = self.filter(&mut x, r.fresh).then_some(x);
                    let nh = new.as_ref().and_then(|p| same_hops(of(r), p));
                    let had = old.is_some();
                    let (at, src) = ((key, n.feed), Some(r.src));
                    let up = self.notify(&mut g.table, at, n.net, src, new, had, nh, out);
                    // 没有变化而原来宣告着的,仍然宣告着
                    if up.unwrap_or(had) {
                        now.push((r.src, of(r).0.clone()));
                    }
                }
                for o in olds {
                    let at = (key, n.feed);
                    self.notify(&mut g.table, at, n.net, Some(o.0), None, true, None, out);
                }
                if !now.is_empty() {
                    g.many.insert(key, now);
                }
            }
        }
    }

    fn rules(&self) -> OutRules<'_> {
        OutRules {
            cfg: &self.cfg,
            env: &self.env,
            silent: false,
        }
    }

    /// `export_filter()`。`count` 为假:这条没变过,上次数过也记过了。
    fn filter(&self, r: &mut Route, count: bool) -> bool {
        let st = self.ch.exp();
        let dest = r.attrs.dest.as_str();
        let text = match self.rules().run(r) {
            OutVerdict::Pass => return true,
            OutVerdict::Rejected(trace) => {
                if count {
                    inc(&st.exp_updates_rejected);
                }
                trace.then_some("rejected by protocol")
            }
            OutVerdict::Filtered => {
                if count {
                    inc(&st.exp_updates_filtered);
                }
                Some("filtered out")
            }
        };
        if let (Some(t), true) = (text, count && self.cfg.trace_filters) {
            self.trace(t, &r.net, r.src, dest);
        }
        false
    }

    /// `do_rt_notify()`。返回之后这一条是不是"宣告着";`None` 表示没有变化。
    #[allow(clippy::too_many_arguments)]
    fn notify(
        &self,
        table: &mut OutTable,
        (key, feed): ((u16, u32), bool),
        net: Net,
        path: Option<RouteSrc>,
        new: Option<Route>,
        had: bool,
        nh_group: Option<NhGroup>,
        out: &mut Vec<ExportEvent>,
    ) -> Option<bool> {
        if new.is_none() && !had {
            return None;
        }
        let st = self.ch.exp();
        if let (Some(r), false) = (&new, had) {
            let n = st.exp_routes.load(Relaxed);
            let hit = |l| self.rib.hooks.limit_hit(self.ch.id, LimitDir::Export, l);
            if self.lim.export.check(n, hit) {
                inc(&st.exp_updates_rejected);
                if self.cfg.trace_filters {
                    self.trace("rejected [limit]", &net, r.src, r.attrs.dest.as_str());
                }
                return None;
            }
        }
        if !table.update(key, net, path, new.as_ref(), feed) {
            return None;
        }
        inc(if new.is_some() {
            &st.exp_updates_accepted
        } else {
            &st.exp_withdraws_accepted
        });
        if had {
            dec(&st.exp_routes);
        }
        if new.is_some() {
            inc(&st.exp_routes);
        }
        if let (true, Some(r)) = (self.cfg.trace_routes, &new) {
            let t = if had { "replaced" } else { "added" };
            self.trace(t, &net, r.src, r.attrs.dest.as_str());
        }
        let up = new.is_some();
        out.push(ExportEvent::Route(RouteChange {
            net,
            path,
            new,
            replaces: had,
            nh_group,
            pin: FlowPin::of(&net),
        }));
        Some(up)
    }

    fn trace(&self, text: &str, net: &Net, src: RouteSrc, dest: &'static str) {
        self.rib.hooks.trace(&Trace {
            channel: self.ch.id,
            export: true,
            text,
            net,
            src,
            dest,
        });
    }

    /// 宣告着任何东西没有。
    pub fn has_exported(&self) -> bool {
        lock(&self.sent).any()
    }
}

impl Drop for Exporter {
    fn drop(&mut self) {
        self.stop();
    }
}

fn unchanged(o: &(RouteSrc, Arc<RouteAttrs>), src: RouteSrc, a: &Arc<RouteAttrs>) -> bool {
    o.0 == src && (Arc::ptr_eq(&o.1, a) || *o.1 == **a)
}

/// 过滤器没动下一跳时,保留下一跳组编号。
fn same_hops(r: &(Arc<RouteAttrs>, Option<NhGroup>), p: &Route) -> Option<NhGroup> {
    let same = || Arc::ptr_eq(&r.0, &p.attrs) || r.0.dest == p.attrs.dest;
    r.1.filter(|_| same())
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;

    /// 取的一方刚要歇,急的一批正好压进来:要么没歇成,要么被叫醒,不会睡过去。
    #[test]
    fn urgent_wakes_a_resting_consumer() {
        loom::model(|| {
            let q = loom::sync::Arc::new(Queue::<u8>::new(1, 4));
            q.gather(100);
            let bell =
                loom::sync::Arc::new((loom::sync::Mutex::new(false), loom::sync::Condvar::new()));
            let b2 = bell.clone();
            q.set_waker(Some(Arc::new(move || {
                *b2.0.lock().unwrap() = true;
                b2.1.notify_all();
            })));
            let p = q.clone();
            let t = loom::thread::spawn(move || {
                // 前一批不急,可能没叫;急的那批到时队列已经不空
                p.push(0, 1, 1, false);
                p.push(0, 2, 1, true);
            });
            let mut got = vec![];
            while got.len() < 2 {
                match q.pop() {
                    Some((_, x, ..)) => got.push(x),
                    None => {
                        if q.rest() {
                            // 这里不设定时:只靠叫醒
                            let mut g = bell.0.lock().unwrap();
                            while !*g {
                                g = bell.1.wait(g).unwrap();
                            }
                            *g = false;
                        }
                    }
                }
            }
            assert_eq!(got, [1, 2]);
            t.join().unwrap();
        });
    }

    /// 歇着时条数攒满把分片挡住:挡住之前叫过,取走之后分片又被叫醒,都走得完。
    #[test]
    fn gathering_consumer_and_stalled_shard() {
        // 不限抢占次数要跑近两分钟
        let mut b = loom::model::Builder::new();
        b.preemption_bound = Some(3);
        b.check(|| {
            let q = loom::sync::Arc::new(Queue::<u8>::new(1, 1));
            // 攒 1 条就叫,2 条就挡住
            q.gather(1);
            // (叫取的一方, 叫分片)
            let bell = loom::sync::Arc::new((
                loom::sync::Mutex::new((false, false)),
                loom::sync::Condvar::new(),
            ));
            let b2 = bell.clone();
            q.set_waker(Some(Arc::new(move || {
                b2.0.lock().unwrap().0 = true;
                b2.1.notify_all();
            })));
            let (p, b) = (q.clone(), bell.clone());
            let t = loom::thread::spawn(move || {
                for i in 0..3 {
                    while !p.credit(0, false) {
                        let mut g = b.0.lock().unwrap();
                        while !g.1 {
                            g = b.1.wait(g).unwrap();
                        }
                        g.1 = false;
                    }
                    p.push(0, i, 1, false);
                }
            });
            let mut got = vec![];
            while got.len() < 3 {
                match q.pop() {
                    Some((_, x, wake, _)) => {
                        got.push(x);
                        if wake {
                            bell.0.lock().unwrap().1 = true;
                            bell.1.notify_all();
                        }
                    }
                    None if q.rest() => {
                        let mut g = bell.0.lock().unwrap();
                        while !g.0 {
                            g = bell.1.wait(g).unwrap();
                        }
                        g.0 = false;
                    }
                    None => {}
                }
            }
            assert_eq!(got, [0, 1, 2]);
            t.join().unwrap();
        });
    }

    /// 窗口为 1:分片被挡住后一定会被叫醒,事件不丢、不乱序;通道一侧也不会漏掉唤醒。
    #[test]
    fn stalled_shard_is_woken() {
        loom::model(|| {
            let q = loom::sync::Arc::new(Queue::<u8>::new(1, 1));
            let bell = loom::sync::Arc::new((
                loom::sync::Mutex::new((false, false)),
                loom::sync::Condvar::new(),
            ));
            let b2 = bell.clone();
            q.set_waker(Some(Arc::new(move || {
                b2.0.lock().unwrap().0 = true;
                b2.1.notify_all();
            })));
            let (p, b) = (q.clone(), bell.clone());
            let t = loom::thread::spawn(move || {
                for i in 0..2 {
                    while !p.credit(0, false) {
                        let mut g = b.0.lock().unwrap();
                        while !g.1 {
                            g = b.1.wait(g).unwrap();
                        }
                        g.1 = false;
                    }
                    p.push(0, i, 1, false);
                }
            });
            let mut got = vec![];
            while got.len() < 2 {
                match q.pop() {
                    Some((_, x, wake, _)) => {
                        got.push(x);
                        if wake {
                            bell.0.lock().unwrap().1 = true;
                            bell.1.notify_all();
                        }
                    }
                    None => {
                        let mut g = bell.0.lock().unwrap();
                        while !g.0 {
                            g = bell.1.wait(g).unwrap();
                        }
                        g.0 = false;
                    }
                }
            }
            assert_eq!(got, [0, 1]);
            t.join().unwrap();
        });
    }
}

#[cfg(all(test, not(loom)))]
mod queue_tests {
    use super::*;

    /// 歇着时不断压普通的:不管是条数还是批数先到顶,挡住分片之前都已经叫过,
    /// 之后来的急批才有机会压进来。
    #[test]
    fn a_resting_consumer_is_woken_before_the_shard_stalls() {
        for each in [0, 1, 3, 128] {
            let q = Queue::<()>::new(2, 8);
            q.gather(512);
            let n = Arc::new(AtomicUsize::new(0));
            let m = n.clone();
            q.set_waker(Some(Arc::new(move || {
                m.fetch_add(1, Relaxed);
            })));
            assert!(q.rest());
            let mut pushed = 0;
            while q.credit(0, false) {
                // 每秒 500 条、歇 25 毫秒只有十来批,不该叫
                assert!(pushed > 20 || each > 3 || n.load(Relaxed) == 0);
                q.push(0, (), each, false);
                pushed += 1;
            }
            assert_eq!(n.load(Relaxed), 1, "每批 {each} 条,压了 {pushed} 批");
            // 别的分片没被连累
            assert!(q.credit(1, false));
        }
    }
}
