//! 导入:校验、填递归下一跳、入方向过滤、去重、按分片攒批。在收报文的线程里跑。

use crate::ahead::{Ahead, Step, HOLD};
use crate::api::*;
use crate::aspa::AspaRec;
use crate::channel::ChannelShared;
use crate::drive::Owed;
use crate::env::RibEnv;
use crate::hash::Seeds;
use crate::host::{bare, Countdown, Host, HostState};
use crate::mailbox::{Cost, Waker};
use crate::query::{Pick, Scan, Store};
use crate::recheck::Round;
use crate::rib::Inner;
use crate::roa::RoaTable;
use crate::shard::{After, DropKept, Gifts, Given, Item, ItemKind, Items, Msg, RawPart};
use crate::tabs::attr_cost;
use crate::wave::{Tagged, Waves};
use rbird_core::flow::{self, Pins};
use rbird_core::mpls::LabelError;
use rbird_core::*;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::Ordering::*;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// 第一次见到的下一跳最多等这么久。等不到先当不可达,结果出来后照常更新。
const HOST_WAIT: Duration = Duration::from_millis(500);
/// flowspec 规则第一次校验要等单播表灌完一遍,每个通道一共只等这么久。
const FLOW_WAIT: Duration = Duration::from_secs(2);
/// 最近用过的属性,按哈希直接寻址。
const CACHE: usize = 1024;
/// 协议给的原件,按地址直接寻址。真实的更新流里相邻两条属性相同的极少,隔几十上百条再来的却很多。
const RECENT: usize = 256;
/// 收下的 ROA 攒到这么多条就先生效,不等这一轮收完:收一轮的工夫里别的线程照样在过滤路由。
/// 每生效一次,碰到的桶都要重抄,不能太碎。
const EARLY: usize = 16 * 1024;
/// 先收下、还没往分片送的 ROA 最多攒这么多条,一条 24 字节;内存紧张时少攒。零碎的折算见
/// [`Ahead::weight`]。
const AHEAD: usize = 1 << 20;
const AHEAD_TIGHT: usize = 32 * 1024;
/// [`Importer::flush_some`] 一次送多少条(折合)。单核上这么多约占十毫秒 CPU,几个线程抢着跑时要等到
/// 四五十毫秒才送完。
const BITE: usize = 16 * 1024;
/// 扩展属性超过这么多字节的,上面两处只留最近一份:份数有上限而每份多大由对端说了算,开了扩展
/// 报文时一份能到 64 KB,全留着一个会话能攒一百多兆。正常的只有一两百字节。
const BIG: usize = 2048;

type Map<K, V> = HashMap<K, V, ahash::RandomState>;

struct Done {
    full: Arc<RouteAttrs>,
    attrs: Arc<RouteAttrs>,
    hash: u32,
    host: Option<Arc<Host>>,
}

struct Prepared {
    /// 协议给的原件;同一个报文里的前缀共用它。
    given: Arc<RouteAttrs>,
    /// 填好解析结果,给过滤器看。
    full: Arc<RouteAttrs>,
    /// 存进表的样子(没填解析结果)和它的哈希。过滤器改过的用不上它,所以用到才算。
    base: Option<(Arc<RouteAttrs>, u32)>,
    host: Option<(Arc<Host>, Arc<HostState>)>,
    /// 上一条过滤后的结果和由它整理出来的样子。同一份属性的几条路由,过滤器常常给出同一个
    /// `Arc`,那就不必每条都重新整理、算哈希、去重。留着原件,地址不会被别的属性复用。
    done: Option<Done>,
}

pub struct Importer {
    rib: Arc<Inner>,
    ch: Arc<ChannelShared>,
    cfg: Arc<ChannelConfig>,
    version: u32,
    id: u64,
    waker: Option<Waker>,
    env: RibEnv,
    sources: Map<u32, RouteSrc>,
    source_gen: u32,
    hosts: Map<Arc<Recursive>, Arc<Host>>,
    flow_wait: Duration,
    /// 最近整理过的;原件的 `Arc` 留在里面,地址不会被别的属性用上。
    recent: Vec<Option<Prepared>>,
    /// 正在处理的这条在 `recent` 里的位置。
    at: usize,
    /// 还没记进共用计数的:收到的更新、撤销。这两个计数几个句柄可能共用,逐条去加不值得。
    counted: [u32; 2],
    /// 跨前缀去重:过滤器逐条改属性,结果常常相同。各分片因此拿到同一份 `Arc`,
    /// 不会每个分片各存一份。
    cache: Vec<Option<(u32, Arc<RouteAttrs>)>>,
    batch: Vec<Items>,
    /// 各批用到的属性,与 `batch` 对应。
    given: Vec<Gifts>,
    /// 各批第一条提交时是哪一代。
    waves: Vec<Waves>,
    /// 按分片排着还没送出去的。
    backlog: Vec<VecDeque<(Cost, Tagged<Msg>)>>,
    blocked: bool,
    /// 正在从 `import table` 重放:(分片, 走到哪)。
    replay: Option<(usize, u32)>,
    /// 重放的是等首次 ROA 收齐的那些(见 `recheck.rs`),走到了哪一遍。
    recheck: Option<Pass>,
    /// 等重判的占到上限了。
    over: bool,
    /// 往 ROA 表里交的才有:表、它的订阅编号。
    roa: Option<(Arc<RoaTable>, u32)>,
    /// 收下了、还没提前生效的 ROA;提前生效过、还没全送进分片的那一轮。
    fresh: Vec<Net>,
    /// 同上,ASPA 的。
    fresh_aspa: Vec<AspaRec>,
    /// 各批占着的规则,与 `batch` 对应。
    pins: Vec<Pins>,
    round: Option<u64>,
    /// 先收下、还没往分片送的 ROA。
    ahead: Ahead,
    /// 它占的内存;头一次用到才记账。
    ahead_mem: Option<Arc<MemAccount>>,
    /// 一共收下多少条(操作也算一条)、其中已经往分片送完多少。
    taken: u64,
    handed: u64,
    /// 整理好了、分片还没全收下的,最晚什么时候该接着送。
    started: Option<Instant>,
    /// 没分到标签、当作撤销了的,原样留着等 [`retry_labels`](Self::retry_labels)。没有带标签的通道时一直是空的。
    missed: BTreeMap<(Net, u32), Missed>,
    /// 它们占多少,已经记进通道的内存账和 `Inner::missed`。
    missed_bytes: usize,
    /// 留不下了,已经说过。
    missed_over: bool,
    /// 正在补,不是又收到一次。
    again: bool,
    /// 对端正在重发的一遍,还没见到结尾。
    resend: Option<Arc<Round>>,
}

struct Missed {
    given: Arc<RouteAttrs>,
    /// 等的是哪一个写死的标签;`None` 是动态段用完了。
    label: Option<u32>,
    /// 这一轮刷新里还没重新出现过。
    stale: bool,
    bytes: usize,
}
impl Missed {
    /// 属性按各占一份算:共用的会多算,但撤掉头一条之后剩下的也不会没人管。
    fn cost(a: &RouteAttrs) -> usize {
        size_of::<RouteAttrs>()
            + size_of::<(Net, u32)>()
            + size_of::<Self>()
            + 32
            + a.ext.heap_bytes()
    }
}
/// 每个句柄最多留这么多条没分到标签的;再多的等下次重载,和官方一样。
///
/// 它们没进表,接收和导入上限都数不到,而一条能带 64 KB 属性:所以另按字节封顶,一个句柄多少、全部一共多少。
const MISSED: usize = 16 * 1024;
const MISSED_BYTES: usize = 8 << 20;
const MISSED_TOTAL: usize = 32 << 20;

/// 重判走到了哪一遍。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Pass {
    /// 内存不够:放行的按现在的 ROA 重判,仍放行的释放,该拒的不撤、接着留;被拒的接着留。
    Early,
    /// 最后一次,先放行的,再被拒的。
    Accepted,
    Rejected,
}

/// [`Importer::flush_some`] 送到了哪一步。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sent {
    /// 都送完了。
    All,
    /// 送了一段,还有排着的,分片也还收得下。没有人会来叫醒,要自己接着送。
    Some,
    /// 分片忙,没收完;腾出位置会叫醒。
    Stuck,
}

/// 先收下、还没往分片送的有多少,见 [`Importer::behind`]。
#[derive(Clone, Copy, Debug)]
pub struct Behind {
    /// 折合多少条,连同正往分片送、还没收下的。
    pub len: usize,
    /// 到了这么多就先别读,降到一半再读。
    pub max: usize,
    /// 是因为内存紧张才只让攒这么多。看此刻的级别,压力一过就照常读。
    pub tight: bool,
    /// 紧张已经过去一阵了(降级有延时),再紧张就算另一次。
    pub calm: bool,
    /// 不能先读着(导入过滤器要逐条算),而分片又没收完:先别读。
    pub stuck: bool,
    /// 每读一轮就该送一次。
    pub direct: bool,
    /// 没送完的最晚什么时候该开始送,堵在半路的也算;都送完了是 `None`。要不要送、定时器定到几时,
    /// 都只看它:两处各算各的,对不上就空转。
    pub due: Option<Instant>,
}
impl Behind {
    /// 该不该停读;`was` 是现在停着没有。停下之后降到一半再读,免得读读停停。
    pub fn full(&self, was: bool) -> bool {
        self.stuck || self.len >= if was { self.max / 2 } else { self.max }
    }
}

/// 在这一批里排第几;刚用过的不再放一份(开了 `import table` 时过滤前后的两份交替出现,
/// 所以看最后两份)。
fn put(v: &mut Gifts, attrs: &Arc<RouteAttrs>, hash: u32, host: Option<&Arc<Host>>) -> u32 {
    let same = |g: &Given| {
        Arc::ptr_eq(&g.attrs, attrs) && g.host.as_ref().map(Arc::as_ptr) == host.map(Arc::as_ptr)
    };
    if let Some(k) = v.iter().rev().take(2).position(same) {
        return (v.len() - 1 - k) as u32;
    }
    v.push(Given {
        attrs: attrs.clone(),
        hash,
        host: host.cloned(),
    });
    v.len() as u32 - 1
}

/// 一条消息本身占多少。
const MSG: usize = size_of::<(Cost, Tagged<Msg>)>();
/// 一条 flowspec 规则除了正文还占多少。
const RULE: usize = 128;

/// 一批更新连同带着的属性占多少内存。几批共用一份的,每批都算:宁可早停一点,不能少算。
/// 重放带的那份在表里,不算。
fn batch_bytes(items: &Items, given: &Gifts) -> usize {
    let rules = match items.first().map(|i| &i.net) {
        // 一个通道里都是同一类
        Some(Net::Flow4(..) | Net::Flow6(..)) => (items.iter())
            .filter_map(|i| flow::of(&i.net))
            .map(|f| RULE + f.wire().len())
            .sum(),
        _ => 0,
    };
    items.capacity() * size_of::<Item>()
        + given.capacity() * size_of::<Given>()
        + given.iter().map(|g| attr_cost(&g.attrs)).sum::<usize>()
        + rules
}

impl Importer {
    pub(crate) fn new(rib: Arc<Inner>, ch: Arc<ChannelShared>) -> Self {
        let n = rib.shards.len();
        ch.recheck.users.fetch_add(1, SeqCst);
        Self {
            env: RibEnv::new(rib.clone()),
            version: ch.version.load(Acquire),
            cfg: ch.cfg(),
            id: rib.next_gen() as u64,
            waker: None,
            sources: Map::default(),
            source_gen: 0,
            hosts: Map::default(),
            flow_wait: FLOW_WAIT,
            recent: Vec::new(),
            at: 0,
            counted: [0; 2],
            cache: Vec::new(),
            batch: (0..n).map(|_| Items::new()).collect(),
            given: (0..n).map(|_| Gifts::new()).collect(),
            waves: vec![Waves::default(); n],
            backlog: (0..n).map(|_| VecDeque::new()).collect(),
            blocked: false,
            replay: None,
            recheck: None,
            over: false,
            roa: rib.roa_sub(ch.cfg().table),
            fresh: Vec::new(),
            fresh_aspa: Vec::new(),
            pins: vec![Pins::default(); n],
            round: None,
            ahead: Ahead::default(),
            ahead_mem: None,
            taken: 0,
            handed: 0,
            started: None,
            missed: BTreeMap::new(),
            missed_bytes: 0,
            missed_over: false,
            again: false,
            resend: None,
            rib,
            ch,
        }
    }

    /// 分片忙过之后有空位时调;可能来自任何线程,不得阻塞。
    pub fn set_waker(&mut self, w: Waker) {
        self.waker = Some(w);
    }

    pub fn channel(&self) -> ChannelId {
        self.ch.id
    }

    /// 本协议的一个路由来源。`private` 由协议自定,没有区分的传 0。
    pub fn source(&mut self, private: u32) -> RouteSrc {
        let g = self.rib.sources.generation();
        if g != self.source_gen {
            self.source_gen = g;
            self.sources.clear();
        }
        let (rib, proto) = (&self.rib, self.ch.proto);
        *self
            .sources
            .entry(private)
            .or_insert_with(|| rib.sources.get(proto, private))
    }

    fn refresh(&mut self) {
        let v = self.ch.version.load(Acquire);
        if v != self.version {
            self.version = v;
            let new = self.ch.cfg();
            let old = std::mem::replace(&mut self.cfg, new);
            if self.ch.recheck.unfinished() && !old.in_filter.same(&self.cfg.in_filter) {
                self.forget_kept();
            }
        }
    }

    /// 提交一条更新。不阻塞(第一次见到的递归下一跳除外,最多等一圈分片的答复)。
    /// 处理完一批后要调 [`flush`](Self::flush)。
    pub fn update(&mut self, u: RouteUpdate) {
        self.refresh();
        self.taken += 1;
        let u = match self.ahead.is_empty() {
            true => u,
            // 前面还有排着的,不能抢到它们前头
            false => match self.ahead.push(u) {
                Ok(()) => return,
                Err(u) => u,
            },
        };
        self.submit(u, None, false);
    }

    /// 收下一条 ROA,先不往分片送。收完一轮调 [`take_effect`](Self::take_effect),过滤器就看得见;
    /// 进表要等 [`flush`](Self::flush),没有别的可读了再调。攒多了见 [`behind`](Self::behind)。
    pub fn put_off(&mut self, u: RouteUpdate) {
        self.refresh();
        // 有过滤器的先过滤才知道要不要,照原来的走
        if !self.reads_ahead() {
            return self.update(u);
        }
        self.taken += 1;
        if let Err(u) = self.ahead.push(u) {
            self.submit(u, None, false);
        }
    }

    /// 收下的 ROA 当场生效,不等进表。
    pub fn take_effect(&mut self) {
        self.show_early();
        let ok = self.shows_early() && self.reads_ahead();
        if !ok {
            self.ahead.not_early();
        }
        let Some((t, _)) = &self.roa else { return };
        // 各段各有自己的一轮,但一起换上去:段切得很碎时,逐段换要慢几千倍
        let mut new: Vec<_> = (self.ahead.unseen())
            .map(|c| (c.fresh(), &mut c.round))
            .collect();
        new.retain(|(n, _)| !n.is_empty());
        if !new.is_empty() {
            t.early_all(new.iter_mut().map(|(n, r)| (&mut **r, &n[..])));
        }
        self.note_mem();
    }

    /// 手里没送出去的记进过载的账。只给 ROA:别的通道一堵就停读,攒不下来。
    fn note_mem(&mut self) {
        if self.roa.is_none() {
            return;
        }
        let n = self.ahead.bytes() + self.pending() * size_of::<Item>();
        if n > 0 && self.ahead_mem.is_none() {
            let name = self.rib.proto(self.ch.proto).map(|p| p.name);
            let name = format!("{}.{} queue", name.as_deref().unwrap_or("?"), self.cfg.name);
            self.ahead_mem = Some(self.rib.pressure.account(name));
        }
        if let Some(m) = &self.ahead_mem {
            m.store(n);
        }
    }

    /// 整理好了、分片还没收下的条数。
    fn pending(&self) -> usize {
        let sealed = self.backlog.iter().flatten().map(|x| x.0.items);
        sealed.sum::<usize>() + self.batch.iter().map(|b| b.len()).sum::<usize>()
    }

    /// 收下的可以先排着,接着读。
    fn reads_ahead(&self) -> bool {
        // ASPA 带着属性,压不紧,量也小得多:照平常的走
        self.roa.as_ref().is_some_and(|(t, _)| t.packs())
            && matches!(self.cfg.in_filter, FilterSpec::Accept)
    }

    /// 收下了、还没往分片送的。
    pub fn behind(&self) -> Behind {
        let tight = self.rib.pressure.now().0 > PressureLevel::Normal;
        Behind {
            len: self.ahead.weight() + self.pending(),
            max: if tight { AHEAD_TIGHT } else { AHEAD },
            tight,
            calm: self.rib.pressure.parts().0 == PressureLevel::Normal,
            stuck: self.blocked && !self.reads_ahead(),
            direct: !self.reads_ahead(),
            due: self.started.into_iter().chain(self.ahead.due()).min(),
        }
    }

    /// (一共收下多少, 其中往分片送完多少)。想知道此刻手里的什么时候送完:记下前一个,等后一个追上。
    pub fn progress(&self) -> (u64, u64) {
        (self.taken, self.handed)
    }

    /// 本通道的 ROA 可不可以不等分片就生效:会不会超限、收不收新的要分片才知道,这样的不行。
    fn shows_early(&self) -> bool {
        self.roa.is_some()
            && self.cfg.limits.import.is_none()
            && self.cfg.limits.receive.is_none()
            && self.ch.intake.get() == Intake::Open
    }

    fn miss(&mut self, net: Net, private: u32, given: Arc<RouteAttrs>, label: Option<u32>) {
        let bytes = Missed::cost(&given);
        // 会挡住的上限:放得进表的最多这么多,等着的也不多留
        let cap = |l: &Option<Limit>| l.filter(|l| l.action != LimitAction::Warn).map(|l| l.max);
        let l = &self.cfg.limits;
        let most = [cap(&l.receive), cap(&l.import)]
            .into_iter()
            .flatten()
            .min();
        // 再试一次又没分到的本来就留着,不重新排队:空出来的地方可能已经给了别的通道
        let ok = self.again
            || self.missed.len() < most.map_or(MISSED, |m| MISSED.min(m as usize))
                && self.missed_bytes + bytes <= MISSED_BYTES
                && self.rib.missed.load(Relaxed) + bytes <= MISSED_TOTAL
                && !self.starved();
        if !ok {
            return self.missed_too_many();
        }
        let m = Missed {
            given,
            label,
            stale: false,
            bytes,
        };
        self.missed_bytes += bytes;
        self.ch.mem.add(bytes);
        self.rib.missed.fetch_add(bytes, Relaxed);
        // 同一条先去掉了旧的,见 `submit`
        self.missed.insert((net, private), m);
    }
    fn missed_too_many(&mut self) {
        if !std::mem::replace(&mut self.missed_over, true) {
            self.rib.hooks.warn(&format!(
                "Too many routes without an MPLS label in channel {}, the rest will not be retried until reload",
                self.cfg.name
            ));
        }
    }
    /// 去掉 `gone` 说的那些。
    fn unmiss(&mut self, mut gone: impl FnMut(&(Net, u32), &Missed) -> bool) {
        let mut n = 0;
        self.missed.retain(|k, m| {
            let go = gone(k, m);
            n += if go { m.bytes } else { 0 };
            !go
        });
        self.missed_freed(n);
    }
    fn missed_freed(&mut self, bytes: usize) {
        self.missed_bytes -= bytes;
        self.ch.mem.sub(bytes);
        self.rib.missed.fetch_sub(bytes, Relaxed);
    }
    fn starved(&self) -> bool {
        self.rib.pressure.parts().0 == PressureLevel::Critical
    }

    /// 又有标签可分了:把没分到的再送一次,只送这些,不请对端重发,也不动上限。返回补上了几条;
    /// 之后要调 [`flush`](Self::flush)。动态段又用完时就停下,所以还回来一个标签只多试一次。
    ///
    /// 内存危急时改为全放掉,等下次重载。
    pub fn retry_labels(&mut self) -> usize {
        self.refresh();
        if !self.missed.is_empty() && self.starved() {
            self.unmiss(|_, _| true);
            self.missed_too_many();
            return 0;
        }
        let (mut done, mut full) = (0, false);
        let mut from = std::ops::Bound::Unbounded;
        while let Some((k, m)) = self.missed.range((from, std::ops::Bound::Unbounded)).next() {
            let (k, given, label) = (*k, m.given.clone(), m.label);
            let stale = m.stale;
            from = std::ops::Bound::Excluded(k);
            if full && label.is_none() {
                continue;
            }
            let u = RouteUpdate {
                net: k.0,
                src: self.source(k.1),
                attrs: Some(given),
            };
            self.again = true;
            self.submit(u, None, false);
            self.again = false;
            match self.missed.get_mut(&k) {
                None => done += 1,
                Some(m) => {
                    m.stale = stale;
                    full |= m.label.is_none();
                }
            }
        }
        self.missed_over &= !self.missed.is_empty();
        done
    }

    /// 有几条没分到标签、留着等的。
    pub fn without_label(&self) -> usize {
        self.missed.len()
    }

    /// `replay` 是从 `import table` 取出来的那份属性;`shown` 表示已经提前生效过。
    fn submit(&mut self, u: RouteUpdate, replay: Option<Arc<RouteAttrs>>, shown: bool) {
        if !self.missed.is_empty() {
            if let Some(m) = self.missed.remove(&(u.net, u.src.private)) {
                self.missed_freed(m.bytes);
            }
        }
        let hash = self.rib.seeds.net(&u.net);
        let s = Seeds::shard(hash, self.batch.len());
        let (mut rejected, mut raw) = (false, RawPart::None);
        let kind = match u.attrs {
            None => {
                self.counted[1] += 1;
                ItemKind::Withdraw
            }
            Some(a) => {
                // 重判不是又收到一次
                let counts = !self.again && (replay.is_none() || self.recheck.is_none());
                self.counted[0] += counts as u32;
                let k = self.route(s, u.net, u.src, a, &mut rejected);
                let unsure = self.env.take_unsure();
                // 被过滤掉、只是留着看的不算
                let taken = match k {
                    ItemKind::Route {
                        filtered: false,
                        at,
                    } => Some(at),
                    _ => None,
                };
                if let (Some(at), false, true) = (taken, shown, self.shows_early()) {
                    match u.net {
                        Net::Aspa(asn) => {
                            let who = (self.ch.id, u.src.global);
                            let given = self.given[s].get(at as usize);
                            let new = given.and_then(|g| AspaRec::of(asn, who, &g.attrs));
                            self.fresh_aspa.extend(new);
                        }
                        net => self.fresh.push(net),
                    }
                    if self.fresh.len() + self.fresh_aspa.len() >= EARLY {
                        self.show_early();
                    }
                }
                let last = self.recent.get(self.at).is_some_and(Option::is_some);
                raw = match (replay, last) {
                    (Some(a), _) => {
                        let after = match self.recheck {
                            _ if !unsure => After::Settled,
                            Some(Pass::Early) => After::Keep,
                            _ => After::Lose,
                        };
                        RawPart::Replay(a, after)
                    }
                    (None, true) if self.cfg.import_table || unsure && self.keeps(rejected) => {
                        RawPart::New(self.as_given(s))
                    }
                    _ => RawPart::None,
                };
                k
            }
        };
        let class = if u.src.proto == self.ch.proto {
            self.ch.class
        } else {
            self.rib
                .proto(u.src.proto)
                .map_or(self.ch.class, |p| p.class)
        };
        if self.batch[s].is_empty() {
            self.waves[s] = self.rib.clock.now();
        }
        self.pins[s].hold(&u.net);
        self.batch[s].push(Item {
            net: u.net,
            hash,
            src: u.src,
            class,
            kind,
            rejected,
            raw,
        });
        if self.batch[s].len() >= self.rib.tuning.import_batch {
            self.seal(s);
            self.send(s, None);
        }
    }

    /// 入方向过滤器换了:从 `import table` 重放,不用请对端重发。返回假表示通道没开它,
    /// 只能走路由刷新。之后反复调 [`step_reload`](Self::step_reload) 直到做完;再调一次
    /// 是从头重来。上限状态一并重置(`channel_request_reload()`)。
    ///
    /// 同一通道有几个导入句柄时,改完配置要让**其余**句柄都先 `flush()` 过(返回真),再由
    /// 一个句柄重放:它们手里攒着的是用旧过滤器算的。
    pub fn start_reload(&mut self) -> bool {
        self.refresh();
        if !self.cfg.import_table {
            return false;
        }
        self.reset_limits();
        self.replay = Some((0, 0));
        true
    }

    /// 这条的结论以后可能会变,留不留得下。
    fn keeps(&mut self, rejected: bool) -> bool {
        let rc = &self.ch.recheck;
        if !rc.unfinished() {
            // 提前收了场,ROA 还没收齐:留不下了,但要数出来
            if rc.early.load(Relaxed) {
                rc.lost[rejected as usize].fetch_add(1, Relaxed);
            }
            return false;
        }
        let (memory, _) = self.rib.pressure.parts();
        let room = self.rib.kept.room(rc, rejected);
        let calm = match rejected {
            true => memory < PressureLevel::Critical,
            false => memory == PressureLevel::Normal,
        };
        // 被拒的不算进接收上限(和官方一样),但留也不多留过它
        let most = self.cfg.limits.receive.filter(|_| rejected);
        let few = most.is_none_or(|l| rc.kept[1].load(Relaxed) < l.max);
        self.over |= !room;
        let ok = room && calm && few && rc.keeps(rejected);
        if !ok {
            rc.lost[rejected as usize].fetch_add(1, Relaxed);
        }
        ok
    }

    /// 等首次 ROA 收齐的那些,现在该不该重判。真的话反复调 [`step_reload`](Self::step_reload) 直到
    /// 做完,和重放 `import table` 一样。[`Rib::recheck_now`](crate::Rib::recheck_now) 之后、收过一批
    /// 路由之后都要问一次;很便宜。
    pub fn recheck_due(&self) -> bool {
        self.replay.is_none() && self.next_recheck().is_some()
    }
    fn next_recheck(&self) -> Option<Pass> {
        let rc = &self.ch.recheck;
        if !rc.unfinished() {
            return None;
        }
        let (memory, _) = self.rib.pressure.parts();
        // `open` 为假:上一个会话做到一半断了
        if rc.due.load(Acquire) || memory == PressureLevel::Critical || !rc.open() {
            return Some(Pass::Accepted);
        }
        let tight = self.over || memory >= PressureLevel::High;
        (tight && rc.takes_accepted()).then_some(Pass::Early)
    }

    /// 换了过滤器:留着的是按旧的判的。平常的重配置会请对端重发,都会按新的再判;不重发的
    /// (`configure soft`)本来就不该按新的判。
    fn forget_kept(&mut self) {
        let rc = &self.ch.recheck;
        let ending = !rc.open();
        if ending {
            rc.freeing();
        }
        if self.recheck.take().is_some() {
            self.replay = None;
        }
        let done = Arc::new(Countdown::new(self.batch.len()));
        let ch = self.ch.id;
        self.queue_all(|| {
            let how = match ending {
                true => DropKept::Done {
                    all: true,
                    done: done.clone(),
                },
                false => DropKept::Again,
            };
            Msg::DropKept(ch, how)
        });
    }

    /// 走完一遍,接着哪一遍。
    fn next_pass(&mut self) {
        match self.recheck {
            Some(Pass::Accepted) => {
                self.recheck = Some(Pass::Rejected);
                self.replay = Some((0, 0));
            }
            Some(Pass::Rejected) => {
                self.recheck = None;
                self.ch.recheck.freeing();
                let done = Arc::new(Countdown::new(self.batch.len()));
                let ch = self.ch.id;
                self.queue_all(|| {
                    let done = done.clone();
                    Msg::DropKept(ch, DropKept::Done { all: false, done })
                });
            }
            Some(Pass::Early) | None => self.recheck = None,
        }
    }

    /// 重放一小批(约 256 个前缀),之间可以照常处理对端的报文。返回真表示还没完。
    /// 分片忙时什么也不做,等 waker。
    pub fn step_reload(&mut self) -> bool {
        if self.replay.is_none() {
            self.recheck = self.next_recheck();
            match self.recheck {
                None => return false,
                Some(Pass::Early) => self.ch.recheck.only_rejected(),
                Some(_) => self.ch.recheck.end(),
            }
            self.over = false;
            self.replay = Some((0, 0));
        }
        if !self.flush() {
            return true;
        }
        // 送的时候可能发现换了过滤器,不用做了
        let Some((shard, at)) = self.replay else {
            return false;
        };
        let (to, rx) = std::sync::mpsc::channel();
        // 走主道:已经提交、还排着的更新用的是旧过滤器,要等它们进了表再取,否则会漏掉
        self.rib.shards[shard].push_control(Msg::Scan(Scan {
            table: self.cfg.table,
            pick: Pick::Within(None),
            at,
            max: 256,
            proto: None,
            primary: false,
            filtered: self.recheck == Some(Pass::Rejected),
            count_only: false,
            store: Store::Import(self.ch.id),
            piped: None,
            base: true,
            sieve: None,
            only: None,
            to,
        }));
        let Ok(r) = rx.recv() else {
            self.replay = None; // 正在退出
            return false;
        };
        for n in r.nets {
            for f in n.routes {
                let a = f.route.attrs;
                let u = RouteUpdate {
                    net: n.net,
                    src: f.route.src,
                    attrs: Some(a.clone()),
                };
                self.submit(u, Some(a), false);
            }
        }
        self.replay = match r.next {
            Some(at) => Some((shard, at)),
            None => (shard + 1 < self.rib.shards.len()).then_some((shard + 1, 0)),
        };
        if self.replay.is_none() {
            self.next_pass();
        }
        self.flush();
        self.replay.is_some()
    }

    /// `shard`:这个前缀归哪个分片。
    fn route(
        &mut self,
        shard: usize,
        net: Net,
        src: RouteSrc,
        given: Arc<RouteAttrs>,
        rejected: &mut bool,
    ) -> ItemKind {
        if self.recent.is_empty() {
            // 最后一格给大的
            self.recent.resize_with(RECENT + 1, || None);
        }
        // 分配器给的地址低几位没有区别
        let at = Arc::as_ptr(&given) as usize;
        self.at = match given.ext.heap_bytes() > BIG {
            true => RECENT,
            false => (at >> 4 ^ at >> 12) % RECENT,
        };
        let hit = |p: &Prepared| Arc::ptr_eq(&p.given, &given) && p.fresh();
        if !self.recent[self.at].as_ref().is_some_and(hit) {
            self.recent[self.at] = Some(self.prepare(given));
        }
        let Some(p) = &self.recent[self.at] else {
            return ItemKind::Drop;
        };
        let st = self.ch.imp();
        if let Err(m) = validate(&net, &p.full) {
            self.rib.hooks.warn(&format!(
                "Ignoring {m} {net} received via {}",
                self.rib
                    .proto(self.ch.proto)
                    .map_or_else(|| "?".into(), |p| p.name)
            ));
            st.imp_updates_invalid.fetch_add(1, Relaxed);
            self.trace("invalid", &net, src, p.full.dest.as_str());
            return ItemKind::Drop;
        }
        // 没过过滤器、或过滤器没改时为 `None`
        let mut full = None;
        let ok = match &self.cfg.in_filter {
            FilterSpec::Accept => true,
            FilterSpec::Reject => false,
            FilterSpec::Filter(f) => {
                let mut r = Route {
                    net,
                    src,
                    sender: self.ch.id,
                    attrs: p.full.clone(),
                    lastmod: BTime(0),
                    filtered: false,
                };
                let ctx = FilterCtx {
                    proto: self.cfg.proto,
                    router_id: self.cfg.router_id,
                    silent: false,
                    env: &self.env,
                };
                let ok = f.run(&ctx, &mut r) == Verdict::Accept;
                // 被拒绝的也留下改动:`import keep filtered` 存的是改过的
                full = (!Arc::ptr_eq(&r.attrs, &p.full)).then_some(r.attrs);
                ok
            }
        };
        if !ok {
            *rejected = true;
            let now = full.as_ref().unwrap_or(&p.full);
            self.trace("filtered out", &net, src, now.dest.as_str());
            if !self.cfg.keep_filtered {
                return ItemKind::Drop;
            }
        }
        if let Some(l) = self.cfg.labels.clone().filter(|_| ok) {
            let now = full.as_ref().unwrap_or(&p.full);
            match l.assign(&net, src.private, now, self.again) {
                Ok(None) => {}
                // 原因已经记了日志
                Err(e) => {
                    let label = match e {
                        LabelError::Full(_) => None,
                        LabelError::Static(n) => Some(n),
                        LabelError::Policy(_) => return ItemKind::Drop,
                    };
                    let given = p.given.clone();
                    self.miss(net, src.private, given, label);
                    return ItemKind::Drop;
                }
                Ok(Some(x)) => {
                    // 标签多半一条一个,不进两个缓存:留在里面的话,表里没了也显得还在用
                    let mut a = (**now).clone();
                    x.apply(&mut a);
                    let host = p.host.as_ref().map(|h| h.0.clone());
                    let host = host.filter(|_| a.recursive.is_some());
                    if host.is_some() {
                        strip(&mut a);
                    } else {
                        a.recursive = None;
                    }
                    a.ext.normalize();
                    let hash = self.rib.attr_hash(&a);
                    let at = put(&mut self.given[shard], &Arc::new(a), hash, host.as_ref());
                    return ItemKind::Route {
                        at,
                        filtered: false,
                    };
                }
            }
        }
        let Some(full) = full else {
            return ItemKind::Route {
                at: self.as_given(shard),
                filtered: !ok,
            };
        };
        if let Some(d) = p.done.as_ref().filter(|d| Arc::ptr_eq(&d.full, &full)) {
            return ItemKind::Route {
                at: put(&mut self.given[shard], &d.attrs, d.hash, d.host.as_ref()),
                filtered: !ok,
            };
        }
        let host = full
            .recursive
            .is_some()
            .then(|| p.host.as_ref().map(|h| h.0.clone()))
            .flatten();
        let mut attrs = full.clone();
        let a = Arc::make_mut(&mut attrs);
        if host.is_some() {
            strip(a);
        } else {
            a.recursive = None;
        }
        a.ext.normalize();
        let hash = self.rib.attr_hash(&attrs);
        let attrs = self.dedup(attrs, hash);
        let at = put(&mut self.given[shard], &attrs, hash, host.as_ref());
        if let Some(p) = &mut self.recent[self.at] {
            p.done = Some(Done {
                full,
                attrs,
                hash,
                host,
            });
        }
        ItemKind::Route { at, filtered: !ok }
    }

    fn dedup(&mut self, a: Arc<RouteAttrs>, hash: u32) -> Arc<RouteAttrs> {
        if self.cache.is_empty() {
            self.cache.resize(CACHE, None);
        }
        let s = &mut self.cache[hash as usize % CACHE];
        if let Some((h, x)) = s {
            if *h == hash && **x == *a {
                return x.clone();
            }
        }
        if a.ext.heap_bytes() <= BIG {
            *s = Some((hash, a.clone()));
        }
        a
    }

    fn prepare(&mut self, given: Arc<RouteAttrs>) -> Prepared {
        let mut full = given.clone();
        let mut host = None;
        if let Some(k) = &given.recursive {
            let k = &bare(k);
            let h = match self.hosts.get(k) {
                Some(h) => h.clone(),
                None => {
                    if self.hosts.len() >= 1024 {
                        // 只是缓存:对端不断换下一跳时别跟着涨
                        self.hosts.clear();
                    }
                    let h = self.rib.hosts.get(k, &self.rib.aux, self.rib.clock.now());
                    self.hosts.insert(k.clone(), h.clone());
                    h
                }
            };
            let s = match k.flow.is_some() && !h.known() {
                false => h.state(HOST_WAIT),
                true => {
                    let t = Instant::now();
                    let s = h.state(self.flow_wait);
                    self.flow_wait = self.flow_wait.saturating_sub(t.elapsed());
                    s
                }
            };
            full = Arc::new(given.resolved(&s.dest, s.igp_metric));
            host = Some((h, s));
        }
        Prepared {
            given,
            full,
            base: None,
            host,
            done: None,
        }
    }

    /// 正在处理的这条,按收到的样子放进这一批的属性里,返回第几份。
    fn as_given(&mut self, shard: usize) -> u32 {
        let Some(p) = &self.recent[self.at] else {
            unreachable!("刚整理过")
        };
        let (attrs, hash) = match &p.base {
            Some(b) => b.clone(),
            None => {
                let mut base = p.given.clone();
                if p.host.is_some() {
                    strip(Arc::make_mut(&mut base));
                }
                let mut ext = base.ext.clone();
                ext.normalize();
                if !ext.ptr_eq(&base.ext) {
                    Arc::make_mut(&mut base).ext = ext;
                }
                let hash = self.rib.attr_hash(&base);
                (self.dedup(base, hash), hash)
            }
        };
        let Some(p) = &mut self.recent[self.at] else {
            unreachable!("刚整理过")
        };
        let host = p.host.as_ref().map(|h| &h.0);
        let at = put(&mut self.given[shard], &attrs, hash, host);
        p.base = Some((attrs, hash));
        at
    }

    fn trace(&self, text: &str, net: &Net, src: RouteSrc, dest: &'static str) {
        if self.cfg.trace_filters {
            self.rib.hooks.trace(&Trace {
                channel: self.ch.id,
                export: false,
                text,
                net,
                src,
                dest,
            });
        }
    }

    /// 对通道全部路由的操作,与之前提交的更新保序。分片忙时会先留在句柄里,
    /// 和更新一样要看 [`is_blocked`](Self::is_blocked) 再调 [`flush`](Self::flush);还有排着的 ROA 时只排在
    /// 它们后面,一定要再调。
    pub fn op(&mut self, op: ChannelOp) {
        self.taken += 1;
        // 正往分片送的还堵着时也排队:直接整理好的不算进上限
        if !self.ahead.is_empty() || self.blocked && self.reads_ahead() {
            if matches!(op, ChannelOp::Flush) {
                // 马上要清空,排着的不用再送
                self.discard();
            } else {
                // 只排队:在这里送的话要把前面几十万条都送完,期间收方不能读
                self.ahead.push_op(op);
                return;
            }
        }
        self.queue_op(op);
        self.flush();
    }

    /// 排着的 ROA 作废。提前生效过的也要放标记,否则一直丢不掉。
    fn discard(&mut self) {
        while let Some(s) = self.ahead.pop() {
            if let (Step::Chunk(c), Some((t, sub))) = (s, &self.roa) {
                if let Some(n) = c.round {
                    t.hand_in(&self.rib.shards, *sub, n);
                }
            }
        }
    }

    fn queue_op(&mut self, op: ChannelOp) {
        let round = match op {
            ChannelOp::Flush => {
                self.ch.recheck.emptied();
                self.resend = None;
                None
            }
            ChannelOp::RefreshBegin => {
                let open = || self.ch.intake.get() == Intake::Open;
                let mixed = self.resend.is_some();
                let r = self.ch.recheck.begin(self.batch.len(), open, mixed);
                self.resend = Some(r.clone());
                Some(r)
            }
            ChannelOp::RefreshEnd => self.resend.take(),
            _ => None,
        };
        match op {
            ChannelOp::Flush => self.unmiss(|_, _| true),
            ChannelOp::RefreshBegin => self.missed.values_mut().for_each(|m| m.stale = true),
            ChannelOp::RefreshEnd => self.unmiss(|_, m| m.stale),
            _ => {}
        }
        let done = Arc::new(Countdown::new(self.batch.len()));
        let ch = self.ch.id;
        self.queue_all(|| match op {
            ChannelOp::Flush => Msg::Flush(ch, done.clone()),
            _ => Msg::Op {
                ch,
                op,
                round: round.clone(),
            },
        });
    }

    /// 每个分片一份,排在已经提交的后面。
    fn queue_all(&mut self, f: impl Fn() -> Msg) {
        for s in 0..self.batch.len() {
            self.seal(s);
            // 按一条更新计:对端可以不停地触发刷新,不能绕过收件箱上限
            self.backlog[s].push_back((
                Cost {
                    items: 1,
                    bytes: MSG,
                },
                Tagged {
                    m: f(),
                    waves: self.rib.clock.now(),
                },
            ));
        }
    }

    /// 重置接收、导入上限的状态(请对端重发之前调,`channel_request_reload()`)。
    pub fn reset_limits(&self) {
        let l = self.ch.limits();
        l.receive.reset();
        l.import.reset();
    }

    fn seal(&mut self, s: usize) {
        if self.batch[s].is_empty() {
            return;
        }
        let items = std::mem::take(&mut self.batch[s]);
        let cost = Cost {
            items: items.len(),
            bytes: MSG + batch_bytes(&items, &self.given[s]),
        };
        self.backlog[s].push_back((
            cost,
            Tagged {
                m: Msg::Updates {
                    ch: self.ch.id,
                    items,
                    attrs: std::mem::take(&mut self.given[s]),
                    at: BTime::now(),
                    pins: std::mem::take(&mut self.pins[s]),
                },
                waves: std::mem::take(&mut self.waves[s]),
            },
        ));
    }

    fn count(&mut self) {
        let st = self.ch.imp();
        let [up, down] = std::mem::take(&mut self.counted);
        if up > 0 {
            st.imp_updates_received.fetch_add(up, Relaxed);
        }
        if down > 0 {
            st.imp_withdraws_received.fetch_add(down, Relaxed);
        }
    }

    /// 返回真表示这个分片的都送出去了。
    fn send(&mut self, s: usize, mut owed: Option<&mut Owed>) -> bool {
        let who = self.waker.as_ref().map(|w| (self.id, w));
        let mb = &self.rib.shards[s];
        while let Some((c, m)) = self.backlog[s].pop_front() {
            let sent = match &mut owed {
                Some(o) => mb.try_push_quiet(c, m, who).map(|()| o.add(s, c.items)),
                None => mb.try_push(c, m, who),
            };
            if let Err(m) = sent {
                self.backlog[s].push_front((c, m));
                return false;
            }
        }
        true
    }

    /// 送出攒着的。返回假:有分片忙不过来,先别再读对端的数据,等 waker 叫了再调。
    pub fn flush(&mut self) -> bool {
        self.flush_to(None)
    }

    /// 同 [`flush`](Self::flush),但只有零散几条时不叫醒分片,记在 `owed` 里:本轮的事都做完后
    /// 要调 [`Owed::settle`] 当场处理。
    pub fn flush_direct(&mut self, owed: &mut Owed) -> bool {
        let n: usize = self.batch.iter().map(|b| b.len()).sum();
        let few = owed.fits(n)
            && self.backlog.iter().all(VecDeque::is_empty)
            && self.rib.pressure.level() == PressureLevel::Normal;
        self.flush_to(few.then_some(owed))
    }

    fn flush_to(&mut self, mut owed: Option<&mut Owed>) -> bool {
        self.refresh();
        self.take_effect();
        loop {
            match self.step(owed.as_deref_mut()) {
                Sent::All => {
                    // 自己的送完了,给它们分的标签还堵着也算堵:不然同一个前缀反复变,那边一直往上攒
                    let l = self.cfg.labels.as_ref();
                    if l.is_some_and(|l| l.behind(self.waker.as_ref())) {
                        self.blocked = true;
                        return false;
                    }
                    return true;
                }
                Sent::Stuck => return false,
                Sent::Some => {}
            }
        }
    }

    /// 同 [`flush`](Self::flush),但排着的 ROA 送够一口(折合约 16384 条)就回来,让收方先看看又来了
    /// 什么:单核上分片一边收、这里一边送,一直不堵,几十万条要送几百毫秒,这期间到的就都没读。
    pub fn flush_some(&mut self) -> Sent {
        self.refresh();
        self.take_effect();
        let to = self.ahead.weight().saturating_sub(BITE);
        loop {
            // 零碎的几步并成一口:一轮只送一步的话,来得比送得快
            match self.step(None) {
                Sent::Some if self.ahead.weight() > to => {}
                x => return x,
            }
        }
    }

    fn step(&mut self, mut owed: Option<&mut Owed>) -> Sent {
        // 一段全送出去了才接下一段:标记不受收件箱上限约束,放早了会跑到还没送的前头
        let sent = if !self.push_out(owed.as_deref_mut()) {
            Sent::Stuck
        } else if !self.next_ahead() {
            Sent::All
        } else if !self.push_out(owed) {
            Sent::Stuck
        } else if self.ahead.is_empty() {
            Sent::All
        } else {
            Sent::Some
        };
        self.note_mem();
        sent
    }

    /// 整理好的都送出去,没送完返回假。
    fn push_out(&mut self, owed: Option<&mut Owed>) -> bool {
        if self.send_all(owed) {
            self.started = None;
            self.handed = self.taken - self.ahead.len() as u64;
            return true;
        }
        self.started.get_or_insert_with(|| Instant::now() + HOLD);
        false
    }

    /// 排着的取一段出来往分片送。返回假:没有了。
    fn next_ahead(&mut self) -> bool {
        let Some(s) = self.ahead.pop() else {
            return false;
        };
        self.started = Some(s.due());
        match s {
            Step::Op(op, _) => self.queue_op(op),
            Step::Chunk(c) => {
                self.round = c.round;
                let shown = c.round.is_some();
                c.updates().for_each(|u| self.submit(u, None, shown));
            }
        }
        true
    }

    fn send_all(&mut self, mut owed: Option<&mut Owed>) -> bool {
        self.count();
        self.show_early();
        let mut ok = true;
        for s in 0..self.batch.len() {
            self.seal(s);
            ok &= self.send(s, owed.as_deref_mut());
        }
        self.blocked = !ok;
        if ok {
            self.hand_in();
        }
        ok
    }

    /// 收下的 ROA 先生效,再往分片送:分片忙时送出去也要等。
    fn show_early(&mut self) {
        if let (Some((t, _)), false) = (&self.roa, self.fresh.is_empty()) {
            self.round = Some(t.early(self.round, &self.fresh));
            self.fresh.clear();
        }
        if let (Some((t, _)), false) = (&self.roa, self.fresh_aspa.is_empty()) {
            let new = std::mem::take(&mut self.fresh_aspa);
            self.round = Some(t.early_aspa(self.round, new));
        }
    }
    /// 这一轮都送出去了:跟着放标记,过了标记就不用再替它们先生效。
    fn hand_in(&mut self) {
        if let (Some((t, sub)), Some(n)) = (&self.roa, self.round.take()) {
            t.hand_in(&self.rib.shards, *sub, n);
        }
    }

    pub fn is_blocked(&self) -> bool {
        self.blocked
    }

    /// 一直等到全部送出。只给测试和不怕等的协议(静态路由)用。
    pub fn flush_wait(&mut self) {
        while !self.flush() {
            std::thread::sleep(Duration::from_micros(200));
        }
    }
}

/// 句柄没了,已经提交的不能丢(里面可能有 `Flush`)。
impl Drop for Importer {
    fn drop(&mut self) {
        self.unmiss(|_, _| true);
        loop {
            self.count();
            for s in 0..self.batch.len() {
                self.seal(s);
                for (c, m) in self.backlog[s].drain(..) {
                    self.rib.shards[s].push_over(c, m);
                }
            }
            // 没有标记的话,提前生效的就一直丢不掉
            self.hand_in();
            if !self.next_ahead() {
                break;
            }
        }
        let rc = &self.ch.recheck;
        // 会话断在重判途中,别的句柄会接着做;没有别的,就收掉
        if rc.users.fetch_sub(1, SeqCst) == 1 && rc.due.load(SeqCst) {
            self.rib.abandon_kept(&self.ch);
        }
    }
}

impl Prepared {
    /// 下一跳的解析结果还是当时那个。
    fn fresh(&self) -> bool {
        match &self.host {
            None => true,
            Some((h, s)) => h.is(s),
        }
    }
}

/// 去掉解析结果,同一份属性不随 IGP 变。
fn strip(a: &mut RouteAttrs) {
    a.dest = Dest::None;
    a.igp_metric = 0;
}

/// `rte_validate()`。返回日志里 `Ignoring` 后面的说法。
fn validate(net: &Net, a: &RouteAttrs) -> Result<(), &'static str> {
    if !net.is_routable() {
        return Err("bogus route");
    }
    let wants_dest = !matches!(
        net,
        Net::Roa4 { .. } | Net::Roa6 { .. } | Net::Flow4(..) | Net::Flow6(..) | Net::Aspa(_)
    );
    // 没通过校验的 flowspec 也进表,记成不可达
    let failed = matches!(net, Net::Flow4(..) | Net::Flow6(..)) && a.dest == Dest::Unreachable;
    if wants_dest == (a.dest == Dest::None) && !failed {
        return Err("route with invalid dest");
    }
    let sorted = a
        .dest
        .next_hops()
        .windows(2)
        .all(|w| w[0].order(&w[1]).is_lt());
    if !sorted {
        return Err("unsorted multipath route");
    }
    Ok(())
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::mailbox::Taken;
    use crate::rib::RibConfig;
    use crate::shard::Next;
    use crate::Rib;

    struct Quiet;
    impl RibHooks for Quiet {
        fn warn(&self, m: &str) {
            panic!("{m}");
        }
        fn limit_hit(&self, _: ChannelId, _: LimitDir, _: Limit) {}
        fn flushed(&self, _: ChannelId) {}
        fn roa_changed(&self, _: TableId) {}
    }

    /// 分片不动时灌各不相同的大属性:条数离上限还远,字节到了就要停,分片动了再接着送,一条不少。
    /// 平常大小的属性仍由条数管。
    #[test]
    fn big_attributes_stop_the_reader_before_memory_runs_out() {
        const N: u32 = 3000;
        const MAX: usize = 4 << 20;
        // (团体个数, 分片不动时最少、最多收下几条)
        for (words, least, most) in [(4000, 200, 300), (4, 1024, 1024)] {
            let mut cfg = RibConfig::new(Arc::new(Quiet));
            (cfg.tuning.inbox_bytes, cfg.tuning.inbox_limit) = (MAX, 1024);
            let (rib, mut shard) = Rib::by_hand(cfg);
            let t = TableId(0);
            rib.create_table(t, TableConfig::new("master4", NetType::Ip4))
                .unwrap();
            rib.add_proto(ProtoId(1), "p", ProtoClass::Static);
            let c = ChannelConfig::new(ChannelId(1), ProtoId(1), "ipv4", t);
            let mut i = rib.open_channel(c).unwrap().importer();
            let src = i.source(0);
            let mb = rib.mailbox(0);
            let (mut taken, mut stuck) = (Taken::default(), 0);
            let mut turn = || loop {
                taken.urgent.clear();
                taken.main.clear();
                mb.take(&mut taken, 1024, false);
                if shard.step(&mut taken) == Next::Idle && mb.is_empty() {
                    break;
                }
            };
            for k in 0..N {
                let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::Blackhole, 100);
                let list: Vec<u32> = (0..words).map(|x| k * 7 + x).collect();
                a.put(
                    AttrCode::BGP_COMMUNITY,
                    AttrFlags(0xc0),
                    AttrRef::Clist(&list),
                );
                i.update(RouteUpdate {
                    net: Net::Ip4(Prefix4::masked((0x1400_0000 | k << 8).into(), 24).unwrap()),
                    src,
                    attrs: Some(Arc::new(a)),
                });
                if !i.flush() {
                    if stuck == 0 {
                        assert!(
                            (least..=most).contains(&mb.load()),
                            "{words}: {}",
                            mb.load()
                        );
                    }
                    stuck += 1;
                    turn();
                    assert!(i.flush());
                }
            }
            turn();
            assert!(stuck > 1, "{words}: 没有真的满过");
            assert_eq!(rib.channel_stats(ChannelId(1)).unwrap().imp_routes, N);
        }
    }
}
