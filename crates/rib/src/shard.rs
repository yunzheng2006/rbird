//! 一个分片:自己那部分前缀在所有表里的数据,只由一个线程读写,没有锁。
//!
//! 选路逐段照 BIRD `nest/rt-table.c` 的 `rte_recalculate()` 移植,包括路由在链表里的位置:
//! 协议比较规则打平、BGP 的 MED 不满足传递性,位置不同结果就可能不同。
//!
//! 这里不碰线程:输入是消息,`step()` 走一步。测试直接单线程驱动它。

use crate::api::*;
use crate::channel::ChannelShared;
use crate::export::{Batch, NetState, Pass, RouteOut, SentAttrs, SubQueue};
use crate::hash::Seeds;
use crate::host::{AuxMsg, Countdown, Cover, Host, HostState};
use crate::mailbox::Taken;
use crate::missing::Missing;
use crate::nets::{covering, NetTab};
use crate::query::{Found, NetView, Pick, Scan, ScanReply, Store};
use crate::rib::{Inner, OpsTable};
use crate::slab::{PagedBits, Slab, Slot, NONE};
use crate::tabs::*;
use crate::warm::{is_warm, AttrTab, Due, Fresh, Home};
use crate::wave::{Tagged, Waves};
use rbird_core::*;
use smallvec::SmallVec;
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::Ordering::*;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(crate) enum Urgent {
    /// 开始报告覆盖 `ip` 的前缀的变化,并先答复现状。
    Watch {
        table: TableId,
        ip: IpAddr,
    },
    Unwatch {
        table: TableId,
        ips: Vec<IpAddr>,
    },
    Hosts(Arc<[(u32, Arc<HostState>)]>),
    /// 导出方腾出了位置。
    Ready(u32),
    Scan(Scan),
    /// 问某张表有多少个前缀。
    Size(TableId, Store, std::sync::mpsc::Sender<u64>),
}

pub(crate) enum ItemKind {
    Withdraw,
    /// 导入方已经判了无效或过滤掉:相当于撤销,但统计不同。
    Drop,
    Route {
        /// 属性在这一批的 [`Given`] 里排第几。
        at: u32,
        filtered: bool,
    },
}

/// 一份属性,以及它的哈希和所用的下一跳。一批里相同的只带一份:引用计数由提交的线程和分片
/// 共用,逐条加减就要来回争同一个缓存行(下一跳的尤其厉害,往往整张表只有几个)。
pub(crate) struct Given {
    pub attrs: Arc<RouteAttrs>,
    pub hash: u32,
    pub host: Option<Arc<Host>>,
}

pub(crate) struct Item {
    pub net: Net,
    /// `net` 的哈希,选分片时算的。
    pub hash: u64,
    pub src: RouteSrc,
    pub class: ProtoClass,
    pub kind: ItemKind,
    /// 入方向过滤器拒绝了它(统计用)。
    pub rejected: bool,
    pub raw: RawPart,
}

/// 与 `import table` 有关的部分。
pub(crate) enum RawPart {
    /// 通道没开,或者是撤销。
    None,
    /// 过滤前的样子。
    New(u32),
    /// 从 `import table` 重放出来的,出自这一份属性。表里已经换了就作废:
    /// 取出来到送回来之间,对端可能又更新过。
    Replay(Arc<RouteAttrs>),
}

/// 一批更新。平时一个报文只有一两个前缀,就放在消息里,不去申请内存:由一个线程申请、另一个
/// 线程释放的尤其贵。
pub(crate) type Items = SmallVec<[Item; 1]>;
pub(crate) type Gifts = SmallVec<[Given; 1]>;

pub(crate) enum Msg {
    Updates {
        ch: ChannelId,
        items: Items,
        attrs: Gifts,
        at: BTime,
    },
    Op {
        ch: ChannelId,
        op: ChannelOp,
    },
    /// 删掉这个通道的全部路由,做完报一声。
    Flush(ChannelId, Arc<Countdown>),
    Shed(ChannelId),
    /// 排在已提交的更新之后的遍历。
    Scan(Scan),
    /// 手头的活全部做完时回一声(测试、测速用)。
    Barrier(std::sync::mpsc::Sender<()>),
    /// 给订阅放标记(订阅, 编号),见 `Exporter::mark`。
    Mark(u32, u64),
    AddTable(TableId, Arc<TableConfig>),
    DelTable(TableId),
    AddChannel(Arc<ChannelShared>),
    /// 参数变了。
    Refresh(ChannelId),
    DelChannel(ChannelId),
    /// 两个通道都已加好。各带一个,从那一侧灌完时报。
    AddPipe([(ChannelId, Arc<Countdown>); 2]),
    DelPipe([(ChannelId, Arc<Countdown>); 2]),
    /// 这一侧的出方向过滤器变了,重新过一遍。
    PipeFeed {
        from: ChannelId,
        to: ChannelId,
        done: Arc<Countdown>,
    },
    SubStart {
        q: Arc<SubQueue>,
        table: TableId,
        mode: ExportMode,
        gen: u32,
        feed: u32,
        /// 哪个通道的;不是通道的为 `None`。
        ch: Option<ChannelId>,
    },
    /// 停一个订阅。带代号的只停那一代:编号会重复使用,迟到的停止不能误停后来的。
    SubStop(u32, Option<u32>),
    Resend {
        sub: u32,
        net: Net,
    },
    Ops(Arc<OpsTable>),
}

const FILTERED: u32 = 1;

/// 存着的一条路由,16 字节。后 8 个字节从高到低:来源编号 18 位、更新时刻 36 位、
/// 刷新轮次 8 位、协议标志 1 位、被过滤 1 位。
///
/// 来源编号放不下的存 [`WIDE`],真编号在分片的旁路表里:add-path 的路径编号由对端定,可以很多,
/// 但不能因此少收路由,更不能挤占别的对端。
///
/// 时刻只供显示,以毫秒计(BIRD 显示的默认格式也只到毫秒),约 2.2 年绕回一次。后台每隔半年走一遍,
/// 超过约 1.1 年的钉成 [`OLD`],显示为"至少这么久",所以绕回之前一定处理过。
#[derive(Clone, Copy)]
struct Rte {
    attr: u32,
    next: u32,
    bits: [u32; 2],
}
const TIME: u32 = 36;
/// 来源编号放不下。
const WIDE: u32 = (1 << 18) - 1;
/// 时刻的特殊值:很久以前。
const OLD: u64 = (1 << TIME) - 1;
/// 钉成 `OLD` 的年龄(毫秒),以及隔多久走一遍。
const AGED: i64 = 1 << (TIME - 1);
const PIN_EVERY: i64 = 1 << (TIME - 2);
impl Rte {
    fn new(attr: u32, src: u32, now: BTime, epoch: u8, filtered: bool) -> Self {
        // 正好等于 `OLD` 的那一毫秒往前挪一点
        let ms = ((now.0 / 1000) as u64 & ((1 << TIME) - 1)).min(OLD - 1);
        let mut e = Self {
            attr,
            next: NONE,
            bits: [0; 2],
        };
        e.set((src.min(WIDE) as u64) << 46 | ms << 10 | (epoch as u64) << 2 | filtered as u64);
        e
    }
    #[inline(always)]
    fn raw(&self) -> u64 {
        (self.bits[0] as u64) << 32 | self.bits[1] as u64
    }
    #[inline(always)]
    fn set(&mut self, v: u64) {
        self.bits = [(v >> 32) as u32, v as u32];
    }
    /// 可能是 [`WIDE`];真编号用 [`Shard::src_id`] 取。
    #[inline(always)]
    fn src(&self) -> u32 {
        self.bits[0] >> 14
    }
    /// 最近一次出现在第几轮刷新里。
    fn epoch(&self) -> u8 {
        (self.bits[1] >> 2) as u8
    }
    fn set_epoch(&mut self, v: u8) {
        self.bits[1] = self.bits[1] & !0x3fc | (v as u32) << 2;
    }
    #[inline(always)]
    fn filtered(&self) -> bool {
        self.bits[1] & FILTERED != 0
    }
    fn set_filtered(&mut self) {
        self.bits[1] |= FILTERED;
    }
    /// 选路用的标志(`REF_*` 一类),归协议所有,目前只有一位。
    fn pflags(&self) -> u8 {
        (self.bits[1] >> 1 & 1) as u8
    }
    fn set_pflags(&mut self, v: u8) {
        debug_assert!(v < 2);
        self.bits[1] = self.bits[1] & !2 | (v as u32 & 1) << 1;
    }
    fn changed(&self, now: BTime) -> BTime {
        let now = now.0 / 1000;
        let t = self.raw() >> 10 & ((1 << TIME) - 1);
        BTime(
            1000 * match t {
                OLD => now - AGED,
                t => now - ((now - t as i64) & ((1 << TIME) - 1)),
            },
        )
    }
    /// 太久没变的钉住,免得绕回之后显示成新的。
    fn pin(&mut self, now: BTime) {
        if (now.0 - self.changed(now).0) / 1000 > AGED {
            self.set(self.raw() & !(((1 << TIME) - 1) << 10) | OLD << 10);
        }
    }
}
type Wide = HashMap<u32, u32, ahash::RandomState>;
#[inline(always)]
fn src_id(wide: &Wide, r: u32, e: &Rte) -> u32 {
    match e.src() {
        WIDE => wide.get(&r).copied().unwrap_or(WIDE),
        s => s,
    }
}
impl Default for Rte {
    fn default() -> Self {
        Self {
            attr: NONE,
            next: NONE,
            bits: [0; 2],
        }
    }
}
impl Slot for Rte {
    fn dead(&self) -> bool {
        self.attr == NONE
    }
    fn link(&self) -> u32 {
        self.next
    }
    fn set_link(&mut self, v: u32) {
        self.next = v
    }
}

/// 编号带这一位的是共用的。
const TWIN: u32 = 1 << 31;

/// 路由条目。
///
/// 一条 UPDATE 带来的前缀、一次收齐的 ROA,条目里的内容完全一样。全表里多数前缀只有一两条路由,
/// 所以每个前缀链尾的那条尽量共用一份:没人改它时只占前缀条目里的一个编号。
///
/// 共用的与普通的放在一起,一样地读;它总在链尾,用不着 `next`,那一栏记的是共用了几份。所以
/// 顺着链走要用 [`next`](Self::next),不能直接取那一栏。
///
/// 改动只认自己独有的:要改链尾,先用 [`Shard::own_tail`] 或 [`Shard::unshare`] 换成独有的一份,
/// 事后 [`Shard::reshare`] 再合回去。
struct Rtes {
    all: Slab<Rte>,
    /// 其中有几份是共用的。
    twins: usize,
    /// 最近合过的,按属性编号取模:同样内容的多半接连到来,不必为找它另建索引。里面的都还在用。
    recent: Box<[u32; RECENT]>,
}
const RECENT: usize = 256;
impl Default for Rtes {
    fn default() -> Self {
        Self {
            all: Slab::default(),
            twins: 0,
            recent: Box::new([NONE; RECENT]),
        }
    }
}
impl Rtes {
    #[inline(always)]
    fn get(&self, r: u32) -> &Rte {
        self.all.get(r & !TWIN)
    }
    /// 链上的下一条。
    #[inline(always)]
    fn next(&self, r: u32) -> u32 {
        match r & TWIN {
            0 => self.all.get(r).next,
            _ => NONE,
        }
    }
    /// 只能改独有的。
    #[inline(always)]
    fn get_mut(&mut self, r: u32) -> &mut Rte {
        debug_assert!(r & TWIN == 0, "共用的条目不能直接改");
        self.all.get_mut(r)
    }
    fn insert(&mut self, e: Rte) -> u32 {
        self.all.insert(e)
    }
    fn remove(&mut self, r: u32) -> Rte {
        let i = r & !TWIN;
        if r & TWIN == 0 {
            return self.all.remove(i);
        }
        let e = *self.all.get(i);
        if e.next == 1 {
            self.forget(r, e.attr);
            self.all.remove(i);
        } else {
            self.all.get_mut(i).next -= 1;
        }
        Rte { next: NONE, ..e }
    }
    /// 共用的没人用了,或者只剩一个要改成独有的。
    fn forget(&mut self, r: u32, attr: u32) {
        self.twins -= 1;
        let k = &mut self.recent[attr as usize % RECENT];
        if *k == r {
            *k = NONE;
        }
    }
    /// 换成共用的一份,返回新编号。
    fn share(&mut self, r: u32) -> u32 {
        let e = *self.all.get(r);
        let k = &mut self.recent[e.attr as usize % RECENT];
        if *k != NONE {
            let t = self.all.get_mut(*k & !TWIN);
            if t.next < NONE - 1 && t.attr == e.attr && t.bits == e.bits {
                t.next += 1;
                let k = *k;
                self.all.remove(r);
                return k;
            }
        }
        *k = r | TWIN;
        self.twins += 1;
        self.all.get_mut(r).next = 1;
        r | TWIN
    }
    /// 换成内容相同的另一个属性编号;共用的那几份一起换。返回有几份。
    fn set_attr(&mut self, r: u32, to: u32) -> u32 {
        let i = r & !TWIN;
        let was = std::mem::replace(&mut self.all.get_mut(i).attr, to);
        if r & TWIN == 0 {
            return 1;
        }
        let k = &mut self.recent[was as usize % RECENT];
        if *k == r {
            *k = NONE;
        }
        self.recent[to as usize % RECENT] = r;
        self.all.get(i).next
    }
    /// 换成独有的一份,返回新编号。
    fn unshare(&mut self, r: u32) -> u32 {
        let i = r & !TWIN;
        let e = *self.all.get(i);
        if e.next == 1 {
            self.forget(r, e.attr);
            self.all.get_mut(i).next = NONE;
            return i;
        }
        self.all.get_mut(i).next -= 1;
        self.all.insert(Rte { next: NONE, ..e })
    }
    /// 从 `at` 起走 `n` 个编号,把太久没变的钉住;返回下次从哪里接着走。
    fn pin(&mut self, at: u32, n: u32, now: BTime) -> Option<u32> {
        let top = self.all.top();
        let end = at.saturating_add(n).min(top);
        for r in at..end {
            if self.all.present(r) && !self.all.get(r).dead() {
                self.all.get_mut(r).pin(now);
            }
        }
        (end < top).then_some(end)
    }
    fn compact(&mut self) {
        self.all.compact();
    }
    fn bytes(&self) -> usize {
        self.all.bytes()
    }
    /// (独有的, 共用的)各几份。
    fn len(&self) -> (usize, usize) {
        (self.all.len() - self.twins, self.twins)
    }
}

/// 见 [`Shard::entrant`]。
struct Entrant<'a> {
    r: u32,
    /// (优先级, 协议类别, 依据);无效的没有。
    brief: Option<(u64, ProtoClass, Brief<'a>)>,
}

struct Table {
    cfg: Arc<TableConfig>,
    nets: NetTab,
    /// 导出订阅编号。
    subs: Vec<u32>,
    /// 其中不止看最优路由的(不是 `Optimal`)有几个。没有的话,落选的路由变了不用告诉谁。
    every: u32,
    /// (这张表一侧的通道, 对端表一侧的通道)
    pipes: Vec<(ChannelId, ChannelId)>,
    /// 正在经 pipe 往外送:再绕回来就是环(`pipe_busy`)。
    busy: bool,
    /// 有人拿来解析下一跳的地址,有序。
    watched: Vec<IpAddr>,
    /// 默认路由的编号,判断"另有去路"用。
    default: u32,
}

/// 每个分片自己的一份句柄:每条更新都要临时持有它,直接复制全局的 `Arc` 会让各分片争抢
/// 同一个引用计数。
struct Local {
    sh: Arc<ChannelShared>,
    cfg: ChannelConfig,
}

struct Chan {
    l: Arc<Local>,
    table: TableId,
    epoch: u8,
    /// 上限需要跨分片计数时为真(本分片的条数已计入)。
    count_imp: bool,
    count_rx: bool,
    /// 本分片记在它名下的字节数,以及已经报出去的。
    bytes: usize,
    reported: usize,
    /// 属性的账,还没报的增减。
    owed: i64,
    /// 从清理到的那一轮算起,又开始了几轮。轮次只有 8 位,不能让它绕回来。
    begins: u32,
    raw: Option<Raw>,
    /// 因内存压力没收或丢掉、现在还缺着的。只有打开了拒收或丢弃才会有。接收上限把它们也数进去。
    missing: Missing,
}

/// `import table`:过滤前的路由。和主表共用路由条目和属性的存放处,没被过滤器改过的
/// 属性不多占内存。只是存着,不选路、不通知。
struct Raw {
    nets: NetTab,
    count: u32,
}

/// 待发队列的容量超过这么多才值得缩(每个 4 字节)。
const ROOMY: usize = 16 * 1024;
/// 看它用了多少,一次看这么久(微秒)。
const TIDY: i64 = 10_000_000;

/// 补合链尾:一次走这么多个前缀,走一次歇这么久(微秒)。
const REGROUP: u32 = 2048;
const REGROUP_GAP: u64 = 1000;
/// 一次压这么多个前缀的属性:占着分片约半毫秒。
const COOL: u32 = 512;
fn secs(t: BTime) -> u32 {
    (t.0 / 1_000_000) as u32
}

/// 一次选路做了什么。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Done {
    /// 路由没变。
    Same,
    /// 多了一条。
    Added,
    /// 换了一条或少了一条。
    Moved,
}

struct Sub {
    q: Arc<SubQueue>,
    gen: u32,
    table: TableId,
    mode: ExportMode,
    pending: PagedBits,
    /// 已放进 `first` 的。
    pending_first: PagedBits,
    changed: VecDeque<u32>,
    /// 上次查看以来,`first`、`changed` 合起来最长有过多少,见 [`Shard::rest`]。
    peak: usize,
    /// `first`、`changed` 一共取出过多少个;和 `marks` 里记的比。
    popped: [u64; 2],
    marks: VecDeque<Mark>,
    /// 待发的前缀里哪几个来源的路由改过。只有逐条导出的(`Any`)用:同前缀里没改过的要跟着重过
    /// 一遍过滤器,但不再计数。
    news: HashMap<u32, News, ahash::RandomState>,
    /// 还没报给对方的撤销次数。只有逐条导出的(`Any`)用,别的看待发集合就够。
    gone: u32,
    /// 优先发的:前缀没了,或下一跳变了。晚了会把流量送进黑洞。
    first: VecDeque<u32>,
    /// (下发编号, 走到哪)
    feed: Option<(u32, u32)>,
    stalled: bool,
    queued: bool,
    ch: Option<ChannelId>,
    /// 送过去、之后没有撤掉的前缀(对方过滤之后宣告没宣告,这里不知道)。只有 `Optimal` 用。
    sent: PagedBits,
    /// 能就地挡下的才有。每次变化、每个订阅都要查,所以要用的都摆在手边。
    gate: Option<Gate>,
}
impl Sub {
    fn roomy(&self) -> bool {
        self.first.capacity().max(self.changed.capacity()) > ROOMY
    }
    /// 前缀有变化,记进待发集合。已经在里面的就不重复记:发的时候取当时的状态。
    /// `first`:前缀没了或下一跳变了,要优先发。返回真:新记的,前缀要多占一个引用。
    fn mark(
        &mut self,
        me: usize,
        ready: &mut VecDeque<u32>,
        id: u32,
        net: u32,
        first: bool,
    ) -> bool {
        let fresh = self.pending.set(net);
        if first {
            if self.pending_first.set(net) {
                self.first.push_back(net);
            }
        } else if fresh {
            self.changed.push_back(net);
        }
        self.q
            .set_waiting(me, self.first.len() + self.changed.len());
        Shard::enqueue(ready, self, id);
        fresh
    }

    /// 不用告诉它:没送过,现在也送不出去,只计数;或者首次下发还没走到这里,轮到时自然会送,
    /// 现在再送就重复了(BIRD 是先下发完才收下一条更新)。`feeding`:正是下发走到了这里。
    /// `blocked`:最优路由过不过得了关,没有或无效为 `None`。
    fn skip(
        &self,
        me: usize,
        net: u32,
        blocked: impl FnOnce(&Gate) -> Option<Pass>,
        feeding: bool,
    ) -> bool {
        let Some(g) = &self.gate else {
            return false;
        };
        if self.sent.test(net) || self.pending.test(net) {
            return false;
        }
        if !feeding && self.feed.is_some_and(|f| net >= f.1) {
            return true;
        }
        let st = &g.ch.stats[me];
        match blocked(g) {
            None => inc(&st.exp_withdraws_received),
            Some(Pass::Unknown) => return false,
            Some(p) => p.count(st),
        }
        true
    }
}

/// 一个前缀里改过的来源。编号由对端定,可以换个不停,所以有上限:超过就当作都改过,只会多数几次。
#[derive(Default)]
struct News {
    srcs: SmallVec<[RouteSrc; 2]>,
    all: bool,
}
const MAX_NEWS: usize = 16;
impl News {
    fn add(&mut self, s: RouteSrc) {
        if self.all || self.srcs.contains(&s) {
            return;
        }
        if self.srcs.len() == MAX_NEWS {
            self.srcs = SmallVec::new();
            self.all = true;
            return;
        }
        self.srcs.push(s);
    }
    fn has(&self, s: &RouteSrc) -> bool {
        self.all || self.srcs.contains(s)
    }
}
struct Gate {
    ch: Arc<ChannelShared>,
    policy: Arc<dyn ExportPolicy>,
    /// 协议只看来历,而且过滤器必拒 BGP 来的(OSPF 只引入本机地址时就是这样)。
    no_bgp: bool,
    /// 上一次问 [`ExportPolicy::never`] 的结果:相邻的路由多半同一来历。
    memo: RefCell<Option<(ProtoId, Option<PeerRef>, bool)>>,
}
/// 最优路由的来历,各订阅共用,只取一次。
#[derive(Clone, Copy)]
struct Origin<'a> {
    src: ProtoId,
    peer: Option<&'a PeerRef>,
    /// 属性编号:要看 `source` 时才去取,多数通道用不着。
    attr: u32,
}
impl Gate {
    fn blocks(&self, o: Origin<'_>, attrs: &AttrTab) -> Pass {
        if self.never(o) {
            Pass::Rejected
        // 直接看路由自己的来源,不从有没有对端去推
        } else if self.no_bgp
            && attrs.frame(o.attr, |a| a.is_some_and(|a| a.source == RtsSource::Bgp))
        {
            Pass::Filtered
        } else {
            Pass::Unknown
        }
    }
    fn never(&self, o: Origin<'_>) -> bool {
        let mut memo = self.memo.borrow_mut();
        match &*memo {
            Some((p, q, v)) if *p == o.src && q.as_ref() == o.peer => *v,
            _ => {
                let v = self.policy.never(o.src, o.peer);
                *memo = Some((o.src, o.peer.cloned(), v));
                v
            }
        }
    }
}

/// 放标记时排着的到哪里为止:两条队列各要取到第几个,完整下发要走到哪。
struct Mark {
    id: u64,
    due: [u64; 2],
    feed: Option<u32>,
}

/// 要走完一张表的后台工作。同一通道的同类工作只留一份:又来一次就改参数、从当前位置
/// 再绕满一圈。所以对端再怎么反复刷新,工作也不会越积越多,也不会因为总从头来而做不完。
struct Job {
    kind: JobKind,
    ch: ChannelId,
    at: u32,
    /// 绕圈的范围:(重新)登记时表里的最大编号。之后才有的前缀用不着处理。
    span: u32,
    left: u32,
    /// 一共走过几个;起因是哪几代,各自走到第几个就算完。
    seen: u64,
    owed: SmallVec<[(Waves, u64); 1]>,
}

impl Job {
    fn waves(&self) -> Waves {
        let mut w = Waves::default();
        self.owed.iter().for_each(|o| w.merge(&o.0));
        w
    }
}

enum JobKind {
    /// 删掉上次出现早于 `keep` 这一轮的路由;做完给 `done` 各报一声。
    Purge {
        keep: u8,
        done: SmallVec<[Arc<Countdown>; 1]>,
    },
    /// 同上,清的是 `import table`。
    PurgeRaw {
        keep: u8,
        done: SmallVec<[Arc<Countdown>; 1]>,
    },
    ModifyStale,
    Shed,
    /// `import table` 里主表没有对应的(被过滤、被上限挡住的):不转发流量,直接丢。
    ShedRaw,
    PipeFeed {
        to: ChannelId,
        done: Arc<Countdown>,
    },
}

/// 批量删除时第 `at` 个该处理的编号:每 1024 个编号一块,块按黄金比例跳着走。
///
/// 编号的先后就是对端当初发来的先后,很可能是地址从小到大;照着删,内核删 IPv4 路由时每条都要
/// 扫过前面已经空出来的一大段(设计文档 5.7)。跳着走,任何时候剩下的都均匀铺开。
/// 块内仍然连着,不多费缓存。
fn scatter(at: u32, span: u32) -> u32 {
    let (blocks, block) = (span >> 10, at >> 10);
    if block >= blocks {
        return at; // 末尾不满一块的
    }
    let gcd = |mut a: u32, mut b: u32| {
        while b != 0 {
            (a, b) = (b, a % b);
        }
        a
    };
    // 与块数互质才能不重不漏。1 与谁都互质,一定停得下来
    let mut step = (blocks as u64 * 618 / 1000).max(1) as u32;
    while gcd(step, blocks) != 1 {
        step -= 1;
    }
    ((block as u64 * step as u64 % blocks as u64) as u32) << 10 | at & 1023
}

/// 走一份"下一跳 → 前缀"的列表,只走到开始时的长度;`whole` 时走的是整张表的编号。
struct Walk {
    whole: bool,
    host: u32,
    table: TableId,
    at: usize,
    end: usize,
}

/// 正在进行的一轮下一跳重算。
#[derive(Default)]
struct Nhu {
    todo: Vec<Walk>,
    waves: Waves,
    /// 这一轮处理过的前缀:同一前缀可能有几条路由都受影响,一次就算完。
    seen: Vec<PagedBits>,
}

/// 下次该怎么等。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Next {
    Busy,
    Idle,
    /// 只剩可以缓一缓的活。
    Sleep(Duration),
}

pub(crate) struct Shard {
    id: usize,
    rib: Arc<Inner>,
    seeds: Seeds,
    now: BTime,
    /// 见过要整组看的属性([`RouteOps::needs_recalculate`])。见过就一直算有。
    grouped: bool,
    tables: Vec<Option<Table>>,
    /// 按编号取。编号由使用者定,可能很稀疏(pipe 的对端一侧带着高位标志),所以装箱,
    /// 需要逐个看的时候走 `live`。
    chans: Vec<Option<Box<Chan>>>,
    live: Vec<ChannelId>,
    subs: Vec<Option<Box<Sub>>>,
    ready: VecDeque<u32>,
    rtes: Rtes,
    /// 来源编号放不进条目的路由 → 真编号。
    wide: Wide,
    /// 下次什么时候去钉太久没变的时刻;正在走时是走到哪。
    pin_next: BTime,
    pinning: Option<u32>,
    attrs: AttrTab,
    /// 正在把稀疏的属性内存搬紧,走到第几份。
    moving: Option<Cursor>,
    /// 正在清掉属性解不开的路由:(第几张表, 走到哪个前缀);这一遍清了几条。
    sweep: Option<(usize, u32)>,
    swept: u64,
    srcs: SrcTab,
    hosts: Vec<HostSlot>,
    ops: Arc<OpsTable>,
    jobs: VecDeque<Job>,
    nhu: Option<Nhu>,
    nhu_again: bool,
    /// 下一轮重算的起因。
    nhu_waves: Waves,
    /// 手头这件事的起因;由它引出的活都要带上。
    cause: Waves,
    /// 正在因下一跳变化重算,引起的导出要优先(经 pipe 传到别的表也算)。
    in_nhu: bool,
    /// 正在处理的这一批更新的属性:还没查过属性表的,和查过之后的编号。
    given: Vec<Pending>,
    /// 上次记账之后处理了多少条更新;上次记账的时刻。
    unaccounted: usize,
    /// 正在处理的更新:原来就记在缺着的明细里。
    again: bool,
    accounted: BTime,
    /// 什么时候该看看待发队列能不能缩([`rest`](Self::rest));没有撑大的就是空。
    tidy_at: Option<i64>,
    /// 链尾拆开了还没合回去的前缀,大约几个。
    loose: usize,
    /// 这次选路里:共用的链尾拆开过,或者换掉了;新路由成了链尾。
    split: bool,
    at_tail: bool,
    /// 正在补合,走到(哪张表, 哪个前缀)。
    regroup: Option<(usize, u32)>,
    /// 等着压属性的前缀;正在整个走一遍时走到哪了(先各张表,再各通道的 `import table`)。
    fresh: Fresh,
    cooling: Option<(usize, u32)>,
    /// 正在组的这一批里最后一份属性的编号。
    last_out: u32,
    next_bulk: Option<Instant>,
    mem: Arc<MemAccount>,
    env: crate::env::RibEnv,
    /// 表还没建好时收到的跟踪请求。
    early_watch: Vec<(TableId, IpAddr)>,
    barriers: Vec<std::sync::mpsc::Sender<()>>,
    /// 因下一跳变化重算过多少个前缀,测试用来确认只碰了相关的。
    pub recomputed: u64,
}

fn slot<T>(v: &mut Vec<Option<T>>, i: usize) -> &mut Option<T> {
    if i >= v.len() {
        v.resize_with(i + 1, || None);
    }
    &mut v[i]
}

fn settle_owed(c: &mut Chan) {
    match std::mem::take(&mut c.owed) {
        0 => {}
        n if n > 0 => c.l.sh.mem.add(n as usize),
        n => c.l.sh.mem.sub(n.unsigned_abs() as usize),
    }
}
/// 一批更新里的一份属性:还没查过属性表的;查过之后的编号、所用下一跳。
struct Pending {
    given: Option<Given>,
    attr: u32,
    host: u32,
}
/// 属性放进表里时把选路每次要看的算好。
fn pick(ops: &OpsTable, class: ProtoClass) -> impl Fn(&RouteAttrs) -> Picked + '_ {
    move |a| {
        let f = ops.get(class);
        let r = f.map_or(0, |f| f.rank(a));
        debug_assert!(r >> 48 == 0);
        Picked {
            rank: (a.preference as u64) << 48 | r,
            lost: a.dest == Dest::Unreachable,
            group: f.is_some_and(|f| f.needs_recalculate(a)),
        }
    }
}

/// 一次先查这么多条。
const LOOKAHEAD: usize = 16;
/// 攒够这么多条更新才重新算一遍内存账。
const ACCOUNT: usize = 256;

impl Shard {
    pub fn new(id: usize, rib: Arc<Inner>) -> Self {
        let seeds = rib.seeds.clone();
        let mem = rib.pressure.account(format!("rib shard {id}"));
        Self {
            id,
            seeds: seeds.clone(),
            now: BTime::now(),
            grouped: false,
            tables: Vec::new(),
            chans: Vec::new(),
            live: Vec::new(),
            subs: Vec::new(),
            ready: VecDeque::new(),
            rtes: Rtes::default(),
            attrs: AttrTab::new(rib.attrs.clone(), id, rib.shards.len()),
            moving: None,
            sweep: None,
            swept: 0,
            wide: HashMap::default(),
            pin_next: BTime(BTime::now().0 + PIN_EVERY * 1000),
            pinning: None,
            srcs: SrcTab::new(seeds),
            hosts: Vec::new(),
            ops: rib.ops(),
            jobs: VecDeque::new(),
            nhu: None,
            nhu_again: false,
            nhu_waves: Waves::default(),
            cause: Waves::default(),
            in_nhu: false,
            given: Vec::new(),
            unaccounted: 0,
            again: false,
            accounted: BTime(0),
            tidy_at: None,
            loose: 0,
            split: false,
            at_tail: false,
            regroup: None,
            fresh: Fresh::default(),
            cooling: None,
            last_out: NONE,
            next_bulk: None,
            mem,
            env: crate::env::RibEnv::new(rib.clone()),
            barriers: Vec::new(),
            early_watch: Vec::new(),
            recomputed: 0,
            rib,
        }
    }

    /// 处理取来的消息,再做一小段后台工作。必须整步跑完:末尾的记账、栅栏都在里面。
    pub fn step(&mut self, buf: &mut Taken<Tagged<Urgent>, Tagged<Msg>>) -> Next {
        self.now = BTime::now();
        let mut work = 0;
        for u in buf.urgent.drain(..) {
            self.cause = u.waves;
            self.urgent(u.m);
        }
        for m in buf.main.drain(..) {
            self.cause = m.waves;
            work += match &m.m {
                Msg::Updates { items, .. } => items.len(),
                _ => ACCOUNT,
            };
            self.message(m.m);
        }
        // 不清掉就一直拿着那一代的引用,栅栏等不到头
        self.cause.clear();
        let quantum = self.rib.tuning.quantum;
        let mut left = 0;
        // 下一跳变化不处理会把流量送进黑洞,先于其他后台工作
        if self.nhu.is_some() {
            self.nhu_step(quantum * 4);
            left += 1;
        }
        let bulk = self.bulk_wait();
        let waiting = self.drain(bulk.is_none());
        left += waiting.0 as u32;
        let mut lazy = waiting.1;
        for _ in 0..self.jobs.len() {
            let Some(j) = self.jobs.pop_front() else {
                break;
            };
            let deferrable = matches!(j.kind, JobKind::PipeFeed { .. });
            if deferrable && bulk.is_some() {
                lazy = true;
                self.jobs.push_back(j);
                continue;
            }
            left += 1;
            if let Some(j) = self.job(j, quantum) {
                self.jobs.push_back(j);
            }
        }
        self.cause.clear();
        if let Some(at) = self.moving {
            self.moving = self.attrs.relocate(at, quantum as u32);
            left += 1;
        }
        if self.sweep.is_some() || self.attrs.has_lost() {
            self.sweep_step(quantum);
            left += 1;
        }
        self.settle_attrs();
        let tight = self.rib.pressure.level() >= PressureLevel::High;
        self.attrs.tighten(tight);
        if self.now >= self.pin_next {
            self.pin_next = BTime(self.now.0 + PIN_EVERY * 1000);
            self.pinning = Some(0);
        }
        if let Some(at) = self.pinning {
            left += 1;
            self.pinning = self.rtes.pin(at, quantum as u32, self.now);
        }
        // 要把所有的表和通道看一遍;零散更新时每一步只有几条,不值得步步都算
        self.unaccounted += work;
        if left > 0 || self.unaccounted >= ACCOUNT || self.now.0 - self.accounted.0 > 100_000 {
            self.unaccounted = 0;
            self.accounted = self.now;
            self.account();
        }
        if left > 0 || self.nhu.is_some() {
            Next::Busy
        } else if lazy {
            Next::Sleep(bulk.unwrap_or(Duration::from_millis(1)))
        } else {
            for b in self.barriers.drain(..) {
                let _ = b.send(());
            }
            Next::Idle
        }
    }

    /// 有压力时完整下发一类的活隔一阵才做一小步。返回还要等多久;`None` 表示现在可以做。
    ///
    /// 不是完全停住:压力可能长期偏高,停住的话新会话永远收不到路由。
    fn bulk_wait(&mut self) -> Option<Duration> {
        let gap = match self.rib.pressure.level() {
            PressureLevel::Normal => {
                self.next_bulk = None;
                return None;
            }
            PressureLevel::Elevated => 2,
            PressureLevel::High => 10,
            PressureLevel::Critical => 50,
        };
        let now = Instant::now();
        match self.next_bulk {
            Some(t) if t > now => Some(t - now),
            _ => {
                self.next_bulk = Some(now + Duration::from_millis(gap));
                None
            }
        }
    }

    // ---- 消息 ----

    fn message(&mut self, m: Msg) {
        match m {
            Msg::Updates {
                ch,
                items,
                attrs,
                at,
            } => {
                self.rib
                    .pressure
                    .report_delay((self.now.0 - at.0).clamp(0, u32::MAX as i64) as u32);
                self.given.clear();
                self.given.extend(attrs.into_iter().map(|g| Pending {
                    given: Some(g),
                    attr: NONE,
                    host: NONE,
                }));
                let mut items = items.into_iter();
                while !items.as_slice().is_empty() {
                    // 先成批查一遍:几次内存缺失叠在一起等,比一条一条等快
                    let mut found = [NONE; LOOKAHEAD];
                    let some = items.as_slice().iter().take(LOOKAHEAD);
                    let n = some.len();
                    if let Some(t) = self.table_of(ch) {
                        let nets = &self.tab(t).nets;
                        for (at, i) in found.iter_mut().zip(some) {
                            *at = nets.find_hashed(&i.net, i.hash).unwrap_or(NONE);
                        }
                    }
                    for (it, at) in items.by_ref().take(n).zip(found) {
                        self.update(ch, it, at);
                    }
                }
                // 这一批自己占着的引用
                while let Some(g) = self.given.pop() {
                    if g.attr != NONE {
                        self.free_attr(g.attr);
                    }
                }
            }
            Msg::Op { ch, op } => self.op(ch, op),
            Msg::Shed(ch) => {
                self.add_job(ch, JobKind::Shed);
                self.add_job(ch, JobKind::ShedRaw);
            }
            Msg::AddTable(id, cfg) => {
                let mut watched: Vec<IpAddr> = self
                    .early_watch
                    .extract_if(.., |w| w.0 == id)
                    .map(|w| w.1)
                    .collect();
                watched.sort_unstable();
                let s = slot(&mut self.tables, id.index());
                match s {
                    Some(t) => t.cfg = cfg,
                    None => {
                        *s = Some(Table {
                            nets: NetTab::new(cfg.net_type, self.seeds.clone()),
                            cfg,
                            subs: Vec::new(),
                            every: 0,
                            pipes: Vec::new(),
                            busy: false,
                            watched,
                            default: NONE,
                        })
                    }
                }
            }
            // 上层保证此时已没有通道,也就没有路由
            Msg::DelTable(id) => {
                if let Some(t) = slot(&mut self.tables, id.index()).take() {
                    // 同一编号的表可能再建
                    self.early_watch
                        .extend(t.watched.into_iter().map(|ip| (id, ip)));
                }
            }
            Msg::AddChannel(sh) => {
                let cfg = sh.cfg();
                let id = sh.id;
                let raw = match self.tables.get(cfg.table.index()) {
                    Some(Some(t)) if cfg.import_table => Some(Raw {
                        nets: NetTab::new(t.cfg.net_type, self.seeds.clone()),
                        count: 0,
                    }),
                    _ => None,
                };
                self.live.push(id);
                *slot(&mut self.chans, id.index()) = Some(Box::new(Chan {
                    table: cfg.table,
                    count_imp: cfg.limits.import.is_some(),
                    count_rx: cfg.limits.receive.is_some(),
                    l: Arc::new(Local {
                        cfg: (*cfg).clone(),
                        sh,
                    }),
                    epoch: 0,
                    bytes: 0,
                    reported: 0,
                    owed: 0,
                    begins: 0,
                    raw,
                    missing: Missing::new(self.rib.tuning.max_missing),
                }));
            }
            Msg::Refresh(ch) => self.refresh_cfg(ch),
            Msg::DelChannel(ch) => {
                let top = self.raw(ch).map_or(0, |r| r.nets.top());
                for n in 0..top {
                    self.purge_raw_net(ch, n, |_, _| true);
                }
                self.live.retain(|c| *c != ch);
                if let Some(mut c) = slot(&mut self.chans, ch.index()).take() {
                    settle_owed(&mut c);
                    c.l.sh.mem.sub(c.reported);
                    c.l.sh.stats[self.id].reset();
                }
            }
            Msg::AddPipe([(a, da), (b, db)]) => {
                for (x, y, done) in [(a, b, da), (b, a, db)] {
                    if let Some(t) = self.table_of(x) {
                        self.tab_mut(t).pipes.push((x, y));
                        self.add_job(x, JobKind::PipeFeed { to: y, done });
                    }
                }
            }
            Msg::Scan(s) => self.scan(s),
            Msg::Flush(ch, done) => self.flush(ch, Some(done)),
            Msg::Barrier(s) => self.barriers.push(s),
            Msg::Mark(sub, id) => {
                let top = self.subs.get(sub as usize).and_then(Option::as_ref);
                let top = top.map(|s| (s.table, s.feed.is_some()));
                let top = top.and_then(|(t, on)| on.then(|| self.tab(t).nets.top()));
                if let Some(Some(s)) = self.subs.get_mut(sub as usize) {
                    s.marks.push_back(Mark {
                        id,
                        due: [
                            s.popped[0] + s.first.len() as u64,
                            s.popped[1] + s.changed.len() as u64,
                        ],
                        feed: top,
                    });
                    Self::enqueue(&mut self.ready, s, sub);
                }
            }
            Msg::DelPipe([(a, da), (b, db)]) => {
                for t in self.tables.iter_mut().flatten() {
                    t.pipes.retain(|p| *p != (a, b) && *p != (b, a));
                }
                self.jobs.retain(|j| {
                    !(matches!(j.kind, JobKind::PipeFeed { .. }) && (j.ch == a || j.ch == b))
                });
                self.flush(a, Some(da));
                self.flush(b, Some(db));
            }
            Msg::PipeFeed { from, to, done } => self.add_job(from, JobKind::PipeFeed { to, done }),
            Msg::SubStart {
                q,
                table,
                mode,
                gen,
                feed,
                ch,
            } => {
                let sub = q.id;
                self.sub_start(q, table, mode, gen, feed);
                if let Some(Some(s)) = self.subs.get_mut(sub as usize) {
                    s.ch = ch;
                }
                self.set_gate(sub);
            }
            Msg::SubStop(id, gen) => {
                let cur = self.subs.get(id as usize).and_then(Option::as_ref);
                if gen.is_none() || cur.map(|s| s.gen) == gen {
                    self.sub_stop(id);
                }
            }
            Msg::Resend { sub, net } => {
                let Some(t) = self
                    .subs
                    .get(sub as usize)
                    .and_then(|s| Some(s.as_ref()?.table))
                else {
                    return;
                };
                if self.tables[t.index()].is_none() {
                    return;
                }
                // 前缀不在表里也要答复:内核里可能多出一条
                if let Some(n) = self.tab_mut(t).nets.get_or_insert(&net) {
                    let first = !self.valid(self.tab(t).nets.head(n));
                    self.mark(sub, t, n, first);
                    self.reap(t, n);
                }
            }
            Msg::Ops(o) => self.ops = o,
        }
    }

    fn urgent(&mut self, u: Urgent) {
        match u {
            Urgent::Hosts(list) => {
                for (id, st) in list.iter() {
                    let Some(h) = self.hosts.get_mut(*id as usize) else {
                        continue;
                    };
                    let newer = h
                        .state
                        .as_ref()
                        .is_some_and(|o| (st.version.wrapping_sub(o.version) as i32) > 0);
                    if h.host.is_none() || !newer {
                        continue;
                    }
                    let old = h.state.replace(st.clone());
                    if h.prev.is_none() {
                        h.prev = old;
                    }
                    h.dirty = true;
                    self.nhu_again = true;
                    self.nhu_waves.merge(&self.cause);
                }
                self.nhu_start();
            }
            Urgent::Watch { table, ip } => {
                let mut covers = Vec::new();
                // 加急道会赶在建表消息前面:先记着,建表时补上
                if !matches!(self.tables.get(table.index()), Some(Some(_))) {
                    self.early_watch.push((table, ip));
                }
                if let Some(Some(t)) = self.tables.get_mut(table.index()) {
                    if let Err(i) = t.watched.binary_search(&ip) {
                        t.watched.insert(i, ip);
                    }
                    for n in covering(ip) {
                        if Seeds::shard(self.seeds.net(&n), self.rib.shards.len()) != self.id {
                            continue;
                        }
                        let found = self.tab(table).nets.find(&n);
                        if let Some(c) = found.and_then(|i| self.cover(table, i)) {
                            covers.push((n, c));
                        }
                    }
                }
                self.rib.aux.push_urgent(Tagged {
                    m: AuxMsg::Covers {
                        table,
                        ip,
                        shard: self.id,
                        covers,
                    },
                    waves: self.cause.clone(),
                });
            }
            Urgent::Unwatch { table, ips } => {
                if let Some(Some(t)) = self.tables.get_mut(table.index()) {
                    t.watched.retain(|w| !ips.contains(w));
                }
                self.early_watch
                    .retain(|(t, ip)| *t != table || !ips.contains(ip));
            }
            Urgent::Ready(id) => {
                if let Some(Some(s)) = self.subs.get_mut(id as usize) {
                    s.stalled = false;
                    Self::enqueue(&mut self.ready, s, id);
                }
            }
            Urgent::Scan(s) => self.scan(s),
            Urgent::Size(t, store, to) => {
                let _ = to.send(self.nets_of(t, store).map_or(0, |n| n.len() as u64));
            }
        }
    }

    fn op(&mut self, ch: ChannelId, op: ChannelOp) {
        let Some(Some(c)) = self.chans.get_mut(ch.index()) else {
            return;
        };
        match op {
            ChannelOp::RefreshBegin => {
                // 清理一直赶不上时并进上一轮:宁可晚删,不可错删
                if c.begins < 200 {
                    c.epoch = c.epoch.wrapping_add(1);
                    c.begins += 1;
                }
                c.missing.resend_begin(true);
            }
            ChannelOp::RefreshEnd => {
                let keep = c.epoch;
                // 重发了一整遍也没提到的,对端已经没有了
                self.recount(ch, |m| {
                    m.keep_only(keep);
                    m.resend_end(true);
                });
                self.add_job(
                    ch,
                    JobKind::Purge {
                        keep,
                        done: SmallVec::new(),
                    },
                );
                self.add_job(
                    ch,
                    JobKind::PurgeRaw {
                        keep,
                        done: SmallVec::new(),
                    },
                );
            }
            ChannelOp::ResendBegin => c.missing.resend_begin(false),
            ChannelOp::ResendEnd => self.recount(ch, |m| m.resend_end(false)),
            ChannelOp::ModifyStale => self.add_job(ch, JobKind::ModifyStale),
            ChannelOp::Flush => self.flush(ch, None),
        }
    }

    fn flush(&mut self, ch: ChannelId, done: Option<Arc<Countdown>>) {
        let mut keep = 0;
        if let Some(Some(c)) = self.chans.get_mut(ch.index()) {
            // 等于"开始刷新 + 立刻结束":此后新来的路由属于新一轮,不会误删
            c.epoch = c.epoch.wrapping_add(1);
            c.begins += 1;
            keep = c.epoch;
        }
        self.recount(ch, Missing::clear);
        self.add_job(
            ch,
            JobKind::Purge {
                keep,
                done: done.into_iter().collect(),
            },
        );
        self.add_job(
            ch,
            JobKind::PurgeRaw {
                keep,
                done: SmallVec::new(),
            },
        );
    }

    fn raw(&self, ch: ChannelId) -> Option<&Raw> {
        self.chans.get(ch.index())?.as_ref()?.raw.as_ref()
    }
    /// 后台工作走的是哪份前缀。
    fn job_nets(&self, ch: ChannelId, t: TableId, k: &JobKind) -> Option<&NetTab> {
        match k {
            JobKind::PurgeRaw { .. } | JobKind::ShedRaw => self.raw(ch).map(|r| &r.nets),
            _ => Some(&self.tab(t).nets),
        }
    }

    fn add_job(&mut self, ch: ChannelId, kind: JobKind) {
        let Some(t) = self.table_of(ch) else {
            if let JobKind::Purge { done, .. } = kind {
                self.finish(ch, done);
            }
            return;
        };
        let Some(span) = self.job_nets(ch, t, &kind).map(NetTab::top) else {
            return; // 没开 `import table`
        };
        for j in self.jobs.iter_mut().filter(|j| j.ch == ch) {
            match (&mut j.kind, &kind) {
                (JobKind::Purge { keep, done }, JobKind::Purge { keep: k, done: d }) => {
                    // 新的一轮包住旧的
                    *keep = *k;
                    done.extend(d.iter().cloned());
                }
                (JobKind::PurgeRaw { keep, done }, JobKind::PurgeRaw { keep: k, done: d }) => {
                    *keep = *k;
                    done.extend(d.iter().cloned());
                }
                (JobKind::ModifyStale, JobKind::ModifyStale)
                | (JobKind::Shed, JobKind::Shed)
                | (JobKind::ShedRaw, JobKind::ShedRaw) => {}
                (JobKind::PipeFeed { to: a, done }, JobKind::PipeFeed { to: b, done: d })
                    if a == b =>
                {
                    // 从头再来,前一遍就不报了
                    *done = d.clone();
                }
                _ => continue,
            }
            if j.span != span {
                // 次序随范围变,走过的不能算数了
                j.owed.iter_mut().for_each(|o| o.1 = j.seen + span as u64);
            }
            j.span = span;
            j.left = span;
            j.owed.retain(|o| !self.cause.includes(&o.0));
            j.owed.push((self.cause.clone(), j.seen + span as u64));
            return;
        }
        self.jobs.push_back(Job {
            kind,
            ch,
            at: 0,
            span,
            left: span,
            seen: 0,
            owed: smallvec::smallvec![(self.cause.clone(), span as u64)],
        });
    }

    fn refresh_cfg(&mut self, ch: ChannelId) {
        let id = self.id;
        let Some(Some(c)) = self.chans.get_mut(ch.index()) else {
            return;
        };
        c.l = Arc::new(Local {
            cfg: (*c.l.sh.cfg()).clone(),
            sh: c.l.sh.clone(),
        });
        let sub = c.l.sh.sub;
        let (l, st) = (&c.l.cfg.limits, &c.l.sh.stats[id]);
        let imp = st.imp_routes.load(Relaxed);
        let all = match &c.raw {
            Some(r) => r.count,
            None => imp + st.filt_routes.load(Relaxed),
        };
        for (on, was, cell, n) in [
            (l.import.is_some(), &mut c.count_imp, &c.l.sh.import, imp),
            (
                l.receive.is_some(),
                &mut c.count_rx,
                &c.l.sh.receive,
                all + c.missing.counted(),
            ),
        ] {
            if on && !*was {
                cell.count.fetch_add(n, Relaxed);
            } else if !on && *was {
                cell.count.fetch_sub(n, Relaxed);
            }
            *was = on;
        }
        self.set_gate(sub);
    }

    // ---- 取用 ----

    #[inline]
    fn tab(&self, t: TableId) -> &Table {
        match &self.tables[t.index()] {
            Some(t) => t,
            None => unreachable!("有通道的表不会被删"),
        }
    }
    #[inline]
    fn tab_mut(&mut self, t: TableId) -> &mut Table {
        match &mut self.tables[t.index()] {
            Some(t) => t,
            None => unreachable!("有通道的表不会被删"),
        }
    }
    /// 通道所在的表;通道或表已经没了返回 `None`。
    fn table_of(&self, ch: ChannelId) -> Option<TableId> {
        let t = self.chans.get(ch.index())?.as_ref()?.table;
        self.tables.get(t.index())?.as_ref()?;
        Some(t)
    }
    #[inline]
    fn stat(&self, ch: ChannelId, f: impl FnOnce(&StatCell)) {
        if let Some(Some(c)) = self.chans.get(ch.index()) {
            f(&c.l.sh.stats[self.id]);
        }
    }
    #[inline]
    fn valid(&self, r: u32) -> bool {
        r != NONE && !self.rtes.get(r).filtered()
    }
    /// 来源编号。
    #[inline(always)]
    fn src_id(&self, r: u32, e: &Rte) -> u32 {
        src_id(&self.wide, r, e)
    }
    #[inline(always)]
    fn src(&self, r: u32) -> &SrcEnt {
        self.srcs.ents.get(self.src_id(r, self.rtes.get(r)))
    }

    /// 解开这条路由的属性。`None`:还原不出来,这条路由当作不可用,随后会被清掉。
    #[inline]
    fn open(&self, r: u32) -> Option<Open> {
        self.attrs.open(self.rtes.get(r).attr)
    }
    fn view<'a>(&'a self, r: u32, attrs: &'a RouteAttrs) -> RouteView<'a> {
        self.view_at(r, attrs, false)
    }
    /// `prev`:用这一轮下一跳重算之前的解析结果。
    fn view_at<'a>(&'a self, r: u32, attrs: &'a RouteAttrs, prev: bool) -> RouteView<'a> {
        let e = self.rtes.get(r);
        let (dest, igp_metric) = match self.host_state(self.attrs.host(e.attr), prev) {
            Some(s) => (&s.dest, s.igp_metric),
            None => (&attrs.dest, attrs.igp_metric),
        };
        RouteView {
            src: self.src(r).src,
            attrs,
            dest,
            igp_metric,
            pflags: e.pflags(),
        }
    }
    #[inline]
    fn host_state(&self, h: u32, prev: bool) -> Option<&Arc<HostState>> {
        if h == NONE {
            return None;
        }
        let s = self.hosts.get(h as usize)?;
        if prev && s.prev.is_some() {
            s.prev.as_ref()
        } else {
            s.state.as_ref()
        }
    }

    /// 去向,含下一跳的解析结果。
    fn dest_str(&self, r: u32) -> &'static str {
        self.open(r)
            .map_or("unreadable", |a| self.view(r, &a).dest.as_str())
    }
    fn reachable(&self, r: u32) -> bool {
        self.open(r)
            .is_some_and(|a| self.view(r, &a).dest.is_reachable())
    }

    // ---- 比较 ----

    /// `rte_better()`:`new` 不比 `old` 差。
    fn better(&self, new: u32, old: u32) -> bool {
        self.beats(&self.entrant(new), &self.entrant(old))
    }
    /// 参加比较的一条路由,连同不看属性就能拿到的依据。整组选的时候擂主的只取一次。
    #[inline(always)]
    fn entrant(&self, r: u32) -> Entrant<'_> {
        let of = || {
            let e = self.rtes.get(r);
            let (p, host) = self.attrs.brief(e.attr);
            let s = self.srcs.ents.get(self.src_id(r, e));
            // 没有解析结果的,下一跳和度量在属性里,`rank` 已经替它们看过
            let (unreachable, igp_metric) = self
                .host_state(host, false)
                .map_or((p.lost, 0), |s| (s.dest == Dest::Unreachable, s.igp_metric));
            let b = Brief {
                rank: p.rank & ((1 << 48) - 1),
                pflags: e.pflags(),
                unreachable,
                igp_metric,
                peer: s.peer.as_ref().map(|p| &*p.0),
            };
            (p.rank >> 48, s.class, b)
        };
        Entrant {
            r,
            brief: self.valid(r).then(of),
        }
    }
    fn beats(&self, new: &Entrant<'_>, old: &Entrant<'_>) -> bool {
        let Some((op, oc, bo)) = &old.brief else {
            return true;
        };
        let Some((np, nc, bn)) = &new.brief else {
            return false;
        };
        if np != op {
            return np > op;
        }
        if nc != oc {
            return nc.rank() > oc.rank();
        }
        let Some(f) = self.ops.get(*nc) else {
            return false;
        };
        if let Some(v) = f.quick(bn, bo) {
            #[cfg(debug_assertions)]
            if let (Some(na), Some(oa)) = (self.open(new.r), self.open(old.r)) {
                assert_eq!(v, f.better(&self.view(new.r, &na), &self.view(old.r, &oa)));
            }
            return v;
        }
        // 解不开的比谁都差
        let Some(oa) = self.open(old.r) else {
            return true;
        };
        let Some(na) = self.open(new.r) else {
            return false;
        };
        let (n, o) = (self.view(new.r, &na), self.view(old.r, &oa));
        if f.settle(&n, &o, bn, bo) {
            return true;
        }
        // 平局本来是先到先得。启动时谁先到要看线程快慢,改按协议的声明次序,每次都一样;
        // 之后维持先到先得(与 BIRD 相同),已经选定的不会因此变动
        *nc == ProtoClass::Static
            && self.rib.starting.load(Relaxed)
            && !f.better(&o, &n)
            && (n.src.proto.0, n.src.private) < (o.src.proto.0, o.src.private)
    }

    /// `rte_mergable()`
    fn mergable(&self, pri: u32, sec: u32) -> bool {
        if !self.valid(pri) || !self.valid(sec) {
            return false;
        }
        let (Some(pa), Some(sa)) = (self.open(pri), self.open(sec)) else {
            return false;
        };
        let (p, s) = (self.view(pri, &pa), self.view(sec, &sa));
        let class = self.src(pri).class;
        p.attrs.preference == s.attrs.preference
            && class == self.src(sec).class
            && self.ops.get(class).is_some_and(|f| f.mergable(&p, &s))
    }

    /// 这个前缀的路由(含正要换上、换下的)里,有下一跳的解析结果已经换掉、还没重算到。
    ///
    /// 解析结果是几条路由共用的,换掉的一刻各前缀的度量就都变了,表头那条可能已经不是
    /// 最优。BIRD 的度量存在每条路由里,到重算时才一起换,没有这个窗口。所以窗口里
    /// "表头就是最优"不成立,凡是要靠它的捷径都不能走。
    fn unsettled(&self, t: TableId, net: u32, new: u32, old: u32) -> bool {
        // 平时没有正在换的,不用逐条去查
        if self.nhu.is_none() && !self.nhu_again && !self.in_nhu {
            debug_assert!(self.hosts.iter().all(|h| !h.dirty && !h.active));
            return false;
        }
        let moving = |r: u32| {
            let h = self.attrs.host(self.rtes.get(r).attr);
            h != NONE && (self.hosts[h as usize].dirty || self.hosts[h as usize].active)
        };
        if [new, old].iter().any(|r| *r != NONE && moving(*r)) {
            return true;
        }
        let mut r = self.tab(t).nets.head(net);
        while r != NONE {
            if moving(r) {
                return true;
            }
            r = self.rtes.next(r);
        }
        false
    }

    /// 协议的整组预处理(`rte_recalculate` 钩子)。`prev` 见 [`view_at`](Self::view_at)。
    fn pre_recalculate(
        &mut self,
        t: TableId,
        net: u32,
        new: u32,
        old: u32,
        old_best: u32,
        prev: bool,
    ) -> bool {
        // 从没见过要整组看的属性,就不必逐条去问
        if !self.grouped {
            return false;
        }
        let key = if new != NONE { new } else { old };
        if key == NONE {
            return false;
        }
        let class = self.src(key).class;
        let Some(f) = self.ops.get(class) else {
            return false;
        };
        let wants = |r: u32| r != NONE && self.attrs.brief(self.rtes.get(r).attr).0.group;
        if !wants(new) && !wants(old) {
            return false;
        }
        let mut ids: SmallVec<[u32; 16]> = SmallVec::new();
        let mut r = self.tab(t).nets.head(net);
        while self.valid(r) {
            if r != new {
                ids.push(r);
            }
            r = self.rtes.next(r);
        }
        // 有解不开的就不做整组预处理,照常逐条比;清掉它之后会重选
        let open = |r: u32| (r != NONE).then(|| self.open(r));
        let held: Option<SmallVec<[Open; 16]>> = ids.iter().map(|&r| self.open(r)).collect();
        let (na, oa, ba) = (open(new), open(old), open(old_best));
        let (Some(held), false) = (
            held,
            [&na, &oa, &ba].iter().any(|x| matches!(x, Some(None))),
        ) else {
            return false;
        };
        let (na, oa, ba) = (na.flatten(), oa.flatten(), ba.flatten());
        let mut views: SmallVec<[RouteView<'_>; 16]> = ids
            .iter()
            .zip(&held)
            .map(|(&r, a)| self.view(r, a))
            .collect();
        let mut nv = na.as_ref().map(|a| self.view(new, a));
        let mut ov = oa.as_ref().map(|a| self.view_at(old, a, prev));
        if let (true, Some(v)) = (self.unsettled(t, net, new, old), &mut ov) {
            // "旧的在组里落选,新的又不比它强,就不用重选"也靠旧度量,窗口里不成立:
            // 清掉落选标记,让协议整组重选
            v.pflags = 0;
        }
        let bv = ba.as_ref().map(|a| self.view(old_best, a));
        let force = f.recalculate(&mut views, nv.as_mut(), ov.as_mut(), bv.as_ref());
        let mut out: SmallVec<[(u32, u8); 16]> = ids
            .iter()
            .copied()
            .zip(views.iter().map(|v| v.pflags))
            .collect();
        if let (Some(v), true) = (&ov, old != new) {
            out.push((old, v.pflags));
        }
        // 新路由放最后:下一跳重算时新旧是同一条
        if let Some(v) = &nv {
            out.push((new, v.pflags));
        }
        drop(views);
        for (r, p) in out {
            self.rtes.get_mut(r).set_pflags(p);
        }
        force
    }

    // ---- 更新 ----

    /// `seen`:刚才查到的编号,没有为 `NONE`;同一批里前面的更新可能已经改了它。
    fn update(&mut self, ch: ChannelId, it: Item, seen: u32) {
        let Some(t) = self.table_of(ch) else {
            return;
        };
        // 对端又说起它了:下面要么收下,要么重新记上
        let Some(Some(c)) = self.chans.get(ch.index()) else {
            return;
        };
        if c.missing.count() == 0 {
            return self.put(ch, t, it, seen);
        }
        let key = (it.net, it.src.private);
        let refusing = c.l.sh.intake.get() == Intake::KnownOnly;
        self.again = self.recount(ch, |m| {
            m.set_refusing(refusing);
            m.mentioned(&key)
        });
        self.put(ch, t, it, seen);
        self.again = false;
    }

    fn put(&mut self, ch: ChannelId, t: TableId, it: Item, seen: u32) {
        if !self.raw_update(ch, &it) {
            return;
        }
        if it.rejected {
            self.stat(ch, |s| inc(&s.imp_updates_filtered));
        }
        let known_only = |c: &Chan| c.l.sh.intake.get() == Intake::KnownOnly;
        let known_only = matches!(self.chans.get(ch.index()), Some(Some(c)) if known_only(c));
        let nets = &self.tab(t).nets;
        let found = match seen {
            i if i != NONE && nets.is(i, &it.net) => Some(i),
            // 多半是新前缀,放进去时还要再查一次,这里就不查了
            _ if matches!(it.kind, ItemKind::Route { .. }) && !known_only => None,
            _ => nets.find_hashed(&it.net, it.hash),
        };
        let (at, filtered) = match it.kind {
            ItemKind::Withdraw => {
                match found {
                    Some(n) => {
                        self.recalc(ch, t, n, NONE, it.src);
                        self.reap(t, n);
                    }
                    None => self.stat(ch, |s| inc(&s.imp_withdraws_ignored)),
                }
                return;
            }
            ItemKind::Drop => {
                // 只剩待发的空前缀算不在表里
                if let Some(n) = found.filter(|n| self.tab(t).nets.head(*n) != NONE) {
                    self.recalc(ch, t, n, NONE, it.src);
                    self.reap(t, n);
                }
                return;
            }
            ItemKind::Route { at, filtered } => (at, filtered),
        };
        let Some(Some(c)) = self.chans.get(ch.index()) else {
            return;
        };
        // 开了 `import table` 时"是不是已有的"以那边为准(刚才查过),两边才不会不一致
        if known_only
            && c.raw.is_none()
            && !found.is_some_and(|n| self.find_src(t, n, it.src).is_some())
        {
            self.refuse(ch, it.net, it.src);
            return;
        }
        let proto = c.l.sh.proto;
        let Some(net) = found.or_else(|| {
            let nets = &mut self.tab_mut(t).nets;
            nets.get_or_insert_hashed(&it.net, it.hash)
        }) else {
            // 前缀类型和表不符
            self.stat(ch, |s| inc(&s.imp_updates_invalid));
            return;
        };
        if it.net.plen() == 0 && matches!(it.net, Net::Ip4(_) | Net::Ip6(_)) {
            self.tab_mut(t).default = net;
        }
        let src = SrcEnt {
            src: it.src,
            sender: ch,
            sender_proto: proto,
            class: it.class,
            peer: None,
            refs: 0,
        };
        let new = self.given_rte(ch, at, src, filtered);
        self.recalc(ch, t, net, new, it.src);
        self.reap(t, net);
    }

    /// `rte_update_in()`:先过 `import table`。返回假表示到此为止,不进主表。
    fn raw_update(&mut self, ch: ChannelId, it: &Item) -> bool {
        let Some(Some(c)) = self.chans.get(ch.index()) else {
            return false;
        };
        let Some(raw) = &c.raw else {
            return true;
        };
        let (epoch, l, count_rx) = (c.epoch, c.l.clone(), c.count_rx);
        let st = &l.sh.stats[self.id];
        let mut net = raw.nets.find_hashed(&it.net, it.hash);
        let (mut prev, mut old) = (NONE, NONE);
        let mut r = net.map_or(NONE, |n| raw.nets.head(n));
        while r != NONE && self.src(r).src != it.src {
            prev = r;
            r = self.rtes.next(r);
        }
        if r != NONE {
            old = r;
        }
        let new = match &it.raw {
            RawPart::Replay(a) => {
                // 陈旧的不重放:要么马上被清掉,要么对端会重发,那时自然过新的过滤器
                return old != NONE
                    && self.rtes.get(old).epoch() == epoch
                    && self.attrs.same(self.rtes.get(old).attr, a);
            }
            RawPart::None => {
                if old == NONE {
                    if matches!(it.kind, ItemKind::Withdraw) {
                        inc(&st.imp_withdraws_ignored);
                    }
                    return false;
                }
                NONE
            }
            RawPart::New(at) => {
                if old == NONE && l.sh.intake.get() == Intake::KnownOnly {
                    self.refuse(ch, it.net, it.src);
                    return false;
                }
                let src = SrcEnt {
                    src: it.src,
                    sender: ch,
                    sender_proto: l.sh.proto,
                    class: it.class,
                    peer: None,
                    refs: 0,
                };
                self.given_rte(ch, *at, src, false)
            }
        };
        if new == NONE && old == NONE {
            return false; // 属性表满了,没放进去
        }
        if new != NONE && old != NONE && self.same_attr(old, new) {
            self.free_rte(new);
            let stale = self.rtes.get(old).epoch() != epoch;
            self.rtes.get_mut(old).set_epoch(epoch);
            if !stale {
                inc(&st.imp_updates_ignored);
            }
            // 刷新途中重新出现:主表那条也要跟着更新轮次
            return stale;
        }
        if count_rx {
            if new != NONE && old == NONE {
                let n = l.sh.receive.count.fetch_add(1, Relaxed);
                let lim = l.cfg.limits.receive;
                let hit = |x| self.rib.hooks.limit_hit(ch, LimitDir::Receive, x);
                // 原来缺着的已经数过了,不算新的
                if !self.again && lim.is_some_and(|x| l.sh.receive.check(x, n, || hit(x))) {
                    l.sh.receive.count.fetch_sub(1, Relaxed);
                    inc(&st.imp_updates_ignored);
                    self.free_rte(new);
                    return false;
                }
            } else if new == NONE {
                l.sh.receive.count.fetch_sub(1, Relaxed);
            }
        }
        let Some(raw) = self
            .chans
            .get_mut(ch.index())
            .and_then(Option::as_mut)
            .and_then(|c| c.raw.as_mut())
        else {
            return false;
        };
        if net.is_none() {
            net = raw.nets.get_or_insert_hashed(&it.net, it.hash);
        }
        let Some(n) = net else {
            // 前缀类型和表不符
            inc(&st.imp_updates_invalid);
            self.free_rte(new);
            return false;
        };
        // 新的顶在旧的位置上
        let after = match old {
            NONE => NONE,
            o => self.rtes.next(o),
        };
        let next = if new == NONE {
            after
        } else {
            self.rtes.get_mut(new).next = after;
            new
        };
        if prev == NONE {
            raw.nets.set_head(n, next);
        } else {
            self.rtes.get_mut(prev).next = next;
        }
        raw.count += (new != NONE) as u32;
        raw.count -= (old != NONE) as u32;
        st.raw_routes.store(raw.count, Relaxed);
        if raw.nets.head(n) == NONE {
            raw.nets.remove(n);
        }
        if new != NONE {
            self.warmed(Home::Raw(ch), n, new);
        }
        if old != NONE {
            self.free_rte(old);
        }
        true
    }

    /// 清掉 `import table` 里一个前缀下满足条件的路由,返回清了几条。
    fn purge_raw_net(
        &mut self,
        ch: ChannelId,
        n: u32,
        mut want: impl FnMut(RouteSrc, &Rte) -> bool,
    ) -> u32 {
        let Some(Some(c)) = self.chans.get_mut(ch.index()) else {
            return 0;
        };
        let (count_rx, l) = (c.count_rx, c.l.clone());
        let Some(raw) = c.raw.as_mut().filter(|r| r.nets.live(n)) else {
            return 0;
        };
        let mut gone: SmallVec<[u32; 4]> = SmallVec::new();
        let (mut prev, mut r) = (NONE, raw.nets.head(n));
        while r != NONE {
            let e = *self.rtes.get(r);
            if want(self.srcs.ents.get(src_id(&self.wide, r, &e)).src, &e) {
                gone.push(r);
                if prev == NONE {
                    raw.nets.set_head(n, e.next);
                } else {
                    self.rtes.get_mut(prev).next = e.next;
                }
            } else {
                prev = r;
            }
            r = e.next;
        }
        let k = gone.len() as u32;
        raw.count -= k;
        l.sh.stats[self.id].raw_routes.store(raw.count, Relaxed);
        if raw.nets.head(n) == NONE {
            raw.nets.remove(n);
        }
        if count_rx {
            l.sh.receive.count.fetch_sub(k, Relaxed);
        }
        for r in gone {
            self.free_rte(r);
        }
        k
    }

    /// 主表丢了一条,`import table` 里的也要丢:留着既占内存,对端重发同样的内容时又会被
    /// 当成"没变",主表永远补不回来。
    fn drop_raw(&mut self, ch: ChannelId, net: &Net, src: RouteSrc) {
        if let Some(n) = self.raw(ch).and_then(|r| r.nets.find(net)) {
            self.purge_raw_net(ch, n, |s, _| s == src);
        }
    }

    /// 内存紧张,不收这条新路由。接收上限照数:收下的话它就占一条,对端灌得再多也一样会顶到。
    fn refuse(&mut self, ch: ChannelId, net: Net, src: RouteSrc) {
        let Some(Some(c)) = self.chans.get(ch.index()) else {
            return;
        };
        let (l, epoch) = (c.l.clone(), c.epoch);
        let st = &l.sh.stats[self.id];
        if let Some(x) = l.cfg.limits.receive.filter(|_| c.count_rx && !self.again) {
            let n = l.sh.receive.count.load(Relaxed);
            let hit = || self.rib.hooks.limit_hit(ch, LimitDir::Receive, x);
            if l.sh.receive.check(x, n, hit) {
                inc(&st.imp_updates_ignored);
                return;
            }
        }
        inc(&st.shed_routes);
        self.lost(ch, net, src, epoch);
    }

    /// 记下一条因内存压力没进表的。
    fn lost(&mut self, ch: ChannelId, net: Net, src: RouteSrc, epoch: u8) {
        let again = self.again;
        self.recount(ch, |m| {
            // 只有停收着才会缺
            m.set_refusing(true);
            m.lost((net, src.private), epoch, again);
        });
    }

    /// 同 [`lost`](Self::lost),原来在表里、最后一次出现在 `epoch` 那一轮。
    /// 清理正要删掉的旧路由不算缺:对端已经没有它了。
    fn dropped(&mut self, ch: ChannelId, net: Net, src: RouteSrc, epoch: u8) {
        let Some(Some(c)) = self.chans.get(ch.index()) else {
            return;
        };
        let cur = c.epoch;
        let stale = self.jobs.iter().any(|j| {
            let keep = match j.kind {
                JobKind::Purge { keep, .. } | JobKind::PurgeRaw { keep, .. } if j.ch == ch => keep,
                _ => return false,
            };
            cur.wrapping_sub(epoch) > cur.wrapping_sub(keep)
        });
        if !stale {
            self.lost(ch, net, src, epoch);
        }
    }

    /// 改缺着的记录,条数、接收上限的计数跟着变。
    fn recount<R: Default>(&mut self, ch: ChannelId, f: impl FnOnce(&mut Missing) -> R) -> R {
        let Some(Some(c)) = self.chans.get_mut(ch.index()) else {
            return R::default();
        };
        let was = c.missing.counted();
        let r = f(&mut c.missing);
        let now = c.missing.counted();
        let sh = &c.l.sh;
        if was != now && c.count_rx {
            sh.receive.count.fetch_add(now.wrapping_sub(was), Relaxed);
        }
        let st = &sh.stats[self.id];
        st.missing_routes.store(c.missing.count(), Relaxed);
        st.missing_partial.store(c.missing.beyond(), Relaxed);
        st.missing_unsure.store(c.missing.unsure().into(), Relaxed);
        r
    }

    fn shed_raw_net(&mut self, ch: ChannelId, t: TableId, n: u32) {
        let Some(net) = self.raw(ch).map(|r| r.nets.net(n)) else {
            return;
        };
        let mut keep: SmallVec<[RouteSrc; 4]> = SmallVec::new();
        if let Some(m) = self.tab(t).nets.find(&net) {
            keep.extend(
                self.of_channel(ch, t, m, |_| true)
                    .iter()
                    .map(|r| self.src(*r).src),
            );
        }
        let mut gone: SmallVec<[(RouteSrc, u8); 4]> = SmallVec::new();
        let k = self.purge_raw_net(ch, n, |s, e| {
            let go = !keep.contains(&s);
            if go {
                gone.push((s, e.epoch()));
            }
            go
        });
        for (s, e) in gone {
            self.dropped(ch, net, s, e);
        }
        self.stat(ch, |s| {
            s.shed_routes
                .store(s.shed_routes.load(Relaxed).wrapping_add(k), Relaxed)
        });
    }

    /// 这一批里第 `at` 份属性的路由。同一份只查一次属性表。
    fn given_rte(&mut self, ch: ChannelId, at: u32, src: SrcEnt, filtered: bool) -> u32 {
        let Some(g) = self.given.get_mut(at as usize) else {
            return NONE;
        };
        if let Some(new) = g.given.take() {
            let host = new.host.as_ref().map_or(NONE, |h| h.id);
            let attr = self.keep(ch, src.class, new);
            let g = &mut self.given[at as usize];
            (g.attr, g.host) = (attr, host);
        }
        let Pending { attr, host, .. } = self.given[at as usize];
        if attr == NONE || !self.attrs.take(attr) {
            return NONE; // 属性表满了
        }
        if let Some(h) = self.hosts.get_mut(host as usize) {
            h.routes += 1;
        }
        self.add_rte(ch, attr, src, filtered)
    }

    /// 放进属性表,引用数加一。
    fn keep(&mut self, ch: ChannelId, class: ProtoClass, g: Given) -> u32 {
        let Given { attrs, hash, host } = g;
        let h = host.as_ref().map_or(NONE, |h| h.id);
        let pick = pick(&self.ops, class);
        let Some((attr, fresh)) = self.attrs.intern(attrs, hash, h, ch.0, pick) else {
            self.rib
                .hooks
                .warn("Attribute table is full, route ignored");
            return NONE;
        };
        self.grouped |= self.attrs.brief(attr).0.group;
        if fresh {
            self.owe(ch, self.attrs.cost(attr) as i64);
        }
        if let Some(host) = host {
            if h as usize >= self.hosts.len() {
                self.hosts.resize_with(h as usize + 1, HostSlot::default);
            }
            let s = &mut self.hosts[h as usize];
            s.routes += 1;
            if s.host.is_none() {
                // 导入方已经等到了结果;万一没有,先当不可达,后面会通知
                s.state = Some(host.state(Duration::ZERO));
                s.host = Some(host);
            }
        }
        attr
    }

    /// `attr` 的引用数已经加过。
    fn add_rte(&mut self, ch: ChannelId, attr: u32, src: SrcEnt, filtered: bool) -> u32 {
        let from = src.src;
        let srcs = &mut self.srcs;
        let (s, fresh) = self.attrs.peer(attr, |p| srcs.intern(src, p));
        if fresh {
            self.rib.sources.hold(from);
        }
        let epoch = match self.chans.get_mut(ch.index()) {
            Some(Some(c)) => {
                c.bytes += std::mem::size_of::<Rte>();
                c.epoch
            }
            _ => 0,
        };
        let r = self
            .rtes
            .insert(Rte::new(attr, s, self.now, epoch, filtered));
        if s >= WIDE {
            self.wide.insert(r, s);
        }
        r
    }

    fn free_rte(&mut self, r: u32) {
        let id = self.src_id(r, self.rtes.get(r));
        let e = self.rtes.remove(r);
        if id >= WIDE {
            self.wide.remove(&r);
        }
        if let Some(s) = self.srcs.release(id) {
            self.rib.sources.release(s.src);
            self.sub_bytes(s.sender, std::mem::size_of::<Rte>());
        } else {
            let ch = self.srcs.ents.get(id).sender;
            self.sub_bytes(ch, std::mem::size_of::<Rte>());
        }
        self.free_attr(e.attr);
    }
    fn free_attr(&mut self, old: u32) {
        let host = self.attrs.release(old);
        if host != NONE {
            let s = &mut self.hosts[host as usize];
            s.routes -= 1;
            if s.routes == 0 {
                *s = HostSlot::default();
            }
        }
    }
    fn settle_attrs(&mut self) {
        let chans = &mut self.chans;
        self.attrs.flush(|f| {
            if let Some(Some(c)) = chans.get_mut(f.owner as usize) {
                c.owed -= f.cost as i64;
            }
        });
    }
    /// 属性的账:可能由一个分片记上、另一个分片销掉,所以只攒增减,不记总数。
    fn owe(&mut self, ch: ChannelId, n: i64) {
        if let Some(Some(c)) = self.chans.get_mut(ch.index()) {
            c.owed += n;
        }
    }
    fn sub_bytes(&mut self, ch: ChannelId, n: usize) {
        if let Some(Some(c)) = self.chans.get_mut(ch.index()) {
            c.bytes = c.bytes.saturating_sub(n);
        }
    }

    /// 前缀空了、又没有待发的,就回收。
    fn reap(&mut self, t: TableId, net: u32) {
        let tab = self.tab_mut(t);
        if tab.nets.head(net) == NONE && tab.nets.refs(net) == 0 {
            if tab.default == net {
                tab.default = NONE;
            }
            tab.nets.remove(net);
        }
    }

    /// 某来源在这个前缀下的路由:(前一条, 自己)。
    fn find_src(&self, t: TableId, net: u32, src: RouteSrc) -> Option<(u32, u32)> {
        let (mut prev, mut r) = (NONE, self.tab(t).nets.head(net));
        while r != NONE {
            if self.src(r).src == src {
                return Some((prev, r));
            }
            prev = r;
            r = self.rtes.next(r);
        }
        None
    }

    fn same_attr(&self, x: u32, y: u32) -> bool {
        self.attrs
            .equal(self.rtes.get(x).attr, self.rtes.get(y).attr)
    }
    /// 刚放进一条路由;属性还没压的,记着过一阵来压。
    fn warmed(&mut self, home: Home, net: u32, r: u32) {
        if is_warm(self.rtes.get(r).attr) {
            self.fresh.add(secs(self.now), home, net);
        }
    }

    fn link_after(&mut self, t: TableId, net: u32, prev: u32, r: u32) {
        if prev == NONE {
            let h = self.tab(t).nets.head(net);
            self.rtes.get_mut(r).next = h;
            self.tab_mut(t).nets.set_head(net, r);
        } else {
            let n = self.rtes.next(prev);
            self.rtes.get_mut(r).next = n;
            self.rtes.get_mut(prev).next = r;
        }
    }
    fn unlink_after(&mut self, t: TableId, net: u32, prev: u32, r: u32) {
        let n = self.rtes.next(r);
        if prev == NONE {
            self.tab_mut(t).nets.set_head(net, n);
        } else {
            self.rtes.get_mut(prev).next = n;
        }
    }

    /// 选出最优的,挪到最前(`rte_recalculate()` 里的 do_recalculate)。
    fn elect(&mut self, t: TableId, net: u32) {
        let head = self.tab(t).nets.head(net);
        if head == NONE {
            return;
        }
        let (mut best, mut best_prev) = (self.entrant(head), NONE);
        let (mut prev, mut r) = (head, self.rtes.next(head));
        while r != NONE {
            let e = self.entrant(r);
            if self.beats(&e, &best) {
                (best, best_prev) = (e, prev);
            }
            prev = r;
            r = self.rtes.next(r);
        }
        let best = best.r;
        if best_prev != NONE {
            let best = self.own_tail(t, net, best);
            self.unlink_after(t, net, best_prev, best);
            self.link_after(t, net, NONE, best);
        }
    }

    /// 要动这个前缀的路由了:链尾如果是共用的,换成独有的一份。见 [`Rtes`]。
    /// 返回真:原来是共用的。
    fn unshare(&mut self, t: TableId, net: u32) -> bool {
        let (mut prev, mut r) = (NONE, self.tab(t).nets.head(net));
        while r != NONE {
            if r & TWIN != 0 {
                let own = self.rtes.unshare(r);
                self.relink(t, net, prev, own);
                return true;
            }
            prev = r;
            r = self.rtes.next(r);
        }
        false
    }
    /// 动完了,链尾能共用就共用。之前拿到的编号从此作废。
    fn reshare(&mut self, t: TableId, net: u32) {
        let nets = &self.tab(t).nets;
        if !nets.live(net) {
            return;
        }
        let (mut prev, mut r) = (NONE, nets.head(net));
        if r == NONE {
            return;
        }
        while self.rtes.next(r) != NONE {
            (prev, r) = (r, self.rtes.next(r));
        }
        let e = self.rtes.get(r);
        // 属性只有它一条在用的,不会有第二条一样的
        if r & TWIN != 0 || e.src() == WIDE || self.attrs.lonely(e.attr) {
            return;
        }
        let twin = self.rtes.share(r);
        self.relink(t, net, prev, twin);
    }
    fn relink(&mut self, t: TableId, net: u32, prev: u32, r: u32) {
        if prev == NONE {
            self.tab_mut(t).nets.set_head(net, r);
        } else {
            self.rtes.get_mut(prev).next = r;
        }
    }

    /// `rte_recalculate()`。`new` 是还没挂上链的路由,`NONE` 表示删除。
    ///
    /// 共用的链尾平时不拆:多数更新碰不到它。要接在它后面、把它挪到最前、改它的轮次记号时才当场
    /// 换成独有的([`own_tail`](Self::own_tail))。
    ///
    /// 换了一条或少了一条的,拆开了也不马上合:改过的前缀多半接着还要改,反复拆合是白做。攒多了,
    /// 闲下来再补([`rest`](Self::rest))。
    fn recalc(&mut self, ch: ChannelId, t: TableId, net: u32, new: u32, src: RouteSrc) {
        // 整组预处理要逐条写标志
        self.split = self.grouped && self.unshare(t, net);
        self.at_tail = false;
        match self.recalc_open(ch, t, net, new, src) {
            Done::Added if self.split || self.at_tail => self.reshare(t, net),
            Done::Same if self.split => self.reshare(t, net),
            Done::Moved if self.split => self.loose = self.loose.saturating_add(1),
            _ => {}
        }
    }
    /// 链尾是共用的就换成独有的,返回新编号。
    fn own_tail(&mut self, t: TableId, net: u32, r: u32) -> u32 {
        if r == NONE || r & TWIN == 0 {
            return r;
        }
        self.split = true;
        let (mut prev, mut x) = (NONE, self.tab(t).nets.head(net));
        while x != r {
            prev = x;
            x = self.rtes.next(x);
        }
        let own = self.rtes.unshare(r);
        self.relink(t, net, prev, own);
        own
    }
    /// 同上。前缀已经 [`unshare`](Self::unshare) 过的话,调用者手里的编号一直有效。
    fn recalc_open(
        &mut self,
        ch: ChannelId,
        t: TableId,
        net: u32,
        new: u32,
        src: RouteSrc,
    ) -> Done {
        let Some(Some(c)) = self.chans.get(ch.index()) else {
            return Done::Same;
        };
        let l = c.l.clone();
        let (sh, cfg) = (&l.sh, &l.cfg);
        // 开了 `import table` 时,接收上限在那边数
        let (count_imp, count_rx) = (c.count_imp, c.count_rx && c.raw.is_none());
        let st = &sh.stats[self.id];
        let mut old_best = self.tab(t).nets.head(net);
        let mut new = new;

        let (mut pos, mut old) = (NONE, NONE);
        if let Some((prev, o)) = self.find_src(t, net, src) {
            if self.src(o).sender_proto != sh.proto {
                // 同一来源经两条 pipe 到了同一张表
                if new != NONE {
                    self.rib.hooks.warn(&format!(
                        "Pipe collision detected when sending {} to table {}",
                        self.tab(t).nets.net(net),
                        self.tab(t).cfg.name
                    ));
                    self.free_rte(new);
                }
                return Done::Same;
            }
            if new != NONE {
                let (a, b) = (*self.rtes.get(o), *self.rtes.get(new));
                if self.attrs.equal(a.attr, b.attr)
                    && self.src_id(o, &a) == self.src_id(new, &b)
                    && a.filtered() == b.filtered()
                {
                    // 没变:只记下"这一轮又出现过"
                    if a.epoch() != b.epoch() {
                        let o = self.own_tail(t, net, o);
                        self.rtes.get_mut(o).set_epoch(b.epoch());
                    }
                    if !b.filtered() {
                        inc(&st.imp_updates_ignored);
                        self.trace(cfg, new, net, t, "ignored");
                    }
                    self.free_rte(new);
                    return Done::Same;
                }
            }
            self.unlink_after(t, net, prev, o);
            (pos, old) = (prev, o);
            self.split |= o & TWIN != 0;
        } else {
            // BIRD 的 `pos` 停在链尾
            let mut r = old_best;
            while r != NONE {
                pos = r;
                r = self.rtes.next(r);
            }
        }
        if old == NONE && new == NONE {
            inc(&st.imp_withdraws_ignored);
            return Done::Same;
        }

        let old_ok = self.valid(old);
        let mut new_ok = self.valid(new);
        let warn = |dir, l| self.rib.hooks.limit_hit(sh.id, dir, l);

        if count_rx {
            if old == NONE {
                let n = sh.receive.count.fetch_add(1, Relaxed);
                // 原来缺着的已经数过了,不算新的
                if let Some(l) = cfg.limits.receive.filter(|_| !self.again) {
                    if sh.receive.check(l, n, || warn(LimitDir::Receive, l)) {
                        sh.receive.count.fetch_sub(1, Relaxed);
                        inc(&st.imp_updates_ignored);
                        if cfg.trace_filters {
                            self.trace_always(cfg, new, net, t, "ignored [limit]");
                        }
                        self.free_rte(new);
                        return Done::Same;
                    }
                }
            } else if new == NONE {
                sh.receive.count.fetch_sub(1, Relaxed);
            }
        }
        let mut limited = false;
        if count_imp {
            if !old_ok && new_ok {
                let n = sh.import.count.fetch_add(1, Relaxed);
                if let Some(l) = cfg.limits.import {
                    if sh.import.check(l, n, || warn(LimitDir::Import, l)) {
                        sh.import.count.fetch_sub(1, Relaxed);
                        inc(&st.imp_updates_ignored);
                        if cfg.trace_filters {
                            self.trace_always(cfg, new, net, t, "ignored [limit]");
                        }
                        // 当作被过滤的处理
                        if cfg.keep_filtered {
                            self.rtes.get_mut(new).set_filtered();
                        } else {
                            if count_rx {
                                sh.receive.count.fetch_sub(1, Relaxed);
                            }
                            self.free_rte(new);
                            new = NONE;
                        }
                        if old == NONE && new == NONE {
                            return Done::Same;
                        }
                        new_ok = false;
                        limited = true;
                    }
                }
            } else if old_ok && !new_ok {
                sh.import.count.fetch_sub(1, Relaxed);
            }
        }
        if !limited {
            if new_ok {
                inc(&st.imp_updates_accepted);
            } else if old_ok {
                inc(&st.imp_withdraws_accepted);
            } else {
                inc(&st.imp_withdraws_ignored);
            }
        }
        if new != NONE {
            inc(if new_ok {
                &st.imp_routes
            } else {
                &st.filt_routes
            });
        }
        if old != NONE {
            dec(if old_ok {
                &st.imp_routes
            } else {
                &st.filt_routes
            });
        }
        let host = |s: &Self, r: u32| match r {
            NONE => NONE,
            r => s.attrs.host(s.rtes.get(r).attr),
        };
        let (nh, oh) = (host(self, new), host(self, old));
        if nh != NONE {
            let size = self.tab(t).nets.len();
            self.hosts[nh as usize].link(t, net, nh == oh, size);
        }
        let tidy = oh != NONE && self.hosts[oh as usize].unlink(t);

        // 接在谁后面。编号可能要换,`old_best` 跟着换
        let attach = |s: &mut Self, prev: u32, old_best: &mut u32| {
            if new == NONE {
                return;
            }
            let p = s.own_tail(t, net, prev);
            if *old_best == prev {
                *old_best = p;
            }
            s.link_after(t, net, p, new);
            s.warmed(Home::Table(t), net, new);
            s.at_tail = s.rtes.next(new) == NONE;
        };
        if self.tab(t).cfg.sorted {
            if new != NONE {
                // 前面的都不比它差:从原来的位置往后找
                let (mut prev, mut r) = if old != NONE && pos != NONE && !self.better(new, pos) {
                    (pos, self.rtes.next(pos))
                } else {
                    (NONE, self.tab(t).nets.head(net))
                };
                while r != NONE && !self.better(new, r) {
                    prev = r;
                    r = self.rtes.next(r);
                }
                attach(self, prev, &mut old_best);
            }
        } else if self.pre_recalculate(t, net, new, old, old_best, false)
            || self.unsettled(t, net, new, old)
        {
            attach(self, pos, &mut old_best);
            self.elect(t, net);
        } else if new != NONE && self.better(new, old_best) {
            attach(self, NONE, &mut old_best);
        } else if old == old_best {
            attach(self, pos, &mut old_best);
            self.elect(t, net);
        } else {
            attach(self, pos, &mut old_best);
        }

        let best = self.tab(t).nets.head(net);
        if cfg.trace_routes {
            if new_ok {
                let m = if new == best { "added [best]" } else { "added" };
                self.trace_always(cfg, new, net, t, m);
            } else if old_ok {
                let m = if old != old_best {
                    "removed"
                } else if self.valid(best) {
                    "removed [replaced]"
                } else {
                    "removed [sole]"
                };
                self.trace_always(cfg, old, net, t, m);
            }
        }
        self.announce(t, net, Some((new, old)), Some((best, old_best)), false);
        if self.tab(t).default == net {
            self.note_default(t, net);
        }
        if old != NONE {
            self.free_rte(old);
        }
        // 要等新路由挂上链、旧的摘掉之后:整理时看的是链
        if tidy {
            self.tidy_users(oh, t);
        }
        match old {
            NONE => Done::Added,
            _ => Done::Moved,
        }
    }

    fn trace(&self, cfg: &ChannelConfig, r: u32, net: u32, t: TableId, m: &str) {
        if cfg.trace_routes {
            self.trace_always(cfg, r, net, t, m);
        }
    }
    fn trace_always(&self, cfg: &ChannelConfig, r: u32, net: u32, t: TableId, m: &str) {
        let n = self.tab(t).nets.net(net);
        self.rib.hooks.trace(&Trace {
            channel: cfg.id,
            export: false,
            text: m,
            net: &n,
            src: self.src(r).src,
            dest: self.dest_str(r),
        });
    }

    // ---- 通知 ----

    /// `rte_announce()`。
    ///
    /// `one` 是变了的那一条(新, 旧),`best` 是最优的(新, 旧)。`changed` 为真表示编号没变
    /// 但内容变了(下一跳重算)。
    fn announce(
        &mut self,
        t: TableId,
        net: u32,
        one: Option<(u32, u32)>,
        best: Option<(u32, u32)>,
        changed: bool,
    ) {
        let ok = |r: u32| if self.valid(r) { r } else { NONE };
        let (new, old) = one.map_or((NONE, NONE), |(a, b)| (ok(a), ok(b)));
        let (nb, ob) = best.map_or((NONE, NONE), |(a, b)| (ok(a), ok(b)));
        if new == NONE && old == NONE && nb == NONE && ob == NONE {
            return;
        }
        let one_moved = new != old || (one.is_some() && changed);
        let best_moved = nb != ob || (best.is_some() && changed);
        if nb != ob {
            if nb != NONE {
                self.stat(self.src(nb).sender, |s| inc(&s.pref_routes));
            }
            if ob != NONE {
                self.stat(self.src(ob).sender, |s| dec(&s.pref_routes));
            }
        }
        if best_moved && !self.tab(t).watched.is_empty() {
            self.report_cover(t, net);
        }
        let gone = new == NONE && old != NONE;
        let first = self.in_nhu || nb == NONE && !self.valid(self.tab(t).nets.head(net));
        let every = self.tab(t).every > 0;
        let near = every && (self.mergable(nb, new) || self.mergable(ob, old));
        // 来历借着来源表,记待发要改订阅和前缀表:分开借,一遍走完
        let me = self.id;
        let (tables, subs, ready) = (&mut self.tables, &mut self.subs, &mut self.ready);
        let from = |r: u32| {
            let id = src_id(&self.wide, r, self.rtes.get(r));
            self.srcs.ents.get(id)
        };
        let origin = (nb != NONE && best_moved).then(|| {
            let s = from(nb);
            Origin {
                src: s.src.proto,
                peer: s.peer.as_ref(),
                attr: self.rtes.get(nb).attr,
            }
        });
        let attrs = &self.attrs;
        let tab = tables[t.index()].as_mut();
        if let Some(tab) = tab.filter(|_| best_moved || every) {
            for &id in &tab.subs {
                let Some(Some(s)) = subs.get_mut(id as usize) else {
                    continue;
                };
                let hit = match s.mode {
                    ExportMode::Optimal => {
                        let blocked = |g: &Gate| origin.map(|o| g.blocks(o, attrs));
                        best_moved && !s.skip(me, net, blocked, false)
                    }
                    ExportMode::Any => {
                        if gone {
                            s.gone += 1;
                            // 来了又走的不留
                            if let Some(v) = s.news.get_mut(&net) {
                                let was = from(old).src;
                                v.srcs.retain(|x| *x != was);
                                if v.srcs.is_empty() && !v.all {
                                    s.news.remove(&net);
                                }
                            }
                        } else if one_moved && new != NONE {
                            s.news.entry(net).or_default().add(from(new).src);
                        }
                        one_moved || best_moved
                    }
                    ExportMode::Accepted => one_moved || best_moved,
                    ExportMode::Merged(_) => {
                        best_moved || (one.is_none() && best.is_some()) || near
                    }
                };
                if hit && s.mark(me, ready, id, net, first) {
                    tab.nets.add_ref(net);
                }
            }
        }
        if one_moved {
            for i in 0..self.tab(t).pipes.len() {
                let (from, to) = self.tab(t).pipes[i];
                self.pipe_notify(from, to, t, net, new, old);
            }
        }
    }

    /// 覆盖着被跟踪地址的前缀变了,报给解析线程。
    fn report_cover(&self, t: TableId, net: u32) {
        let n = self.tab(t).nets.net(net);
        let w = &self.tab(t).watched;
        let first: IpAddr = match n {
            Net::Ip4(p) => p.addr().into(),
            Net::Ip6(p) => p.addr().into(),
            _ => return,
        };
        let i = w.partition_point(|x| *x < first);
        if w.get(i).is_some_and(|x| n.covers(&Net::host(*x))) {
            self.rib.aux.push_urgent(Tagged {
                m: AuxMsg::Changed {
                    table: t,
                    net: n,
                    cover: self.cover(t, net),
                },
                waves: self.cause.clone(),
            });
        }
    }

    /// `rt_update_hostentry()` 需要的部分。
    fn cover(&self, t: TableId, net: u32) -> Option<Cover> {
        let head = self.tab(t).nets.head(net);
        if !self.valid(head) {
            return None;
        }
        let a = self.open(head)?;
        let v = self.view(head, &a);
        let mut recursive = false;
        let mut r = head;
        while r != NONE {
            recursive |= self.attrs.host(self.rtes.get(r).attr) != NONE
                && self
                    .open(r)
                    .is_some_and(|x| x.preference >= v.attrs.preference);
            r = self.rtes.next(r);
        }
        let igp_metric = match v.attrs.get_u32(AttrCode::IGP_METRIC) {
            Some(m) => m,
            None if v.attrs.source == RtsSource::Device => 0,
            None => self
                .ops
                .get(self.src(head).class)
                .map_or(IGP_METRIC_UNKNOWN, |f| f.igp_metric(&v)),
        };
        Some(Cover {
            dest: v.dest.clone(),
            igp_metric,
            recursive,
        })
    }

    /// 记下默认路由现在有哪些来源,丢弃路由前判断"另有去路"用。
    fn note_default(&self, t: TableId, net: u32) {
        let mut v: Vec<ChannelId> = Vec::new();
        let mut r = self.tab(t).nets.head(net);
        while r != NONE {
            if self.valid(r) && self.reachable(r) {
                v.push(self.src(r).sender);
            }
            r = self.rtes.next(r);
        }
        self.rib.set_default_senders(t, v);
    }

    // ---- pipe ----

    /// `rt_notify_basic()` 接 `pipe_rt_notify()`:一条路由的变化直接转进对端表。
    fn pipe_notify(
        &mut self,
        from: ChannelId,
        to: ChannelId,
        t: TableId,
        net: u32,
        new: u32,
        old: u32,
    ) {
        let (Some(Some(fc)), Some(dst)) = (self.chans.get(from.index()), self.table_of(to)) else {
            return;
        };
        let l = fc.l.clone();
        let (fsh, fcfg) = (&l.sh, &l.cfg);
        let st = &fsh.stats[self.id];
        inc(if new != NONE {
            &st.exp_updates_received
        } else {
            &st.exp_withdraws_received
        });
        let n = self.tab(t).nets.net(net);
        let mut pass = None;
        if new != NONE {
            if self.src(new).sender_proto == fsh.proto {
                // 从这条 pipe 来的,不送回去
                inc(&st.exp_updates_rejected);
                if fcfg.trace_filters {
                    self.trace_pipe(from, "rejected by protocol", &n, new);
                }
            } else {
                pass = self.pipe_filter(fcfg, new, n);
                if pass.is_none() {
                    inc(&st.exp_updates_filtered);
                    if fcfg.trace_filters {
                        self.trace_pipe(from, "filtered out", &n, new);
                    }
                }
            }
        }
        // 之前送过去没有:看对端表里有没有这条 pipe 送的同一来源
        let key = if new != NONE { new } else { old };
        let src = self.src(key).bare();
        let there = self.tab(dst).nets.find(&n);
        let sent = |s: &Self, src: RouteSrc| {
            there
                .and_then(|d| s.find_src(dst, d, src))
                .is_some_and(|(_, r)| s.src(r).sender == to)
        };
        let had = sent(self, src.src);
        if pass.is_none() && !had {
            return;
        }
        if self.tab(dst).busy {
            self.rib.hooks.warn(&format!(
                "Pipe loop detected when sending {n} to table {}",
                self.tab(dst).cfg.name
            ));
            if let Some((a, _)) = pass {
                self.free_attr(a);
            }
            return;
        }
        inc(if pass.is_some() {
            &st.exp_updates_accepted
        } else {
            &st.exp_withdraws_accepted
        });
        self.tab_mut(t).busy = true;
        match pass {
            Some((attr, filtered)) => {
                self.stat(to, |s| inc(&s.imp_updates_received));
                let d = there.or_else(|| self.tab_mut(dst).nets.get_or_insert(&n));
                if let Some(d) = d {
                    if n.plen() == 0 && matches!(n, Net::Ip4(_) | Net::Ip6(_)) {
                        self.tab_mut(dst).default = d;
                    }
                    let e = SrcEnt {
                        sender: to,
                        sender_proto: fsh.proto,
                        ..src
                    };
                    let r = self.add_rte(to, attr, e, filtered);
                    self.recalc(to, dst, d, r, src.src);
                    self.reap(dst, d);
                } else {
                    self.free_attr(attr);
                }
            }
            None => {
                self.stat(to, |s| inc(&s.imp_withdraws_received));
                if let Some(d) = there {
                    self.recalc(to, dst, d, NONE, src.src);
                    self.reap(dst, d);
                }
            }
        }
        self.tab_mut(t).busy = false;
    }

    fn trace_pipe(&self, channel: ChannelId, text: &str, net: &Net, r: u32) {
        self.rib.hooks.trace(&Trace {
            channel,
            export: true,
            text,
            net,
            src: self.src(r).src,
            dest: self.dest_str(r),
        });
    }

    /// 过 pipe 的过滤器,给出对端表里用的属性(引用数已加)。
    /// 副本不再是递归路由:源表变化时会重新通知。
    fn pipe_filter(&mut self, cfg: &ChannelConfig, r: u32, net: Net) -> Option<(u32, bool)> {
        let attr = self.rtes.get(r).attr;
        let host = self.attrs.host(attr);
        if matches!(cfg.out_filter, FilterSpec::Reject) {
            return None;
        }
        let owner = cfg.id.0;
        if let (FilterSpec::Accept, NONE) = (&cfg.out_filter, host) {
            self.attrs.take(attr);
            return Some((attr, false));
        }
        let (full, _) = self.materialize(attr)?;
        let mut out = full.clone();
        if let FilterSpec::Filter(f) = &cfg.out_filter {
            let mut route = self.route(r, net, full.clone());
            let ctx = FilterCtx {
                proto: cfg.proto,
                router_id: cfg.router_id,
                silent: false,
                env: &self.env,
            };
            if f.run(&ctx, &mut route) != Verdict::Accept {
                return None;
            }
            out = route.attrs;
        }
        if host == NONE && Arc::ptr_eq(&out, &full) {
            self.attrs.take(attr);
            return Some((attr, false));
        }
        {
            let a = Arc::make_mut(&mut out);
            a.recursive = None;
            a.ext.normalize();
        }
        let h = self.rib.attr_hash(&out);
        let pick = pick(&self.ops, self.src(r).class);
        let (i, fresh) = self.attrs.intern(out, h, NONE, owner, pick)?;
        self.grouped |= self.attrs.brief(i).0.group;
        if fresh {
            self.owe(cfg.id, self.attrs.cost(i) as i64);
        }
        Some((i, false))
    }

    fn route(&self, r: u32, net: Net, attrs: Arc<RouteAttrs>) -> Route {
        let e = self.rtes.get(r);
        let s = self.src(r);
        Route {
            net,
            src: s.src,
            sender: s.sender,
            attrs,
            lastmod: e.changed(self.now),
            filtered: e.filtered(),
        }
    }

    /// 填好解析结果的完整属性。
    fn materialize(&mut self, attr: u32) -> Option<(Arc<RouteAttrs>, Option<NhGroup>)> {
        let host = self.attrs.host(attr);
        let st = self.hosts.get(host as usize).and_then(|h| h.state.as_ref());
        let Some(st) = st else {
            return Some((self.attrs.open_with(attr, None)?, None));
        };
        let full = self.attrs.open_with(attr, Some(st))?;
        // 同一组的下一跳必须完全相同;自带标签的各不相同,不能算一组
        let g = full.own_labels().is_empty().then_some(NhGroup {
            id: host,
            version: st.version,
        });
        Some((full, g))
    }

    // ---- 导出 ----

    fn sub_start(&mut self, q: Arc<SubQueue>, t: TableId, mode: ExportMode, gen: u32, feed: u32) {
        if !matches!(self.tables.get(t.index()), Some(Some(_))) {
            return;
        }
        let id = q.id;
        if let Some(Some(s)) = self.subs.get_mut(id as usize) {
            if s.gen == gen {
                // 重新下发:从头再走,变化照常
                s.feed = Some((feed, 0));
                Self::enqueue(&mut self.ready, s, id);
                return;
            }
            self.sub_stop(id);
        }
        *slot(&mut self.subs, id as usize) = Some(Box::new(Sub {
            q,
            gen,
            table: t,
            mode,
            pending: PagedBits::default(),
            pending_first: PagedBits::default(),
            changed: VecDeque::new(),
            peak: 0,
            popped: [0; 2],
            marks: VecDeque::new(),
            news: HashMap::default(),
            gone: 0,
            first: VecDeque::new(),
            feed: Some((feed, 0)),
            stalled: false,
            queued: true,
            ch: None,
            sent: PagedBits::default(),
            gate: None,
        }));
        self.ready.push_back(id);
        let tab = self.tab_mut(t);
        tab.subs.push(id);
        tab.every += (mode != ExportMode::Optimal) as u32;
    }

    fn sub_stop(&mut self, id: u32) {
        let Some(s) = self.subs.get_mut(id as usize).and_then(Option::take) else {
            return;
        };
        self.ready.retain(|x| *x != id);
        let t = s.table;
        if !matches!(self.tables.get(t.index()), Some(Some(_))) {
            return;
        }
        let tab = self.tab_mut(t);
        tab.subs.retain(|x| *x != id);
        tab.every -= (s.mode != ExportMode::Optimal) as u32;
        for n in s.pending.iter() {
            self.tab_mut(t).nets.drop_ref(n);
            self.reap(t, n);
        }
    }

    fn enqueue(ready: &mut VecDeque<u32>, s: &mut Sub, id: u32) {
        if !s.queued && !s.stalled {
            s.queued = true;
            ready.push_back(id);
        }
    }

    fn mark(&mut self, id: u32, t: TableId, net: u32, first: bool) {
        let Some(Some(s)) = self.subs.get_mut(id as usize) else {
            return;
        };
        if s.mark(self.id, &mut self.ready, id, net, first) {
            self.tab_mut(t).nets.add_ref(net);
        }
    }

    /// 通道的配置换了、或刚开始导出:重新看能不能就地挡下。
    fn set_gate(&mut self, sub: u32) {
        let Some(Some(s)) = self.subs.get_mut(sub as usize) else {
            return;
        };
        s.gate =
            s.ch.and_then(|c| self.chans.get(c.index())?.as_ref())
                // 要写跟踪的照常送过去,那边才有完整的路由可写
                .filter(|c| s.mode == ExportMode::Optimal && !c.l.cfg.trace_filters)
                .map(|c| Gate {
                    ch: c.l.sh.clone(),
                    policy: c.l.cfg.policy.clone(),
                    no_bgp: c.l.cfg.policy.origin_only()
                        && c.l.cfg.out_filter.rejects_source(RtsSource::Bgp),
                    memo: RefCell::default(),
                });
    }

    /// `r` 是有效的路由或 `NONE`。
    fn origin(&self, r: u32) -> Option<Origin<'_>> {
        if r == NONE {
            return None;
        }
        let s = self.src(r);
        debug_assert!(self
            .attrs
            .peer(self.rtes.get(r).attr, |p| p == s.peer.as_ref()));
        Some(Origin {
            src: s.src.proto,
            peer: s.peer.as_ref(),
            attr: self.rtes.get(r).attr,
        })
    }

    /// 现在的最优路由过不过得了关:没有这道关、没有最优的或它无效,为 `None`。
    fn blocked(&self, s: &Sub, net: u32) -> Option<Pass> {
        let g = s.gate.as_ref()?;
        let r = self.tab(s.table).nets.head(net);
        let o = self.origin(if self.valid(r) { r } else { NONE })?;
        Some(g.blocks(o, &self.attrs))
    }

    /// 给每个能收的订阅发一批。返回(还有没有立即能做的, 有没有因压力缓着的)。
    fn drain(&mut self, bulk: bool) -> (bool, bool) {
        let mut lazy = false;
        for _ in 0..self.ready.len() {
            let Some(id) = self.ready.pop_front() else {
                break;
            };
            let Some(mut s) = self.subs.get_mut(id as usize).and_then(Option::take) else {
                continue;
            };
            s.queued = false;
            if !s.q.credit(self.id) {
                s.stalled = true;
                self.subs[id as usize] = Some(s);
                continue;
            }
            let more = self.fill(&mut s, bulk);
            if more {
                s.queued = true;
                self.ready.push_back(id);
            } else if s.feed.is_some() {
                // 只剩完整下发,而且现在不许做
                lazy = true;
                s.queued = true;
                self.ready.push_back(id);
            }
            self.subs[id as usize] = Some(s);
        }
        // `ready` 里只剩缓着的时,不算忙
        let busy = self.ready.iter().any(|id| {
            self.subs[*id as usize]
                .as_ref()
                .is_some_and(|s| bulk || !s.changed.is_empty() || !s.first.is_empty())
        });
        (busy, lazy)
    }

    /// 组一批发出去。返回还有没有(现在就能发的)。
    fn fill(&mut self, s: &mut Sub, bulk: bool) -> bool {
        // 只在这里取出,所以取之前就是最长的时候
        s.peak = s.peak.max(s.first.len() + s.changed.len());
        let max = self.rib.tuning.export_batch;
        let mut b = Batch {
            gen: s.gen,
            items: SmallVec::new(),
            attrs: SmallVec::new(),
            feed_end: None,
            mark: None,
            gone: std::mem::take(&mut s.gone),
        };
        // 有几条就一次要够,不逐次翻倍
        let due = match s.feed {
            Some(_) if bulk => max,
            _ => s.first.len() + s.changed.len(),
        };
        if due > 1 {
            b.items.reserve(due.min(max));
        }
        self.last_out = NONE;
        let mut turn = 0u32;
        // 完整下发也要留位子:变化源源不断时,不留就永远发不完
        let own = match s.feed {
            Some(_) if bulk => max - (max / 4).max(1),
            _ => max,
        };
        while b.items.len() < own.max(1) {
            // 要紧的优先,但每四个里留一个给别的,免得一直轮不到
            turn += 1;
            let other = turn.is_multiple_of(4) && !s.changed.is_empty() || s.first.is_empty();
            let line = if other { &mut s.changed } else { &mut s.first };
            let Some(n) = line.pop_front() else {
                break;
            };
            s.popped[other as usize] += 1;
            s.pending_first.clear(n);
            if s.pending.clear(n) {
                let blocked = self.blocked(s, n);
                if !s.skip(self.id, n, |_| blocked, false) {
                    let it =
                        self.snapshot(s, n, false, blocked.unwrap_or(Pass::Unknown), &mut b.attrs);
                    b.items.push(it);
                }
                self.tab_mut(s.table).nets.drop_ref(n);
                self.reap(s.table, n);
            }
        }
        // 前缀来回变时 `changed` 里会留下作废的编号,别让它一直长
        if s.changed.len() > 1024 && s.changed.len() > 2 * self.tab(s.table).nets.len() {
            let mut seen = PagedBits::default();
            let p = &s.pending;
            // 标记记的是"取到第几个",抽掉的要扣去
            let (base, mut at, mut kept) = (s.popped[1], 0u64, 0u64);
            let mut due = s.marks.iter_mut().peekable();
            s.changed.retain(|n| {
                while let Some(m) = due.next_if(|m| m.due[1] <= base + at) {
                    m.due[1] = base + kept;
                }
                at += 1;
                let keep = p.test(*n) && seen.set(*n);
                kept += keep as u64;
                keep
            });
            due.for_each(|m| m.due[1] = base + kept);
        }
        if let (Some((feed, mut at)), true) = (s.feed, bulk) {
            let step = if self.rib.pressure.level() == PressureLevel::Normal {
                usize::MAX
            } else {
                64
            };
            let mut look = self.rib.tuning.quantum.max(max) * 2;
            let top = self.tab(s.table).nets.top();
            while at < top && b.items.len() < max.min(step.max(1)) && look > 0 {
                look -= 1;
                let n = at;
                at += 1;
                let nets = &self.tab(s.table).nets;
                if nets.live(n) && self.valid(nets.head(n)) {
                    if s.pending.clear(n) {
                        self.tab_mut(s.table).nets.drop_ref(n);
                    }
                    let blocked = self.blocked(s, n);
                    if !s.skip(self.id, n, |_| blocked, true) {
                        let it = self.snapshot(
                            s,
                            n,
                            true,
                            blocked.unwrap_or(Pass::Unknown),
                            &mut b.attrs,
                        );
                        b.items.push(it);
                    }
                }
            }
            s.feed = Some((feed, at));
            if at >= self.tab(s.table).nets.top() {
                b.feed_end = Some(feed);
                s.feed = None;
            }
        }
        while let Some(m) = s.marks.front() {
            let fed = m.feed.is_none_or(|top| s.feed.is_none_or(|f| f.1 >= top));
            if !fed || s.popped[0] < m.due[0] || s.popped[1] < m.due[1] {
                break;
            }
            b.mark = Some(m.id);
            s.marks.pop_front();
        }
        let feed = s.feed.map_or(0, |f| self.tab(s.table).nets.top() - f.1) as usize;
        s.q.set_waiting(self.id, s.first.len() + s.changed.len() + feed);
        if !b.items.is_empty() || b.feed_end.is_some() || b.mark.is_some() || b.gone > 0 {
            s.q.sent(b.items.len());
            s.q.push(self.id, b);
        }
        !s.changed.is_empty() || !s.first.is_empty() || (bulk && s.feed.is_some())
    }

    fn snapshot(
        &mut self,
        s: &mut Sub,
        net: u32,
        feed: bool,
        blocked: Pass,
        attrs: &mut SentAttrs,
    ) -> NetState {
        let head = self.tab(s.table).nets.head(net);
        let mut routes: SmallVec<[RouteOut; 1]> = SmallVec::new();
        let news = match s.mode {
            ExportMode::Any => s.news.remove(&net).unwrap_or_default(),
            _ => News::default(),
        };
        let mut r = match blocked {
            Pass::Unknown => head,
            _ => NONE,
        };
        if s.mode == ExportMode::Optimal {
            // 只看表头,它无效就没有有效的;`fresh` 只有逐条导出的才看
            if self.valid(r) {
                routes.extend(self.route_out(r, attrs));
            }
            r = NONE;
        }
        // 不排序的表里,被过滤的可能夹在中间:跳过,不能停
        while r != NONE {
            let take = match s.mode {
                _ if !self.valid(r) => false,
                ExportMode::Merged(_) => r == head || self.mergable(head, r),
                _ => true,
            };
            if take {
                // 解不开的当作没有:原来宣告过的会随之撤销
                if let Some(mut o) = self.route_out(r, attrs) {
                    o.fresh = feed || news.has(&o.src);
                    routes.push(o);
                }
            }
            r = self.rtes.next(r);
        }
        if s.mode == ExportMode::Optimal {
            if routes.is_empty() {
                s.sent.clear(net);
            } else {
                s.sent.set(net);
            }
        }
        NetState {
            id: net,
            net: self.tab(s.table).nets.net(net),
            routes,
            feed,
            blocked,
        }
    }

    fn route_out(&mut self, r: u32, attrs: &mut SentAttrs) -> Option<RouteOut> {
        let attr = self.rtes.get(r).attr;
        // 组一批的途中路由和下一跳都不会变,编号相同就是同一份
        if self.last_out != attr || attrs.is_empty() {
            attrs.push(self.materialize(attr)?);
            self.last_out = attr;
        }
        let e = self.rtes.get(r);
        let s = self.src(r);
        Some(RouteOut {
            at: attrs.len() as u32 - 1,
            src: s.src,
            sender: s.sender,
            lastmod: e.changed(self.now),
            fresh: true,
        })
    }

    // ---- 下一跳重算 ----

    fn nhu_start(&mut self) {
        if self.nhu.is_some() || !self.nhu_again {
            return;
        }
        self.nhu_again = false;
        let mut n = Nhu {
            waves: std::mem::take(&mut self.nhu_waves),
            ..Nhu::default()
        };
        for (id, h) in self.hosts.iter_mut().enumerate() {
            if h.dirty {
                h.dirty = false;
                h.active = true;
                for u in &mut h.users {
                    // 编号比这大的是之后才有的,那时已经按新结果算
                    let top = match self.tables.get(u.table.index()) {
                        Some(Some(t)) if u.whole => t.nets.top() as usize,
                        _ => 0,
                    };
                    u.gather = u.whole;
                    u.pinned = u.nets.len();
                    n.todo.push(Walk {
                        whole: u.whole,
                        host: id as u32,
                        table: u.table,
                        at: 0,
                        end: if u.whole { top } else { u.pinned },
                    });
                }
            }
        }
        n.seen.resize_with(self.tables.len(), PagedBits::default);
        self.nhu = Some(n);
    }

    /// `rt_next_hop_update()` 的一步。BIRD 要走完整张表,这里只走索引里用着它的前缀。
    fn nhu_step(&mut self, quantum: usize) {
        let Some(mut n) = self.nhu.take() else {
            return;
        };
        self.cause = n.waves.clone();
        let mut look = quantum;
        while look > 0 {
            let Some(w) = n.todo.last_mut() else {
                self.nhu_finish();
                return;
            };
            if w.whole {
                if w.at >= w.end {
                    n.todo.pop();
                    continue;
                }
                let (net, h, t) = (w.at as u32, w.host, w.table);
                w.at += 1;
                look -= 1;
                if self.uses(t, net, h) {
                    let size = self.tab(t).nets.len();
                    let mut users = self.hosts[h as usize].users.iter_mut();
                    if let Some(u) = users.find(|u| u.table == t) {
                        u.collect(net, size);
                    }
                    if n.seen[t.index()].set(net) {
                        self.nhu_net(t, net);
                    }
                }
                continue;
            }
            // 途中没人用它了,列表就没了;又建起来的都是按新结果算的,走不走都行
            let net = self.hosts[w.host as usize]
                .users
                .iter()
                .find(|u| u.table == w.table)
                .and_then(|u| u.nets.get(w.at))
                .copied()
                .filter(|_| w.at < w.end);
            let Some(net) = net else {
                n.todo.pop();
                continue;
            };
            w.at += 1;
            look -= 1;
            let t = w.table;
            let live = matches!(self.tables.get(t.index()), Some(Some(x)) if x.nets.live(net));
            if live && n.seen[t.index()].set(net) {
                self.nhu_net(t, net);
            }
        }
        self.nhu = Some(n);
    }

    fn nhu_finish(&mut self) {
        let mut tidy: Vec<(u32, TableId)> = Vec::new();
        for (id, h) in self.hosts.iter_mut().enumerate().filter(|h| h.1.active) {
            h.active = false;
            if !h.dirty {
                h.prev = None;
            }
            for u in &mut h.users {
                u.pinned = 0;
                let size = match self.tables.get(u.table.index()) {
                    Some(Some(t)) => t.nets.len(),
                    _ => 0,
                };
                u.settle(size, true);
                if u.crowded() {
                    tidy.push((id as u32, u.table));
                }
            }
        }
        for (h, t) in tidy {
            self.tidy_users(h, t);
        }
        self.nhu_start();
    }

    /// 这个前缀有没有路由用着下一跳 `h`。
    fn uses(&self, t: TableId, net: u32, h: u32) -> bool {
        let Some(Some(x)) = self.tables.get(t.index()) else {
            return false;
        };
        if !x.nets.live(net) {
            return false;
        }
        let mut r = x.nets.head(net);
        while r != NONE {
            let e = self.rtes.get(r);
            if self.attrs.host(e.attr) == h {
                return true;
            }
            r = self.rtes.next(r);
        }
        false
    }

    /// 去掉索引里作废和重复的;正在走的那一段不动。
    fn tidy_users(&mut self, h: u32, t: TableId) {
        let users = &mut self.hosts[h as usize].users;
        let Some(i) = users.iter().position(|u| u.table == t) else {
            return;
        };
        if users[i].live == 0 {
            users.swap_remove(i);
            return;
        }
        let mut nets = std::mem::take(&mut users[i].nets);
        let mut pinned = users[i].pinned;
        let mut seen = PagedBits::default();
        nets.retain(|&n| {
            if pinned > 0 {
                pinned -= 1;
                return true;
            }
            if !self.tab(t).nets.live(n) || !seen.set(n) {
                return false;
            }
            let mut r = self.tab(t).nets.head(n);
            while r != NONE {
                let e = self.rtes.get(r);
                if self.attrs.host(e.attr) == h {
                    return true;
                }
                r = self.rtes.next(r);
            }
            false
        });
        nets.shrink_to(nets.len() + nets.len() / 4);
        self.hosts[h as usize].users[i].nets = nets;
    }

    /// `rt_next_hop_update_net()`。路由条目不换,变的是共用的解析结果。
    fn nhu_net(&mut self, t: TableId, net: u32) {
        self.unshare(t, net);
        self.nhu_open(t, net);
        self.reshare(t, net);
    }
    fn nhu_open(&mut self, t: TableId, net: u32) {
        let old_best = self.tab(t).nets.head(net);
        let mut hit: SmallVec<[u32; 8]> = SmallVec::new();
        let mut r = old_best;
        while r != NONE {
            let h = self.attrs.host(self.rtes.get(r).attr);
            if h != NONE && self.hosts[h as usize].active {
                hit.push(r);
            }
            r = self.rtes.next(r);
        }
        if hit.is_empty() {
            return;
        }
        self.recomputed += 1;
        self.in_nhu = true;
        // pipe 处理途中不会动这张表的这个前缀(`busy` 挡着),编号一直有效
        for &r in &hit {
            self.announce(t, net, Some((r, r)), None, true);
            self.pre_recalculate(t, net, r, r, NONE, true);
        }
        self.elect(t, net);
        let best = self.tab(t).nets.head(net);
        let moved = hit.contains(&best) || hit.contains(&old_best);
        self.announce(t, net, None, Some((best, old_best)), moved);
        self.in_nhu = false;
        if self.tab(t).default == net {
            self.note_default(t, net);
        }
    }

    // ---- 后台工作 ----

    fn job(&mut self, mut j: Job, quantum: usize) -> Option<Job> {
        let ch = j.ch;
        self.cause = j.waves();
        if let Some(t) = self.table_of(ch) {
            // pipe 的首次下发轮到时才定范围:排在前面的 pipe 刚送进来的也要走到,与 BIRD 一样
            if matches!(j.kind, JobKind::PipeFeed { .. }) && j.seen == 0 {
                let top = self.tab(t).nets.top();
                j.owed.iter_mut().for_each(|o| o.1 = top.into());
                (j.span, j.left) = (top, top);
            }
            let mut look = quantum;
            while j.left > 0 && look > 0 {
                if j.at >= j.span {
                    j.at = 0;
                }
                let n = match j.kind {
                    JobKind::ModifyStale | JobKind::PipeFeed { .. } => j.at,
                    _ => scatter(j.at, j.span),
                };
                j.at += 1;
                j.left -= 1;
                j.seen += 1;
                look -= 1;
                if !self.job_nets(ch, t, &j.kind).is_some_and(|x| x.live(n)) {
                    continue;
                }
                self.job_net(&j, t, n);
                // 它一条都没有了,不用再找
                if matches!(j.kind, JobKind::Purge { .. }) && self.routes_of(ch) == 0 {
                    j.left = 0;
                }
            }
            if j.left > 0 {
                let seen = j.seen;
                j.owed.retain(|o| o.1 > seen);
                return Some(j);
            }
            if !matches!(j.kind, JobKind::ModifyStale | JobKind::PipeFeed { .. }) {
                self.compact(t);
                if let Some(Some(c)) = self.chans.get_mut(ch.index()) {
                    if let Some(raw) = &mut c.raw {
                        raw.nets.compact();
                    }
                }
            }
        }
        if let JobKind::Purge { keep, .. } | JobKind::PurgeRaw { keep, .. } = &j.kind {
            // 两份都清完,才能放心让轮次继续往前
            let other = self.jobs.iter().any(|o| {
                o.ch == ch && matches!(o.kind, JobKind::Purge { .. } | JobKind::PurgeRaw { .. })
            });
            if let (Some(Some(c)), false) = (self.chans.get_mut(ch.index()), other) {
                c.begins = c.epoch.wrapping_sub(*keep) as u32;
            }
        }
        if let JobKind::PipeFeed { done, .. } = &j.kind {
            if done.done() {
                self.rib.hooks.pipe_fed(ch);
            }
        }
        if let JobKind::Purge { done, .. } | JobKind::PurgeRaw { done, .. } = j.kind {
            // 两份都清完才算清空:调用方接着就会关通道,那时再清剩下的会一口气占住分片
            let raw = self.jobs.iter_mut().find_map(|o| match &mut o.kind {
                JobKind::PurgeRaw { done, .. } if o.ch == ch => Some(done),
                _ => None,
            });
            match raw {
                Some(d) => d.extend(done),
                None => self.finish(ch, done),
            }
        }
        None
    }

    fn job_net(&mut self, j: &Job, t: TableId, n: u32) {
        match &j.kind {
            JobKind::Purge { keep, .. } => self.purge_net(j.ch, t, n, *keep),
            JobKind::PurgeRaw { keep, .. } => {
                let cur = self.chans[j.ch.index()].as_ref().map_or(0, |c| c.epoch);
                let max_age = cur.wrapping_sub(*keep);
                self.purge_raw_net(j.ch, n, |_, e| cur.wrapping_sub(e.epoch()) > max_age);
            }
            JobKind::ShedRaw => self.shed_raw_net(j.ch, t, n),
            JobKind::ModifyStale => self.stale_net(j.ch, t, n),
            JobKind::Shed => self.shed_net(j.ch, t, n),
            JobKind::PipeFeed { to, .. } => {
                let mut ids: SmallVec<[u32; 8]> = SmallVec::new();
                let mut r = self.tab(t).nets.head(n);
                while r != NONE {
                    if self.valid(r) {
                        ids.push(r);
                    }
                    r = self.rtes.next(r);
                }
                for r in ids {
                    self.pipe_notify(j.ch, *to, t, n, r, r);
                }
            }
        }
    }

    /// 清掉属性解不开的路由,一次走 `n` 个前缀。这只可能是我们自己的错,宁可少一条路由,
    /// 也不能用不完整的属性:团体丢了,本该拦住的可能放出去。
    fn sweep_step(&mut self, n: usize) {
        let (mut k, mut at) = self.sweep.unwrap_or((0, 0));
        let mut look = n;
        while look > 0 {
            let top = match self.tables.get(k) {
                None => break,
                Some(None) => 0,
                Some(Some(t)) => t.nets.top(),
            };
            if at >= top {
                (k, at) = (k + 1, 0);
                continue;
            }
            look -= 1;
            let (t, net) = (TableId(k as u32), at);
            at += 1;
            if !self.tab(t).nets.live(net) {
                continue;
            }
            let mut bad: SmallVec<[(ChannelId, RouteSrc); 2]> = SmallVec::new();
            let mut r = self.tab(t).nets.head(net);
            while r != NONE {
                let e = self.rtes.get(r);
                if self.attrs.is_lost(e.attr) {
                    let s = self.src(r);
                    bad.push((s.sender, s.src));
                }
                r = self.rtes.next(r);
            }
            for (ch, src) in bad {
                self.recalc(ch, t, net, NONE, src);
                self.swept += 1;
            }
            self.reap(t, net);
        }
        if k < self.tables.len() {
            self.sweep = Some((k, at));
            return;
        }
        // 主表清完了,`import table` 里的一次清掉:这条路正常永远走不到,不值得再分步
        for ch in self.live.clone() {
            let top = self.raw(ch).map_or(0, |r| r.nets.top());
            for i in 0..top {
                let bad: SmallVec<[RouteSrc; 2]> = {
                    let raw = self.raw(ch).filter(|x| x.nets.live(i));
                    let mut r = raw.map_or(NONE, |x| x.nets.head(i));
                    let mut v = SmallVec::new();
                    while r != NONE {
                        if self.attrs.is_lost(self.rtes.get(r).attr) {
                            v.push(self.src(r).src);
                        }
                        r = self.rtes.next(r);
                    }
                    v
                };
                if !bad.is_empty() {
                    self.swept += self.purge_raw_net(ch, i, |s, _| bad.contains(&s)) as u64;
                }
            }
        }
        self.sweep = None;
        self.attrs.forget_lost();
        let n = std::mem::take(&mut self.swept);
        self.rib.lost.fetch_add(n, Relaxed);
        self.rib.hooks.routes_lost(n);
    }

    /// 通道在本分片还有多少条路由。
    fn routes_of(&self, ch: ChannelId) -> u32 {
        self.chans
            .get(ch.index())
            .and_then(Option::as_deref)
            .map_or(0, |c| {
                let s = &c.l.sh.stats[self.id];
                s.imp_routes.load(Relaxed) + s.filt_routes.load(Relaxed)
            })
    }

    /// 大量删除之后把整块空着的内存还回去。
    fn compact(&mut self, t: TableId) {
        self.rtes.compact();
        if self.attrs.compact() && self.moving.is_none() {
            self.moving = self.attrs.start();
        }
        self.tab_mut(t).nets.compact();
    }

    fn finish(&mut self, ch: ChannelId, done: SmallVec<[Arc<Countdown>; 1]>) {
        for d in done {
            if d.done() {
                self.rib.hooks.flushed(ch);
            }
        }
    }

    /// 这个前缀下由 `ch` 送来、满足条件的路由。
    fn of_channel(
        &self,
        ch: ChannelId,
        t: TableId,
        net: u32,
        want: impl Fn(&Rte) -> bool,
    ) -> SmallVec<[u32; 4]> {
        let mut v = SmallVec::new();
        let mut r = self.tab(t).nets.head(net);
        while r != NONE {
            let e = self.rtes.get(r);
            if self.src(r).sender == ch && want(e) {
                v.push(r);
            }
            r = self.rtes.next(r);
        }
        v
    }

    fn purge_net(&mut self, ch: ChannelId, t: TableId, net: u32, keep: u8) {
        let Some(Some(c)) = self.chans.get(ch.index()) else {
            return;
        };
        let cur = c.epoch;
        // 按"距现在几轮"比:清理途中又开始新一轮也不会错
        let max_age = cur.wrapping_sub(keep);
        let old = |e: &Rte| cur.wrapping_sub(e.epoch()) > max_age;
        let gone = self.of_channel(ch, t, net, old);
        // 记来源,不记编号:删一条时链尾可能换编号
        let gone: SmallVec<[RouteSrc; 4]> = gone.iter().map(|&r| self.src(r).src).collect();
        if gone.is_empty() {
            return;
        }
        // 与逐条撤销一样,共用的链尾碰到了才拆,也不马上合:断开的对端多半很快又把整表送来
        for src in gone {
            self.recalc(ch, t, net, NONE, src);
        }
        self.reap(t, net);
    }

    fn stale_net(&mut self, ch: ChannelId, t: TableId, net: u32) {
        let Some(Some(c)) = self.chans.get(ch.index()) else {
            return;
        };
        let (cur, class) = (c.epoch, c.l.sh.class);
        let ops = self.ops.clone();
        let Some(f) = ops.get(class) else {
            return;
        };
        // 下面拿着编号,中途不能换
        self.unshare(t, net);
        let v = self.of_channel(ch, t, net, |e| e.epoch() != cur && !e.filtered());
        for r in v {
            let e = *self.rtes.get(r);
            let src = self.src(r).bare();
            let from = src.src;
            let Some(a) = self.attrs.open(e.attr) else {
                continue;
            };
            match f.modify_stale(&a) {
                StaleAction::Keep => {}
                StaleAction::Drop => {
                    self.recalc_open(ch, t, net, NONE, src.src);
                }
                StaleAction::Replace(mut a) => {
                    a.ext.normalize();
                    let h = self.attrs.host(e.attr);
                    let host = (h != NONE)
                        .then(|| self.hosts[h as usize].host.clone())
                        .flatten();
                    let hash = self.rib.attr_hash(&a);
                    let attrs = Arc::new(a);
                    let attr = self.keep(ch, class, Given { attrs, hash, host });
                    let new = match attr {
                        NONE => NONE,
                        a => self.add_rte(ch, a, src, false),
                    };
                    // 仍然是陈旧的
                    if new != NONE {
                        self.rtes.get_mut(new).set_epoch(e.epoch());
                    }
                    self.recalc_open(ch, t, net, new, from);
                }
            }
        }
        self.reshare(t, net);
        self.reap(t, net);
    }

    /// 丢掉 `ch` 收来的路由,前提是流量另有去路。
    fn shed_net(&mut self, ch: ChannelId, t: TableId, net: u32) {
        if self.of_channel(ch, t, net, |_| true).is_empty() {
            return;
        }
        // 下面拿着编号,中途不能换
        self.unshare(t, net);
        let v = self.of_channel(ch, t, net, |_| true);
        let mut other = self.rib.default_elsewhere(t, ch) && self.tab(t).default != net;
        let mut r = self.tab(t).nets.head(net);
        while r != NONE && !other {
            other = self.valid(r) && self.src(r).sender != ch && self.reachable(r);
            r = self.rtes.next(r);
        }
        for r in v {
            // 被过滤的本来就不转发流量
            if other || !self.valid(r) {
                let src = self.src(r).src;
                let n = self.tab(t).nets.net(net);
                let e = self.rtes.get(r).epoch();
                self.dropped(ch, n, src, e);
                self.recalc_open(ch, t, net, NONE, src);
                self.drop_raw(ch, &n, src);
                self.stat(ch, |s| inc(&s.shed_routes));
            }
        }
        self.reshare(t, net);
        self.reap(t, net);
    }

    // ---- 查询 ----

    fn scan(&mut self, s: Scan) {
        let mut out = ScanReply {
            shard: self.id,
            ..Default::default()
        };
        if self.nets_of(s.table, s.store).is_none() {
            s.reply(out);
            return;
        }
        match &s.pick {
            Pick::Exact(n) => {
                if let Some(i) = self.scan_nets(&s).find(n) {
                    self.scan_net(&s, i, &mut out);
                }
            }
            Pick::Longest(n) => {
                // 只看有有效路由的(`net_route()`),各分片各报一个,由调用方取最长的
                let ip = match n {
                    Net::Ip4(p) => IpAddr::from(p.addr()),
                    Net::Ip6(p) => p.addr().into(),
                    _ => {
                        s.reply(out);
                        return;
                    }
                };
                for c in covering(ip).filter(|c| c.plen() <= n.plen()) {
                    let hit = self.scan_nets(&s).find(&c);
                    if let Some(i) = hit.filter(|i| self.valid(self.scan_nets(&s).head(*i))) {
                        self.scan_net(&s, i, &mut out);
                        break;
                    }
                }
            }
            Pick::Within(range) => {
                let top = self.scan_nets(&s).top();
                let mut at = s.at;
                let mut look = 4096;
                while at < top && look > 0 && out.nets.len() < s.max {
                    let i = at;
                    at += 1;
                    look -= 1;
                    let nets = self.scan_nets(&s);
                    if !nets.live(i) || nets.head(i) == NONE {
                        continue;
                    }
                    if range.as_ref().is_some_and(|r| !r.covers(&nets.net(i))) {
                        continue;
                    }
                    self.scan_net(&s, i, &mut out);
                }
                out.next = (at < top).then_some(at);
            }
        }
        s.reply(out);
    }

    fn nets_of(&self, t: TableId, store: Store) -> Option<&NetTab> {
        match store {
            Store::Table => Some(&self.tables.get(t.index())?.as_ref()?.nets),
            Store::Import(c) => Some(&self.raw(c)?.nets),
            Store::Export(_) => None,
        }
    }
    fn scan_nets(&self, s: &Scan) -> &NetTab {
        match self.nets_of(s.table, s.store) {
            Some(n) => n,
            None => unreachable!("进来时查过"),
        }
    }

    fn scan_net(&mut self, s: &Scan, i: u32, out: &mut ScanReply) {
        let head = self.scan_nets(s).head(i);
        let net = self.scan_nets(s).net(i);
        let mut v = NetView {
            shard: self.id as u16,
            id: i,
            net,
            total: 0,
            routes: Vec::new(),
        };
        let mut r = head;
        while r != NONE {
            let e = *self.rtes.get(r);
            if e.filtered() == s.filtered {
                v.total += 1;
                let mine = s.proto.is_none_or(|p| self.src(r).src.proto == p);
                if mine {
                    out.shown += 1;
                    if !s.count_only {
                        let got = if s.base {
                            self.attrs.open(e.attr).map(|a| (a, None))
                        } else {
                            self.materialize(e.attr)
                        };
                        let Some((attrs, nh_group)) = got else {
                            r = self.rtes.next(r);
                            continue;
                        };
                        v.routes.push(Found {
                            route: self.route(r, net, attrs),
                            best: r == head,
                            pflags: e.pflags(),
                            mergable: r == head || self.mergable(head, r),
                            nh_group,
                        });
                    }
                }
                if s.primary {
                    break;
                }
            }
            r = self.rtes.next(r);
        }
        out.routes += v.total as u64;
        out.networks += (v.total > 0) as u64;
        if !v.routes.is_empty() {
            out.nets.push(v);
        }
    }

    // ---- 记账 ----

    fn account(&mut self) {
        let mut n = self.rtes.bytes() + self.attrs.bytes() + self.fresh.bytes();
        n += self.srcs.ents.bytes();
        for t in self.tables.iter().flatten() {
            n += t.nets.bytes();
        }
        for id in &self.live {
            let Some(Some(c)) = self.chans.get_mut(id.index()) else {
                continue;
            };
            n += c.raw.as_ref().map_or(0, |r| r.nets.bytes()) + c.missing.bytes();
            settle_owed(c);
            if c.bytes > c.reported {
                c.l.sh.mem.add(c.bytes - c.reported);
            } else if c.bytes < c.reported {
                c.l.sh.mem.sub(c.reported - c.bytes);
            }
            c.reported = c.bytes;
        }
        for s in self.subs.iter().flatten() {
            n += s.news.capacity() * (std::mem::size_of::<(u32, News)>() + 1);
        }
        self.mem.store(n);
        let due = || self.scattered() || self.subs.iter().flatten().any(|s| s.roomy());
        if self.tidy_at.is_none() && due() {
            self.tidy_at = Some(self.now.0 + TIDY);
            self.subs.iter_mut().flatten().for_each(|s| s.peak = 0);
        }
    }

    /// 拆开没合回去的多到值得走一遍了:至少占独有条目的八分之一。
    fn scattered(&self) -> bool {
        self.loose > ROOMY && self.loose > self.rtes.len().0 / 8
    }

    /// 走一段,把能合的链尾合上。走完返回假。
    fn regroup_step(&mut self) -> bool {
        let Some((mut k, mut at)) = self.regroup else {
            return false;
        };
        let mut look = REGROUP;
        while look > 0 {
            let top = match self.tables.get(k) {
                None => {
                    self.regroup = None;
                    return false;
                }
                Some(t) => t.as_ref().map_or(0, |t| t.nets.top()),
            };
            let end = top.min(at.saturating_add(look));
            for net in at..end {
                self.reshare(TableId(k as u32), net);
            }
            look -= end.saturating_sub(at);
            at = end.max(at);
            if at >= top {
                (k, at) = (k + 1, 0);
            }
        }
        self.regroup = Some((k, at));
        true
    }

    /// 一条路由的属性压过没有;没有就压,换上压过的编号。
    fn cool_rte(&mut self, r: u32) {
        let was = self.rtes.get(r).attr;
        if !is_warm(was) {
            return;
        }
        // 压不成的(表满了)照原样留着
        let Some((to, fresh)) = self.attrs.chill(was) else {
            return;
        };
        if let Some(f) = fresh {
            self.owe(ChannelId(f.owner), f.cost as i64);
        }
        let n = self.rtes.set_attr(r, to);
        self.attrs.take_many(to, n);
        self.attrs.release_many(was, n);
    }
    fn home(&self, home: Home) -> Option<&NetTab> {
        match home {
            Home::Table(t) => self.tables.get(t.index())?.as_ref().map(|t| &t.nets),
            Home::Raw(c) => self.raw(c).map(|r| &r.nets),
        }
    }
    fn cool_net(&mut self, home: Home, net: u32) {
        let nets = self.home(home).filter(|n| n.live(net));
        let mut r = nets.map_or(NONE, |n| n.head(net));
        while r != NONE {
            self.cool_rte(r);
            r = self.rtes.next(r);
        }
    }
    /// 压一小批到了时候的属性。返回隔多久再来;`None`:没有等着的。
    fn cool(&mut self, now: BTime) -> Option<Duration> {
        let mut look = COOL;
        while look > 0 {
            let Some((mut k, mut at)) = self.cooling else {
                match self.fresh.next(secs(now), self.rib.tuning.pack_after) {
                    Due::Net(home, net) => {
                        self.cool_net(home, net);
                        look -= 1;
                    }
                    Due::All => self.cooling = Some((0, 0)),
                    Due::Wait(s) => {
                        self.settle_attrs();
                        return Some(Duration::from_secs(s.into()));
                    }
                    Due::Nothing => {
                        self.settle_attrs();
                        return None;
                    }
                }
                continue;
            };
            let home = match k.checked_sub(self.tables.len()) {
                None => Home::Table(TableId(k as u32)),
                Some(i) => match self.live.get(i) {
                    Some(c) => Home::Raw(*c),
                    None => {
                        self.cooling = None;
                        self.unaccounted = ACCOUNT;
                        continue;
                    }
                },
            };
            let top = self.home(home).map_or(0, |n| n.top());
            let end = top.min(at.saturating_add(look));
            for net in at..end {
                self.cool_net(home, net);
            }
            look -= end.saturating_sub(at);
            at = end.max(at);
            if at >= top {
                (k, at) = (k + 1, 0);
            }
            self.cooling = Some((k, at));
        }
        self.settle_attrs();
        Some(Duration::from_micros(REGROUP_GAP))
    }

    /// 等着压的又多了一批,该让分片线程定个时了。
    pub fn nudge(&mut self) -> bool {
        self.fresh.piled()
    }
    /// 分片线程闲下来时调:收拾待发队列和链尾、压属性。返回隔多久再来;`None`:没有要做的。
    pub fn rest(&mut self, now: BTime) -> Option<Duration> {
        let gap = Duration::from_micros(REGROUP_GAP);
        match self.tidy(now) {
            Some(d) if d <= gap => Some(d),
            d => d.into_iter().chain(self.cool(now)).min(),
        }
    }

    /// 把灌表时撑大、之后用不着的待发队列缩回去;拆开了的链尾补合上。分片线程闲下来时调,返回隔多久再来看;
    /// `None`:没有要收拾的。
    ///
    /// 整整 [`TIDY`] 内最多只用到八分之一才缩,而且留一倍余量:要再撑大,得先真的用到那么多,
    /// 所以持续有变化时不会缩了又涨。
    fn tidy(&mut self, now: BTime) -> Option<Duration> {
        if self.regroup_step() {
            return Some(Duration::from_micros(REGROUP_GAP));
        }
        let at = self.tidy_at?;
        if now.0 < at {
            return Some(Duration::from_micros((at - now.0) as u64));
        }
        let mut left = false;
        for s in self.subs.iter_mut().flatten() {
            let used = s.peak.max(s.first.len() + s.changed.len());
            for q in [&mut s.first, &mut s.changed] {
                if q.capacity() > ROOMY && q.capacity() > 8 * used {
                    q.shrink_to(2 * used);
                }
            }
            s.peak = 0;
            left |= s.roomy();
        }
        self.tidy_at = left.then_some(now.0 + TIDY);
        if self.scattered() {
            self.loose = 0;
            self.regroup = Some((0, 0));
            return Some(Duration::from_micros(REGROUP_GAP));
        }
        left.then_some(Duration::from_micros(TIDY as u64))
    }
}

#[cfg(test)]
impl Shard {
    /// 不等时候,把属性全压了。
    pub(crate) fn cool_all(&mut self) {
        self.cooling = Some((0, 0));
        while self.cooling.is_some() {
            self.cool(self.now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rib::RibConfig;
    use smallvec::smallvec;

    /// 撑大的待发队列闲够了才缩;窗口里用得多的不缩,缩过之后用量不变也不再动。
    #[test]
    fn roomy_queues_shrink_only_after_a_quiet_window() {
        let mut s = bgp_shard(1);
        let q = Arc::new(SubQueue::new(0, 1, 8));
        s.sub_start(q, T, ExportMode::Optimal, 1, 0);
        idle(&mut s);
        let id = s.subs.iter().position(|x| x.is_some()).unwrap();
        macro_rules! sub {
            () => {
                s.subs[id].as_mut().unwrap()
            };
        }
        let now = |s: &Shard, secs: i64| BTime(s.now.0 + secs * 1_000_000);
        assert_eq!(s.rest(now(&s, 100)), None);
        sub!().changed.reserve(1 << 20);
        s.account();
        // 没到时候
        assert!(s.rest(now(&s, 9)).is_some_and(|d| d.as_secs() == 1));
        assert!(sub!().changed.capacity() >= 1 << 20);
        // 窗口里用到过四分之一:不缩,接着看
        sub!().peak = 1 << 18;
        assert!(s.rest(now(&s, 10)).is_some());
        assert!(sub!().changed.capacity() >= 1 << 20);
        // 整个窗口最多用了 3 万:缩,但留一倍
        sub!().peak = 30_000;
        s.rest(now(&s, 20));
        let c = sub!().changed.capacity();
        assert!((60_000..=130_000).contains(&c), "{c}");
        // 用量照旧,就不再动
        for k in 3..9 {
            sub!().peak = 30_000;
            s.rest(now(&s, k * 10));
            assert_eq!(sub!().changed.capacity(), c);
        }
        // 彻底闲了:缩到底,也不用再醒
        assert_eq!(s.rest(now(&s, 100)), None);
        assert!(sub!().changed.capacity() <= ROOMY);
        assert_eq!(s.rest(now(&s, 200)), None);
    }

    /// 不重不漏;而且不管删到哪一步,剩下的里面最靠前的一块都离开头不远。
    #[test]
    fn bulk_delete_order_is_scattered() {
        for blocks in [0, 1, 2, 3, 7, 64, 100, 997, 1000] {
            let span = blocks * 1024 + 5;
            let v: Vec<u32> = (0..span).map(|i| scatter(i, span)).collect();
            let mut s = v.clone();
            s.sort_unstable();
            assert!(s.into_iter().eq(0..span), "{blocks}");
            let mut gone = vec![false; blocks as usize];
            for (k, b) in v.iter().step_by(1024).take(blocks as usize).enumerate() {
                gone[(b >> 10) as usize] = true;
                let front = gone.iter().position(|g| !g).unwrap_or(0) as u32;
                let left = blocks - k as u32;
                assert!(front <= 4 * blocks / left + 2, "{blocks} {k} {front}");
            }
        }
    }

    #[test]
    fn rte_is_small() {
        assert_eq!(std::mem::size_of::<Rte>(), 16);
    }

    /// 压在一起的几项互不串位;时刻到毫秒,绕回之后仍按不晚于现在的那个还原。
    #[test]
    fn entry_fields_are_independent() {
        let year = 365 * 86_400_000_000i64;
        for (src, now, epoch) in [
            (0, 0, 0),
            (WIDE, 1_234_567_891, 255),
            (77, 3 * year + 5_432_100, 128),
            (1, (1i64 << TIME) * 1000 - 1000, 1),
        ] {
            for filtered in [false, true] {
                let at = BTime(now);
                let mut e = Rte::new(9, src, at, epoch, filtered);
                let ms = BTime((now / 1000 - (now / 1000 == OLD as i64) as i64) * 1000);
                for later in [1000, year, 2 * year] {
                    assert_eq!(e.changed(BTime(now + later)), ms, "{now} {later}");
                }
                e.set_pflags(1);
                assert_eq!((e.src(), e.epoch(), e.filtered()), (src, epoch, filtered));
                e.set_epoch(!epoch);
                e.set_filtered();
                assert_eq!((e.src(), e.epoch(), e.pflags()), (src, !epoch, 1));
                e.set_pflags(0);
                assert_eq!((e.pflags(), e.filtered(), e.attr), (0, true, 9));
                assert_eq!(e.changed(BTime(now + 1000)), ms);
                // 一年之内不动,之后钉住:怎么看都是"至少这么久"
                e.pin(BTime(now + year));
                assert_eq!(e.changed(BTime(now + year)), ms);
                let late = BTime(now + year * 3 / 2);
                e.pin(late);
                for k in 0..5 {
                    let t = BTime(late.0 + k * year);
                    assert_eq!((t.0 - e.changed(t).0) / 1000, AGED, "{k}");
                }
                assert_eq!((e.src(), e.filtered(), e.attr), (src, true, 9));
            }
        }
    }

    struct Quiet;
    impl RibHooks for Quiet {
        fn warn(&self, _: &str) {}
        fn limit_hit(&self, _: ChannelId, _: LimitDir, _: Limit) {}
        fn flushed(&self, _: ChannelId) {}
        fn roa_changed(&self, _: TableId) {}
    }

    const CH: ChannelId = ChannelId(0);
    const T: TableId = TableId(0);

    /// 不起线程,一步一步驱动一个分片。
    fn single(quantum: usize) -> Shard {
        let mut cfg = RibConfig::new(Arc::new(Quiet));
        cfg.shards = 1;
        cfg.tuning.quantum = quantum;
        let rib = Inner::build(cfg);
        let mut s = Shard::new(0, rib.clone());
        s.message(Msg::AddTable(
            T,
            Arc::new(TableConfig::new("t", NetType::Ip4)),
        ));
        s.message(Msg::AddChannel(Arc::new(ChannelShared::new(
            ChannelConfig::new(CH, ProtoId(0), "ipv4", T),
            ProtoClass::Static,
            0,
            1,
            Arc::default(),
        ))));
        s
    }
    /// 有属性就是宣告第一份,没有就是撤销。
    fn route_or_not(attrs: &[Given]) -> ItemKind {
        match attrs {
            [] => ItemKind::Withdraw,
            _ => ItemKind::Route {
                at: 0,
                filtered: false,
            },
        }
    }
    fn put(s: &mut Shard, k: u32) {
        put_from(s, k, 1, 100);
    }
    /// 来源 `src` 宣告一条,`p` 是优先级;不同的 `p` 就是不同的属性。
    fn put_from(s: &mut Shard, k: u32, src: u32, p: u16) {
        let a = Arc::new(RouteAttrs::new(RtsSource::Static, Dest::Blackhole, p));
        let at = ItemKind::Route {
            at: 0,
            filtered: false,
        };
        let given = Given {
            attrs: a,
            hash: p as u32,
            host: None,
        };
        send_from(s, k, src, at, smallvec![given]);
    }
    fn del_from(s: &mut Shard, k: u32, src: u32) {
        send_from(s, k, src, ItemKind::Withdraw, smallvec![]);
    }
    fn send_from(s: &mut Shard, k: u32, src: u32, kind: ItemKind, attrs: Gifts) {
        let items = smallvec![Item {
            net: nth(k),
            hash: s.rib.seeds.net(&nth(k)),
            src: RouteSrc {
                proto: ProtoId(0),
                private: src - 1,
                global: src,
            },
            class: ProtoClass::Static,
            kind,
            rejected: false,
            raw: RawPart::None,
        }];
        s.message(Msg::Updates {
            ch: CH,
            items,
            attrs,
            at: BTime::now(),
        });
    }

    fn via(s: &mut Shard, k: u32, h: Option<&Arc<Host>>) {
        let mut a = RouteAttrs::new(RtsSource::Static, Dest::None, 100);
        a.recursive = h.map(|h| h.key.clone());
        let hash = s.rib.attr_hash(&a);
        let attrs: Gifts = h
            .map(|h| Given {
                attrs: Arc::new(a),
                hash,
                host: Some(h.clone()),
            })
            .into_iter()
            .collect();
        let kind = route_or_not(&attrs);
        let items = smallvec![Item {
            net: nth(k),
            hash: s.rib.seeds.net(&nth(k)),
            src: RouteSrc {
                proto: ProtoId(0),
                private: 0,
                global: 1,
            },
            class: ProtoClass::Static,
            kind,
            rejected: false,
            raw: RawPart::None,
        }];
        let at = BTime::now();
        s.message(Msg::Updates {
            ch: CH,
            items,
            attrs,
            at,
        });
    }

    /// 属性还原不出来的路由:立刻不再参选、不再导出(对端收到撤销),随后清掉并计数;
    /// 重发一次就补回来。绝不能带着残缺的属性放出去。
    #[test]
    fn unreadable_routes_are_withdrawn_and_recover() {
        let mut s = single(16);
        let put = |s: &mut Shard, k: u32, pref: u16, from: u32| {
            let mut a = RouteAttrs::new(RtsSource::Static, Dest::Blackhole, pref);
            let mut b = ExtBuilder::new();
            b.push(AttrCode::BGP_ORIGIN, AttrFlags(0x40), AttrRef::U32(0));
            b.push(AttrCode::BGP_MED, AttrFlags(0x80), AttrRef::U32(7));
            b.push(
                AttrCode::BGP_COMMUNITY,
                AttrFlags(0xc0),
                AttrRef::Clist(&[1, 2, 3, 4, 666]),
            );
            a.ext = b.finish();
            let attrs = smallvec![Given {
                hash: s.rib.attr_hash(&a),
                attrs: Arc::new(a),
                host: None,
            }];
            let items = smallvec![Item {
                net: nth(k),
                hash: s.rib.seeds.net(&nth(k)),
                src: RouteSrc {
                    proto: ProtoId(0),
                    private: from,
                    global: from,
                },
                class: ProtoClass::Static,
                kind: route_or_not(&attrs),
                rejected: false,
                raw: RawPart::None,
            }];
            let at = BTime::now();
            s.message(Msg::Updates {
                ch: CH,
                items,
                attrs,
                at,
            });
        };
        let q = Arc::new(SubQueue::new(1, 1, 64));
        s.message(Msg::SubStart {
            q: q.clone(),
            table: T,
            mode: ExportMode::Optimal,
            gen: 1,
            feed: 1,
            ch: None,
        });
        // 40 个前缀各两条:好的优先级 50,坏的 100(原来是最优)
        for k in 0..40 {
            put(&mut s, k, 50, 1);
            put(&mut s, k, 100, 2);
        }
        put(&mut s, 99, 100, 2); // 只有坏的那条
        let run = |s: &mut Shard| {
            let mut last = std::collections::HashMap::new();
            loop {
                let idle = s.step(&mut Taken::default()) == Next::Idle;
                while let Some((_, b, ..)) = q.pop() {
                    for n in b.items {
                        let p = n.routes.first().map(|r| {
                            let a = &b.attrs[r.at as usize].0;
                            assert_eq!(a.ext.items().count(), 3, "属性不全");
                            a.preference
                        });
                        last.insert(n.net, p);
                    }
                }
                if idle {
                    return last;
                }
            }
        };
        let got = run(&mut s);
        assert!(got.len() == 41 && got.values().all(|p| *p == Some(100)));
        let net = |k: u32| Net::Ip4(Prefix4::masked((0x0a00_0000 | k << 8).into(), 24).unwrap());
        let bad = s
            .rtes
            .get(s.tab(T).nets.head(s.tab(T).nets.find(&net(0)).unwrap()));
        assert!(is_warm(bad.attr));
        s.cool_all();
        let bad = s
            .rtes
            .get(s.tab(T).nets.head(s.tab(T).nets.find(&net(0)).unwrap()));
        let bad = bad.attr;
        s.attrs.corrupt(bad);
        // 要解开时才发现(只比选路用的数用不着解);其余前缀由清理走到
        s.message(Msg::Resend {
            sub: 1,
            net: net(0),
        });
        let got = run(&mut s);
        for k in 0..40 {
            assert_eq!(got.get(&net(k)), Some(&Some(50)), "{k}");
        }
        assert_eq!(got.get(&net(99)), Some(&None), "没有别的路,要撤销");
        assert_eq!(s.rib.lost.load(Relaxed), 41);
        assert!(!s.attrs.has_lost());
        for k in (0..40).chain([99]) {
            put(&mut s, k, 100, 2);
        }
        let got = run(&mut s);
        assert!(got.len() == 41 && got.values().all(|p| *p == Some(100)));
        // 全部撤掉,一条不剩
        s.message(Msg::Flush(CH, Arc::new(Countdown::new(1))));
        run(&mut s);
        assert_eq!((s.rtes.len(), s.attrs.len()), ((0, 0), (0, 0, 0)));
    }

    /// 下一跳变了,只重算用着它的前缀;反复换来换去,索引不漏也不无限长。
    #[test]
    fn next_hop_index_touches_only_users() {
        let mut s = single(16);
        let hosts: Vec<Arc<Host>> = (0..3u8)
            .map(|k| {
                let key = Arc::new(Recursive {
                    table: TableId(9),
                    via: std::net::Ipv4Addr::new(203, 0, 113, k).into(),
                    ll: None,
                    labels: Default::default(),
                });
                let h = s.rib.hosts.get(&key, &s.rib.aux, Waves::default());
                h.set_for_test(1);
                h
            })
            .collect();
        let bump = |s: &mut Shard, h: &Arc<Host>, v: u32| {
            let before = s.recomputed;
            let st = h.set_for_test(v);
            s.urgent(Urgent::Hosts([(h.id, st)].into()));
            while s.step(&mut Taken::default()) != Next::Idle {}
            s.recomputed - before
        };
        for k in 0..5000 {
            via(&mut s, k, Some(&hosts[(k >= 4990) as usize]));
        }
        assert_eq!(bump(&mut s, &hosts[1], 2), 10);
        assert_eq!(bump(&mut s, &hosts[0], 3), 4990);
        assert_eq!(bump(&mut s, &hosts[2], 4), 0);
        // 随机换下一跳、撤销,与直接数出来的比
        let mut want = vec![0usize; 5000];
        want[4990..].fill(1);
        let mut x = 1u64;
        for step in 0..60_000u32 {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let (k, h) = ((x >> 33) as usize % 5000, (x >> 50) as usize % 4);
            via(&mut s, k as u32, hosts.get(h));
            want[k] = h;
            if step % 6000 == 0 {
                for (i, h) in hosts.iter().enumerate() {
                    let n = want.iter().filter(|w| **w == i).count() as u64;
                    let v = 10 + step + i as u32;
                    assert_eq!(bump(&mut s, h, v), n, "第 {step} 步 {i}");
                }
            }
            for h in &s.hosts {
                for u in &h.users {
                    assert!(u.nets.len() <= 2 * u.live as usize + 65);
                }
            }
        }
    }

    /// 用的人占一半以上就不记清单,剩不到八分之一才换回来;中间怎么变都不来回换,重算一个不漏。
    #[test]
    fn widely_used_next_hop_keeps_no_list() {
        const N: u32 = 4000;
        let mut s = single(16);
        let hosts: Vec<_> = (0..2).map(|k| track(&s, k, 1)).collect();
        let bump = |s: &mut Shard, h: usize, v: u32| {
            let before = s.recomputed;
            let st = hosts[h].set_metric(v, v);
            s.urgent(Urgent::Hosts([(hosts[h].id, st)].into()));
            idle(s);
            check_index(s);
            s.recomputed - before
        };
        let state = |s: &Shard, h: usize| {
            let u = &s.hosts[hosts[h].id as usize].users[0];
            (u.whole, u.nets.len())
        };
        for k in 0..N {
            via(&mut s, k, Some(&hosts[0]));
        }
        assert_eq!(state(&s, 0), (true, 0));
        assert_eq!(bump(&mut s, 0, 2), N as u64);
        assert_eq!(state(&s, 0), (true, 0));
        // 逐个搬到另一个下一跳。每搬一些就重算一次两边
        let mut flips = 0;
        for k in 0..N - 100 {
            let was = (state(&s, 0).0, state(&s, 1.min(k as usize)).0);
            via(&mut s, k, Some(&hosts[1]));
            if k % 100 == 99 {
                let v = 10 + k;
                assert_eq!(bump(&mut s, 0, v), (N - 1 - k) as u64);
                assert_eq!(bump(&mut s, 1, v), (k + 1) as u64);
                flips += ((state(&s, 0).0, state(&s, 1).0) != was) as u32;
            }
        }
        // 一个换出、一个换入,各一次
        assert!(flips <= 2, "{flips}");
        // 作废的可以留一些,见 `Users::crowded`
        let (whole, len) = state(&s, 0);
        assert!(
            !whole && (100..=2 * 100 + 64).contains(&len),
            "{whole} {len}"
        );
        assert_eq!(state(&s, 1), (true, 0));
        // 全撤掉,记的东西也没了
        for k in 0..N {
            via(&mut s, k, None);
        }
        for u in s.hosts.iter().flat_map(|h| &h.users) {
            assert!(u.live == 0 && u.nets.len() <= 64 && !u.whole);
        }
    }

    /// 走着整张表、准备换回清单时,已经走过去的地方又有前缀改用它:清单里不能漏。
    #[test]
    fn routes_arriving_during_the_whole_walk_are_listed() {
        const N: u32 = 4000;
        let mut s = single(16);
        let hosts: Vec<_> = (0..2).map(|k| track(&s, k, 1)).collect();
        for k in 0..N {
            via(&mut s, k, Some(&hosts[0]));
        }
        for k in 0..N - 50 {
            via(&mut s, k, Some(&hosts[1]));
        }
        let users = |s: &Shard| {
            let u = &s.hosts[hosts[0].id as usize].users[0];
            (u.whole, u.gather, u.live)
        };
        assert_eq!(users(&s), (true, false, 50));
        let st = hosts[0].set_metric(2, 2);
        s.urgent(Urgent::Hosts([(hosts[0].id, st)].into()));
        for _ in 0..20 {
            s.step(&mut Taken::default());
        }
        assert!(s.nhu.is_some() && users(&s).1);
        for k in 0..30 {
            via(&mut s, k, Some(&hosts[0]));
        }
        idle(&mut s);
        assert_eq!(users(&s), (false, false, 80));
        check_index(&s);
        let before = s.recomputed;
        let st = hosts[0].set_metric(3, 3);
        s.urgent(Urgent::Hosts([(hosts[0].id, st)].into()));
        idle(&mut s);
        assert_eq!(s.recomputed - before, 80);
    }

    /// 索引不漏:每条递归路由的前缀都在它的下一跳名下,条数也对。
    fn check_index(s: &Shard) {
        let mut live = std::collections::HashMap::new();
        let nets = &s.tab(T).nets;
        for n in (0..nets.top()).filter(|n| nets.live(*n)) {
            let mut r = nets.head(n);
            while r != NONE {
                let e = s.rtes.get(r);
                let h = s.attrs.host(e.attr);
                *live.entry(h).or_insert(0u32) += 1;
                let u = &s.hosts[h as usize].users[0];
                assert!(u.whole || u.nets.contains(&n));
                r = s.rtes.next(r);
            }
        }
        for (h, x) in s.hosts.iter().enumerate() {
            for u in &x.users {
                assert_eq!(u.live, live.get(&(h as u32)).copied().unwrap_or(0));
            }
        }
    }

    /// 重算进行中,对端不停增删同一批前缀:索引有上限,这一轮在有限步内结束,结果正确。
    #[test]
    fn churn_during_next_hop_update_is_bounded() {
        const N: u32 = 4000;
        const HOT: u32 = 50;
        let mut s = single(1); // 每步只走 4 个
        let hosts: Vec<Arc<Host>> = (0..2u8)
            .map(|k| {
                let key = Arc::new(Recursive {
                    table: TableId(9),
                    via: std::net::Ipv4Addr::new(203, 0, 113, k).into(),
                    ll: None,
                    labels: Default::default(),
                });
                let h = s.rib.hosts.get(&key, &s.rib.aux, Waves::default());
                h.set_for_test(1);
                h
            })
            .collect();
        // 参考实现:每个前缀现在用哪个下一跳
        let mut want = vec![None; N as usize];
        for k in 0..N {
            via(&mut s, k, Some(&hosts[0]));
            want[k as usize] = Some(0);
        }
        let (mut x, mut ops, mut steps) = (7u64, 0u32, 0u32);
        for round in 0..4u32 {
            let st = hosts[0].set_for_test(2 + round);
            s.urgent(Urgent::Hosts([(hosts[0].id, st)].into()));
            let from = steps;
            while s.nhu.is_some() {
                for _ in 0..100 {
                    x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                    let (k, h) = ((x >> 33) as u32 % HOT, (x >> 50) as usize % 3);
                    via(&mut s, k, hosts.get(h));
                    want[k as usize] = hosts.get(h).map(|_| h);
                    ops += 1;
                }
                s.step(&mut Taken::default());
                steps += 1;
                for h in &s.hosts {
                    for u in &h.users {
                        assert!(u.pinned <= N as usize + 2 * N as usize + 64);
                        assert!(u.nets.len() <= u.pinned + 2 * u.live as usize + 66);
                    }
                }
                // 走的是开始时的长度,不追新增的
                assert!(steps - from <= (3 * N + 64) / 4 + 2, "第 {round} 轮不结束");
            }
            check_index(&s);
        }
        assert!(ops >= 300_000, "{ops}");
        for k in 0..N {
            let n = Net::Ip4(Prefix4::masked((0x0a00_0000 | k << 8).into(), 24).unwrap());
            let r = s
                .tab(T)
                .nets
                .find(&n)
                .map_or(NONE, |i| s.tab(T).nets.head(i));
            match want[k as usize] {
                None => assert_eq!(r, NONE),
                Some(h) => {
                    let a = s.open(r).unwrap();
                    let v = s.view(r, &a);
                    assert_eq!(v.attrs.recursive.as_ref(), Some(&hosts[h].key));
                    assert_eq!(v.igp_metric, [5, 1][h]);
                }
            }
        }
    }

    // ---- 下一跳变化与更新交错:单线程固定调度,每次都一样 ----

    fn bgp_shard(quantum: usize) -> Shard {
        let mut s = single(quantum);
        let mut o = (*s.rib.ops()).clone();
        o.set(ProtoClass::Bgp, Arc::new(rbird_bgp_types::select::BgpOps));
        s.message(Msg::Ops(Arc::new(o)));
        s
    }
    fn track(s: &Shard, k: u8, metric: u32) -> Arc<Host> {
        let key = Arc::new(Recursive {
            table: TableId(9),
            via: std::net::Ipv4Addr::new(203, 0, 113, k).into(),
            ll: None,
            labels: Default::default(),
        });
        let h = s.rib.hosts.get(&key, &s.rib.aux, Waves::default());
        h.set_metric(1, metric);
        h
    }
    fn peer(id: u32, det: bool) -> PeerRef {
        PeerRef(Arc::new(BgpPeer {
            proto: ProtoId(0),
            remote_ip: std::net::Ipv4Addr::from(0xc000_0200 + id).into(),
            iface: IfIndex(0),
            local_as: 64496,
            remote_as: 64496,
            confederation: 0,
            remote_id: RouterId(id),
            rr_cluster_id: 0,
            is_internal: true,
            is_interior: true,
            rr_client: false,
            rs_client: false,
            default_local_pref: 100,
            default_med: 0,
            compare_path_lengths: true,
            med_metric: false,
            igp_metric: true,
            prefer_older: false,
            deterministic_med: det,
        }))
    }
    /// 来源 `id` 对第 `k` 个前缀的更新:走哪个下一跳、邻居 AS、MED;`None` 是撤销。
    fn bgp(s: &mut Shard, k: u32, p: &PeerRef, r: Option<(&Arc<Host>, u32, u32)>) {
        let given = r.map(|(h, asn, med)| {
            let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::None, 100);
            a.bgp = Some(p.clone());
            a.recursive = Some(h.key.clone());
            let mut path = vec![2, 1];
            path.extend(asn.to_be_bytes());
            let t = AttrFlags(0x40);
            a.put(AttrCode::BGP_AS_PATH, t, AttrRef::AsPath(&path));
            a.put(AttrCode::BGP_MED, AttrFlags(0x80), AttrRef::U32(med));
            Given {
                hash: s.rib.attr_hash(&a),
                attrs: Arc::new(a),
                host: Some(h.clone()),
            }
        });
        let attrs: Gifts = given.into_iter().collect();
        let kind = route_or_not(&attrs);
        let items = smallvec![Item {
            net: nth(k),
            hash: s.rib.seeds.net(&nth(k)),
            src: RouteSrc {
                proto: ProtoId(0),
                private: p.remote_id.0,
                global: p.remote_id.0,
            },
            class: ProtoClass::Bgp,
            kind,
            rejected: false,
            raw: RawPart::None,
        }];
        let at = BTime::now();
        s.message(Msg::Updates {
            ch: CH,
            items,
            attrs,
            at,
        });
    }
    fn nth(k: u32) -> Net {
        Net::Ip4(Prefix4::masked((0x0a00_0000 | k << 8).into(), 24).unwrap())
    }
    /// 最优路由的来源。
    fn best(s: &Shard, k: u32) -> Option<u32> {
        let n = s.tab(T).nets.find(&nth(k))?;
        let r = s.tab(T).nets.head(n);
        (r != NONE).then(|| s.src(r).src.global)
    }
    fn idle(s: &mut Shard) {
        while s.step(&mut Taken::default()) != Next::Idle {}
    }

    /// 原最优的下一跳变差、还没轮到重算时,它换成了走别的下一跳的路由:比旧的好,却不如
    /// 另一条。只和旧最优比就会选错,而且重算时这个前缀已没有受影响的路由,不会再纠正。
    #[test]
    fn best_replaced_before_recompute() {
        let mut s = bgp_shard(1);
        let (a, b, c) = (track(&s, 1, 1), track(&s, 2, 2), track(&s, 3, 3));
        let (p1, p2) = (peer(1, false), peer(2, false));
        bgp(&mut s, 0, &p1, Some((&a, 1, 0)));
        bgp(&mut s, 0, &p2, Some((&b, 2, 0)));
        idle(&mut s);
        assert_eq!(best(&s, 0), Some(1));
        let st = a.set_metric(2, 5);
        s.urgent(Urgent::Hosts([(a.id, st)].into()));
        assert!(s.nhu.is_some());
        bgp(&mut s, 0, &p1, Some((&c, 1, 0)));
        idle(&mut s);
        assert_eq!(best(&s, 0), Some(2));
    }

    /// 随机交错更新、撤销、下一跳变化和重算的每一小步;每次停下来都与从头算的比。
    ///
    /// 不开 `deterministic med` 又有几个邻居 AS 时,BIRD 的结果本来就与先后有关,没有唯一答案,
    /// 所以那一半种子只用一个邻居 AS(与先后有关的部分由 `tests/model.rs` 对照)。
    #[test]
    fn interleaved_updates_and_next_hop_changes() {
        for seed in 1..=120u64 {
            let det = seed % 2 == 0;
            let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
            let mut rnd = |n: u64| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32) % n
            };
            let mut s = bgp_shard(1);
            let hosts: Vec<_> = (0..5).map(|k| track(&s, k, k as u32)).collect();
            let mut metric: Vec<u32> = (0..5).collect();
            let peers: Vec<_> = (1..5).map(|i| peer(i, det)).collect();
            let mut want = vec![[None::<(usize, u32, u32)>; 4]; 12];
            let mut ver = 1;
            for step in 0..600 {
                match rnd(10) {
                    0 => {
                        let h = rnd(5) as usize;
                        (metric[h], ver) = (rnd(4) as u32, ver + 1);
                        let st = hosts[h].set_metric(ver, metric[h]);
                        s.urgent(Urgent::Hosts([(hosts[h].id, st)].into()));
                    }
                    1..=3 => {
                        s.step(&mut Taken::default());
                    }
                    n => {
                        let (k, p) = (rnd(12) as usize, rnd(4) as usize);
                        let r = (n < 9)
                            .then(|| (rnd(5) as usize, rnd(1 + det as u64) as u32, rnd(3) as u32));
                        want[k][p] = r;
                        let r = r.map(|(h, asn, med)| (&hosts[h], asn, med));
                        bgp(&mut s, k as u32, &peers[p], r);
                    }
                }
                if step % 20 != 19 {
                    continue;
                }
                idle(&mut s);
                for (k, w) in want.iter().enumerate() {
                    // 度量、(同邻居 AS 时)MED、路由器号;MED 在度量之前比
                    let all: Vec<_> = (0..4)
                        .filter_map(|p| w[p].map(|(h, asn, med)| (asn, med, metric[h], p)))
                        .collect();
                    let first = |v: Vec<(u32, u32, u32, usize)>| {
                        v.into_iter().min_by_key(|r| (r.1, r.2, r.3))
                    };
                    let group = |asn| first(all.iter().copied().filter(|r| r.0 == asn).collect());
                    let sel = [group(0), group(1)]
                        .into_iter()
                        .flatten()
                        .min_by_key(|r| (r.2, r.3));
                    let got = best(&s, k as u32);
                    let at = format!("种子 {seed} 第 {step} 步 前缀 {k}");
                    assert_eq!(got, sel.map(|r| r.3 as u32 + 1), "{at} {all:?}");
                }
                check_index(&s);
            }
        }
    }

    /// 内容相同的链尾只存一份;改其中一个前缀,别的不受影响;全撤掉后一份不剩。
    #[test]
    fn equal_tails_share_one_entry() {
        let mut s = single(3);
        // 每个前缀两条:来源不同。链尾各自一样
        for src in 1..=2 {
            (0..1000).for_each(|k| put_from(&mut s, k, src, 100 + src as u16));
        }
        let count = |s: &Shard| s.rtes.len();
        let (own, twins) = count(&s);
        // 头一条各自一份,尾一条合成几份(最先来的那条还没有第二个用同一属性的)
        assert!((1000..1010).contains(&own) && twins < 10, "{own} {twins}");
        put_from(&mut s, 7, 1, 300);
        for k in 0..1000 {
            let n = s.tab(T).nets.find(&nth(k)).unwrap();
            let mut got = Vec::new();
            let mut r = s.tab(T).nets.head(n);
            while r != NONE {
                got.push((s.src(r).src.global, s.open(r).unwrap().preference));
                r = s.rtes.next(r);
            }
            got.sort_unstable();
            assert_eq!(got, [(1, if k == 7 { 300 } else { 101 }), (2, 102)], "{k}");
        }
        for src in 1..=2 {
            (0..1000).for_each(|k| del_from(&mut s, k, src));
        }
        idle(&mut s); // 属性的引用到一步末尾才结清
        idle(&mut s);
        assert_eq!((count(&s), s.attrs.len()), ((0, 0), (0, 0, 0)));
        assert_eq!(s.srcs.ents.len(), 0);
    }

    /// 整表换一遍属性:当场不合,闲下来分小步合回去,内容不变;零星改几个不值得走一遍。
    #[test]
    fn scattered_tails_are_regrouped_when_idle() {
        const N: u32 = 20_000;
        let mut s = single(3);
        (0..N).for_each(|k| put_from(&mut s, k, 1, 100));
        (0..N).for_each(|k| put_from(&mut s, k, 2, 90));
        let count = |s: &Shard| s.rtes.len();
        let (own, twins) = count(&s);
        assert!(own < N as usize + 10 && twins < 10, "{own} {twins}");
        let idle_for = |s: &mut Shard, us: i64| {
            idle(s);
            s.account();
            let (end, mut now, mut walks) = (s.now.0 + us, s.now, 0);
            while let Some(d) = s.rest(now) {
                now.0 += d.as_micros() as i64;
                // 压属性也隔这么久来一次,不能凭间隔认
                walks += s.regroup.is_some() as u32;
                if now.0 > end {
                    break;
                }
            }
            walks
        };
        // 反复改同几个前缀:拆开一次就不再合,也不值得专门走一遍
        for round in 0..5 {
            (0..100).for_each(|k| put_from(&mut s, k, 2, 80 + round));
        }
        assert_eq!(s.loose, 100);
        assert_eq!(count(&s).0, own + 100);
        assert_eq!(idle_for(&mut s, 3 * TIDY), 0);
        // 落选的(链尾)整批换掉
        (0..N).for_each(|k| put_from(&mut s, k, 2, 70));
        assert!(count(&s).0 > 2 * N as usize - 10);
        let walks = idle_for(&mut s, 3 * TIDY);
        assert!(walks >= N / REGROUP, "{walks}");
        let (own, twins) = count(&s);
        assert!(own < N as usize + 10 && twins < 10, "{own} {twins}");
        assert!(s.regroup.is_none() && s.loose == 0 && s.tidy_at.is_none());
        for k in (0..N).step_by(37) {
            let n = s.tab(T).nets.find(&nth(k)).unwrap();
            let (mut got, mut r) = (Vec::new(), s.tab(T).nets.head(n));
            while r != NONE {
                got.push((s.src(r).src.global, s.open(r).unwrap().preference));
                r = s.rtes.next(r);
            }
            assert_eq!(got, [(1, 100), (2, 70)], "{k}");
        }
        for src in 1..=2 {
            (0..N).for_each(|k| del_from(&mut s, k, src));
        }
        idle(&mut s);
        assert_eq!((count(&s), s.attrs.len()), ((0, 0), (0, 0, 0)));
    }

    /// 到时候会自己走一遍,把太久没变的钉住;年轻的不动,别的字段也不动。
    #[test]
    fn old_routes_are_pinned_in_background() {
        let mut s = single(3);
        (0..20).for_each(|k| put(&mut s, k));
        let old = BTime(s.now.0 - (AGED + 86_400_000) * 1000);
        // 链尾可能是共用的:打开再改,改完合回去,两种都要走到
        for n in 0..10 {
            s.unshare(T, n);
            let r = s.tab(T).nets.head(n);
            let e = *s.rtes.get(r);
            let mut aged = Rte::new(e.attr, e.src(), old, e.epoch(), e.filtered());
            aged.next = e.next;
            *s.rtes.get_mut(r) = aged;
            s.reshare(T, n);
        }
        assert!((0..20).any(|n| s.tab(T).nets.head(n) & TWIN != 0));
        s.pin_next = BTime(0);
        while s.step(&mut Taken::default()) != Next::Idle {}
        assert!(s.pinning.is_none() && s.pin_next > s.now);
        let later = BTime(s.now.0 + 5 * AGED / 4 * 1000);
        for n in 0..20 {
            let r = s.tab(T).nets.head(n);
            let age = (later.0 - s.rtes.get(r).changed(later).0) / 1000;
            assert_eq!(age == AGED, n < 10, "{n} {age}");
        }
        assert_eq!(s.tab(T).nets.len(), 20);
    }

    /// 对端反复触发刷新、LLGR:后台工作不堆积;轮次绕过 8 位也不误删,最后该删的都删掉。
    #[test]
    fn refresh_storm_is_bounded() {
        let mut s = single(3);
        (0..200).for_each(|k| put(&mut s, k));
        for i in 0..1000 {
            s.message(Msg::Op {
                ch: CH,
                op: ChannelOp::RefreshBegin,
            });
            (0..50).for_each(|k| put(&mut s, k));
            for op in [ChannelOp::ModifyStale, ChannelOp::RefreshEnd] {
                s.message(Msg::Op { ch: CH, op });
            }
            assert!(s.jobs.len() <= 2);
            if i % 3 == 0 {
                s.step(&mut Taken::default());
            }
            // 每轮都重发的一直在
            let n = s.tab(T).nets.len();
            assert!((50..=200).contains(&n), "第 {i} 轮 {n}");
        }
        while s.step(&mut Taken::default()) != Next::Idle {}
        assert_eq!(s.tab(T).nets.len(), 50);
        assert_eq!(s.chans[0].as_ref().unwrap().begins, 0);
    }
}
