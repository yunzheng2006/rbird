//! 一个分片:自己那部分前缀在所有表里的数据,只由一个线程读写,没有锁。
//!
//! 选路逐段照 BIRD `nest/rt-table.c` 的 `rte_recalculate()` 移植,包括路由在链表里的位置:
//! 协议比较规则打平、BGP 的 MED 不满足传递性,位置不同结果就可能不同。
//!
//! 这里不碰线程:输入是消息,`step()` 走一步。测试直接单线程驱动它。

use crate::api::*;
use crate::channel::{ChannelShared, LimitSet};
use crate::clue::{Clues, Seen, Want};
use crate::export::{Batch, NetState, Pass, RouteOut, SentAttrs, SubQueue};
use crate::hash::Seeds;
use crate::host::{AuxMsg, Countdown, Cover, Host, HostState};
use crate::mailbox::Taken;
use crate::missing::Missing;
use crate::nets::{covering, NetTab};
use crate::query::{Found, NetView, Pick, Scan, ScanReply, Store};
use crate::recheck::{Round, ENTRY, HELD};
use crate::rib::{Inner, OpsTable};
use crate::sieve::Sieve;
use crate::slab::{PagedBits, Slab, Slot, NONE};
use crate::tabs::*;
use crate::wave::{Tagged, Waves};
use rbird_core::flow::Pins;
use rbird_core::mpls::Labels;
use rbird_core::*;
use smallvec::SmallVec;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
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
    /// 各分片都到了隔断,接着发:订阅、第几代。
    Unbar(u32, u32),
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

/// 与过滤前那一份有关的部分:`import table`,或者等着首次 ROA 收齐后重判的(见 `recheck.rs`)。
pub(crate) enum RawPart {
    /// 通道没开、不用留,或者是撤销。
    None,
    /// 过滤前的样子。
    New(u32),
    /// 从 `import table` 重放出来的,出自这一份属性。表里已经换了就作废:
    /// 取出来到送回来之间,对端可能又更新过。
    Replay(Arc<RouteAttrs>, After),
}

/// 重放之后,留的那份怎么办。只对等重判的有用。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum After {
    /// 有定论了,释放。
    Settled,
    /// ROA 还没收齐就重判,答案以后还可能变:现在判为该拒的接着留,放行的释放,算没赶上。
    /// 拿不全的 ROA 判,一条也不撤:后到的 ROA 才放行的,撤了就回不来。
    Keep,
    /// 同上,但是最后一次了:都释放,都算没赶上;也不撤。
    Lose,
}

#[derive(Clone)]
pub(crate) enum DropKept {
    /// 到此为止,做完报一声。`all`:没判完就收的,陈旧的也算没重判;判完了的,剩下的陈旧的早就不算数了。
    Done { all: bool, done: Arc<Countdown> },
    /// 换了过滤器,不重判了;之后收到的接着留。
    Again,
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
        /// 处理完才放手:这中间进了表的,表自己占着。
        pins: Pins,
    },
    Op {
        ch: ChannelId,
        op: ChannelOp,
        /// 开头、结尾才有:属于哪一遍。
        round: Option<Arc<Round>>,
    },
    /// 删掉这个通道的全部路由,做完报一声。
    Flush(ChannelId, Arc<Countdown>),
    Shed(ChannelId),
    /// 等重判的都释放掉,见 `recheck.rs`。
    DropKept(ChannelId, DropKept),
    /// 排在已提交的更新之后的遍历。
    Scan(Scan),
    /// 手头的活全部做完时回一声(测试、测速用)。
    Barrier(std::sync::mpsc::Sender<()>),
    /// 给订阅放标记(订阅, 编号),见 `Exporter::mark`。
    Mark(u32, u64),
    AddTable(TableId, Arc<TableConfig>),
    DelTable(TableId),
    /// 带着开通道时的那份上限:分片做到这里时现行的可能已经是后来换的,那份等它自己的 `Refresh`。
    AddChannel(Arc<ChannelShared>, Arc<LimitSet>),
    /// 参数变了。
    /// 换了参数。换配置引起的带着新上限和计数,最后一个换完的分片核一遍(`channel_verify_limits()`)。
    /// 末一项:导出上限要等此刻排着的都发完再核,见 [`Mark::bar`]。
    Refresh(ChannelId, Option<(Arc<LimitSet>, Arc<Countdown>)>, bool),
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
    /// 照哪一份上限数、判。
    lim: Arc<LimitSet>,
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
    /// 从清理到的那一轮算起,又开始了几轮。轮次只有 8 位,不能让它绕回来。
    begins: u32,
    /// 上次把陈旧的都处理一遍([`ChannelOp::ModifyStale`])时是第几轮:比它早的都处理过。
    aged: Option<u8>,
    raw: Option<Raw>,
    /// 因内存压力没收或丢掉、现在还缺着的。只有打开了拒收或丢弃才会有。接收上限把它们也数进去。
    missing: Missing,
    /// 是 pipe 的一侧时,见 [`Gate::want`]。
    want: Option<Want>,
}

/// `import table`:过滤前的路由。和主表共用路由条目和属性的存放处,没被过滤器改过的
/// 属性不多占内存。只是存着,不选路、不通知。
///
/// 等着首次 ROA 收齐后重判的也这样存(见 `recheck.rs`),但只有一部分:这里没有,不等于没收到过。
/// 上限、统计都不看它。
struct Raw {
    nets: NetTab,
    count: u32,
    /// 是等重判的,不是 `import table`。
    temp: bool,
    /// 其中当时判成被拒的,只对等重判的有意义。
    rejected: u32,
    /// 等重判的用到了哪些属性、各几条:算占多少内存用。
    held: HashMap<u32, u32, ahash::RandomState>,
}
impl Raw {
    fn new(t: &Table, seeds: &Seeds, temp: bool) -> Self {
        Self {
            nets: NetTab::new(t.cfg.net_type, seeds.clone()),
            count: 0,
            temp,
            rejected: 0,
            held: HashMap::default(),
        }
    }
    /// 多留一条用到 `attr` 的,多占多少字节;`cost` 是这份属性多大。它在主表里也用着时算多了,宁可多算。
    fn hold(&mut self, attr: u32, cost: usize) -> usize {
        let n = self.held.entry(attr).or_insert(0);
        *n += 1;
        ENTRY + if *n == 1 { cost + HELD } else { 0 }
    }
    /// 少一条,少占多少。要在属性释放之前调。
    fn unhold(&mut self, attr: u32, cost: usize) -> usize {
        let Some(n) = self.held.get_mut(&attr) else {
            return ENTRY;
        };
        *n -= 1;
        if *n > 0 {
            return ENTRY;
        }
        self.held.remove(&attr);
        ENTRY + cost + HELD
    }
}
impl Chan {
    /// 开了 `import table`。
    fn import_table(&self) -> bool {
        self.raw.as_ref().is_some_and(|r| !r.temp)
    }
}

/// 待发队列的容量超过这么多才值得缩(每个 4 字节)。
const ROOMY: usize = 16 * 1024;
/// 看它用了多少,一次看这么久(微秒)。
const TIDY: i64 = 10_000_000;

/// 补合链尾:一次走这么多个前缀,走一次歇这么久(微秒)。
const REGROUP: u32 = 2048;
const REGROUP_GAP: u64 = 1000;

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

/// 有变化的前缀排哪一条队。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Lane {
    /// 去邻居、去下一跳的路:不是从 BGP 对端学来的,以及默认路由。平常只有几十到几千条,
    /// 别的路由却都指望它;整表补写时等在后面,隧道、会话就跟着断。
    ///
    /// 按来源分,不按主机路由分:主机路由对端想发多少有多少。
    Vital,
    /// 内核里现在那条走不通了:被撤、被过滤掉、会话断了、换了下一跳。有没有别的顶上都一样,
    /// 晚一刻就多送一刻到没人收的地方。BIRD 每条即写,没有先后之分。
    First,
    /// 最优是从内部对端(iBGP)学来的,旧的还走得通。自家网络里的地址多半这样来,别的流量的回程、
    /// 源地址检查可能都指望它;外部整表还在补写时不能排在后面。反射器也可能送来整张表,
    /// 所以不并进 `Vital`,也给 `Rest` 留着名额。
    Inner,
    /// 旧的还走得通:来了更好的,或只换了属性。
    Rest,
}
impl Lane {
    const ALL: [Lane; 4] = [Lane::Vital, Lane::First, Lane::Inner, Lane::Rest];
    /// 第 `turn` 个名额依次问哪几条队,取头一条不空的。
    ///
    /// 每十六个里 `First` 十二个、`Rest` 两个、`Vital` 和 `Inner` 各一个:哪一条再多,别的也都在前进。
    /// `First` 空着时它那十二个先给 `Vital`,再给 `Inner`。
    fn order(turn: u8) -> [Lane; 4] {
        use Lane::*;
        match turn % 16 {
            0 => [Vital, Rest, First, Inner],
            8 => [Inner, Rest, First, Vital],
            4 | 12 => [Rest, First, Vital, Inner],
            _ => [First, Vital, Inner, Rest],
        }
    }
}

/// 一条待发的队。
#[derive(Default)]
struct Line {
    q: VecDeque<u32>,
    /// 在 `q` 里的。`Rest` 不用:头一次进待发集合才放。
    has: PagedBits,
    /// 一共取出过多少个;和 `marks` 里记的比。
    popped: u64,
}

struct Sub {
    q: Arc<SubQueue>,
    gen: u32,
    table: TableId,
    mode: ExportMode,
    pending: PagedBits,
    /// 按 [`Lane`] 分的几条队。
    lines: [Line; 4],
    /// 轮到第几个名额。跨批接着数:零散变化一批只有一两条,每批重数就总轮不到后面的。
    turn: u8,
    /// 上次查看以来,几条队合起来最长有过多少,见 [`Shard::rest`]。
    peak: usize,
    marks: VecDeque<Mark>,
    /// 待发的前缀里哪几个来源的路由改过。只有逐条导出的(`Any`)用:同前缀里没改过的要跟着重过
    /// 一遍过滤器,但不再计数。
    news: HashMap<u32, News, ahash::RandomState>,
    /// 还没报给对方的撤销次数:逐条导出的(`Any`),和还没送过就忘掉的。别的看待发集合就够。
    gone: u32,
    /// (下发编号, 走到哪)
    feed: Option<(u32, u32)>,
    stalled: bool,
    /// 到了隔断,等别的分片也到:这之后的变化先不发,免得算进换上限之前的条数里。
    barred: bool,
    queued: bool,
    /// 比平常的窗口多压着:当时一共取走过几批、从什么时候起没再取。
    ahead: Option<(u64, BTime)>,
    /// 这一轮完整下发里带着撤销:这样的批收不回来(见 `fill`),就不多压。
    pinned: bool,
    ch: Option<ChannelId>,
    /// 送过去、之后没有撤掉的前缀(对方过滤之后宣告没宣告,这里不知道)。
    sent: PagedBits,
    /// 换过最优、已经送出但对方歇着没来取的前缀:内核里还是更早的那条,见 [`Sub::behind`]。
    /// 只会多记(取走了一部分的不去抠),下次从空的压起时清掉。
    held: HashSet<u32, ahash::RandomState>,
    /// 能就地挡下的才有。每次变化、每个订阅都要查,所以要用的都摆在手边。
    gate: Option<Gate>,
}
impl Sub {
    fn roomy(&self) -> bool {
        self.lines.iter().any(|l| l.q.capacity() > ROOMY)
    }
    /// 几条队里一共排着多少。
    fn queued(&self) -> usize {
        self.lines.iter().map(|l| l.q.len()).sum()
    }
    /// 取下一个要发的。`bar`:各条队最多取到第几个。
    fn next(&mut self, bar: Option<[u64; 4]>) -> Option<(u32, Lane)> {
        self.turn = self.turn.wrapping_add(1);
        for lane in Lane::order(self.turn) {
            let l = &mut self.lines[lane as usize];
            if bar.is_some_and(|due| l.popped >= due[lane as usize]) {
                continue;
            }
            if let Some(n) = l.q.pop_front() {
                l.popped += 1;
                l.has.clear(n);
                return Some((n, lane));
            }
        }
        None
    }
    /// 对方手里可能还不是现在的最优:有变化排着,或送出了还没取走。这时撤掉一条落选的,撤的也许
    /// 正是内核里那条。从没送过的不用管。
    fn behind(&self, net: u32) -> bool {
        (self.mode != ExportMode::Optimal || self.sent.test(net))
            && (self.pending.test(net) || !self.held.is_empty() && self.held.contains(&net))
    }
    /// 前缀有变化,记进待发集合。已经在里面的就不重复记:发的时候取当时的状态。
    /// 已经排在别的队里、后来又要紧了的,再排进要紧的队,先轮到哪边就由哪边发。
    /// 返回真:新记的,前缀要多占一个引用。
    fn mark(
        &mut self,
        me: usize,
        ready: &mut VecDeque<u32>,
        id: u32,
        net: u32,
        lane: Lane,
    ) -> bool {
        let fresh = self.pending.set(net);
        let l = &mut self.lines[lane as usize];
        if match lane {
            Lane::Rest => fresh,
            _ => l.has.set(net),
        } {
            l.q.push_back(net);
        }
        self.q.set_waiting(me, self.queued());
        Shard::enqueue(ready, self, id);
        fresh
    }

    /// 前缀来回变时 `Rest` 里会留下作废的编号,别让它一直长。另几条里一个前缀最多一个。`nets`:表里几个前缀。
    fn tidy(&mut self, nets: usize) {
        const REST: usize = Lane::Rest as usize;
        let rest = &mut self.lines[REST];
        if rest.q.len() <= 1024 || rest.q.len() <= 2 * nets {
            return;
        }
        let mut seen = PagedBits::default();
        let p = &self.pending;
        // 标记记的是"取到第几个",抽掉的要扣去
        let (base, mut at, mut kept) = (rest.popped, 0u64, 0u64);
        let mut due = self.marks.iter_mut().peekable();
        rest.q.retain(|n| {
            while let Some(m) = due.next_if(|m| m.due[REST] <= base + at) {
                m.due[REST] = base + kept;
            }
            at += 1;
            let keep = p.test(*n) && seen.set(*n);
            kept += keep as u64;
            keep
        });
        due.for_each(|m| m.due[REST] = base + kept);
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
    /// 过滤器只可能收下中了这几条线索之一的;`None` 是说不准。
    want: Option<Want>,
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
    /// `seen`:这条路由查过的线索,各订阅接着用。
    fn blocks(
        &self,
        o: Origin<'_>,
        attrs: &AttrTab,
        clues: &Clues,
        net: impl FnOnce() -> Net,
        seen: &mut Seen,
    ) -> Pass {
        if self.never(o) {
            Pass::Rejected
        // 直接看路由自己的来源,不从有没有对端去推
        } else if self.no_bgp && attrs.arc(o.attr).source == RtsSource::Bgp {
            Pass::Filtered
        } else if let Some(want) = self.want {
            let a = attrs.arc(o.attr);
            // 协议检查过不了的要另外计数,交给那边去判
            match !seen.any(clues, want, &net(), &a.ext) && self.policy.passes(o.src, a) {
                true => Pass::Filtered,
                false => Pass::Unknown,
            }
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

/// 有压力时,完整下发一类的活按用时放慢:做一小段,歇它的若干倍。
///
/// 不按固定的条数和间隔:一小批只要几十微秒,隔十毫秒才做一批就慢了上百倍,一百万条要走几分钟。
/// 照用时算,最坏慢几倍是写定的。也不完全停住:压力可能长期偏高,停住的话新会话永远收不到路由。
#[derive(Default)]
struct BulkPace {
    /// 这一段已经做了多久。
    spent: Duration,
    /// 歇到什么时候。
    until: Option<Instant>,
}
impl BulkPace {
    /// 一段做多久。太短的话时间都花在睡下、醒来上。
    const RUN: Duration = Duration::from_millis(1);

    /// 还要歇多久;`None` 表示现在可以做。
    fn wait(&mut self, slow: u32, now: impl FnOnce() -> Instant) -> Option<Duration> {
        if slow <= 1 {
            *self = Self::default();
            return None;
        }
        let left = self.until?.checked_duration_since(now());
        let left = left.filter(|d| !d.is_zero());
        if left.is_none() {
            self.until = None;
        }
        left
    }
    /// 做了 `took`。零散变化夹在同一步里的也算进去,所以变化多时这类活让得更多。
    fn spend(&mut self, slow: u32, now: Instant, took: Duration) {
        self.spent += took;
        if self.spent >= Self::RUN {
            // 这线程自己被抢走很久的那种,不照倍数歇那么久
            let run = std::mem::take(&mut self.spent).min(5 * Self::RUN);
            self.until = Some(now + run * (slow - 1));
        }
    }
}

/// 放标记时排着的到哪里为止:几条队各要取到第几个,完整下发要走到哪。
struct Mark {
    id: u64,
    /// 是隔断:之前的发完就停下,各分片都到了,导出方换上这份上限、核过,再接着发。这样核的时候,
    /// 换之前排着的都算,之后的一条不算,与官方一件一件做的次序相同。
    bar: Option<Arc<LimitSet>>,
    due: [u64; 4],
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
    /// 释放摘下来的、等重判的那些。给了轮次的,只有还在那一轮的算没重判:陈旧的要么会清掉,要么对端会重发。
    /// 换过滤器不给:`configure soft` 不请对端重发,对端又可能一直不说刷新结束,宁可多报。
    DropKept(Raw, Option<u8>, Option<Arc<Countdown>>),
    PipeFeed {
        to: ChannelId,
        done: Arc<Countdown>,
    },
}

/// 批量删除时第 `at` 个该处理的编号:每 1024 个编号一块,块按黄金比例跳着走。
///
/// 编号的先后就是对端当初发来的先后,很可能是地址从小到大;照着删,内核删 IPv4 路由时每条都要
/// 扫过前面已经空出来的一大段(设计文档 5.7)。跳着走,任何时候剩下的都均匀铺开。
/// 块内仍然连着,不多费缓存。`step` 是 [`stride`] 的值,走之前算一次就够。
fn scatter(at: u32, span: u32, step: u32) -> u32 {
    let (blocks, block) = (span >> 10, at >> 10);
    if block >= blocks {
        return at; // 末尾不满一块的
    }
    ((block as u64 * step as u64 % blocks as u64) as u32) << 10 | at & 1023
}
/// 一次跳过几块。
fn stride(span: u32) -> u32 {
    let blocks = span >> 10;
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
    step
}

/// 走一份"下一跳 → 前缀"的列表,只走到开始时的长度。
struct Walk {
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
    labels: LabelCount,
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
    srcs: SrcTab,
    hosts: Vec<HostSlot>,
    clues: Clues,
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
    /// 解析结果填好的属性,免得每发一条都复制一份。
    mats: Vec<Option<Mat>>,
    /// 正在处理的这一批更新的属性:还没查过属性表的,和查过之后的编号。
    given: Vec<(Option<Given>, u32)>,
    /// 上次记账之后处理了多少条更新;上次记账的时刻。
    unaccounted: usize,
    /// 正在处理的更新:原来就记在缺着的明细里。
    again: bool,
    /// 正在放的是首次 ROA 收齐后的重判(见 `recheck.rs`),那条是第几轮收到的。
    quiet: Option<u8>,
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
    /// 正在组的这一批里最后一份属性的编号。
    last_out: u32,
    bulk: BulkPace,
    /// 这一步完整下发送出几条。
    fed: usize,
    /// 什么时候看一眼多压的要不要收回;没有多压的为 `None`。
    back_at: Option<BTime>,
    mem: Arc<MemAccount>,
    env: crate::env::RibEnv,
    /// 表还没建好时收到的跟踪请求。
    early_watch: Vec<(TableId, IpAddr)>,
    /// 上次报给解析线程的、盖住下一跳的前缀,是它收件箱里的第几条,见 [`report_cover`](Self::report_cover)。
    reported: HashMap<(TableId, Net), u64, ahash::RandomState>,
    barriers: Vec<std::sync::mpsc::Sender<()>>,
    /// 因下一跳变化重算过多少个前缀,测试用来确认只碰了相关的。
    pub recomputed: u64,
}

/// 这个分片里通道分的标签各用着几条,键是(通道, 标签)。没有带标签的通道时一直是空的。
///
/// 送来一条就欠一次,表里一条都不用了才一起还([`Shard::return_labels`])。只在路由放进、放掉这两处数,
/// 所以拒收、去重、过期改写、清空各条路不必各自记着还。
#[derive(Default)]
struct LabelCount {
    /// 见过带标签的通道没有;没见过就什么都不查。
    on: bool,
    of: HashMap<(u32, u32), LabelUse>,
    /// 这一步里动过的,末尾看看要不要还。
    look: Vec<(u32, u32)>,
}
#[derive(Default)]
struct LabelUse {
    live: u32,
    /// 送来过多少次、还没还的。一直用着就只加不减,所以是 64 位。
    owed: u64,
}

/// `materialize` 的缓存项。
#[derive(Clone)]
struct Mat {
    /// 原件。留着它,地址就不会被别的属性复用,比地址就够了。
    base: Arc<RouteAttrs>,
    /// 同一份原件可以配不同的下一跳。
    host: u32,
    version: u32,
    full: Arc<RouteAttrs>,
}

fn slot<T>(v: &mut Vec<Option<T>>, i: usize) -> &mut Option<T> {
    if i >= v.len() {
        v.resize_with(i + 1, || None);
    }
    &mut v[i]
}

/// 完整下发跟着收的多发时,在途的可以比平常多几倍。取的那个线程抢不到核时,平常的一窗口眨眼就满,
/// 之后几步又只收不发。
const FEED_AHEAD: u32 = 2;
/// 多压着的,对方这么久一批都没取(微秒)就收回。
const AHEAD_STUCK: i64 = 1_000_000;
/// 隔多久看一眼有没有要收回的(微秒)。
const AHEAD_LOOK: i64 = 250_000;

/// 替查询筛的时候,一步最多做这么久。期间这个分片不处理更新。
const SCAN: Duration = Duration::from_micros(500);
/// (属性, 来源)和对它的结论。
type Sifted = ((u32, u32), bool);

/// 一次先查这么多条。
const LOOKAHEAD: usize = 16;
/// 攒够这么多条更新才重新算一遍内存账。
const ACCOUNT: usize = 256;

/// 完整下发一类的活放慢几倍,1 是不放慢。
///
/// 内存看稳过的级别:发得越快,对方没收走的占得越多。CPU 看此刻的,排队只高一瞬就只慢一瞬,
/// 稳过的要多等十秒才降下来;让得也少:这类活本来就一步一小批夹着变化走,多歇旁人得不到多少,
/// 自己却在本来就分不到 CPU 的时候又慢几倍。
/// `prompt`:只看真实的压力,不管保守模式。
pub(crate) fn slowdown(p: &Pressure, prompt: bool) -> u32 {
    let memory = match memory(p, prompt) {
        PressureLevel::Normal => 1,
        PressureLevel::Elevated => 2,
        PressureLevel::High => 4,
        PressureLevel::Critical => 10,
    };
    let cpu = if p.now().1 >= PressureLevel::High {
        2
    } else {
        1
    };
    memory.max(cpu)
}

/// 要不要少压几批在途的。
pub(crate) fn tight(p: &Pressure, prompt: bool) -> bool {
    memory(p, prompt) > PressureLevel::Normal
}

fn memory(p: &Pressure, prompt: bool) -> PressureLevel {
    let real = p.parts().0;
    if prompt {
        real
    } else {
        p.sizing(real)
    }
}

impl Shard {
    pub fn new(id: usize, rib: Arc<Inner>) -> Self {
        let seeds = rib.seeds.clone();
        let mem = rib.pressure.account(format!("rib shard {id}"));
        Self {
            id,
            seeds: seeds.clone(),
            now: BTime::now(),
            grouped: false,
            labels: LabelCount::default(),
            tables: Vec::new(),
            chans: Vec::new(),
            live: Vec::new(),
            subs: Vec::new(),
            ready: VecDeque::new(),
            rtes: Rtes::default(),
            wide: HashMap::default(),
            pin_next: BTime(BTime::now().0 + PIN_EVERY * 1000),
            pinning: None,
            attrs: AttrTab::default(),
            srcs: SrcTab::new(seeds),
            hosts: Vec::new(),
            clues: Clues::default(),
            ops: rib.ops(),
            jobs: VecDeque::new(),
            nhu: None,
            nhu_again: false,
            nhu_waves: Waves::default(),
            cause: Waves::default(),
            in_nhu: false,
            mats: Vec::new(),
            given: Vec::new(),
            unaccounted: 0,
            again: false,
            quiet: None,
            accounted: BTime(0),
            tidy_at: None,
            loose: 0,
            split: false,
            at_tail: false,
            regroup: None,
            last_out: NONE,
            bulk: BulkPace::default(),
            fed: 0,
            back_at: None,
            mem,
            env: crate::env::RibEnv::new(rib.clone()),
            barriers: Vec::new(),
            early_watch: Vec::new(),
            reported: HashMap::default(),
            recomputed: 0,
            rib,
        }
    }

    /// 处理取来的消息,再做一小段后台工作。必须整步跑完:末尾的记账、栅栏都在里面。
    pub fn step(&mut self, buf: &mut Taken<Tagged<Urgent>, Tagged<Msg>>) -> Next {
        self.now = BTime::now();
        let (mut work, mut got) = (0, 0);
        for u in buf.urgent.drain(..) {
            self.cause = u.waves;
            self.urgent(u.m);
        }
        for m in buf.main.drain(..) {
            self.cause = m.waves;
            work += match &m.m {
                Msg::Updates { items, .. } => {
                    got += items.len();
                    items.len()
                }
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
        let slow = slowdown(&self.rib.pressure, false);
        // 放慢只是因为保守模式:写内核的照走
        let exempt = slow > 1 && slowdown(&self.rib.pressure, true) <= 1;
        let bulk = self.bulk.wait(slow, Instant::now);
        // 放慢时才计时
        let from = (slow > 1 && bulk.is_none() && self.has_bulk()).then(Instant::now);
        let waiting = self.drain(bulk.is_none(), exempt, got);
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
        if let Some(t) = from {
            let now = Instant::now();
            self.bulk.spend(slow, now, now - t);
        }
        self.give_back(self.now);
        self.cause.clear();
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
        self.return_labels();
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

    /// 有没有正轮到的完整下发一类的活。
    fn has_bulk(&self) -> bool {
        let feeding = |id: &u32| {
            let s = self.subs.get(*id as usize).and_then(Option::as_ref);
            s.is_some_and(|s| s.feed.is_some())
        };
        let piped = |j: &Job| matches!(j.kind, JobKind::PipeFeed { .. });
        self.ready.iter().any(feeding) || self.jobs.iter().any(piped)
    }

    // ---- 消息 ----

    fn message(&mut self, m: Msg) {
        match m {
            Msg::Updates {
                ch,
                items,
                attrs,
                at,
                pins: _held,
            } => {
                self.rib
                    .pressure
                    .report_delay((self.now.0 - at.0).clamp(0, u32::MAX as i64) as u32);
                self.given.clear();
                self.given
                    .extend(attrs.into_iter().map(|g| (Some(g), NONE)));
                if self.labels.on && self.labels_of(ch).is_some() {
                    self.owe(ch, &items);
                }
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
                while let Some((_, h)) = self.given.pop() {
                    if h != NONE {
                        self.free_attr(h);
                    }
                }
            }
            Msg::Op { ch, op, round } => self.op(ch, op, round.as_deref()),
            Msg::DropKept(ch, how) => self.drop_kept(ch, how),
            Msg::Shed(ch) => {
                self.add_job(ch, JobKind::Shed);
                // 等重判的不动:多数是主表里没有的,丢了就救不回来。内存不够时另有办法
                if matches!(self.chans.get(ch.index()), Some(Some(c)) if c.import_table()) {
                    self.add_job(ch, JobKind::ShedRaw);
                }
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
            Msg::AddChannel(sh, lim) => {
                let cfg = sh.cfg();
                let id = sh.id;
                self.labels.on |= cfg.labels.is_some();
                let raw = match self.tables.get(cfg.table.index()) {
                    Some(Some(t)) if cfg.import_table || sh.recheck.on() => {
                        Some(Raw::new(t, &self.seeds, !cfg.import_table))
                    }
                    _ => None,
                };
                self.live.push(id);
                *slot(&mut self.chans, id.index()) = Some(Box::new(Chan {
                    table: cfg.table,
                    count_imp: lim.import.limit().is_some(),
                    count_rx: lim.receive.limit().is_some(),
                    l: Arc::new(Local {
                        cfg: (*cfg).clone(),
                        lim,
                        sh,
                    }),
                    epoch: 0,
                    bytes: 0,
                    reported: 0,
                    begins: 0,
                    aged: None,
                    raw,
                    missing: Missing::new(self.rib.tuning.max_missing),
                    want: None,
                }));
            }
            Msg::Refresh(ch, None, _) => self.refresh_cfg(ch, None),
            Msg::Refresh(ch, Some((lim, last)), bar) => {
                self.refresh_cfg(ch, Some(lim.clone()));
                let q = bar.then(|| self.bar(ch, &lim)).flatten();
                if last.done() {
                    self.rib.verify_limits(ch, &lim);
                    if let (Some(q), Some(c)) = (q, self.rib.channel(ch)) {
                        // 排着的就算全是撤销也还超着,不用等(排着的一项最多撤一条,见 `bar()`)。先数排着的:取走的那些,
                        // 撤销已经记上了
                        let waiting = q.waiting() as u32;
                        let sure = c.stats().exp_routes.saturating_sub(waiting);
                        if lim.export.limit().is_some_and(|l| sure > l.max) {
                            self.rib.verify_export(ch, &lim, sure);
                        }
                    }
                }
            }
            Msg::DelChannel(ch) => {
                let top = self.raw(ch).map_or(0, |r| r.nets.top());
                for n in 0..top {
                    self.purge_raw_net(ch, n, |_, _| true);
                }
                // 正在释放的归它自己,通道没了就轮不到了
                let mine = |j: &Job| j.ch == ch && matches!(j.kind, JobKind::DropKept(..));
                while let Some(i) = self.jobs.iter().position(mine) {
                    let j = self.jobs.remove(i).map(|j| j.kind);
                    if let Some(JobKind::DropKept(mut raw, epoch, _)) = j {
                        for n in 0..raw.nets.top() {
                            if raw.nets.live(n) {
                                self.free_kept_net(ch, &mut raw, epoch, n);
                            }
                        }
                    }
                }
                self.live.retain(|c| *c != ch);
                // 协议手里的标签跟着通道一起没了,不用一个个还
                self.labels.of.retain(|k, _| k.0 != ch.0);
                if let Some(c) = slot(&mut self.chans, ch.index()).take() {
                    c.l.sh.mem.sub(c.reported);
                    c.l.sh.stats[self.id].reset();
                }
            }
            Msg::AddPipe([(a, da), (b, db)]) => {
                for (x, y, done) in [(a, b, da), (b, a, db)] {
                    if let Some(t) = self.table_of(x) {
                        self.tab_mut(t).pipes.push((x, y));
                        self.pipe_want(x);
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
                        bar: None,
                        due: Lane::ALL.map(|l| {
                            let l = &s.lines[l as usize];
                            l.popped + l.q.len() as u64
                        }),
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
                    let r = self.tab(t).nets.head(n);
                    let lane = self.lane(t, n, if self.valid(r) { r } else { NONE }, NONE);
                    self.mark(sub, t, n, lane);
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
                // 答复里带着现在的样子。再变时要排在它后面,并到前头去的话,解析线程就拿这份旧的盖掉了
                self.reported.clear();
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
            Urgent::Unbar(id, gen) => {
                if let Some(Some(s)) = self.subs.get_mut(id as usize) {
                    if s.gen == gen {
                        s.barred = false;
                        Self::enqueue(&mut self.ready, s, id);
                    }
                }
            }
            Urgent::Scan(s) => self.scan(s),
            Urgent::Size(t, store, to) => {
                let _ = to.send(self.nets_of(t, store).map_or(0, |n| n.len() as u64));
            }
        }
    }

    fn op(&mut self, ch: ChannelId, op: ChannelOp, round: Option<&Round>) {
        let Some(Some(c)) = self.chans.get_mut(ch.index()) else {
            return;
        };
        match op {
            ChannelOp::RefreshBegin => {
                // 清理一直赶不上时并进上一轮:宁可晚删,不可错删
                if c.begins < 200 {
                    c.epoch = c.epoch.wrapping_add(1);
                    c.begins += 1;
                } else if let Some(r) = round {
                    // 并进去了,以前收的和这一轮收的分不开:这一遍说明不了什么
                    r.void();
                }
                c.missing.resend_begin(true);
            }
            ChannelOp::RefreshEnd => {
                let (keep, sh) = (c.epoch, c.l.sh.clone());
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
                if let Some(r) = round {
                    let open = || sh.intake.get() == Intake::Open;
                    sh.recheck.repay(r, open);
                }
            }
            ChannelOp::ResendBegin => c.missing.resend_begin(false),
            ChannelOp::ResendEnd => self.recount(ch, |m| m.resend_end(false)),
            ChannelOp::ModifyStale => {
                c.aged = Some(c.epoch);
                self.add_job(ch, JobKind::ModifyStale);
            }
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
    fn job_nets<'a>(&'a self, ch: ChannelId, t: TableId, k: &'a JobKind) -> Option<&'a NetTab> {
        match k {
            JobKind::DropKept(r, ..) => Some(&r.nets),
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

    /// 换参数;`lim` 是这次换配置的上限,没有就接着用原来那份。
    fn refresh_cfg(&mut self, ch: ChannelId, lim: Option<Arc<LimitSet>>) {
        let id = self.id;
        let Some(Some(c)) = self.chans.get_mut(ch.index()) else {
            return;
        };
        if let Some(lim) = &lim {
            let st = &c.l.sh.stats[id];
            let imp = st.imp_routes.load(Relaxed);
            // 等重判的那份只是一部分,不能当 `import table` 数
            let all = match &c.raw {
                Some(r) if !r.temp => r.count,
                _ => imp + st.filt_routes.load(Relaxed),
            };
            c.count_imp = lim.import.limit().is_some();
            c.count_rx = lim.receive.limit().is_some();
            if c.count_imp {
                lim.import.count.fetch_add(imp, Relaxed);
            }
            if c.count_rx {
                let n = all + c.missing.counted();
                lim.receive.count.fetch_add(n, Relaxed);
            }
        }
        let lim = lim.unwrap_or_else(|| c.l.lim.clone());
        c.l = Arc::new(Local {
            cfg: (*c.l.sh.cfg()).clone(),
            sh: c.l.sh.clone(),
            lim,
        });
        let sub = c.l.sh.sub;
        self.set_gate(sub);
        self.pipe_want(ch);
    }

    /// 放一道隔断,见 [`Mark::bar`]。没在导出的不用。返回这份订阅的队列:排着的一项最多撤一条,拿它算得出至少还剩几条;
    /// 算不出的(`Any`)返回空。
    fn bar(&mut self, ch: ChannelId, lim: &Arc<LimitSet>) -> Option<Arc<SubQueue>> {
        let sub = self.chans.get(ch.index())?.as_ref()?.l.sh.sub;
        let s = self.subs.get_mut(sub as usize)?.as_mut()?;
        s.marks.push_back(Mark {
            id: 0,
            bar: Some(lim.clone()),
            due: Lane::ALL.map(|l| {
                let l = &s.lines[l as usize];
                l.popped + l.q.len() as u64
            }),
            feed: None,
        });
        s.q.set_waiting(self.id, s.queued());
        Self::enqueue(&mut self.ready, s, sub);
        // 提前判的前提:排着的一项是一个前缀,最多撤掉一条。以后新加导出方式,要先想清楚一个前缀最多发几条
        match s.mode {
            ExportMode::Optimal | ExportMode::Merged(_) | ExportMode::Accepted => Some(s.q.clone()),
            // add-path:一个前缀可能撤掉好几条,算不出至少还剩几条,只能等发完
            ExportMode::Any => None,
        }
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

    fn view(&self, r: u32) -> RouteView<'_> {
        self.view_at(r, false)
    }
    /// `prev`:用这一轮下一跳重算之前的解析结果。
    fn view_at(&self, r: u32, prev: bool) -> RouteView<'_> {
        let e = self.rtes.get(r);
        let a = self.attrs.ents.get(e.attr);
        let attrs = self.attrs.arc(e.attr);
        let (dest, igp_metric) = match self.host_state(a.host, prev) {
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
            let a = self.attrs.ents.get(e.attr);
            let s = self.srcs.ents.get(self.src_id(r, e));
            // 没有解析结果的,下一跳和度量在属性里,`rank` 已经替它们看过
            let (unreachable, igp_metric) = self
                .host_state(a.host, false)
                .map_or((false, 0), |s| (s.dest == Dest::Unreachable, s.igp_metric));
            let b = Brief {
                rank: a.rank & ((1 << 48) - 1),
                pflags: e.pflags(),
                unreachable,
                igp_metric,
                peer: s.peer.as_ref().map(|p| &*p.0),
            };
            (a.rank >> 48, s.class, b)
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
            debug_assert_eq!(v, f.better(&self.view(new.r), &self.view(old.r)));
            return v;
        }
        let (n, o) = (self.view(new.r), self.view(old.r));
        let win = f.settle(&n, &o, bn, bo);
        debug_assert_eq!(win, f.better(&n, &o));
        if win {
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
        let (p, s) = (self.view(pri), self.view(sec));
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
            let h = self.attrs.ents.get(self.rtes.get(r).attr).host;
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
        let wants = |r: u32| r != NONE && f.needs_recalculate(self.view(r).attrs);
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
        let mut views: SmallVec<[RouteView<'_>; 16]> = ids.iter().map(|&r| self.view(r)).collect();
        let mut nv = (new != NONE).then(|| self.view(new));
        let mut ov = (old != NONE).then(|| self.view_at(old, prev));
        if let (true, Some(v)) = (self.unsettled(t, net, new, old), &mut ov) {
            // "旧的在组里落选,新的又不比它强,就不用重选"也靠旧度量,窗口里不成立:
            // 清掉落选标记,让协议整组重选
            v.pflags = 0;
        }
        let bv = (old_best != NONE).then(|| self.view(old_best));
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
        // 已经不算数的重放,不是对端又说起它
        if matches!(it.raw, RawPart::Replay(..)) && !self.replayable(ch, &it) {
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
        if self.raw_update(ch, &it) {
            self.put_main(ch, t, it, seen);
        }
        self.quiet = None;
    }

    fn put_main(&mut self, ch: ChannelId, t: TableId, it: Item, seen: u32) {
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
            && !c.import_table()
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
        let mut new = self.given_rte(ch, at, src, filtered);
        if let Some(e) = self.quiet.filter(|_| new != NONE) {
            // 对端没有再说起它:刷新途中该清的,刷新结束时照样要清掉
            self.rtes.get_mut(new).set_epoch(e);
            // 主表里那条已经(或者马上)按长期平滑重启标过,留的那份是标之前的:照样标上,不然过期的又变回正常优先级
            if !filtered && self.was_aged(ch, e) {
                if let Some(x) = self.aged(ch, new) {
                    self.free_rte(new);
                    new = x;
                }
            }
        }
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
        if raw.temp {
            return self.kept_update(ch, it);
        }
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
            RawPart::Replay(..) => return self.replayable(ch, it),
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
            return false; // 放不下,当作没有
        }
        if new != NONE && old != NONE && self.rtes.get(old).attr == self.rtes.get(new).attr {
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
                let n = l.lim.receive.add();
                let hit = |x| self.rib.hooks.limit_hit(ch, LimitDir::Receive, x);
                // 原来缺着的已经数过了,不算新的
                if !self.again && l.lim.receive.check_added(n, hit) {
                    l.lim.receive.count.fetch_sub(1, Relaxed);
                    inc(&st.imp_updates_ignored);
                    self.free_rte(new);
                    return false;
                }
            } else if new == NONE {
                l.lim.receive.count.fetch_sub(1, Relaxed);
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
        if old != NONE {
            self.free_rte(old);
        }
        true
    }

    /// 重放的这条还是留着的那份。
    fn replayable(&self, ch: ChannelId, it: &Item) -> bool {
        let (Some(Some(c)), RawPart::Replay(a, _)) = (self.chans.get(ch.index()), &it.raw) else {
            return false;
        };
        let head = c.raw.as_ref().and_then(|r| {
            let n = r.nets.find_hashed(&it.net, it.hash)?;
            Some(r.nets.head(n))
        });
        let mut r = head.unwrap_or(NONE);
        while r != NONE && self.src(r).src != it.src {
            r = self.rtes.next(r);
        }
        // `import table` 里陈旧的不重放:要么马上被清掉,要么对端会重发,那时自然过新的过滤器。等重判的不能这样:
        // 对端开始刷新却一直不说结束,判错的就一直留在主表里。
        // 最后那一项没有测试能证明它必要(同一个句柄的更新和重放排在一条队里,撞不出"条目还在、属性换了"),
        // 留着防几个句柄并用
        let temp = c.raw.as_ref().is_some_and(|r| r.temp);
        r != NONE
            && (temp || self.rtes.get(r).epoch() == c.epoch)
            && Arc::ptr_eq(self.attrs.arc(self.rtes.get(r).attr), a)
    }

    /// 等重判的那份跟着改,见 `recheck.rs`。返回真:接着改主表。
    fn kept_update(&mut self, ch: ChannelId, it: &Item) -> bool {
        let Some(Some(c)) = self.chans.get(ch.index()) else {
            return false;
        };
        let (epoch, l) = (c.epoch, c.l.clone());
        let Some(raw) = &c.raw else {
            return true;
        };
        let rc = &l.sh.recheck;
        let mut net = raw.nets.find_hashed(&it.net, it.hash);
        let (mut prev, mut old) = (NONE, net.map_or(NONE, |n| raw.nets.head(n)));
        while old != NONE && self.src(old).src != it.src {
            prev = old;
            old = self.rtes.next(old);
        }
        let was = old != NONE && self.rtes.get(old).filtered();
        let mut go = true;
        let new = match &it.raw {
            RawPart::Replay(_, after) => {
                // 取出来之后对端又更新、撤销过的,以对端的为准
                if !self.replayable(ch, it) {
                    rc.void.fetch_add(1, Relaxed);
                    return false;
                }
                // 拿不全的 ROA 判的,只许放回,不许撤
                let hold = *after != After::Settled && !was && it.rejected;
                if hold && *after == After::Keep {
                    return false;
                }
                rc.done.fetch_add(1, Relaxed);
                if was != it.rejected && !hold {
                    rc.changed[was as usize].fetch_add(1, Relaxed);
                }
                // 本来就被拒了的,主表里没有它
                go = !hold && (!(was && it.rejected) || l.cfg.keep_filtered);
                let mine = self.rtes.get(old).epoch();
                // 对端没有再发:结论没变的,统计和跟踪里不该又出现一次
                self.quiet = Some(mine);
                let lost = *after != After::Settled && !(*after == After::Keep && it.rejected);
                if mine != epoch && !it.rejected && !self.in_main(ch, it) {
                    // 刷新可能已经结束、主表那边先清过了:陈旧的只许改、只许删,不许又放回去
                    match was {
                        true => rc.lost[1].fetch_add(1, Relaxed),
                        false => rc.void.fetch_add(1, Relaxed),
                    };
                    go = false;
                } else if lost {
                    rc.lost[(it.rejected && was) as usize].fetch_add(1, Relaxed);
                } else if *after == After::Keep {
                    return go;
                }
                NONE
            }
            // 撤销,或者已经有了定论
            RawPart::None => NONE,
            RawPart::New(at) => {
                let src = SrcEnt {
                    src: it.src,
                    sender: ch,
                    sender_proto: l.sh.proto,
                    class: it.class,
                    peer: None,
                    refs: 0,
                };
                // 导入方问过一次,但它看不到还在路上的
                let new = match self.rib.kept.room(rc, it.rejected) {
                    true => self.given_rte(ch, *at, src, it.rejected),
                    false => NONE,
                };
                if new == NONE {
                    rc.lost[it.rejected as usize].fetch_add(1, Relaxed);
                } else if net.is_none() {
                    let put = |r: &mut Raw| r.nets.get_or_insert_hashed(&it.net, it.hash);
                    net = self.kept_raw(ch, put).flatten();
                    if net.is_none() {
                        // 前缀类型和表不符,主表那边会记
                        self.free_rte(new);
                        return true;
                    }
                }
                new
            }
        };
        let Some(n) = net.filter(|_| old != NONE || new != NONE) else {
            return go;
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
        if prev != NONE {
            self.rtes.get_mut(prev).next = next;
        }
        self.kept_raw(ch, |raw| {
            if prev == NONE {
                raw.nets.set_head(n, next);
            }
            raw.count += (new != NONE) as u32;
            raw.count -= (old != NONE) as u32;
            raw.rejected += (new != NONE && it.rejected) as u32;
            raw.rejected -= was as u32;
            if raw.nets.head(n) == NONE {
                raw.nets.remove(n);
            }
        });
        if new != NONE {
            let (attr, cost) = self.attr_of(new);
            let n = self.kept_raw(ch, |r| r.hold(attr, cost));
            self.rib.kept.add(rc, it.rejected, n.unwrap_or(0));
        }
        if old != NONE {
            let (attr, cost) = self.attr_of(old);
            let n = self.kept_raw(ch, |r| r.unhold(attr, cost));
            let gone = [!was as u32, was as u32];
            self.rib.kept.sub(rc, gone, n.unwrap_or(0));
            self.free_rte(old);
        }
        go
    }

    /// 第 `epoch` 轮收到的,是不是已经当陈旧的处理过(`ChannelOp::ModifyStale`)。
    fn was_aged(&self, ch: ChannelId, epoch: u8) -> bool {
        let Some(Some(c)) = self.chans.get(ch.index()) else {
            return false;
        };
        let ago = |e: u8| c.epoch.wrapping_sub(e);
        c.aged.is_some_and(|a| ago(epoch) > ago(a))
    }

    /// 它用的属性,和那份有多大。
    fn attr_of(&self, r: u32) -> (u32, usize) {
        let a = self.rtes.get(r).attr;
        (a, attr_cost(self.attrs.arc(a)))
    }

    /// 主表里有没有这个来源的。
    fn in_main(&self, ch: ChannelId, it: &Item) -> bool {
        let there = self.table_of(ch).and_then(|t| {
            let n = self.tab(t).nets.find_hashed(&it.net, it.hash)?;
            self.find_src(t, n, it.src)
        });
        there.is_some()
    }

    fn kept_raw<R>(&mut self, ch: ChannelId, f: impl FnOnce(&mut Raw) -> R) -> Option<R> {
        let c = self.chans.get_mut(ch.index())?.as_mut()?;
        c.raw.as_mut().map(f)
    }

    /// 等重判的都摘下来,一批批释放。
    fn drop_kept(&mut self, ch: ChannelId, how: DropKept) {
        let Some(Some(c)) = self.chans.get_mut(ch.index()) else {
            return;
        };
        let epoch = matches!(how, DropKept::Done { all: false, .. }).then_some(c.epoch);
        let old = c.raw.take_if(|r| r.temp);
        if let (DropKept::Again, Some(Some(t))) = (&how, self.tables.get(c.table.index())) {
            c.raw = old.is_some().then(|| Raw::new(t, &self.seeds, true));
        }
        let done = match how {
            DropKept::Again => None,
            DropKept::Done { done, .. } => Some(done),
        };
        let raw = match old {
            Some(r) if r.count > 0 => r,
            _ => return self.kept_gone(ch, done),
        };
        let span = raw.nets.top();
        self.jobs.push_back(Job {
            kind: JobKind::DropKept(raw, epoch, done),
            ch,
            at: 0,
            span,
            left: span,
            seen: 0,
            owed: SmallVec::new(),
        });
    }

    fn kept_gone(&self, ch: ChannelId, done: Option<Arc<Countdown>>) {
        if let (Some(d), Some(Some(c))) = (done, self.chans.get(ch.index())) {
            if d.done() && c.l.sh.recheck.off() {
                self.rib.kept.users.fetch_sub(1, Relaxed);
                self.rib.hooks.rechecked(ch);
            }
        }
    }

    fn free_kept_net(&mut self, ch: ChannelId, raw: &mut Raw, epoch: Option<u8>, n: u32) {
        let mut r = raw.nets.head(n);
        let (mut gone, mut bytes, mut missed) = ([0; 2], 0, 0);
        while r != NONE {
            let e = *self.rtes.get(r);
            let (attr, cost) = self.attr_of(r);
            gone[e.filtered() as usize] += 1;
            missed += epoch.is_none_or(|x| e.epoch() == x) as u32;
            bytes += raw.unhold(attr, cost);
            self.free_rte(r);
            r = e.next;
        }
        if let Some(Some(c)) = self.chans.get(ch.index()) {
            let rc = &c.l.sh.recheck;
            rc.dropped.fetch_add(missed, Relaxed);
            self.rib.kept.sub(rc, gone, bytes);
        }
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
        if raw.nets.head(n) == NONE {
            raw.nets.remove(n);
        }
        if raw.temp {
            let r = |r: &&u32| self.rtes.get(**r).filtered();
            let rejected = gone.iter().filter(r).count() as u32;
            raw.rejected -= rejected;
            let of = |r: &u32| {
                let a = self.rtes.get(*r).attr;
                (a, attr_cost(self.attrs.arc(a)))
            };
            let bytes = gone.iter().map(of).map(|(a, c)| raw.unhold(a, c)).sum();
            let rc = &l.sh.recheck;
            self.rib.kept.sub(rc, [k - rejected, rejected], bytes);
        } else {
            l.sh.stats[self.id].raw_routes.store(raw.count, Relaxed);
            if count_rx {
                l.lim.receive.count.fetch_sub(k, Relaxed);
            }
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
        if c.count_rx && !self.again {
            let n = l.lim.receive.count.load(Relaxed);
            let hit = |x| self.rib.hooks.limit_hit(ch, LimitDir::Receive, x);
            if l.lim.receive.check(n, hit) {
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
            c.l.lim
                .receive
                .count
                .fetch_add(now.wrapping_sub(was), Relaxed);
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
        let Some((g, attr)) = self.given.get_mut(at as usize) else {
            return NONE;
        };
        let mut attr = *attr;
        if let Some(g) = g.take() {
            attr = self.keep(ch, src.class, g);
            self.given[at as usize].1 = attr;
        }
        self.attrs.add_ref(attr);
        self.add_rte(ch, attr, src, filtered)
    }

    /// 新放进属性表的,算好选路最先看的几项。
    fn set_rank(&mut self, attr: u32, class: ProtoClass) {
        let a = self.attrs.arc(attr);
        let f = self.ops.get(class);
        let rank = f.map_or(0, |f| f.rank(a));
        debug_assert!(rank >> 48 == 0);
        self.grouped |= f.is_some_and(|f| f.needs_recalculate(a));
        let rank = (a.preference as u64) << 48 | rank;
        self.attrs.ents.get_mut(attr).rank = rank;
    }

    /// 放进属性表,引用数加一。
    fn keep(&mut self, ch: ChannelId, class: ProtoClass, g: Given) -> u32 {
        let Given { attrs, hash, host } = g;
        let h = host.as_ref().map_or(NONE, |h| h.id);
        let (attr, fresh) = self.attrs.intern(attrs, hash, h, ch.0);
        if fresh {
            self.set_rank(attr, class);
            let cost = attr_cost(self.attrs.arc(attr));
            if let Some(Some(c)) = self.chans.get_mut(ch.index()) {
                c.bytes += cost;
            }
            if let Some(host) = host {
                if h as usize >= self.hosts.len() {
                    self.hosts.resize_with(h as usize + 1, HostSlot::default);
                }
                let s = &mut self.hosts[h as usize];
                s.attrs += 1;
                if s.host.is_none() {
                    // 导入方已经等到了结果;万一没有,先当不可达,后面会通知
                    s.state = Some(host.state(Duration::ZERO));
                    s.host = Some(host);
                }
            }
        }
        attr
    }

    /// `attr` 的引用数已经加过。
    fn add_rte(&mut self, ch: ChannelId, attr: u32, src: SrcEnt, filtered: bool) -> u32 {
        let (peer, from) = (self.attrs.arc(attr).bgp.as_ref(), src.src);
        let (s, fresh) = self.srcs.intern(src, peer);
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
        self.count_label(ch, attr, true);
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
        let ch = self.srcs.ents.get(id).sender;
        self.count_label(ch, e.attr, false);
        if let Some(s) = self.srcs.release(id) {
            self.rib.sources.release(s.src);
            self.sub_bytes(s.sender, std::mem::size_of::<Rte>());
        } else {
            let ch = self.srcs.ents.get(id).sender;
            self.sub_bytes(ch, std::mem::size_of::<Rte>());
        }
        self.free_attr(e.attr);
    }
    fn free_attr(&mut self, a: u32) {
        let Some(a) = self.attrs.release(a) else {
            return;
        };
        if let Some(x) = &a.arc {
            self.sub_bytes(ChannelId(a.owner), attr_cost(x));
        }
        if a.host != NONE {
            let s = &mut self.hosts[a.host as usize];
            s.attrs -= 1;
            if s.attrs == 0 {
                *s = HostSlot::default();
            }
        }
    }
    fn sub_bytes(&mut self, ch: ChannelId, n: usize) {
        if let Some(Some(c)) = self.chans.get_mut(ch.index()) {
            c.bytes = c.bytes.saturating_sub(n);
        }
    }

    fn labels_of(&self, ch: ChannelId) -> Option<&Arc<dyn Labels>> {
        self.chans.get(ch.index())?.as_ref()?.l.cfg.labels.as_ref()
    }
    /// 送来的这些里带着通道刚分的标签的,各欠一次。放不放得进表都一样。
    fn owe(&mut self, ch: ChannelId, items: &Items) {
        for i in items {
            if let ItemKind::Route { at, .. } = i.kind {
                let g = self.given.get(at as usize).and_then(|g| g.0.as_ref());
                if let Some(l) = g.and_then(|g| g.attrs.held_label()) {
                    let c = self.labels.of.entry((ch.0, l)).or_default();
                    c.owed += 1;
                    self.labels.look.push((ch.0, l));
                }
            }
        }
    }
    /// 一条路由放进来(或者放掉)时数它的标签。
    #[inline]
    fn count_label(&mut self, ch: ChannelId, attr: u32, add: bool) {
        if self.labels.on {
            self.count_label_on(ch, attr, add);
        }
    }
    #[cold]
    fn count_label_on(&mut self, ch: ChannelId, attr: u32, add: bool) {
        if self.labels_of(ch).is_none() {
            return;
        }
        let Some(l) = self.attrs.arc(attr).held_label() else {
            return;
        };
        let c = self.labels.of.entry((ch.0, l)).or_default();
        if add {
            c.live += 1;
        } else {
            c.live = c.live.saturating_sub(1);
            if c.live == 0 {
                self.labels.look.push((ch.0, l));
            }
        }
    }
    /// 表里一条都不用的标签,欠着的一次还清。一步的末尾调:同一步里换来换去的不必还了又要。
    fn return_labels(&mut self) {
        if self.labels.look.is_empty() {
            return;
        }
        let mut look = std::mem::take(&mut self.labels.look);
        look.sort_unstable();
        look.dedup();
        let mut back: Vec<(u32, u64)> = Vec::new();
        for (k, (ch, l)) in look.iter().enumerate() {
            if let Some(c) = self.labels.of.get(&(*ch, *l)).filter(|c| c.live == 0) {
                back.push((*l, c.owed));
                self.labels.of.remove(&(*ch, *l));
            }
            if look.get(k + 1).is_none_or(|n| n.0 != *ch) && !back.is_empty() {
                if let Some(x) = self.labels_of(ChannelId(*ch)) {
                    x.give_back(&back);
                }
                back.clear();
            }
        }
        look.clear();
        self.labels.look = look;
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
        if r & TWIN != 0 || e.src() == WIDE || self.attrs.ents.get(e.attr).refs < 2 {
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
        let (count_imp, count_rx) = (c.count_imp, c.count_rx && !c.import_table());
        let lim = &l.lim;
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
                if a.attr == b.attr
                    && self.src_id(o, &a) == self.src_id(new, &b)
                    && a.filtered() == b.filtered()
                {
                    // 没变:只记下"这一轮又出现过"
                    if a.epoch() != b.epoch() {
                        let o = self.own_tail(t, net, o);
                        self.rtes.get_mut(o).set_epoch(b.epoch());
                    }
                    if !b.filtered() && self.quiet.is_none() {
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
                let n = lim.receive.add();
                // 原来缺着的已经数过了,不算新的
                if !self.again && lim.receive.check_added(n, |l| warn(LimitDir::Receive, l)) {
                    lim.receive.count.fetch_sub(1, Relaxed);
                    inc(&st.imp_updates_ignored);
                    if cfg.trace_filters {
                        self.trace_always(cfg, new, net, t, "ignored [limit]");
                    }
                    self.free_rte(new);
                    return Done::Same;
                }
            } else if new == NONE {
                lim.receive.count.fetch_sub(1, Relaxed);
            }
        }
        let mut limited = false;
        if count_imp {
            if !old_ok && new_ok {
                let n = lim.import.add();
                if lim.import.check_added(n, |l| warn(LimitDir::Import, l)) {
                    lim.import.count.fetch_sub(1, Relaxed);
                    inc(&st.imp_updates_ignored);
                    if cfg.trace_filters {
                        self.trace_always(cfg, new, net, t, "ignored [limit]");
                    }
                    // 当作被过滤的处理
                    if cfg.keep_filtered {
                        self.rtes.get_mut(new).set_filtered();
                    } else {
                        if count_rx {
                            lim.receive.count.fetch_sub(1, Relaxed);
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
            } else if old_ok && !new_ok {
                lim.import.count.fetch_sub(1, Relaxed);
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
            r => s.attrs.ents.get(s.rtes.get(r).attr).host,
        };
        let (nh, oh) = (host(self, new), host(self, old));
        if nh != NONE {
            self.hosts[nh as usize].link(t, net, nh == oh);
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
            dest: self.view(r).dest.as_str(),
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
        let every = self.tab(t).every > 0;
        let near = every && (self.mergable(nb, new) || self.mergable(ob, old));
        // 旧的那条走不通了
        let dead = old != NONE && (new == NONE || changed || new != old && !self.keeps(old, new));
        let lost = dead && (old == ob || every && self.mergable(ob, old));
        let lane = match self.tab(t).subs.is_empty() || !(best_moved || every) {
            true => Lane::Rest,
            false => match self.lane(t, net, nb, ob) {
                Lane::Inner | Lane::Rest if lost => Lane::First,
                l => l,
            },
        };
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
        let (attrs, clues, mut seen) = (&self.attrs, &self.clues, Seen::default());
        let empty = nb == NONE
            && ob != NONE
            && tables[t.index()].as_ref().is_some_and(|x| {
                let h = x.nets.head(net);
                h == NONE || self.rtes.get(h).filtered()
            });
        let tab = tables[t.index()].as_mut();
        if let Some(tab) = tab.filter(|_| best_moved || every || dead) {
            for &id in &tab.subs {
                let Some(Some(s)) = subs.get_mut(id as usize) else {
                    continue;
                };
                // 还没送过就没了的,当场忘掉:对方堵着时别人不停换新前缀,留着就没有顶
                if empty && !s.sent.test(net) && s.pending.clear(net) {
                    tab.nets.drop_ref(net);
                    s.news.remove(&net);
                    s.gone += 1;
                    s.tidy(tab.nets.len());
                    s.q.set_waiting(me, s.queued());
                    continue;
                }
                let hit = match s.mode {
                    ExportMode::Optimal => {
                        let net_of = || tab.nets.net(net);
                        let blocked =
                            |g: &Gate| Some(g.blocks(origin?, attrs, clues, net_of, &mut seen));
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
                // 逐条导出的不写内核,也不攒
                let late = dead && s.mode != ExportMode::Any && s.behind(net);
                let lane = match lane {
                    Lane::Inner | Lane::Rest if late => Lane::First,
                    l => l,
                };
                if (hit || late) && s.mark(me, ready, id, net, lane) {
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
    ///
    /// 它要的只是现在的样子,所以上次报的还没取走就换成新的:它跟不上时,排着的不随变化次数涨。起因要两次
    /// 的都带着,不然等前一次改动生效的人会提前放行。
    fn report_cover(&mut self, t: TableId, net: u32) {
        let n = self.tab(t).nets.net(net);
        let w = &self.tab(t).watched;
        let first: IpAddr = match n {
            Net::Ip4(p) => p.addr().into(),
            Net::Ip6(p) => p.addr().into(),
            _ => return,
        };
        let i = w.partition_point(|x| *x < first);
        if w.get(i).is_some_and(|x| n.covers(&Net::host(*x))) {
            let new = Tagged {
                m: AuxMsg::Changed {
                    table: t,
                    net: n,
                    cover: self.cover(t, net),
                },
                waves: self.cause.clone(),
            };
            let last = self.reported.get(&(t, n)).copied();
            let at = (self.rib.aux).push_urgent_merged(last, new, |old, new| {
                old.waves.merge(&new.waves);
                old.m = new.m;
            });
            if last != Some(at) {
                if last.is_some() {
                    // 解析线程一次全取走,别的也都过时了
                    self.reported.clear();
                }
                self.reported.insert((t, n), at);
            }
        }
    }

    /// `rt_update_hostentry()` 需要的部分。
    fn cover(&self, t: TableId, net: u32) -> Option<Cover> {
        let head = self.tab(t).nets.head(net);
        if !self.valid(head) {
            return None;
        }
        let v = self.view(head);
        let mut recursive = false;
        let mut r = head;
        while r != NONE {
            let e = self.attrs.ents.get(self.rtes.get(r).attr);
            recursive |= e.host != NONE && self.view(r).attrs.preference >= v.attrs.preference;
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
            if self.valid(r) && self.view(r).dest.is_reachable() {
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
        let (l, want) = (fc.l.clone(), fc.want);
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
                let o = self.rtes.get(new).attr;
                let ext = &self.attrs.arc(o).ext;
                let none = |w| !Seen::default().any(&self.clues, w, &n, ext);
                if !want.is_some_and(none) {
                    pass = self.pipe_filter(fcfg, new, n);
                }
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
        if fcfg.trace_routes {
            // 送出这一侧的,写在对端表收下那一行之前
            let (text, r) = match pass {
                Some(_) if had => ("replaced", new),
                Some(_) => ("added", new),
                None => ("removed", if old != NONE { old } else { key }),
            };
            self.trace_pipe(from, text, &n, r);
        }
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
            dest: self.view(r).dest.as_str(),
        });
    }

    /// 过 pipe 的过滤器,给出对端表里用的属性(引用数已加)。
    /// 副本不再是递归路由:源表变化时会重新通知。
    fn pipe_filter(&mut self, cfg: &ChannelConfig, r: u32, net: Net) -> Option<(u32, bool)> {
        let attr = self.rtes.get(r).attr;
        let host = self.attrs.ents.get(attr).host;
        if matches!(cfg.out_filter, FilterSpec::Reject) {
            return None;
        }
        let owner = cfg.id.0;
        if let (FilterSpec::Accept, NONE) = (&cfg.out_filter, host) {
            self.attrs.add_ref(attr);
            return Some((attr, false));
        }
        let (full, _) = self.materialize(attr);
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
            self.attrs.add_ref(attr);
            return Some((attr, false));
        }
        {
            let a = Arc::make_mut(&mut out);
            a.recursive = None;
            a.ext.normalize();
        }
        let h = self.rib.attr_hash(&out);
        let (i, fresh) = self.attrs.intern(out, h, NONE, owner);
        if fresh {
            self.set_rank(i, self.src(r).class);
            let cost = attr_cost(self.attrs.arc(i));
            if let Some(Some(c)) = self.chans.get_mut(owner as usize) {
                c.bytes += cost;
            }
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
    fn materialize(&mut self, attr: u32) -> (Arc<RouteAttrs>, Option<NhGroup>) {
        const N: usize = 256;
        // 引用计数由几个线程共用,争得厉害,命中时不碰 `base` 的
        let base = self.attrs.arc(attr);
        let host = self.attrs.ents.get(attr).host;
        let st = self.hosts.get(host as usize).and_then(|h| h.state.as_ref());
        let Some(st) = st else {
            return (base.clone(), None);
        };
        // 同一组的下一跳必须完全相同;自带标签的各不相同,不能算一组
        let g = base.own_labels().is_empty().then_some(NhGroup {
            id: host,
            version: st.version,
        });
        if self.mats.is_empty() {
            self.mats.resize(N, None);
        }
        let slot = &mut self.mats[attr as usize % N];
        if let Some(m) = slot {
            if Arc::ptr_eq(&m.base, base) && m.host == host && m.version == st.version {
                return (m.full.clone(), g);
            }
        }
        let full = Arc::new(base.resolved(&st.dest, st.igp_metric));
        *slot = Some(Mat {
            base: base.clone(),
            host,
            version: st.version,
            full: full.clone(),
        });
        (full, g)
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
                s.pinned = false;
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
            lines: Default::default(),
            turn: 0,
            peak: 0,
            marks: VecDeque::new(),
            news: HashMap::default(),
            gone: 0,
            feed: Some((feed, 0)),
            stalled: false,
            barred: false,
            queued: true,
            ahead: None,
            pinned: false,
            ch: None,
            sent: PagedBits::default(),
            held: HashSet::default(),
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
        if !s.queued && !s.stalled && !s.barred {
            s.queued = true;
            ready.push_back(id);
        }
    }

    /// 同一来源从 `old` 换成 `new`:原来的下一跳它是不是还宣告着。按对端给的比,不看解析成什么。
    fn keeps(&self, old: u32, new: u32) -> bool {
        let (a, b) = (self.rtes.get(old).attr, self.rtes.get(new).attr);
        if a == b {
            return true;
        }
        let (a, b) = (self.attrs.arc(a), self.attrs.arc(b));
        let same =
            |x: &NextHop, y: &NextHop| (x.gw, x.iface, &x.labels) == (y.gw, y.iface, &y.labels);
        a.recursive == b.recursive
            && match (&a.dest, &b.dest) {
                // 少一个都算没了;权重变了照样走得通
                (Dest::Unicast(x), Dest::Unicast(y)) => {
                    x.iter().all(|x| y.iter().any(|y| same(x, y)))
                }
                (x, y) => x == y,
            }
    }

    /// 最优路由从 `ob` 变成 `nb`(没有为 `NONE`),要排哪条队。
    fn lane(&self, t: TableId, net: u32, nb: u32, ob: u32) -> Lane {
        let own = |r: u32| r != NONE && self.src(r).peer.is_none();
        if own(nb) || own(ob) || self.tab(t).default == net {
            Lane::Vital
        } else if self.in_nhu || nb == NONE && !self.valid(self.tab(t).nets.head(net)) {
            Lane::First
        } else if nb != NONE && self.src(nb).peer.as_ref().is_some_and(|p| p.0.is_internal) {
            Lane::Inner
        } else {
            Lane::Rest
        }
    }

    fn mark(&mut self, id: u32, t: TableId, net: u32, lane: Lane) {
        let Some(Some(s)) = self.subs.get_mut(id as usize) else {
            return;
        };
        if s.mark(self.id, &mut self.ready, id, net, lane) {
            self.tab_mut(t).nets.add_ref(net);
        }
    }

    /// 通道的配置换了、或刚开始导出:重新看能不能就地挡下。
    fn set_gate(&mut self, sub: u32) {
        let want = self.sub_want(sub);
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
                    want,
                    memo: RefCell::default(),
                });
    }

    /// 现在有哪几条线索有人用。
    fn live_clues(&self, but: Option<u32>) -> Want {
        let subs = self
            .subs
            .iter()
            .enumerate()
            .filter(|x| Some(x.0 as u32) != but);
        let gates = subs.filter_map(|x| x.1.as_ref()?.gate.as_ref()?.want);
        let pipes = self.chans.iter().flatten().filter_map(|c| c.want);
        gates.chain(pipes).fold(0, |a, w| a | w)
    }
    fn sub_want(&mut self, sub: u32) -> Option<Want> {
        let s = self.subs.get(sub as usize)?.as_ref()?;
        let c = self.chans.get(s.ch?.index())?.as_ref()?;
        let v = c.l.cfg.out_filter.clues(self.v6(s.table)?)?;
        let live = self.live_clues(Some(sub));
        self.clues.add(v, live)
    }
    /// 只装 IPv6、只装 IPv4;别的表为 `None`。
    fn v6(&self, t: TableId) -> Option<bool> {
        match self.tables.get(t.index())?.as_ref()?.cfg.net_type {
            NetType::Ip4 => Some(false),
            NetType::Ip6 => Some(true),
            _ => None,
        }
    }
    /// pipe 送出方向的线索。
    fn pipe_want(&mut self, ch: ChannelId) {
        let get = |s: &mut Self| {
            let c = s.chans.get(ch.index())?.as_ref()?;
            let (t, cfg) = (c.table, &c.l.cfg);
            let on = s.tab(t).pipes.iter().any(|p| p.0 == ch) && !cfg.trace_filters;
            let v = cfg.out_filter.clues(s.v6(t).filter(|_| on)?)?;
            let live = s.live_clues(None);
            s.clues.add(v, live)
        };
        // 先放掉旧的
        if let Some(Some(c)) = self.chans.get_mut(ch.index()) {
            c.want = None;
        }
        let want = get(self);
        if let Some(Some(c)) = self.chans.get_mut(ch.index()) {
            c.want = want;
        }
    }

    /// `r` 是有效的路由或 `NONE`。
    fn origin(&self, r: u32) -> Option<Origin<'_>> {
        if r == NONE {
            return None;
        }
        let s = self.src(r);
        debug_assert_eq!(s.peer, self.attrs.arc(self.rtes.get(r).attr).bgp);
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
        let net_of = || self.tab(s.table).nets.net(net);
        Some(g.blocks(o, &self.attrs, &self.clues, net_of, &mut Seen::default()))
    }

    /// 给每个能收的订阅发一批;`got` 是这一步收了几条更新,有完整下发的话再接着发到差不多一样多。
    /// `bulk`:现在许不许做完整下发;`exempt`:写内核的不管它,总是许。返回(还有没有立即能做的, 有没有因压力缓着的)。
    ///
    /// 只发一批的话,有人不停地换整张表时,收的是发的八倍,完整下发大半时间在等它。多发的是所有订阅合起来算:
    /// 对端再多,收的也不会饿着。谁都放不下了就停,不等。
    fn drain(&mut self, bulk: bool, exempt: bool, got: usize) -> (bool, bool) {
        // 在途的每条都带着填好的属性。内存紧时只留两批:快慢另由 `BulkPace` 管,对方照样接得上
        let cut = [false, true].map(|prompt| tight(&self.rib.pressure, prompt));
        self.fed = 0;
        let (mut lazy, mut again) = (false, false);
        loop {
            let before = self.fed;
            for _ in 0..self.ready.len() {
                // 半路停下,下一步就从还没多发的那个接着来
                if again && self.fed >= got {
                    break;
                }
                let Some(id) = self.ready.pop_front() else {
                    break;
                };
                let Some(mut s) = self.subs.get_mut(id as usize).and_then(Option::take) else {
                    continue;
                };
                let feed = bulk || exempt && s.q.prompt;
                if again && !(feed && s.feed.is_some() && !s.barred) {
                    self.ready.push_back(id);
                    self.subs[id as usize] = Some(s);
                    continue;
                }
                s.queued = false;
                let few = cut[usize::from(s.q.prompt)];
                // 两圈看同一个上限:头一圈按平常的看,会把正多压着的当成堵住
                let ahead =
                    feed && s.feed.is_some() && !s.pinned && got >= self.rib.tuning.export_batch;
                let times = if ahead { FEED_AHEAD } else { 1 };
                if !s.q.credit_times(self.id, few, times) {
                    s.stalled = true;
                    self.subs[id as usize] = Some(s);
                    continue;
                }
                let mut more = self.fill(&mut s, feed);
                if ahead && s.ahead.is_none() {
                    let (extra, popped) = s.q.extra(self.id);
                    if extra > 0 {
                        s.ahead = Some((popped, self.now));
                        let look = BTime(self.now.0 + AHEAD_LOOK);
                        self.back_at = Some(self.back_at.map_or(look, |t| t.min(look)));
                    }
                }
                // 给 ROA 快照的一次发满窗口:每步只发一批的话,进得比出得快,越落越远
                while more && s.ch.is_none() && s.q.credit(self.id, few) {
                    more = self.fill(&mut s, feed);
                }
                if more {
                    s.queued = true;
                    self.ready.push_back(id);
                } else if s.feed.is_some() && !s.barred {
                    // 只剩完整下发,而且现在不许做
                    lazy = true;
                    s.queued = true;
                    self.ready.push_back(id);
                }
                self.subs[id as usize] = Some(s);
            }
            if self.fed >= got || self.fed == before {
                break;
            }
            again = true;
        }
        // `ready` 里只剩缓着的时,不算忙
        let busy = self.ready.iter().any(|id| {
            self.subs[*id as usize]
                .as_ref()
                .is_some_and(|s| bulk || exempt && s.q.prompt || s.queued() > 0)
        });
        (busy, lazy)
    }

    /// 多压的那份不能一直占着:对方堵住了(一秒没取走一批),或内存紧了,就从队尾收回来,下发退到那里,以后再发。
    /// 返回下次什么时候看。
    fn give_back(&mut self, now: BTime) -> Option<BTime> {
        if self.back_at.is_none_or(|t| now < t) {
            return self.back_at;
        }
        let cut = [false, true].map(|prompt| tight(&self.rib.pressure, prompt));
        let mut left = false;
        for i in 0..self.subs.len() {
            let Some(s) = self.subs[i].as_mut() else {
                continue;
            };
            let Some((was, since)) = s.ahead else {
                continue;
            };
            let (extra, popped) = s.q.extra(self.id);
            if extra == 0 {
                s.ahead = None;
                continue;
            }
            if popped != was && !cut[usize::from(s.q.prompt)] {
                s.ahead = Some((popped, now));
                left = true;
                continue;
            }
            if popped == was && now.0 - since.0 < AHEAD_STUCK && !cut[usize::from(s.q.prompt)] {
                left = true;
                continue;
            }
            s.ahead = None;
            // 隔断之前排着的要在它前头送到,挪不得
            if s.barred || s.marks.iter().any(|m| m.bar.is_some()) {
                continue;
            }
            let gen = s.gen;
            let table = s.table;
            // 收回之前走到了哪里;走完了就是全部
            let reached = s.feed.map(|f| f.1);
            let back =
                s.q.take_back(self.id, extra, |b| b.gen == gen && b.from.is_some());
            let mut n = 0;
            for b in &back {
                n += b.items.len();
                let from = b.from.unwrap_or(0);
                s.feed = match (s.feed, b.feed_end) {
                    (Some((id, at)), _) => Some((id, at.min(from))),
                    (None, Some(id)) => Some((id, from)),
                    // 下发完了的,最后一批一定带着结尾,它不收回,前面的也就轮不到
                    (None, None) => {
                        debug_assert!(false, "收回了已经发完的");
                        None
                    }
                };
            }
            // 收回的里有标记说的"之前排着的":等下发重新走到原处才算送完
            if !back.is_empty() && !s.marks.is_empty() {
                let top = self.tables[table.index()].as_ref().map(|t| t.nets.top());
                let to = reached.or(top).unwrap_or(0);
                for m in &mut s.marks {
                    m.feed = Some(m.feed.map_or(to, |f| f.max(to)));
                }
            }
            // 已经发到结尾的早不在等了:重新等空位;正好已经有了就马上接着发
            if !back.is_empty() && !s.queued {
                let few = cut[usize::from(s.q.prompt)];
                s.stalled = !s.q.credit(self.id, few);
                if !s.stalled {
                    self.rib.shards[self.id].push_urgent(Urgent::Ready(i as u32));
                }
            }
            // 先记排着的再减送出的,理由同 `fill`
            let (at, queued) = (s.feed.map(|f| f.1), s.queued());
            let q = s.q.clone();
            let feed = at.map_or(0, |at| self.tab(table).nets.top() - at) as usize;
            q.set_waiting(self.id, queued + feed);
            q.taken(n);
        }
        self.back_at = left.then_some(BTime(now.0 + AHEAD_LOOK));
        self.back_at
    }

    /// 组一批发出去。返回还有没有(现在就能发的)。
    fn fill(&mut self, s: &mut Sub, bulk: bool) -> bool {
        // 只在这里取出,所以取之前就是最长的时候
        s.peak = s.peak.max(s.queued());
        let max = self.rib.tuning.export_batch;
        // 隔断之前只发那时候排着的,完整下发也等着
        let bar = s.marks.iter().find(|m| m.bar.is_some()).map(|m| m.due);
        let bulk = bulk && bar.is_none();
        let mut b = Batch {
            gen: s.gen,
            items: SmallVec::new(),
            attrs: SmallVec::new(),
            feed_end: None,
            mark: None,
            bar: None,
            gone: std::mem::take(&mut s.gone),
            from: None,
            pins: Pins::default(),
        };
        // 有几条就一次要够,不逐次翻倍
        let due = match s.feed {
            Some(_) if bulk => max,
            _ => s.queued(),
        };
        if due > 1 {
            b.items.reserve(due.min(max));
        }
        self.last_out = NONE;
        let mut urgent = false;
        // 原来送过、这次换掉的
        let mut over: SmallVec<[u32; 8]> = SmallVec::new();
        // 完整下发也要留位子:变化源源不断时,不留就永远发不完
        let own = match s.feed {
            Some(_) if bulk => max - (max / 4).max(1),
            _ => max,
        };
        while b.items.len() < own.max(1) {
            let Some((n, lane)) = s.next(bar) else {
                break;
            };
            if s.pending.clear(n) {
                let blocked = self.blocked(s, n);
                // 有隔断时完整下发停着,不能指望它带上:撤了又加的会晚到隔断后面,数少了,还可能被新上限挡掉
                if !s.skip(self.id, n, |_| blocked, bar.is_some()) {
                    if s.mode != ExportMode::Optimal || s.sent.test(n) {
                        over.push(n);
                    }
                    let it =
                        self.snapshot(s, n, false, blocked.unwrap_or(Pass::Unknown), &mut b.attrs);
                    urgent |= matches!(lane, Lane::Vital | Lane::First)
                        || it.routes.is_empty()
                        || it.net.plen() == 0;
                    b.pins.hold(&it.net);
                    b.items.push(it);
                }
                self.tab_mut(s.table).nets.drop_ref(n);
                self.reap(s.table, n);
            }
        }
        s.tidy(self.tab(s.table).nets.len());
        if let (Some((feed, mut at)), true) = (s.feed, bulk) {
            let had = b.items.len();
            let start = at;
            let mut look = self.rib.tuning.quantum.max(max) * 2;
            let top = self.tab(s.table).nets.top();
            while at < top && b.items.len() < max && look > 0 {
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
                        b.pins.hold(&it.net);
                        b.items.push(it);
                    }
                }
            }
            self.fed += b.items.len() - had;
            // 带着撤销的不能收回:`sent` 已经清了,再走到时会当成没送过、不发撤销,对方就一直留着旧的。
            // 补回那一位也不行:等着的这会儿前缀可能删了,编号已经归了别的前缀
            s.pinned |= b.items[had..].iter().any(|i| i.routes.is_empty());
            b.from = (had == 0 && b.gone == 0 && !s.pinned).then_some(start);
            s.feed = Some((feed, at));
            if at >= self.tab(s.table).nets.top() {
                b.feed_end = Some(feed);
                s.feed = None;
            }
        }
        if let Some(at) = s.marks.iter().position(|m| m.bar.is_some()) {
            let due = s.marks[at].due;
            if !s.lines.iter().zip(due).any(|(l, d)| l.popped < d) {
                b.bar = s.marks.remove(at).and_then(|m| m.bar);
                s.barred = true;
            }
        }
        while let Some(m) = s.marks.front().filter(|m| m.bar.is_none()) {
            let fed = m.feed.is_none_or(|top| s.feed.is_none_or(|f| f.1 >= top));
            if !fed || s.lines.iter().zip(m.due).any(|(l, d)| l.popped < d) {
                break;
            }
            b.mark = Some(m.id);
            s.marks.pop_front();
        }
        let feed = s.feed.map_or(0, |f| self.tab(s.table).nets.top() - f.1) as usize;
        // 先记送出的再减排着的:别的线程随时在数,宁可多数,不可漏数
        s.q.sent(b.items.len());
        s.q.set_waiting(self.id, s.queued() + feed);
        let asked = b.feed_end.is_some() || b.mark.is_some() || b.bar.is_some();
        if !b.items.is_empty() || asked || b.gone > 0 {
            urgent |= asked;
            if b.mark.is_some() || b.bar.is_some() {
                b.from = None;
            }
            let n = b.items.len();
            let (first, resting) = s.q.push(self.id, b, n, urgent);
            if first {
                s.held.clear();
            }
            if resting {
                s.held.extend(over);
            }
        }
        !s.barred && (s.queued() > 0 || (bulk && s.feed.is_some()))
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
                routes.push(self.route_out(r, attrs));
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
                let mut o = self.route_out(r, attrs);
                o.fresh = feed || news.has(&o.src);
                routes.push(o);
            }
            r = self.rtes.next(r);
        }
        if routes.is_empty() {
            s.sent.clear(net);
        } else {
            s.sent.set(net);
        }
        NetState {
            id: net,
            net: self.tab(s.table).nets.net(net),
            routes,
            feed,
            blocked,
        }
    }

    fn route_out(&mut self, r: u32, attrs: &mut SentAttrs) -> RouteOut {
        let attr = self.rtes.get(r).attr;
        // 组一批的途中路由和下一跳都不会变,编号相同就是同一份
        if self.last_out != attr || attrs.is_empty() {
            attrs.push(self.materialize(attr));
            self.last_out = attr;
        }
        let e = self.rtes.get(r);
        let s = self.src(r);
        RouteOut {
            at: attrs.len() as u32 - 1,
            src: s.src,
            sender: s.sender,
            lastmod: e.changed(self.now),
            fresh: true,
        }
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
                    u.pinned = u.nets.len();
                    n.todo.push(Walk {
                        host: id as u32,
                        table: u.table,
                        at: 0,
                        end: u.pinned,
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
                if self.attrs.ents.get(e.attr).host == h {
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
            let h = self.attrs.ents.get(self.rtes.get(r).attr).host;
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
            let step = stride(j.span);
            while j.left > 0 && look > 0 {
                if j.at >= j.span {
                    j.at = 0;
                }
                let n = match j.kind {
                    JobKind::ModifyStale | JobKind::PipeFeed { .. } => j.at,
                    _ => scatter(j.at, j.span, step),
                };
                j.at += 1;
                j.left -= 1;
                j.seen += 1;
                look -= 1;
                if !self.job_nets(ch, t, &j.kind).is_some_and(|x| x.live(n)) {
                    continue;
                }
                if let JobKind::DropKept(raw, epoch, _) = &mut j.kind {
                    self.free_kept_net(ch, raw, *epoch, n);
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
        if let JobKind::DropKept(_, _, done) = &mut j.kind {
            let done = done.take();
            self.kept_gone(ch, done);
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
            // `job` 里做了
            JobKind::DropKept(..) => {}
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
        self.attrs.ents.compact();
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
        c.l.sh.swept.fetch_add(gone.len() as u32, Relaxed);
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
        let cur = c.epoch;
        // 下面拿着编号,中途不能换
        self.unshare(t, net);
        let v = self.of_channel(ch, t, net, |e| e.epoch() != cur && !e.filtered());
        for r in v {
            let from = self.src(r).src;
            if let Some(new) = self.aged(ch, r) {
                self.recalc_open(ch, t, net, new, from);
            }
        }
        self.reshare(t, net);
        self.reap(t, net);
    }

    /// 陈旧的 `r` 该换成什么样(LLGR 要标上、放到最后选):空是不用动,`NONE` 是该删,别的是新的一条,
    /// 轮次照旧。
    fn aged(&mut self, ch: ChannelId, r: u32) -> Option<u32> {
        let class = self.chans.get(ch.index())?.as_ref()?.l.sh.class;
        let e = *self.rtes.get(r);
        let act = self.ops.get(class)?.modify_stale(self.attrs.arc(e.attr));
        let mut a = match act {
            StaleAction::Keep => return None,
            StaleAction::Drop => return Some(NONE),
            StaleAction::Replace(a) => a,
        };
        a.ext.normalize();
        let src = self.src(r).bare();
        let h = self.attrs.ents.get(e.attr).host;
        let host = (h != NONE)
            .then(|| self.hosts[h as usize].host.clone())
            .flatten();
        let hash = self.rib.attr_hash(&a);
        let attrs = Arc::new(a);
        let attr = self.keep(ch, class, Given { attrs, hash, host });
        let new = self.add_rte(ch, attr, src, false);
        // 仍然是陈旧的
        if new != NONE {
            self.rtes.get_mut(new).set_epoch(e.epoch());
        }
        Some(new)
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
            other = self.valid(r) && self.src(r).sender != ch && self.view(r).dest.is_reachable();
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
                    self.scan_net(&s, i, &mut None, &mut out);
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
                        self.scan_net(&s, i, &mut None, &mut out);
                        break;
                    }
                }
            }
            Pick::Within(range) => {
                let top = self.scan_nets(&s).top();
                let mut at = s.at;
                let mut look = 4096;
                let end = match s.only {
                    Some(_) => top.min((at | 4095) + 1),
                    None => top,
                };
                // 提前断定的几千条一条都不带回来,不能只凭带回多少来停:属性大、线索多时每条都不便宜
                let from = s.sieve.as_ref().map(|_| Instant::now());
                let mut last = None;
                while at < end && look > 0 && out.nets.len() < s.max {
                    // 每次总要往前走一段,不然被抢走一会儿就白来
                    if at > s.at && look % 64 == 0 && from.is_some_and(|t| t.elapsed() > SCAN) {
                        break;
                    }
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
                    self.scan_net(&s, i, &mut last, &mut out);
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

    /// `r` 经 pipe 送到了对端表,`to` 是 pipe 在那一侧的通道。同一前缀在两张表里归同一个分片。
    fn went_through(&self, to: ChannelId, net: &Net, r: u32) -> bool {
        let there = self.table_of(to).and_then(|t| {
            let n = self.tab(t).nets.find(net)?;
            self.find_src(t, n, self.src(r).src)
        });
        there.is_some_and(|(_, x)| self.src(x).sender == to)
    }

    /// `last`:上一条的属性、来源,和筛子怎么说。同一份更新里来的编号挨着,属性是同一份,不用重看。
    fn scan_net(&mut self, s: &Scan, i: u32, last: &mut Option<Sifted>, out: &mut ScanReply) {
        let head = self.scan_nets(s).head(i);
        let net = self.scan_nets(s).net(i);
        let mut v = NetView {
            shard: self.id as u16,
            id: i,
            net,
            total: 0,
            routes: Vec::new(),
        };
        let slot = (i & 4095) as usize;
        let mut wanted = !s.count_only
            && (s.only.as_ref()).is_none_or(|b| b[slot >> 6] >> (slot & 63) & 1 != 0);
        let mut r = head;
        while r != NONE {
            let e = *self.rtes.get(r);
            if e.filtered() == s.filtered {
                v.total += 1;
                let mine = s.proto.is_none_or(|p| self.src(r).src.proto == p)
                    && s.piped.is_none_or(|to| self.went_through(to, &net, r));
                if mine {
                    out.shown += 1;
                    let look = |f: &Sieve| wanted && !(f.first && !v.routes.is_empty());
                    let blocked = match s.sieve.as_ref().filter(|f| look(f)) {
                        Some(f) => self.sifted(f, r, &net, last),
                        None => false,
                    };
                    if blocked && s.sieve.as_ref().is_some_and(|f| f.first) {
                        wanted = false;
                    }
                    if wanted && !blocked {
                        let (attrs, nh_group) = if s.base {
                            (self.attrs.arc(e.attr).clone(), None)
                        } else {
                            self.materialize(e.attr)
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

    /// 这一条一定不显示。
    fn sifted(&self, f: &Sieve, r: u32, net: &Net, last: &mut Option<Sifted>) -> bool {
        let e = self.rtes.get(r);
        let key = (e.attr, self.src_id(r, e));
        if let Some((k, v)) = last {
            if *k == key {
                return *v;
            }
        }
        let s = self.src(r);
        let v = f.blocks(s.src.proto, s.peer.as_ref(), self.attrs.arc(e.attr), net);
        *last = f.by_attr().then_some((key, v));
        v
    }

    // ---- 记账 ----

    fn account(&mut self) {
        let mut n = self.rtes.bytes() + self.attrs.bytes + self.attrs.table_bytes();
        n += self.srcs.ents.bytes();
        for t in self.tables.iter().flatten() {
            n += t.nets.bytes();
        }
        for id in &self.live {
            let Some(Some(c)) = self.chans.get_mut(id.index()) else {
                continue;
            };
            n += c.raw.as_ref().map_or(0, |r| r.nets.bytes()) + c.missing.bytes();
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

    /// 把灌表时撑大、之后用不着的待发队列缩回去;拆开了的链尾补合上。分片线程闲下来时调,返回隔多久再来看;
    /// `None`:没有要收拾的。
    ///
    /// 整整 [`TIDY`] 内最多只用到八分之一才缩,而且留一倍余量:要再撑大,得先真的用到那么多,
    /// 所以持续有变化时不会缩了又涨。
    pub fn rest(&mut self, now: BTime) -> Option<Duration> {
        let back = self.give_back(now);
        let back = back.map(|t| Duration::from_micros((t.0 - now.0).max(1) as u64));
        match (self.tidy(now), back) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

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
            let used = s.peak.max(s.queued());
            for q in s.lines.iter_mut().map(|l| &mut l.q) {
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
mod tests {
    use super::*;
    use crate::rib::RibConfig;
    use smallvec::smallvec;

    /// 压力下完整下发占的时间不低于写定的份额,也不高;压力一过立刻全速。
    #[test]
    fn bulk_work_slows_by_a_fixed_factor() {
        let us = Duration::from_micros;
        for slow in [2, 4, 10] {
            for one in [30, 700, 3000] {
                let (mut p, mut now) = (BulkPace::default(), Instant::now());
                let (from, mut worked) = (now, Duration::ZERO);
                for _ in 0..1000 {
                    if let Some(d) = p.wait(slow, || now) {
                        now += d;
                    }
                    assert_eq!(p.wait(slow, || now), None);
                    now += us(one);
                    worked += us(one);
                    p.spend(slow, now, us(one));
                }
                let times = (now - from).as_secs_f64() / worked.as_secs_f64();
                assert!((times - slow as f64).abs() < 0.3, "{slow} {one} {times}");
            }
        }
        let (mut p, now) = (BulkPace::default(), Instant::now());
        p.spend(10, now, us(60_000));
        assert_eq!(p.wait(10, || now), Some(us(45_000)));
        assert_eq!(p.wait(1, || now), None);
        assert_eq!(p.wait(10, || now), None);
    }

    /// 保守模式收小批量,写内核的不收;真的有压力时谁都不例外。没设下限就什么都不变。
    #[test]
    fn conservative_mode_spares_the_kernel() {
        use PressureLevel::*;
        // (真实的内存级别, 下限, 普通的放慢几倍、在途几批, 写内核的同样两项)
        for (real, floor, plain, kernel) in [
            (Normal, Normal, (1, 8), (1, 8)),
            (Normal, Elevated, (2, 2), (1, 8)),
            (Elevated, Normal, (2, 2), (2, 2)),
            (Elevated, Elevated, (2, 2), (2, 2)),
            (High, Elevated, (4, 2), (4, 2)),
        ] {
            let mut s = bgp_shard(1);
            let p = peer(1, false);
            let h = track(&s, 1, 1);
            for k in 0..2000 {
                bgp(&mut s, k, &p, Some((&h, 1, 0)));
            }
            idle(&mut s);
            let q = [0, 1].map(|i| Arc::new(SubQueue::new(i, 1, 8, i == 1)));
            for x in &q {
                s.sub_start(x.clone(), T, ExportMode::Optimal, 1, 1);
            }
            s.rib.pressure.set(real, Normal);
            s.rib.pressure.set_floor(floor);
            let slow = [false, true].map(|k| slowdown(&s.rib.pressure, k));
            assert_eq!(slow, [plain.0, kernel.0]);
            let exempt = slow[0] > 1 && slow[1] <= 1;
            // 正歇着:只有写内核的、而且只因保守模式才歇的,照样下发
            for _ in 0..40 {
                s.drain(false, exempt, 0);
            }
            let out = |q: &SubQueue| std::iter::from_fn(|| q.pop()).count();
            assert_eq!(out(&q[0]), 0);
            assert_eq!(out(&q[1]), if exempt { 8 } else { 0 });
            for x in &s.subs {
                assert_eq!(x.is_some(), x.as_ref().is_some_and(|x| x.feed.is_some()));
            }
            // 没歇着:各压到各自的上限为止
            let mut s2 = s;
            for i in 0..2 {
                if let Some(x) = s2.subs[i].as_mut() {
                    x.stalled = false;
                    if !x.queued {
                        x.queued = true;
                        s2.ready.push_back(i as u32);
                    }
                }
            }
            for _ in 0..40 {
                s2.drain(true, exempt, 0);
            }
            assert_eq!(
                [out(&q[0]), out(&q[1])],
                [plain.1, kernel.1],
                "{real:?} {floor:?}"
            );
        }
    }

    /// 撑大的待发队列闲够了才缩;窗口里用得多的不缩,缩过之后用量不变也不再动。
    #[test]
    fn roomy_queues_shrink_only_after_a_quiet_window() {
        let mut s = bgp_shard(1);
        let q = Arc::new(SubQueue::new(0, 1, 8, false));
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
        sub!().lines[Lane::Rest as usize].q.reserve(1 << 20);
        s.account();
        // 没到时候
        assert!(s.rest(now(&s, 9)).is_some_and(|d| d.as_secs() == 1));
        assert!(sub!().lines[Lane::Rest as usize].q.capacity() >= 1 << 20);
        // 窗口里用到过四分之一:不缩,接着看
        sub!().peak = 1 << 18;
        assert!(s.rest(now(&s, 10)).is_some());
        assert!(sub!().lines[Lane::Rest as usize].q.capacity() >= 1 << 20);
        // 整个窗口最多用了 3 万:缩,但留一倍
        sub!().peak = 30_000;
        s.rest(now(&s, 20));
        let c = sub!().lines[Lane::Rest as usize].q.capacity();
        assert!((60_000..=130_000).contains(&c), "{c}");
        // 用量照旧,就不再动
        for k in 3..9 {
            sub!().peak = 30_000;
            s.rest(now(&s, k * 10));
            assert_eq!(sub!().lines[Lane::Rest as usize].q.capacity(), c);
        }
        // 彻底闲了:缩到底,也不用再醒
        assert_eq!(s.rest(now(&s, 100)), None);
        assert!(sub!().lines[Lane::Rest as usize].q.capacity() <= ROOMY);
        assert_eq!(s.rest(now(&s, 200)), None);
    }

    /// 不重不漏;而且不管删到哪一步,剩下的里面最靠前的一块都离开头不远。
    #[test]
    fn bulk_delete_order_is_scattered() {
        for blocks in [0, 1, 2, 3, 7, 64, 100, 997, 1000] {
            let span = blocks * 1024 + 5;
            let v: Vec<u32> = (0..span).map(|i| scatter(i, span, stride(span))).collect();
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
        tuned(|t| t.quantum = quantum)
    }
    fn tuned(f: impl FnOnce(&mut Tuning)) -> Shard {
        let mut cfg = RibConfig::new(Arc::new(Quiet));
        cfg.shards = 1;
        f(&mut cfg.tuning);
        let rib = Inner::build(cfg);
        let mut s = Shard::new(0, rib.clone());
        s.message(Msg::AddTable(
            T,
            Arc::new(TableConfig::new("t", NetType::Ip4)),
        ));
        let sh = Arc::new(ChannelShared::new(
            ChannelConfig::new(CH, ProtoId(0), "ipv4", T),
            ProtoClass::Static,
            0,
            1,
            Arc::default(),
        ));
        let lim = sh.limits();
        s.message(Msg::AddChannel(sh, lim));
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
            pins: Pins::default(),
        });
    }

    fn via(s: &mut Shard, k: u32, h: Option<&Arc<Host>>) {
        let mut a = RouteAttrs::new(RtsSource::Static, Dest::None, 100);
        a.recursive = h.map(|h| h.key.clone());
        let id = h.map_or(0, |h| h.id + 1);
        let attrs: Gifts = h
            .map(|h| Given {
                attrs: Arc::new(a),
                hash: id,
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
            pins: Pins::default(),
        });
    }

    /// 解析线程不动时,盖住下一跳的前缀反复变:排着的不随次数涨;它取走以后算出来的和现在的一样;
    /// 等着这些改动生效的,取走之前一个也不放行。
    #[test]
    fn a_flapping_cover_is_reported_once() {
        let mut s = single(16);
        let ip = |k: u32| match nth(k) {
            Net::Ip4(p) => IpAddr::V4(p.addr()),
            n => panic!("{n}"),
        };
        // 照解析线程的办法算
        let mut covers = std::collections::HashMap::new();
        let mut take = |s: &Shard| {
            let mut buf = Taken::default();
            s.rib.aux.take(&mut buf, 1, false);
            let n = buf.urgent.len();
            for x in buf.urgent {
                match x.m {
                    AuxMsg::Covers { ip, covers: c, .. } => {
                        covers.retain(|n: &Net, _| !n.covers(&Net::host(ip)));
                        covers.extend(c);
                    }
                    AuxMsg::Changed { net, cover, .. } => match cover {
                        Some(c) => drop(covers.insert(net, c)),
                        None => drop(covers.remove(&net)),
                    },
                    _ => {}
                }
            }
            (n, covers.clone())
        };
        let now = |s: &Shard| {
            let nets = &s.tab(T).nets;
            let of = |k| Some((nth(k), s.cover(T, nets.find(&nth(k))?)?));
            (0..3)
                .filter_map(of)
                .collect::<std::collections::HashMap<_, _>>()
        };
        for k in 0..2 {
            s.urgent(Urgent::Watch {
                table: T,
                ip: ip(k),
            });
        }
        take(&s);
        let mut x = 1u64;
        for round in 0..20u32 {
            let mut fences = Vec::new();
            for step in 0..3000u32 {
                x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                let (k, p) = ((x >> 33) as u32 % 3, 100 + (x >> 50) as u16 % 4);
                s.cause = s.rib.clock.now();
                match p {
                    100 => del_from(&mut s, k, 1),
                    p => put_from(&mut s, k, 1, p),
                }
                s.cause.clear();
                if step % 1000 == 500 {
                    fences.push(s.rib.clock.turn());
                    // 途中又开始跟踪一个:答复要排在后来的变化前面
                    s.urgent(Urgent::Watch {
                        table: T,
                        ip: ip(step / 1000),
                    });
                }
            }
            let ends = |f: &crate::wave::Pending| f.wait(Instant::now());
            assert!(!ends(&fences[0]), "还没取走就放行了");
            let (n, got) = take(&s);
            assert!(n <= 3 * 4 + 3, "第 {round} 轮排着 {n} 条");
            let mut want = now(&s);
            want.retain(|n, _| (0..3).any(|k| n.covers(&Net::host(ip(k)))));
            assert_eq!(got, want, "第 {round} 轮");
            assert!(fences.iter().all(ends), "取走了还不放行");
        }
        // 排着的只有这一条,前一次的起因没有别处拿着:并的时候丢了,等前一次的就提前放行
        s.cause = s.rib.clock.now();
        put_from(&mut s, 0, 1, 201);
        let first = s.rib.clock.turn();
        s.cause = s.rib.clock.now();
        put_from(&mut s, 0, 1, 202);
        s.cause.clear();
        assert!(!first.wait(Instant::now()), "后一次盖掉了前一次的起因");
        assert_eq!(take(&s).0, 1);
        assert!(first.wait(Instant::now()));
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
                    flow: None,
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

    /// 索引不漏:每条递归路由的前缀都在它的下一跳名下,条数也对。
    fn check_index(s: &Shard) {
        let mut live = std::collections::HashMap::new();
        let nets = &s.tab(T).nets;
        for n in (0..nets.top()).filter(|n| nets.live(*n)) {
            let mut r = nets.head(n);
            while r != NONE {
                let e = s.rtes.get(r);
                let h = s.attrs.ents.get(e.attr).host;
                *live.entry(h).or_insert(0u32) += 1;
                let u = &s.hosts[h as usize].users[0];
                assert!(u.nets.contains(&n));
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
                    flow: None,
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
                    let v = s.view(r);
                    assert_eq!(v.attrs.recursive.as_ref(), Some(&hosts[h].key));
                    assert_eq!(v.igp_metric, [5, 1][h]);
                }
            }
        }
    }

    // ---- 下一跳变化与更新交错:单线程固定调度,每次都一样 ----

    fn bgp_shard(quantum: usize) -> Shard {
        with_bgp(single(quantum))
    }
    fn with_bgp(mut s: Shard) -> Shard {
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
            flow: None,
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
            vrf: None,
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
    /// 外部对端。
    fn outer(id: u32) -> PeerRef {
        let mut p = (*peer(id, false).0).clone();
        (p.is_internal, p.is_interior, p.remote_as) = (false, false, 64497);
        PeerRef(Arc::new(p))
    }
    /// 来源 `id` 对第 `k` 个前缀的更新:走哪个下一跳、邻居 AS、MED;`None` 是撤销。
    fn bgp(s: &mut Shard, k: u32, p: &PeerRef, r: Option<(&Arc<Host>, u32, u32)>) {
        bgp_on(s, CH, k, p, r)
    }
    fn bgp_on(
        s: &mut Shard,
        ch: ChannelId,
        k: u32,
        p: &PeerRef,
        r: Option<(&Arc<Host>, u32, u32)>,
    ) {
        let m = bgp_msg(s, ch, k, p, r);
        s.message(m);
    }
    fn bgp_msg(
        s: &Shard,
        ch: ChannelId,
        k: u32,
        p: &PeerRef,
        r: Option<(&Arc<Host>, u32, u32)>,
    ) -> Msg {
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
                proto: ProtoId(ch.0),
                private: p.remote_id.0,
                global: p.remote_id.0,
            },
            class: ProtoClass::Bgp,
            kind,
            rejected: false,
            raw: RawPart::None,
        }];
        let at = BTime::now();
        Msg::Updates {
            ch,
            items,
            attrs,
            at,
            pins: Pins::default(),
        }
    }
    fn nth(k: u32) -> Net {
        Net::Ip4(Prefix4::masked((0x0a00_0000 | k << 8).into(), 24).unwrap())
    }
    /// 替查询筛:不带回来的照样计数;只要的那几个一个不少;每条都很贵时一步不久占,换一步接着走,不漏不重。
    #[test]
    fn sifting_counts_everything_in_short_steps() {
        const N: u32 = 9000;
        struct Slow(Duration);
        impl ClueSet for Slow {
            fn has(&self, n: &Net) -> bool {
                std::thread::sleep(self.0);
                *n == nth(7000)
            }
        }
        let mut s = bgp_shard(16);
        let (p, h) = (peer(1, false), track(&s, 1, 1));
        for k in 0..N {
            bgp(&mut s, k, &p, Some((&h, 1, 0)));
        }
        idle(&mut s);
        let sieve = |us| {
            let c = Clue::Set(Arc::new(Slow(Duration::from_micros(us))));
            Some(Arc::new(Sieve::of(vec![c])))
        };
        let mut walk = |sieve: Option<Arc<Sieve>>, page: Option<[u64; 64]>, most: u32| {
            let (mut at, mut got, mut sums) = (0, vec![], (0, 0));
            loop {
                let (to, rx) = std::sync::mpsc::channel();
                s.scan(Scan {
                    table: T,
                    pick: Pick::Within(None),
                    at,
                    max: 256,
                    proto: None,
                    primary: false,
                    filtered: false,
                    count_only: false,
                    store: Store::Table,
                    piped: None,
                    base: false,
                    sieve: sieve.clone(),
                    only: page.map(Box::new),
                    to,
                });
                let r = rx.recv().unwrap();
                got.extend(r.nets.iter().map(|n| n.net));
                sums = (sums.0 + r.routes, sums.1 + r.networks);
                match r.next {
                    Some(n) => {
                        assert!(n > at && n - at <= most, "{at} {n}");
                        at = n;
                    }
                    None => return (got, sums),
                }
            }
        };
        let all = (N as u64, N as u64);
        assert_eq!(walk(sieve(0), None, 4096), (vec![nth(7000)], all));
        // 每条 0.1 毫秒:头一次看钟就该停
        assert_eq!(walk(sieve(100), None, 64), (vec![nth(7000)], all));
        let mut page = [0; 64];
        (page[0], page[63]) = (1 << 5, 1 << 63);
        // 每一页都照这份:5、4095、4101、8191、8197
        let (got, sums) = walk(None, Some(page), 4096);
        let want = [5, 4095, 4101, 8191, 8197].map(nth);
        assert_eq!((got.as_slice(), sums), (want.as_slice(), all));
        // 两样都有:先看要不要,再筛
        page[(7000 & 4095) >> 6] |= 1 << (7000 & 63);
        let (got, sums) = walk(sieve(0), Some(page), 4096);
        assert_eq!((got.as_slice(), sums), ([nth(7000)].as_slice(), all));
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

    /// 一个取最优的订阅。
    fn follow(s: &mut Shard, window: u32) -> (usize, Arc<SubQueue>) {
        let q = Arc::new(SubQueue::new(0, 1, window, false));
        s.sub_start(q.clone(), T, ExportMode::Optimal, 1, 0);
        let id = s.subs.iter().position(|x| x.is_some()).unwrap();
        (id, q)
    }
    /// 一步里收得多,完整下发就跟着多发;几个对端合起来算,放不下的不挡别人,也不挡收。
    #[test]
    fn a_feed_keeps_up_with_what_comes_in() {
        const BATCH: usize = 128;
        // 更新一直从二号来,一直落选,不产生要发的变化
        let busy = |s: &mut Shard, n: u32, p: &PeerRef, h: &Arc<Host>| {
            let one = |k| Tagged::from(bgp_msg(s, CH, k, p, Some((h, 1, 1))));
            let mut buf = Taken {
                main: (0..n).map(one).collect(),
                ..Taken::default()
            };
            s.step(&mut buf);
        };
        // (几个对端, 收几条, 其中一个卡住, 这一步各发几批)
        for (peers, got, stuck, want) in [
            (1, 0, false, vec![1]),
            (1, 100, false, vec![1]),
            (1, 512, false, vec![4]),
            (1, 4000, false, vec![16]),
            (4, 1024, false, vec![2; 4]),
            (4, 1025, false, vec![3, 2, 2, 2]),
            (16, 1024, false, vec![1; 16]),
            (2, 640, true, vec![0, 5]),
            (1, 1024, true, vec![0]),
        ] {
            let mut s = bgp_shard(512);
            let (p, late) = (peer(1, false), peer(2, false));
            let h = track(&s, 1, 1);
            for k in 0..20_000 {
                bgp(&mut s, k, &p, Some((&h, 1, 0)));
            }
            idle(&mut s);
            let q: Vec<_> = (0..peers)
                .map(|i| Arc::new(SubQueue::new(i, 1, 8, false)))
                .collect();
            for x in &q {
                s.sub_start(x.clone(), T, ExportMode::Optimal, 1, 1);
                // 没有通道的是 ROA 快照,一次发满窗口
                s.subs[x.id as usize].as_mut().unwrap().ch = Some(ChannelId(9));
            }
            if stuck {
                // 头一个从不取,压满为止
                for _ in 0..10 {
                    s.step(&mut Taken::default());
                    for x in &q[1..] {
                        while x.pop().is_some() {}
                    }
                }
            }
            let stood = if stuck { 8 } else { 0 };
            busy(&mut s, got, &late, &h);
            let mut sent: Vec<usize> = Vec::new();
            for (i, x) in q.iter().enumerate() {
                let v: Vec<usize> = std::iter::from_fn(|| x.pop())
                    .map(|b| b.1.items.len())
                    .collect();
                assert!(v.iter().all(|n| *n == BATCH), "{v:?}");
                sent.push(v.len() - if i == 0 { stood } else { 0 });
            }
            assert_eq!(sent, want, "{peers} {got} {stuck}");
            // 收的一条没落下
            let c = s.chans[0].as_ref().unwrap();
            assert_eq!(c.l.sh.stats[0].imp_routes.load(Relaxed), 20_000 + got);
        }
    }

    /// 多压的:对方堵住一秒就收回,下发退回去,最后一条不少、不重;收回的里有变了的,以变后的为准。
    /// 内存紧就不多压,已经多压的马上收回。还在取的不收。
    #[test]
    fn what_is_sent_ahead_comes_back() {
        const N: u32 = 5000;
        for how in ["堵住", "内存紧", "在取", "一开始就紧", "发到结尾"] {
            let n = if how == "发到结尾" { 1900 } else { N };
            let mut s = bgp_shard(512);
            let (p, late) = (peer(1, false), peer(2, false));
            let h = track(&s, 1, 1);
            for k in 0..n {
                bgp(&mut s, k, &p, Some((&h, 1, 0)));
            }
            idle(&mut s);
            let q = Arc::new(SubQueue::new(0, 1, 8, false));
            s.sub_start(q.clone(), T, ExportMode::Optimal, 1, 7);
            s.subs[0].as_mut().unwrap().ch = Some(ChannelId(9));
            let tight = |s: &Shard| {
                s.rib
                    .pressure
                    .set(PressureLevel::Elevated, PressureLevel::Normal)
            };
            if how == "一开始就紧" {
                tight(&s);
            }
            for _ in 0..3 {
                let one = |k| Tagged::from(bgp_msg(&s, CH, k, &late, Some((&h, 1, 1))));
                let mut buf = Taken {
                    main: (0..1024).map(one).collect(),
                    ..Taken::default()
                };
                s.step(&mut buf);
            }
            let first = if how == "一开始就紧" { 0 } else { 8 };
            // 1900 条是 15 批
            let first = if how == "发到结尾" { 7 } else { first };
            assert_eq!(q.extra(0).0, first, "{how}");
            let mut got: Vec<(u32, bool)> = Vec::new();
            let mut ends = 0;
            let mut take = |s: &mut Shard, most: usize| {
                for _ in 0..most {
                    let Some((_, b, wake, _)) = q.pop() else {
                        return false;
                    };
                    ends += usize::from(b.feed_end == Some(7));
                    got.extend(b.items.iter().map(|i| (i.id, !i.routes.is_empty())));
                    q.taken(b.items.len());
                    if wake {
                        s.urgent(Urgent::Ready(0));
                    }
                }
                true
            };
            let now = BTime::now().0;
            // 刚压的不收
            s.give_back(BTime(now + AHEAD_LOOK * 2));
            assert_eq!(q.extra(0).0, first, "{how}");
            match how {
                "内存紧" => tight(&s),
                "在取" => assert!(take(&mut s, 1)),
                _ => {}
            }
            s.give_back(BTime(now + 3 * AHEAD_STUCK));
            let left = if how == "在取" { 7 } else { 0 };
            assert_eq!(q.extra(0).0, left, "{how}");
            assert_eq!(q.waiting() as u32, n - if how == "在取" { 128 } else { 0 });
            // 收回的那段里撤一条、换一条
            if how == "堵住" {
                bgp(&mut s, 1500, &late, None);
                bgp(&mut s, 1500, &p, None);
                bgp(&mut s, 1600, &p, Some((&h, 1, 0)));
            }
            loop {
                let more = s.step(&mut Taken::default());
                let some = take(&mut s, usize::MAX);
                if more == Next::Idle && !some && s.ready.is_empty() {
                    break;
                }
            }
            assert_eq!(ends, 1, "{how}");
            assert_eq!(q.waiting(), 0, "{how}");
            let mut last: HashMap<u32, bool> = HashMap::default();
            let mut twice = 0;
            for (id, on) in &got {
                twice += usize::from(last.insert(*id, *on).is_some());
            }
            let on = last.values().filter(|x| **x).count() as u32;
            assert_eq!(on, n - u32::from(how == "堵住"), "{how}");
            assert_eq!(twice, 0, "{how}");
        }
    }

    /// 不收三号对端来的。
    struct NoThird;
    impl ExportPolicy for NoThird {
        fn never(&self, _: ProtoId, p: Option<&PeerRef>) -> bool {
            p.is_some_and(|p| p.0.remote_id.0 == 3)
        }
    }
    /// 随手改、删、加、换规则重发,对端走走停停,随时收回多压的:最后对端手里的正好是表里现在该给它的。
    #[test]
    fn taking_back_at_random_loses_nothing() {
        const N: u32 = 900;
        let (mut taken, mut pinned) = (0, 0);
        for seed in 1..=400u64 {
            let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let mut rnd = |n: u32| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 20) as u32 % n
            };
            let mut s = with_bgp(tuned(|t| (t.quantum, t.export_batch) = (64, 16)));
            let who = [1, 2, 3].map(|i| peer(i, false));
            let h = track(&s, 1, 1);
            let mut cfg = ChannelConfig::new(ChannelId(9), ProtoId(9), "ipv4", T);
            cfg.out_filter = FilterSpec::Accept;
            let sh = Arc::new(ChannelShared::new(
                cfg,
                ProtoClass::Bgp,
                0,
                1,
                Arc::default(),
            ));
            let lim = sh.limits();
            s.message(Msg::AddChannel(sh, lim));
            for k in 0..N {
                bgp(
                    &mut s,
                    k,
                    &who[(k / 200 % 2 * 2) as usize],
                    Some((&h, 1, 0)),
                );
            }
            idle(&mut s);
            let q = Arc::new(SubQueue::new(0, 1, 4, false));
            let mut feed = 1;
            s.sub_start(q.clone(), T, ExportMode::Optimal, 1, feed);
            s.subs[0].as_mut().unwrap().ch = Some(ChannelId(9));
            s.set_gate(0);
            let mut third = true;
            let mut has: HashMap<Net, u32> = HashMap::default();
            let mut take = |s: &mut Shard, most: u32| {
                for _ in 0..most {
                    let Some((_, b, wake, _)) = q.pop() else {
                        return;
                    };
                    for i in &b.items {
                        match i.routes.first() {
                            None => has.remove(&i.net),
                            Some(r) => match b.attrs[r.at as usize].0.get(AttrCode::BGP_MED) {
                                Some(AttrRef::U32(m)) => has.insert(i.net, m),
                                _ => panic!(),
                            },
                        };
                    }
                    q.taken(b.items.len());
                    if wake {
                        s.urgent(Urgent::Ready(0));
                    }
                }
            };
            for _ in 0..120 {
                let k = rnd(N + 200);
                match rnd(12) {
                    0 | 1 => {
                        let med = rnd(4);
                        bgp(&mut s, k, &who[rnd(3) as usize], Some((&h, 1, med)))
                    }
                    2 => {
                        for i in 0..rnd(80) {
                            who.iter().for_each(|w| bgp(&mut s, k + i, w, None));
                        }
                    }
                    3 => take(&mut s, rnd(6)),
                    4 | 5 => {
                        let was = q.extra(0).0;
                        s.back_at = s.back_at.map(|_| BTime(0));
                        s.give_back(BTime(BTime::now().0 + 3 * AHEAD_STUCK));
                        taken += was - q.extra(0).0;
                    }
                    6 if rnd(4) == 0 => {
                        third = !third;
                        let policy: Arc<dyn ExportPolicy> = match third {
                            true => Arc::new(NoPolicy),
                            false => Arc::new(NoThird),
                        };
                        let g = s.subs[0].as_mut().unwrap().gate.as_mut().unwrap();
                        g.policy = policy;
                        *g.memo.borrow_mut() = None;
                        feed += 1;
                        s.sub_start(q.clone(), T, ExportMode::Optimal, 1, feed);
                    }
                    _ => {
                        let at = rnd(N);
                        let one =
                            |i| Tagged::from(bgp_msg(&s, CH, at + i, &who[1], Some((&h, 1, 9))));
                        let mut buf = Taken {
                            main: (0..rnd(200)).map(one).collect(),
                            ..Taken::default()
                        };
                        s.step(&mut buf);
                    }
                }
                pinned += u32::from(s.subs[0].as_ref().unwrap().pinned);
            }
            loop {
                let next = s.step(&mut Taken::default());
                let some = !q.is_empty();
                take(&mut s, u32::MAX);
                if next == Next::Idle && !some && s.ready.is_empty() {
                    break;
                }
            }
            let mut want: HashMap<Net, u32> = HashMap::default();
            for n in 0..s.tab(T).nets.top() {
                let r = match s.tab(T).nets.live(n) {
                    true => s.tab(T).nets.head(n),
                    false => NONE,
                };
                if !s.valid(r) || !third && s.src(r).src.global == 3 {
                    continue;
                }
                if let Some(AttrRef::U32(m)) =
                    s.attrs.arc(s.rtes.get(r).attr).get(AttrCode::BGP_MED)
                {
                    want.insert(s.tab(T).nets.net(n), m);
                }
            }
            let odd = has.iter().filter(|x| want.get(x.0) != Some(x.1)).count();
            assert_eq!((odd, has.len()), (0, want.len()), "种子 {seed}");
            assert_eq!(q.waiting(), 0, "种子 {seed}");
        }
        // 真的收回过、也真的遇到过收不回的
        assert!(taken > 200 && pinned > 200, "{taken} {pinned}");
    }

    /// 整表重发到一半、对端堵住,多压的收回去再走一遍:对端最后手里的必须正好是现在该有的,该撤的一条不能漏;
    /// 收回之后、重走到之前又变了、删了、编号被别的前缀占了也一样。等"之前排着的都送完"的标记和隔断不能提前到。
    #[test]
    fn taking_back_loses_nothing() {
        const N: u32 = 4000;
        // 对端手里有什么:照收到的次序走
        #[derive(Default)]
        struct Far {
            has: HashMap<u32, u32>,
            /// 标记、隔断到的时候手里有几条。
            told: Vec<usize>,
        }
        impl Far {
            fn take(&mut self, s: &mut Shard, q: &SubQueue) {
                while let Some((_, b, wake, _)) = q.pop() {
                    for i in &b.items {
                        let Net::Ip4(p) = i.net else { panic!() };
                        let k = u32::from(p.addr()) >> 8 & 0xffff;
                        match i.routes.first() {
                            None => self.has.remove(&k),
                            Some(r) => match b.attrs[r.at as usize].0.get(AttrCode::BGP_MED) {
                                Some(AttrRef::U32(m)) => self.has.insert(k, m),
                                _ => panic!(),
                            },
                        };
                    }
                    if b.mark.is_some() || b.bar.is_some() {
                        self.told.push(self.has.len());
                    }
                    q.taken(b.items.len());
                    if wake {
                        s.urgent(Urgent::Ready(0));
                    }
                }
            }
            fn all(&mut self, s: &mut Shard, q: &SubQueue) {
                loop {
                    let next = s.step(&mut Taken::default());
                    let some = !q.is_empty();
                    self.take(s, q);
                    if next == Next::Idle && !some && s.ready.is_empty() {
                        return;
                    }
                }
            }
        }
        let mut bad = Vec::new();
        for how in ["规则收紧", "收紧一半", "换属性", "标记", "隔断"] {
            let mut s = bgp_shard(512);
            let (p, late) = (peer(1, false), peer(2, false));
            let h = track(&s, 1, 1);
            let mut cfg = ChannelConfig::new(ChannelId(9), ProtoId(9), "ipv4", T);
            cfg.out_filter = FilterSpec::Accept;
            let sh = Arc::new(ChannelShared::new(
                cfg,
                ProtoClass::Bgp,
                0,
                1,
                Arc::default(),
            ));
            let lim = sh.limits();
            s.message(Msg::AddChannel(sh, lim.clone()));
            // 标记、隔断要在整表都压进去之后才放
            let n = if matches!(how, "标记" | "隔断") {
                1900
            } else {
                N
            };
            let q = Arc::new(SubQueue::new(0, 1, 8, false));
            // 后一半从三号来
            let third = peer(3, false);
            let half = |k: u32| how == "收紧一半" && (1500..5000).contains(&k);
            let from = |k: u32| if half(k) { &third } else { &p };
            for k in 0..n {
                bgp(&mut s, k, from(k), Some((&h, 1, 0)));
            }
            idle(&mut s);
            s.sub_start(q.clone(), T, ExportMode::Optimal, 1, 1);
            s.subs[0].as_mut().unwrap().ch = Some(ChannelId(9));
            s.set_gate(0);
            let mut far = Far::default();
            if n == N {
                far.all(&mut s, &q);
                assert_eq!(far.has.len(), N as usize);
                match how {
                    "规则收紧" => {
                        // 过滤器只收中了线索的,而一条线索都没有:全部就地挡下
                        s.subs[0].as_mut().unwrap().gate.as_mut().unwrap().want = Some(0);
                    }
                    "收紧一半" => {
                        s.subs[0].as_mut().unwrap().gate.as_mut().unwrap().policy =
                            Arc::new(NoThird);
                    }
                    _ => {
                        for k in 0..n {
                            bgp(&mut s, k, &p, Some((&h, 1, 5)));
                        }
                    }
                }
                // 重发整表
                s.sub_start(q.clone(), T, ExportMode::Optimal, 1, 2);
            }
            for _ in 0..3 {
                let one = |k| Tagged::from(bgp_msg(&s, CH, k, &late, Some((&h, 1, 9))));
                let mut buf = Taken {
                    main: (0..1024).map(one).collect(),
                    ..Taken::default()
                };
                s.step(&mut buf);
            }
            // 全是撤销的收不回来,就不许多压;别的要多压了才测得到
            assert_eq!(q.extra(0).0 > 0, how != "规则收紧", "{how}");
            let hold = |s: &mut Shard, bar| {
                let due = s.subs[0].as_ref().unwrap().lines.each_ref();
                let due = due.map(|l| l.popped + l.q.len() as u64);
                let s = s.subs[0].as_mut().unwrap();
                let (id, feed) = (42, None);
                s.marks.push_back(Mark { id, bar, due, feed });
            };
            match how {
                "标记" => s.message(Msg::Mark(0, 42)),
                "隔断" => hold(&mut s, Some(lim)),
                _ => {}
            }
            s.give_back(BTime(BTime::now().0 + 3 * AHEAD_STUCK));
            let mut want: HashMap<u32, u32> = (0..n).map(|k| (k, 0)).collect();
            if n == N {
                // 送过的、收回的、还没走到的,各挑几条:一条删掉,一条换新的;再加几条新前缀,会占用删掉的编号
                for k in [10, 1030, 1500, 1900, 3000] {
                    bgp(&mut s, k, &late, None);
                    bgp(&mut s, k, from(k), None);
                    bgp(&mut s, k + 1, from(k + 1), Some((&h, 1, 7)));
                    bgp(&mut s, k + 5000, &p, Some((&h, 1, 7)));
                    s.step(&mut Taken::default());
                }
                want = match how {
                    "规则收紧" => HashMap::default(),
                    _ => (0..n).map(|k| (k, 5)).collect(),
                };
                if how == "收紧一半" {
                    want = (0..1500).map(|k| (k, 0)).collect();
                }
                if how != "规则收紧" {
                    for k in [10, 1030, 1500, 1900, 3000] {
                        want.remove(&k);
                        if !half(k + 1) {
                            want.insert(k + 1, 7);
                        }
                        want.insert(k + 5000, 7);
                    }
                }
            } else {
                s.subs[0].as_mut().unwrap().barred = false;
            }
            far.all(&mut s, &q);
            if how == "隔断" {
                s.urgent(Urgent::Unbar(0, 1));
                far.all(&mut s, &q);
            }
            let odd = far.has.iter().filter(|x| want.get(x.0) != Some(x.1));
            let odd = odd.count();
            if odd > 0 || far.has.len() != want.len() {
                let (has, want) = (far.has.len(), want.len());
                bad.push(format!(
                    "{how}:手里 {has} 条,该有 {want} 条,多出或不对 {odd} 条"
                ));
            }
            if n != N && far.told != [n as usize] {
                bad.push(format!("{how}:该等 {n} 条都到了才报,实际 {:?}", far.told));
            }
        }
        assert!(bad.is_empty(), "{bad:#?}");
    }

    /// 前缀排在哪条队里,没排着为 `None`。
    fn lane_of(s: &Shard, sub: usize, k: u32) -> Option<Lane> {
        let n = s.tab(T).nets.find(&nth(k))?;
        let sub = s.subs[sub].as_ref().unwrap();
        let on = |l: &Lane| sub.lines[*l as usize].has.test(n);
        [Lane::Vital, Lane::First, Lane::Inner]
            .into_iter()
            .find(on)
            .or(sub.pending.test(n).then_some(Lane::Rest))
    }

    /// 内核里现在那条的下一跳还有没有人收:没人收了的排急的那条队,有没有别的顶上都一样;
    /// 还走得通的(来了更好的、只换了属性)照平常排。官方每条即写,没有先后之分。
    #[test]
    fn a_dead_next_hop_is_replaced_first() {
        use Lane::*;
        // (第几个对端, 走第几个下一跳, MED);下一跳为空是撤销。同一个邻居 AS,先比 MED 再比度量
        type Step = (u32, Option<usize>, u32);
        // 一开始一号走 0、MED 1,二号走 1、MED 5,都已经送出去;`sent` 为假是还没送过
        let cases: [(&str, bool, &[Step], Option<Lane>); 15] = [
            ("最优撤了,有备份", true, &[(1, None, 0)], Some(First)),
            (
                "两条先后都撤了",
                true,
                &[(2, None, 0), (1, None, 0)],
                Some(First),
            ),
            (
                "最优换了下一跳,仍最优",
                true,
                &[(1, Some(2), 1)],
                Some(First),
            ),
            ("最优换了下一跳,让位", true, &[(1, Some(2), 9)], Some(First)),
            ("最优只换属性", true, &[(1, Some(0), 2)], Some(Rest)),
            ("最优只换属性,让位", true, &[(1, Some(0), 9)], Some(Rest)),
            ("来了更好的", true, &[(3, Some(2), 0)], Some(Rest)),
            ("撤的是落选的", true, &[(2, None, 0)], None),
            ("落选的换下一跳", true, &[(2, Some(2), 5)], None),
            // 更好的还排着没送,内核里仍是一号那条
            (
                "更好的排着时,内核里那条撤了",
                true,
                &[(3, Some(2), 0), (1, None, 0)],
                Some(First),
            ),
            (
                "更好的排着时,内核里那条换了下一跳",
                true,
                &[(3, Some(2), 0), (1, Some(3), 1)],
                Some(First),
            ),
            (
                "更好的排着时,内核里那条只换属性",
                true,
                &[(3, Some(2), 0), (1, Some(0), 2)],
                Some(Rest),
            ),
            (
                "更好的排着又撤了,回到原来那条",
                true,
                &[(3, Some(2), 0), (3, None, 0)],
                Some(First),
            ),
            (
                "让位排着时,内核里那条撤了",
                true,
                &[(1, Some(0), 9), (1, None, 0)],
                Some(First),
            ),
            ("从没送过,撤的是落选的", false, &[(2, None, 0)], Some(Rest)),
        ];
        let mut wrong = vec![];
        let both = [true, false].map(|x| cases.map(|c| (x, c)));
        for (inner, (what, sent, steps, want)) in both.into_iter().flatten() {
            let mut s = bgp_shard(1);
            let hosts: Vec<_> = (0..4).map(|k| track(&s, k, 1)).collect();
            let one = |i| if inner { peer(i, false) } else { outer(i) };
            let peers: Vec<_> = (0..4).map(one).collect();
            // 平常的:内部对端学来的单独一条队
            let want = want.map(|l| if l == Rest && inner { Inner } else { l });
            let (id, q) = follow(&mut s, 8);
            idle(&mut s);
            bgp(&mut s, 0, &peers[1], Some((&hosts[0], 1, 1)));
            bgp(&mut s, 0, &peers[2], Some((&hosts[1], 1, 5)));
            if sent {
                idle(&mut s);
                while q.pop().is_some() {}
                assert_eq!(lane_of(&s, id, 0), None);
            }
            for &(p, h, med) in steps {
                let r = h.map(|h| (&hosts[h], 1, med));
                bgp(&mut s, 0, &peers[p as usize], r);
            }
            let got = lane_of(&s, id, 0);
            if got != want {
                wrong.push(format!("{what}(内部 {inner}):排在 {got:?},该是 {want:?}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// 标签一直有路由用着,送来的次数只加不减:过了 32 位,最后也要一次不差地还清。
    #[test]
    fn owed_labels_are_counted_past_32_bits() {
        #[derive(Default)]
        struct Back(std::sync::Mutex<Vec<(u32, u64)>>);
        impl Labels for Back {
            fn assign(
                &self,
                _: &Net,
                _: u32,
                _: &RouteAttrs,
                _: bool,
            ) -> Result<Option<rbird_core::mpls::Assigned>, rbird_core::mpls::LabelError>
            {
                Ok(None)
            }
            fn give_back(&self, l: &[(u32, u64)]) {
                self.0.lock().unwrap().extend_from_slice(l);
            }
        }
        const LAB: ChannelId = ChannelId(1);
        let (mut s, back) = (single(64), Arc::new(Back::default()));
        let mut cfg = ChannelConfig::new(LAB, ProtoId(0), "ipv4", T);
        cfg.labels = Some(back.clone());
        let sh = ChannelShared::new(cfg, ProtoClass::Static, 1, 1, Arc::default());
        let sh = Arc::new(sh);
        let lim = sh.limits();
        s.message(Msg::AddChannel(sh, lim));
        let send = |s: &mut Shard, pref: Option<u16>| {
            let attrs: Gifts = (pref.into_iter())
                .map(|p| {
                    let mut a = RouteAttrs::new(RtsSource::Static, Dest::Blackhole, p);
                    a.hold_label(1000);
                    Given {
                        attrs: Arc::new(a),
                        hash: p as u32,
                        host: None,
                    }
                })
                .collect();
            let kind = route_or_not(&attrs);
            s.message(Msg::Updates {
                ch: LAB,
                items: smallvec![Item {
                    net: nth(0),
                    hash: s.rib.seeds.net(&nth(0)),
                    src: RouteSrc {
                        proto: ProtoId(0),
                        private: 0,
                        global: 1,
                    },
                    class: ProtoClass::Static,
                    kind,
                    rejected: false,
                    raw: RawPart::None,
                }],
                attrs,
                at: BTime::now(),
                pins: Pins::default(),
            });
            idle(s);
        };
        send(&mut s, Some(100));
        s.labels.of.get_mut(&(LAB.0, 1000)).unwrap().owed = u32::MAX as _;
        send(&mut s, Some(101));
        assert!(back.0.lock().unwrap().is_empty());
        send(&mut s, None);
        assert_eq!(*back.0.lock().unwrap(), [(1000, 1 << 32)]);
    }

    /// 会话断开,成批切到备份:一条都不排在平常那条队里。
    #[test]
    fn a_lost_session_moves_everything_to_its_backup_first() {
        const N: u32 = 500;
        let back = ChannelId(1);
        let mut s = bgp_shard(64);
        let sh = Arc::new(ChannelShared::new(
            ChannelConfig::new(back, ProtoId(1), "ipv4", T),
            ProtoClass::Bgp,
            1,
            1,
            Arc::default(),
        ));
        let lim = sh.limits();
        s.message(Msg::AddChannel(sh, lim));
        let (a, b) = (track(&s, 1, 1), track(&s, 2, 1));
        let (p1, p2) = (peer(1, false), peer(2, false));
        let (id, q) = follow(&mut s, 10_000);
        for k in 0..N {
            bgp(&mut s, k, &p1, Some((&a, 1, 1)));
            bgp_on(&mut s, back, k, &p2, Some((&b, 1, 5)));
        }
        idle(&mut s);
        while q.pop().is_some() {}
        let popped = |s: &Shard| {
            s.subs[id]
                .as_ref()
                .unwrap()
                .lines
                .each_ref()
                .map(|l| l.popped)
        };
        let was = popped(&s);
        s.flush(CH, None);
        idle(&mut s);
        assert!((0..N).all(|k| best(&s, k) == Some(2)));
        let mut got = 0;
        while let Some((_, b, ..)) = q.pop() {
            got += b.items.iter().filter(|i| i.routes.len() == 1).count();
        }
        assert_eq!(got, N as usize);
        let now = popped(&s);
        let by = |l: Lane| now[l as usize] - was[l as usize];
        let slow = by(Lane::Inner) + by(Lane::Rest);
        assert_eq!((by(Lane::First), slow), (N as u64, 0));
    }

    /// (第几个前缀, 最优的来源和 MED);撤销为 `None`。
    type Got = (u32, Option<(u32, u32)>);

    /// 取一批,照真的取法把分片叫醒。
    fn grab(s: &mut Shard, id: usize, q: &SubQueue) -> Option<Vec<Got>> {
        idle(s);
        let (_, b, wake, _) = q.pop()?;
        if wake {
            s.urgent(Urgent::Ready(id as u32));
        }
        let one = |i: &NetState| {
            let Net::Ip4(p) = i.net else { panic!() };
            let best = i.routes.first().map(|r| {
                let med = match b.attrs[r.at as usize].0.get(AttrCode::BGP_MED) {
                    Some(AttrRef::U32(m)) => m,
                    _ => 0,
                };
                (r.src.global, med)
            });
            (u32::from(p.addr()) >> 8 & 0xffff, best)
        };
        Some(b.items.iter().map(one).collect())
    }
    fn grab_all(s: &mut Shard, id: usize, q: &SubQueue) -> Vec<Got> {
        let mut v = vec![];
        while let Some(x) = grab(s, id, q) {
            v.extend(x);
        }
        v
    }

    /// 订阅一个,空表的完整下发先走完:途中到的前缀会再送一遍,数起来就不准了。
    fn fed(s: &mut Shard, window: u32) -> (usize, Arc<SubQueue>) {
        let (id, q) = follow(s, window);
        assert!(grab_all(s, id, &q).is_empty());
        (id, q)
    }

    /// 外部整表积压着,后到的一条内部路由不排在它后面。
    #[test]
    fn an_inner_route_passes_a_big_outer_backlog() {
        const N: u32 = 5000;
        let mut s = bgp_shard(64);
        let h = track(&s, 1, 1);
        let (out, inn) = (outer(1), peer(2, false));
        let (id, q) = fed(&mut s, 2);
        for k in 0..N {
            bgp(&mut s, k, &out, Some((&h, 1, 1)));
        }
        idle(&mut s);
        bgp(&mut s, N, &inn, Some((&h, 1, 1)));
        assert_eq!(lane_of(&s, id, N), Some(Lane::Inner));
        let v = grab_all(&mut s, id, &q);
        assert_eq!(v.len(), N as usize + 1);
        let at = v.iter().position(|x| x.0 == N).unwrap();
        // 已经组好的两批改不了,之后头一批就有它
        let limit = 3 * s.rib.tuning.export_batch;
        assert!(at < limit, "排在第 {at} 个");
    }

    /// 哪条队送来整张表,别的都还在前进,最后一条不少。
    #[test]
    fn no_lane_starves() {
        use Lane::*;
        const N: u32 = 4000;
        let mut s = bgp_shard(64);
        let (a, b) = (track(&s, 1, 1), track(&s, 2, 1));
        let (out, inn) = (outer(1), peer(2, false));
        let (id, q) = fed(&mut s, 2);
        // 第三段先送出去,再撤掉
        for k in 2 * N..3 * N {
            bgp(&mut s, k, &out, Some((&a, 1, 1)));
        }
        assert_eq!(grab_all(&mut s, id, &q).len(), N as usize);
        for k in 0..N {
            bgp(&mut s, k, &out, Some((&a, 1, 1)));
            bgp(&mut s, N + k, &inn, Some((&b, 1, 1)));
            bgp(&mut s, 2 * N + k, &out, None);
            put(&mut s, 3 * N + k);
        }
        for (k, l) in [(0, Rest), (N, Inner), (2 * N, First), (3 * N, Vital)] {
            assert_eq!(lane_of(&s, id, k + N - 1), Some(l));
        }
        let v = grab_all(&mut s, id, &q);
        assert_eq!(v.len(), 4 * N as usize);
        let of = |v: &[(u32, _)], k| v.iter().filter(|x| x.0 / N == k).count();
        // 四条都满着时:每十六个里各至少这么多
        for (k, least) in [(0, 2), (1, 1), (2, 12), (3, 1)] {
            let n = of(&v[..1600], k);
            assert!(n + 8 >= 100 * least, "第 {k} 段头 1600 个里只有 {n} 个");
        }
    }

    /// 同一前缀先后落在不同的队里:只送最新的样子,一次;旧的不会后到。
    #[test]
    fn a_prefix_in_two_lanes_is_sent_once_and_latest() {
        const N: u32 = 1000;
        let mut s = bgp_shard(64);
        let h = track(&s, 1, 1);
        let (out, inn) = (outer(1), peer(2, false));
        let (id, q) = fed(&mut s, 1);
        for k in 0..N {
            bgp(&mut s, k, &out, Some((&h, 1, 1)));
        }
        idle(&mut s);
        let k = N - 1;
        // 外部的撤了,换成内部的,内部的又改两次
        bgp(&mut s, k, &inn, Some((&h, 1, 5)));
        bgp(&mut s, k, &out, None);
        bgp(&mut s, k, &inn, Some((&h, 1, 6)));
        bgp(&mut s, k, &inn, Some((&h, 1, 7)));
        // 反过来:先内部,再被外部的盖过
        bgp(&mut s, N, &inn, Some((&h, 1, 5)));
        bgp(&mut s, N, &out, Some((&h, 1, 1)));
        let v = grab_all(&mut s, id, &q);
        let of = |k| {
            v.iter()
                .filter(|x| x.0 == k)
                .map(|x| x.1)
                .collect::<Vec<_>>()
        };
        assert_eq!(of(k), [Some((2, 7))]);
        assert_eq!(of(N), [Some((1, 1))]);
        assert_eq!(v.len(), N as usize + 1);
    }

    /// 排着时撤销:没送过的不必送;送过的一定撤,而且之后不会再冒出旧的。
    #[test]
    fn a_withdrawal_overtakes_what_it_cancels() {
        const N: u32 = 1000;
        let mut s = bgp_shard(64);
        let h = track(&s, 1, 1);
        let (out, inn) = (outer(1), peer(2, false));
        let (id, q) = fed(&mut s, 1);
        bgp(&mut s, N, &inn, Some((&h, 1, 1)));
        assert_eq!(grab_all(&mut s, id, &q), [(N, Some((2, 1)))]);
        for k in 0..N {
            bgp(&mut s, k, &out, Some((&h, 1, 1)));
        }
        idle(&mut s);
        // 送过的:改一次(排进 `Inner`),再撤
        bgp(&mut s, N, &inn, Some((&h, 1, 2)));
        bgp(&mut s, N, &inn, None);
        assert_eq!(lane_of(&s, id, N), Some(Lane::First));
        // 没送过的:来了又走
        bgp(&mut s, N + 1, &inn, Some((&h, 1, 1)));
        bgp(&mut s, N + 1, &inn, None);
        // 撤了又来
        bgp(&mut s, N + 2, &inn, Some((&h, 1, 1)));
        bgp(&mut s, N + 2, &inn, None);
        bgp(&mut s, N + 2, &inn, Some((&h, 1, 3)));
        let v = grab_all(&mut s, id, &q);
        let of = |k| {
            v.iter()
                .filter(|x| x.0 == k)
                .map(|x| x.1)
                .collect::<Vec<_>>()
        };
        assert_eq!(of(N), [None]);
        assert!(of(N + 1).iter().all(Option::is_none), "{:?}", of(N + 1));
        assert_eq!(of(N + 2), [Some((2, 3))]);
    }

    /// 内外两个来源随机宣告、改、撤,边改边取:取的一方照收到的次序记账,最后和表里的最优逐条相同。
    #[test]
    fn random_changes_end_up_as_the_table() {
        for seed in 1..=20u64 {
            let mut s = bgp_shard(8);
            let hosts = [track(&s, 1, 1), track(&s, 2, 1)];
            let peers = [outer(1), peer(2, false)];
            let (id, q) = fed(&mut s, 2);
            let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let mut roll = |n: u64| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 20) % n
            };
            let mut has = HashMap::new();
            let mut note = |v: Vec<Got>| {
                for (k, r) in v {
                    match r {
                        Some(r) => has.insert(k, r),
                        None => has.remove(&k),
                    };
                }
            };
            for med in 0..6000 {
                let (k, p) = (roll(300) as u32, roll(2) as usize);
                let h = &hosts[roll(2) as usize];
                let r = (roll(4) > 0).then_some((h, 1, med));
                bgp(&mut s, k, &peers[p], r);
                if roll(200) == 0 {
                    note(grab(&mut s, id, &q).unwrap_or_default());
                }
            }
            note(grab_all(&mut s, id, &q));
            for k in 0..300 {
                assert_eq!(
                    has.get(&k).map(|r| r.0),
                    best(&s, k),
                    "种子 {seed},第 {k} 个"
                );
            }
        }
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
                let v = s.view(r);
                got.push((v.src.global, v.attrs.preference));
                r = s.rtes.next(r);
            }
            got.sort_unstable();
            assert_eq!(got, [(1, if k == 7 { 300 } else { 101 }), (2, 102)], "{k}");
        }
        for src in 1..=2 {
            (0..1000).for_each(|k| del_from(&mut s, k, src));
        }
        assert_eq!((count(&s), s.attrs.ents.len()), ((0, 0), 0));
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
                walks += (d.as_micros() as u64 == REGROUP_GAP) as u32;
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
                let v = s.view(r);
                got.push((v.src.global, v.attrs.preference));
                r = s.rtes.next(r);
            }
            assert_eq!(got, [(1, 100), (2, 70)], "{k}");
        }
        for src in 1..=2 {
            (0..N).for_each(|k| del_from(&mut s, k, src));
        }
        assert_eq!((count(&s), s.attrs.ents.len()), ((0, 0), 0));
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
                round: None,
            });
            (0..50).for_each(|k| put(&mut s, k));
            for op in [ChannelOp::ModifyStale, ChannelOp::RefreshEnd] {
                s.message(Msg::Op {
                    ch: CH,
                    op,
                    round: None,
                });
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

    /// 一遍重发要每个分片都开出新的一轮、都处理到结尾才算还清;有一片没开出来就不算,下一遍可以再来。
    #[test]
    fn a_resend_counts_only_if_every_shard_started_a_new_round() {
        let send = |s: &mut Shard, op, r: &Arc<Round>| {
            s.message(Msg::Op {
                ch: CH,
                op,
                round: Some(r.clone()),
            })
        };
        // 两个分片里哪一个积了太多轮
        for stuck in [None, Some(0), Some(1)] {
            let mut s = [single(3), single(3)];
            let sh = s[0].chans[0].as_ref().unwrap().l.sh.clone();
            for s in &mut s {
                let c = s.chans[0].as_mut().unwrap();
                c.l.sh.recheck.due.store(true, SeqCst);
                c.l.sh.recheck.lost[0].store(5, SeqCst);
                (0..20).for_each(|k| put(s, k));
            }
            if let Some(i) = stuck {
                s[i].chans[0].as_mut().unwrap().begins = 200;
            }
            let owed = |s: &[Shard; 2]| {
                let c = |s: &Shard| s.chans[0].as_ref().unwrap().l.sh.recheck.report().missed();
                (c(&s[0]), c(&s[1]))
            };
            let r = sh.recheck.begin(2, || true, false);
            s.iter_mut()
                .for_each(|s| send(s, ChannelOp::RefreshBegin, &r));
            send(&mut s[0], ChannelOp::RefreshEnd, &r);
            assert_eq!(owed(&s), (5, 5), "{stuck:?}:还有一片没到结尾");
            send(&mut s[1], ChannelOp::RefreshEnd, &r);
            // 台子上两片各有各的账,清的是最后到的那片手里的
            let left = if stuck.is_some() { 5 } else { 0 };
            assert_eq!(owed(&s), (5, left), "{stuck:?}");
            // 清理做完,轮次又能往前,下一遍算数
            for s in &mut s {
                while s.step(&mut Taken::default()) != Next::Idle {}
            }
            let r = sh.recheck.begin(2, || true, false);
            for op in [ChannelOp::RefreshBegin, ChannelOp::RefreshEnd] {
                s.iter_mut().for_each(|s| send(s, op, &r));
            }
            assert_eq!(owed(&s), (5, 0), "{stuck:?}");
        }
    }
}
