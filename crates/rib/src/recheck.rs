//! 首次 ROA 收齐后,在本机把收齐之前判过的路由重判一次。
//!
//! 路由收到就过滤,不等 ROA:ROA 来得晚,无效的已经放行,只见到一半 ROA 的有效路由又被拒了。没开
//! `import table` 的通道不会自动重判(和 BIRD 相同),判错的就一直错着。所以起动后 ROA 还没收齐时,把
//! "再问一次答案可能不同"的路由照过滤前的样子留一份,收齐后重过一遍过滤器,之后全部释放。
//!
//! 留的那份借用 `import table` 的存法(见 `shard.rs` 的 `Raw`),但只是一部分:没留的照常在主表里。上限、
//! 统计都当没开 `import table`。

use rbird_core::ChannelId;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, AtomicUsize, Ordering::*};
use std::sync::Arc;

/// 一条占多少字节:路由条目、前缀和它的哈希(v4 约 35、v6 约 50)。过滤前的属性另算,按实际大小,
/// 同一份只算一次。
pub(crate) const ENTRY: usize = 48;
/// 每份属性除了本身,还要在留存那边记一笔引用数。
pub(crate) const HELD: usize = 16;

const OFF: u8 = 0;
/// 放行的、被拒的都留。
const ALL: u8 = 1;
/// 只留被拒的:它们少,而且主表里什么都没有,不留就救不回来。
const REJECTED: u8 = 2;
/// 不再留新的,正在做最后一次重判。
const ENDING: u8 = 3;
/// 重判过了,分片正在释放。
const FREEING: u8 = 4;

/// 一个通道的。计数按 [放行的, 被拒的] 分。
#[derive(Debug, Default)]
pub(crate) struct Recheck {
    state: AtomicU8,
    /// 该做最后一次重判了。
    pub due: AtomicBool,
    /// 内存危急,没等到收齐就做了最后一次。之后收下的不再留,但仍要数:它们一样可能判错。
    pub early: AtomicBool,
    /// 有几个导入句柄。一个都没有时没人来重判,要直接收掉。
    pub users: AtomicU32,
    /// 现在留着多少条,一共多少字节。
    pub kept: [AtomicU32; 2],
    pub bytes: AtomicUsize,
    /// 该留、因为内存没留到收齐的。
    pub lost: [AtomicU32; 2],
    /// 重判过多少条;其中改判的:放行改拒、被拒改放行。
    pub done: AtomicU32,
    pub changed: [AtomicU32; 2],
    /// 重判以前就不算数了的:取出来之后对端又更新或撤销了,或者刷新结束时清掉了。
    pub void: AtomicU32,
    /// 没重判就释放了的。
    pub dropped: AtomicU32,
    /// 开始丢收到的路由,有过几次。
    spoils: AtomicU32,
}

impl Recheck {
    pub fn start(&self) {
        self.state.store(ALL, Relaxed);
    }
    pub fn on(&self) -> bool {
        self.state.load(Relaxed) != OFF
    }
    /// 还在留。
    pub fn open(&self) -> bool {
        matches!(self.state.load(Relaxed), ALL | REJECTED)
    }
    pub fn keeps(&self, rejected: bool) -> bool {
        match self.state.load(Relaxed) {
            ALL => true,
            REJECTED => rejected,
            _ => false,
        }
    }
    pub fn takes_accepted(&self) -> bool {
        self.state.load(Relaxed) == ALL
    }
    pub fn only_rejected(&self) {
        self.state.store(REJECTED, Relaxed);
    }
    pub fn end(&self) {
        if !self.due.load(Acquire) {
            self.early.store(true, Relaxed);
        }
        self.state.store(ENDING, Relaxed);
    }
    /// 最后一次重判还没做完。会话可能做到一半断了,由下一个会话接着做。
    pub fn unfinished(&self) -> bool {
        !matches!(self.state.load(Relaxed), OFF | FREEING)
    }
    pub fn freeing(&self) {
        self.state.store(FREEING, Relaxed);
    }
    /// 全放完了,或者通道关了。返回这一次才变的没有。
    pub fn off(&self) -> bool {
        self.state.swap(OFF, Relaxed) != OFF
    }
    /// 收齐以后该重判的都判过了。这以后才开头的整张重发,每条都是照收齐的 ROA 判的。
    fn settled(&self) -> bool {
        self.due.load(Acquire) && !self.on()
    }
    /// 一遍整张重发的开头,要经过 `shards` 个分片。`open`:新路由照收,没有在丢。`mixed`:上一遍还没见到结尾,
    /// 之后那个结尾说的是哪一遍分不清。
    pub fn begin(&self, shards: usize, open: impl Fn() -> bool, mixed: bool) -> Arc<Round> {
        // 先记次数再看:同时开始丢的,不是这里看到,就是 `repay` 里次数对不上
        let spoils = self.spoils.load(SeqCst);
        let good = self.settled() && !mixed && open();
        Arc::new(Round {
            left: AtomicUsize::new(shards),
            void: AtomicBool::new(!good),
            spoils,
        })
    }
    /// 开始丢收到的路由了,正在收的这一遍不算数。先改 `intake` 再调。
    pub fn spoiled(&self) {
        self.spoils.fetch_add(1, SeqCst);
    }
    /// 一个分片处理到了结尾。最后一个到的、哪一片都没说作废,才是还清了:留下的都是这一遍里收到、照收齐的
    /// ROA 判的。
    pub fn repay(&self, r: &Round, open: impl Fn() -> bool) {
        let last = r.left.fetch_sub(1, SeqCst) == 1;
        if last && !r.void.load(SeqCst) && open() && self.spoils.load(SeqCst) == r.spoils {
            self.repaid();
        }
    }
    /// 收到的全清掉了,以后收的都照收齐的判。
    pub fn emptied(&self) {
        if self.settled() {
            self.repaid();
        }
    }
    fn repaid(&self) {
        for c in self.lost.iter().chain([&self.dropped]) {
            c.store(0, Relaxed);
        }
    }
    pub fn report(&self) -> RecheckReport {
        let n = |c: &AtomicU32| c.load(Relaxed);
        let two = |c: &[AtomicU32; 2]| [n(&c[0]), n(&c[1])];
        RecheckReport {
            waiting: self.on(),
            kept: two(&self.kept),
            lost: two(&self.lost),
            done: n(&self.done),
            changed: two(&self.changed),
            void: n(&self.void),
            dropped: n(&self.dropped),
        }
    }
}

/// 对端整张重发的一遍,跟着开头、结尾两条消息走过各个分片。
#[derive(Debug)]
pub(crate) struct Round {
    /// 还有几个分片没处理到结尾。
    left: AtomicUsize,
    /// 不算数。开头不对就一直是;哪个分片没能开出新的一轮,也由它记上。
    void: AtomicBool,
    spoils: u32,
}
impl Round {
    pub fn void(&self) {
        self.void.store(true, SeqCst);
    }
}

/// 所有通道合起来占了多少。
#[derive(Debug, Default)]
pub(crate) struct Budget {
    pub max: usize,
    pub used: AtomicUsize,
    /// 正在留着的通道有几个。
    pub users: AtomicUsize,
}

impl Budget {
    /// 这个通道还留不留得下。拿出四分之一平分给各通道,谁也占不走;其余先来先得。不然一个对端多发些各不相同的
    /// 大属性就能占满,别的会话判错的就都没得改。
    pub fn room(&self, c: &Recheck, rejected: bool) -> bool {
        let n = self.users.load(Relaxed).max(1);
        let share = self.max / 4 / n;
        // 被拒的通常很少,主表里又没有,另给一点余地
        let extra = if rejected { self.max / 8 } else { 0 };
        c.bytes.load(Relaxed) < share
            || self.used.load(Relaxed) < self.max - share * (n - 1) + extra
    }
    pub fn add(&self, c: &Recheck, rejected: bool, bytes: usize) {
        c.kept[rejected as usize].fetch_add(1, Relaxed);
        c.bytes.fetch_add(bytes, Relaxed);
        self.used.fetch_add(bytes, Relaxed);
    }
    /// 少了这么多条:[放行的, 被拒的]。
    pub fn sub(&self, c: &Recheck, n: [u32; 2], bytes: usize) {
        c.kept[0].fetch_sub(n[0], Relaxed);
        c.kept[1].fetch_sub(n[1], Relaxed);
        c.bytes.fetch_sub(bytes, Relaxed);
        self.used.fetch_sub(bytes, Relaxed);
    }
}

/// 见 [`Rib::recheck_report`](crate::Rib::recheck_report)。两个数的按 [放行的, 被拒的] 分。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct RecheckReport {
    /// 还没做完。
    pub waiting: bool,
    pub kept: [u32; 2],
    /// 该留、因为内存没留到收齐,所以结论可能不对的。
    pub lost: [u32; 2],
    pub done: u32,
    /// 改判的:放行改拒、被拒改放行。
    pub changed: [u32; 2],
    /// 轮到时已经不算数的:对端又更新过,按新收到的判。
    pub void: u32,
    /// 换了过滤器之类,没重判就释放了的。
    pub dropped: u32,
}
impl RecheckReport {
    /// 结论可能不对、又没重判的。同一条被对端更新过几次就数几次。
    pub fn missed(&self) -> u32 {
        self.lost[0] + self.lost[1] + self.dropped
    }
}

/// 见 [`Rib::recheck_now`](crate::Rib::recheck_now)。
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct RecheckNow {
    /// 有要做的,去叫导入方。
    pub any: bool,
    /// 内存危急时已经提前做完的。那以后收下的没有重判,这时才数得全。
    pub early: Vec<ChannelId>,
}
