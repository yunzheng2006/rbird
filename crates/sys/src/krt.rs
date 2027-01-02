//! 内核路由同步,对照 BIRD 的 `sysdep/unix/krt.c` 与 `sysdep/linux/netlink.c`。
//!
//! `Syncer` 由内核写入线程独占:记着每个内核协议"应该有什么",批量下发,扫描后对账。
//! 扫描(`scan`)在另一个线程、另一个套接字上做,全表再大也不挡写入。
//!
//! BIRD 是单线程,扫描和写入天然不交错;这里会交错:扫描看到的可能是写入之前的样子。
//! 所以扫描期间改过的条目做上标记,不参加本轮对账。

use crate::ledger::{Cursor, Ledger, DIRTY, SEEN, SYNCED};
use crate::nl::label::{Harm, Watch};
use crate::nl::route::{
    dump_routes, parse_route, put_route, Family, KAttrs, KRoute, Op, RTPROT_BIRD,
};
use crate::nl::{Builder, Msgs, Socket, RX_BUF};
// 每条变化都要查几次,标准库的太慢。属性的内容来自外部路由,所以不能用固定种子的;这个每次启动随机取
use ahash::{AHashMap as HashMap, AHashSet as HashSet};
use rbird_core::{BTime, Dest, IfIndex, Net, NextHops};
use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// 内核协议的编号,使用者自定(通常是 `ProtoId`)。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct KrtId(pub u32);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct KrtConfig {
    pub family: Family,
    pub table: u32,
}

/// 给控制口看的同步状态(`show route` 里的 ` !`)。
#[derive(Default)]
pub struct SyncStatus {
    /// 第一轮对账完成之前,所有已导出的路由都算没同步。
    synced_once: AtomicBool,
    failed: Mutex<HashSet<Net>>,
}

impl SyncStatus {
    pub fn is_unsynced(&self, n: &Net) -> bool {
        !self.synced_once.load(Ordering::Acquire) || self.lock().contains(n)
    }
    pub fn failed_count(&self) -> usize {
        self.lock().len()
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, HashSet<Net>> {
        self.failed.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// 属性去重:全表的路由通常只有几百种不同的内核属性。
#[derive(Default)]
struct Interner {
    items: Vec<Option<(Arc<KAttrs>, u32)>>,
    index: HashMap<Arc<KAttrs>, u32>,
    free: Vec<u32>,
}

impl Interner {
    fn get(&self, i: u32) -> Option<Arc<KAttrs>> {
        self.items.get(i as usize)?.as_ref().map(|e| e.0.clone())
    }
    fn add(&mut self, a: &Arc<KAttrs>) -> u32 {
        if let Some(&i) = self.index.get(a) {
            if let Some(Some(e)) = self.items.get_mut(i as usize) {
                e.1 += 1;
            }
            return i;
        }
        let v = Some((a.clone(), 1));
        let i = match self.free.pop() {
            Some(i) => {
                if let Some(s) = self.items.get_mut(i as usize) {
                    *s = v;
                }
                i
            }
            None => {
                self.items.push(v);
                (self.items.len() - 1) as u32
            }
        };
        self.index.insert(a.clone(), i);
        i
    }
    fn release(&mut self, i: u32) {
        let Some(s) = self.items.get_mut(i as usize) else {
            return;
        };
        if let Some(e) = s {
            e.1 -= 1;
            if e.1 == 0 {
                self.index.remove(&e.0);
                *s = None;
                self.free.push(i);
            }
        }
    }
}

struct Table {
    cfg: KrtConfig,
    routes: Ledger,
    /// 完整下发已经收齐。
    ready: bool,
    /// 第一轮对账已完成,此后的变化才直接写内核(BIRD 的 `initialized`)。
    initialized: bool,
    scanning: bool,
    /// 最近一轮扫描的编号,见 [`Syncer::scans`]。
    epoch: u64,
    status: Arc<SyncStatus>,
    /// 这一轮扫到的、不该在内核里的(前缀、metric)。扫完再删:内核按地址次序吐,照着这个次序删最慢。
    stale: Vec<(Net, u32)>,
    /// 我们也要、但被别的程序占着的标签:谁写的,哪一轮见到的。让着它们,不再一遍遍地试;放掉了下一轮就补上。
    yielded: HashMap<u32, (u8, u64)>,
}

/// 一批请求交给内核,返回出错的 `(序号, errno)`。成功的不返回。
pub trait KernelIo {
    fn exec(&mut self, b: &Builder) -> io::Result<Vec<(u32, i32)>>;
    /// 这几个标签现在各是谁写的(协议号),没有是 `None`。改、删标签路由之前问。
    fn owners(&mut self, _labels: &[u32]) -> io::Result<Vec<Option<u8>>> {
        Err(io::ErrorKind::Unsupported.into())
    }
    /// 从上次 [`owners`](Self::owners) 到现在误动了别人哪几条,都已照原样写回。`ENOBUFS`:说不准有没有。
    fn make_good(&mut self) -> io::Result<Vec<Harm>> {
        Ok(Vec::new())
    }
}

/// 要改、要删的标签路由,攒着,动手前先问归属。
struct LabelOp {
    who: Who,
    op: Op,
    net: Net,
    label: u32,
    table: u32,
    attrs: KAttrs,
}

/// 要请扫描线程做的事。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ScanRequest {
    pub id: KrtId,
    pub cfg: KrtConfig,
    pub epoch: u64,
}

/// 值得写日志的结果。
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Notice {
    /// 内核拒绝了某条路由。
    Failed(Net, i32),
    /// 要新增的,内核里已经有了,而且是头一次。可能是我们自己写过、账上漏了的,要尽快核对;核对完还是
    /// 这样,就是别人占着,照 [`Failed`](Self::Failed) 报。
    Taken(Net),
    /// 平常核对时,内核里真有这么多条自己的、账上没有的,已经删了。不该发生,要让人知道。
    Strays { table: u32, count: usize },
    /// 内核丢了应答:不知道哪些成了,要重新对账。
    Overrun,
    /// 一整批没送成,要重新对账。
    Io(i32),
    /// 要改、要删的标签,现在内核里那条不是我们写的(协议号):没动它。
    NotOurs(Net, u8),
    /// 改、删标签路由时误动了别人刚写的一条,见 [`Harm`]。
    Harmed(Harm),
    /// 该删的没删掉,要重新对账:留在内核里的旧路由会把流量带进黑洞。
    Stuck(Net, i32),
    /// 注销一张表时重试到上限还有这么多条删不掉,只能留在内核里。
    Left {
        table: u32,
        count: usize,
        errno: i32,
    },
}

/// 本批里一条请求是为谁发的。
#[derive(Clone, Copy)]
enum Who {
    Route(KrtId, Net),
    /// 补一条写成过、这一轮却没扫到的 v6 路由,见 [`Syncer::refill`]。
    Refill(KrtId, Net),
    Delete(Net),
    /// 清空时这一小批里的第几条。
    Clear(usize),
}

/// [`Syncer::step`] 的结果。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    Idle,
    More,
    /// 有失败的,隔一会儿再来。
    Retry,
    /// 注销完成。`left` 条没能删掉(已经告警)。
    Cleared {
        id: KrtId,
        left: usize,
    },
    /// 补缺没补成,安排一次扫描来补。
    Rescan(KrtId),
}

/// 接口恢复时先写多少条主机路由:约一批,几毫秒的事。
const HOSTS_FIRST: usize = 512;
/// 同一小批最多试几次。
const TRIES: u32 = 10;
/// 连续几批一条都没成就认定内核不收了,不再逐批试下去。
const HOPELESS: u32 = 3;

/// 写内核的一批该记多少账。
///
/// 看得出有别人在抢 RTNL 才记,记的是本线程用掉的 CPU 时间。不记墙上时间:那里头有等别人放锁的,
/// 那段是别人占着,不是我们;别人占几秒,照那样记我们就要停写十几秒,路由早算好了也不进内核。
/// 持有者正在运行时等锁的会空转,空转也算 CPU,分不出来,由 [`Pace`] 的上限兜着。
#[derive(Debug, Default)]
struct Charge {
    /// 没人抢时每条的 CPU 耗时(微秒的 65536 分之一)。零是还不知道。
    base: i64,
}

impl Charge {
    /// 少于这么多条的批,每条的耗时不准,不拿来比。
    const MIN: usize = 32;

    fn of(&mut self, n: usize, cpu: i64, slept: bool) -> i64 {
        let per = (cpu << 16) / n.max(1) as i64;
        let big = n >= Self::MIN && per > 0;
        if big && (self.base == 0 || per < self.base) {
            self.base = per;
        }
        let busy = slept || big && per > self.base * 2;
        if big {
            // 参考线要能回升,不然机器变慢以后一直当成有人在抢。正有人抢时升得慢得多:
            // 升快了,抢得久一点就把自己当成平常了
            self.base += (per - self.base) >> if busy { 12 } else { 8 };
        }
        if busy {
            cpu
        } else {
            0
        }
    }
}

/// 本线程的 CPU 耗时(微秒)和主动让出次数。
fn thread_cpu() -> (i64, i64) {
    // SAFETY: 全零是合法的;指针在调用期间有效。
    unsafe {
        let mut t: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t);
        let mut u: libc::rusage = std::mem::zeroed();
        libc::getrusage(libc::RUSAGE_THREAD, &mut u);
        (t.tv_sec * 1_000_000 + t.tv_nsec / 1000, u.ru_nvcsw)
    }
}

pub struct Syncer<K> {
    io: K,
    tables: HashMap<KrtId, Table>,
    attrs: Interner,
    batch: Builder,
    slots: Vec<Who>,
    /// 等着问归属的,见 [`push`](Self::push);和 `batch` 里的标签路由不会同时有。
    labels: Vec<LabelOp>,
    /// 清空时没删成的(序号),以及最近一次的错误号。
    clear_bad: Vec<usize>,
    clear_errno: i32,
    /// 清理时真删掉了几条。
    clear_ok: usize,
    /// 补的时候内核答"已存在"的:其实还在,是扫描漏读了。
    unseen: Vec<(KrtId, Net)>,
    base_seq: u32,
    pub notices: Vec<Notice>,
    /// 整表清空、首次补全这样的大活,由 [`step`](Syncer::step) 一点点做。
    work: VecDeque<Work>,
    /// 开始过多少轮扫描,各表共用:协议停掉马上又起来时,旧扫描迟到的结果不会撞上新表的轮次。
    scans: u64,
    /// 一批多少条,随实测耗时调整。
    batch_msgs: usize,
    /// 写内核花掉的时间(微秒),调用者取走后清零。
    spent: i64,
    target: i64,
    charge: Charge,
}

enum Work {
    /// 删掉已注销的表留在内核里的路由。
    Clear {
        id: KrtId,
        cfg: KrtConfig,
        rest: std::vec::IntoIter<(Net, u32)>,
        /// 真的去删;否则只清账。
        write: bool,
        /// 上一次没删成的。
        redo: Vec<(Net, u32)>,
        tries: u32,
        hopeless: u32,
        left: usize,
    },
    /// 删掉扫描发现的残留。
    Purge {
        id: KrtId,
        cfg: KrtConfig,
        /// 起来后的第一轮,残留是上一个进程留下的,平常事;之后还有,就要报。
        first: bool,
        done: usize,
        rest: std::vec::IntoIter<(Net, u32)>,
        redo: Vec<(Net, u32)>,
        tries: u32,
    },
    /// 补上内核里缺的。
    Fill {
        id: KrtId,
        /// 缺的都在条目上标着 [`DIRTY`],这里只记走到哪了,不另存一份清单。其中自己写成过、又没见别人占着的
        /// v6 路由另外标着 [`SEEN`](这时没有扫描,它没有别的意思),补完就去掉。
        at: Cursor,
        /// 大约还有多少条:排队期间撤掉、改过的也算在里面,走完就没了。
        left: usize,
        redo: Vec<Net>,
        tries: u32,
        /// 内核里可能还有同键的:是我们自己写过的,照换。首次补缺时同键的可能是别人的,不换。
        ours: bool,
    },
}

/// 写内核的节流:路由表的写入要拿全机共用的内核锁(RTNL),一口气写几十万条会拖住同机的
/// 所有网络操作。限额和命名空间都管不住它,只能自己让。
///
/// 按内核处理耗时算:平均占用不超过 `share`,但积攒了一小段突发额度,所以平常的增减不受影响。
/// 欠得再多,一次也只歇到 [`MAX_REST`](Self::MAX_REST):歇着时撤销、换下一跳也写不进去。
#[derive(Clone, Copy, Debug)]
pub struct Pace {
    /// 千分之几。
    pub share: u32,
    /// 最多攒多少突发(微秒)。
    pub burst: i64,
    tokens: i64,
    at: i64,
    /// 正歇着,歇到几时。
    until: i64,
}

impl Pace {
    /// 一次最多歇多久(微秒)。平常一批两毫秒,歇六到二十毫秒,碰不到它。
    pub const MAX_REST: i64 = 250_000;

    pub fn new(share: u32, burst: i64) -> Self {
        Self {
            share: share.clamp(10, 1000),
            burst: burst.max(1000),
            tokens: burst.max(1000),
            at: 0,
            until: 0,
        }
    }
    fn refill(&mut self, now: BTime) {
        if self.at != 0 {
            let dt = (now.0 - self.at).clamp(0, 60_000_000);
            self.tokens = (self.tokens + dt * i64::from(self.share) / 1000).min(self.burst);
        }
        // 歇的那一段已经预支了
        self.at = self.at.max(now.0);
    }
    /// 刚写内核花了 `us`。
    pub fn spend(&mut self, now: BTime, us: i64) {
        self.refill(now);
        self.tokens -= us;
    }
    /// 现在可以接着写就是 `None`,否则给出到什么时候。
    pub fn wait(&mut self, now: BTime) -> Option<BTime> {
        if now.0 >= self.until {
            self.refill(now);
            if self.tokens > 0 {
                return None;
            }
            // 攒回四分之一突发再动手,免得每次只写几条。到上限还没攒够的不再欠着
            let need = (self.burst / 4 - self.tokens) * 1000 / i64::from(self.share) + 1;
            self.until = now.0 + need.min(Self::MAX_REST);
            self.tokens = self.burst / 4;
            self.at = self.until;
        }
        Some(BTime(self.until))
    }
}

/// 补缺时一步最多看多少条:多数不缺时不能一口气走完整张表。
const FILL_LOOK: usize = if cfg!(test) { 50 } else { 32 * 1024 };
/// 一批的上限。太大时内核要一次分配整块内存。
const BATCH_BYTES: usize = 48 * 1024;
const BATCH_MSGS: usize = 512;
const BATCH_MIN: usize = 16;
/// 标签路由的改和删,一次问几条、动几条。
const LABEL_GROUP: usize = 16;

impl<K: KernelIo> Syncer<K> {
    pub fn new(io: K) -> Self {
        Self {
            io,
            tables: HashMap::new(),
            attrs: Interner::default(),
            batch: Builder::with_capacity(BATCH_BYTES + 4096),
            slots: Vec::with_capacity(BATCH_MSGS),
            labels: Vec::new(),
            clear_bad: Vec::new(),
            clear_errno: 0,
            clear_ok: 0,
            unseen: Vec::new(),
            base_seq: 1,
            notices: Vec::new(),
            work: VecDeque::new(),
            scans: 0,
            batch_msgs: BATCH_MSGS / 4,
            spent: 0,
            target: 2000,
            charge: Charge::default(),
        }
    }

    /// 登记一个内核协议。同一张内核表已被占用时返回占用者(`krt_sys_start`)。
    pub fn add(&mut self, id: KrtId, cfg: KrtConfig) -> Result<Arc<SyncStatus>, KrtId> {
        if let Some((o, _)) = self.tables.iter().find(|(o, t)| t.cfg == cfg && **o != id) {
            return Err(*o);
        }
        let status = Arc::new(SyncStatus::default());
        self.tables.insert(
            id,
            Table {
                cfg,
                routes: Ledger::new(),
                ready: false,
                initialized: false,
                scanning: false,
                stale: Vec::new(),
                yielded: HashMap::new(),
                epoch: 0,
                status: status.clone(),
            },
        );
        Ok(status)
    }

    /// 每批的目标耗时,微秒。
    pub fn set_batch_time(&mut self, us: i64) {
        self.target = us.max(100);
    }
    /// 上次取过之后写内核花的时间,微秒。
    pub fn take_spent(&mut self) -> i64 {
        std::mem::take(&mut self.spent)
    }

    /// 注销。`flush` 为真时从内核里删掉自己写的;否则原样留着(`persist`、平滑重启、异常退出)。
    /// 只是登记下来,由 [`step`](Self::step) 分步做;做完由它报告。
    pub fn remove(&mut self, id: KrtId, flush: bool) {
        // 还没补完的不必补了
        self.work
            .retain(|w| !matches!(w, Work::Fill { id: i, .. } if *i == id));
        let Some(t) = self.tables.remove(&id) else {
            return;
        };
        let mut all: Vec<_> = t.routes.iter().map(|(n, a, _)| (n, a)).collect();
        shuffle(&mut all);
        // 扫描途中就停:已经发现的残留也要删,不删的话没人记得它们
        let write = flush && t.initialized;
        if write {
            self.purge(id, t.cfg, true, t.stale);
        } else {
            let gone = |w: &Work| matches!(w, Work::Purge { id: i, .. } if *i == id);
            self.work.retain(|w| !gone(w));
        }
        self.work.push_back(Work::Clear {
            id,
            cfg: t.cfg,
            rest: all.into_iter(),
            // 第一轮对账之前没写过东西,也就没有可删的
            write,
            redo: Vec::new(),
            tries: 0,
            hopeless: 0,
            left: 0,
        });
    }

    /// 还有没做完的大活。
    pub fn busy(&self) -> bool {
        !self.work.is_empty()
    }

    /// 做一小步(约一批)。失败的留着下次再试,不会丢;试到上限也一定给出结果。
    pub fn step(&mut self) -> Step {
        // 先把别人攒的发掉,这一步的成败才分得清
        self.flush();
        match self.work.pop_front() {
            None => Step::Idle,
            Some(w @ Work::Clear { .. }) => self.step_clear(w),
            Some(w @ Work::Purge { .. }) => self.step_purge(w),
            Some(w @ Work::Fill { .. }) => self.step_fill(w),
        }
    }

    fn step_clear(&mut self, mut w: Work) -> Step {
        let Work::Clear {
            id,
            cfg,
            rest,
            write,
            redo,
            tries,
            hopeless,
            left,
        } = &mut w
        else {
            return Step::Idle;
        };
        let mut chunk = std::mem::take(redo);
        while chunk.len() < self.batch_msgs {
            let Some(x) = rest.next() else { break };
            chunk.push(x);
        }
        if chunk.is_empty() {
            let (id, left) = (*id, *left);
            if left > 0 {
                self.notices.push(Notice::Left {
                    table: cfg.table,
                    count: left,
                    errno: self.clear_errno,
                });
            }
            return Step::Cleared { id, left };
        }
        if *write {
            for (k, (n, i)) in chunk.iter().enumerate() {
                if let Some(a) = self.attrs.get(*i) {
                    self.push(Who::Clear(k), Op::Delete, n, cfg.table, &a);
                }
            }
            self.flush();
        }
        let bad = std::mem::take(&mut self.clear_bad);
        let all = bad.len() >= chunk.len();
        for (k, x) in chunk.into_iter().enumerate() {
            // `bad` 按序号递增
            if bad.binary_search(&k).is_ok() {
                redo.push(x);
            } else {
                self.attrs.release(x.1);
            }
        }
        if redo.is_empty() {
            (*tries, *hopeless) = (0, 0);
            self.work.push_front(w);
            return Step::More;
        }
        *tries += 1;
        if *tries >= TRIES {
            *tries = 0;
            *hopeless = if all { *hopeless + 1 } else { 0 };
            let mut drop = std::mem::take(redo);
            if *hopeless >= HOPELESS {
                drop.extend(rest);
            }
            *left += drop.len();
            for (_, i) in drop {
                self.attrs.release(i);
            }
        }
        self.work.push_front(w);
        Step::Retry
    }

    fn purge(&mut self, id: KrtId, cfg: KrtConfig, first: bool, mut stale: Vec<(Net, u32)>) {
        if stale.is_empty() {
            return;
        }
        shuffle(&mut stale);
        self.work.push_back(Work::Purge {
            id,
            cfg,
            first,
            done: 0,
            rest: stale.into_iter(),
            redo: Vec::new(),
            tries: 0,
        });
    }

    fn step_purge(&mut self, mut w: Work) -> Step {
        let Work::Purge {
            id,
            cfg,
            first,
            done,
            rest,
            redo,
            tries,
        } = &mut w
        else {
            return Step::Idle;
        };
        let mut chunk = std::mem::take(redo);
        while chunk.len() < self.batch_msgs {
            let Some(x) = rest.next() else { break };
            chunk.push(x);
        }
        if chunk.is_empty() {
            if !*first && *done > 0 {
                let (table, count) = (cfg.table, *done);
                self.notices.push(Notice::Strays { table, count });
            }
            return Step::More;
        }
        self.clear_ok = 0;
        for (k, (n, m)) in chunk.iter().enumerate() {
            let e = self.tables.get(id).and_then(|t| t.routes.get(n));
            let want = e.and_then(|(i, f)| Some((f & SYNCED != 0, self.attrs.get(i)?)));
            // 扫过之后又要了这条,键也一样:残留挡着,新的没写进去,就换掉它
            let want = want.filter(|w| kernel_metric(n, w.1.metric) == kernel_metric(n, *m));
            if want.as_ref().is_some_and(|w| w.0) {
                continue;
            }
            let old = KAttrs::new(Dest::None, *m);
            self.push(Who::Clear(k), Op::Delete, n, cfg.table, &old);
            if let Some((_, a)) = want {
                self.push(Who::Route(*id, *n), Op::Add, n, cfg.table, &a);
            }
        }
        self.flush();
        // 本轮刚撤销的会被扫描看见旧样子,再删一次扑空,不算
        *done += self.clear_ok;
        let bad = std::mem::take(&mut self.clear_bad);
        if bad.is_empty() {
            *tries = 0;
            self.work.push_front(w);
            return Step::More;
        }
        let at = |k: &usize| chunk.get(*k).copied();
        *redo = bad.iter().filter_map(at).collect();
        *tries += 1;
        if *tries >= TRIES {
            *tries = 0;
            // 这一小批先放下,通知会安排重新扫描,到时再删
            for (n, _) in redo.drain(..) {
                self.notices.push(Notice::Stuck(n, self.clear_errno));
            }
        }
        self.work.push_front(w);
        Step::Retry
    }

    fn step_fill(&mut self, mut w: Work) -> Step {
        let Work::Fill {
            id,
            at,
            left,
            redo,
            tries,
            ours,
        } = &mut w
        else {
            return Step::Idle;
        };
        let mut chunk = std::mem::take(redo);
        let Some(t) = self.tables.get_mut(id) else {
            return Step::More;
        };
        let table = t.cfg.table;
        let had = chunk.len();
        let max = self.batch_msgs.max(had);
        let end = t.routes.take_dirty(at, FILL_LOOK, max, &mut chunk);
        *left = left.saturating_sub(chunk.len() - had);
        if chunk.is_empty() {
            if end {
                t.status.synced_once.store(true, Ordering::Release);
            } else {
                self.work.push_front(w);
            }
            return Step::More;
        }
        for n in &chunk {
            // 排队期间撤销的没有了,改过的已经直接写了
            let e = self.tables.get(id).and_then(|t| t.routes.get(n));
            let Some((i, f)) = e.filter(|e| e.1 & SYNCED == 0) else {
                continue;
            };
            if let Some(a) = self.attrs.get(i) {
                // 不用替换:同键的可能是别人写的。重试时遇到"已存在",由随后的扫描核对
                if *ours {
                    self.replace(*id, n, table, Some(&a), Some(&a));
                } else if f & SEEN != 0 {
                    self.push(Who::Refill(*id, *n), Op::Add, n, table, &a);
                } else {
                    self.push(Who::Route(*id, *n), Op::Add, n, table, &a);
                }
            }
        }
        let sent = self.flush();
        // 没送成的整批再来,到时还会答一遍,这里先认掉的不算白做
        if self.refill() && sent {
            if let Some(t) = self.tables.get_mut(id) {
                for n in &chunk {
                    if let Some((_, f)) = t.routes.get(n).filter(|e| e.1 & SEEN != 0) {
                        t.routes.mark(n, f & !SEEN);
                    }
                }
            }
            *tries = 0;
            self.work.push_front(w);
            return Step::More;
        }
        *redo = chunk;
        *tries += 1;
        if *tries >= TRIES {
            // 剩下的由随后的扫描重新认定
            if let Some(t) = self.tables.get_mut(id) {
                t.routes.remark(|f| f & SYNCED);
            }
            return Step::Rescan(*id);
        }
        self.work.push_front(w);
        Step::Retry
    }

    /// 内核读 v6 表时,旁边有人增删就可能漏给几条没动过的,也不标"可能不全"。漏了的会当成缺的去补,补只新增,
    /// 内核答"已存在"。那条是自己写成过的,这一轮又没见别人占着,就照账本原样换一遍:内核收下,内容就一定对,
    /// 不必再猜。单查一条不行,内核的查询照转发规则找,不让指定表,也不按前缀。
    ///
    /// 换不了的(不带网关的,换就得先删)不动,照"被占着"报,由随后的扫描核对。返回假:没送成。
    fn refill(&mut self) -> bool {
        for (id, n) in std::mem::take(&mut self.unseen) {
            let Some(t) = self.tables.get(&id) else {
                continue;
            };
            let table = t.cfg.table;
            let Some(a) = t.routes.get(&n).and_then(|e| self.attrs.get(e.0)) else {
                continue;
            };
            let who = Who::Route(id, n);
            if can_replace(&n, &a, &a) {
                self.push(who, Op::Replace, &n, table, &a);
            } else {
                self.settle(&who, Some(libc::EEXIST), None);
            }
        }
        self.flush()
    }

    /// 某条路由应该是什么样;`None` 是撤销。对账完成之前只记账,不碰内核;那一轮里已经见到的除外。
    pub fn set(&mut self, id: KrtId, net: Net, new: Option<Arc<KAttrs>>) {
        let Some(t) = self.tables.get_mut(&id) else {
            return;
        };
        // 起来后的第一轮扫描途中:已经见到(或见到后改过)的,内核里确实有它,变化要当场写。只记账的话,
        // 扫完会当成缺的去新增,被内核以"已存在"拒了,留着旧样子等下一轮;撤掉的则没人记得去删
        let there = || {
            let f = t.routes.get(&net).map_or(0, |e| e.1);
            t.scanning && f & (SEEN | DIRTY) != 0
        };
        let (live, table) = (t.initialized || there(), t.cfg.table);
        let old = match &new {
            None => t.routes.take(&net),
            Some(_) if Family::of(net.net_type()).is_none() => return,
            Some(a) => {
                // 正扫着:这一轮看到的可能是写之前的样子
                let f = if live && t.scanning { DIRTY } else { 0 };
                t.routes.put(&net, self.attrs.add(a), f)
            }
        };
        if new.is_none() {
            t.status.lock().remove(&net);
        }
        let old = old.map(|i| {
            let a = self.attrs.get(i);
            self.attrs.release(i);
            a
        });
        if !live {
            return;
        }
        let old = old.flatten();
        self.replace(id, &net, table, new.as_deref(), old.as_deref())
    }

    /// `krt_replace_rte`
    fn replace(
        &mut self,
        id: KrtId,
        net: &Net,
        table: u32,
        new: Option<&KAttrs>,
        old: Option<&KAttrs>,
    ) {
        let who = Who::Route(id, *net);
        match (new, old) {
            (Some(n), Some(o)) if can_replace(net, n, o) => {
                self.push(who, Op::Replace, net, table, n);
            }
            _ => {
                if let Some(o) = old {
                    self.push(Who::Delete(*net), Op::Delete, net, table, o);
                }
                if let Some(n) = new {
                    self.push(who, Op::Add, net, table, n);
                }
            }
        }
    }

    fn push(&mut self, who: Who, op: Op, net: &Net, table: u32, a: &KAttrs) {
        if let Net::Mpls(label) = *net {
            // 同一个标签的几次改动要按次序:两边不能都攒着
            if op != Op::Add {
                if !self.batch.is_empty() {
                    self.send();
                }
                self.labels.push(LabelOp {
                    who,
                    op,
                    net: *net,
                    label,
                    table,
                    attrs: a.clone(),
                });
                if self.labels.len() >= self.batch_msgs {
                    self.flush();
                }
                return;
            }
            if !self.labels.is_empty() {
                self.flush();
            }
        }
        self.put(who, op, net, table, a);
    }

    fn put(&mut self, who: Who, op: Op, net: &Net, table: u32, a: &KAttrs) {
        let seq = self.base_seq.wrapping_add(self.slots.len() as u32);
        if put_route(&mut self.batch, seq, op, net, table, a) {
            self.slots.push(who);
        }
        if self.batch.len() >= BATCH_BYTES || self.slots.len() >= self.batch_msgs {
            self.send();
        }
    }

    /// 把攒着的发出去。处理完一轮消息就调一次。返回假:整批没送成,或者不知道哪些成了;
    /// 账目已经记成"没同步"并留了通知,调用者只需安排重新对账。
    pub fn flush(&mut self) -> bool {
        let ok = self.labels.is_empty() || self.flush_labels();
        self.send() && ok
    }

    /// 标签路由的改和删:归属在内核里问过、是自己的才动。
    fn flush_labels(&mut self) -> bool {
        let ops = std::mem::take(&mut self.labels);
        // 切小:别人能插进来的空档,是从问到动完这一组的工夫
        let mut ok = true;
        for v in ops.chunks(LABEL_GROUP) {
            ok &= self.flush_group(v);
        }
        ok
    }

    fn flush_group(&mut self, ops: &[LabelOp]) -> bool {
        let labels: Vec<u32> = ops.iter().map(|o| o.label).collect();
        let (cpu, _) = thread_cpu();
        let owners = self.io.owners(&labels);
        self.spent += thread_cpu().0 - cpu;
        let owners = match owners {
            Ok(v) => v,
            Err(e) => {
                // 说不准是谁的就不动,由通知安排重新对账
                let e = e.raw_os_error().unwrap_or(libc::EIO);
                self.notices.push(Notice::Io(e));
                for o in ops {
                    self.settle(&o.who, None, Some(e));
                }
                return false;
            }
        };
        let mut ok = true;
        // 这一批里自己先删掉的,后面再写就是新增
        let mut now: HashMap<u32, Option<u8>> = labels.into_iter().zip(owners).collect();
        for o in ops {
            let owner = now.get(&o.label).copied().flatten();
            let op = match (owner, o.op) {
                (Some(RTPROT_BIRD), op) => op,
                (None, Op::Delete) => {
                    self.settle(&o.who, Some(libc::ESRCH), None);
                    continue;
                }
                (None, _) => Op::Add,
                (Some(p), op) => {
                    self.notices.push(Notice::NotOurs(o.net, p));
                    let e = match op {
                        // 我们的那条反正不在了
                        Op::Delete => libc::ESRCH,
                        _ => libc::EEXIST,
                    };
                    self.settle(&o.who, Some(e), None);
                    continue;
                }
            };
            now.insert(o.label, (op != Op::Delete).then_some(RTPROT_BIRD));
            self.put(o.who, op, &o.net, o.table, &o.attrs);
        }
        ok &= self.send();
        let (cpu, _) = thread_cpu();
        let harm = self.io.make_good();
        self.spent += thread_cpu().0 - cpu;
        match harm {
            Ok(v) => {
                for h in v {
                    // 写回了别人的,我们那条就不在内核里了
                    let net = Net::Mpls(h.label);
                    for t in self.tables.values_mut() {
                        if t.cfg.family == Family::Mpls && t.routes.get(&net).is_some() {
                            let f = t.routes.get(&net).map_or(0, |e| e.1);
                            t.routes.mark(&net, f & !SYNCED);
                            t.status.lock().insert(net);
                        }
                    }
                    self.notices.push(Notice::Harmed(h));
                }
            }
            // 不知道有没有误动
            Err(e) => {
                self.notices.push(match e.raw_os_error() {
                    Some(libc::ENOBUFS) => Notice::Overrun,
                    e => Notice::Io(e.unwrap_or(libc::EIO)),
                });
                ok = false;
            }
        }
        ok
    }

    fn send(&mut self) -> bool {
        if self.batch.is_empty() {
            return true;
        }
        let (cpu0, csw0) = thread_cpu();
        let from = Instant::now();
        let r = self.io.exec(&self.batch);
        let wall = from.elapsed().as_micros() as i64;
        let (cpu1, csw1) = thread_cpu();
        let n = self.slots.len();
        self.spent += self.charge.of(n, cpu1 - cpu0, csw1 > csw0);
        // 每批控制在目标耗时上下
        if wall > self.target {
            let fit = n as i64 * self.target / wall.max(1);
            self.batch_msgs = (fit as usize).clamp(BATCH_MIN, BATCH_MSGS);
        } else if wall < self.target / 2 && n >= self.batch_msgs {
            self.batch_msgs = (self.batch_msgs * 2).min(BATCH_MSGS);
        }
        self.batch.clear();
        let slots = std::mem::take(&mut self.slots);
        let base = self.base_seq;
        self.base_seq = base.wrapping_add(slots.len() as u32);
        let (errors, lost) = match r {
            Ok(v) => (v, None),
            Err(e) => (Vec::new(), Some(e.raw_os_error().unwrap_or(libc::EIO))),
        };
        match lost {
            Some(libc::ENOBUFS) => self.notices.push(Notice::Overrun),
            Some(e) => self.notices.push(Notice::Io(e)),
            None => {}
        }
        let bad: HashMap<u32, i32> = errors
            .into_iter()
            .map(|(s, e)| (s.wrapping_sub(base), e))
            .collect();
        for (i, who) in slots.iter().enumerate() {
            self.settle(who, bad.get(&(i as u32)).copied(), lost);
        }
        self.slots = slots;
        self.slots.clear();
        lost.is_none()
    }

    /// 一条的结果记到账上。`err`:内核拒了它;`lost`:整批没送成,不知道成没成。
    fn settle(&mut self, who: &Who, err: Option<i32>, lost: Option<i32>) {
        match who {
            Who::Refill(id, net) if err == Some(libc::EEXIST) => self.unseen.push((*id, *net)),
            Who::Route(id, net) | Who::Refill(id, net) => {
                let Some(t) = self.tables.get_mut(id) else {
                    return;
                };
                let Some((_, f)) = t.routes.get(net) else {
                    return;
                };
                let ok = err.is_none() && lost.is_none();
                t.routes
                    .mark(net, if ok { f | SYNCED } else { f & !SYNCED });
                let mut f = t.status.lock();
                let mut first = false;
                if !ok {
                    first = f.insert(*net);
                } else if !f.is_empty() {
                    f.remove(net);
                }
                drop(f);
                self.notices.extend(err.map(|e| match e {
                    libc::EEXIST if first => Notice::Taken(*net),
                    e => Notice::Failed(*net, e),
                }));
            }
            // 本来就没有(被别人删了、随接口一起没了)正是想要的结果
            Who::Delete(net) => {
                if let Some(e) = err.filter(|e| *e != libc::ESRCH) {
                    self.notices.push(Notice::Stuck(*net, e));
                }
            }
            Who::Clear(k) => {
                let e = lost.or(err.filter(|e| *e != libc::ESRCH));
                if let Some(e) = e {
                    self.clear_errno = e;
                    self.clear_bad.push(*k);
                } else if err.is_none() {
                    self.clear_ok += 1;
                }
            }
        }
    }

    /// 完整下发已收齐,可以对账了。调用者随后安排一次扫描。
    pub fn feed_end(&mut self, id: KrtId) {
        if let Some(t) = self.tables.get_mut(&id) {
            t.ready = true;
        }
    }

    /// 开始一轮扫描;上一轮还没完时返回 `None`。
    pub fn begin_scan(&mut self, id: KrtId) -> Option<ScanRequest> {
        // 攒着没发的必须先落地,否则会被当成"内核里没有"
        self.flush();
        // 还在补缺,或者同一张内核表还没清完:现在扫出来的作不得准
        let cfg = self.tables.get(&id).map(|t| t.cfg);
        let pending = |w: &Work| match w {
            Work::Fill { id: i, .. } => *i == id,
            Work::Clear { cfg: c, .. } | Work::Purge { cfg: c, .. } => Some(*c) == cfg,
        };
        if self.work.iter().any(pending) {
            return None;
        }
        let t = self.tables.get_mut(&id).filter(|t| !t.scanning)?;
        t.scanning = true;
        self.scans += 1;
        t.epoch = self.scans;
        Some(ScanRequest {
            id,
            cfg: t.cfg,
            epoch: t.epoch,
        })
    }

    /// 扫描线程送来的一条路由。不是我们写的(`learn` 用)原样返回。
    pub fn scanned(&mut self, req: &ScanRequest, r: KRoute) -> Option<KRoute> {
        if r.protocol != RTPROT_BIRD {
            match r.net {
                Net::Mpls(l) => self.yield_to(req, l, r.protocol),
                Net::Ip6(_) => self.displaced(req, &r),
                _ => {}
            }
            return Some(r);
        }
        let t = self.tables.get_mut(&req.id)?;
        if t.epoch != req.epoch || !t.scanning || !t.ready || r.table != t.cfg.table {
            return None;
        }
        let table = t.cfg.table;
        let Some((idx, f)) = t.routes.get(&r.net) else {
            // 上一个进程留下的,或者本轮刚撤销的(再删一次无害)
            t.stale.push((r.net, r.attrs.metric));
            return None;
        };
        if f & DIRTY != 0 {
            t.routes.mark(&r.net, f | SEEN);
            return None;
        }
        let want = self.attrs.get(idx)?;
        if kernel_metric(&r.net, want.metric) != kernel_metric(&r.net, r.attrs.metric) {
            // 同一前缀、别的 metric:在内核里是另一条路由
            if let Some(t) = self.tables.get_mut(&req.id) {
                t.stale.push((r.net, r.attrs.metric));
            }
            return None;
        }
        // 自己写成功过的,与 BIRD 一样只比去向;否则(刚启动)全比,一致就不重写
        let same = if f & SYNCED != 0 {
            same_dest(&want.dest, &r.attrs.dest)
        } else {
            same_route(&r.net, &want, &r.attrs)
        };
        let t = self.tables.get_mut(&req.id)?;
        let now = if same { SYNCED } else { DIRTY };
        t.routes.mark(&r.net, f | SEEN | now);
        if same {
            t.status.lock().remove(&r.net);
        } else {
            self.replace(req.id, &r.net, table, Some(&want), Some(&r.attrs));
        }
        None
    }

    /// 扫到别人的一条 v6 路由。和我们要的同键,又还没见到自己那条,就当自己那条没了:补的时候不能换掉它。
    fn displaced(&mut self, req: &ScanRequest, r: &KRoute) {
        let Some(t) = self.tables.get_mut(&req.id) else {
            return;
        };
        if t.epoch != req.epoch || !t.scanning || r.table != t.cfg.table {
            return;
        }
        let e = t.routes.get(&r.net);
        let Some((i, f)) = e.filter(|e| e.1 & SYNCED != 0 && e.1 & (SEEN | DIRTY) == 0) else {
            return;
        };
        let want = self.attrs.get(i).map(|a| kernel_metric(&r.net, a.metric));
        if want == Some(kernel_metric(&r.net, r.attrs.metric)) {
            t.routes.mark(&r.net, f & !SYNCED);
        }
    }

    /// 扫到别人的一条标签路由。我们也要这个标签的话就让着,头一次见到时留个通知。
    fn yield_to(&mut self, req: &ScanRequest, label: u32, by: u8) {
        let net = Net::Mpls(label);
        let Some(t) = self.tables.get_mut(&req.id) else {
            return;
        };
        if t.epoch != req.epoch || !t.scanning || !t.ready {
            return;
        }
        let Some((_, f)) = t.routes.get(&net) else {
            return;
        };
        t.routes.mark(&net, (f | SEEN) & !SYNCED);
        t.status.lock().insert(net);
        let old = t.yielded.insert(label, (by, t.epoch));
        if old.is_none_or(|o| o.0 != by) {
            self.notices.push(Notice::NotOurs(net, by));
        }
    }

    /// 扫描结束。`complete` 为假(中途出错)时不补缺,等下一轮。
    pub fn end_scan(&mut self, req: &ScanRequest, complete: bool) {
        let Some(t) = self.tables.get_mut(&req.id) else {
            return;
        };
        if t.epoch != req.epoch {
            return;
        }
        t.scanning = false;
        let first = !t.initialized;
        // 没扫完整也照样清:扫到了就是真的在
        let (cfg, stale) = (t.cfg, std::mem::take(&mut t.stale));
        if !complete || !t.ready {
            // 两个标记只在这一轮里有意义,留着会让下一轮认错
            t.routes.remark(|f| f & SYNCED);
            self.purge(req.id, cfg, first, stale);
            self.flush();
            return;
        }
        let now = t.epoch;
        t.yielded.retain(|_, y| y.1 == now);
        // 没见到、这一轮也没写过的就是缺的:标上,分步补。其余的标记都清掉
        let mut missing = 0;
        // v4 没见过漏读:写成过又不见了,就是真没了
        let six = t.cfg.family == Family::V6;
        t.routes.remark(|f| {
            if f & (SEEN | DIRTY) != 0 {
                return f & SYNCED;
            }
            missing += 1;
            match six && f & SYNCED != 0 {
                true => DIRTY | SEEN,
                false => DIRTY,
            }
        });
        // 从现在起的变化直接写内核;缺的分步补
        t.initialized = true;
        if missing == 0 {
            t.status.synced_once.store(true, Ordering::Release);
        } else {
            self.work.push_back(Work::Fill {
                id: req.id,
                at: Cursor::default(),
                left: missing,
                redo: Vec::new(),
                tries: 0,
                ours: false,
            });
        }
        // 先补后删:缺的比多余的要紧
        self.purge(req.id, cfg, first, stale);
        self.flush();
    }

    /// 接口断开又恢复了:内核在断开时把经它的路由都删了,不管协议看没看出来,照账本补写一遍。
    /// 不等平常的扫描,也不必扫全表。返回正在扫描、因此要重新安排一次的:扫到的可能是断开时的样子。
    pub fn iface_back(&mut self, i: IfIndex) -> Vec<KrtId> {
        let via: HashSet<u32> = (0u32..)
            .zip(&self.attrs.items)
            .filter(|(_, a)| {
                let hops = a.as_ref().map_or(&[][..], |a| a.0.dest.next_hops());
                hops.iter().any(|h| h.iface == i)
            })
            .map(|(n, _)| n)
            .collect();
        let mut again = Vec::new();
        if via.is_empty() {
            return again;
        }
        // 起来后的第一轮还没扫完的也算:已经见到的可能刚被内核删掉
        let live = |t: &Table| t.initialized || t.scanning;
        let ids: Vec<_> = self.tables.iter().filter(|t| live(t.1)).collect();
        let mut ids: Vec<_> = ids.into_iter().map(|t| *t.0).collect();
        ids.sort_by_key(|k| k.0);
        for id in ids {
            let Some(t) = self.tables.get_mut(&id) else {
                continue;
            };
            if t.scanning {
                // 换掉轮次,这一轮剩下的结果就不认了;标记也只在那一轮里有意义
                t.scanning = false;
                t.epoch = 0;
                t.stale.clear();
                t.routes.remark(|f| f & SYNCED);
                again.push(id);
            }
            if !t.initialized {
                // 重扫时自然补上
                continue;
            }
            let table = t.cfg.table;
            // 去邻居的往往是单个地址,会话和别的路由都等着它:先写。有上限,多的跟着后面一起补
            let first: Vec<_> = t
                .routes
                .iter()
                .filter(|(n, a, _)| host(n) && via.contains(a))
                .take(HOSTS_FIRST)
                .map(|(n, a, _)| (n, a))
                .collect();
            let left = t.routes.stale_attrs(|a| via.contains(&a));
            for (n, _) in &first {
                t.routes.mark(n, 0);
            }
            for (n, a) in &first {
                if let Some(a) = self.attrs.get(*a) {
                    self.replace(id, n, table, Some(&a), Some(&a));
                }
            }
            self.flush();
            if left > first.len() {
                self.work.push_back(Work::Fill {
                    id,
                    at: Cursor::default(),
                    left: left - first.len(),
                    redo: Vec::new(),
                    tries: 0,
                    ours: true,
                });
            }
        }
        again
    }

    /// 某个内核协议现在记着多少条。
    pub fn count(&self, id: KrtId) -> usize {
        self.tables.get(&id).map_or(0, |t| t.routes.len())
    }
    /// 清空、补缺这些大活还剩多少条。
    pub fn left(&self) -> usize {
        let one = |w: &Work| match w {
            Work::Clear { rest, redo, .. } => rest.len() + redo.len(),
            Work::Purge { rest, redo, .. } => rest.len() + redo.len(),
            Work::Fill { left, redo, .. } => left + redo.len(),
        };
        self.work.iter().map(one).sum()
    }
    /// (内核还没确认的, 内核拒绝的)条数。逐条数,只在有人问的时候用。
    pub fn unsynced(&self, id: KrtId) -> (usize, usize) {
        let Some(t) = self.tables.get(&id) else {
            return (0, 0);
        };
        let failed = t.status.failed_count();
        let left = t.routes.without(SYNCED);
        (left.saturating_sub(failed), failed)
    }
    /// 这份扫描结果属不属于正在进行的那一轮。协议停掉马上又起来时,旧的那一轮还会有迟到的。
    pub fn is_current(&self, req: &ScanRequest) -> bool {
        let t = self.tables.get(&req.id);
        t.is_some_and(|t| t.scanning && t.epoch == req.epoch)
    }
    pub fn is_initialized(&self, id: KrtId) -> bool {
        self.tables.get(&id).is_some_and(|t| t.initialized)
    }
}

/// 打乱次序。内核删 IPv4 路由时要在同一个大节点里往后找,按地址从小到大删是最坏情形,
/// 实测慢几十倍;[`Ledger`] 给出的次序正好是这种。
fn shuffle<T>(v: &mut [T]) {
    let mut x = 0x9e37_79b9_7f4a_7c15u64 ^ v.len() as u64;
    for i in (1..v.len()).rev() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        v.swap(i, (x % (i as u64 + 1)) as usize);
    }
}

/// `nl_allow_replace`:内核里 (前缀, metric) 是主键,metric 变了不能用替换;
/// IPv6 只有换成带网关的普通路由才可靠。
fn can_replace(net: &Net, new: &KAttrs, old: &KAttrs) -> bool {
    if kernel_metric(net, new.metric) != kernel_metric(net, old.metric) {
        return false;
    }
    match net {
        Net::Ip4(_) => true,
        // 标签路由也一样:换成不可达的,内核不收,旧的要先删掉
        _ => new.dest.next_hops().first().is_some_and(|n| n.gw.is_some()),
    }
}

/// IPv6 不带 metric 时内核填 1024;标签路由没有 metric,配置里写了也不起作用。
fn kernel_metric(net: &Net, m: u32) -> u32 {
    match net {
        Net::Ip6(_) if m == 0 => 1024,
        // 标签路由没有 metric
        Net::Mpls(_) => 0,
        _ => m,
    }
}

fn host(n: &Net) -> bool {
    match n {
        Net::Ip4(p) => p.plen() == 32,
        Net::Ip6(p) => p.plen() == 128,
        _ => false,
    }
}

fn same_dest(a: &Dest, b: &Dest) -> bool {
    match (a, b) {
        (Dest::Unicast(x), Dest::Unicast(y)) if x.len() > 1 || y.len() > 1 => {
            // 内核给出的次序不一定是我们写的次序
            let sort = |v: &NextHops| {
                let mut v = v.clone();
                v.sort_by(|a, b| a.order(b));
                v
            };
            sort(x) == sort(y)
        }
        _ => a == b,
    }
}

fn same_route(net: &Net, a: &KAttrs, b: &KAttrs) -> bool {
    // 只有 IPv4 有 scope 和 realm
    let v4 = matches!(net, Net::Ip4(_));
    same_dest(&a.dest, &b.dest)
        && a.prefsrc == b.prefsrc
        && a.metrics == b.metrics
        && (!v4 || (a.realm == b.realm && a.effective_scope() == b.effective_scope()))
}

/// 写内核用的套接字。
pub struct NetlinkIo {
    sock: Socket,
    buf: Vec<u8>,
    /// 头一次要改标签路由时才开。
    watch: Option<Watch>,
}

impl NetlinkIo {
    pub fn new() -> io::Result<Self> {
        let sock = Socket::open(0)?;
        sock.set_cap_ack()?;
        sock.set_rcvbuf(1 << 20)?;
        Ok(Self {
            sock,
            buf: vec![0; RX_BUF],
            watch: None,
        })
    }
}

impl KernelIo for NetlinkIo {
    fn owners(&mut self, labels: &[u32]) -> io::Result<Vec<Option<u8>>> {
        let w = match &mut self.watch {
            Some(w) => w,
            None => self.watch.insert(Watch::new(&self.sock)?),
        };
        w.owners(labels)
    }
    fn make_good(&mut self) -> io::Result<Vec<Harm>> {
        match &mut self.watch {
            Some(w) => w.make_good(&self.sock),
            None => Ok(Vec::new()),
        }
    }
    /// 请求不带 `NLM_F_ACK`:内核在 `send` 返回之前就处理完整批,只有失败的才留下应答。
    fn exec(&mut self, b: &Builder) -> io::Result<Vec<(u32, i32)>> {
        self.sock.send(b.bytes())?;
        let mut out = Vec::new();
        loop {
            match self.sock.recv(&mut self.buf, false) {
                Ok(n) => out.extend(
                    Msgs(self.buf.get(..n).unwrap_or(&[]))
                        .filter_map(|m| Some((m.seq, m.error().filter(|e| *e != 0)?))),
                ),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(out),
                Err(e) => return Err(e),
            }
        }
    }
}

/// 收内核路由变化通知的套接字。
pub fn watch_socket() -> io::Result<Socket> {
    let s = Socket::open((libc::RTMGRP_IPV4_ROUTE | libc::RTMGRP_IPV6_ROUTE) as u32)?;
    s.set_rcvbuf(4 << 20)?;
    Ok(s)
}

/// 扫描线程用:把一张内核表读出来,分批交给 `f`。阻塞。
/// 返回假表示扫描途中表有变动、内核标了"可能不全",这一轮不能用来补缺。
pub fn scan(
    sock: &Socket,
    req: &ScanRequest,
    seq: u32,
    buf: &mut [u8],
    batch: usize,
    mut f: impl FnMut(Vec<KRoute>),
) -> io::Result<bool> {
    let mut b = Builder::default();
    dump_routes(&mut b, seq, req.cfg.family, req.cfg.table);
    let mut v = Vec::with_capacity(batch);
    let mut complete = true;
    let r = sock.dump(&b, seq, buf, |m| {
        complete &= m.flags & libc::NLM_F_DUMP_INTR as u16 == 0;
        // 内核不支持按表过滤时会给出全部。没加载 mpls 模块时,问标签路由它答的是所有地址族的路由:
        // 不看地址族就会把别的表里自己写的当成残留删掉
        let ours = |r: &KRoute| {
            r.table == req.cfg.table && Family::of(r.net.net_type()) == Some(req.cfg.family)
        };
        if let Some(r) = parse_route(&m).filter(ours) {
            v.push(r);
            if v.len() >= batch {
                f(std::mem::replace(&mut v, Vec::with_capacity(batch)));
            }
        }
    });
    f(v);
    match r {
        Ok(()) => Ok(complete),
        // 开了严格过滤时,还没建立的表返回 ENOENT:等于空表
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(true),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbird_core::{IfIndex, NextHop, Prefix4, Prefix6};
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::rc::Rc;

    /// 假内核:按 (前缀, metric) 存,语义照 Linux。
    #[derive(Default)]
    struct Fake {
        routes: BTreeMap<(Net, u32), KRoute>,
        ops: Vec<(Op, Net)>,
        refuse: Option<Net>,
        overrun: bool,
        /// 接下来各批整批失败:错误号,以及失败前做了几条。
        broken: VecDeque<(i32, usize)>,
        /// 这条路由还要失败几次。
        flaky: BTreeMap<Net, (i32, u32)>,
        /// 问过归属之后、动手之前,别人写进来的。
        sneak: Vec<KRoute>,
        /// 被我们误动的别人的。
        harmed: Vec<KRoute>,
        /// 问归属时出错。
        mute: bool,
    }
    #[derive(Clone, Default)]
    struct Io(Rc<RefCell<Fake>>);

    impl KernelIo for Io {
        fn exec(&mut self, b: &Builder) -> io::Result<Vec<(u32, i32)>> {
            let mut k = self.0.borrow_mut();
            for r in std::mem::take(&mut k.sneak) {
                k.routes.insert((r.net, 0), r);
            }
            let mut errs = Vec::new();
            let broken = k.broken.pop_front();
            for (i, m) in Msgs(b.bytes()).enumerate() {
                if let Some((e, _)) = broken.filter(|b| b.1 == i) {
                    return Err(io::Error::from_raw_os_error(e));
                }
                let del = m.ty == libc::RTM_DELROUTE;
                let op = if del {
                    Op::Delete
                } else if m.flags & libc::NLM_F_REPLACE as u16 != 0 {
                    Op::Replace
                } else {
                    Op::Add
                };
                // 删除请求不带类型,补一个让解析器认得
                let mut body = m.body.to_vec();
                if del {
                    body[7] = libc::RTN_BLACKHOLE;
                }
                let r = parse_route(&crate::nl::Msg { body: &body, ..m }).unwrap();
                k.ops.push((op, r.net));
                let key = (r.net, r.attrs.metric);
                let has = k.routes.contains_key(&key);
                let flaky = k.flaky.get_mut(&r.net).filter(|f| f.1 > 0).map(|f| {
                    f.1 -= 1;
                    f.0
                });
                let e = match op {
                    _ if flaky.is_some() => flaky.unwrap_or(0),
                    _ if k.refuse == Some(r.net) => libc::EINVAL,
                    Op::Delete if !has => libc::ESRCH,
                    Op::Delete => {
                        let old = k.routes.remove(&key);
                        let theirs = old.filter(|o| o.protocol != RTPROT_BIRD);
                        k.harmed
                            .extend(theirs.filter(|o| matches!(o.net, Net::Mpls(_))));
                        0
                    }
                    Op::Add if has => libc::EEXIST,
                    _ => {
                        let old = k.routes.insert(key, KRoute { new: true, ..r });
                        let theirs = old.filter(|o| o.protocol != RTPROT_BIRD);
                        k.harmed
                            .extend(theirs.filter(|o| matches!(o.net, Net::Mpls(_))));
                        0
                    }
                };
                if e != 0 {
                    errs.push((m.seq, e));
                }
            }
            if let Some((e, _)) = broken {
                return Err(io::Error::from_raw_os_error(e));
            }
            if std::mem::take(&mut k.overrun) {
                return Err(io::Error::from_raw_os_error(libc::ENOBUFS));
            }
            Ok(errs)
        }
        fn owners(&mut self, labels: &[u32]) -> io::Result<Vec<Option<u8>>> {
            let k = self.0.borrow();
            if k.mute {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            let one = |l: &u32| k.routes.get(&(Net::Mpls(*l), 0)).map(|r| r.protocol);
            Ok(labels.iter().map(one).collect())
        }
        fn make_good(&mut self) -> io::Result<Vec<Harm>> {
            let mut k = self.0.borrow_mut();
            let mut out = Vec::new();
            for r in std::mem::take(&mut k.harmed) {
                let Net::Mpls(label) = r.net else { continue };
                let protocol = r.protocol;
                k.routes.insert((r.net, 0), r);
                out.push(Harm {
                    label,
                    protocol,
                    restored: true,
                });
            }
            Ok(out)
        }
    }

    const ID: KrtId = KrtId(1);

    fn net(i: u8) -> Net {
        Net::Ip4(Prefix4::new([198, 51, 100, i * 4].into(), 30).unwrap())
    }
    fn via(gw: u8, metric: u32) -> Arc<KAttrs> {
        Arc::new(KAttrs::new(
            Dest::via([192, 0, 2, gw].into(), IfIndex(2)),
            metric,
        ))
    }

    struct Rig {
        s: Syncer<Io>,
        k: Rc<RefCell<Fake>>,
        st: Arc<SyncStatus>,
    }

    impl Rig {
        fn new() -> Self {
            let io = Io::default();
            let k = io.0.clone();
            let mut s = Syncer::new(io);
            let st = s
                .add(
                    ID,
                    KrtConfig {
                        family: Family::V4,
                        table: 100,
                    },
                )
                .unwrap();
            Self { s, k, st }
        }
        fn dump(&self) -> Vec<KRoute> {
            self.k.borrow().routes.values().cloned().collect()
        }
        /// 把大活做完。
        fn finish(&mut self) {
            while self.s.busy() {
                assert!(self.s.step() != Step::Idle);
            }
        }
        fn sync(&mut self) {
            let r = self.s.begin_scan(ID).unwrap();
            for x in self.dump() {
                self.s.scanned(&r, x);
            }
            self.s.end_scan(&r, true);
            self.finish();
        }
        fn set(&mut self, i: u8, a: Option<Arc<KAttrs>>) {
            self.s.set(ID, net(i), a);
            self.s.flush();
        }
        fn preload(&self, i: u8, a: Arc<KAttrs>, protocol: u8) {
            let r = KRoute {
                new: true,
                net: net(i),
                table: 100,
                protocol,
                attrs: (*a).clone(),
            };
            self.k
                .borrow_mut()
                .routes
                .insert((r.net, r.attrs.metric), r);
        }
        fn take_ops(&self) -> Vec<(Op, Net)> {
            std::mem::take(&mut self.k.borrow_mut().ops)
        }
    }

    #[test]
    fn restart_keeps_matching_routes_and_removes_leftovers() {
        let mut r = Rig::new();
        r.preload(1, via(1, 32), RTPROT_BIRD); // 不变
        r.preload(2, via(9, 32), RTPROT_BIRD); // 去向变了
        r.preload(3, via(1, 32), RTPROT_BIRD); // 不再需要
        r.preload(4, via(1, 5), 4); // 别人写的
        r.preload(5, via(1, 77), RTPROT_BIRD); // 以前用别的 metric 写的
        r.set(1, Some(via(1, 32)));
        r.set(2, Some(via(1, 32)));
        r.set(5, Some(via(1, 32)));
        r.set(6, Some(via(1, 32)));
        // 下发没收齐之前,一条都不能动
        r.sync();
        assert!(r.take_ops().is_empty() && r.st.is_unsynced(&net(1)));
        r.s.feed_end(ID);
        r.sync();
        let mut ops = r.take_ops();
        ops.sort_by_key(|o| (o.1, o.0 == Op::Add));
        assert_eq!(
            ops,
            [
                (Op::Replace, net(2)),
                (Op::Delete, net(3)),
                (Op::Delete, net(5)),
                (Op::Add, net(5)),
                (Op::Add, net(6)),
            ]
        );
        assert!(!r.st.is_unsynced(&net(1)) && !r.st.is_unsynced(&net(6)));
        assert_eq!(r.k.borrow().routes.len(), 5);
        r.sync();
        assert!(r.take_ops().is_empty());
        // 停止:只删自己的
        r.s.remove(ID, true);
        r.finish();
        let left = r.dump();
        assert!(left.len() == 1 && left[0].protocol == 4);
        assert!(r.s.attrs.index.is_empty());
    }

    /// 标签路由在内核里没有 metric:协议配了 metric 也不能每次扫描都当成不一致。
    #[test]
    fn label_routes_ignore_the_metric() {
        let mut r = Rig::new();
        let f = Family::Mpls;
        r.s.add(
            KrtId(2),
            KrtConfig {
                family: f,
                table: 254,
            },
        )
        .unwrap();
        r.s.feed_end(KrtId(2));
        let label = |l, a: &KAttrs, protocol| KRoute {
            new: true,
            net: Net::Mpls(l),
            table: 254,
            protocol,
            attrs: a.clone(),
        };
        let q = r.s.begin_scan(KrtId(2)).unwrap();
        assert_eq!(q.cfg.family, f);
        // 上次留下的一条,别的程序的一条
        let left = label(100, &via(1, 0), RTPROT_BIRD);
        r.k.borrow_mut().routes.insert((left.net, 0), left.clone());
        r.s.scanned(&q, left);
        r.s.scanned(&q, label(700, &via(1, 0), 4));
        r.s.end_scan(&q, true);
        r.finish();
        assert_eq!(r.take_ops(), [(Op::Delete, Net::Mpls(100))]);
        r.s.set(KrtId(2), Net::Mpls(101), Some(via(1, 32)));
        r.s.flush();
        assert_eq!(r.take_ops().len(), 1);
        for _ in 0..2 {
            let q = r.s.begin_scan(KrtId(2)).unwrap();
            r.s.scanned(&q, label(101, &via(1, 0), RTPROT_BIRD));
            r.s.end_scan(&q, true);
            r.finish();
        }
        assert!(r.take_ops().is_empty());
    }

    /// 我们也要的标签被别人占着:提醒一次,不再去试;放掉之后下一轮补上。
    #[test]
    fn a_taken_label_is_yielded_until_it_is_free() {
        let mut r = Rig::new();
        let cfg = KrtConfig {
            family: Family::Mpls,
            table: 254,
        };
        r.s.add(KrtId(2), cfg).unwrap();
        r.s.feed_end(KrtId(2));
        let theirs = KRoute {
            new: true,
            net: Net::Mpls(100),
            table: 254,
            protocol: 3,
            attrs: (*via(1, 0)).clone(),
        };
        r.k.borrow_mut()
            .routes
            .insert((theirs.net, 0), theirs.clone());
        r.s.set(KrtId(2), Net::Mpls(100), Some(via(2, 0)));
        let mut told = 0;
        for _ in 0..4 {
            let q = r.s.begin_scan(KrtId(2)).unwrap();
            r.s.scanned(&q, theirs.clone());
            r.s.end_scan(&q, true);
            r.finish();
            told += (r.s.notices.drain(..))
                .filter(|n| *n == Notice::NotOurs(theirs.net, 3))
                .count();
            assert!(r.take_ops().is_empty(), "不该去试");
        }
        assert_eq!(told, 1);
        assert_eq!(r.k.borrow().routes[&(theirs.net, 0)], theirs);
        r.k.borrow_mut().routes.clear();
        let q = r.s.begin_scan(KrtId(2)).unwrap();
        r.s.end_scan(&q, true);
        r.finish();
        assert_eq!(r.take_ops(), [(Op::Add, theirs.net)]);
    }

    /// 内核只收有下一跳的标签路由,换成不可达时替换会失败、旧的还在转发,所以要先删。
    #[test]
    fn a_label_that_became_unreachable_is_deleted_first() {
        let old = via(1, 0);
        let lost = KAttrs::new(Dest::Unreachable, 0);
        assert!(can_replace(&Net::Mpls(100), &via(2, 7), &old));
        assert!(!can_replace(&Net::Mpls(100), &lost, &old));
    }

    #[test]
    fn persist_leaves_everything() {
        let mut r = Rig::new();
        r.s.feed_end(ID);
        r.sync();
        r.set(1, Some(via(1, 32)));
        r.s.remove(ID, false);
        r.finish();
        assert_eq!(r.dump().len(), 1);
    }

    #[test]
    fn changes_during_scan_are_not_undone() {
        let mut r = Rig::new();
        r.s.feed_end(ID);
        for i in 1..5 {
            r.set(i, Some(via(1, 32)));
        }
        r.sync();
        r.take_ops();
        // 扫描读到旧样子之后,1 换了去向,2 撤销,6 新增
        let q = r.s.begin_scan(ID).unwrap();
        assert!(r.s.begin_scan(ID).is_none());
        let old = r.dump();
        r.set(1, Some(via(2, 32)));
        r.set(2, None);
        r.set(6, Some(via(3, 32)));
        r.take_ops();
        for x in old {
            r.s.scanned(&q, x);
        }
        r.s.end_scan(&q, true);
        r.finish();
        // 只多了一次无害的删除,1 和 6 没被改回去
        assert_eq!(r.take_ops(), [(Op::Delete, net(2))]);
        let want: Vec<_> = r
            .dump()
            .iter()
            .map(|x| (x.net, x.attrs.dest.clone()))
            .collect();
        assert_eq!(want.len(), 4);
        assert_eq!(want[0], (net(1), via(2, 32).dest.clone()));
        // 某条被外人删掉,下一轮补上
        r.k.borrow_mut().routes.remove(&(net(3), 32));
        r.sync();
        assert_eq!(r.take_ops(), [(Op::Add, net(3))]);
    }

    #[test]
    fn incomplete_scan_does_not_install() {
        let mut r = Rig::new();
        r.s.feed_end(ID);
        r.set(1, Some(via(1, 32)));
        let q = r.s.begin_scan(ID).unwrap();
        r.s.end_scan(&q, false);
        r.finish();
        assert!(r.take_ops().is_empty() && !r.s.is_initialized(ID));
        r.sync();
        assert_eq!(r.take_ops(), [(Op::Add, net(1))]);
    }

    #[test]
    fn failures_are_reported_and_retried() {
        let mut r = Rig::new();
        r.s.feed_end(ID);
        r.sync();
        r.k.borrow_mut().refuse = Some(net(1));
        r.set(1, Some(via(1, 32)));
        r.set(2, Some(via(1, 32)));
        assert!(r.st.is_unsynced(&net(1)) && !r.st.is_unsynced(&net(2)));
        assert_eq!(r.s.notices, [Notice::Failed(net(1), libc::EINVAL)]);
        r.k.borrow_mut().refuse = None;
        r.sync();
        assert!(!r.st.is_unsynced(&net(1)));
        // 应答溢出:算没同步,下一轮对账恢复,不重复写
        r.k.borrow_mut().overrun = true;
        r.set(3, Some(via(1, 32)));
        assert!(r.st.is_unsynced(&net(3)));
        r.take_ops();
        r.sync();
        assert!(!r.st.is_unsynced(&net(3)) && r.take_ops().is_empty());
        // 撤销掉一条失败的,失败记录也要清掉
        r.k.borrow_mut().refuse = Some(net(4));
        r.set(4, Some(via(1, 32)));
        assert_eq!(r.st.failed_count(), 1);
        r.set(4, None);
        assert_eq!(r.st.failed_count(), 0);
    }

    #[test]
    fn replace_rules_follow_bird() {
        let v6 = Net::Ip6(Prefix6::new("2001:db8::".parse().unwrap(), 48).unwrap());
        let g6 = |m| KAttrs::new(Dest::via("2001:db8::1".parse().unwrap(), IfIndex(1)), m);
        assert!(can_replace(&net(1), &via(1, 5), &via(2, 5)));
        assert!(!can_replace(&net(1), &via(1, 5), &via(1, 6)));
        assert!(can_replace(&v6, &g6(0), &g6(1024)));
        assert!(!can_replace(
            &v6,
            &KAttrs::new(Dest::Unreachable, 5),
            &g6(5)
        ));
        assert!(!can_replace(
            &v6,
            &KAttrs::new(Dest::device(IfIndex(1)), 5),
            &g6(5)
        ));
        // 多下一跳不计较次序
        let hops = |a: [u8; 2]| {
            Dest::Unicast(
                a.iter()
                    .map(|x| NextHop::new(Some([192, 0, 2, *x].into()), IfIndex(1)))
                    .collect(),
            )
        };
        assert!(same_dest(&hops([1, 2]), &hops([2, 1])));
        assert!(!same_dest(&hops([1, 2]), &hops([1, 3])));
    }

    #[test]
    fn second_owner_of_a_kernel_table_is_refused() {
        let mut r = Rig::new();
        let c = KrtConfig {
            family: Family::V4,
            table: 100,
        };
        assert_eq!(r.s.add(KrtId(2), c).err(), Some(ID));
        assert!(r
            .s
            .add(
                KrtId(2),
                KrtConfig {
                    family: Family::V6,
                    ..c
                }
            )
            .is_ok());
    }

    /// 补缺途中不停地改、撤、加:改过的立刻写进内核,之后补到那里不能用旧样子盖回去,撤掉的不能又
    /// 补回来;没动过的一条不漏。补完就对,不靠再扫一遍。中间夹着没扫完整的一轮、整批失败的一批。
    #[test]
    fn changes_during_the_first_fill_win() {
        let net =
            |k: usize| Net::Ip4(Prefix4::new((0xc633_0000 + k as u32 * 4).into(), 30).unwrap());
        let mut left_behind = 0;
        for seed in 1..=60u64 {
            let mut rng = crate::nl::testutil::Rng(seed);
            let mut r = Rig::new();
            r.s.batch_msgs = BATCH_MIN;
            let mut want: BTreeMap<Net, Dest> = BTreeMap::new();
            for k in 0..600 {
                let a = via(rng.below(200) as u8 + 1, 32);
                want.insert(net(k), a.dest.clone());
                r.s.set(ID, net(k), Some(a));
            }
            r.s.feed_end(ID);
            if seed % 3 == 0 {
                // 没扫完整的一轮:见到的几条不能影响下一轮
                let q = r.s.begin_scan(ID).unwrap();
                for k in 0..50 {
                    let (n, a) = (net(k), want[&net(k)].clone());
                    let attrs = KAttrs::new(a, 32);
                    let x = KRoute {
                        new: true,
                        net: n,
                        table: 100,
                        protocol: RTPROT_BIRD,
                        attrs,
                    };
                    r.s.scanned(&q, x);
                }
                r.s.end_scan(&q, false);
            }
            let q = r.s.begin_scan(ID).unwrap();
            r.s.end_scan(&q, true);
            assert_eq!(r.s.left(), 600);
            if seed % 4 == 0 {
                r.k.borrow_mut().broken.push_back((libc::ENOBUFS, 5));
            }
            let mut touched = std::collections::BTreeSet::new();
            while r.s.busy() {
                let was = r.s.left();
                assert!(r.s.step() != Step::Idle);
                assert!(r.s.left() <= was);
                for _ in 0..rng.below(20) {
                    let n = net(rng.below(700));
                    let a = (rng.below(3) > 0).then(|| via(rng.below(200) as u8 + 1, 32));
                    match &a {
                        Some(a) => want.insert(n, a.dest.clone()),
                        None => want.remove(&n),
                    };
                    r.s.set(ID, n, a);
                    touched.insert(n);
                }
                r.s.flush();
                // 动过的此刻就该是对的
                if seed % 4 != 0 {
                    let k = r.k.borrow();
                    for n in &touched {
                        assert_eq!(k.routes.get(&(*n, 32)).map(|x| &x.attrs.dest), want.get(n));
                    }
                }
            }
            left_behind += touched.len();
            assert!(!r.st.is_unsynced(&net(0)) || seed % 4 == 0);
            // 失败过的那批里也许有刚写的,由通知引起的扫描来补;别的情形不许靠它
            if seed % 4 == 0 {
                r.sync();
            }
            let got = r.dump().into_iter().map(|x| (x.net, x.attrs.dest));
            assert_eq!(got.collect::<BTreeMap<_, _>>(), want, "种子 {seed}");
        }
        assert!(left_behind > 1000);
    }

    /// 补到一半放弃、扫描结束后又来了迟到的:留下的标记都不能让下一轮把缺的当成有。
    #[test]
    fn leftover_marks_do_not_hide_missing_routes() {
        let net =
            |k: usize| Net::Ip4(Prefix4::new((0xc633_0000 + k as u32 * 4).into(), 30).unwrap());
        let mut r = Rig::new();
        // 十条里缺一条:一步看不了多少条,每批都装不满,前面的一直失败到放弃时,后面的还标着
        for k in 0..3000 {
            r.s.set(ID, net(k), Some(via(1, 32)));
            if k % 10 > 0 {
                let attrs = (*via(1, 32)).clone();
                let x = KRoute {
                    new: true,
                    net: net(k),
                    table: 100,
                    protocol: RTPROT_BIRD,
                    attrs,
                };
                r.k.borrow_mut().routes.insert((net(k), 32), x);
            }
        }
        r.s.feed_end(ID);
        let q = r.s.begin_scan(ID).unwrap();
        for x in r.dump() {
            r.s.scanned(&q, x);
        }
        r.s.end_scan(&q, true);
        assert_eq!(r.s.left(), 300);
        for _ in 0..TRIES {
            r.k.borrow_mut().broken.push_back((libc::ENOBUFS, 0));
        }
        let gave_up = (0..100).any(|_| r.s.step() == Step::Rescan(ID));
        assert!(gave_up && !r.s.busy() && r.dump().len() == 2700);
        r.sync();
        assert_eq!(r.dump().len(), 3000);
        // 上一轮的迟到了,而那条此后被别人删掉
        let q = r.s.begin_scan(ID).unwrap();
        let all = r.dump();
        for x in all.clone() {
            r.s.scanned(&q, x);
        }
        r.s.end_scan(&q, true);
        r.finish();
        r.s.scanned(&q, all[7].clone());
        r.k.borrow_mut().routes.remove(&(all[7].net, 32));
        r.sync();
        assert_eq!(r.dump().len(), 3000);
    }

    /// 协议停掉马上又起来:旧扫描迟到的结果不能算进新的一轮,否则清掉的会被当成还在。
    #[test]
    fn scans_of_a_restarted_protocol_do_not_mix() {
        let mut r = Rig::new();
        r.set(1, Some(via(1, 32)));
        r.s.feed_end(ID);
        r.sync();
        let old = r.s.begin_scan(ID).unwrap();
        let late = r.dump();
        let cfg = old.cfg;
        r.s.remove(ID, true);
        r.finish();
        assert!(r.dump().is_empty());
        r.st = r.s.add(ID, cfg).unwrap();
        r.set(1, Some(via(1, 32)));
        r.s.feed_end(ID);
        // 旧协议扫过几轮,新协议就试几轮,总会轮到同一个数
        for _ in 0..3 {
            let q = r.s.begin_scan(ID).unwrap();
            assert!(r.s.is_current(&q) && !r.s.is_current(&old));
            for x in late.clone() {
                r.s.scanned(&old, x);
            }
            r.s.end_scan(&old, true);
            for x in r.dump() {
                r.s.scanned(&q, x);
            }
            r.s.end_scan(&q, true);
            r.finish();
            assert_eq!(r.dump().len(), 1);
        }
    }

    /// 缺的当轮就补,不管扫到第几轮。轮次各协议共用、一直往上涨,标记要是只记它的低几位,
    /// 转过一圈就把从没见过的、很久以前见过的当成刚见过。
    ///
    /// 现在两个标记扫完就清。怎么改坏会不过:`end_scan` 里没扫完整时不清,或者扫完时留着 [`SEEN`];
    /// 改回记轮次,低 8 位的在第 256 轮不过,只把 0 让出来的隔 255 轮不过。
    #[test]
    fn missing_routes_are_added_whatever_the_scan_number() {
        // 从没在内核里见过的
        for first in (1..=520).chain(65_530..=65_540) {
            let mut r = Rig::new();
            r.s.scans = first - 1;
            r.set(1, Some(via(1, 32)));
            r.s.feed_end(ID);
            r.sync();
            assert_eq!(r.dump().len(), 1, "第 {first} 轮");
        }
        // 见过,后来没了;中间隔的是别的协议的扫描。上一轮扫完整了没有都一样
        for gap in (1..=520).chain(65_530..=65_540) {
            for complete in [true, false] {
                let mut r = Rig::new();
                r.set(1, Some(via(1, 32)));
                r.s.feed_end(ID);
                r.sync();
                let q = r.s.begin_scan(ID).unwrap();
                for x in r.dump() {
                    r.s.scanned(&q, x);
                }
                r.s.end_scan(&q, complete);
                r.finish();
                r.k.borrow_mut().routes.clear();
                r.s.scans += gap - 1;
                r.sync();
                assert_eq!(r.dump().len(), 1, "隔 {gap} 轮,扫完整 {complete}");
            }
        }
        // 扫描途中写过、又被别人删掉的,也一样
        for gap in (1..=520).chain(65_530..=65_540) {
            let mut r = Rig::new();
            r.s.feed_end(ID);
            r.sync();
            let q = r.s.begin_scan(ID).unwrap();
            r.set(1, Some(via(1, 32)));
            r.s.end_scan(&q, true);
            r.finish();
            r.k.borrow_mut().routes.clear();
            r.s.scans += gap - 1;
            r.sync();
            assert_eq!(r.dump().len(), 1, "写过,隔 {gap} 轮");
        }
    }

    fn label_rig() -> Rig {
        let mut r = Rig::new();
        r.s.remove(ID, false);
        r.finish();
        let c = KrtConfig {
            family: Family::Mpls,
            table: 100,
        };
        r.st = r.s.add(ID, c).unwrap();
        r.s.feed_end(ID);
        r.sync();
        r
    }
    fn theirs(l: u32, gw: u8) -> KRoute {
        KRoute {
            new: true,
            net: Net::Mpls(l),
            table: 100,
            protocol: 3,
            attrs: (*via(gw, 0)).clone(),
        }
    }

    /// 别人的标签路由:同一个标签我们写不进去,也绝不改、不删;停协议、清残留、重启接手都一样。
    #[test]
    fn labels_of_others_are_never_touched() {
        let mut r = label_rig();
        let l = Net::Mpls(100);
        r.k.borrow_mut().routes.insert((l, 0), theirs(100, 9));
        r.s.set(ID, l, Some(via(1, 0)));
        r.s.set(ID, Net::Mpls(101), Some(via(1, 0)));
        r.s.flush();
        assert!(r.s.notices.contains(&Notice::Taken(l)) && r.st.is_unsynced(&l));
        // 自己的被别人整个换掉了(`ip route replace`),之后我们改它、撤它
        let ours = Net::Mpls(101);
        r.k.borrow_mut().routes.insert((ours, 0), theirs(101, 8));
        r.s.set(ID, ours, Some(via(2, 0)));
        r.s.flush();
        assert!(r.s.notices.contains(&Notice::NotOurs(ours, 3)));
        r.s.set(ID, l, Some(via(3, 0)));
        r.s.set(ID, l, None);
        r.s.flush();
        r.sync();
        r.s.remove(ID, true);
        r.finish();
        let want = vec![theirs(100, 9), theirs(101, 8)];
        assert_eq!(r.dump(), want);
        // 归属问不出来时不动
        let mut r = label_rig();
        r.s.set(ID, l, Some(via(1, 0)));
        r.s.flush();
        r.k.borrow_mut().mute = true;
        r.s.set(ID, l, None);
        assert!(!r.s.flush() && r.dump().len() == 1);
        r.k.borrow_mut().mute = false;
        r.sync();
        assert!(r.dump().is_empty());
    }

    /// 问过之后、动手之前,别人正好换掉同一个标签:照原样写回,记下来;我们那条算没写进去。
    #[test]
    fn a_label_taken_in_between_is_given_back() {
        for gone in [false, true] {
            let mut r = label_rig();
            let l = Net::Mpls(100);
            r.s.set(ID, l, Some(via(1, 0)));
            r.s.flush();
            assert!(!r.st.is_unsynced(&l));
            r.k.borrow_mut().sneak.push(theirs(100, 9));
            r.s.set(ID, l, (!gone).then(|| via(2, 0)));
            r.s.flush();
            assert_eq!(r.dump(), vec![theirs(100, 9)]);
            let h = Harm {
                label: 100,
                protocol: 3,
                restored: true,
            };
            assert!(r.s.notices.contains(&Notice::Harmed(h)));
            assert_eq!(r.st.is_unsynced(&l), !gone);
            r.sync();
            assert_eq!(r.dump(), vec![theirs(100, 9)]);
        }
    }

    /// 几方抢同一批标签,随便怎么交错:别人写的一条不丢、不变;没人占的都是我们该有的样子。
    #[test]
    fn labels_survive_any_interleaving() {
        let (mut raced, mut kept) = (0, 0);
        for seed in 1..=300u64 {
            let mut rng = crate::nl::testutil::Rng(seed);
            let mut r = label_rig();
            let mut want: BTreeMap<Net, Dest> = BTreeMap::new();
            let mut other: BTreeMap<Net, KRoute> = BTreeMap::new();
            for _ in 0..80 {
                let l = 100 + rng.below(12) as u32;
                let gw = rng.below(200) as u8 + 1;
                match rng.below(8) {
                    0..=2 => {
                        want.insert(Net::Mpls(l), via(gw, 0).dest.clone());
                        r.s.set(ID, Net::Mpls(l), Some(via(gw, 0)));
                    }
                    3 => {
                        want.remove(&Net::Mpls(l));
                        r.s.set(ID, Net::Mpls(l), None);
                    }
                    4 => {
                        // 攒着的先落地,这样换掉的时刻才说得清
                        r.s.flush();
                        other.insert(Net::Mpls(l), theirs(l, gw));
                        let mut k = r.k.borrow_mut();
                        k.routes.insert((Net::Mpls(l), 0), theirs(l, gw));
                    }
                    5 => {
                        r.s.flush();
                        if other.remove(&Net::Mpls(l)).is_some() {
                            r.k.borrow_mut().routes.remove(&(Net::Mpls(l), 0));
                        }
                    }
                    6 => {
                        // 正好插在问和动之间
                        r.s.flush();
                        if let Some(w) = want.get_mut(&Net::Mpls(l)) {
                            w.clone_from(&via(7, 0).dest);
                            other.insert(Net::Mpls(l), theirs(l, gw));
                            r.k.borrow_mut().sneak.push(theirs(l, gw));
                            r.s.set(ID, Net::Mpls(l), Some(via(7, 0)));
                            r.s.flush();
                            // 没有动手的话,别人那条是随后写的
                            let mut k = r.k.borrow_mut();
                            for x in std::mem::take(&mut k.sneak) {
                                k.routes.insert((x.net, 0), x);
                            }
                            raced += 1;
                        }
                    }
                    _ => r.sync(),
                }
            }
            r.sync();
            r.sync();
            let k = r.k.borrow();
            for (n, x) in &other {
                assert_eq!(k.routes.get(&(*n, 0)), Some(x), "种子 {seed}");
                kept += 1;
            }
            for (n, d) in want.iter().filter(|x| !other.contains_key(x.0)) {
                let got = k.routes.get(&(*n, 0)).map(|x| (&x.attrs.dest, x.protocol));
                assert_eq!(got, Some((d, RTPROT_BIRD)), "种子 {seed}");
            }
            let extra = |n: &Net| !other.contains_key(n) && !want.contains_key(n);
            assert!(!k.routes.keys().any(|k| extra(&k.0)), "种子 {seed}");
        }
        assert!(raced > 500 && kept > 500, "{raced} {kept}");
    }

    /// 随机操作序列:不论何时扫描、扫描看到的是新是旧,最后内核必须与期望一致。
    #[test]
    fn random_interleavings_converge() {
        let mut rng = crate::nl::testutil::Rng(42);
        for _ in 0..300 {
            let mut r = Rig::new();
            let mut want: BTreeMap<Net, Dest> = BTreeMap::new();
            r.preload(rng.below(20) as u8, via(9, 32), RTPROT_BIRD);
            r.s.feed_end(ID);
            let mut scan: Option<(ScanRequest, Vec<KRoute>)> = None;
            for _ in 0..60 {
                match rng.below(8) {
                    0..5 => {
                        let i = rng.below(20) as u8;
                        let a = (rng.below(3) > 0).then(|| via(rng.below(3) as u8 + 1, 32));
                        match &a {
                            Some(a) => want.insert(net(i), a.dest.clone()),
                            None => want.remove(&net(i)),
                        };
                        r.s.set(ID, net(i), a);
                    }
                    5 => {
                        if let Some(q) = r.s.begin_scan(ID) {
                            scan = Some((q, r.dump()));
                        }
                    }
                    6 => {
                        if let Some((q, v)) = &mut scan {
                            for x in v.drain(..v.len() / 2) {
                                r.s.scanned(q, x);
                            }
                        }
                    }
                    _ => {
                        if let Some((q, v)) = scan.take() {
                            for x in v {
                                r.s.scanned(&q, x);
                            }
                            r.s.end_scan(&q, true);
                            r.finish();
                        }
                    }
                }
            }
            if let Some((q, v)) = scan.take() {
                for x in v {
                    r.s.scanned(&q, x);
                }
                r.s.end_scan(&q, true);
                r.finish();
            }
            r.sync();
            let got: BTreeMap<_, _> = r
                .dump()
                .into_iter()
                .map(|x| (x.net, x.attrs.dest))
                .collect();
            assert_eq!(got, want);
            assert_eq!(r.s.count(ID), want.len());
        }
    }

    /// 大活分步做:中间来的变化不会被旧内容盖掉,清完才报告。
    #[test]
    fn big_jobs_are_done_in_steps() {
        let mut r = Rig::new();
        r.s.batch_msgs = 8;
        r.s.target = i64::MAX;
        for i in 0..60 {
            r.set(i, Some(via(1, 0)));
        }
        r.s.feed_end(ID);
        let q = r.s.begin_scan(ID).unwrap();
        r.s.end_scan(&q, true);
        assert!(r.s.busy() && r.dump().is_empty(), "只登记,还没写");
        r.s.batch_msgs = 8;
        assert_eq!(r.s.step(), Step::More);
        let n = r.dump().len();
        assert!((1..=8).contains(&n), "一步最多一批,写了 {n}");
        // 没补完之前不扫描,否则会把没补的当成又丢了
        assert!(r.s.begin_scan(ID).is_none());
        for i in 0..60 {
            r.set(i, (i % 2 == 0).then(|| via(2, 0)));
        }
        r.s.flush();
        r.finish();
        let k = r.dump();
        assert_eq!(k.len(), 30);
        let gw = via(2, 0).dest.clone();
        assert!(k.iter().all(|x| x.attrs.dest == gw), "旧内容盖掉了新的");
        r.s.remove(ID, true);
        r.s.batch_msgs = 8;
        assert_eq!(r.s.step(), Step::More);
        assert!(!r.dump().is_empty());
        let mut done = Step::Idle;
        while r.s.busy() {
            done = r.s.step();
        }
        assert_eq!(done, Step::Cleared { id: ID, left: 0 });
        assert!(r.dump().is_empty());
        assert_eq!(r.s.attrs.index.len(), 0, "属性没有还清");
    }

    /// 清空途中哪一批失败、怎么失败,最后内核里都不能剩下我们的路由。
    #[test]
    fn bulk_deletes_do_not_follow_address_order() {
        let up = |v: Vec<(Op, Net)>| {
            let v: Vec<_> = v.into_iter().filter(|o| o.0 == Op::Delete).collect();
            let n = v.windows(2).filter(|w| w[0].1 < w[1].1).count();
            assert_eq!(v.len(), 60);
            assert!((18..42).contains(&n), "相邻两条里有 {n} 对是从小到大的");
        };
        // 扫描发现的残留,内核按地址次序给出
        let mut r = Rig::new();
        for i in 0..60 {
            r.preload(i, via(2, 0), RTPROT_BIRD);
        }
        r.s.feed_end(ID);
        r.sync();
        assert!(r.dump().is_empty());
        up(r.take_ops());
        // 整表清空
        for i in 0..60 {
            r.set(i, Some(via(2, 0)));
        }
        r.take_ops();
        r.s.remove(ID, true);
        r.finish();
        up(r.take_ops());
    }

    #[test]
    fn a_leftover_does_not_block_a_route_wanted_later() {
        let mut r = Rig::new();
        r.s.feed_end(ID);
        r.sync();
        r.preload(1, via(9, 0), RTPROT_BIRD);
        let q = r.s.begin_scan(ID).unwrap();
        for x in r.dump() {
            r.s.scanned(&q, x);
        }
        // 残留还没删,这时又要这条
        r.set(1, Some(via(2, 0)));
        r.s.end_scan(&q, true);
        r.finish();
        assert_eq!(r.dump()[0].attrs, *via(2, 0));
        r.s.notices.clear();
    }

    #[test]
    fn clearing_survives_failures() {
        for errno in [libc::ENOBUFS, libc::EBUSY, libc::ENOMEM] {
            for nth in 0..4 {
                for done in [0, 3, 8] {
                    let mut r = filled(40);
                    r.s.remove(ID, true);
                    for _ in 0..nth {
                        r.s.batch_msgs = 8;
                        assert_eq!(r.s.step(), Step::More);
                    }
                    r.k.borrow_mut().broken = vec![(errno, done); 3].into();
                    assert_eq!(drain(&mut r), (Step::Cleared { id: ID, left: 0 }, 3));
                    assert!(r.dump().is_empty(), "{errno} 第 {nth} 批,做了 {done} 条");
                    assert_eq!(r.s.attrs.index.len(), 0);
                }
            }
        }
    }

    /// 个别路由暂时删不掉:只重试它们。本来就没有的(ESRCH)不算失败。
    #[test]
    fn clearing_retries_single_routes() {
        let mut r = filled(40);
        r.k.borrow_mut().routes.remove(&(net(5), 0));
        r.k.borrow_mut().routes.remove(&(net(5), 32));
        r.k.borrow_mut().flaky.insert(net(7), (libc::EBUSY, 4));
        r.k.borrow_mut().flaky.insert(net(30), (libc::EBUSY, 2));
        r.s.remove(ID, true);
        assert_eq!(drain(&mut r).0, Step::Cleared { id: ID, left: 0 });
        assert!(r.dump().is_empty());
    }

    /// 怎么都删不掉:在有限步内结束,报告停止并告警。
    #[test]
    fn clearing_gives_up_loudly_but_always_finishes() {
        let mut r = filled(40);
        r.k.borrow_mut()
            .flaky
            .insert(net(7), (libc::EBUSY, u32::MAX));
        r.s.remove(ID, true);
        assert_eq!(drain(&mut r).0, Step::Cleared { id: ID, left: 1 });
        assert_eq!(r.dump().len(), 1, "别的都要删掉");
        let left = |r: &Rig| {
            r.s.notices
                .iter()
                .any(|n| matches!(n, Notice::Left { count, .. } if *count > 0))
        };
        assert!(left(&r));
        // 内核什么都不收
        let mut r = filled(200);
        r.k.borrow_mut().broken = vec![(libc::EPERM, 0); 100_000].into();
        r.s.remove(ID, true);
        let (last, tries) = drain(&mut r);
        assert_eq!(last, Step::Cleared { id: ID, left: 60 });
        assert!(tries <= TRIES * HOPELESS, "试了 {tries} 次");
        assert!(left(&r));
        assert_eq!(r.s.attrs.index.len(), 0);
    }

    /// 首次补缺时失败:重试或重扫之后补齐,不多不少。
    #[test]
    fn filling_survives_failures() {
        for errno in [libc::ENOBUFS, libc::EBUSY] {
            for done in [0, 3] {
                for times in [1, 30] {
                    let mut r = Rig::new();
                    r.s.target = i64::MAX;
                    for i in 0..40 {
                        r.set(i, Some(via(1, 0)));
                    }
                    r.s.feed_end(ID);
                    r.s.batch_msgs = 8;
                    let q = r.s.begin_scan(ID).unwrap();
                    r.s.end_scan(&q, true);
                    r.k.borrow_mut().broken = vec![(errno, done); times].into();
                    let (last, _) = drain(&mut r);
                    if times > 1 {
                        assert_eq!(last, Step::Rescan(ID), "到上限要安排重扫");
                    }
                    r.k.borrow_mut().broken.clear();
                    assert!(!r.s.notices.is_empty(), "失败要留通知,好安排重扫");
                    r.sync();
                    assert_eq!(r.dump().len(), 40);
                    assert_eq!(r.st.failed_count(), 0);
                    assert!((0..40).all(|i| !r.st.is_unsynced(&net(i))));
                }
            }
        }
    }

    /// 平常的撤销没成:要通知,重扫后旧路由必须消失。
    #[test]
    fn a_failed_withdraw_is_noticed_and_fixed_by_a_scan() {
        for whole in [false, true] {
            let mut r = filled(10);
            r.s.notices.clear();
            if whole {
                r.k.borrow_mut().broken = vec![(libc::ENOMEM, 0)].into();
            } else {
                r.k.borrow_mut().flaky.insert(net(3), (libc::EBUSY, 1));
            }
            r.set(3, None);
            r.s.flush();
            assert_eq!(r.dump().len(), 10);
            assert!(matches!(
                r.s.notices[..],
                [Notice::Stuck(_, libc::EBUSY)] | [Notice::Io(libc::ENOMEM)]
            ));
            r.sync();
            assert_eq!(r.dump().len(), 9);
        }
    }

    fn filled(n: u8) -> Rig {
        let mut r = Rig::new();
        r.s.target = i64::MAX;
        for i in 0..n.min(60) {
            r.set(i, Some(via(1, 0)));
        }
        r.s.feed_end(ID);
        r.sync();
        assert_eq!(r.dump().len(), n.min(60) as usize);
        r.s.batch_msgs = 8;
        r
    }
    /// 做到没有活为止,返回最后一步和重试了几次。
    fn drain(r: &mut Rig) -> (Step, u32) {
        let (mut last, mut tries) = (Step::Idle, 0);
        for _ in 0..10_000 {
            if !r.s.busy() {
                return (last, tries);
            }
            last = r.s.step();
            tries += u32::from(last == Step::Retry);
        }
        panic!("停不下来");
    }

    #[test]
    fn writes_take_only_their_share_of_time() {
        let mut p = Pace::new(250, 20_000);
        // 平常的小改动从不等
        let mut now = 1_000_000;
        for _ in 0..1000 {
            assert!(p.wait(BTime(now)).is_none());
            p.spend(BTime(now), 100);
            now += 10_000;
        }
        // 大批写:每批两毫秒,量一量实际占比
        let (from, mut busy) = (now, 0);
        while busy < 2_000_000 {
            if let Some(t) = p.wait(BTime(now)) {
                now = t.0;
                continue;
            }
            now += 2000;
            p.spend(BTime(now), 2000);
            busy += 2000;
        }
        let share = busy * 1000 / (now - from);
        assert!((200..=280).contains(&share), "占了千分之 {share}");
    }

    /// 起来后的第一轮扫描途中,已经扫到过的又变了:内核里有它,要当场换掉或删掉。
    /// 只记账的话,扫完会当成缺的去新增,被内核以"已存在"拒了;撤掉的则没人记得它。
    #[test]
    fn changes_after_being_seen_in_the_first_scan_reach_the_kernel() {
        for late in [false, true] {
            let mut r = Rig::new();
            for i in 1..=4 {
                r.preload(i, via(1, 0), RTPROT_BIRD);
                r.set(i, Some(via(1, 0)));
            }
            r.s.feed_end(ID);
            let q = r.s.begin_scan(ID).unwrap();
            let change = |r: &mut Rig| {
                r.set(1, Some(via(2, 0)));
                r.set(2, None);
                r.set(3, Some(via(1, 0)));
            };
            if !late {
                change(&mut r);
            }
            for x in r.dump() {
                r.s.scanned(&q, x);
            }
            if late {
                change(&mut r);
            }
            r.s.end_scan(&q, true);
            r.finish();
            assert_eq!(r.s.notices, [], "扫到之后才变:{late}");
            let v: Vec<_> = r
                .dump()
                .iter()
                .map(|x| (x.net, x.attrs.dest.clone()))
                .collect();
            let want = |i, gw| (net(i), via(gw, 0).dest.clone());
            assert_eq!(
                v,
                [want(1, 2), want(3, 1), want(4, 1)],
                "扫到之后才变:{late}"
            );
            assert_eq!(r.s.unsynced(ID), (0, 0));
        }
    }

    /// 被"已存在"拒了:头一次报出来好尽快核对。是自己留下的,核对一遍就改过来;别人占着的不动它,也不再催。
    #[test]
    fn an_existing_route_is_checked_once_and_foreign_ones_are_left_alone() {
        for (owner, ours) in [(RTPROT_BIRD, true), (4, false)] {
            let mut r = Rig::new();
            r.s.feed_end(ID);
            r.sync();
            // 账上没有、内核里却有的
            r.preload(1, via(1, 0), owner);
            r.s.set(ID, net(1), Some(via(2, 0)));
            r.s.flush();
            assert_eq!(std::mem::take(&mut r.s.notices), [Notice::Taken(net(1))]);
            r.sync();
            let gw = if ours { 2 } else { 1 };
            assert_eq!(r.dump()[0].attrs.dest, via(gw, 0).dest);
            let again = std::mem::take(&mut r.s.notices);
            match ours {
                true => assert_eq!(again, []),
                false => assert_eq!(again, [Notice::Failed(net(1), libc::EEXIST)]),
            }
        }
    }

    fn six(i: u8) -> Net {
        let a = [0x2001, 0xdb8, 0, u16::from(i), 0, 0, 0, 0];
        Net::Ip6(Prefix6::new(a.into(), 64).unwrap())
    }
    fn via6(gw: u16) -> Arc<KAttrs> {
        let gw: std::net::Ipv6Addr = [0xfe80, 0, 0, 0, 0, 0, 0, gw].into();
        Arc::new(KAttrs::new(Dest::via(gw.into(), IfIndex(2)), 640))
    }
    fn six_rig(n: u8) -> Rig {
        let io = Io::default();
        let k = io.0.clone();
        let mut s = Syncer::new(io);
        let cfg = KrtConfig {
            family: Family::V6,
            table: 100,
        };
        let st = s.add(ID, cfg).unwrap();
        let mut r = Rig { s, k, st };
        for i in 0..n {
            r.s.set(ID, six(i), Some(via6(1)));
        }
        r.s.feed_end(ID);
        r.sync();
        r.take_ops();
        r
    }
    /// 扫一轮,`hide` 里的内核没给。返回时补缺还没做。
    fn blind(r: &mut Rig, hide: &[u8]) {
        let q = r.s.begin_scan(ID).unwrap();
        for x in r.dump() {
            if !hide.iter().any(|i| six(*i) == x.net) {
                r.s.scanned(&q, x);
            }
        }
        r.s.end_scan(&q, true);
    }
    fn hop6(r: &Rig, i: u8) -> Option<(Dest, u8)> {
        let k = r.k.borrow();
        let x = k.routes.get(&(six(i), 640))?;
        Some((x.attrs.dest.clone(), x.protocol))
    }

    /// 内核读 v6 表时漏给的:其实还在,不许算没写成;内容被改过的要改回来。
    #[test]
    fn routes_the_kernel_did_not_list_are_not_failures() {
        let mut r = six_rig(20);
        // 7 号的内容变了,又正好漏读到它
        r.k.borrow_mut()
            .routes
            .get_mut(&(six(7), 640))
            .unwrap()
            .attrs = (*via6(9)).clone();
        for round in 0..4 {
            blind(&mut r, &[3, 7, round]);
            r.finish();
            assert_eq!((r.st.failed_count(), r.s.unsynced(ID)), (0, (0, 0)));
            assert_eq!(r.s.notices, [], "第 {round} 轮");
            assert!((0..20).all(|i| hop6(&r, i) == Some((via6(1).dest.clone(), RTPROT_BIRD))));
        }
        // 每条一次新增、一次替换,别的都没动,也没删过
        let ops = r.take_ops();
        let n = |o: Op| ops.iter().filter(|x| x.0 == o).count();
        assert_eq!((n(Op::Add), n(Op::Replace), ops.len()), (11, 11, 22));
        // 留下的标记不能让下一轮把真没了的当成有
        r.k.borrow_mut().routes.remove(&(six(3), 640));
        r.sync();
        assert_eq!(r.take_ops(), [(Op::Add, six(3))]);
        r.sync();
        assert_eq!(r.take_ops(), []);
    }

    /// 同键的是别人写的:漏没漏读都不许换掉它,照报。
    #[test]
    fn a_foreign_v6_route_is_not_replaced() {
        let mut r = six_rig(5);
        let theirs = |r: &Rig, i| {
            let mut k = r.k.borrow_mut();
            let x = k.routes.get_mut(&(six(i), 640)).unwrap();
            (x.protocol, x.attrs) = (4, (*via6(9)).clone());
        };
        theirs(&r, 2);
        for _ in 0..3 {
            blind(&mut r, &[1]);
            r.finish();
            assert_eq!(hop6(&r, 2), Some((via6(9).dest.clone(), 4)));
            assert!(r.st.is_unsynced(&six(2)) && !r.st.is_unsynced(&six(1)));
        }
        let all = std::mem::take(&mut r.s.notices);
        let bad = Notice::Failed(six(2), libc::EEXIST);
        assert_eq!(all, [Notice::Taken(six(2)), bad.clone(), bad]);
        // 它让出来以后补上
        r.k.borrow_mut().routes.remove(&(six(2), 640));
        r.sync();
        assert_eq!(r.st.failed_count(), 0);
    }

    /// 换不了的(不带网关)不动它,照"被占着"报,下一轮扫到就改口。
    #[test]
    fn a_missed_v6_route_without_gateway_waits_for_the_next_scan() {
        let mut r = six_rig(5);
        let none = Arc::new(KAttrs::new(Dest::Unreachable, 640));
        r.s.set(ID, six(4), Some(none));
        r.s.flush();
        r.take_ops();
        blind(&mut r, &[4]);
        r.finish();
        assert_eq!(r.take_ops(), [(Op::Add, six(4))]);
        assert_eq!(std::mem::take(&mut r.s.notices), [Notice::Taken(six(4))]);
        r.sync();
        assert_eq!((r.st.failed_count(), r.take_ops()), (0, vec![]));
    }

    /// 等着补的途中撤了、改了;整批没送成又重来。最后都要和账本一样。
    #[test]
    fn missed_v6_routes_survive_changes_and_failures() {
        for done in [0, 1, 3] {
            let mut r = six_rig(10);
            blind(&mut r, &[1, 2, 3, 4]);
            r.s.set(ID, six(1), None);
            r.s.set(ID, six(2), Some(via6(5)));
            r.s.flush();
            r.k.borrow_mut().broken = vec![(libc::ENOBUFS, done); 3].into();
            r.finish();
            let want = |i| match i {
                1 => None,
                2 => Some((via6(5).dest.clone(), RTPROT_BIRD)),
                _ => Some((via6(1).dest.clone(), RTPROT_BIRD)),
            };
            assert!((0..10).all(|i| hop6(&r, i) == want(i)), "{done}");
            assert_eq!((r.st.failed_count(), r.s.unsynced(ID)), (0, (0, 0)));
            r.take_ops();
            r.sync();
            assert_eq!(r.take_ops(), []);
        }
    }

    /// 平常核对时发现内核里有自己的、账上没有的:删掉,并报有几条。起来后第一轮的不报,刚撤销的不算。
    #[test]
    fn strays_found_later_are_reported() {
        let mut r = Rig::new();
        r.preload(7, via(1, 0), RTPROT_BIRD);
        r.set(1, Some(via(1, 0)));
        r.set(2, Some(via(1, 0)));
        r.s.feed_end(ID);
        r.sync();
        assert_eq!((r.dump().len(), r.s.notices.len()), (2, 0));
        r.preload(5, via(1, 0), RTPROT_BIRD);
        let q = r.s.begin_scan(ID).unwrap();
        let old = r.dump();
        r.set(2, None);
        for x in old {
            r.s.scanned(&q, x);
        }
        r.s.end_scan(&q, true);
        r.finish();
        assert_eq!(r.dump().len(), 1);
        assert_eq!(
            r.s.notices,
            [Notice::Strays {
                table: 100,
                count: 1
            }]
        );
    }

    /// 接口断过:内核悄悄删了经它的路由,恢复后只补这些,别的不碰;扫描途中恢复的,那轮结果作废。
    #[test]
    fn routes_lost_with_an_interface_are_written_back() {
        for scanning in [false, true] {
            let mut r = Rig::new();
            let other = |gw: u8| {
                Arc::new(KAttrs::new(
                    Dest::via([203, 0, 113, gw].into(), IfIndex(3)),
                    0,
                ))
            };
            for i in 0..60 {
                r.set(
                    i,
                    Some(if i % 3 == 0 {
                        other(i)
                    } else {
                        via(i % 5 + 1, 0)
                    }),
                );
            }
            let far = Net::Ip4(Prefix4::new([192, 0, 2, 201].into(), 32).unwrap());
            r.s.set(ID, far, Some(via(9, 0)));
            r.s.feed_end(ID);
            r.sync();
            let whole = r.dump();
            assert_eq!(whole.len(), 61);
            let q = scanning.then(|| r.s.begin_scan(ID).unwrap());
            let gone = |x: &KRoute| x.attrs.dest.next_hops()[0].iface == IfIndex(2);
            {
                let mut k = r.k.borrow_mut();
                k.routes.retain(|_, x| !gone(x));
                assert_eq!(k.routes.len(), 20);
                k.ops.clear();
            }
            assert_eq!(r.s.iface_back(IfIndex(7)), []);
            assert!(r.k.borrow().ops.is_empty());
            let again = r.s.iface_back(IfIndex(2));
            assert_eq!(again.len(), usize::from(scanning));
            // 主机路由不等后面那一大批
            assert_eq!(r.k.borrow().ops[0].1, far);
            if let Some(q) = q {
                assert!(!r.s.is_current(&q));
                r.s.end_scan(&q, true);
            }
            r.finish();
            assert_eq!(r.dump(), whole);
            let k = r.k.borrow();
            assert!(k.ops.iter().all(|o| o.0 == Op::Replace));
            assert_eq!(k.ops.len(), 41);
            assert_eq!(r.s.unsynced(ID), (0, 0));
        }
    }

    /// 起来后的第一轮扫描途中接口断了又恢复:见到之后才被内核删掉的,不能当成还在。
    #[test]
    fn a_flap_during_the_first_scan_restarts_it() {
        let mut r = Rig::new();
        for i in 1..=4 {
            r.preload(i, via(1, 0), RTPROT_BIRD);
            r.set(i, Some(via(1, 0)));
        }
        r.preload(9, via(1, 0), RTPROT_BIRD);
        r.s.feed_end(ID);
        let q = r.s.begin_scan(ID).unwrap();
        for x in r.dump() {
            r.s.scanned(&q, x);
        }
        r.k.borrow_mut().routes.clear();
        r.preload(9, via(1, 0), RTPROT_BIRD);
        assert_eq!(r.s.iface_back(IfIndex(2)), [ID]);
        assert!(!r.s.is_current(&q));
        r.s.end_scan(&q, true);
        assert!(!r.s.is_initialized(ID));
        r.sync();
        let v: Vec<_> = r.dump().iter().map(|x| x.net).collect();
        assert_eq!(v, [net(1), net(2), net(3), net(4)]);
        assert_eq!(r.s.unsynced(ID), (0, 0));
    }

    /// 一直是小批:看不出有没有人抢,不记。
    #[test]
    fn pace_small_batches_zero_when_calm() {
        let mut c = Charge::default();
        assert_eq!((0..100).map(|_| c.of(4, 800, false)).sum::<i64>(), 0);
        assert_eq!(c.of(4, 8, true), 8, "睡过的小批记自己用的,不记等的");
    }

    /// 起来时就有人在抢:参考线偏高,认不出来,不记;那人走了再来就认得出。
    #[test]
    fn pace_contended_from_the_start() {
        let mut c = Charge::default();
        assert_eq!((0..100).map(|_| c.of(100, 600, false)).sum::<i64>(), 0);
        c.of(100, 200, false);
        assert_eq!(c.of(100, 600, false), 600);
    }

    /// 机器变慢:先当成有人在抢,过一阵认清是平常;再变快,马上跟下来。
    #[test]
    fn pace_follows_machine_speed() {
        let mut c = Charge::default();
        c.of(100, 200, false);
        assert_eq!(c.of(100, 600, false), 600);
        for _ in 0..5000 {
            c.of(100, 600, false);
        }
        assert_eq!(c.of(100, 600, false), 0);
        c.of(100, 200, false);
        assert_eq!(c.of(100, 600, false), 600);
    }

    /// 有人一直抢着:几百批之内不能把它当成平常。
    #[test]
    fn pace_long_contention_stays_visible() {
        let mut c = Charge::default();
        c.of(100, 200, false);
        assert!((0..800).all(|_| c.of(100, 600, false) == 600));
    }

    /// 别人占着锁,等了很久才写成:等的不记。自己真在写的照记。
    #[test]
    fn pace_flush_ignores_waiting() {
        struct Slow(u64, u64);
        impl KernelIo for Slow {
            fn exec(&mut self, _: &Builder) -> io::Result<Vec<(u32, i32)>> {
                std::thread::sleep(std::time::Duration::from_millis(self.0));
                let from = thread_cpu().0;
                while thread_cpu().0 - from < self.1 as i64 * 1000 {}
                Ok(Vec::new())
            }
        }
        let spent = |wait, work| {
            let mut s = Syncer::new(Slow(wait, work));
            s.batch.begin(libc::RTM_NEWROUTE, 0, 0);
            s.batch.end();
            s.flush();
            s.take_spent()
        };
        assert!(spent(300, 0) < 20_000, "等的 300 毫秒不该记");
        assert!(spent(5, 30) >= 30_000, "写了 30 毫秒要记");
    }

    /// 记错了、或者真干了很久,一次也只歇到上限;歇完就能写,不是接着还债。
    #[test]
    fn a_rest_has_a_limit() {
        for share in [10, 250, 1000] {
            let mut p = Pace::new(share, 20_000);
            p.spend(BTime(1_000_000), 30_000_000);
            let end = BTime(1_000_000 + Pace::MAX_REST);
            assert_eq!(p.wait(BTime(1_000_000)), Some(end), "{share}");
            assert_eq!(p.wait(BTime(end.0 - 1)), Some(end), "{share}");
            assert_eq!(p.wait(end), None, "{share}");
        }
    }
}
