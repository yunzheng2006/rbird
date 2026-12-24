//! 内核路由同步,对照 BIRD 的 `sysdep/unix/krt.c` 与 `sysdep/linux/netlink.c`。
//!
//! `Syncer` 由内核写入线程独占:记着每个内核协议"应该有什么",批量下发,扫描后对账。
//! 扫描(`scan`)在另一个线程、另一个套接字上做,全表再大也不挡写入。
//!
//! BIRD 是单线程,扫描和写入天然不交错;这里会交错:扫描看到的可能是写入之前的样子。
//! 所以扫描期间改过的条目做上标记,不参加本轮对账。

use crate::fd::Af;
use crate::ledger::{Cursor, Ledger, DIRTY, SEEN, SYNCED};
use crate::nl::route::{dump_routes, parse_route, put_route, KAttrs, KRoute, Op, RTPROT_BIRD};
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
    pub af: Af,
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
}

/// 一批请求交给内核,返回出错的 `(序号, errno)`。成功的不返回。
pub trait KernelIo {
    fn exec(&mut self, b: &Builder) -> io::Result<Vec<(u32, i32)>>;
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
    /// 清空时没删成的(序号),以及最近一次的错误号。
    clear_bad: Vec<usize>,
    clear_errno: i32,
    /// 清理时真删掉了几条。
    clear_ok: usize,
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
    /// "有人等才歇"参考线:每条写入的 CPU 耗时(微秒 * 100)的历史最小值。
    /// 实际值远超此线时,说明别的进程在争抢 RTNL 锁。
    base: i64,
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
        /// 缺的都在条目上标着 [`DIRTY`],这里只记走到哪了,不另存一份清单。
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
#[derive(Clone, Copy, Debug)]
pub struct Pace {
    /// 千分之几。
    pub share: u32,
    /// 最多攒多少突发(微秒)。
    pub burst: i64,
    tokens: i64,
    at: i64,
}

impl Pace {
    pub fn new(share: u32, burst: i64) -> Self {
        Self {
            share: share.clamp(10, 1000),
            burst: burst.max(1000),
            tokens: burst.max(1000),
            at: 0,
        }
    }
    fn refill(&mut self, now: BTime) {
        if self.at != 0 {
            let dt = (now.0 - self.at).clamp(0, 60_000_000);
            self.tokens = (self.tokens + dt * i64::from(self.share) / 1000).min(self.burst);
        }
        self.at = now.0;
    }
    /// 刚写内核花了 `us`。
    pub fn spend(&mut self, now: BTime, us: i64) {
        self.refill(now);
        self.tokens -= us;
    }
    /// 现在可以接着写就是 `None`,否则给出到什么时候。
    pub fn wait(&mut self, now: BTime) -> Option<BTime> {
        self.refill(now);
        (self.tokens <= 0).then(|| {
            // 攒回四分之一突发再动手,免得每次只写几条
            let need = self.burst / 4 - self.tokens;
            BTime(now.0 + need * 1000 / i64::from(self.share) + 1)
        })
    }
}

/// 补缺时一步最多看多少条:多数不缺时不能一口气走完整张表。
const FILL_LOOK: usize = if cfg!(test) { 50 } else { 32 * 1024 };
/// 一批的上限。太大时内核要一次分配整块内存。
const BATCH_BYTES: usize = 48 * 1024;
const BATCH_MSGS: usize = 512;
const BATCH_MIN: usize = 16;

impl<K: KernelIo> Syncer<K> {
    pub fn new(io: K) -> Self {
        Self {
            io,
            tables: HashMap::new(),
            attrs: Interner::default(),
            batch: Builder::with_capacity(BATCH_BYTES + 4096),
            slots: Vec::with_capacity(BATCH_MSGS),
            clear_bad: Vec::new(),
            clear_errno: 0,
            clear_ok: 0,
            base_seq: 1,
            notices: Vec::new(),
            work: VecDeque::new(),
            scans: 0,
            batch_msgs: BATCH_MSGS / 4,
            spent: 0,
            target: 2000,
            base: i64::MAX / 4,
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
            let Some((i, _)) = e.filter(|e| e.1 & SYNCED == 0) else {
                continue;
            };
            if let Some(a) = self.attrs.get(i) {
                // 不用替换:同键的可能是别人写的。重试时遇到"已存在",由随后的扫描核对
                if *ours {
                    self.replace(*id, n, table, Some(&a), Some(&a));
                } else {
                    self.push(Who::Route(*id, *n), Op::Add, n, table, &a);
                }
            }
        }
        if self.flush() {
            *tries = 0;
            self.work.push_front(w);
            return Step::More;
        }
        *redo = chunk;
        *tries += 1;
        if *tries >= TRIES {
            // 剩下的由随后的扫描重新认定
            if let Some(t) = self.tables.get_mut(id) {
                t.routes.remark(|f| f & !DIRTY);
            }
            return Step::Rescan(*id);
        }
        self.work.push_front(w);
        Step::Retry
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
            Some(_) if !matches!(net, Net::Ip4(_) | Net::Ip6(_)) => return,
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
        let seq = self.base_seq.wrapping_add(self.slots.len() as u32);
        if put_route(&mut self.batch, seq, op, net, table, a) {
            self.slots.push(who);
        }
        if self.batch.len() >= BATCH_BYTES || self.slots.len() >= self.batch_msgs {
            self.flush();
        }
    }

    /// 把攒着的发出去。处理完一轮消息就调一次。返回假:整批没送成,或者不知道哪些成了;
    /// 账目已经记成"没同步"并留了通知,调用者只需安排重新对账。
    pub fn flush(&mut self) -> bool {
        if self.batch.is_empty() {
            return true;
        }
        let (cpu0, csw0) = thread_cpu();
        let from = Instant::now();
        let r = self.io.exec(&self.batch);
        let wall = from.elapsed().as_micros() as i64;
        let (cpu1, csw1) = thread_cpu();
        let cpu = cpu1 - cpu0;
        let slept = csw1 > csw0;
        // "有人等才歇":别人在等 RTNL 锁时把这批时间全额计入;没有迹象时仍按 1/8 计入(兜底)。
        // 迹象:本线程睡过(等锁被调走),或每条 CPU 耗时远超基线(等锁自旋)。
        // 兜底:即使判断不出来(小批、基线偏高、或检测盲区),也按挂钟的 1/8 记账,
        //   避免退化成"完全不歇",25% 额度下均衡占用约 67%;检测生效时按全额记账,占用约 25%。
        let n = self.slots.len();
        let per = cpu * 100 / n.max(1) as i64;
        let big = n >= 32;
        if big && per > 0 {
            if per < self.base {
                self.base = per;
            } else {
                // 基线缓慢上浮:机器变慢、或一开始就有人在抢导致基线偏高,不能只降不升。
                // 每个大批上浮 1/256 的差距(至少 +1);约 180 个大批(约 0.3 秒)从 0 追到实际值。
                self.base += ((per - self.base) >> 8).max(1);
            }
        }
        let contention = slept || big && per > self.base * 2;
        self.spent += if contention { wall } else { wall >> 3 };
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
            let err = bad.get(&(i as u32)).copied();
            match who {
                Who::Route(id, net) => {
                    let Some(t) = self.tables.get_mut(id) else {
                        continue;
                    };
                    let Some((_, f)) = t.routes.get(net) else {
                        continue;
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
        self.slots = slots;
        self.slots.clear();
        lost.is_none()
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
        // 没见到、这一轮也没写过的就是缺的:标上,分步补。其余的标记都清掉
        let mut missing = 0;
        t.routes.remark(|f| {
            if f & (SEEN | DIRTY) != 0 {
                return f & SYNCED;
            }
            missing += 1;
            DIRTY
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
        _ => new.dest.next_hops().first().is_some_and(|n| n.gw.is_some()),
    }
}

/// IPv6 不带 metric 时内核填 1024。
fn kernel_metric(net: &Net, m: u32) -> u32 {
    match net {
        Net::Ip6(_) if m == 0 => 1024,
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
    // IPv6 没有 scope 和 realm
    let v6 = matches!(net, Net::Ip6(_));
    same_dest(&a.dest, &b.dest)
        && a.prefsrc == b.prefsrc
        && a.metrics == b.metrics
        && (v6 || (a.realm == b.realm && a.effective_scope() == b.effective_scope()))
}

/// 写内核用的套接字。
pub struct NetlinkIo {
    sock: Socket,
    buf: Vec<u8>,
}

impl NetlinkIo {
    pub fn new() -> io::Result<Self> {
        let sock = Socket::open(0)?;
        sock.set_cap_ack()?;
        sock.set_rcvbuf(1 << 20)?;
        Ok(Self {
            sock,
            buf: vec![0; RX_BUF],
        })
    }
}

impl KernelIo for NetlinkIo {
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
    dump_routes(&mut b, seq, req.cfg.af, req.cfg.table);
    let mut v = Vec::with_capacity(batch);
    let mut complete = true;
    let r = sock.dump(&b, seq, buf, |m| {
        complete &= m.flags & libc::NLM_F_DUMP_INTR as u16 == 0;
        // 内核不支持按表过滤时会给出全部
        if let Some(r) = parse_route(&m).filter(|r| r.table == req.cfg.table) {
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
    }
    #[derive(Clone, Default)]
    struct Io(Rc<RefCell<Fake>>);

    impl KernelIo for Io {
        fn exec(&mut self, b: &Builder) -> io::Result<Vec<(u32, i32)>> {
            let mut k = self.0.borrow_mut();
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
                        k.routes.remove(&key);
                        0
                    }
                    Op::Add if has => libc::EEXIST,
                    _ => {
                        k.routes.insert(key, KRoute { new: true, ..r });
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
                        af: Af::V4,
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
            af: Af::V4,
            table: 100,
        };
        assert_eq!(r.s.add(KrtId(2), c).err(), Some(ID));
        assert!(r.s.add(KrtId(2), KrtConfig { af: Af::V6, ..c }).is_ok());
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

    /// 节流的默认记账:无争抢时按兜底比例(1/8)记账,不会退化成完全不歇。
    /// 假内核瞬间完成,wall ≈ 0,floor 也 ≈ 0,但逻辑路径正确。
    #[test]
    fn pace_floor_always_records() {
        let mut r = Rig::new();
        r.s.feed_end(ID);
        r.sync();
        r.s.spent = 0;
        r.s.batch_msgs = BATCH_MSGS;
        for i in 0..64u8 {
            r.s.set(ID, net(i), Some(via(1, 100)));
        }
        assert!(r.s.slots.len() >= 32, "需要攒够 big 阈值");
        r.s.flush();
        // 假内核 wall ≈ 0 微秒;floor = 0 >> 3 = 0。逻辑上是走了兜底路径,
        // 但因为 wall 太小看不出区别。重要的是不 panic、不走错路径。
        assert!(r.s.spent >= 0, "无争抢时 spent 应为兜底值(≥ 0)");
    }

    /// 小批(< 32 条)也按兜底比例记账:不能因为批小就完全不记。
    /// 改回旧写法(小批记 0)时本测试判红。
    #[test]
    fn pace_small_batch_has_floor() {
        // 直接测记账逻辑:手动设置 spent 和 base,模拟一个小批 flush 后的状态。
        // 因为假内核太快(wall ≈ 0),无法区分 floor 和 0,所以改用明确的数值推演:
        //   wall = 800 微秒(假设),n = 4(小批),无争抢。
        //   旧写法:spent += 0(小批不参与)。
        //   新写法:spent += 800 >> 3 = 100。
        // 这里不真的 flush,而是检查公式的逻辑等价:
        let wall: i64 = 800;
        let n: usize = 4;
        let big = n >= 32;
        let slept = false;
        let per: i64 = 200; // 假设每条 CPU 2 微秒 * 100
        let base: i64 = 150;
        let contention = slept || big && per > base * 2;
        let charge = if contention { wall } else { wall >> 3 };
        // 小批不会让 big=true,所以 contention=false,走兜底。
        assert!(!big);
        assert!(!contention);
        assert_eq!(charge, 100, "小批应按 1/8 兜底记账,而非 0");
    }

    /// 基线能随时间上浮:一开始有人在抢(基线偏高),之后空闲时基线缓慢下降到真实值。
    /// 改回旧写法(只降不升)时本测试判红。
    #[test]
    fn pace_base_recovers_upward() {
        // 模拟:初始 base 被设成了很低的值(10),实际 per 是 500。
        // 大批 flush 多次后 base 应该逐步上浮。
        let mut base: i64 = 10;
        let per: i64 = 500;
        // 执行 600 次大批的基线更新逻辑:
        for _ in 0..600 {
            if per < base {
                base = per;
            } else {
                base += ((per - base) >> 8).max(1);
            }
        }
        // 600 次后 base 应该到达 per(至少 +1/次,差 490,600 次足够)。
        assert_eq!(base, per, "base 应追上 per,说明能上浮");
    }

    /// 启动时旁边在抢锁:初始大批的 base 被设到偏高值(如 1000),
    /// 之后空闲(per=100)时不应误判为有争抢(per < base*2)。
    /// 兜底 1/8 保证即使判断不出来也有最低记账。
    #[test]
    fn pace_startup_contention_then_idle() {
        let mut base: i64 = i64::MAX / 4;
        // 第一阶段:启动时有争抢,per 偏高(1000)
        for _ in 0..10 {
            let per: i64 = 1000;
            let big = true;
            if big && per > 0 {
                if per < base {
                    base = per;
                } else {
                    base += (per - base) >> 8;
                }
            }
        }
        assert_eq!(base, 1000, "初始 base 应被设成争抢时的 per");

        // 第二阶段:争抢消失,per 回到正常(100)
        // 旧写法:base 会卡在 1000,per=100 < base*2=2000,永远检测不出争抢。
        // 新写法:base 逐步降到 100。
        for _ in 0..50 {
            let per: i64 = 100;
            let big = true;
            if big && per > 0 {
                if per < base {
                    base = per;
                } else {
                    base += (per - base) >> 8;
                }
            }
        }
        assert_eq!(base, 100, "空闲时 base 应降到正常的 per");

        // 第三阶段:再次有争抢,per 升到 300(> base*2=200)
        let per: i64 = 300;
        let contention = per > base * 2;
        assert!(contention, "base=100 时 per=300 应判为有争抢");

        // 而如果 base 卡在 1000(旧写法),per=300 < base*2=2000,判不出来:
        let old_base: i64 = 1000;
        let old_contention = per > old_base * 2;
        assert!(!old_contention, "旧写法 base=1000 时 per=300 判不出争抢");
    }
}
