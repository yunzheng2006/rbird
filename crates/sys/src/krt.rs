//! 内核路由同步,对照 BIRD 的 `sysdep/unix/krt.c` 与 `sysdep/linux/netlink.c`。
//!
//! `Syncer` 由内核写入线程独占:记着每个内核协议"应该有什么",批量下发,扫描后对账。
//! 扫描(`scan`)在另一个线程、另一个套接字上做,全表再大也不挡写入。
//!
//! BIRD 是单线程,扫描和写入天然不交错;这里会交错:扫描看到的可能是写入之前的样子。
//! 所以每个条目记下最近一次改动发生在第几轮扫描,本轮扫描期间改过的不参加对账。

use crate::fd::Af;
use crate::nl::route::{dump_routes, parse_route, put_route, KAttrs, KRoute, Op, RTPROT_BIRD};
use crate::nl::{Builder, Msgs, Socket, RX_BUF};
use rbird_core::{BTime, Dest, Net, NextHops, Prefix4, Prefix6};
use std::collections::hash_map::Entry as Slot;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasherDefault, Hasher};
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

/// 前缀来自路由表,不是攻击者能随意挑选碰撞的场合,用简单快速的乘法散列。
#[derive(Default)]
struct FastHasher(u64);
impl Hasher for FastHasher {
    fn finish(&self) -> u64 {
        self.0 ^ (self.0 >> 32)
    }
    fn write(&mut self, b: &[u8]) {
        for x in b {
            self.write_u64((*x).into());
        }
    }
    fn write_u8(&mut self, v: u8) {
        self.write_u64(v.into());
    }
    fn write_u32(&mut self, v: u32) {
        self.write_u64(v.into());
    }
    fn write_u64(&mut self, v: u64) {
        self.0 = (self.0.rotate_left(23) ^ v).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
}
type Map<K> = HashMap<K, Entry, BuildHasherDefault<FastHasher>>;

/// 一条应该在内核里的路由。全表时有上百万个,所以只有 8 字节。
#[derive(Clone, Copy)]
struct Entry {
    attrs: u32,
    /// 最近一次写内核发生在第几轮扫描(低 16 位;0 表示没写过)。
    changed: u16,
    /// 最近一次在扫描里见到是第几轮(低 8 位)。
    seen: u8,
    /// 内核里确实是这个样子。
    synced: bool,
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
    v4: Map<Prefix4>,
    v6: Map<Prefix6>,
    /// 完整下发已经收齐。
    ready: bool,
    /// 第一轮对账已完成,此后的变化才直接写内核(BIRD 的 `initialized`)。
    initialized: bool,
    scanning: bool,
    /// 第几轮扫描,从 1 起。
    epoch: u64,
    status: Arc<SyncStatus>,
}

impl Table {
    fn get(&mut self, n: &Net) -> Option<&mut Entry> {
        match n {
            Net::Ip4(p) => self.v4.get_mut(p),
            Net::Ip6(p) => self.v6.get_mut(p),
            _ => None,
        }
    }
    fn mark(&self) -> u16 {
        // 0 留给"没写过"
        (self.epoch % 0xffff) as u16 + 1
    }
    fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }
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
    /// 内核丢了应答,已安排重新对账。
    Overrun,
}

pub struct Syncer<K> {
    io: K,
    tables: HashMap<KrtId, Table>,
    attrs: Interner,
    batch: Builder,
    /// 本批每条请求对应哪条路由;删除不关心结果,记 `None`。
    slots: Vec<Option<(KrtId, Net)>>,
    base_seq: u32,
    pub notices: Vec<Notice>,
    /// 整表清空、首次补全这样的大活,由 [`step`](Syncer::step) 一点点做。
    work: VecDeque<Work>,
    /// 一批多少条,随实测耗时调整。
    batch_msgs: usize,
    /// 写内核花掉的时间(微秒),调用者取走后清零。
    spent: i64,
    target: i64,
}

enum Work {
    /// 删掉已注销的表留在内核里的路由。
    Clear {
        id: KrtId,
        cfg: KrtConfig,
        rest: std::vec::IntoIter<(Net, u32)>,
        /// 真的去删;否则只清账。
        write: bool,
    },
    /// 补上内核里缺的。
    Fill {
        id: KrtId,
        rest: std::vec::IntoIter<Net>,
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
            base_seq: 1,
            notices: Vec::new(),
            work: VecDeque::new(),
            batch_msgs: BATCH_MSGS / 4,
            spent: 0,
            target: 2000,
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
                v4: Map::default(),
                v6: Map::default(),
                ready: false,
                initialized: false,
                scanning: false,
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
        let v4 = t.v4.iter().map(|(p, e)| (Net::Ip4(*p), e.attrs));
        let v6 = t.v6.iter().map(|(p, e)| (Net::Ip6(*p), e.attrs));
        let all: Vec<_> = v4.chain(v6).collect();
        self.work.push_back(Work::Clear {
            id,
            cfg: t.cfg,
            rest: all.into_iter(),
            // 第一轮对账之前没写过东西,也就没有可删的
            write: flush && t.initialized,
        });
    }

    /// 还有没做完的大活。
    pub fn busy(&self) -> bool {
        !self.work.is_empty()
    }

    /// 做一小步(约一批)。返回这一步里清完了的内核协议。
    pub fn step(&mut self) -> io::Result<Option<KrtId>> {
        let Some(mut w) = self.work.pop_front() else {
            return Ok(None);
        };
        let mut done = true;
        for _ in 0..self.batch_msgs {
            done = false;
            match &mut w {
                Work::Clear {
                    cfg, rest, write, ..
                } => {
                    let Some((n, i)) = rest.next() else {
                        done = true;
                        break;
                    };
                    if let Some(a) = self.attrs.get(i).filter(|_| *write) {
                        self.push(None, Op::Delete, &n, cfg.table, &a)?;
                    }
                    self.attrs.release(i);
                }
                Work::Fill { id, rest } => {
                    let Some(n) = rest.next() else {
                        done = true;
                        break;
                    };
                    let Some(t) = self.tables.get_mut(id) else {
                        continue;
                    };
                    let table = t.cfg.table;
                    // 排队期间撤销的没有了,改过的已经直接写了
                    let Some(e) = t.get(&n).filter(|e| !e.synced) else {
                        continue;
                    };
                    if let Some(a) = self.attrs.get(e.attrs) {
                        self.push(Some((*id, n)), Op::Add, &n, table, &a)?;
                    }
                }
            }
        }
        self.flush()?;
        if !done {
            self.work.push_front(w);
            return Ok(None);
        }
        match w {
            Work::Clear { id, .. } => Ok(Some(id)),
            Work::Fill { id, .. } => {
                if let Some(t) = self.tables.get(&id) {
                    t.status.synced_once.store(true, Ordering::Release);
                }
                Ok(None)
            }
        }
    }

    /// 某条路由应该是什么样;`None` 是撤销。对账完成之前只记账,不碰内核。
    pub fn set(&mut self, id: KrtId, net: Net, new: Option<Arc<KAttrs>>) -> io::Result<()> {
        let Some(t) = self.tables.get_mut(&id) else {
            return Ok(());
        };
        let (live, table, mark) = (t.initialized, t.cfg.table, t.mark());
        let old = match (new.as_ref(), &net) {
            (None, Net::Ip4(p)) => t.v4.remove(p),
            (None, Net::Ip6(p)) => t.v6.remove(p),
            (Some(a), _) => {
                let e = Entry {
                    attrs: self.attrs.add(a),
                    changed: if live { mark } else { 0 },
                    seen: 0,
                    synced: false,
                };
                match &net {
                    Net::Ip4(p) => put(t.v4.entry(*p), e),
                    Net::Ip6(p) => put(t.v6.entry(*p), e),
                    _ => return Ok(()),
                }
            }
            _ => return Ok(()),
        };
        if new.is_none() {
            t.status.lock().remove(&net);
        }
        let old = old.map(|e| {
            let a = self.attrs.get(e.attrs);
            self.attrs.release(e.attrs);
            a
        });
        if !live {
            return Ok(());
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
    ) -> io::Result<()> {
        let who = Some((id, *net));
        match (new, old) {
            (Some(n), Some(o)) if can_replace(net, n, o) => {
                self.push(who, Op::Replace, net, table, n)
            }
            _ => {
                if let Some(o) = old {
                    self.push(None, Op::Delete, net, table, o)?;
                }
                match new {
                    Some(n) => self.push(who, Op::Add, net, table, n),
                    None => Ok(()),
                }
            }
        }
    }

    fn push(
        &mut self,
        who: Option<(KrtId, Net)>,
        op: Op,
        net: &Net,
        table: u32,
        a: &KAttrs,
    ) -> io::Result<()> {
        let seq = self.base_seq.wrapping_add(self.slots.len() as u32);
        if put_route(&mut self.batch, seq, op, net, table, a) {
            self.slots.push(who);
        }
        if self.batch.len() >= BATCH_BYTES || self.slots.len() >= self.batch_msgs {
            self.flush()?;
        }
        Ok(())
    }

    /// 把攒着的发出去。处理完一轮消息就调一次。
    pub fn flush(&mut self) -> io::Result<()> {
        if self.batch.is_empty() {
            return Ok(());
        }
        let from = Instant::now();
        let r = self.io.exec(&self.batch);
        let us = from.elapsed().as_micros() as i64;
        self.spent += us;
        // 每批控制在目标耗时上下
        let n = self.slots.len();
        if us > self.target {
            let fit = n as i64 * self.target / us.max(1);
            self.batch_msgs = (fit as usize).clamp(BATCH_MIN, BATCH_MSGS);
        } else if us < self.target / 2 && n >= self.batch_msgs {
            self.batch_msgs = (self.batch_msgs * 2).min(BATCH_MSGS);
        }
        self.batch.clear();
        let slots = std::mem::take(&mut self.slots);
        let base = self.base_seq;
        self.base_seq = base.wrapping_add(slots.len() as u32);
        let lost = match &r {
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                self.notices.push(Notice::Overrun);
                true
            }
            _ => false,
        };
        let errors = match r {
            Ok(v) => v,
            // 不知道哪些成了:全部算没同步,靠对账补
            Err(_) if lost => Vec::new(),
            Err(e) => return Err(e),
        };
        let bad: HashMap<u32, i32> = errors
            .into_iter()
            .map(|(s, e)| (s.wrapping_sub(base), e))
            .collect();
        for (i, who) in slots.iter().enumerate() {
            let Some((id, net)) = who else { continue };
            let err = bad.get(&(i as u32)).copied();
            let Some(t) = self.tables.get_mut(id) else {
                continue;
            };
            let Some(e) = t.get(net) else { continue };
            e.synced = err.is_none() && !lost;
            let ok = e.synced;
            let mut f = t.status.lock();
            if ok {
                if !f.is_empty() {
                    f.remove(net);
                }
            } else {
                f.insert(*net);
            }
            drop(f);
            if let Some(e) = err {
                self.notices.push(Notice::Failed(*net, e));
            }
        }
        self.slots = slots;
        self.slots.clear();
        Ok(())
    }

    /// 完整下发已收齐,可以对账了。调用者随后安排一次扫描。
    pub fn feed_end(&mut self, id: KrtId) {
        if let Some(t) = self.tables.get_mut(&id) {
            t.ready = true;
        }
    }

    /// 开始一轮扫描;上一轮还没完时返回 `None`。
    pub fn begin_scan(&mut self, id: KrtId) -> io::Result<Option<ScanRequest>> {
        // 攒着没发的必须先落地,否则会被当成"内核里没有"
        self.flush()?;
        // 还在补缺,或者同一张内核表还没清完:现在扫出来的作不得准
        let cfg = self.tables.get(&id).map(|t| t.cfg);
        let pending = |w: &Work| match w {
            Work::Fill { id: i, .. } => *i == id,
            Work::Clear { cfg: c, .. } => Some(*c) == cfg,
        };
        if self.work.iter().any(pending) {
            return Ok(None);
        }
        let Some(t) = self.tables.get_mut(&id).filter(|t| !t.scanning) else {
            return Ok(None);
        };
        t.scanning = true;
        t.epoch += 1;
        Ok(Some(ScanRequest {
            id,
            cfg: t.cfg,
            epoch: t.epoch,
        }))
    }

    /// 扫描线程送来的一条路由。不是我们写的(`learn` 用)原样返回。
    pub fn scanned(&mut self, req: &ScanRequest, r: KRoute) -> io::Result<Option<KRoute>> {
        if r.protocol != RTPROT_BIRD {
            return Ok(Some(r));
        }
        let Some(t) = self.tables.get_mut(&req.id) else {
            return Ok(None);
        };
        if t.epoch != req.epoch || !t.ready || r.table != t.cfg.table {
            return Ok(None);
        }
        let (mark, seen, table) = (t.mark(), t.epoch as u8, t.cfg.table);
        let Some(e) = t.get(&r.net) else {
            // 上一个进程留下的,或者本轮刚撤销的(再删一次无害)
            self.push(None, Op::Delete, &r.net, table, &r.attrs)?;
            return Ok(None);
        };
        if e.changed == mark {
            e.seen = seen;
            return Ok(None);
        }
        let (idx, synced) = (e.attrs, e.synced);
        let Some(want) = self.attrs.get(idx) else {
            return Ok(None);
        };
        if kernel_metric(&r.net, want.metric) != kernel_metric(&r.net, r.attrs.metric) {
            // 同一前缀、别的 metric:在内核里是另一条路由
            self.push(None, Op::Delete, &r.net, table, &r.attrs)?;
            return Ok(None);
        }
        // 自己写成功过的,与 BIRD 一样只比去向;否则(刚启动)全比,一致就不重写
        let same = if synced {
            same_dest(&want.dest, &r.attrs.dest)
        } else {
            same_route(&r.net, &want, &r.attrs)
        };
        let Some(t) = self.tables.get_mut(&req.id) else {
            return Ok(None);
        };
        if let Some(e) = t.get(&r.net) {
            e.seen = seen;
            if same {
                e.synced = true;
            } else {
                e.changed = mark;
            }
        }
        if same {
            t.status.lock().remove(&r.net);
        } else {
            self.replace(req.id, &r.net, table, Some(&want), Some(&r.attrs))?;
        }
        Ok(None)
    }

    /// 扫描结束。`complete` 为假(中途出错)时不补缺,等下一轮。
    pub fn end_scan(&mut self, req: &ScanRequest, complete: bool) -> io::Result<()> {
        let Some(t) = self.tables.get_mut(&req.id) else {
            return Ok(());
        };
        if t.epoch != req.epoch {
            return Ok(());
        }
        t.scanning = false;
        if !complete || !t.ready {
            // 扫描途中攒下的清理照样发出去
            return self.flush();
        }
        let (mark, seen) = (t.mark(), t.epoch as u8);
        let mut missing = Vec::new();
        let mut check = |n: Net, e: &mut Entry| {
            if e.seen != seen && e.changed != mark {
                e.changed = mark;
                e.synced = false;
                missing.push(n);
            }
        };
        t.v4.iter_mut().for_each(|(p, e)| check(Net::Ip4(*p), e));
        t.v6.iter_mut().for_each(|(p, e)| check(Net::Ip6(*p), e));
        // 从现在起的变化直接写内核;缺的分步补
        t.initialized = true;
        if missing.is_empty() {
            t.status.synced_once.store(true, Ordering::Release);
        } else {
            self.work.push_back(Work::Fill {
                id: req.id,
                rest: missing.into_iter(),
            });
        }
        self.flush()
    }

    /// 某个内核协议现在记着多少条。
    pub fn count(&self, id: KrtId) -> usize {
        self.tables.get(&id).map_or(0, Table::len)
    }
    pub fn is_initialized(&self, id: KrtId) -> bool {
        self.tables.get(&id).is_some_and(|t| t.initialized)
    }
}

fn put<P>(s: Slot<'_, P, Entry>, e: Entry) -> Option<Entry> {
    match s {
        Slot::Occupied(mut o) => Some(o.insert(e)),
        Slot::Vacant(v) => {
            v.insert(e);
            None
        }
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
    use rbird_core::{IfIndex, NextHop};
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
    }
    #[derive(Clone, Default)]
    struct Io(Rc<RefCell<Fake>>);

    impl KernelIo for Io {
        fn exec(&mut self, b: &Builder) -> io::Result<Vec<(u32, i32)>> {
            let mut k = self.0.borrow_mut();
            let mut errs = Vec::new();
            for m in Msgs(b.bytes()) {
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
                let e = match op {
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
                self.s.step().unwrap();
            }
        }
        fn sync(&mut self) {
            let r = self.s.begin_scan(ID).unwrap().unwrap();
            for x in self.dump() {
                self.s.scanned(&r, x).unwrap();
            }
            self.s.end_scan(&r, true).unwrap();
            self.finish();
        }
        fn set(&mut self, i: u8, a: Option<Arc<KAttrs>>) {
            self.s.set(ID, net(i), a).unwrap();
            self.s.flush().unwrap();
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
        let q = r.s.begin_scan(ID).unwrap().unwrap();
        assert!(r.s.begin_scan(ID).unwrap().is_none());
        let old = r.dump();
        r.set(1, Some(via(2, 32)));
        r.set(2, None);
        r.set(6, Some(via(3, 32)));
        r.take_ops();
        for x in old {
            r.s.scanned(&q, x).unwrap();
        }
        r.s.end_scan(&q, true).unwrap();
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
        let q = r.s.begin_scan(ID).unwrap().unwrap();
        r.s.end_scan(&q, false).unwrap();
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
                        r.s.set(ID, net(i), a).unwrap();
                    }
                    5 => {
                        if let Some(q) = r.s.begin_scan(ID).unwrap() {
                            scan = Some((q, r.dump()));
                        }
                    }
                    6 => {
                        if let Some((q, v)) = &mut scan {
                            for x in v.drain(..v.len() / 2) {
                                r.s.scanned(q, x).unwrap();
                            }
                        }
                    }
                    _ => {
                        if let Some((q, v)) = scan.take() {
                            for x in v {
                                r.s.scanned(&q, x).unwrap();
                            }
                            r.s.end_scan(&q, true).unwrap();
                            r.finish();
                        }
                    }
                }
            }
            if let Some((q, v)) = scan.take() {
                for x in v {
                    r.s.scanned(&q, x).unwrap();
                }
                r.s.end_scan(&q, true).unwrap();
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
        let q = r.s.begin_scan(ID).unwrap().unwrap();
        r.s.end_scan(&q, true).unwrap();
        assert!(r.s.busy() && r.dump().is_empty(), "只登记,还没写");
        r.s.batch_msgs = 8;
        assert_eq!(r.s.step().unwrap(), None);
        let n = r.dump().len();
        assert!((1..=8).contains(&n), "一步最多一批,写了 {n}");
        // 没补完之前不扫描,否则会把没补的当成又丢了
        assert!(r.s.begin_scan(ID).unwrap().is_none());
        for i in 0..60 {
            r.set(i, (i % 2 == 0).then(|| via(2, 0)));
        }
        r.s.flush().unwrap();
        r.finish();
        let k = r.dump();
        assert_eq!(k.len(), 30);
        let gw = via(2, 0).dest.clone();
        assert!(k.iter().all(|x| x.attrs.dest == gw), "旧内容盖掉了新的");
        r.s.remove(ID, true);
        r.s.batch_msgs = 8;
        assert_eq!(r.s.step().unwrap(), None);
        assert!(!r.dump().is_empty());
        let mut done = None;
        while r.s.busy() {
            done = r.s.step().unwrap();
        }
        assert_eq!(done, Some(ID));
        assert!(r.dump().is_empty());
        assert_eq!(r.s.attrs.index.len(), 0, "属性没有还清");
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

    #[test]
    fn entries_stay_small() {
        assert_eq!(std::mem::size_of::<(Prefix4, Entry)>(), 16);
    }
}
