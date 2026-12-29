//! 对外的总句柄:线程、表、通道、pipe 的登记。

use crate::api::*;
use crate::channel::{ChannelShared, LimitSet};
use crate::drive::ShardDriver;
use crate::env::RibEnv;
use crate::export::{Exporter, SubQueue};
use crate::hash::Seeds;
use crate::host::*;
use crate::import::Importer;
use crate::mailbox::{Mailbox, Waker};
use crate::ops::{OspfOps, StaticOps};
use crate::query::*;
use crate::recheck::{Budget, RecheckNow, RecheckReport};
use crate::roa::{RoaBuild, RoaTable};
use crate::shard::{DropKept, Msg, Shard, Urgent};
use crate::sync::{lock, Mutex};
use crate::trial::{Trial, TrialResult};
use crate::wave::{Clock, Pending, Tagged};
use rbird_core::*;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::*};
use std::sync::mpsc::channel;
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// 分片数上限。
pub const MAX_SHARDS: usize = 16;

#[derive(Clone)]
pub struct RibConfig {
    /// 0 表示按核数,最多 [`MAX_SHARDS`]。
    pub shards: usize,
    pub pressure: Arc<Pressure>,
    pub hooks: Arc<dyn RibHooks>,
    pub tuning: Tuning,
}

impl RibConfig {
    pub fn new(hooks: Arc<dyn RibHooks>) -> Self {
        Self {
            shards: 0,
            pressure: Arc::default(),
            hooks,
            tuning: Tuning::default(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ProtoInfo {
    pub name: Arc<str>,
    pub class: ProtoClass,
}

/// 各类协议的选路规则。
#[derive(Clone)]
pub(crate) struct OpsTable([Option<Arc<dyn RouteOps>>; 18]);
impl OpsTable {
    pub fn set(&mut self, c: ProtoClass, o: Arc<dyn RouteOps>) {
        self.0[c as usize] = Some(o);
    }
    #[inline]
    pub fn get(&self, c: ProtoClass) -> Option<&dyn RouteOps> {
        self.0.get(c as usize)?.as_deref()
    }
}

/// 路由来源的登记:分配全局编号,没有路由用着的定期清掉。
/// add-path 的对端可以不断换 path id,不清理会一直涨。
#[derive(Default)]
pub(crate) struct Sources {
    /// (登记表, 到多少个时清理)
    map: Mutex<(SrcMap, usize)>,
    next: AtomicU32,
    gen: AtomicU32,
}
type SrcMap = HashMap<(ProtoId, u32), SrcInfo>;
struct SrcInfo {
    src: RouteSrc,
    refs: u32,
    used: Instant,
}
/// 平时允许多少个闲着的来源。
const IDLE_SOURCES: usize = 4096;
/// 闲多久才清:还在队列里的更新要来得及用上。
const SOURCE_TTL: std::time::Duration = std::time::Duration::from_secs(60);

impl Sources {
    /// 清理过一次加一:各导入句柄据此扔掉自己的缓存。
    pub fn generation(&self) -> u32 {
        self.gen.load(Acquire)
    }
    pub fn get(&self, proto: ProtoId, private: u32) -> RouteSrc {
        let mut guard = lock(&self.map);
        let (g, limit) = &mut *guard;
        let now = Instant::now();
        if g.len() >= (*limit).max(IDLE_SOURCES) {
            let n = g.len();
            g.retain(|_, s| s.refs > 0 || now - s.used < SOURCE_TTL);
            if g.len() < n {
                self.gen.fetch_add(1, Release);
            }
            *limit = g.len() * 2;
        }
        let e = g.entry((proto, private)).or_insert_with(|| SrcInfo {
            src: RouteSrc {
                proto,
                private,
                // 编号只增不减:清理后同名来源拿到新编号,不会和旧的混
                global: self.next.fetch_add(1, Relaxed) + 1,
            },
            refs: 0,
            used: now,
        });
        e.used = now;
        e.src
    }
    pub fn hold(&self, s: RouteSrc) {
        if let Some(e) = lock(&self.map).0.get_mut(&(s.proto, s.private)) {
            e.refs += 1;
        }
    }
    pub fn release(&self, s: RouteSrc) {
        if let Some(e) = lock(&self.map).0.get_mut(&(s.proto, s.private)) {
            e.refs = e.refs.saturating_sub(1);
            e.used = Instant::now();
        }
    }
}

/// 各线程共用的部分。
pub(crate) struct Inner {
    pub shards: Vec<Arc<Mailbox<Tagged<Urgent>, Tagged<Msg>>>>,
    pub aux: Arc<Mailbox<Tagged<AuxMsg>, ()>>,
    pub seeds: Seeds,
    pub tuning: Tuning,
    pub pressure: Arc<Pressure>,
    pub hooks: Arc<dyn RibHooks>,
    pub sources: Sources,
    pub hosts: Hosts,
    pub clock: Clock,
    /// 正在启动,见 `Rib::set_starting`。
    pub starting: AtomicBool,
    pub roa_new: Mutex<Vec<RoaBuild>>,
    /// 全部通道等重判的一共占多少,见 `recheck.rs`。
    pub kept: Budget,
    hasher: ahash::RandomState,
    ops: RwLock<Arc<OpsTable>>,
    ifaces: IfaceCell,
    roa: RwLock<HashMap<TableId, (Arc<RoaTable>, u32)>>,
    chans: RwLock<Vec<Option<Arc<ChannelShared>>>>,
    tables: RwLock<Vec<Option<Arc<TableConfig>>>>,
    protos: RwLock<Vec<Option<ProtoInfo>>>,
    defaults: RwLock<HashMap<TableId, Vec<ChannelId>>>,
    pipes: RwLock<HashMap<ProtoId, PipeConfig>>,
    gen: AtomicU32,
    /// 导出订阅编号:闲置的、下一个。
    subs: Mutex<(Vec<u32>, u32)>,
}

fn read<T>(l: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(PoisonError::into_inner)
}
fn write<T>(l: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(PoisonError::into_inner)
}
fn put<T>(v: &mut Vec<Option<T>>, i: usize, x: Option<T>) -> Option<T> {
    if i >= v.len() {
        v.resize_with(i + 1, || None);
    }
    std::mem::replace(&mut v[i], x)
}

impl Inner {
    /// `c` 是某条 pipe 的一侧时,另一侧的通道。
    pub(crate) fn pipe_other_side(&self, c: ChannelId) -> Option<ChannelId> {
        read(&self.pipes).values().find_map(|p| match c {
            c if c == p.primary => Some(p.peer),
            c if c == p.peer => Some(p.primary),
            _ => None,
        })
    }
    /// 只搭好公用部分,不起线程。
    pub fn build(cfg: RibConfig) -> Arc<Self> {
        let n = match cfg.shards {
            0 => std::thread::available_parallelism().map_or(1, |n| n.get()),
            n => n,
        }
        .clamp(1, MAX_SHARDS);
        let mut ops = OpsTable([const { None }; 18]);
        ops.0[ProtoClass::Static as usize] = Some(Arc::new(StaticOps));
        ops.0[ProtoClass::Ospf as usize] = Some(Arc::new(OspfOps));
        Arc::new(Inner {
            shards: (0..n)
                .map(|_| Arc::new(Mailbox::new(cfg.tuning.inbox_limit)))
                .collect(),
            aux: Arc::new(Mailbox::new(1)),
            seeds: Seeds::random(),
            tuning: cfg.tuning,
            pressure: cfg.pressure,
            hooks: cfg.hooks,
            sources: Sources::default(),
            hosts: Hosts::default(),
            clock: Clock::default(),
            starting: AtomicBool::new(false),
            roa_new: Mutex::new(Vec::new()),
            kept: Budget {
                max: cfg.tuning.max_recheck,
                ..Default::default()
            },
            hasher: ahash::RandomState::new(),
            ops: RwLock::new(Arc::new(ops)),
            ifaces: IfaceCell::default(),
            roa: RwLock::default(),
            chans: RwLock::default(),
            tables: RwLock::default(),
            protos: RwLock::default(),
            defaults: RwLock::default(),
            pipes: RwLock::default(),
            gen: AtomicU32::new(0),
            subs: Mutex::new((Vec::new(), 0)),
        })
    }

    pub fn shard_of(&self, n: &Net) -> usize {
        Seeds::shard(self.seeds.net(n), self.shards.len())
    }
    pub fn attr_hash(&self, a: &RouteAttrs) -> u32 {
        self.hasher.hash_one(a) as u32
    }
    pub fn ops(&self) -> Arc<OpsTable> {
        read(&self.ops).clone()
    }
    pub fn ifaces(&self) -> Arc<IfaceTable> {
        read(&self.ifaces).clone()
    }
    pub fn roa_table(&self, t: TableId) -> Option<Arc<RoaTable>> {
        read(&self.roa).get(&t).map(|x| x.0.clone())
    }
    /// 同上,连同它的订阅编号。
    pub fn roa_sub(&self, t: TableId) -> Option<(Arc<RoaTable>, u32)> {
        read(&self.roa).get(&t).cloned()
    }
    pub fn proto(&self, p: ProtoId) -> Option<ProtoInfo> {
        read(&self.protos).get(p.index())?.clone()
    }
    pub fn channel(&self, c: ChannelId) -> Option<Arc<ChannelShared>> {
        read(&self.chans).get(c.index())?.clone()
    }
    /// 该重判了,却没有导入句柄来做:路由要么跟着会话清掉,要么等对端重发,留的那份没有用处。
    pub fn abandon_kept(&self, c: &ChannelShared) {
        if !c.recheck.unfinished() {
            return;
        }
        c.recheck.freeing();
        let done = Arc::new(Countdown::new(self.shards.len()));
        // 平滑重启期间都是陈旧的,判错的会一直留到对端回来:也要报
        self.control(|| {
            let done = done.clone();
            Msg::DropKept(c.id, DropKept::Done { all: true, done })
        });
    }
    pub fn next_gen(&self) -> u32 {
        self.gen.fetch_add(1, Relaxed).wrapping_add(1)
    }
    pub fn set_default_senders(&self, t: TableId, v: Vec<ChannelId>) {
        // 一张表只有一条 0.0.0.0/0(或 ::/0),归一个分片,不会互相覆盖
        write(&self.defaults).insert(t, v);
    }
    /// 这张表的默认路由有没有不是 `ch` 送来的。
    pub fn default_elsewhere(&self, t: TableId, ch: ChannelId) -> bool {
        read(&self.defaults)
            .get(&t)
            .is_some_and(|v| v.iter().any(|c| *c != ch))
    }
    pub fn table(&self, id: TableId) -> Option<Arc<TableConfig>> {
        read(&self.tables).get(id.index())?.clone()
    }
    /// 表里有多少个前缀。
    pub fn table_len(&self, t: TableId, store: Store) -> u64 {
        let (tx, rx) = channel();
        for s in &self.shards {
            s.push_urgent(Urgent::Size(t, store, tx.clone()));
        }
        drop(tx);
        rx.iter().sum()
    }
    pub fn control(&self, f: impl Fn() -> Msg) {
        for s in &self.shards {
            s.push_control(Tagged {
                m: f(),
                waves: self.clock.now(),
            });
        }
    }
    /// 现有条数已经比上限多的,马上报(`channel_verify_limits()`)。
    pub(crate) fn verify_limits(&self, id: ChannelId, lim: &LimitSet) {
        let Some(c) = self.channel(id) else {
            return;
        };
        let s = c.stats();
        let all = match c.cfg().import_table {
            true => s.raw_routes,
            false => s.imp_routes + s.filt_routes,
        };
        for (cell, n, d) in [
            (&lim.receive, all, LimitDir::Receive),
            (&lim.import, s.imp_routes, LimitDir::Import),
        ] {
            if cell.limit().is_some_and(|l| n > l.max) {
                cell.check(n, |l| self.hooks.limit_hit(id, d, l));
            }
        }
    }
    /// 发着 `n` 条,核 `lim` 里的导出上限。核过还能再核,超了只报一次。
    pub(crate) fn verify_export(&self, id: ChannelId, lim: &LimitSet, n: u32) {
        lim.checked.store(true, Relaxed);
        if lim.export.limit().is_some_and(|l| n > l.max) {
            lim.export
                .check(n, |l| self.hooks.limit_hit(id, LimitDir::Export, l));
        }
    }
    pub fn free_sub(&self, id: u32) {
        lock(&self.subs).0.push(id);
    }
    pub fn new_sub(&self) -> u32 {
        let mut g = lock(&self.subs);
        g.0.pop().unwrap_or_else(|| {
            g.1 += 1;
            g.1 - 1
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RibError {
    NoTable,
    NoProto,
    /// 编号已经被占用。
    Exists,
    NoChannel,
    /// 表上还有通道。
    InUse,
    /// pipe 两端的表类型不同,或 `secondary` 而表没有 `sorted`。
    Mismatch,
}
impl std::fmt::Display for RibError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoTable => "no such table",
            Self::NoProto => "no such protocol",
            Self::Exists => "identifier already in use",
            Self::NoChannel => "no such channel",
            Self::InUse => "table still has channels",
            Self::Mismatch => "incompatible tables",
        })
    }
}
impl std::error::Error for RibError {}

/// `reconfigure_*` 之后要做什么。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Changed {
    /// 入方向变了:要请协议重发(BIRD 的 `reload in`)。
    pub import: bool,
    /// 出方向变了:要调 `Exporter::refeed()`。
    pub export: bool,
}

/// 通道句柄。
#[derive(Clone)]
pub struct Channel {
    rib: Arc<Inner>,
    sh: Arc<ChannelShared>,
}

impl Channel {
    pub fn id(&self) -> ChannelId {
        self.sh.id
    }
    /// 每个收报文的线程一个。
    pub fn importer(&self) -> Importer {
        Importer::new(self.rib.clone(), self.sh.clone())
    }
    /// 一个通道同时只能有一个。
    pub fn exporter(&self, waker: Waker) -> Exporter {
        Exporter::new(self.rib.clone(), self.sh.clone(), waker)
    }
}

/// 见 [`Rib::fence`]。
pub struct Fence {
    pending: Pending,
    aux: Arc<Mailbox<Tagged<AuxMsg>, ()>>,
}

impl Fence {
    /// 最多等 `max`。返回假表示没等到。会阻塞,不要在路由表的钩子里调。
    pub fn wait(&self, max: Duration) -> bool {
        let end = Instant::now() + max;
        if !self.pending.wait(end) {
            return false;
        }
        let (tx, rx) = channel::<()>();
        self.aux.push_urgent(AuxMsg::RoaMark(tx));
        // 没人发消息,等的是对面放手
        matches!(
            rx.recv_timeout(end.saturating_duration_since(Instant::now())),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
        )
    }
}

/// 路由表总句柄。放进 `Arc` 共享;释放时停下所有分片线程。
pub struct Rib {
    inner: Arc<Inner>,
    drivers: Vec<Arc<ShardDriver>>,
    threads: Vec<JoinHandle<()>>,
    /// 还在跑的试算,退出时等它们回调完。
    trials: std::sync::Mutex<Vec<JoinHandle<()>>>,
}

impl Rib {
    /// 只给测试用:表里占着多少个前缀,含路由已经没了、只因为有人还没取走而留着的。
    #[doc(hidden)]
    pub fn held_nets(&self, t: TableId) -> u64 {
        self.inner.table_len(t, Store::Table)
    }
    pub fn new(cfg: RibConfig) -> Self {
        let inner = Inner::build(cfg);
        let n = inner.shards.len();
        let (mut threads, mut drivers) = (Vec::new(), Vec::new());
        for i in 0..n {
            let s = Shard::new(i, inner.clone());
            let d = Arc::new(ShardDriver::new(s, inner.shards[i].clone()));
            drivers.push(d.clone());
            threads.push(spawn(format!("rib-{i}"), move || d.run()));
        }
        let a = Aux::new(inner.clone());
        threads.push(spawn("rib-aux".into(), move || a.run()));
        Self {
            inner,
            drivers,
            threads,
            trials: std::sync::Mutex::default(),
        }
    }

    pub(crate) fn inner(&self) -> &Inner {
        &self.inner
    }
    pub(crate) fn drivers(&self) -> &[Arc<ShardDriver>] {
        &self.drivers
    }

    /// 只起解析下一跳的线程,分片由测速程序自己一步一步推。
    #[cfg(test)]
    pub(crate) fn by_hand(cfg: RibConfig) -> (Self, Shard) {
        let inner = Inner::build(RibConfig { shards: 1, ..cfg });
        let s = Shard::new(0, inner.clone());
        let a = Aux::new(inner.clone());
        let threads = vec![spawn("rib-aux".into(), move || a.run())];
        let r = Self {
            inner,
            threads,
            drivers: Vec::new(),
            trials: std::sync::Mutex::default(),
        };
        (r, s)
    }

    #[cfg(test)]
    pub(crate) fn mailbox(&self, i: usize) -> &Mailbox<Tagged<Urgent>, Tagged<Msg>> {
        &self.inner.shards[i]
    }

    pub fn shards(&self) -> usize {
        self.inner.shards.len()
    }

    /// 登记一类协议的选路规则。静态和 OSPF 已内置。
    pub fn register_ops(&self, class: ProtoClass, ops: Arc<dyn RouteOps>) {
        let mut g = write(&self.inner.ops);
        let mut t = (**g).clone();
        t.set(class, ops);
        *g = Arc::new(t);
        let t = g.clone();
        drop(g);
        self.inner.control(|| Msg::Ops(t.clone()));
    }

    /// 登记协议实例;重名改配置时再调一次即可。
    pub fn add_proto(&self, id: ProtoId, name: &str, class: ProtoClass) {
        let p = ProtoInfo {
            name: name.into(),
            class,
        };
        put(&mut write(&self.inner.protos), id.index(), Some(p));
    }
    pub fn remove_proto(&self, id: ProtoId) {
        put(&mut write(&self.inner.protos), id.index(), None);
    }

    // ---- 表 ----

    /// 建表。同一编号再调一次是改参数(类型不能变)。
    pub fn create_table(&self, id: TableId, cfg: TableConfig) -> Result<(), RibError> {
        let cfg = Arc::new(cfg);
        let mut g = write(&self.inner.tables);
        if let Some(Some(t)) = g.get(id.index()) {
            if t.net_type != cfg.net_type {
                return Err(RibError::Exists);
            }
        }
        let old = put(&mut g, id.index(), Some(cfg.clone()));
        self.inner.control(|| Msg::AddTable(id, cfg.clone()));
        if old.is_none() && matches!(cfg.net_type, NetType::Ip4 | NetType::Ip6) {
            self.inner.aux.push_urgent(AuxMsg::NewTable(id));
        }
        if old.is_none() && matches!(cfg.net_type, NetType::Roa4 | NetType::Roa6 | NetType::Aspa) {
            let sub = self.inner.new_sub();
            let q = Arc::new(SubQueue::new(
                sub,
                self.shards(),
                self.inner.tuning.export_window,
                // 起源校验用的,晚了会放过无效的路由
                true,
            ));
            q.set_waker(Some(aux_waker(self.inner.aux.clone())));
            let mem = self.inner.pressure.account(format!("{} early", cfg.name));
            let net_type = cfg.net_type;
            let (b, t) = RoaBuild::new(id, cfg, q.clone(), self.inner.shards.clone(), mem);
            lock(&self.inner.roa_new).push(b);
            write(&self.inner.roa).insert(id, (t, sub));
            let gen = self.inner.next_gen();
            // 同一个客户 AS 的几份登记合起来算,只有最优的不够
            let mode = match net_type {
                NetType::Aspa => ExportMode::Accepted,
                _ => ExportMode::Optimal,
            };
            self.inner.control(|| Msg::SubStart {
                q: q.clone(),
                table: id,
                mode,
                gen,
                feed: 1,
                ch: None,
            });
            self.inner.aux.push_urgent(AuxMsg::Roa);
        }
        Ok(())
    }

    /// 删表。要先关掉它的所有通道。
    pub fn delete_table(&self, id: TableId) -> Result<(), RibError> {
        let mut g = write(&self.inner.tables);
        if !matches!(g.get(id.index()), Some(Some(_))) {
            return Err(RibError::NoTable);
        }
        if read(&self.inner.chans)
            .iter()
            .flatten()
            .any(|c| c.cfg().table == id)
        {
            return Err(RibError::InUse);
        }
        put(&mut g, id.index(), None);
        if let Some((t, sub)) = write(&self.inner.roa).remove(&id) {
            t.close();
            self.inner.control(|| Msg::SubStop(sub, None));
            lock(&self.inner.subs).0.push(sub);
        }
        write(&self.inner.defaults).remove(&id);
        self.inner.control(|| Msg::DelTable(id));
        Ok(())
    }

    pub fn table(&self, id: TableId) -> Option<Arc<TableConfig>> {
        self.inner.table(id)
    }

    // ---- 通道 ----

    fn add_channel(&self, cfg: ChannelConfig) -> Result<Arc<ChannelShared>, RibError> {
        let i = &self.inner;
        let t = self.table(cfg.table).ok_or(RibError::NoTable)?;
        if cfg.mode == ExportMode::Accepted && !t.sorted {
            return Err(RibError::Mismatch);
        }
        let p = i.proto(cfg.proto).ok_or(RibError::NoProto)?;
        let mut g = write(&i.chans);
        if matches!(g.get(cfg.id.index()), Some(Some(_))) {
            return Err(RibError::Exists);
        }
        let mem = i.pressure.account(format!("{}.{}", p.name, cfg.name));
        let id = cfg.id;
        let sh = Arc::new(ChannelShared::new(
            cfg,
            p.class,
            i.new_sub(),
            i.shards.len(),
            mem,
        ));
        let c = sh.cfg();
        let filling = || read(&i.roa).values().any(|t| t.0.filling.load(Acquire));
        if c.recheck && !c.import_table && i.tuning.max_recheck > 0 && filling() {
            sh.recheck.start();
            i.kept.users.fetch_add(1, Relaxed);
        }
        put(&mut g, id.index(), Some(sh.clone()));
        let lim = sh.limits();
        i.control(|| Msg::AddChannel(sh.clone(), lim.clone()));
        Ok(sh)
    }

    pub fn open_channel(&self, cfg: ChannelConfig) -> Result<Channel, RibError> {
        Ok(Channel {
            sh: self.add_channel(cfg)?,
            rib: self.inner.clone(),
        })
    }

    /// 关通道。要先 `ChannelOp::Flush` 并等到 [`RibHooks::flushed`],否则路由会留在表里。
    pub fn close_channel(&self, id: ChannelId) -> Result<(), RibError> {
        let c = put(&mut write(&self.inner.chans), id.index(), None).ok_or(RibError::NoChannel)?;
        if c.recheck.off() {
            self.inner.kept.users.fetch_sub(1, Relaxed);
        }
        self.inner.control(|| Msg::SubStop(c.sub, None));
        self.inner.control(|| Msg::DelChannel(id));
        lock(&self.inner.subs).0.push(c.sub);
        Ok(())
    }

    /// 换参数:过滤器、上限、`keep_filtered` 等当场生效。换导出模式要先停掉导出
    /// (合并下一跳的个数除外);换表、开关 `import table` / `export table` 要关了重开。
    /// `channel_reconfigure()`
    ///
    /// `configure`:是换配置引起的,上限的状态从头算。`debug` 命令、会话重新协商只是借这里换别的
    /// 参数,官方不走这条路,给假:上限不动,已经挡住的接着挡。
    pub fn reconfigure_channel(
        &self,
        cfg: ChannelConfig,
        configure: bool,
    ) -> Result<Changed, RibError> {
        let c = self.inner.channel(cfg.id).ok_or(RibError::NoChannel)?;
        let t = self.table(cfg.table).ok_or(RibError::NoTable)?;
        if cfg.mode == ExportMode::Accepted && !t.sorted {
            return Err(RibError::Mismatch);
        }
        // 拿着这把锁到换完为止,导出不会中途开始
        let sent = lock(&c.sent);
        let old = c.cfg();
        // 合并下一跳的个数可以当场改,其余模式要停着才行
        let mode = |m| match m {
            ExportMode::Merged(_) => ExportMode::Merged(0),
            m => m,
        };
        if old.table != cfg.table
            || (sent.is_running() && mode(old.mode) != mode(cfg.mode))
            || (old.import_table, old.export_table) != (cfg.import_table, cfg.export_table)
        {
            return Err(RibError::Mismatch);
        }
        let ch = Changed {
            // `keep_filtered` 变了不重载,与 BIRD 相同
            import: !old.in_filter.same(&cfg.in_filter),
            export: !old.out_filter.same(&cfg.out_filter) || old.mode != cfg.mode,
        };
        let (id, l) = (cfg.id, cfg.limits);
        // 上限连同状态一起换新的,配置没变也一样。放在换参数之前:导出方看见参数变了就来取
        let new = configure.then(|| c.set_limits(&l));
        // 判的时候看的是 `LimitSet` 里那份,不是换配置却改了上限的话不会生效
        debug_assert!(configure || old.limits == l);
        // 导出的等排着的发完再核;停着时一条都没发过,开始时直接用新的
        let limited = old.limits.export.is_some() || l.export.is_some();
        let bar = sent.is_running() && limited;
        if let Some(n) = new.as_ref().filter(|_| bar) {
            n.checked.store(false, Relaxed);
        }
        c.set_cfg(cfg);
        let last = self.countdown();
        let new = new.map(|l| (l, last));
        self.inner.control(|| Msg::Refresh(id, new.clone(), bar));
        // 各分片要么都在开始导出之后收到它,要么都在之前
        drop(sent);
        Ok(ch)
    }

    pub fn channel_config(&self, id: ChannelId) -> Option<Arc<ChannelConfig>> {
        self.inner.channel(id).map(|c| c.cfg())
    }

    /// `show protocols all` 里的数字。只读原子量,不打扰分片。
    pub fn channel_stats(&self, id: ChannelId) -> Option<ChannelStats> {
        self.inner.channel(id).map(|c| c.stats())
    }

    // ---- 首次 ROA 收齐后的重判,见 `recheck.rs` ----

    /// 这张 ROA 表起动以来首次还没收齐。要在加用到它的通道之前标上;去掉之前,要等收下的都生效
    /// (见 [`fence`](Self::fence))。
    pub fn set_roa_filling(&self, t: TableId, on: bool) {
        if let Some(t) = self.inner.roa_table(t) {
            t.filling.store(on, Release);
        }
    }
    /// 收齐了,或者不再等了:还留着的都该重判了。导入方看到 [`Importer::recheck_due`] 才动手,要去叫它们。
    /// `which`:哪些通道。没有导入句柄的没人来做,这里直接收掉。
    pub fn recheck_now(&self, which: impl Fn(ChannelId) -> bool) -> RecheckNow {
        let g = read(&self.inner.chans);
        let mut r = RecheckNow::default();
        for c in g.iter().flatten().filter(|c| which(c.id)) {
            let rc = &c.recheck;
            rc.due.store(true, SeqCst);
            let early = rc.early.swap(false, Relaxed);
            if !rc.on() {
                r.early.extend(early.then_some(c.id));
                continue;
            }
            r.any = true;
            if rc.users.load(SeqCst) == 0 {
                self.inner.abandon_kept(c);
            }
        }
        r
    }
    /// 还有没做完的。
    pub fn rechecking(&self) -> bool {
        let g = read(&self.inner.chans);
        let any = g.iter().flatten().any(|c| c.recheck.on());
        any
    }
    pub fn recheck_report(&self, id: ChannelId) -> Option<RecheckReport> {
        self.inner.channel(id).map(|c| c.recheck.report())
    }
    /// 这个通道收来的,标旧以后没有再说起、清掉了的,开通道以来一共几条。
    pub fn swept(&self, id: ChannelId) -> u32 {
        self.inner.channel(id).map_or(0, |c| c.swept.load(Relaxed))
    }
    /// 留着的一共大约多少字节。
    pub fn recheck_bytes(&self) -> usize {
        self.inner.kept.used.load(Relaxed)
    }

    /// 上限到了没有(`[HIT]`):接收、导入、导出。
    pub fn limit_state(&self, id: ChannelId) -> Option<(bool, bool, bool)> {
        let l = self.inner.channel(id)?.limits();
        Some((l.receive.hit(), l.import.hit(), l.export.hit()))
    }

    /// 换了导出上限,还没核过超没超。
    pub fn export_unchecked(&self, id: ChannelId) -> bool {
        let c = self.inner.channel(id);
        c.is_some_and(|c| !c.limits().checked.load(Relaxed))
    }

    // ---- pipe ----

    /// 每个分片报一次,报齐为止。
    fn countdown(&self) -> Arc<Countdown> {
        Arc::new(Countdown::new(self.shards()))
    }
    fn pipe_feed(&self, from: ChannelId, to: ChannelId) {
        let done = self.countdown();
        let m = || Msg::PipeFeed {
            from,
            to,
            done: done.clone(),
        };
        self.inner.control(m);
    }

    fn pipe_sides(p: &PipeConfig) -> [ChannelConfig; 2] {
        // 与 `pipe_configure_channels()` 相同:过滤都在出方向做
        [
            (p.primary, "pri", p.primary_table, &p.export, p.import_limit),
            (p.peer, "sec", p.peer_table, &p.import, p.export_limit),
        ]
        .map(|(id, name, table, f, limit)| ChannelConfig {
            router_id: p.router_id,
            mode: ExportMode::Any,
            out_filter: f.clone(),
            limits: Limits {
                import: limit,
                ..Default::default()
            },
            trace_routes: p.trace_routes,
            trace_filters: p.trace_filters,
            ..ChannelConfig::new(id, p.proto, name, table)
        })
    }

    pub fn open_pipe(&self, p: PipeConfig) -> Result<(), RibError> {
        let ty = |t| self.table(t).map(|c| c.net_type).ok_or(RibError::NoTable);
        if p.primary_table == p.peer_table || ty(p.primary_table)? != ty(p.peer_table)? {
            return Err(RibError::Mismatch);
        }
        let [a, b] = Self::pipe_sides(&p);
        self.add_channel(a)?;
        if let Err(e) = self.add_channel(b) {
            let _ = self.close_channel(p.primary);
            return Err(e);
        }
        let sides = [p.primary, p.peer].map(|c| (c, self.countdown()));
        self.inner.control(|| Msg::AddPipe(sides.clone()));
        write(&self.inner.pipes).insert(p.proto, p);
        Ok(())
    }

    /// 换参数,返回两个方向的过滤器变没变。变了的要重灌:调 [`reload_pipe`](Self::reload_pipe),而且要等
    /// 同一次换配置里别的改动都交出去以后。早了的话,同时要删的路由会先按新过滤器送过去再撤掉。
    /// `configure soft` 不重灌:已有的路由原样留着,等 `reload`。
    pub fn reconfigure_pipe(&self, p: PipeConfig) -> Result<Changed, RibError> {
        let [a, b] = Self::pipe_sides(&p);
        let export = self.reconfigure_channel(a, true)?.export;
        let import = self.reconfigure_channel(b, true)?.export;
        write(&self.inner.pipes).insert(p.proto, p);
        Ok(Changed { import, export })
    }

    /// 重新过一遍 pipe 的过滤器(`reload`)。`import` 是对端表 → 主表方向。
    pub fn reload_pipe(&self, proto: ProtoId, import: bool, export: bool) {
        let Some(p) = read(&self.inner.pipes).get(&proto).cloned() else {
            return;
        };
        for (on, from, to) in [(export, p.primary, p.peer), (import, p.peer, p.primary)] {
            if on {
                self.pipe_feed(from, to);
            }
        }
    }

    /// 停掉 pipe,清掉两边由它送的路由。两个通道各回调一次 [`RibHooks::flushed`],
    /// 之后再各调一次 [`close_channel`](Self::close_channel)。
    pub fn close_pipe(&self, proto: ProtoId) -> Result<(), RibError> {
        let p = write(&self.inner.pipes)
            .remove(&proto)
            .ok_or(RibError::NoChannel)?;
        let (a, b) = (self.countdown(), self.countdown());
        self.inner
            .control(|| Msg::DelPipe([(p.primary, a.clone()), (p.peer, b.clone())]));
        Ok(())
    }

    // ---- 接口、查询 ----

    pub fn iface_event(&self, ev: &IfaceEvent) {
        let mut g = write(&self.inner.ifaces);
        let mut t = (**g).clone();
        if t.apply(ev) {
            *g = Arc::new(t);
            drop(g);
            self.inner.aux.push_urgent(Tagged {
                m: AuxMsg::Ifaces,
                waves: self.inner.clock.now(),
            });
        }
    }

    /// 从不拒绝:压力大时遍历走得慢一些。上层程序会把拒绝当成"没有路由"。
    pub fn query(&self, q: Query) -> Result<QueryIter, Overloaded> {
        Ok(QueryIter::new(self.inner.clone(), q))
    }

    /// `show route count`
    pub fn query_count(&self, q: Query) -> Totals {
        QueryIter::new(self.inner.clone(), q).count()
    }

    /// 最长匹配的最优路由。
    pub fn lookup(&self, table: TableId, ip: IpAddr) -> Option<Route> {
        let q = Query {
            pick: Pick::Longest(Net::host(ip)),
            primary: true,
            ..Query::all(table)
        };
        let n = QueryIter::new(self.inner.clone(), q).next()?;
        n.routes.into_iter().next().map(|s| s.route)
    }

    /// 在路由表之外跑过滤器(`eval` 之类)时用的环境。
    pub fn filter_env(&self) -> RibEnv {
        RibEnv::new(self.inner.clone())
    }

    /// 试算:把 `new` 用到各通道上,宣告会怎么变。只读;立即返回,算完在别的线程里调一次
    /// `done`(压力大时可能就在本线程)。过滤器在单独的线程里跑,分片只负责分批给出路由。
    ///
    /// "现在宣告着哪些"以记录为准;它们的属性没有存,按通道当前的过滤器重算——如果过滤器换过
    /// 而还没重新下发,`changed` 会不准。
    pub fn trial_export(
        &self,
        jobs: Vec<Trial>,
        deadline: BTime,
        done: Box<dyn FnOnce(Vec<TrialResult>) + Send>,
    ) {
        let none = |jobs: &[Trial]| -> Vec<TrialResult> {
            jobs.iter().map(|t| TrialResult::empty(t.channel)).collect()
        };
        if self.inner.pressure.level() >= PressureLevel::High {
            return done(none(&jobs));
        }
        // 建不出线程时闭包会被丢掉,所以把 `done` 放在外面也够得着的地方
        let slot = Arc::new(std::sync::Mutex::new(Some((jobs, done))));
        let take = |s: &std::sync::Mutex<Option<_>>| {
            s.lock().unwrap_or_else(PoisonError::into_inner).take()
        };
        let (rib, mine) = (self.inner.clone(), slot.clone());
        let t = std::thread::Builder::new()
            .name("rib-trial".into())
            .spawn(move || {
                if let Some((jobs, done)) = take(&mine) {
                    done(crate::trial::run(&rib, &jobs, deadline));
                }
            });
        match t {
            Ok(h) => {
                let mut g = self.trials.lock().unwrap_or_else(PoisonError::into_inner);
                g.retain(|h| !h.is_finished());
                g.push(h);
            }
            Err(_) => {
                if let Some((jobs, done)) = take(&slot) {
                    done(none(&jobs));
                }
            }
        }
    }

    // ---- 过载保护 ----

    pub fn set_intake(&self, id: ChannelId, v: Intake) {
        if let Some(c) = self.inner.channel(id) {
            c.intake.set(v);
        }
    }

    /// `import table` 里对应的那份一起删,被过滤掉、本来就不转发流量的也删。所以恢复只能靠对端重发:
    /// **对端不支持路由刷新的会话不要丢**,开了 `import table` 也一样。
    ///
    /// 丢掉这个通道收到的、另有去路的路由(同一前缀有别的可达路由,或者有别处来的默认路由),
    /// 并停止接受新路由。会话不受影响。恢复:`set_intake(Open)` 后请对端重发。
    pub fn shed(&self, id: ChannelId) {
        self.set_intake(id, Intake::KnownOnly);
        self.inner.control(|| Msg::Shed(id));
    }

    /// 各通道收到的路由占多少内存,从多到少。挑丢弃对象用。
    pub fn channels_by_memory(&self) -> Vec<(ChannelId, usize)> {
        let mut v: Vec<_> = read(&self.inner.chans)
            .iter()
            .flatten()
            .map(|c| (c.id, c.mem.used()))
            .collect();
        v.sort_by_key(|x| std::cmp::Reverse(x.1));
        v
    }

    /// 启动期间:同一前缀几条优先级相同、分不出好坏的静态路由,按协议编号小的(声明在前的)
    /// 优先,不看谁先到。建表之前设为真;所有协议都起来、第一批路由都提交之后,先等
    /// [`fence`](Self::fence) 再设回假,这样递归下一跳、多级 pipe 引出的也都按同一规则定过了。
    /// 设回假之后平局恢复先到先得,已经选定的不变。
    pub fn set_starting(&self, on: bool) {
        self.inner.starting.store(on, Relaxed);
    }

    /// 收件箱里排着多少条更新。
    pub fn backlog(&self) -> usize {
        self.inner.shards.iter().map(|s| s.load()).sum()
    }

    /// 此刻完整下发放慢几倍、每个导出队列最多压几批(内核通道不受保守模式影响,不在内):与分片用的是同一处算出来的。
    pub fn pacing(&self) -> (u32, u32) {
        let p = &self.inner.pressure;
        let window = self.inner.tuning.export_window;
        (
            crate::shard::slowdown(p, false),
            crate::export::in_flight(window, crate::shard::tight(p, false)),
        )
    }

    /// 正在跟踪的递归下一跳个数。
    pub fn next_hops(&self) -> usize {
        self.inner.hosts.len()
    }

    /// 设栅栏。[`Fence::wait`] 返回真时,调用之前提交的更新(已经从 `Importer::update` 返回的)
    /// 连同全部后果——多级 pipe、递归下一跳逐层重算、清理、ROA 快照——都已进入各导出队列
    /// (含分片里的待发集合);因 ROA 变化该发的 [`RibHooks::roa_changed`] 也已经发过。
    ///
    /// 之后才提交的更新不会拖住它。不包括路由表之外的事:收到 `roa_changed` 之后由使用者
    /// 发起的重载、`import table` 没走完的重放;导入句柄因分片忙而积压、又没人再调 `flush` 的,
    /// 会一直等到超时。导入句柄里先收下、还没往分片送的([`Importer::put_off`],以及排在它们后面的)
    /// 也不算,要先等句柄送完(见 [`Importer::progress`])。
    pub fn fence(&self) -> Fence {
        Fence {
            pending: self.inner.clock.turn(),
            aux: self.inner.aux.clone(),
        }
    }

    /// 等各分片把已经送去的都做完、闲下来,最多 `max`。分片忙时等不到,照样往下走。
    pub fn catch_up(&self, max: Duration) {
        let end = Instant::now() + max;
        let (tx, rx) = channel();
        self.inner.control(|| Msg::Barrier(tx.clone()));
        drop(tx);
        let left = || end.saturating_duration_since(Instant::now());
        while rx.recv_timeout(left()).is_ok() {}
    }
    /// 等到所有已提交的都处理完、分片都闲下来(测试、测速用)。导出方没取走的不算。
    /// 持续有更新时可能一直等下去;要有保证的见 [`fence`](Self::fence)。
    pub fn settle(&self) {
        // 分片和解析线程会互相触发,来回几遍才稳
        for _ in 0..3 {
            let (tx, rx) = channel();
            self.inner.control(|| Msg::Barrier(tx.clone()));
            drop(tx);
            while rx.recv().is_ok() {}
            let (tx, rx) = channel();
            self.inner.aux.push_urgent(AuxMsg::Barrier(tx));
            let _ = rx.recv();
        }
    }
}

impl Drop for Rib {
    fn drop(&mut self) {
        for s in &self.inner.shards {
            s.close();
        }
        self.inner.aux.close();
        let g = self
            .trials
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner);
        for t in self.threads.drain(..).chain(g.drain(..)) {
            let _ = t.join();
        }
    }
}

fn spawn(name: String, f: impl FnOnce() + Send + 'static) -> JoinHandle<()> {
    match std::thread::Builder::new().name(name).spawn(f) {
        Ok(h) => h,
        // 启动时就建不出线程,没有可以继续的办法
        Err(e) => panic!("cannot start thread: {e}"),
    }
}
