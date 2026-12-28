//! 递归下一跳(BIRD 的 hostcache)和 ROA 快照,都由一个后台线程维护。
//!
//! 做法与 DESIGN 里写的"IGP 表整份快照"不同:BGP 默认的 `igp table` 就是它自己那张表,
//! 可能是一份全表,整份复制既慢又占内存。这里反过来——把"有人关心的下一跳地址"告诉各分片,
//! 分片只在覆盖这些地址的前缀变化时报告。后台线程手里只有几十到几百个前缀。

use crate::flow;
use crate::mailbox::{Mailbox, Taken, Waker};
use crate::nets::covering;
use crate::rib::Inner;
use crate::roa::RoaBuild;
use crate::shard::Urgent;
use crate::sync::{lock, Condvar, Mutex};
use crate::wave::{Tagged, Waves};
use rbird_core::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering::*};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// 一个下一跳地址当前的解析结果。
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct HostState {
    pub version: u32,
    pub dest: Dest,
    pub igp_metric: u32,
}

impl HostState {
    /// 解析不到:不可达,开销 0(`rt_update_hostentry()`)。
    fn unreachable(version: u32) -> Self {
        Self {
            version,
            dest: Dest::Unreachable,
            igp_metric: 0,
        }
    }
}

/// 被跟踪的下一跳。谁用着谁持有一个 `Arc`;没人用了,后台线程就停止跟踪。
#[derive(Debug)]
pub(crate) struct Host {
    pub id: u32,
    pub key: Arc<Recursive>,
    /// 第一次解析完之前为 `None`。
    cur: Mutex<Option<Arc<HostState>>>,
    /// `cur` 的版本,没有结果时为 `u32::MAX`。每条路由都要问一次变了没有,不值得上锁。
    version: AtomicU32,
    ready: Condvar,
}

impl Host {
    #[cfg(test)]
    pub fn set_for_test(&self, version: u32) -> Arc<HostState> {
        self.set_metric(version, version)
    }
    #[cfg(test)]
    pub fn set_metric(&self, version: u32, igp_metric: u32) -> Arc<HostState> {
        let s = Arc::new(HostState {
            version,
            dest: Dest::Blackhole,
            igp_metric,
        });
        self.put(&mut lock(&self.cur), s.clone());
        s
    }
    fn put(&self, cur: &mut Option<Arc<HostState>>, s: Arc<HostState>) {
        self.version.store(s.version, Release);
        *cur = Some(s);
    }
    /// flowspec 校验的结果。和原来一样就什么也不做。
    pub fn settle(&self, version: u32, dest: Dest) -> Option<Arc<HostState>> {
        let mut g = lock(&self.cur);
        if g.as_ref().is_some_and(|o| o.dest == dest) {
            return None;
        }
        let s = Arc::new(HostState {
            version,
            dest,
            igp_metric: 0,
        });
        self.put(&mut g, s.clone());
        Some(s)
    }
    /// 有过结果没有。
    pub fn known(&self) -> bool {
        self.version.load(Acquire) != u32::MAX
    }
    /// `s` 还是不是当前结果。
    pub fn is(&self, s: &HostState) -> bool {
        self.version.load(Acquire) == s.version
    }
    /// 当前结果。第一次解析要等一圈各分片的答复;`max` 内没等到就先当不可达,
    /// 之后结果出来会照常通知。
    pub fn state(&self, max: Duration) -> Arc<HostState> {
        let mut g = lock(&self.cur);
        // 几乎总是已有结果:每条路由都要问一次,没结果才去取时间
        let mut end = None;
        loop {
            if let Some(s) = &*g {
                return s.clone();
            }
            let end = *end.get_or_insert_with(|| Instant::now() + max);
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Arc::new(HostState::unreachable(0));
            }
            g = wait(&self.ready, g, left);
        }
    }
}

#[cfg(not(loom))]
fn wait<'a, T>(
    c: &Condvar,
    g: crate::sync::MutexGuard<'a, T>,
    d: Duration,
) -> crate::sync::MutexGuard<'a, T> {
    match c.wait_timeout(g, d) {
        Ok((g, _)) => g,
        Err(e) => e.into_inner().0,
    }
}
#[cfg(loom)]
fn wait<'a, T>(
    c: &Condvar,
    g: crate::sync::MutexGuard<'a, T>,
    _d: Duration,
) -> crate::sync::MutexGuard<'a, T> {
    c.wait(g).unwrap()
}

/// 覆盖某个下一跳的前缀的最优路由里,解析要用到的部分。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Cover {
    pub dest: Dest,
    pub igp_metric: u32,
    /// 这个前缀的路由本身就是递归的:不能再拿来解析别的(BIRD 同样拒绝)。
    pub recursive: bool,
}

pub(crate) enum AuxMsg {
    Register(Arc<Host>),
    /// 某个分片对"谁覆盖 `ip`"的答复。
    Covers {
        table: TableId,
        ip: IpAddr,
        shard: usize,
        covers: Vec<(Net, Cover)>,
    },
    /// 覆盖着被跟踪地址的前缀变了。
    Changed {
        table: TableId,
        net: Net,
        cover: Option<Cover>,
    },
    Ifaces,
    /// 新建了一张表,编号可能是用过的。
    NewTable(TableId),
    /// 某张 ROA 表有新事件可取。
    Roa,
    Barrier(std::sync::mpsc::Sender<()>),
    /// 栅栏的最后一步:各 ROA 表已经排着的变化都进了快照、也通知过了,就放掉它。
    RoaMark(std::sync::mpsc::Sender<()>),
}

#[derive(Default)]
struct HostMap {
    by_key: HashMap<Arc<Recursive>, Arc<Host>>,
    /// 用完的编号收回来再用:分片按编号直接寻址。
    free: Vec<u32>,
    next: u32,
}

/// 下一跳登记表。只在第一次见到某个下一跳、以及清理时上锁。
#[derive(Default)]
pub(crate) struct Hosts {
    map: Mutex<HostMap>,
}

impl Hosts {
    /// 按地址登记,不看路由自带的标签:标签往往每条路由都不同,解析结果却只取决于地址。各登记
    /// 各的话,十万条带标签的路由就要跟踪十万个下一跳。标签由 [`RouteAttrs::resolved`] 接上。
    pub fn get(
        &self,
        key: &Arc<Recursive>,
        aux: &Mailbox<Tagged<AuxMsg>, ()>,
        waves: Waves,
    ) -> Arc<Host> {
        let key = &bare(key);
        let mut g = lock(&self.map);
        if let Some(h) = g.by_key.get(key) {
            return h.clone();
        }
        let id = g.free.pop().unwrap_or_else(|| {
            g.next += 1;
            g.next - 1
        });
        let h = Arc::new(Host {
            id,
            key: key.clone(),
            cur: Mutex::new(None),
            version: AtomicU32::new(u32::MAX),
            ready: Condvar::new(),
        });
        g.by_key.insert(key.clone(), h.clone());
        aux.push_urgent(Tagged {
            m: AuxMsg::Register(h.clone()),
            waves,
        });
        h
    }
    pub fn len(&self) -> usize {
        lock(&self.map).by_key.len()
    }
}

/// 去掉路由自带的标签,只留解析要用的。
pub(crate) fn bare(key: &Arc<Recursive>) -> Arc<Recursive> {
    match key.labels.is_empty() {
        true => key.clone(),
        false => Arc::new(Recursive {
            labels: Default::default(),
            ..(**key).clone()
        }),
    }
}

struct Watched {
    /// 还差几个分片没答复。
    missing: usize,
    hosts: Vec<Arc<Host>>,
    /// 在等答复的那些活。
    waves: Waves,
}

#[derive(Default)]
struct IgpTable {
    /// 只含覆盖着被跟踪地址的前缀。
    covers: HashMap<Net, Cover>,
    watched: BTreeMap<IpAddr, Watched>,
}

/// 后台线程的全部状态。
pub(crate) struct Aux {
    rib: Arc<Inner>,
    tables: HashMap<TableId, IgpTable>,
    roa: Vec<RoaBuild>,
    /// 拿来校验 flowspec 的表。
    flow: Vec<flow::Table>,
    /// 上次清理之后剩多少个下一跳;翻倍了再清理。
    last_hosts: usize,
    last_sweep: Instant,
    /// 解析结果的版本号,全局递增:编号重复使用时也不会撞上旧版本。
    version: u32,
}

impl Aux {
    pub fn new(rib: Arc<Inner>) -> Self {
        Self {
            rib,
            tables: HashMap::new(),
            roa: Vec::new(),
            flow: Vec::new(),
            last_hosts: 0,
            last_sweep: Instant::now(),
            version: 0,
        }
    }

    pub fn run(mut self) {
        let mut buf = Taken::default();
        loop {
            let wait = self
                .roa
                .iter()
                .filter_map(|r| r.deadline())
                .chain(self.flow.iter().filter_map(|t| t.deadline()))
                .min()
                .map(|t| t.saturating_duration_since(Instant::now()))
                .unwrap_or(Duration::from_secs(30));
            buf.urgent.clear();
            if !self.rib.aux.take_timeout(&mut buf, 1, wait) {
                return;
            }
            // 一次 SPF 会改一串路由:稍等一下凑齐,只重算、只广播一次
            if buf
                .urgent
                .iter()
                .any(|m| matches!(m.m, AuxMsg::Changed { .. }))
            {
                std::thread::sleep(Duration::from_micros(500));
                self.rib.aux.take(&mut buf, 1, false);
            }
            self.step(&mut buf.urgent);
        }
    }

    pub fn step(&mut self, msgs: &mut Vec<Tagged<AuxMsg>>) {
        // 要重算的表,和引起重算的那些活
        let mut dirty: HashMap<TableId, Waves> = HashMap::new();
        let mut marks = Vec::new();
        let mut roa = false;
        let mut barriers = Vec::new();
        for Tagged { m, waves } in msgs.drain(..) {
            match m {
                AuxMsg::Register(h) => self.register(h, waves),
                AuxMsg::Covers {
                    table,
                    ip,
                    shard,
                    covers,
                } => {
                    let t = self.tables.entry(table).or_default();
                    // 这是该分片里覆盖 `ip` 的全部前缀:没提到的就是没有了。停止跟踪期间的
                    // 撤销不会报来,只加不减会把旧路由永远留下
                    let (host, rib) = (Net::host(ip), &self.rib);
                    t.covers
                        .retain(|n, _| !n.covers(&host) || rib.shard_of(n) != shard);
                    t.covers.extend(covers);
                    if let Some(w) = t.watched.get_mut(&ip) {
                        w.missing = w.missing.saturating_sub(1);
                        w.waves.merge(&waves);
                        if w.missing == 0 {
                            let all = std::mem::take(&mut w.waves);
                            dirty.entry(table).or_default().merge(&all);
                        }
                    }
                }
                AuxMsg::Changed { table, net, cover } => {
                    let t = self.tables.entry(table).or_default();
                    match cover {
                        // 停止跟踪之前发出、之后才到的,不要再放进来
                        Some(c) if t.watched.keys().any(|ip| net.covers(&Net::host(*ip))) => {
                            t.covers.insert(net, c);
                        }
                        _ => {
                            t.covers.remove(&net);
                        }
                    }
                    dirty.entry(table).or_default().merge(&waves);
                }
                AuxMsg::Ifaces => {
                    for t in self.tables.keys() {
                        dirty.entry(*t).or_default().merge(&waves);
                    }
                }
                AuxMsg::NewTable(id) => {
                    if let Some(i) = self.flow.iter().position(|t| t.id() == id) {
                        let t = self.flow.swap_remove(i).renew(&self.rib);
                        self.flow.push(t);
                    }
                }
                AuxMsg::Roa => roa = true,
                AuxMsg::Barrier(s) => barriers.push(s),
                AuxMsg::RoaMark(s) => marks.push(s),
            }
        }
        for (t, w) in dirty {
            self.resolve(t, w);
        }
        if roa || !self.roa.is_empty() || !marks.is_empty() {
            self.poll_roa(marks);
        }
        self.check_flows();
        self.sweep();
        for b in barriers {
            let _ = b.send(());
        }
    }

    /// flowspec 的规则:表有变化就重算,变了的广播。
    fn check_flows(&mut self) {
        let mut changed = Vec::new();
        for t in &mut self.flow {
            t.take(&self.rib);
            t.check(&mut self.version, &mut changed);
        }
        if !changed.is_empty() {
            self.broadcast(changed, Waves::default());
        }
    }

    fn register(&mut self, h: Arc<Host>, waves: Waves) {
        let (table, ip) = (h.key.table, h.key.via);
        if h.key.flow.is_some() {
            if !self.flow.iter().any(|t| t.id() == table) {
                self.flow.push(flow::Table::new(&self.rib, table));
            }
            let t = self.flow.iter_mut().find(|t| t.id() == table);
            return t.into_iter().for_each(|t| t.register(h.clone()));
        }
        let t = self.tables.entry(table).or_default();
        if let Some(w) = t.watched.get_mut(&ip) {
            let done = w.missing == 0;
            w.hosts.push(h);
            if done {
                self.resolve(table, waves);
            } else {
                w.waves.merge(&waves);
            }
            return;
        }
        t.watched.insert(
            ip,
            Watched {
                missing: self.rib.shards.len(),
                hosts: vec![h],
                waves,
            },
        );
        for s in &self.rib.shards {
            s.push_urgent(Urgent::Watch { table, ip });
        }
    }

    /// 重算一张 IGP 表下所有被跟踪的地址,变了的广播给各分片。
    fn resolve(&mut self, table: TableId, waves: Waves) {
        let Some(t) = self.tables.get(&table) else {
            return;
        };
        let ifs = self.rib.ifaces();
        let mut changed = Vec::new();
        for (ip, w) in t.watched.iter().filter(|(_, w)| w.missing == 0) {
            let best = covering(*ip).find_map(|n| t.covers.get(&n).map(|c| (n, c)));
            for h in &w.hosts {
                let mut g = lock(&h.cur);
                let ver = self.version.wrapping_add(1).max(1);
                let new = resolve_one(&h.key, best, &ifs, ver, |m| self.rib.hooks.warn(m));
                match &*g {
                    Some(o) if o.dest == new.dest && o.igp_metric == new.igp_metric => continue,
                    _ => {}
                }
                self.version = ver;
                let new = Arc::new(new);
                h.put(&mut g, new.clone());
                drop(g);
                changed.push((h.clone(), new));
            }
        }
        if !changed.is_empty() {
            self.broadcast(changed, waves);
        }
    }

    fn broadcast(&self, changed: Vec<(Arc<Host>, Arc<HostState>)>, waves: Waves) {
        let list: Arc<[(u32, Arc<HostState>)]> =
            changed.iter().map(|(h, s)| (h.id, s.clone())).collect();
        for s in &self.rib.shards {
            s.push_urgent(Tagged {
                m: Urgent::Hosts(list.clone()),
                waves: waves.clone(),
            });
        }
        // 先告诉各分片,再放行等着的导入方
        for (h, _) in changed {
            h.ready.notify_all();
        }
    }

    /// 停止跟踪没人用的下一跳。对端可以不断换新的下一跳,不清理会一直涨。
    fn sweep(&mut self) {
        let n = self.rib.hosts.len();
        if n < self.last_hosts * 2 + 256 && self.last_sweep.elapsed() < Duration::from_secs(60) {
            return;
        }
        self.last_sweep = Instant::now();
        let mut dead: HashSet<u32> = HashSet::new();
        {
            // 新的引用只能在这把锁下从登记表里取得,所以锁着时看到只剩两份
            // (登记表一份、这里一份)就真的没人用了
            let mut g = lock(&self.rib.hosts.map);
            g.by_key.retain(|_, h| {
                let idle = Arc::strong_count(h) <= 2 && lock(&h.cur).is_some();
                if idle {
                    dead.insert(h.id);
                }
                !idle
            });
        }
        self.last_hosts = n - dead.len();
        if dead.is_empty() {
            return;
        }
        let rib = &self.rib;
        self.flow.retain_mut(|t| {
            let empty = t.forget(|id| dead.contains(&id));
            if empty {
                t.stop(rib);
            }
            !empty
        });
        for (&table, t) in &mut self.tables {
            let mut gone = Vec::new();
            t.watched.retain(|ip, w| {
                w.hosts.retain(|h| !dead.contains(&h.id));
                let keep = !w.hosts.is_empty() || w.missing > 0;
                if !keep {
                    gone.push(*ip);
                }
                keep
            });
            if gone.is_empty() {
                continue;
            }
            let watched = &t.watched;
            t.covers
                .retain(|n, _| watched.keys().any(|ip| n.covers(&Net::host(*ip))));
            for s in &self.rib.shards {
                s.push_urgent(Urgent::Unwatch {
                    table,
                    ips: gone.clone(),
                });
            }
        }
        self.recycle(dead);
    }

    fn recycle(&self, dead: HashSet<u32>) {
        lock(&self.rib.hosts.map).free.extend(dead);
    }

    fn poll_roa(&mut self, marks: Vec<std::sync::mpsc::Sender<()>>) {
        {
            let mut g = lock(&self.rib.roa_new);
            self.roa.append(&mut g);
        }
        for r in &mut self.roa {
            marks.iter().for_each(|m| r.mark(m.clone()));
            r.poll(&*self.rib.hooks);
        }
        self.roa.retain(|r| !r.closed());
    }
}

/// `rt_update_hostentry()` 加 `rta_apply_hostentry()`。
fn resolve_one(
    key: &Recursive,
    best: Option<(Net, &Cover)>,
    ifs: &IfaceTable,
    version: u32,
    warn: impl Fn(&str),
) -> HostState {
    let bad = || HostState::unreachable(version);
    let Some((net, c)) = best else {
        return bad();
    };
    if c.recursive {
        warn(&format!(
            "Next hop address {} resolvable through recursive route for {net}",
            key.via
        ));
        return bad();
    }
    let Dest::Unicast(nhs) = &c.dest else {
        // 黑洞、不可达一类原样继承
        return HostState {
            version,
            dest: c.dest.clone(),
            igp_metric: c.igp_metric,
        };
    };
    let mut out = NextHops::new();
    for nh in nhs {
        let ifc = ifs.get(nh.iface);
        let mut n = NextHop {
            gw: nh.gw,
            iface: nh.iface,
            onlink: nh.gw.is_some() && nh.onlink,
            weight: nh.weight,
            labels: nh.labels.clone(),
        };
        if nh.gw.is_none() {
            if let Some(i) = ifc.filter(|i| i.addrs.iter().any(|a| a.ip == key.via)) {
                warn(&format!(
                    "Next hop address {} is a local address of iface {}",
                    key.via, i.name
                ));
                return bad();
            }
            // 点对点接口不需要网关
            let ptp = ifc.is_some_and(|i| !i.flags.multiaccess || i.flags.loopback);
            if !ptp {
                n.gw = Some(key.ll.unwrap_or(key.via));
            }
        }
        out.push(n);
    }
    HostState {
        version,
        dest: Dest::Unicast(out),
        igp_metric: c.igp_metric,
    }
}

/// 接口快照,整份替换。
#[derive(Default, Clone)]
pub(crate) struct IfaceTable {
    by_index: BTreeMap<IfIndex, Arc<Iface>>,
}

impl IfaceTable {
    pub fn get(&self, i: IfIndex) -> Option<&Arc<Iface>> {
        self.by_index.get(&i)
    }
    pub fn by_name(&self, name: &str) -> Option<&Arc<Iface>> {
        self.by_index.values().find(|i| i.name == name)
    }
    pub fn apply(&mut self, ev: &IfaceEvent) -> bool {
        match ev {
            IfaceEvent::Update(i) => {
                let old = self.by_index.insert(i.index, i.clone());
                old.is_none_or(|o| o != *i)
            }
            IfaceEvent::Gone(i) => self.by_index.remove(i).is_some(),
            IfaceEvent::ScanEnd => false,
        }
    }
    /// 见 [`FilterEnv::neighbor`]。
    pub fn neighbor(&self, ip: IpAddr, iface: Option<IfIndex>, onlink: bool) -> Option<IfIndex> {
        let mut best: Option<(u8, IfIndex)> = None;
        for i in self.by_index.values().filter(|i| i.flags.admin_up) {
            if iface.is_some_and(|x| x != i.index) {
                continue;
            }
            for a in &i.addrs {
                if a.ip == ip {
                    return None; // 本机地址
                }
                let score = if a.peer == Some(ip) {
                    Some(u8::MAX)
                } else {
                    net_of(a.ip, a.plen)
                        .is_some_and(|n| n.covers(&Net::host(ip)))
                        .then_some(a.plen)
                };
                if let Some(s) = score {
                    if best.is_none_or(|b| s > b.0) {
                        best = Some((s, i.index));
                    }
                }
            }
        }
        match (best, iface) {
            (Some(b), _) => Some(b.1),
            (None, Some(i)) if onlink => self.get(i).map(|i| i.index),
            _ => None,
        }
    }
}

fn net_of(ip: IpAddr, l: u8) -> Option<Net> {
    match ip {
        IpAddr::V4(a) => Prefix4::masked(a, l).map(Net::Ip4),
        IpAddr::V6(a) => Prefix6::masked(a, l).map(Net::Ip6),
    }
}

pub(crate) type IfaceCell = RwLock<Arc<IfaceTable>>;

/// 倒数到 0 的计数器:所有分片都做完时返回真。
#[derive(Debug, Default)]
pub(crate) struct Countdown(AtomicUsize);
impl Countdown {
    pub fn new(n: usize) -> Self {
        Self(AtomicUsize::new(n))
    }
    pub fn done(&self) -> bool {
        self.0.fetch_sub(1, AcqRel) == 1
    }
}

pub(crate) fn aux_waker(aux: Arc<Mailbox<Tagged<AuxMsg>, ()>>) -> Waker {
    Arc::new(move || {
        aux.push_urgent(AuxMsg::Roa);
    })
}
