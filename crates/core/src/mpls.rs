//! MPLS 标签的分配,以及"哪些路由共用一个标签"。
//!
//! - [`Domain`]:一个标签空间,分成几段([`Range`] 按名字)。多个线程可以同时要标签。
//! - [`FecMap`]:一个协议手里的 FEC(转发等价类)。每条要带标签的路由归到一个 FEC,一个 FEC 一个
//!   标签;标签怎么转发([`LabelRoute`])由调用者当作普通路由送进 mpls 表。
//!
//! 没有 `mpls` 通道的协议不建 [`FecMap`],这里的东西一点都不碰。

use crate::attrs::{AttrCode, Recursive, RouteAttrs};
use crate::ids::IfIndex;
use crate::net::Net;
use crate::nexthop::Dest;
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// 标签的上限(不含)。
pub const LABEL_MAX: u32 = 1 << 20;
/// 小于它的是保留标签,不分配。
pub const LABEL_FIRST: u32 = 16;

/// 标签策略,数值与属性 `mpls_policy`、BIRD 的 `MPLS_POLICY_*` 相同。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(u8)]
pub enum LabelPolicy {
    /// 标签写在路由上。
    Static = 1,
    /// 每个前缀一个标签,下一跳变了也不换。
    Prefix = 2,
    /// 下一跳相同的共用一个。
    Aggregate = 3,
    /// 整个 VRF 一个,收到后再查一次 VRF 的表。
    Vrf = 4,
}

impl LabelPolicy {
    pub fn from_u32(v: u32) -> Option<Self> {
        Some(match v {
            1 => Self::Static,
            2 => Self::Prefix,
            3 => Self::Aggregate,
            4 => Self::Vrf,
            _ => return None,
        })
    }
}

// ---- 标签空间 ----

/// 一段标签的配置,`[start, start + length)`。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RangeSpec {
    pub name: Arc<str>,
    pub start: u32,
    pub length: u32,
}

/// 域里的一段。重配置时原来那段放不下已分配的标签就换新的一段,旧的等标签还完才消失。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct RangeId(u32);

#[derive(Debug)]
struct Range {
    id: RangeId,
    name: Arc<str>,
    lo: u32,
    hi: u32,
    /// 已分配的个数。
    count: u32,
    /// 有几个协议正拿着这一段。
    holders: u32,
    /// 配置里已经没有它了。
    removed: bool,
}

#[derive(Debug, Default)]
struct Space {
    /// 一位一个标签,只长到用过的最大处。
    used: Vec<u64>,
    /// 按配置里的次序。
    ranges: Vec<Range>,
    next: u32,
}

/// `show mpls ranges` 的一行。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RangeInfo {
    pub name: Arc<str>,
    pub start: u32,
    pub end: u32,
    pub labels: u32,
    /// 用着的最大标签,没有是 0。
    pub last: u32,
}

/// 一个标签空间。
#[derive(Debug)]
pub struct Domain {
    pub name: Arc<str>,
    space: Mutex<Space>,
}

impl Space {
    fn test(&self, n: u32) -> bool {
        self.used
            .get(n as usize / 64)
            .is_some_and(|w| w >> (n % 64) & 1 == 1)
    }
    fn put(&mut self, n: u32, on: bool) {
        let at = n as usize / 64;
        if at >= self.used.len() {
            if !on {
                return;
            }
            self.used.resize(at + 1, 0);
        }
        if let Some(w) = self.used.get_mut(at) {
            *w = *w & !(1 << (n % 64)) | u64::from(on) << (n % 64);
        }
    }
    fn first_free(&self, lo: u32, hi: u32) -> Option<u32> {
        let mut n = lo;
        while n < hi {
            match self.used.get(n as usize / 64) {
                None => return Some(n),
                Some(w) => {
                    let free = !w >> (n % 64);
                    if free != 0 {
                        let n = n + free.trailing_zeros();
                        return (n < hi).then_some(n);
                    }
                    n = (n / 64 + 1) * 64;
                }
            }
        }
        None
    }
    fn last(&self, lo: u32, hi: u32) -> u32 {
        let top = hi.min(self.used.len() as u32 * 64);
        (lo..top).rev().find(|n| self.test(*n)).unwrap_or(0)
    }
    fn range(&mut self, id: RangeId) -> Option<&mut Range> {
        self.ranges.iter_mut().find(|r| r.id == id)
    }
    fn add(&mut self, s: &RangeSpec) -> Range {
        self.next += 1;
        Range {
            id: RangeId(self.next),
            name: s.name.clone(),
            lo: s.start,
            hi: s.start + s.length,
            count: 0,
            holders: 0,
            removed: false,
        }
    }
    fn tidy(&mut self) {
        self.ranges
            .retain(|r| !r.removed || r.count > 0 || r.holders > 0);
    }
}

impl Domain {
    pub fn new(name: Arc<str>, ranges: &[RangeSpec]) -> Self {
        let d = Self {
            name,
            space: Mutex::default(),
        };
        d.reconfigure(ranges);
        d
    }

    fn lock(&self) -> MutexGuard<'_, Space> {
        self.space.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// 换配置。同名的段能装下已经分配的标签就接着用,否则另起一段。
    pub fn reconfigure(&self, ranges: &[RangeSpec]) {
        let mut s = self.lock();
        let mut old = std::mem::take(&mut s.ranges);
        for new in ranges {
            let end = new.start + new.length;
            let keep = old.iter().position(|r| {
                !r.removed && r.name == new.name && new.start <= r.lo && end > s.last(r.lo, r.hi)
            });
            let r = match keep {
                Some(i) => {
                    let mut r = old.remove(i);
                    (r.lo, r.hi) = (new.start, end);
                    r
                }
                None => s.add(new),
            };
            s.ranges.push(r);
        }
        for mut r in old {
            r.removed = true;
            s.ranges.push(r);
        }
        s.tidy();
    }

    /// 配置里现有的段,按次序;前两个是 `static` 和 `dynamic`。
    pub fn range_id(&self, index: usize) -> Option<RangeId> {
        let s = self.lock();
        let live = s.ranges.iter().filter(|r| !r.removed);
        live.map(|r| r.id).nth(index)
    }

    pub fn info(&self) -> Vec<RangeInfo> {
        let s = self.lock();
        let live = s.ranges.iter().filter(|r| !r.removed);
        live.map(|r| RangeInfo {
            name: r.name.clone(),
            start: r.lo,
            end: r.hi,
            labels: r.count,
            last: s.last(r.lo, r.hi),
        })
        .collect()
    }

    fn name_of(&self, id: RangeId) -> Arc<str> {
        let mut s = self.lock();
        s.range(id).map_or_else(|| "?".into(), |r| r.name.clone())
    }

    fn hold(&self, id: RangeId) {
        if let Some(r) = self.lock().range(id) {
            r.holders += 1;
        }
    }
    fn release(&self, id: RangeId) {
        let mut s = self.lock();
        if let Some(r) = s.range(id) {
            r.holders = r.holders.saturating_sub(1);
        }
        s.tidy();
    }

    /// 要一个标签;`want` 指定要哪一个。没有了、不在这一段里、已经被占都返回 `None`。
    fn alloc(&self, id: RangeId, want: Option<u32>) -> Option<u32> {
        let mut s = self.lock();
        let (lo, hi) = s.range(id).map(|r| (r.lo, r.hi))?;
        let lo = lo.max(1);
        let n = match want {
            Some(n) => n,
            None => s.first_free(lo, hi)?,
        };
        if !(lo..hi).contains(&n) || s.test(n) {
            return None;
        }
        s.put(n, true);
        s.range(id)?.count += 1;
        Some(n)
    }
    /// 现在去要会不会有。
    fn has(&self, id: RangeId, want: Option<u32>) -> bool {
        let mut s = self.lock();
        let Some((lo, hi)) = s.range(id).map(|r| (r.lo.max(1), r.hi)) else {
            return false;
        };
        match want {
            Some(n) => (lo..hi).contains(&n) && !s.test(n),
            None => s.first_free(lo, hi).is_some(),
        }
    }
    fn free(&self, id: RangeId, n: u32) {
        let mut s = self.lock();
        s.put(n, false);
        if let Some(r) = s.range(id) {
            r.count = r.count.saturating_sub(1);
        }
        s.tidy();
    }
    /// 标签不变,改记到另一段名下。放不下返回假。
    fn shift(&self, from: RangeId, to: RangeId, n: u32) -> bool {
        let mut s = self.lock();
        match s.range(to) {
            Some(r) if (r.lo..r.hi).contains(&n) => r.count += 1,
            _ => return false,
        }
        if let Some(r) = s.range(from) {
            r.count = r.count.saturating_sub(1);
        }
        s.tidy();
        true
    }
}

/// `show mpls ranges` 里一个域的几行;`only` 只要这一段(按次序)。
pub fn show(d: &Domain, only: Option<usize>) -> Vec<String> {
    let mut v = vec![
        format!("MPLS domain {}:", d.name),
        format!(
            "{:<11} {:>7} {:>7} {:>7} {:>7} {:>7}",
            "Range", "Start", "Length", "End", "Labels", "Last"
        ),
    ];
    for (i, r) in d.info().into_iter().enumerate() {
        if only.is_none_or(|x| x == i) {
            let mut s = String::new();
            let _ = write!(
                s,
                "{:<11} {:>7} {:>7} {:>7} {:>7} {:>7}",
                r.name,
                r.start,
                r.end - r.start,
                r.end,
                r.labels,
                r.last
            );
            v.push(s);
        }
    }
    v
}

// ---- FEC ----

/// 带着这个标签来的报文往哪里送。
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Target {
    pub dest: Dest,
    /// 递归下一跳:要在 mpls 表的通道里重新解析,`dest` 不算数。
    pub recursive: Option<Arc<Recursive>>,
}

impl Target {
    fn of(a: &RouteAttrs) -> Self {
        match &a.recursive {
            Some(r) => Self {
                dest: Dest::None,
                recursive: Some(r.clone()),
            },
            None => Self {
                dest: a.dest.clone(),
                recursive: None,
            },
        }
    }
}

/// 要送进 mpls 表的一条;`None` 是撤销。次序有意义。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LabelRoute {
    pub label: u32,
    pub to: Option<Target>,
}

/// 给路由定下来的标签。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Assigned {
    pub label: u32,
    pub policy: LabelPolicy,
    /// VRF 策略:路由的下一跳要换成这个接口。
    pub vrf: Option<IfIndex>,
}

impl Assigned {
    /// 写进路由。
    pub fn apply(&self, a: &mut RouteAttrs) {
        a.hold_label(self.label);
        if let Some(i) = self.vrf {
            (a.dest, a.recursive) = (Dest::device(i), None);
        }
    }
}

/// 通道怎么要标签、还标签,由守护进程实现;没有 `mpls` 通道的协议没有它。
///
/// 数目要对得上:[`assign`](Self::assign) 每给出一次,就要有一次对应的
/// [`give_back`](Self::give_back),不管路由进没进表。
pub trait Labels: Send + Sync {
    /// 过滤之后、送往分片之前,在导入的一侧调。`Err`:这条路由当作撤销,原因已经记了日志;
    /// `again` 是上次没分到、现在再试的,不再记。
    fn assign(
        &self,
        net: &Net,
        path: PathId,
        a: &RouteAttrs,
        again: bool,
    ) -> Result<Option<Assigned>, LabelError>;
    /// 带标签的路由没了,在分片线程上调,攒一批调一次:标签,还几次。不会等。
    fn give_back(&self, labels: &[(u32, u64)]);
    /// 标签路由走的是另一条队列,分片忙时在那里攒着。返回真:还有没送出去的,先别再读对端的数据;
    /// 送空后叫一次 `wake`,没给的自己过一会儿再问。
    fn behind(&self, _wake: Option<&Arc<dyn Fn() + Send + Sync>>) -> bool {
        false
    }
}

/// 定不下来:这条路由不能要(当作撤销),原因要写进日志。
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum LabelError {
    /// 指定的标签不能用。
    Static(u32),
    /// 这一段用完了。
    Full(Arc<str>),
    /// 过滤器写了不认识的策略。
    Policy(u32),
}

impl LabelError {
    /// 与 BIRD 相同的日志文字。
    pub fn text(&self, net: &Net, proto: &str) -> String {
        match self {
            Self::Static(n) => format!("Static label {n} failed for {net} from {proto}"),
            Self::Full(r) => {
                format!("Label allocation in range {r} failed for {net} from {proto}")
            }
            Self::Policy(p) => format!("Route {net} has invalid MPLS policy {p}"),
        }
    }
}

/// 同一个前缀的几条路由用它分开(`RouteSrc::private`)。
pub type PathId = u32;

#[derive(PartialEq, Eq, Hash, Clone, Debug)]
enum Key {
    /// 写死的标签。
    Label,
    Net(Net, PathId),
    Target(Target, u32),
    Vrf,
}

#[derive(Debug)]
struct Fec {
    /// `None`:换了配置,标签不在新的段里了。用它的路由重新来过之前先留着。
    key: Option<Key>,
    range: RangeId,
    /// 定了多少次、还没还的:每次定标签加一,分片还回来减去。
    ///
    /// 不是路由数。分片等这个标签一条都不用了才一起还,一直有路由用着的(整个 VRF 共用、按下一跳共用的)
    /// 只加不减,对端反复更新几十亿次就过了 32 位:绕回去以后,一个分片还的就会把别的分片还在用的放掉。
    users: u64,
    announced: bool,
}

/// 分片还回来的标签:带标签的路由从表里没了(撤销、被新的替换、过期清掉、内存危急丢弃、
/// 送到时发现没变化),每条还一次。
///
/// 导入的一侧看不到后几种,所以只由分片来还;也因此不必另记"每条路由用哪个标签"。
/// 攒着由协议线程取走,最多占标签个数那么多。
pub struct Returns {
    pending: Mutex<HashMap<u32, u64>>,
    wake: Box<dyn Fn() + Send + Sync>,
}

impl std::fmt::Debug for Returns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Returns").finish_non_exhaustive()
    }
}

impl Returns {
    /// `wake`:从空变成不空时叫醒协议线程。会在分片线程上调用,不能等。
    pub fn new(wake: Box<dyn Fn() + Send + Sync>) -> Self {
        Self {
            pending: Mutex::default(),
            wake,
        }
    }
    /// 还一批:标签,还几次。
    pub fn give(&self, labels: impl IntoIterator<Item = (u32, u64)>) {
        let mut p = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        let was = p.is_empty();
        for (l, n) in labels {
            *p.entry(l).or_default() += n;
        }
        let wake = was && !p.is_empty();
        drop(p);
        if wake {
            (self.wake)();
        }
    }
    fn take(&self) -> HashMap<u32, u64> {
        std::mem::take(&mut self.pending.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// 一个协议的 FEC。活得和通道一样长,不随会话重建:平滑重启时表里留着的路由还占着标签。
#[derive(Debug)]
pub struct FecMap {
    domain: Arc<Domain>,
    dynamic: RangeId,
    fixed: Option<RangeId>,
    vrf: Option<IfIndex>,
    fecs: HashMap<u32, Fec>,
    /// 写死的标签不在这里,直接按标签找。
    index: HashMap<Key, u32>,
    /// 有路由没分到标签(当作撤销了):动态段用完了,或者写死的这些正被别人占着。
    missed: (bool, BTreeSet<u32>),
}

impl FecMap {
    /// `range`:通道配置的那一段。`vrf`:L3VPN 协议的 VRF 接口。
    pub fn new(domain: Arc<Domain>, range: RangeId, vrf: Option<IfIndex>) -> Self {
        domain.hold(range);
        Self {
            domain,
            dynamic: range,
            fixed: None,
            vrf,
            fecs: HashMap::new(),
            index: HashMap::new(),
            missed: Default::default(),
        }
    }

    pub fn domain(&self) -> &Arc<Domain> {
        &self.domain
    }

    /// 域或通道的配置变了。返回真时要让协议把路由重新送一遍,放不进新段的才会换标签。
    pub fn reconfigure(&mut self, range: RangeId) -> bool {
        let fixed = self.fixed.and_then(|_| self.domain.range_id(0));
        if range == self.dynamic && fixed == self.fixed {
            return false;
        }
        self.domain.hold(range);
        fixed.into_iter().for_each(|r| self.domain.hold(r));
        for (label, f) in &mut self.fecs {
            let Some(k) = &f.key else { continue };
            let to = match k {
                Key::Label => fixed.unwrap_or(range),
                _ => range,
            };
            if to == f.range {
                continue;
            }
            if self.domain.shift(f.range, to, *label) {
                f.range = to;
            } else if let Some(k) = f.key.take() {
                self.index.remove(&k);
            }
        }
        self.domain.release(self.dynamic);
        self.fixed.into_iter().for_each(|r| self.domain.release(r));
        (self.dynamic, self.fixed) = (range, fixed);
        true
    }

    /// 一条路由过滤之后、送进表之前:按它的 `mpls_policy` 定标签。`Ok(None)` 是不带标签;
    /// 出错时这条路由不能要,当作撤销。
    ///
    /// 每次 `Ok(Some(_))` 占用一次,由分片经 [`Returns`] 还;没送进表的由调用者还。
    pub fn assign(
        &mut self,
        net: &Net,
        path: PathId,
        a: &RouteAttrs,
        out: &mut Vec<LabelRoute>,
    ) -> Result<Option<Assigned>, LabelError> {
        let got = match self.find(net, path, a) {
            Err(e) => {
                match e {
                    LabelError::Full(_) => self.missed.0 = true,
                    LabelError::Static(n) => _ = self.missed.1.insert(n),
                    LabelError::Policy(_) => {}
                }
                return Err(e);
            }
            Ok(x) => x,
        };
        let Some((x, f)) = got.and_then(|x| Some((x, self.fecs.get_mut(&x.label)?))) else {
            return Ok(None);
        };
        f.users += 1;
        // 前缀和写死的标签,下一跳可能变了,每次都送
        let same = matches!(x.policy, LabelPolicy::Aggregate | LabelPolicy::Vrf);
        if !(f.announced && same) {
            f.announced = true;
            let to = match x.vrf {
                Some(i) => Target {
                    dest: Dest::device(i),
                    recursive: None,
                },
                None => Target::of(a),
            };
            out.push(LabelRoute {
                label: x.label,
                to: Some(to),
            });
        }
        Ok(Some(x))
    }

    /// 收下分片还回来的;没人用了的标签撤掉路由,号码可以再分配。
    ///
    /// `out` 要排在之后 [`assign`](Self::assign) 产生的前面送,号码被再次用上时才不会撤错。
    pub fn collect(&mut self, r: &Returns, out: &mut Vec<LabelRoute>) {
        for (label, n) in r.take() {
            self.unuse(label, n, out);
        }
    }

    /// 有路由没分到标签,而现在又有了:叫各导入端把留着的那几条再送一次。返回真之后从头记。
    ///
    /// 标签由分片还回来,比官方当场就还的晚一点:段快用完时,同一次重配置里一处放、一处要,后一处会先扑空。
    pub fn retry(&mut self) -> bool {
        let fixed = self.fixed.or_else(|| self.domain.range_id(0));
        let (full, labels) = &self.missed;
        let one = |l: &u32| fixed.is_some_and(|r| self.domain.has(r, Some(*l)));
        let yes = *full && self.domain.has(self.dynamic, None) || labels.iter().any(one);
        if yes {
            self.missed = Default::default();
        }
        yes
    }

    fn find(
        &mut self,
        net: &Net,
        path: PathId,
        a: &RouteAttrs,
    ) -> Result<Option<Assigned>, LabelError> {
        let p = a.get_u32(AttrCode::MPLS_POLICY).unwrap_or(0);
        if p == 0 {
            return Ok(None);
        }
        let policy = LabelPolicy::from_u32(p).ok_or(LabelError::Policy(p))?;
        let key = match policy {
            LabelPolicy::Static => {
                let label = a.label().unwrap_or(0);
                if label < LABEL_FIRST {
                    return Ok(None);
                }
                self.fixed_label(label).ok_or(LabelError::Static(label))?;
                return Ok(Some(Assigned {
                    label,
                    policy,
                    vrf: None,
                }));
            }
            LabelPolicy::Prefix => Key::Net(*net, path),
            LabelPolicy::Aggregate => {
                let class = a.get_u32(AttrCode::MPLS_CLASS).unwrap_or(0);
                Key::Target(Target::of(a), class)
            }
            LabelPolicy::Vrf if self.vrf.is_none() => return Ok(None),
            LabelPolicy::Vrf => Key::Vrf,
        };
        let label = match self.index.get(&key) {
            Some(l) => *l,
            None => {
                let full = || LabelError::Full(self.domain.name_of(self.dynamic));
                let l = self.domain.alloc(self.dynamic, None).ok_or_else(full)?;
                self.index.insert(key.clone(), l);
                self.fecs.insert(l, Fec::new(key, self.dynamic));
                l
            }
        };
        Ok(Some(Assigned {
            label,
            policy,
            vrf: self.vrf.filter(|_| policy == LabelPolicy::Vrf),
        }))
    }

    fn fixed_label(&mut self, label: u32) -> Option<()> {
        if let Some(f) = self.fecs.get(&label) {
            return (f.key == Some(Key::Label)).then_some(());
        }
        let r = match self.fixed {
            Some(r) => r,
            None => {
                let r = self.domain.range_id(0)?;
                self.domain.hold(r);
                self.fixed = Some(r);
                r
            }
        };
        self.domain.alloc(r, Some(label))?;
        self.fecs.insert(label, Fec::new(Key::Label, r));
        Some(())
    }

    fn unuse(&mut self, label: u32, n: u64, out: &mut Vec<LabelRoute>) {
        let Some(f) = self.fecs.get_mut(&label) else {
            return;
        };
        f.users = f.users.saturating_sub(n);
        if f.users > 0 {
            return;
        }
        if let Some(f) = self.fecs.remove(&label) {
            if f.announced {
                out.push(LabelRoute { label, to: None });
            }
            if let Some(k) = f.key {
                self.index.remove(&k);
            }
            self.domain.free(f.range, label);
        }
    }
}

impl Fec {
    fn new(key: Key, range: RangeId) -> Self {
        Self {
            key: Some(key),
            range,
            users: 0,
            announced: false,
        }
    }
}

impl Drop for FecMap {
    fn drop(&mut self) {
        for (l, f) in self.fecs.drain() {
            self.domain.free(f.range, l);
        }
        self.domain.release(self.dynamic);
        self.fixed.into_iter().for_each(|r| self.domain.release(r));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attrs::RtsSource;
    use crate::ext::{AttrFlags, AttrRef};
    use crate::net::Prefix4;

    fn spec(name: &str, start: u32, length: u32) -> RangeSpec {
        RangeSpec {
            name: name.into(),
            start,
            length,
        }
    }
    fn domain() -> Arc<Domain> {
        let r = [spec("static", 16, 984), spec("dynamic", 1000, 9000)];
        Arc::new(Domain::new("m".into(), &r))
    }
    /// 协议加上表:记着每条路由的标签,没了就还。
    struct Table {
        m: FecMap,
        back: Returns,
        routes: HashMap<(Net, PathId), u32>,
    }
    impl Table {
        fn new(d: &Arc<Domain>, vrf: Option<IfIndex>) -> Self {
            Self {
                m: FecMap::new(d.clone(), d.range_id(1).unwrap(), vrf),
                back: Returns::new(Box::new(|| ())),
                routes: HashMap::new(),
            }
        }
        fn update(
            &mut self,
            net: &Net,
            path: PathId,
            a: &RouteAttrs,
            out: &mut Vec<LabelRoute>,
        ) -> Result<Option<Assigned>, LabelError> {
            let got = self.m.assign(net, path, a, out);
            let old = match &got {
                Ok(Some(x)) => self.routes.insert((*net, path), x.label),
                _ => self.routes.remove(&(*net, path)),
            };
            self.back.give(old.map(|l| (l, 1)));
            self.m.collect(&self.back, out);
            got
        }
        fn withdraw(&mut self, net: &Net, path: PathId, out: &mut Vec<LabelRoute>) {
            self.back
                .give(self.routes.remove(&(*net, path)).map(|l| (l, 1)));
            self.m.collect(&self.back, out);
        }
    }
    fn map(d: &Arc<Domain>) -> Table {
        Table::new(d, None)
    }
    fn net(i: u8) -> Net {
        Net::Ip4(Prefix4::new([198, 51, 100, i].into(), 32).unwrap())
    }
    /// 经 `gw` 的路由,带策略和(写死的)标签。
    fn route(gw: u8, policy: u32, label: u32) -> RouteAttrs {
        let d = Dest::via([192, 0, 2, gw].into(), IfIndex(1));
        let mut a = RouteAttrs::new(RtsSource::Static, d, 200);
        let mut set = |c, v| a.ext.set(c, AttrFlags::default(), AttrRef::U32(v));
        set(AttrCode::MPLS_POLICY, policy);
        if label > 0 {
            a.set_label(Some(label));
        }
        a
    }
    fn labels(d: &Domain) -> Vec<(u32, u32)> {
        d.info().iter().map(|r| (r.labels, r.last)).collect()
    }
    /// 改了哪些标签:正数加或改,负数撤。
    fn moves(v: &mut Vec<LabelRoute>) -> Vec<i64> {
        let sign = |r: &LabelRoute| if r.to.is_some() { 1 } else { -1 };
        v.drain(..).map(|r| sign(&r) * i64::from(r.label)).collect()
    }

    #[test]
    fn a_route_that_missed_out_is_retried_once_there_is_a_label() {
        let r = [spec("static", 16, 984), spec("dynamic", 1000, 1)];
        let d = Arc::new(Domain::new("m".into(), &r));
        let (mut a, mut b, mut out) = (map(&d), map(&d), vec![]);
        assert!(!b.m.retry());
        a.update(&net(1), 0, &route(1, 2, 0), &mut out).unwrap();
        a.update(&net(2), 0, &route(1, 1, 50), &mut out).unwrap();
        b.update(&net(1), 0, &route(1, 2, 0), &mut out).unwrap_err();
        assert!(!b.m.retry());
        a.withdraw(&net(1), 0, &mut out);
        assert!(b.m.retry());
        assert!(!b.m.retry(), "只说一次");
        // 写死的:被占着的等得到,不在段里的永远等不到
        b.update(&net(1), 0, &route(1, 1, 50), &mut out)
            .unwrap_err();
        b.update(&net(3), 0, &route(1, 1, 5000), &mut out)
            .unwrap_err();
        assert!(!b.m.retry());
        a.withdraw(&net(2), 0, &mut out);
        assert!(b.m.retry() && !b.m.retry());
        b.update(&net(3), 0, &route(1, 9, 0), &mut out).unwrap_err();
        assert!(!b.m.retry());
    }

    #[test]
    fn labels_come_out_in_order_and_are_reused() {
        let d = Domain::new("m".into(), &[spec("a", 60, 10)]);
        let r = d.range_id(0).unwrap();
        let v: Vec<_> = (0..10).map(|_| d.alloc(r, None).unwrap()).collect();
        assert_eq!(v, (60..70).collect::<Vec<_>>());
        assert_eq!(d.alloc(r, None), None);
        d.free(r, 63);
        assert_eq!((d.alloc(r, Some(64)), d.alloc(r, Some(70))), (None, None));
        assert_eq!(d.alloc(r, None), Some(63));
    }

    #[test]
    fn a_prefix_keeps_its_label_when_the_next_hop_changes() {
        let (d, mut out) = (domain(), vec![]);
        let mut m = map(&d);
        let a = m.update(&net(1), 0, &route(1, 2, 0), &mut out).unwrap();
        assert_eq!(a.unwrap().label, 1000);
        m.update(&net(2), 0, &route(1, 2, 0), &mut out).unwrap();
        let b = m.update(&net(1), 0, &route(9, 2, 0), &mut out).unwrap();
        assert_eq!(a, b);
        // 换下一跳时照样要送,标签路由才会跟着换
        assert_eq!(moves(&mut out), [1000, 1001, 1000]);
        m.withdraw(&net(1), 0, &mut out);
        assert_eq!((moves(&mut out), labels(&d)[1]), (vec![-1000], (1, 1001)));
    }

    /// 还得晚也不会算错:旧的还没还,同一个标签又占上了;叫醒只在从空变不空时。
    #[test]
    fn late_returns_do_not_free_a_label_in_use() {
        use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
        let (d, mut out) = (domain(), vec![]);
        let mut m = FecMap::new(d.clone(), d.range_id(1).unwrap(), None);
        let woken = Arc::new(AtomicU32::new(0));
        let w = woken.clone();
        let back = Returns::new(Box::new(move || {
            w.fetch_add(1, Relaxed);
        }));
        for _ in 0..3 {
            m.assign(&net(1), 0, &route(1, 2, 0), &mut out).unwrap();
        }
        back.give([(1000, 1)]);
        back.give([(1000, 1)]);
        back.give([]);
        assert_eq!(woken.load(Relaxed), 1);
        out.clear();
        m.collect(&back, &mut out);
        assert_eq!((moves(&mut out), labels(&d)[1]), (vec![], (1, 1000)));
        back.give([(1000, 1)]);
        m.collect(&back, &mut out);
        assert_eq!((moves(&mut out), labels(&d)[1]), (vec![-1000], (0, 0)));
        assert_eq!(woken.load(Relaxed), 2);
    }

    /// 一直有路由用着的标签,定的次数只加不减,过了 32 位也不能算错。
    #[test]
    fn a_label_outlives_four_billion_updates() {
        let (d, mut out) = (domain(), vec![]);
        let mut m = FecMap::new(d.clone(), d.range_id(1).unwrap(), None);
        let back = Returns::new(Box::new(|| ()));
        let one = |m: &mut FecMap, out: &mut _| m.assign(&net(1), 0, &route(1, 3, 0), out);
        one(&mut m, &mut out).unwrap();
        m.fecs.get_mut(&1000).unwrap().users = u32::MAX as _;
        one(&mut m, &mut out).unwrap();
        out.clear();
        // 一个分片还了它那一份,别的分片还用着
        back.give([(1000, 1)]);
        m.collect(&back, &mut out);
        assert_eq!((moves(&mut out), labels(&d)[1]), (vec![], (1, 1000)));
        // 攒着没取的也一样
        back.give([(1000, u32::MAX as _)]);
        m.fecs.get_mut(&1000).unwrap().users += 1;
        back.give([(1000, 1)]);
        m.collect(&back, &mut out);
        assert_eq!((moves(&mut out), labels(&d)[1]), (vec![-1000], (0, 0)));
    }

    #[test]
    fn aggregation_shares_a_label_per_next_hop() {
        let (d, mut out) = (domain(), vec![]);
        let mut m = map(&d);
        for (n, gw) in [(1, 1), (2, 1), (3, 2)] {
            m.update(&net(n), 0, &route(gw, 3, 0), &mut out).unwrap();
        }
        assert_eq!(moves(&mut out), [1000, 1001]);
        // 换了下一跳就换标签;原来的还有人用,不撤
        let a = m.update(&net(2), 0, &route(2, 3, 0), &mut out).unwrap();
        assert_eq!((a.unwrap().label, moves(&mut out)), (1001, vec![]));
        m.update(&net(1), 0, &route(2, 3, 0), &mut out).unwrap();
        assert_eq!(moves(&mut out), [-1000]);
    }

    #[test]
    fn fixed_labels_and_their_failures() {
        let (d, mut out) = (domain(), vec![]);
        let (mut m, mut other) = (map(&d), map(&d));
        let up = |m: &mut Table, n, l, out: &mut Vec<_>| m.update(&net(n), 0, &route(1, 1, l), out);
        assert_eq!(up(&mut m, 1, 100, &mut out).unwrap().unwrap().label, 100);
        // 同一个协议里可以共用,别的协议不行
        assert!(up(&mut m, 2, 100, &mut out).is_ok());
        let e = up(&mut other, 3, 100, &mut out).unwrap_err();
        assert_eq!(
            e.text(&net(3), "s1"),
            "Static label 100 failed for 198.51.100.3/32 from s1"
        );
        // 不在静态那一段里
        assert_eq!(up(&mut m, 4, 5000, &mut out), Err(LabelError::Static(5000)));
        // 保留标签:路由照收,不分配
        assert_eq!(up(&mut m, 5, 3, &mut out), Ok(None));
        // 换成不能用的标签:原来的放掉
        moves(&mut out);
        m.withdraw(&net(2), 0, &mut out);
        assert!(up(&mut m, 1, 5000, &mut out).is_err());
        assert_eq!((moves(&mut out), labels(&d)[0]), (vec![-100], (0, 0)));
    }

    #[test]
    fn running_out_and_odd_policies_are_reported() {
        let d = Arc::new(Domain::new(
            "m".into(),
            &[spec("static", 16, 1), spec("dynamic", 1000, 1)],
        ));
        let (mut m, mut out) = (map(&d), vec![]);
        m.update(&net(1), 0, &route(1, 2, 0), &mut out).unwrap();
        let e = m.update(&net(2), 0, &route(1, 2, 0), &mut out);
        assert_eq!(e, Err(LabelError::Full("dynamic".into())));
        let e = m.update(&net(2), 0, &route(1, 9, 0), &mut out);
        assert_eq!(e, Err(LabelError::Policy(9)));
        // 没有 VRF 的协议:策略不起作用
        assert_eq!(m.update(&net(2), 0, &route(1, 4, 0), &mut out), Ok(None));
        assert_eq!(m.update(&net(2), 0, &route(1, 0, 0), &mut out), Ok(None));
    }

    #[test]
    fn one_label_for_a_whole_vrf() {
        let (d, mut out) = (domain(), vec![]);
        let mut m = Table::new(&d, Some(IfIndex(7)));
        for n in 1..4 {
            let a = m.update(&net(n), 0, &route(n, 4, 0), &mut out).unwrap();
            let a = a.unwrap();
            assert_eq!((a.label, a.vrf), (1000, Some(IfIndex(7))));
        }
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].to.as_ref().unwrap().dest, Dest::device(IfIndex(7)));
    }

    /// 换配置:放得下的标签不换,放不下的等路由重新来过才换;旧的段等标签还完才消失。
    #[test]
    fn reconfiguration_keeps_labels_that_still_fit() {
        let (d, mut out) = (domain(), vec![]);
        let mut m = map(&d);
        for n in 1..4 {
            m.update(&net(n), 0, &route(1, 2, 0), &mut out).unwrap();
        }
        // 只是变长:还是那一段
        let r = d.range_id(1).unwrap();
        d.reconfigure(&[spec("static", 16, 984), spec("dynamic", 1000, 20)]);
        assert_eq!(d.range_id(1), Some(r));
        // 起点挪到中间:另起一段,1000 放不下
        d.reconfigure(&[spec("static", 16, 984), spec("dynamic", 1001, 20)]);
        m.m.reconfigure(d.range_id(1).unwrap());
        assert_eq!(labels(&d)[1], (2, 1002));
        moves(&mut out);
        for n in 1..4 {
            m.update(&net(n), 0, &route(1, 2, 0), &mut out).unwrap();
        }
        assert_eq!(moves(&mut out), [1003, -1000, 1001, 1002]);
        assert_eq!(labels(&d)[1], (3, 1003));
        assert_eq!(d.lock().ranges.len(), 2);
        drop(m);
        assert_eq!(labels(&d), [(0, 0), (0, 0)]);
    }

    #[test]
    fn shown_like_bird() {
        let (d, mut out) = (domain(), vec![]);
        let mut m = map(&d);
        m.update(&net(1), 0, &route(1, 1, 100), &mut out).unwrap();
        assert_eq!(
            show(&d, None),
            [
                "MPLS domain m:",
                "Range         Start  Length     End  Labels    Last",
                "static           16     984    1000       1     100",
                "dynamic        1000    9000   10000       0       0",
            ]
        );
        assert_eq!(show(&d, Some(1)).len(), 3);
    }
}
