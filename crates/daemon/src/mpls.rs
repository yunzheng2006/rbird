//! MPLS:标签域,以及每个协议手里的标签(`nest/mpls.c`)。
//!
//! 标签空间和"哪些路由共用一个标签"在 [`rbird_core::mpls`]。这里把它接到通道上:
//! 要标签时顺手把标签路由送进 `mpls` 通道,分片还回来的标签由协议线程收走。

use rbird_conf::{Config, MplsDomain};
use rbird_core::mpls::{Assigned, Domain, FecMap, LabelError, LabelRoute, Labels, PathId};
use rbird_core::mpls::{RangeId, RangeSpec, Returns};
use rbird_core::*;
use rbird_rib::Importer;
use rbird_sys::log;
use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// 配置里的各个标签域,次序与 [`Config::mpls_domains`] 相同。
#[derive(Default)]
pub struct Domains(Vec<Arc<Domain>>);

fn specs(d: &MplsDomain) -> Vec<RangeSpec> {
    let one = |r: &rbird_conf::MplsRange| RangeSpec {
        name: r.name.clone(),
        start: r.start,
        length: r.length,
    };
    d.ranges.iter().map(one).collect()
}

impl Domains {
    /// 换配置:同名的域接着用。去掉的域等用着它的协议停下才真正消失。
    pub fn commit(&mut self, c: &Config) {
        let one = |d: &MplsDomain| match self.0.iter().find(|o| o.name == d.name) {
            Some(o) => {
                o.reconfigure(&specs(d));
                o.clone()
            }
            None => Arc::new(Domain::new(d.name.clone(), &specs(d))),
        };
        self.0 = c.mpls_domains.iter().map(one).collect();
    }

    /// 各域现有的段。
    pub fn ranges(&self) -> Vec<LabelRange> {
        let one = |d: &Arc<Domain>| {
            let domain = d.name.clone();
            d.info().into_iter().map(move |r| LabelRange {
                domain: domain.clone(),
                name: r.name,
                start: r.start,
                end: r.end,
            })
        };
        self.0.iter().flat_map(one).collect()
    }

    /// 通道配置指的域和标签段。
    pub fn find(&self, c: &rbird_conf::MplsChannelConfig) -> Option<(Arc<Domain>, RangeId)> {
        let d = self.0.get(c.domain)?;
        Some((d.clone(), d.range_id(c.range)?))
    }

    /// `show mpls ranges`:各行;`only` 是域的下标和段的下标。
    pub fn show(&self, only: Option<(usize, Option<usize>)>) -> Vec<String> {
        let mut out = Vec::new();
        for (i, d) in self.0.iter().enumerate() {
            if only.is_some_and(|o| o.0 != i) {
                continue;
            }
            if !out.is_empty() {
                out.push(String::new());
            }
            out.extend(mpls::show(d, only.and_then(|o| o.1)));
        }
        out
    }
}

/// 配置里的一段标签,`[start, end)`。
#[derive(Clone, PartialEq, Debug)]
pub struct LabelRange {
    pub domain: Arc<str>,
    pub name: Arc<str>,
    pub start: u32,
    pub end: u32,
}

/// 别的程序直接写进内核的标签路由。落在我们的标签段里的,迟早会分到同一个号码,那时我们那条写不进去,
/// 所以事先提醒。只提醒,不避开也不去动它们。
#[derive(Default)]
pub struct Strangers {
    ranges: Vec<LabelRange>,
    /// 正在扫的这一轮:标签,谁写的(`rtm_protocol`)。
    seen: Vec<(u32, u8)>,
    /// 上一轮扫全的,从小到大。
    last: Vec<(u32, u8)>,
    /// 这份配置下提醒过的标签。
    told: HashSet<u32>,
}

impl Strangers {
    pub fn see(&mut self, label: u32, by: u8) {
        self.seen.push((label, by));
    }

    /// 写标签路由的内核协议停了:以后不扫,旧的不能再当真。
    pub fn forget(&mut self) {
        self.seen.clear();
        self.last.clear();
        self.told.clear();
    }

    /// 一轮扫完,返回要记的提醒;没扫全的不算。
    pub fn scanned(&mut self, complete: bool) -> Vec<String> {
        let mut v = std::mem::take(&mut self.seen);
        if !complete {
            return Vec::new();
        }
        v.sort_unstable();
        self.last = v;
        self.report()
    }

    /// 配置提交了:照上一轮扫到的重新提醒一遍。
    pub fn configure(&mut self, ranges: Vec<LabelRange>) -> Vec<String> {
        self.ranges = ranges;
        self.told.clear();
        self.report()
    }

    /// 每段一条,同一份配置下只在又有新的时再说。
    fn report(&mut self) -> Vec<String> {
        const SHOWN: usize = 5;
        let mut out = Vec::new();
        let mut now = HashSet::new();
        for r in &self.ranges {
            let from = self.last.partition_point(|x| x.0 < r.start);
            let to = self.last.partition_point(|x| x.0 < r.end);
            let Some(v) = self.last.get(from..to).filter(|v| !v.is_empty()) else {
                continue;
            };
            now.extend(v.iter().map(|x| x.0));
            if v.iter().all(|x| self.told.contains(&x.0)) {
                continue;
            }
            let few: Vec<_> = (v.iter().take(SHOWN))
                .map(|(l, by)| format!("{l} (protocol {by})"))
                .collect();
            let more = if v.len() > SHOWN { ", ..." } else { "" };
            out.push(format!(
                "MPLS domain {}: {} labels of range {} ({}-{}) are already used in the kernel by other programs: {}{more}",
                r.domain,
                v.len(),
                r.name,
                r.start,
                r.end - 1,
                few.join(", ")
            ));
        }
        self.told = now;
        out
    }
}

/// 一个协议的标签,活得和它的通道一样长。
pub struct ProtoLabels {
    name: Arc<str>,
    source: RtsSource,
    inner: Mutex<Inner>,
    back: Returns,
    /// 排在最后:字段按次序释放,响的时候手里的标签都还了,别的协议缺的可以来要。
    _bell: Bell,
}

struct Bell(Arc<dyn Fn() + Send + Sync>);
impl Drop for Bell {
    fn drop(&mut self) {
        (self.0)();
    }
}

struct Inner {
    map: FecMap,
    /// `mpls` 通道没开着时没有:照样分配标签,只是标签路由没处放。
    importer: Option<Importer>,
    out: Vec<LabelRoute>,
}

impl Inner {
    /// 送出攒下的标签路由。路由表忙时留在导入端,由它的 `waker` 叫醒再送。
    fn push(&mut self, source: RtsSource) {
        let Some(i) = &mut self.importer else {
            self.out.clear();
            return;
        };
        if !self.out.is_empty() {
            let src = i.source(0);
            for r in self.out.drain(..) {
                // 优先级与官方相同,一律是 0,和通道配的无关
                let attrs = r.to.map(|t| {
                    let mut a = RouteAttrs::new(source, t.dest, 0);
                    a.recursive = t.recursive;
                    Arc::new(a)
                });
                let net = Net::Mpls(r.label);
                i.update(RouteUpdate { net, src, attrs });
            }
        }
        i.flush();
    }
}

impl ProtoLabels {
    /// `wake` 由分片线程调:之后协议线程要调 [`pump`](Self::pump)。
    pub fn new(
        name: Arc<str>,
        source: RtsSource,
        (domain, range): (Arc<Domain>, RangeId),
        vrf: Option<IfIndex>,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> Self {
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(wake);
        let bell = Bell(wake.clone());
        Self {
            name,
            source,
            inner: Mutex::new(Inner {
                map: FecMap::new(domain, range, vrf),
                importer: None,
                out: Vec::new(),
            }),
            back: Returns::new(Box::new(move || wake())),
            _bell: bell,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `mpls` 通道开了(或关了)。
    pub fn attach(&self, importer: Option<Importer>) {
        self.lock().importer = importer;
    }

    /// 换配置。返回真:标签段换了(哪怕名字没变),要让协议的路由重新来一遍。
    pub fn reconfigure(&self, range: RangeId) -> bool {
        self.lock().map.reconfigure(range)
    }

    /// 见 [`FecMap::retry`]。
    pub fn retry(&self) -> bool {
        self.lock().map.retry()
    }

    /// 收下还回来的标签,送出该撤的标签路由。
    pub fn pump(&self) {
        let mut s = self.lock();
        let Inner { map, out, .. } = &mut *s;
        map.collect(&self.back, out);
        s.push(self.source);
    }
}

impl Labels for ProtoLabels {
    fn assign(
        &self,
        net: &Net,
        path: PathId,
        a: &RouteAttrs,
        again: bool,
    ) -> Result<Option<Assigned>, LabelError> {
        let mut s = self.lock();
        let Inner { map, out, .. } = &mut *s;
        // 先收还回来的:空出来的号码马上可能再用,撤销要排在前面
        map.collect(&self.back, out);
        let got = map.assign(net, path, a, out);
        s.push(self.source);
        drop(s);
        if let (Err(e), false) = (&got, again) {
            log!(Warn, "{}", e.text(net, &self.name));
        }
        got
    }
    fn give_back(&self, labels: &[(u32, u64)]) {
        self.back.give(labels.iter().copied());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(name: &str, start: u32, end: u32) -> LabelRange {
        LabelRange {
            domain: "d".into(),
            name: name.into(),
            start,
            end,
        }
    }
    fn round(s: &mut Strangers, v: &[u32]) -> Vec<String> {
        v.iter().for_each(|l| s.see(*l, 3));
        s.scanned(true)
    }

    #[test]
    fn foreign_labels_in_our_ranges_are_reported_once_per_configuration() {
        let mut s = Strangers::default();
        let ours = vec![range("static", 16, 1000), range("dynamic", 1000, 2000)];
        assert!(s.configure(ours.clone()).is_empty());
        // 段外的不说;边界:头一个算,末尾后一个不算
        assert!(round(&mut s, &[2000, 15, 90000]).is_empty());
        let v = round(&mut s, &[1999, 2000, 1000]);
        let want = "MPLS domain d: 2 labels of range dynamic (1000-1999) are already used in the kernel by other programs: 1000 (protocol 3), 1999 (protocol 3)";
        assert_eq!(v, [want]);
        // 没变、少了、没扫全:都不再说
        assert!(round(&mut s, &[1000, 1999]).is_empty());
        assert!(round(&mut s, &[1000]).is_empty());
        s.see(1500, 3);
        assert!(s.scanned(false).is_empty());
        assert!(round(&mut s, &[1000]).is_empty());
        // 又来一条就再说
        assert_eq!(round(&mut s, &[1000, 1001]).len(), 1);
        // 重配置:还在就再说一遍,不用等下一轮扫描;段挪开就没事了
        assert_eq!(s.configure(ours).len(), 1);
        assert!(s.configure(vec![range("dynamic", 5000, 6000)]).is_empty());
        assert!(round(&mut s, &[1000, 1001]).is_empty());
        // 两段都有,各说各的;太多时只列几个
        let both = vec![range("a", 100, 200), range("b", 300, 400)];
        assert!(s.configure(both).is_empty());
        let v = round(&mut s, &[100, 300, 301, 302, 303, 304, 305]);
        assert_eq!(v.len(), 2);
        assert!(v[1].contains("6 labels") && v[1].ends_with("304 (protocol 3), ..."));
    }
}
