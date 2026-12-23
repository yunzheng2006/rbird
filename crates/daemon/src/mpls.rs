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

/// 一个协议的标签,活得和它的通道一样长。
pub struct ProtoLabels {
    name: Arc<str>,
    source: RtsSource,
    inner: Mutex<Inner>,
    back: Returns,
}

struct Inner {
    map: FecMap,
    preference: u16,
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
                let attrs = r.to.map(|t| {
                    let mut a = RouteAttrs::new(source, t.dest, self.preference);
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
        preference: u16,
        (domain, range): (Arc<Domain>, RangeId),
        vrf: Option<IfIndex>,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> Self {
        Self {
            name,
            source,
            inner: Mutex::new(Inner {
                map: FecMap::new(domain, range, vrf),
                preference,
                importer: None,
                out: Vec::new(),
            }),
            back: Returns::new(Box::new(wake)),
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
    pub fn reconfigure(&self, range: RangeId, preference: u16) -> bool {
        let mut s = self.lock();
        s.preference = preference;
        s.map.reconfigure(range)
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
    ) -> Result<Option<Assigned>, LabelError> {
        let mut s = self.lock();
        let Inner { map, out, .. } = &mut *s;
        // 先收还回来的:空出来的号码马上可能再用,撤销要排在前面
        map.collect(&self.back, out);
        let got = map.assign(net, path, a, out);
        s.push(self.source);
        drop(s);
        if let Err(e) = &got {
            log!(Warn, "{}", e.text(net, &self.name));
        }
        got
    }
    fn give_back(&self, labels: &[u32]) {
        self.back.give(labels.iter().copied());
    }
}
