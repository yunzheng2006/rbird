#![allow(dead_code)]
use rbird_core::*;
use rbird_rib::*;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

#[derive(Default)]
pub struct Log {
    pub warns: Mutex<Vec<String>>,
    pub limits: Mutex<Vec<(ChannelId, LimitDir)>>,
    pub flushed: Mutex<Vec<ChannelId>>,
    pub fed: Mutex<Vec<ChannelId>>,
    pub rechecked: Mutex<Vec<ChannelId>>,
    pub roa: Mutex<Vec<TableId>>,
    pub traces: Mutex<Vec<String>>,
}
impl RibHooks for Log {
    fn warn(&self, m: &str) {
        self.warns.lock().unwrap().push(m.into());
    }
    fn limit_hit(&self, c: ChannelId, d: LimitDir, _: Limit) {
        self.limits.lock().unwrap().push((c, d));
    }
    fn flushed(&self, c: ChannelId) {
        self.flushed.lock().unwrap().push(c);
    }
    fn pipe_fed(&self, c: ChannelId) {
        self.fed.lock().unwrap().push(c);
    }
    fn rechecked(&self, c: ChannelId) {
        self.rechecked.lock().unwrap().push(c);
    }
    fn roa_changed(&self, t: TableId) {
        self.roa.lock().unwrap().push(t);
    }
    fn trace(&self, t: &Trace<'_>) {
        let d = if t.export { '<' } else { '>' };
        self.traces.lock().unwrap().push(format!(
            "{} {d} {} {} {}",
            t.channel.0, t.text, t.net, t.dest
        ));
    }
}

/// 可重复的伪随机数。
pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 32) % n
    }
    pub fn chance(&mut self, pct: u64) -> bool {
        self.below(100) < pct
    }
}

type Rule = Box<dyn Fn(&FilterCtx<'_>, &mut Route) -> bool + Send + Sync>;

pub struct F(pub &'static str, pub Rule);
impl RouteFilter for F {
    fn run(&self, c: &FilterCtx<'_>, r: &mut Route) -> Verdict {
        if (self.1)(c, r) {
            Verdict::Accept
        } else {
            Verdict::Reject
        }
    }
    fn same(&self, o: &dyn RouteFilter) -> bool {
        o.name() == self.0
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn name(&self) -> &str {
        self.0
    }
}
pub fn filter(
    name: &'static str,
    f: impl Fn(&FilterCtx<'_>, &mut Route) -> bool + Send + Sync + 'static,
) -> FilterSpec {
    FilterSpec::Filter(Arc::new(F(name, Box::new(f))))
}

pub fn net(s: &str) -> Net {
    let (a, l) = s.split_once('/').unwrap();
    let l = l.parse().unwrap();
    match a.parse().unwrap() {
        std::net::IpAddr::V4(a) => Net::Ip4(Prefix4::new(a, l).unwrap()),
        std::net::IpAddr::V6(a) => Net::Ip6(Prefix6::new(a, l).unwrap()),
    }
}

pub const T0: TableId = TableId(0);
pub const T1: TableId = TableId(1);

pub fn rib(shards: usize, tuning: Tuning) -> (Rib, Arc<Log>) {
    let log = Arc::new(Log::default());
    let rib = Rib::new(RibConfig {
        shards,
        tuning,
        ..RibConfig::new(log.clone())
    });
    rib.register_ops(ProtoClass::Bgp, Arc::new(rbird_bgp_types::select::BgpOps));
    (rib, log)
}

pub fn no_waker() -> Waker {
    Arc::new(|| {})
}

pub fn unicast(gw: &str) -> Dest {
    Dest::via(gw.parse().unwrap(), IfIndex(1))
}
pub fn attrs(pref: u16, gw: &str) -> RouteAttrs {
    RouteAttrs::new(RtsSource::Static, unicast(gw), pref)
}

/// 一直取到没有事件:先让分片把活做完。
pub fn collect(rib: &Rib, e: &mut Exporter) -> Vec<ExportEvent> {
    let mut v = Vec::new();
    rib.settle();
    while e.has_pending() {
        while e.poll(1000, &mut v) {}
        rib.settle();
    }
    v
}

/// 对端眼里的路由:把事件逐条应用上去,顺便检查事件本身是否自洽。
#[derive(Default)]
pub struct Peer {
    pub have: BTreeMap<(Net, u32), Route>,
    pub feeds: Vec<(u32, bool)>,
}
impl Peer {
    pub fn apply(&mut self, ev: Vec<ExportEvent>) {
        for e in ev {
            match e {
                ExportEvent::Route(c) => {
                    let k = (c.net, c.path.map_or(0, |p| p.global));
                    assert_eq!(c.replaces, self.have.contains_key(&k), "{}", c.net);
                    match c.new {
                        Some(r) => {
                            self.have.insert(k, r);
                        }
                        None => {
                            assert!(self.have.remove(&k).is_some());
                        }
                    }
                }
                ExportEvent::FeedBegin { feed, .. } => self.feeds.push((feed, false)),
                ExportEvent::FeedEnd { feed } => {
                    let l = self.feeds.last_mut().unwrap();
                    assert_eq!(l.0, feed);
                    l.1 = true;
                }
            }
        }
    }
}

pub fn dump(rib: &Rib, t: TableId) -> BTreeMap<Net, Vec<Route>> {
    rib.query(Query::all(t))
        .unwrap()
        .map(|n| (n.net, n.routes.into_iter().map(|r| r.route).collect()))
        .collect()
}
