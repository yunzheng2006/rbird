//! 查询在分片里提前断定"一定不显示"的,与每条都送到查询线程再判,结果必须逐条相同:
//! 哪些前缀、什么次序、每条的属性和标志、三个总数。过滤器用真的配置文本编出来。

#[path = "../../rib/tests/common/mod.rs"]
mod common;
use common::{net, Rng, T0, T1};
use rbird_core::*;
use rbird_rib::*;
use std::any::Any;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;

/// `where` 和出方向过滤器都从这里挑。前一半找得出线索或凭来源必拒,后一半说不准。
const FILTERS: &[&str] = &[
    "all",
    "none",
    "where tag(1)",
    "where tag(1) || net ~ OWN4 || net ~ OWN6",
    "where (64496, 2) ~ bgp_community",
    "where (rt, 64496, 5) ~ bgp_ext_community",
    "where net = 10.1.3.0/24",
    "filter { if tag(2) then { bgp_med = 7; bgp_large_community.add((64496, 1, 1)); accept; } reject; }",
    "filter { if source = RTS_STATIC && proto ~ \"p*\" then accept; reject; }",
    "filter { if tag(3) then { bgp_large_community.delete([(64496, 1, *)]); accept; } reject; }",
    "where bgp_path.len > 1",
    "where preference > 101",
    "where source = RTS_BGP",
    "where !tag(1)",
    "filter { bgp_large_community.add((64496, 1, 1)); if tag(1) && preference > 100 then accept; reject; }",
    "where ifindex = 1 || tag(2)",
];

fn filters() -> Vec<FilterSpec> {
    let mut text = String::from(
        "define OWN4 = [ 10.1.0.0/20+ ];\ndefine OWN6 = [ 2001:db8:1::/48+ ];\n\
         function tag(int n) -> bool { return (64496, 1, n) ~ bgp_large_community; }\n\
         protocol device { }\n",
    );
    for f in FILTERS {
        text += &format!("protocol static {{ ipv4 {{ export {f}; }}; }}\n");
    }
    let c = rbird_conf::parse_text("t.conf", text.as_str(), None)
        .unwrap_or_else(|e| panic!("{e:?}\n{text}"));
    let of = |i: usize| rbird_filter::compile(&c, c.protos[i + 1].channels[0].out_filter);
    (0..FILTERS.len())
        .map(|i| FilterSpec::Filter(Arc::new(Watched(of(i)))))
        .collect()
}

static RAN: AtomicU64 = AtomicU64::new(0);
/// 数跑了几次;在分片线程里跑就当场报错:过滤器多慢都不许拖住转发。
struct Watched(Arc<dyn RouteFilter>);
impl RouteFilter for Watched {
    fn run(&self, c: &FilterCtx<'_>, r: &mut Route) -> Verdict {
        let t = std::thread::current();
        assert!(!t.name().is_some_and(|n| n.starts_with("rib-")));
        RAN.fetch_add(1, Relaxed);
        self.0.run(c, r)
    }
    fn same(&self, _: &dyn RouteFilter) -> bool {
        false
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn name(&self) -> &str {
        self.0.name()
    }
    fn clues(&self, v6: bool) -> Option<Vec<Clue>> {
        self.0.clues(v6)
    }
    fn rejects_source(&self, s: RtsSource) -> bool {
        self.0.rejects_source(s)
    }
}

/// 自己的不送回去;带 (0,99) 的协议拒绝,带 (0,98) 的不过过滤器就出去。
struct Proto(ProtoId);
fn tagged(a: &RouteAttrs, n: u32) -> bool {
    matches!(a.get(AttrCode::BGP_COMMUNITY), Some(AttrRef::Clist(l)) if l.contains(&n))
}
impl ExportPolicy for Proto {
    fn preexport(&self, r: &Route) -> PreExport {
        match (r.src.proto == self.0, &r.attrs) {
            (true, _) => PreExport::Reject,
            (_, a) if tagged(a, 99) => PreExport::Drop,
            (_, a) if tagged(a, 98) => PreExport::Accept,
            _ => PreExport::Process,
        }
    }
    fn never(&self, src: ProtoId, _: Option<&PeerRef>) -> bool {
        src == self.0
    }
    fn passes(&self, _: ProtoId, a: &RouteAttrs) -> bool {
        !tagged(a, 99) && !tagged(a, 98)
    }
}

const PROTOS: u32 = 5;
const NETS: u64 = 700;

fn nth(k: u64, v6: bool) -> Net {
    net(&match v6 {
        false => format!("10.{}.{}.0/24", k % 3, k / 3),
        true => format!("2001:db8:{:x}:{:x}::/64", k % 3, k / 3),
    })
}

fn attrs(r: &mut Rng, bgp: bool) -> Arc<RouteAttrs> {
    let mut a = common::attrs(100 + r.below(4) as u16, "198.51.100.1");
    if bgp {
        a.source = RtsSource::Bgp;
    }
    let some = |r: &mut Rng, v: &[u32], pct| {
        let l = v.iter().filter(|_| r.chance(pct)).copied();
        l.collect::<Vec<u32>>()
    };
    let c = some(r, &[64496 << 16 | 1, 64496 << 16 | 2, 98, 99], 12);
    if !c.is_empty() {
        a.put(AttrCode::BGP_COMMUNITY, AttrFlags(0xc0), AttrRef::Clist(&c));
    }
    let l: Vec<[u32; 3]> = some(r, &[1, 2, 3, 4], 15)
        .iter()
        .map(|n| [64496, 1, *n])
        .collect();
    if !l.is_empty() {
        let l = AttrRef::Lclist(&l);
        a.put(AttrCode::BGP_LARGE_COMMUNITY, AttrFlags(0xc0), l);
    }
    if r.chance(30) {
        a.put(
            AttrCode::BGP_MED,
            AttrFlags(0x80),
            AttrRef::U32(r.below(9) as u32),
        );
    }
    Arc::new(a)
}

struct World {
    rib: Rib,
    r: Rng,
    ins: Vec<Importer>,
    outs: Vec<Exporter>,
}

/// 两张表(v4、v6),每个协议在两张表里各一个通道,导出方式和过滤器随机;有的在导出,有的停着。
fn world(seed: u64, shards: usize, f: &[FilterSpec]) -> World {
    let (rib, _) = common::rib(shards, Tuning::default());
    let mut r = Rng(seed);
    // `Accepted` 只许用在排好序的表上
    let sorted = r.chance(50);
    for (t, n) in [(T0, NetType::Ip4), (T1, NetType::Ip6)] {
        let mut c = TableConfig::new("t", n);
        c.sorted = sorted;
        rib.create_table(t, c).unwrap();
    }
    let (mut ins, mut outs) = (vec![], vec![]);
    for p in 1..=PROTOS {
        let class = match p {
            1 | 2 => ProtoClass::Static,
            _ => ProtoClass::Bgp,
        };
        rib.add_proto(ProtoId(p), &format!("p{p}"), class);
        for t in [T0, T1] {
            let mut c = ChannelConfig::new(ChannelId(p * 2 + t.0), ProtoId(p), "c", t);
            c.policy = Arc::new(Proto(ProtoId(p)));
            c.out_filter = f[r.below(f.len() as u64) as usize].clone();
            c.in_filter = match r.below(3) {
                0 => f[r.below(f.len() as u64) as usize].clone(),
                _ => FilterSpec::Accept,
            };
            (c.keep_filtered, c.import_table) = (r.chance(50), r.chance(40));
            c.mode = [
                ExportMode::Optimal,
                ExportMode::Any,
                ExportMode::Merged(4),
                ExportMode::Accepted,
            ][r.below(3 + sorted as u64) as usize];
            let ch = rib.open_channel(c).unwrap();
            ins.push(ch.importer());
            outs.push(ch.exporter(common::no_waker()));
        }
    }
    for e in &mut outs {
        if r.chance(80) {
            e.start();
        }
    }
    World { rib, r, ins, outs }
}

impl World {
    /// 随机改一些;有的导出方这一轮不取,手里还是旧的。
    fn churn(&mut self, n: u32) {
        let r = &mut self.r;
        for _ in 0..n {
            let k = r.below(self.ins.len() as u64) as usize;
            let (net, bgp) = (nth(r.below(NETS), k % 2 == 1), k >= 4);
            let attrs = r.chance(80).then(|| attrs(r, bgp));
            let src = self.ins[k].source(0);
            self.ins[k].update(RouteUpdate { net, src, attrs });
        }
        self.ins.iter_mut().for_each(Importer::flush_wait);
        self.rib.settle();
        for e in &mut self.outs {
            if r.chance(70) {
                common::collect(&self.rib, e);
            }
        }
        self.rib.settle();
    }
    fn ask(&mut self, f: &[FilterSpec]) -> Query {
        let r = &mut self.r;
        let v6 = r.chance(50);
        let t = if v6 { T1 } else { T0 };
        let ch = |r: &mut Rng| ChannelId((1 + r.below(PROTOS as u64) as u32) * 2 + t.0);
        let mut q = Query::all(t);
        q.pick = match r.below(8) {
            0 => Pick::Exact(nth(r.below(NETS), v6)),
            1 => Pick::Longest(nth(r.below(NETS), v6)),
            2 if v6 => Pick::Within(Some(net("2001:db8:1::/48"))),
            2 => Pick::Within(Some(net("10.1.0.0/17"))),
            _ => Pick::Within(None),
        };
        if r.chance(25) {
            q.store = Store::Import(ch(r));
        } else if r.chance(65) {
            let v = [
                ExportView::PreExport,
                ExportView::Export,
                ExportView::NoExport,
                ExportView::Exported,
            ][r.below(4) as usize];
            q.export = Some((ch(r), v));
        }
        if r.chance(60) {
            let FilterSpec::Filter(f) = &f[r.below(f.len() as u64) as usize] else {
                unreachable!()
            };
            q.filter = Some(f.clone());
        }
        q.proto = r
            .chance(15)
            .then(|| ProtoId(1 + r.below(PROTOS as u64) as u32));
        (q.primary, q.filtered) = (r.chance(20), r.chance(10));
        q.bird_order = r.chance(70);
        q
    }
}

type Seen = (Vec<String>, Totals);
fn run(rib: &Rib, q: Query) -> (Seen, u64) {
    let before = RAN.load(Relaxed);
    let mut it = rib.query(q).unwrap();
    let one = |s: &Shown| (s.route.src.global, s.best, s.pflags, s.route.clone());
    let v = it
        .by_ref()
        .map(|n| {
            format!(
                "{} {:?}",
                n.net,
                n.routes.iter().map(one).collect::<Vec<_>>()
            )
        })
        .collect();
    ((v, it.totals()), RAN.load(Relaxed) - before)
}

/// 环境变量 `RBIRD_SHOWN` 给种子数。
#[test]
fn deciding_early_changes_nothing() {
    let count = std::env::var("RBIRD_SHOWN").ok();
    let count = count.and_then(|v| v.parse().ok()).unwrap_or(6);
    let f = filters();
    let (mut slow, mut fast, mut shown, mut none) = (0, 0, 0, 0);
    for seed in 1..=count {
        for shards in [1, 3] {
            let mut w = world(seed, shards, &f);
            for round in 0..5 {
                w.churn(if round == 0 { 4000 } else { 300 });
                for _ in 0..60 {
                    let q = w.ask(&f);
                    let what = format!(
                        "种子 {seed},{shards} 个分片,第 {round} 轮:{:?} {:?} {:?} proto {:?} primary {} filtered {} where {:?}",
                        q.store, q.pick, q.export, q.proto, q.primary, q.filtered,
                        q.filter.as_ref().map(|f| f.name().to_string())
                    );
                    let plain = Query {
                        plain: true,
                        ..q.clone()
                    };
                    let (a, n) = run(&w.rib, plain.clone());
                    let (b, m) = run(&w.rib, q.clone());
                    assert_eq!(a, b, "{what}");
                    assert_eq!(w.rib.query_count(plain), w.rib.query_count(q), "{what}");
                    (slow, fast) = (slow + n, fast + m);
                    shown += a.1.shown;
                    none += (a.1.shown == 0) as u32;
                }
            }
        }
    }
    println!("过滤器跑了 {slow} → {fast} 次;一共显示 {shown} 条,什么都没显示的 {none} 次");
    // 真的少跑了,而且两边不是都空着
    assert!(fast * 10 < slow * 8, "{slow} {fast}");
    assert!(shown > 10_000 && none > 0);
}

/// 边改边查:一直在、一直宣告着的那些,每次都要看到,正好一遍。
#[test]
fn steady_routes_are_always_listed() {
    const KEEP: u64 = 9000;
    let f = filters();
    let at = |k: u64| net(&format!("10.{}.{}.0/24", 100 + k / 256, k % 256));
    for (shards, mode) in [(1, ExportMode::Optimal), (3, ExportMode::Any)] {
        let (rib, _) = common::rib(shards, Tuning::default());
        rib.create_table(T0, TableConfig::new("t", NetType::Ip4))
            .unwrap();
        let open = |p: u32, out: usize| {
            rib.add_proto(ProtoId(p), &format!("p{p}"), ProtoClass::Bgp);
            let mut c = ChannelConfig::new(ChannelId(p), ProtoId(p), "c", T0);
            (c.policy, c.mode) = (Arc::new(Proto(ProtoId(p))), mode);
            c.out_filter = f[out].clone();
            rib.open_channel(c).unwrap()
        };
        // 只要带 (64496,1,1) 的
        let mut e = open(2, 2).exporter(common::no_waker());
        let mut i = open(1, 1).importer();
        let mut a = common::attrs(100, "198.51.100.1");
        a.source = RtsSource::Bgp;
        let bare = Arc::new(a.clone());
        let l = [[64496, 1, 1]];
        a.put(
            AttrCode::BGP_LARGE_COMMUNITY,
            AttrFlags(0xc0),
            AttrRef::Lclist(&l),
        );
        let a = Arc::new(a);
        let src = i.source(0);
        // 留着的和来去的编号穿插开
        for k in 0..KEEP {
            for (net, attrs) in [(at(k), &a), (nth(k % 700, false), &bare)] {
                i.update(RouteUpdate {
                    net,
                    src,
                    attrs: Some(attrs.clone()),
                });
            }
        }
        i.flush_wait();
        e.start();
        common::collect(&rib, &mut e);
        let stop = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                let mut r = Rng(9);
                while !stop.load(Relaxed) {
                    let attrs = match r.below(3) {
                        0 => None,
                        1 => Some(a.clone()),
                        _ => Some(bare.clone()),
                    };
                    i.update(RouteUpdate {
                        net: nth(r.below(700), false),
                        src,
                        attrs,
                    });
                    if r.chance(5) {
                        i.flush_wait();
                        while e.poll(1000, &mut Vec::new()) {}
                    }
                }
            });
            let FilterSpec::Filter(want) = &f[2] else {
                unreachable!()
            };
            for k in 0..40 {
                let mut q = Query::all(T0);
                match k % 3 {
                    0 => q.filter = Some(want.clone()),
                    n => {
                        let v = [ExportView::Export, ExportView::Exported][n - 1];
                        q.export = Some((ChannelId(2), v));
                    }
                }
                let mut v: Vec<Net> = rib.query(q).unwrap().map(|n| n.net).collect();
                v.retain(|n| matches!(n, Net::Ip4(p) if p.bits() >> 16 & 0xff >= 100));
                v.sort();
                let mut want: Vec<Net> = (0..KEEP).map(at).collect();
                want.sort();
                if v != want {
                    stop.store(true, Relaxed);
                    panic!("第 {k} 次:{} 条,应有 {KEEP}", v.len());
                }
            }
            stop.store(true, Relaxed);
        });
    }
}
