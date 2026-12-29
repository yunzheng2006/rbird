//! 通道分标签的账:静下来时,占着的标签正好是表里在用的那些,一个不多一个不少;全清掉之后一个不剩。
//!
//! 路由没了的原因很多(撤销、过滤、超限、过期、清空、重放、送到时发现没变),分标签的一侧看不全,
//! 所以由分片来还。漏还一次标签就再也收不回来,多还一次就会把在用的号码分给别人。

mod common;
use common::*;
use rbird_core::mpls::*;
use rbird_core::*;
use rbird_rib::*;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

const CH: ChannelId = ChannelId(1);

/// 协议手里的标签,和它送进 mpls 表的标签路由。
struct Lab {
    m: Mutex<(FecMap, Vec<LabelRoute>, BTreeMap<u32, Target>)>,
    back: Returns,
    /// 分了几次、还了几次、一共来要过几次。
    n: Mutex<[u64; 3]>,
}
impl Lab {
    fn new(d: &Arc<Domain>) -> Arc<Self> {
        let r = d.range_id(1).unwrap();
        Arc::new(Self {
            m: Mutex::new((FecMap::new(d.clone(), r, None), vec![], BTreeMap::new())),
            back: Returns::new(Box::new(|| ())),
            n: Mutex::default(),
        })
    }
    fn apply(out: &mut Vec<LabelRoute>, have: &mut BTreeMap<u32, Target>) {
        for r in out.drain(..) {
            match r.to {
                Some(t) => {
                    have.insert(r.label, t);
                }
                None => assert!(have.remove(&r.label).is_some(), "撤了没有的 {}", r.label),
            }
        }
    }
    /// 又有标签了就补没分到的,直到补不动。
    fn retry(&self, rib: &Rib, im: &mut [Importer]) {
        loop {
            rib.settle();
            self.pump();
            if !self.m.lock().unwrap().0.retry() {
                break;
            }
            for i in &mut *im {
                i.retry_labels();
                i.flush_wait();
            }
        }
    }
    fn pump(&self) {
        let (m, out, have) = &mut *self.m.lock().unwrap();
        m.collect(&self.back, out);
        Self::apply(out, have);
    }
}
impl Labels for Lab {
    fn assign(
        &self,
        net: &Net,
        path: PathId,
        a: &RouteAttrs,
        _again: bool,
    ) -> Result<Option<Assigned>, LabelError> {
        self.n.lock().unwrap()[2] += 1;
        let (m, out, have) = &mut *self.m.lock().unwrap();
        m.collect(&self.back, out);
        let got = m.assign(net, path, a, out);
        Self::apply(out, have);
        self.n.lock().unwrap()[0] += u64::from(matches!(got, Ok(Some(_))));
        got
    }
    fn give_back(&self, labels: &[(u32, u64)]) {
        let n: u64 = labels.iter().map(|x| x.1).sum();
        assert!(labels.iter().all(|x| x.1 > 0), "空还");
        let mut c = self.n.lock().unwrap();
        c[1] += n;
        assert!(c[1] <= c[0], "还的比分的多");
        drop(c);
        self.back.give(labels.iter().copied());
    }
}

fn domain(dynamic: u32) -> Arc<Domain> {
    let r = |name: &str, start, length| RangeSpec {
        name: name.into(),
        start,
        length,
    };
    let v = [r("static", 16, 984), r("dynamic", 1000, dynamic)];
    Arc::new(Domain::new("m".into(), &v))
}
fn route(gw: u64, policy: u32, label: u32, pref: u16) -> RouteAttrs {
    let mut a = attrs(pref, &format!("192.0.2.{gw}"));
    if policy > 0 {
        a.put(AttrCode::MPLS_POLICY, AttrFlags(0), AttrRef::U32(policy));
    }
    if label > 0 {
        a.set_label(Some(label));
    }
    a
}

/// 静下来,核对;返回表里在用几个标签。
fn check(rib: &Rib, l: &Lab, d: &Domain, what: &str) -> usize {
    rib.settle();
    l.pump();
    let (_, _, have) = &*l.m.lock().unwrap();
    let mut used = BTreeSet::new();
    let mut of: BTreeMap<(Net, u32), u32> = BTreeMap::new();
    // 超了导入上限、按 `import keep filtered` 留着看的也占着标签
    let kept = Query {
        filtered: true,
        ..Query::all(T0)
    };
    let kept = rib.query(kept).unwrap();
    let all = rib.query(Query::all(T0)).unwrap().map(|n| (n, false));
    for (n, kept) in all.chain(kept.map(|n| (n, true))) {
        let net = n.net;
        for r in n.routes {
            let r = r.route;
            let policy = r.attrs.get_u32(AttrCode::MPLS_POLICY).unwrap_or(0);
            let Some(n) = r.attrs.held_label() else {
                assert!(kept || policy == 0, "{what}: {net} 没有标签");
                continue;
            };
            assert_eq!(r.attrs.label(), Some(n), "{what}");
            used.insert(n);
            of.insert((net, r.src.private), n);
            // 标签路由去的地方就是这条路由去的地方;写死的几条共用一个,后来的算数
            let t = have
                .get(&n)
                .unwrap_or_else(|| panic!("{what}: {n} 没有标签路由"));
            if policy != LabelPolicy::Static as u32 {
                assert_eq!(t.dest, r.attrs.dest, "{what}: {net} {n}");
            }
        }
    }
    let announced: BTreeSet<u32> = have.keys().copied().collect();
    assert_eq!(announced, used, "{what}: 标签路由和表里用着的不一样");
    let held: u32 = d.info().iter().map(|r| r.labels).sum();
    assert_eq!(held as usize, used.len(), "{what}: 占着的标签数不对");
    used.len()
}

#[test]
fn held_labels_are_exactly_those_in_the_table() {
    let env = |k: &str, d: u64| {
        std::env::var(k)
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(d)
    };
    let (from, seeds) = (env("FEC_FROM", 1), env("FEC_SEEDS", 150));
    let mut hits = [0u64; 4];
    for seed in from..from + seeds {
        let g = &mut Rng(seed * 104_729);
        let tuning = Tuning {
            quantum: 1 + g.below(16) as usize,
            import_batch: 1 + g.below(20) as usize,
            ..Default::default()
        };
        let (rib, log) = rib(1 + (seed % 4) as usize, tuning);
        rib.create_table(T0, TableConfig::new("t", NetType::Ip4))
            .unwrap();
        rib.add_proto(ProtoId(1), "p", ProtoClass::Bgp);
        // 有时标签不够用
        let small = if g.chance(30) { 6 } else { 500 };
        let d = domain(small);
        let l = Lab::new(&d);
        let mut cfg = ChannelConfig::new(CH, ProtoId(1), "ipv4", T0);
        cfg.labels = Some(l.clone());
        cfg.keep_filtered = g.chance(40);
        cfg.import_table = g.chance(50);
        let limit = |max| Limit {
            max,
            action: LimitAction::Block,
        };
        if g.chance(40) {
            cfg.limits.import = Some(limit(3 + g.below(12) as u32));
        }
        if g.chance(30) {
            cfg.limits.receive = Some(limit(3 + g.below(15) as u32));
        }
        // 过滤器会拒,会换策略,也会把标签写死
        let make = |k: u16| {
            filter(["a", "b", "c"][usize::from(k)], move |_, r| {
                let p = r.attrs.preference;
                if p % 7 == k {
                    let a = Arc::make_mut(&mut r.attrs);
                    a.put(AttrCode::MPLS_POLICY, AttrFlags(0), AttrRef::U32(1));
                    a.set_label(Some(100 + u32::from(p % 3)));
                }
                p % 5 != k
            })
        };
        cfg.in_filter = make(0);
        let ch = rib.open_channel(cfg.clone()).unwrap();
        let mut im = [ch.importer(), ch.importer()];
        for step in 0..60 {
            let what = format!("种子 {seed} 第 {step} 步");
            let k = g.below(2) as usize;
            match g.below(20) {
                0 => im[k].op(ChannelOp::RefreshBegin),
                1 => im[k].op(ChannelOp::RefreshEnd),
                2 => im[k].op(ChannelOp::ModifyStale),
                3 if g.chance(30) => im[k].op(ChannelOp::Flush),
                4 => {
                    im.iter_mut().for_each(Importer::flush_wait);
                    cfg.in_filter = make(g.below(3) as u16);
                    let c = rib.reconfigure_channel(cfg.clone(), true).unwrap();
                    im.iter_mut().for_each(Importer::flush_wait);
                    if c.import && im[k].start_reload() {
                        while im[k].step_reload() {
                            rib.settle();
                        }
                    }
                }
                5 => rib.shed(CH),
                6 | 7 => rib.set_intake(CH, Intake::Open),
                8..=10 => {
                    im.iter_mut().for_each(Importer::flush_wait);
                    l.retry(&rib, &mut im);
                    hits[0] += check(&rib, &l, &d, &what) as u64;
                    // 还缺着的,是真的没有了
                    let left: usize = im.iter().map(Importer::without_label).sum();
                    if d.info()[1].labels < small {
                        assert!(
                            small == 500 || left == 0,
                            "{what}: 有标签却没补上 {left} 条"
                        );
                    }
                    hits[3] += left as u64;
                }
                _ => {
                    for _ in 0..1 + g.below(25) {
                        // 每个句柄管自己的那些路径,同一条不会两头发
                        let src = im[k].source(k as u32 + 2 * g.below(2) as u32);
                        let net = net(&format!("10.0.{}.0/24", g.below(12)));
                        let attrs = g.chance(75).then(|| {
                            let (policy, label) = match g.below(8) {
                                0 => (0, 0),
                                1 => (1, 100 + g.below(4) as u32),
                                2..=4 => (2, 0),
                                _ => (3, 0),
                            };
                            let pref = 100 + g.below(70) as u16;
                            Arc::new(route(1 + g.below(5), policy, label, pref))
                        });
                        im[k].update(RouteUpdate { net, src, attrs });
                    }
                    if g.chance(50) {
                        im[k].flush();
                    }
                }
            }
        }
        im.iter_mut().for_each(Importer::flush_wait);
        check(&rib, &l, &d, &format!("种子 {seed} 末尾"));
        hits[1] += log.limits.lock().unwrap().len() as u64;
        im[0].op(ChannelOp::Flush);
        im.iter_mut().for_each(Importer::flush_wait);
        assert_eq!(check(&rib, &l, &d, &format!("种子 {seed} 清空")), 0);
        let n = *l.n.lock().unwrap();
        assert_eq!(n[0], n[1], "种子 {seed}: 分的和还的次数不一样");
        hits[2] += n[0];
    }
    assert!(hits.iter().all(|h| *h > 0), "没测到该测的:{hits:?}");
}

/// 标签段用满、一次只放掉一个:每次只多试一两条,不把整表重来一遍;补上的不算又收到一次,上限的状态也不动。
#[test]
fn a_freed_label_retries_only_what_missed_out() {
    let (rib, log) = rib(2, Tuning::default());
    rib.create_table(T0, TableConfig::new("t", NetType::Ip4))
        .unwrap();
    rib.add_proto(ProtoId(1), "p", ProtoClass::Static);
    let d = domain(50);
    let l = Lab::new(&d);
    let mut cfg = ChannelConfig::new(CH, ProtoId(1), "ipv4", T0);
    cfg.labels = Some(l.clone());
    cfg.limits.import = Some(Limit {
        max: 40,
        action: LimitAction::Warn,
    });
    let mut im = [rib.open_channel(cfg).unwrap().importer()];
    let src = im[0].source(0);
    let name = |k: u32| net(&format!("10.{}.{}.0/24", k >> 8, k & 255));
    for k in 0..2000 {
        let attrs = Some(Arc::new(route(1, 2, 0, 100)));
        let net = name(k);
        im[0].update(RouteUpdate { net, src, attrs });
    }
    im[0].flush_wait();
    l.retry(&rib, &mut im);
    assert_eq!(
        (check(&rib, &l, &d, "装满"), im[0].without_label()),
        (50, 1950)
    );
    let got = |rib: &Rib| rib.channel_stats(CH).unwrap().imp_updates_received;
    let (asked, limits, received) = (
        l.n.lock().unwrap()[2],
        log.limits.lock().unwrap().len(),
        got(&rib),
    );
    for round in 0..500 {
        let net = *dump(&rib, T0).keys().next().unwrap();
        im[0].update(RouteUpdate {
            net,
            src,
            attrs: None,
        });
        im[0].flush_wait();
        l.retry(&rib, &mut im);
        assert_eq!(check(&rib, &l, &d, &format!("第 {round} 次")), 50);
        assert_eq!(im[0].without_label(), 1949 - round);
    }
    // 每次补上一条,再碰一次壁
    let asked = l.n.lock().unwrap()[2] - asked;
    assert!(asked <= 1000, "放掉 500 个标签,来要了 {asked} 次");
    assert_eq!(log.limits.lock().unwrap().len(), limits, "上限又报了");
    assert_eq!(got(&rib), received, "补上的不该算收到");
    // 撤掉的不能再被补回来;会话断了一条都不留
    im[0].update(RouteUpdate {
        net: name(1999),
        src,
        attrs: None,
    });
    assert_eq!(im[0].without_label(), 1449);
    im[0].op(ChannelOp::RefreshBegin);
    let attrs = Some(Arc::new(route(1, 2, 0, 100)));
    im[0].update(RouteUpdate {
        net: name(1998),
        src,
        attrs,
    });
    im[0].op(ChannelOp::RefreshEnd);
    im[0].flush_wait();
    l.retry(&rib, &mut im);
    assert_eq!(dump(&rib, T0).into_keys().collect::<Vec<_>>(), [name(1998)]);
    im[0].op(ChannelOp::Flush);
    assert_eq!(im[0].without_label(), 0);
}

/// 没分到标签、留着等的:属性再大也有字节上限,记进通道的内存账;撤掉、会话断、句柄没了、内存危急都还清。
#[test]
fn routes_waiting_for_a_label_are_bounded_in_bytes() {
    use rbird_core::pressure::{Pressure, PressureLevel};
    let mem = Arc::new(Pressure::default());
    let log = Arc::new(Log::default());
    let rib = Rib::new(RibConfig {
        shards: 1,
        pressure: mem.clone(),
        ..RibConfig::new(log.clone())
    });
    rib.create_table(T0, TableConfig::new("t", NetType::Ip4))
        .unwrap();
    let d = domain(1);
    let l = Lab::new(&d);
    let open = |n: u32, most: Option<Limit>| {
        rib.add_proto(ProtoId(n), &format!("p{n}"), ProtoClass::Static);
        let mut cfg = ChannelConfig::new(ChannelId(n), ProtoId(n), "ipv4", T0);
        cfg.labels = Some(l.clone());
        cfg.limits.receive = most;
        rib.open_channel(cfg).unwrap()
    };
    let used = |n: u32| {
        let name = format!("p{n}.ipv4");
        let all = mem.accounts();
        all.iter().find(|a| *a.0 == name).map_or(0, |a| a.1)
    };
    // 每条带 60 KB 各不相同的属性;占住唯一那个标签的除外
    let give = |i: &mut Importer, k: u32, on: bool| {
        let mut a = route(1, 2, 0, 100);
        let big: Vec<u32> = (0..15_000).map(|x| x + (k << 16)).collect();
        a.ext.put(
            AttrCode::BGP_COMMUNITY,
            AttrFlags(0xc0),
            AttrRef::Clist(&big),
        );
        let src = i.source(0);
        i.update(RouteUpdate {
            net: net(&format!("10.{}.{}.0/24", k >> 8, k & 255)),
            src,
            attrs: on.then(|| Arc::new(a)),
        });
    };
    let ch: Vec<_> = (1..=6).map(|n| open(n, None)).collect();
    let mut im: Vec<_> = ch.iter().map(|c| c.importer()).collect();
    give(&mut im[0], 0, true);
    im[0].flush_wait();
    rib.settle();
    let was = used(1);
    for k in 1..400 {
        give(&mut im[0], k, true);
    }
    let n = im[0].without_label();
    assert!((100..=140).contains(&n), "一个句柄留了 {n} 条");
    assert!(rib.missed_bytes() <= 8 << 20 && used(1) - was >= n * 60_000);
    // 几个一起也有总数
    for i in &mut im[1..] {
        (400..800).for_each(|k| give(i, k, true));
    }
    let all = rib.missed_bytes();
    assert!((31 << 20..=32 << 20).contains(&all), "一共 {all}");
    let warned = log.warns.lock().unwrap().len();
    assert_eq!(warned, 6, "每个通道说一次");
    // 撤一条还一条的账
    give(&mut im[0], 1, false);
    assert_eq!(im[0].without_label(), n - 1);
    assert!(rib.missed_bytes() < all);
    im[1].op(ChannelOp::Flush);
    assert_eq!(im[1].without_label(), 0);
    im.truncate(3);
    // 危急:留着的放掉,新来的也不留
    mem.set(PressureLevel::Critical, PressureLevel::Normal);
    for i in &mut im {
        assert_eq!(i.retry_labels(), 0);
        give(i, 900, true);
        assert_eq!(i.without_label(), 0);
    }
    assert_eq!(rib.missed_bytes(), 0);
    im.iter_mut().for_each(Importer::flush_wait);
    rib.settle();
    assert_eq!(used(1), was);
    // 会挡住的接收上限也管着它
    mem.set(PressureLevel::Normal, PressureLevel::Normal);
    let action = LimitAction::Block;
    let c = open(9, Some(Limit { max: 5, action }));
    let mut i = c.importer();
    (0..50).for_each(|k| give(&mut i, k, true));
    assert_eq!(i.without_label(), 5);
    // 上限改小了,再试又没分到:原来留着的不能因此丢掉,也不能当成补上了
    let mut c = (*rib.channel_config(ChannelId(9)).unwrap()).clone();
    c.limits.receive = Some(Limit { max: 2, action });
    rib.reconfigure_channel(c, true).unwrap();
    assert_eq!((i.retry_labels(), i.without_label()), (0, 5));
}

/// 标签路由那边堵着:自己的都送出去了也算堵,放开后叫醒;没给唤醒函数的一直等到放开。
#[test]
fn a_stuck_label_queue_blocks_the_import() {
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};
    #[derive(Default)]
    struct Stuck(AtomicBool, Mutex<Option<Waker>>);
    impl Labels for Stuck {
        fn assign(
            &self,
            _: &Net,
            _: PathId,
            _: &RouteAttrs,
            _: bool,
        ) -> Result<Option<Assigned>, LabelError> {
            Ok(None)
        }
        fn give_back(&self, _: &[(u32, u64)]) {}
        fn behind(&self, w: Option<&Waker>) -> bool {
            *self.1.lock().unwrap() = w.cloned();
            self.0.load(SeqCst)
        }
    }
    let (rib, _) = rib(1, Tuning::default());
    rib.create_table(T0, TableConfig::new("t", NetType::Ip4))
        .unwrap();
    rib.add_proto(ProtoId(1), "p", ProtoClass::Static);
    let s = Arc::new(Stuck::default());
    let mut cfg = ChannelConfig::new(CH, ProtoId(1), "ipv4", T0);
    cfg.labels = Some(s.clone());
    let ch = rib.open_channel(cfg).unwrap();
    let mut i = ch.importer();
    let woken = Arc::new(AtomicU32::new(0));
    let w = woken.clone();
    i.set_waker(Arc::new(move || {
        w.fetch_add(1, SeqCst);
    }));
    assert!(i.flush() && !i.is_blocked());
    s.0.store(true, SeqCst);
    let src = i.source(0);
    i.update(RouteUpdate {
        net: net("10.0.0.0/24"),
        src,
        attrs: Some(Arc::new(route(1, 0, 0, 100))),
    });
    assert!(!i.flush() && i.is_blocked());
    // 路由本身不等
    rib.settle();
    assert_eq!(dump(&rib, T0).len(), 1);
    let wake = s.1.lock().unwrap().clone().unwrap();
    s.0.store(false, SeqCst);
    wake();
    assert_eq!(woken.load(SeqCst), 1);
    assert!(i.flush() && !i.is_blocked());
}

/// 不够分的当作撤销:原来那条也不留;腾出来之后再来就有了。
#[test]
fn a_route_without_a_label_is_a_withdrawal() {
    let (rib, _) = rib(1, Tuning::default());
    rib.create_table(T0, TableConfig::new("t", NetType::Ip4))
        .unwrap();
    rib.add_proto(ProtoId(1), "p", ProtoClass::Static);
    let d = domain(1);
    let l = Lab::new(&d);
    let mut cfg = ChannelConfig::new(CH, ProtoId(1), "ipv4", T0);
    cfg.labels = Some(l.clone());
    let mut i = rib.open_channel(cfg).unwrap().importer();
    let src = i.source(0);
    let mut put = |n: &str, a: Option<RouteAttrs>| {
        let attrs = a.map(Arc::new);
        i.update(RouteUpdate {
            net: net(n),
            src,
            attrs,
        });
        i.flush_wait();
        rib.settle();
        l.pump();
    };
    let (a, b) = ("10.0.0.0/24", "10.0.1.0/24");
    put(b, Some(route(1, 0, 0, 100)));
    put(a, Some(route(1, 2, 0, 100)));
    assert_eq!(dump(&rib, T0).len(), 2);
    put(b, Some(route(1, 2, 0, 100)));
    assert_eq!(dump(&rib, T0).into_keys().collect::<Vec<_>>(), [net(a)]);
    put(a, None);
    put(b, Some(route(1, 2, 0, 100)));
    assert_eq!(dump(&rib, T0).into_keys().collect::<Vec<_>>(), [net(b)]);
    assert_eq!(check(&rib, &l, &d, "末尾"), 1);
}
