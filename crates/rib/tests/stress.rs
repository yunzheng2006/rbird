//! 递归下一跳的随机对照,以及多线程压力。
mod common;
use common::*;
use rbird_core::*;
use rbird_rib::*;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering::*};
use std::sync::Arc;

const T2: TableId = TableId(2);

fn peer(id: u32) -> PeerRef {
    PeerRef(Arc::new(BgpPeer {
        proto: ProtoId(id),
        remote_ip: Ipv4Addr::from(0xc000_0200 + id).into(),
        iface: IfIndex(0),
        vrf: None,
        local_as: 64496,
        remote_as: 64496,
        confederation: 0,
        remote_id: RouterId(id),
        rr_cluster_id: 0,
        is_internal: true,
        is_interior: true,
        rr_client: false,
        rs_client: false,
        default_local_pref: 100,
        default_med: 0,
        compare_path_lengths: true,
        med_metric: false,
        igp_metric: true,
        prefer_older: false,
        deterministic_med: false,
    }))
}

/// 一条 IGP 路由:网关末位、度量;`None` 网关表示黑洞。
type Igp = BTreeMap<Net, (Option<u8>, u32)>;

fn resolve(igp: &Igp, ip: IpAddr) -> (Dest, u32) {
    let best = igp
        .iter()
        .filter(|(n, _)| n.covers(&Net::host(ip)))
        .max_by_key(|(n, _)| n.plen());
    match best {
        None => (Dest::Unreachable, 0),
        Some((_, (None, m))) => (Dest::Blackhole, *m),
        Some((_, (Some(g), m))) => (unicast(&format!("198.51.100.{g}")), *m),
    }
}

#[test]
fn recursive_random() {
    let seeds: u64 = std::env::var("MODEL_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(40);
    let from: u64 = std::env::var("MODEL_FROM")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    for seed in from..=seeds {
        let g = &mut Rng(seed * 7_919);
        let tuning = Tuning {
            quantum: 1 + g.below(32) as usize,
            export_batch: 1 + g.below(16) as usize,
            ..Default::default()
        };
        let (rib, _) = rib(1 + (seed % 4) as usize, tuning);
        for t in [T0, T1, T2] {
            rib.create_table(t, TableConfig::new("t", NetType::Ip4))
                .unwrap();
        }
        rib.add_proto(ProtoId(1), "igp", ProtoClass::Static);
        let mut igp = rib
            .open_channel(ChannelConfig::new(ChannelId(1), ProtoId(1), "ipv4", T1))
            .unwrap()
            .importer();
        let mut im: Vec<Importer> = (2..5)
            .map(|i| {
                rib.add_proto(ProtoId(i), &format!("b{i}"), ProtoClass::Bgp);
                rib.open_channel(ChannelConfig::new(ChannelId(i), ProtoId(i), "ipv4", T0))
                    .unwrap()
                    .importer()
            })
            .collect();
        let peers: Vec<PeerRef> = (2..5).map(peer).collect();
        rib.add_proto(ProtoId(9), "pipe", ProtoClass::Pipe);
        rib.open_pipe(PipeConfig {
            proto: ProtoId(9),
            router_id: RouterId(0),
            primary: ChannelId(10),
            primary_table: T0,
            peer: ChannelId(11),
            peer_table: T2,
            import: FilterSpec::Reject,
            export: FilterSpec::Accept,
            import_limit: None,
            export_limit: None,
            trace_routes: false,
            trace_filters: false,
        })
        .unwrap();
        rib.add_proto(ProtoId(8), "out", ProtoClass::Kernel);
        let mut c = ChannelConfig::new(ChannelId(8), ProtoId(8), "ipv4", T0);
        c.out_filter = FilterSpec::Accept;
        let mut ex = rib.open_channel(c).unwrap().exporter(no_waker());
        ex.start();
        let mut seen = Peer::default();

        let mut model_igp = Igp::new();
        let mut model: BTreeMap<Net, HashMap<usize, Ipv4Addr>> = BTreeMap::new();
        let hosts: Vec<Ipv4Addr> = (0..8).map(|k| Ipv4Addr::new(203, 0, 113, k * 16)).collect();
        for step in 0..150 {
            for _ in 0..g.below(4) {
                let l = [24, 26, 28, 32, 0][g.below(5) as usize];
                let h = hosts[g.below(8) as usize];
                let n = Net::Ip4(Prefix4::masked(h, l).unwrap());
                let src = igp.source(0);
                let a = g.chance(65).then(|| {
                    let gw = g.chance(90).then(|| 1 + g.below(3) as u8);
                    let m = g.below(4) as u32;
                    model_igp.insert(n, (gw, m));
                    let mut a = attrs(100, &format!("198.51.100.{}", gw.unwrap_or(1)));
                    if gw.is_none() {
                        a.dest = Dest::Blackhole;
                    }
                    a.put(AttrCode::IGP_METRIC, AttrFlags::NONE, AttrRef::U32(m));
                    Arc::new(a)
                });
                if a.is_none() {
                    model_igp.remove(&n);
                }
                igp.update(RouteUpdate {
                    net: n,
                    src,
                    attrs: a,
                });
            }
            igp.flush_wait();
            for _ in 0..g.below(6) {
                let k = g.below(3) as usize;
                let n = net(&format!("10.0.{}.0/24", g.below(20)));
                let src = im[k].source(0);
                let a = g.chance(75).then(|| {
                    let h = hosts[g.below(8) as usize];
                    model.entry(n).or_default().insert(k, h);
                    let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::None, 100);
                    a.bgp = Some(peers[k].clone());
                    a.recursive = Some(Arc::new(Recursive {
                        table: T1,
                        via: h.into(),
                        ll: None,
                        labels: Default::default(),
                        flow: None,
                    }));
                    Arc::new(a)
                });
                if a.is_none() {
                    model.entry(n).or_default().remove(&k);
                }
                im[k].update(RouteUpdate {
                    net: n,
                    src,
                    attrs: a,
                });
                im[k].flush_wait();
            }
            if g.chance(70) {
                continue;
            }
            seen.apply(collect(&rib, &mut ex));
            let (t0, t2) = (dump(&rib, T0), dump(&rib, T2));
            model.retain(|_, m| !m.is_empty());
            assert!(t0.keys().eq(model.keys()), "种子 {seed} 第 {step} 步");
            for (n, m) in &model {
                // 次序唯一:先看能不能到,再看开销,最后看路由器号
                let best = m
                    .iter()
                    .map(|(k, h)| {
                        let (d, c) = resolve(&model_igp, (*h).into());
                        (d == Dest::Unreachable, c, *k, d)
                    })
                    .min_by_key(|x| (x.0, x.1, x.2))
                    .unwrap();
                let what = format!("种子 {seed} 第 {step} 步 {n}");
                let r = &t0[n][0];
                let all: Vec<_> = t0[n]
                    .iter()
                    .map(|r| {
                        let via = r.attrs.recursive.as_ref().map(|x| x.via);
                        (
                            r.src.proto.0,
                            via,
                            r.attrs.igp_metric,
                            r.attrs.dest.as_str(),
                        )
                    })
                    .collect();
                assert_eq!(
                    r.src.proto.0 as usize,
                    best.2 + 2,
                    "{what}\n表里 {all:?}\n模型 {m:?}\nIGP {model_igp:?}"
                );
                assert_eq!(
                    (&r.attrs.dest, r.attrs.igp_metric),
                    (&best.3, best.1),
                    "{what}"
                );
                assert_eq!(t0[n].len(), m.len());
                let e = &seen.have[&(*n, 0)];
                assert_eq!((e.src, &*e.attrs), (r.src, &*r.attrs), "{what} 导出");
                // 经 pipe 的副本逐条相同,只是不再递归
                assert_eq!(t2[n].len(), m.len());
                for c in &t2[n] {
                    let o = t0[n].iter().find(|o| o.src == c.src).unwrap();
                    assert!(c.attrs.recursive.is_none());
                    assert_eq!(
                        (&c.attrs.dest, c.attrs.igp_metric),
                        (&o.attrs.dest, o.attrs.igp_metric),
                        "{what} pipe"
                    );
                }
            }
            assert_eq!(seen.have.len(), model.len());
        }
        assert!(rib.next_hops() <= 8);
    }
}

/// 四个线程同时往同样的前缀上写,两个慢读者,中途反复刷新、重发、查询;
/// 停下来之后,表、对端看到的、统计都要与各写者自己记的一致。
#[test]
fn concurrent_writers() {
    let tuning = Tuning {
        inbox_limit: 256,
        inbox_bytes: 256 << 10,
        import_batch: 16,
        export_window: 2,
        export_batch: 16,
        quantum: 64,
        direct: 8,
        max_missing: 5,
        max_recheck: 0,
    };
    let (rib, log) = rib(4, tuning);
    let rib = Arc::new(rib);
    rib.create_table(T0, TableConfig::new("t", NetType::Ip4))
        .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let mut writers = Vec::new();
    for w in 0..4u32 {
        rib.add_proto(ProtoId(w), &format!("w{w}"), ProtoClass::Static);
        let mut im = rib
            .open_channel(ChannelConfig::new(ChannelId(w), ProtoId(w), "ipv4", T0))
            .unwrap()
            .importer();
        let owed = rib.owed();
        writers.push(std::thread::spawn(move || {
            let g = &mut Rng(w as u64 + 99);
            let mut mine: BTreeMap<Net, u16> = BTreeMap::new();
            let mut owed = owed;
            let src = im.source(0);
            let put = |im: &mut Importer, mine: &mut BTreeMap<Net, u16>, n, p: Option<u16>| {
                match p {
                    Some(p) => mine.insert(n, p),
                    None => mine.remove(&n),
                };
                im.update(RouteUpdate {
                    net: n,
                    src,
                    // 优先级各写者不重,最优唯一
                    attrs: p.map(|p| Arc::new(attrs(p * 4 + w as u16, "198.51.100.1"))),
                });
            };
            for round in 0..40 {
                for _ in 0..2000 {
                    let n = net(&format!("10.{}.{}.0/24", g.below(8), g.below(256)));
                    let p = g.chance(80).then(|| g.below(1000) as u16);
                    put(&mut im, &mut mine, n, p);
                    // 零散地送,自己当场处理;有时忘了处理,由别的路径兜着
                    if g.chance(20) {
                        im.flush_direct(&mut owed);
                        if g.chance(80) {
                            owed.settle();
                        }
                    }
                }
                im.flush_wait();
                if round % 10 == w as usize {
                    im.op(ChannelOp::RefreshBegin);
                    let keep: Vec<_> = mine.iter().map(|(n, p)| (*n, *p)).collect();
                    mine.clear();
                    for (n, p) in keep {
                        if g.chance(50) {
                            put(&mut im, &mut mine, n, Some(p));
                        }
                    }
                    im.op(ChannelOp::RefreshEnd);
                }
            }
            im.flush_wait();
            mine
        }));
    }
    let mut readers = Vec::new();
    for r in 0..2u32 {
        let id = 10 + r;
        rib.add_proto(ProtoId(id), "r", ProtoClass::Static);
        let mut c = ChannelConfig::new(ChannelId(id), ProtoId(id), "ipv4", T0);
        c.out_filter = FilterSpec::Accept;
        let mut e = rib.open_channel(c).unwrap().exporter(no_waker());
        let stop = stop.clone();
        readers.push(std::thread::spawn(move || {
            let g = &mut Rng(r as u64 + 5);
            let mut p = Peer::default();
            e.start();
            while !stop.load(Acquire) || e.has_pending() {
                let mut v = Vec::new();
                e.poll(64, &mut v);
                p.apply(v);
                if g.chance(1) {
                    e.refeed();
                }
                std::thread::sleep(std::time::Duration::from_micros(g.below(200)));
            }
            (p, e)
        }));
    }
    let q = {
        let (rib, stop) = (rib.clone(), stop.clone());
        std::thread::spawn(move || {
            let mut n = 0;
            while !stop.load(Acquire) {
                n += rib.query(Query::all(T0)).unwrap().take(500).count();
            }
            n
        })
    };
    let finals: Vec<BTreeMap<Net, u16>> = writers.into_iter().map(|t| t.join().unwrap()).collect();
    rib.settle();
    stop.store(true, Release);
    q.join().unwrap();
    let mut want: BTreeMap<Net, Vec<u16>> = BTreeMap::new();
    for (w, m) in finals.iter().enumerate() {
        for (n, p) in m {
            want.entry(*n).or_default().push(p * 4 + w as u16);
        }
        let s = rib.channel_stats(ChannelId(w as u32)).unwrap();
        assert_eq!(s.imp_routes as usize, m.len());
    }
    let have = dump(&rib, T0);
    assert!(have.keys().eq(want.keys()));
    for (n, v) in &mut want {
        v.sort_unstable();
        let mut h: Vec<u16> = have[n].iter().map(|r| r.attrs.preference).collect();
        assert_eq!(h[0], *v.last().unwrap());
        h.sort_unstable();
        assert_eq!(&h, v);
    }
    for t in readers {
        let (mut p, mut e) = t.join().unwrap();
        p.apply(collect(&rib, &mut e));
        assert_eq!(p.have.len(), want.len());
        for ((n, _), r) in &p.have {
            assert_eq!(r.attrs.preference, *want[n].last().unwrap());
        }
        assert!(p.feeds.last().unwrap().1);
    }
    let pref: u32 = (0..4)
        .map(|w| rib.channel_stats(ChannelId(w)).unwrap().pref_routes)
        .sum();
    assert_eq!(pref as usize, want.len());
    assert!(log.warns.lock().unwrap().is_empty());
}
