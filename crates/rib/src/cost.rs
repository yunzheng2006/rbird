//! 零散更新在路由表里要花多少:单线程一步一步推,分导入、入表选路、取出三段计时。
//!
//! 形状照整机基准:两路 iBGP 全表,一个 iBGP 邻居每次改一两条,三个 eBGP 邻居接收,一条 pipe。
//! 平时不跑。数指令用 `compat/bench/rib_small.py`(要有 valgrind),和记着的基线比,多了 3% 就报错。
//! 直接跑给出的是时间,受别的任务影响,只能在同一次里前后比较:
//! `cargo test --release -p rbird-rib --lib cost -- --ignored --nocapture`

use crate::mailbox::Taken;
use crate::rib::RibConfig;
use crate::shard::{Next, Shard};
use crate::*;
use rbird_core::*;
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Quiet;
impl RibHooks for Quiet {
    fn warn(&self, m: &str) {
        panic!("{m}");
    }
    fn limit_hit(&self, _: ChannelId, _: LimitDir, _: Limit) {}
    fn flushed(&self, _: ChannelId) {}
    fn roa_changed(&self, _: TableId) {}
}

struct Rule(&'static str, fn(&mut Route) -> bool);
impl RouteFilter for Rule {
    fn run(&self, _: &FilterCtx<'_>, r: &mut Route) -> Verdict {
        match (self.1)(r) {
            true => Verdict::Accept,
            false => Verdict::Reject,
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
fn rule(name: &'static str, f: fn(&mut Route) -> bool) -> FilterSpec {
    FilterSpec::Filter(Arc::new(Rule(name, f)))
}

struct Policy {
    me: ProtoId,
    internal: bool,
}
impl ExportPolicy for Policy {
    fn preexport(&self, r: &Route) -> PreExport {
        match self.never(r.src.proto, r.attrs.bgp.as_ref()) {
            true => PreExport::Reject,
            false => PreExport::Process,
        }
    }
    fn never(&self, src: ProtoId, peer: Option<&PeerRef>) -> bool {
        src == self.me || self.internal && peer.is_some_and(|p| p.is_internal)
    }
}

fn peer(id: u32) -> PeerRef {
    PeerRef(Arc::new(BgpPeer {
        proto: ProtoId(id),
        remote_ip: std::net::Ipv4Addr::from(0xc000_0200 + id).into(),
        iface: IfIndex(0),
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

fn attrs(p: &PeerRef, via: &Arc<Recursive>, pref: u32, x: u32) -> Arc<RouteAttrs> {
    let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::None, 100);
    a.bgp = Some(p.clone());
    a.recursive = Some(via.clone());
    let t = AttrFlags(0x40);
    a.put(AttrCode::BGP_ORIGIN, t, AttrRef::U32(0));
    let hops = 1 + x % 4;
    let mut path = vec![2, hops as u8 + 1];
    for k in 0..=hops {
        path.extend((4_200_000_000 + (x * 7 + k) % 60_000).to_be_bytes());
    }
    a.put(AttrCode::BGP_AS_PATH, t, AttrRef::AsPath(&path));
    let gw = std::net::Ipv4Addr::new(203, 0, 113, 1).into();
    a.put(AttrCode::BGP_NEXT_HOP, t, AttrRef::NextHop(gw, None));
    a.put(AttrCode::BGP_LOCAL_PREF, t, AttrRef::U32(pref));
    let list: Vec<u32> = (0..x % 6).map(|k| x.wrapping_mul(97 + k)).collect();
    if !list.is_empty() {
        a.put(AttrCode::BGP_COMMUNITY, t, AttrRef::Clist(&list));
    }
    let own = [[64496, 1, 7]];
    a.put(AttrCode::BGP_LARGE_COMMUNITY, t, AttrRef::Lclist(&own));
    Arc::new(a)
}
fn net(k: u32) -> Net {
    let p = Prefix4::masked((0xf000_0000 | k << 8).into(), 24).unwrap();
    Net::Ip4(p)
}

// 三段各是一个不内联的函数,数指令的工具按名字找它们。

#[inline(never)]
fn cost_import(i: &mut Importer, src: RouteSrc, nets: &[u32], a: Option<Arc<RouteAttrs>>) {
    for n in nets {
        let attrs = a.clone();
        i.update(RouteUpdate {
            net: net(*n),
            src,
            attrs,
        });
    }
    drop(a);
    i.flush();
}
#[inline(never)]
fn cost_table(rib: &Rib, s: &mut Shard, buf: &mut Taken<Urgent, Msg>) {
    turn(rib, s, buf);
}
#[inline(never)]
fn cost_export(exp: &mut [Exporter], events: &mut Vec<ExportEvent>) -> usize {
    for e in exp {
        e.poll(256, events);
    }
    let n = events.len();
    events.clear();
    n
}

/// 推到没事可做。
fn turn(rib: &Rib, s: &mut Shard, buf: &mut Taken<Urgent, Msg>) {
    let mb = rib.mailbox(0);
    loop {
        buf.urgent.clear();
        buf.main.clear();
        mb.take(buf, 1024, false);
        if s.step(buf) == Next::Idle && mb.load() == 0 {
            return;
        }
    }
}
type Urgent = crate::wave::Tagged<crate::shard::Urgent>;
type Msg = crate::wave::Tagged<crate::shard::Msg>;

#[test]
#[ignore = "测速"]
fn small_updates() {
    const N: u32 = 40_000;
    const HOT: u32 = 20_000;
    let (rib, mut s) = Rib::by_hand(RibConfig::new(Arc::new(Quiet)));
    let mut buf = Taken::default();
    rib.register_ops(ProtoClass::Bgp, Arc::new(rbird_bgp_types::select::BgpOps));
    let (main, igp, some) = (TableId(0), TableId(1), TableId(2));
    for (t, n) in [(main, "master4"), (igp, "igp4"), (some, "some4")] {
        rib.create_table(t, TableConfig::new(n, NetType::Ip4))
            .unwrap();
    }
    rib.add_proto(ProtoId(9), "p", ProtoClass::Pipe);
    rib.open_pipe(PipeConfig {
        proto: ProtoId(9),
        router_id: RouterId(1),
        primary: ChannelId(20),
        primary_table: main,
        peer: ChannelId(21),
        peer_table: some,
        import: FilterSpec::Reject,
        export: rule("some", |r| r.net.plen() == 26),
        import_limit: None,
        export_limit: None,
        trace_routes: false,
        trace_filters: false,
    })
    .unwrap();
    let chan = |id: u32, internal: bool, out: FilterSpec| {
        rib.add_proto(ProtoId(id), &format!("b{id}"), ProtoClass::Bgp);
        let mut c = ChannelConfig::new(ChannelId(id), ProtoId(id), "ipv4", main);
        c.out_filter = out;
        c.policy = Arc::new(Policy {
            me: ProtoId(id),
            internal,
        });
        rib.open_channel(c).unwrap()
    };
    let core: Vec<_> = (1..4).map(|k| chan(k, true, FilterSpec::Reject)).collect();
    let to_peer = || {
        rule("to_peer", |r| {
            let a = Arc::make_mut(&mut r.attrs);
            a.put(AttrCode::BGP_MED, AttrFlags(0x80), AttrRef::U32(0));
            true
        })
    };
    let out: Vec<_> = (4..7).map(|k| chan(k, false, to_peer())).collect();
    rib.add_proto(ProtoId(8), "static", ProtoClass::Static);
    let c = ChannelConfig::new(ChannelId(8), ProtoId(8), "ipv4", igp);
    let mut st = rib.open_channel(c).unwrap().importer();
    let src = st.source(0);
    let hop = Dest::Unicast(smallvec::smallvec![NextHop::new(
        Some(std::net::Ipv4Addr::new(198, 51, 100, 1).into()),
        IfIndex(1),
    )]);
    st.update(RouteUpdate {
        net: Net::Ip4(Prefix4::new([203, 0, 113, 0].into(), 24).unwrap()),
        src,
        attrs: Some(Arc::new(RouteAttrs::new(RtsSource::Static, hop, 200))),
    });
    st.flush();
    turn(&rib, &mut s, &mut buf);
    let via = Arc::new(Recursive {
        table: igp,
        via: std::net::Ipv4Addr::new(203, 0, 113, 1).into(),
        ll: None,
        labels: Default::default(),
    });
    let mut exp: Vec<_> = core
        .iter()
        .chain(&out)
        .map(|c| {
            let mut e = c.exporter(Arc::new(|| ()));
            e.start();
            e
        })
        .collect();
    let mut events = Vec::new();
    let peers: Vec<_> = (0..4).map(peer).collect();
    let mut im: Vec<_> = core.iter().map(Channel::importer).collect();
    for p in 0..2usize {
        let src = im[p].source(0);
        let mut a = attrs(&peers[p + 1], &via, 100, 0);
        for k in 0..N {
            if k % 5 == 0 {
                a = attrs(&peers[p + 1], &via, 100, k);
            }
            let attrs = Some(a.clone());
            im[p].update(RouteUpdate {
                net: net(k),
                src,
                attrs,
            });
            if k % 256 == 0 {
                im[p].flush();
                // 下一跳由另一个线程解析
                std::thread::sleep(Duration::from_millis((k == 0) as u64 * 20));
                turn(&rib, &mut s, &mut buf);
                exp.iter_mut()
                    .for_each(|e| while e.poll(4096, &mut events) {});
                events.clear();
                turn(&rib, &mut s, &mut buf);
            }
        }
        im[p].flush();
        turn(&rib, &mut s, &mut buf);
    }
    let i = &mut im[2];
    let src = i.source(0);
    let mut x = 1u32;
    let mut rnd = move |n: u32| {
        x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
        (x >> 8) % n
    };
    let mut best = [Duration::MAX; 3];
    let mut sent = 0;
    const ROUND: u32 = 2000;
    // 数指令时一轮就够:模拟执行慢几十倍,而且每次都一样
    let rounds = if std::env::var_os("ONCE").is_some() {
        1
    } else {
        30
    };
    for _ in 0..rounds {
        let todo: Vec<_> = (0..ROUND)
            .map(|_| {
                let nets: Vec<u32> = (0..[1, 1, 1, 2, 4][rnd(5) as usize])
                    .map(|_| rnd(HOT))
                    .collect();
                let pref = if rnd(3) == 0 { 50 } else { 300 };
                let y = rnd(1 << 20);
                (nets, (rnd(10) > 0).then(|| attrs(&peers[3], &via, pref, y)))
            })
            .collect();
        let mut sum = [Duration::ZERO; 3];
        for (nets, a) in todo {
            let t0 = Instant::now();
            cost_import(i, src, &nets, a);
            let t1 = Instant::now();
            cost_table(&rib, &mut s, &mut buf);
            let t2 = Instant::now();
            sent += cost_export(&mut exp, &mut events);
            let t3 = Instant::now();
            for (s, d) in sum.iter_mut().zip([t1 - t0, t2 - t1, t3 - t2]) {
                *s += d;
            }
        }
        for (b, s) in best.iter_mut().zip(sum) {
            *b = (*b).min(s / ROUND);
        }
    }
    assert!(sent > 0);
    println!(
        "每条更新:导入 {:?},入表选路 {:?},取出 {:?}",
        best[0], best[1], best[2]
    );
}

#[inline(never)]
fn cost_bulk(rib: &Rib, s: &mut Shard, buf: &mut Taken<Urgent, Msg>) {
    // 写得与 `cost_table` 不同,编译器才不会把两个并成一个
    turn(std::hint::black_box(rib), s, buf);
}

/// 几路对端各送一张大表,只进表不往外发:装入、整表换一遍属性、断开清空、重新送来,各段里
#[inline(never)]
fn cost_bulk_cool(s: &mut Shard) {
    s.cool_all();
}

/// 分片线程每条路由花多少。`NETS`、`PEERS` 改规模;`PHASE` 只让这一段走 `cost_bulk`,给数指令用。
/// `COOL=1`:每段之前先把属性都压了(平常是放够时候、闲下来才压),`PHASE=9` 数的就是压这一步。
#[test]
#[ignore = "测速"]
fn whole_tables() {
    let var = |k: &str, d: u32| {
        let v = std::env::var(k).ok().and_then(|v| v.parse().ok());
        v.unwrap_or(d)
    };
    let (n, peers, only) = (var("NETS", 60_000), var("PEERS", 5), var("PHASE", 99));
    let (rib, mut s) = Rib::by_hand(RibConfig::new(Arc::new(Quiet)));
    let mut buf = Taken::default();
    rib.register_ops(ProtoClass::Bgp, Arc::new(rbird_bgp_types::select::BgpOps));
    let (main, igp) = (TableId(0), TableId(1));
    for (t, n) in [(main, "master4"), (igp, "igp4")] {
        rib.create_table(t, TableConfig::new(n, NetType::Ip4))
            .unwrap();
    }
    let chans: Vec<_> = (1..=peers)
        .map(|id| {
            rib.add_proto(ProtoId(id), &format!("b{id}"), ProtoClass::Bgp);
            let mut c = ChannelConfig::new(ChannelId(id), ProtoId(id), "ipv4", main);
            c.out_filter = FilterSpec::Reject;
            rib.open_channel(c).unwrap()
        })
        .collect();
    let who: Vec<_> = (1..=peers).map(peer).collect();
    let mut im: Vec<_> = chans.iter().map(Channel::importer).collect();
    let direct = |p: &PeerRef, k: u32, med: u32| {
        let via = Arc::new(Recursive {
            table: igp,
            via: std::net::Ipv4Addr::new(203, 0, 113, 1).into(),
            ll: None,
            labels: Default::default(),
        });
        let mut a = Arc::unwrap_or_clone(attrs(p, &via, 100, k));
        a.recursive = None;
        a.dest = Dest::Unicast(smallvec::smallvec![NextHop::new(
            Some(p.remote_ip),
            IfIndex(1)
        )]);
        a.put(AttrCode::BGP_MED, AttrFlags(0x80), AttrRef::U32(med));
        Arc::new(a)
    };
    let cool = var("COOL", 0) > 0;
    let mut out = String::new();
    let mut step = |rib: &Rib, s: &mut Shard, phase: u32, sum: &mut Duration| {
        let t = Instant::now();
        match phase == only {
            true => cost_bulk(rib, s, &mut buf),
            false => turn(rib, s, &mut buf),
        }
        *sum += t.elapsed();
    };
    let steps = ["装入", "换属性", "再换一次", "清空", "重新装入"];
    for (phase, name) in (0..).zip(steps) {
        let mut sum = Duration::ZERO;
        if cool && phase > 0 {
            // 上一段的属性都放够了时候:先压掉,单独计时
            let t = Instant::now();
            match only == 9 {
                true => cost_bulk_cool(&mut s),
                false => s.cool_all(),
            }
            let each = t.elapsed().as_nanos() as u64 / (n * peers) as u64;
            out += &format!("(压 {each}) ");
        }
        if name == "清空" {
            for i in &mut im {
                i.op(ChannelOp::Flush);
            }
            step(&rib, &mut s, phase, &mut sum);
        } else {
            let mut last = vec![None; peers as usize];
            let mut at = 0;
            while at < n {
                let to = (at + 256).min(n);
                for ((i, p), last) in im.iter_mut().zip(&who).zip(&mut last) {
                    let src = i.source(0);
                    for k in at..to {
                        // 平均四条前缀一份属性
                        if last.is_none() || k.wrapping_mul(0x9e37_79b1) >> 30 == 0 {
                            *last = Some(direct(p, k, phase));
                        }
                        i.update(RouteUpdate {
                            net: net(k),
                            src,
                            attrs: last.clone(),
                        });
                    }
                    i.flush();
                }
                step(&rib, &mut s, phase, &mut sum);
                at = to;
            }
        }
        let each = sum.as_nanos() as u64 / (n * peers) as u64;
        out += &format!("{name} {each} ");
    }
    println!("分片线程每条路由(纳秒):{out}");
}
