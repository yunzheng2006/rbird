//! 标签:下一跳的标签栈、每条路由自己的标签、VPN 的 RD、MPLS 表,存进去、解析、宣告出来都要原样。

mod common;
use common::*;
use rbird_core::*;
use rbird_rib::*;
use std::collections::BTreeMap;
use std::sync::Arc;

const IGP: TableId = TableId(9);

fn rib(shards: usize) -> Rib {
    Rib::new(RibConfig {
        shards,
        ..RibConfig::new(Arc::new(Log::default()))
    })
}
fn chan(rib: &Rib, id: u32, t: TableId) -> Channel {
    rib.add_proto(ProtoId(id), &format!("p{id}"), ProtoClass::Static);
    let mut c = ChannelConfig::new(ChannelId(id), ProtoId(id), "ch", t);
    c.out_filter = FilterSpec::Accept;
    rib.open_channel(c).unwrap()
}
fn hop(gw: &str, labels: &[u32]) -> NextHop {
    let mut h = NextHop::new(Some(gw.parse().unwrap()), IfIndex(1));
    h.labels = labels.iter().map(|l| Label(*l)).collect();
    h
}
fn attrs(dest: Dest) -> RouteAttrs {
    RouteAttrs::new(RtsSource::Static, dest, 100)
}
/// 逐条灌进去,从表里和从导出方各取一遍,都要与 `want` 一致。
fn check(rib: &Rib, t: TableId, given: Vec<(Net, RouteAttrs)>, want: BTreeMap<Net, RouteAttrs>) {
    let mut i = chan(rib, 1, t).importer();
    let src = i.source(0);
    for (net, a) in given {
        let attrs = Some(Arc::new(a));
        i.update(RouteUpdate { net, src, attrs });
    }
    i.flush_wait();
    rib.settle();
    let mut got = BTreeMap::new();
    for n in rib.query(Query::all(t)).unwrap() {
        assert_eq!(n.routes.len(), 1);
        got.insert(n.net, (*n.routes[0].route.attrs).clone());
    }
    assert!(got == want, "表里的不一样");
    let mut e = chan(rib, 2, t).exporter(Arc::new(|| ()));
    e.start();
    let (mut sent, mut v) = (BTreeMap::new(), Vec::new());
    while sent.len() < want.len() {
        rib.settle();
        e.poll(1000, &mut v);
        for x in v.drain(..) {
            if let ExportEvent::Route(c) = x {
                let r = c.new.unwrap();
                // 自带标签的各不相同,不能让内核侧当成同一组下一跳
                assert!(r.attrs.own_labels().is_empty() || c.nh_group.is_none());
                sent.insert(c.net, (*r.attrs).clone());
            }
        }
    }
    assert!(sent == want, "宣告的不一样");
    let one = want.keys().next().unwrap();
    let q = Query {
        pick: Pick::Exact(*one),
        ..Query::all(t)
    };
    assert_eq!(rib.query(q).unwrap().count(), 1);
}

/// 每条路由自带三层标签,都按同一个地址解析:解析结果的标签在外层,自带的接在后面。
#[test]
fn recursive_routes_keep_their_own_labels() {
    for shards in [1, 3] {
        let rib = rib(shards);
        for (t, n) in [(TableId(0), "main"), (IGP, "igp")] {
            rib.create_table(t, TableConfig::new(n, NetType::Ip4))
                .unwrap();
        }
        let mut g = chan(&rib, 8, IGP).importer();
        let src = g.source(0);
        let outer = Dest::Unicast([hop("198.51.100.1", &[16])].into_iter().collect());
        g.update(RouteUpdate {
            net: net("203.0.113.0/24"),
            src,
            attrs: Some(Arc::new(attrs(outer))),
        });
        g.flush_wait();
        rib.settle();
        let (mut given, mut want) = (Vec::new(), BTreeMap::new());
        for k in 0..3000u32 {
            let n = Net::Ip4(Prefix4::masked((0xf000_0000 | k << 8).into(), 24).unwrap());
            // 一部分没有标签,混在一起
            let own: Vec<u32> = match k % 5 {
                0 => vec![],
                _ => vec![1000 + k, 500_000 + k, 0xf_ffff - k],
            };
            let mut a = attrs(Dest::None);
            a.recursive = Some(Arc::new(Recursive {
                table: IGP,
                via: "203.0.113.1".parse().unwrap(),
                ll: None,
                labels: own.iter().map(|l| Label(*l)).collect(),
                flow: None,
            }));
            a.put(AttrCode::MPLS_LABEL, AttrFlags(0), AttrRef::U32(16 + k));
            let mut w = a.clone();
            let all: Vec<u32> = [16].into_iter().chain(own).collect();
            w.dest = Dest::Unicast([hop("198.51.100.1", &all)].into_iter().collect());
            w.igp_metric = 0;
            given.push((n, a));
            want.insert(n, w);
        }
        // 静态路由作 IGP 时没有开销可言
        let metric = {
            let mut i = chan(&rib, 3, TableId(0)).importer();
            let src = i.source(0);
            let (net, a) = given[0].clone();
            let attrs = Some(Arc::new(a));
            i.update(RouteUpdate { net, src, attrs });
            i.flush_wait();
            rib.settle();
            let m = rib
                .query(Query::all(TableId(0)))
                .unwrap()
                .next()
                .unwrap()
                .routes[0]
                .route
                .attrs
                .igp_metric;
            i.update(RouteUpdate {
                net,
                src,
                attrs: None,
            });
            i.flush_wait();
            rib.settle();
            m
        };
        want.values_mut().for_each(|w| w.igp_metric = metric);
        check(&rib, TableId(0), given, want);
    }
}

/// 不经解析的:每条路由的出标签都不同,有的多下一跳各带各的。
#[test]
fn direct_label_stacks() {
    let rib = rib(2);
    rib.create_table(TableId(0), TableConfig::new("mpls", NetType::Mpls))
        .unwrap();
    let mut given = Vec::new();
    for k in 0..3000u32 {
        let mut v = vec![hop("198.51.100.1", &[16 + k, 7, 0xf_ffff - k])];
        if k % 7 == 0 {
            v.push(hop("198.51.100.2", &[16 + k]));
        }
        let mut a = attrs(Dest::multipath(v.into_iter().collect()));
        a.put(
            AttrCode::BGP_MPLS_LABEL_STACK,
            AttrFlags(0),
            AttrRef::Clist(&[k, k + 1, k + 2]),
        );
        given.push((Net::Mpls(k * 300), a));
    }
    check(&rib, TableId(0), given.clone(), given.into_iter().collect());
}

/// 同一前缀、RD 不同就是两条;RD 的各种写法都原样取回。
#[test]
fn route_distinguishers() {
    for v6 in [false, true] {
        let rib = rib(2);
        let t = if v6 { NetType::Vpn6 } else { NetType::Vpn4 };
        rib.create_table(TableId(0), TableConfig::new("vpn", t))
            .unwrap();
        let mut given = Vec::new();
        for k in 0..3000u64 {
            let rd = Rd((k % 3) << 48 | (k % 50) << 32 | k.wrapping_mul(0x9e37_79b9) & 0xffff_ffff);
            let p = (k / 10) as u32;
            let n = match v6 {
                false => Net::Vpn4(
                    rd,
                    Prefix4::masked((0xf000_0000 | p << 8).into(), 24).unwrap(),
                ),
                true => Net::Vpn6(
                    rd,
                    Prefix6::masked((0x2001_0db8 << 96 | u128::from(p) << 80).into(), 48).unwrap(),
                ),
            };
            given.push((
                n,
                attrs(Dest::Unicast(
                    [hop("198.51.100.1", &[16 + p])].into_iter().collect(),
                )),
            ));
        }
        let want: BTreeMap<_, _> = given.iter().cloned().collect();
        assert_eq!(want.len(), 3000);
        check(&rib, TableId(0), given, want);
    }
}
