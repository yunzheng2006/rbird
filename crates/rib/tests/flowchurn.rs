//! 导出的一方堵住不取,别人不停地加新规则、再撤掉:没送过就没了的当场忘掉,规则表不涨;送过的撤销一条不少。
//! 单独一个文件:要数全进程共用的规则表。

mod common;
use common::*;
use rbird_core::flow::*;
use rbird_core::*;
use rbird_rib::*;
use std::sync::Arc;

const T: TableId = TableId(7);

fn rule(k: u32) -> (Net, FlowPin) {
    let mut b = Builder::default();
    b.prefix(ty::DST, "198.51.100.0".parse().unwrap(), 24, 0);
    b.ops(ty::DPORT, &[(OP_EQ, k)]);
    b.finish(false).unwrap().into_net().unwrap()
}
fn put(i: &mut Importer, r: std::ops::Range<u32>, on: bool) {
    let src = i.source(0);
    for k in r {
        let (net, _pin) = rule(k);
        let a = RouteAttrs::new(RtsSource::Bgp, Dest::None, 100);
        let attrs = on.then(|| Arc::new(a));
        i.update(RouteUpdate { net, src, attrs });
    }
    i.flush_wait();
}

#[test]
fn a_stuck_reader_does_not_keep_rules_that_came_and_went() {
    for mode in [ExportMode::Optimal, ExportMode::Any] {
        let (rib, _) = rib(2, Tuning::default());
        rib.create_table(T, TableConfig::new("f4", NetType::Flow4))
            .unwrap();
        let open = |id: u32| {
            rib.add_proto(ProtoId(id), &format!("p{id}"), ProtoClass::Bgp);
            let mut c = ChannelConfig::new(ChannelId(id), ProtoId(id), "flow4", T);
            c.mode = mode;
            c.out_filter = FilterSpec::Accept;
            rib.open_channel(c).unwrap()
        };
        let mut i = open(1).importer();
        let mut e = open(2).exporter(no_waker());
        e.start();
        let mut p = Peer::default();
        put(&mut i, 0..200, true);
        p.apply(collect(&rib, &mut e));
        assert_eq!(p.have.len(), 200);

        // 从这里起不取。先塞满窗口
        put(&mut i, 1_000..21_000, true);
        rib.settle();
        put(&mut i, 1_000..21_000, false);
        rib.settle();
        let full = flows().size().0;
        for round in 1..=40u32 {
            let r = round * 100_000..round * 100_000 + 5_000;
            put(&mut i, r.clone(), true);
            rib.settle();
            put(&mut i, r, false);
            rib.settle();
        }
        let now = flows().size().0;
        println!("{mode:?}:塞满时 {full} 条,又来去二十万条之后 {now} 条");
        assert!(now <= full + 100, "{full} {now}");
        // 送过的撤一半,再留几条新的
        put(&mut i, 0..100, false);
        put(&mut i, 500..520, true);
        p.apply(collect(&rib, &mut e));
        let mut got: Vec<_> = p.have.keys().map(|k| k.0.to_string()).collect();
        got.sort();
        let left: Vec<_> = (100..200).chain(500..520).map(rule).collect();
        let mut want: Vec<_> = left.iter().map(|r| r.0.to_string()).collect();
        want.sort();
        assert_eq!(got, want);
        drop(p);
        i.op(ChannelOp::Flush);
        i.flush_wait();
        collect(&rib, &mut e);
        drop(left);
        assert!(flows().size().0 <= 200, "{}", flows().size().0);
    }
}

/// 普通前缀也一样:读的一方堵着,别人不停换新前缀再撤,表里不攒下空着的前缀。
#[test]
fn a_stuck_reader_does_not_keep_prefixes_that_came_and_went() {
    for mode in [ExportMode::Optimal, ExportMode::Any, ExportMode::Accepted] {
        let (rib, _) = rib(2, Tuning::default());
        let mut t = TableConfig::new("t6", NetType::Ip6);
        t.sorted = mode == ExportMode::Accepted;
        rib.create_table(T, t).unwrap();
        let open = |id: u32| {
            rib.add_proto(ProtoId(id), &format!("p{id}"), ProtoClass::Bgp);
            let mut c = ChannelConfig::new(ChannelId(id), ProtoId(id), "ipv6", T);
            c.mode = mode;
            c.out_filter = FilterSpec::Accept;
            rib.open_channel(c).unwrap()
        };
        let mut i = open(1).importer();
        let mut e = open(2).exporter(no_waker());
        e.start();
        let nth = |k: u32| {
            let a = (0x2001_0db8_u128 << 96) | (u128::from(k) << 64);
            Net::Ip6(Prefix6::masked(a.into(), 64).unwrap())
        };
        let put = |i: &mut Importer, r: std::ops::Range<u32>, on: bool| {
            let src = i.source(0);
            for k in r {
                let attrs = on.then(|| Arc::new(attrs(100, "2001:db8:ffff::1")));
                i.update(RouteUpdate {
                    net: nth(k),
                    src,
                    attrs,
                });
            }
            i.flush_wait();
        };
        let size = || {
            rib.settle();
            rib.held_nets(T)
        };
        let mut p = Peer::default();
        put(&mut i, 0..200, true);
        p.apply(collect(&rib, &mut e));
        put(&mut i, 1_000..21_000, true);
        size();
        put(&mut i, 1_000..21_000, false);
        let full = size();
        for round in 1..=40u32 {
            let r = round * 100_000..round * 100_000 + 5_000;
            put(&mut i, r.clone(), true);
            size();
            put(&mut i, r, false);
        }
        let now = size();
        println!("{mode:?}:塞满时 {full} 个前缀,又来去二十万个之后 {now} 个");
        assert!(now <= full + 100, "{mode:?} {full} {now}");
        put(&mut i, 0..100, false);
        put(&mut i, 500..520, true);
        p.apply(collect(&rib, &mut e));
        let got: Vec<_> = p.have.keys().map(|k| k.0).collect();
        let want: Vec<_> = (100..200).chain(500..520).map(nth).collect();
        assert_eq!(got, want, "{mode:?}");
        assert_eq!(size(), 120);
    }
}
