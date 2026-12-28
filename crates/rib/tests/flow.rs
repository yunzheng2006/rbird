//! flowspec 规则在路由表里来去:只有进了表的留在共用的规则表里;被过滤、被上限挡下、被撤掉的当场没有。
//! 几张表、导出的一方手里的都算占着,撤销送到之前正文一直在。

mod common;
use common::*;
use rbird_core::flow::*;
use rbird_core::*;
use rbird_rib::*;
use std::sync::Arc;

const T: TableId = TableId(7);

fn rule(k: u32) -> Flow {
    let mut b = Builder::default();
    b.prefix(ty::DST, "198.51.100.0".parse().unwrap(), 24, 0);
    b.ops(ty::DPORT, &[(OP_EQ, k)]);
    b.finish(false).unwrap()
}
fn open(rib: &Rib, id: u32, f: impl FnOnce(&mut ChannelConfig)) -> Channel {
    rib.add_proto(ProtoId(id), &format!("p{id}"), ProtoClass::Bgp);
    let mut c = ChannelConfig::new(ChannelId(id), ProtoId(id), "flow4", T);
    f(&mut c);
    rib.open_channel(c).unwrap()
}
fn put(i: &mut Importer, k: u32, on: bool) {
    let src = i.source(0);
    let a = RouteAttrs::new(RtsSource::Bgp, Dest::None, 100);
    let (net, _pin) = rule(k).into_net().unwrap();
    let attrs = on.then(|| Arc::new(a));
    i.update(RouteUpdate { net, src, attrs });
}
fn kept(r: std::ops::Range<u32>) -> usize {
    r.filter(|k| rule(*k).known().is_some()).count()
}

#[test]
fn only_rules_in_a_table_stay() {
    let (rib, _) = rib(3, Tuning::default());
    rib.create_table(T, TableConfig::new("f4", NetType::Flow4))
        .unwrap();
    // 对端灌一万条,全被过滤掉
    let c = open(&rib, 1, |c| c.in_filter = FilterSpec::Reject);
    let mut i = c.importer();
    for k in 0..10_000 {
        put(&mut i, k, true);
    }
    i.flush_wait();
    rib.settle();
    assert_eq!(kept(0..10_000), 0);

    // 上限 100 条,多的挡下
    let c = open(&rib, 2, |c| {
        c.limits.import = Some(Limit {
            max: 100,
            action: LimitAction::Block,
        })
    });
    let mut i = c.importer();
    for k in 10_000..20_000 {
        put(&mut i, k, true);
    }
    i.flush_wait();
    rib.settle();
    let n = kept(10_000..20_000);
    assert_eq!((n, dump(&rib, T).len()), (100, 100));

    // 撤掉、整个清空之后一条不剩
    for k in 10_000..20_000 {
        put(&mut i, k, k % 2 == 0);
    }
    i.flush_wait();
    rib.settle();
    assert_eq!(kept(10_000..20_000), dump(&rib, T).len());
    i.op(ChannelOp::Flush);
    i.flush_wait();
    rib.settle();
    assert_eq!((kept(10_000..20_000), dump(&rib, T).len()), (0, 0));
}

/// 表里已经没有了,导出的一方还没取走撤销:正文还在,取走、用完才没有。
#[test]
fn a_rule_outlives_the_table_until_its_withdrawal_is_taken() {
    let (rib, _) = rib(1, Tuning::default());
    rib.create_table(T, TableConfig::new("f4", NetType::Flow4))
        .unwrap();
    let a = open(&rib, 1, |_| {});
    let b = open(&rib, 2, |c| c.out_filter = FilterSpec::Accept);
    let mut i = a.importer();
    let mut e = b.exporter(no_waker());
    e.start();
    put(&mut i, 30_001, true);
    i.flush_wait();
    let first = collect(&rib, &mut e);
    let sent = |v: &[ExportEvent]| {
        let r = |e: &&ExportEvent| matches!(e, ExportEvent::Route(c) if c.new.is_some());
        v.iter().filter(r).count()
    };
    assert_eq!(sent(&first), 1, "{first:?}");
    drop(first);
    put(&mut i, 30_001, false);
    i.flush_wait();
    rib.settle();
    assert_eq!((dump(&rib, T).len(), kept(30_001..30_002)), (0, 1));
    let v = collect(&rib, &mut e);
    let [ExportEvent::Route(c)] = &v[..] else {
        panic!("{v:?}");
    };
    assert_eq!(c.net.to_string(), rule(30_001).to_string());
    drop(v);
    assert_eq!(kept(30_001..30_002), 0);
}
