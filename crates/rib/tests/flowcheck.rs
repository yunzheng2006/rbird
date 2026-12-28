//! flowspec 规则的来源校验:照单播表定,单播表变了跟着变。

mod common;
use common::*;
use rbird_core::flow::*;
use rbird_core::*;
use rbird_rib::*;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

const T: TableId = TableId(1);
const F: TableId = TableId(7);

fn open(rib: &Rib, id: u32, t: TableId, kind: &str) -> Channel {
    rib.add_proto(ProtoId(id), &format!("p{id}"), ProtoClass::Bgp);
    rib.open_channel(ChannelConfig::new(ChannelId(id), ProtoId(id), kind, t))
        .unwrap()
}
fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}
fn net(s: &str, l: u8) -> Net {
    Net::Ip4(Prefix4::masked(s.parse().unwrap(), l).unwrap())
}
/// 从 `from` 学来的,路径是 `asn 65000`。
fn learned(from: &str, asn: u32, originator: u32) -> RouteAttrs {
    let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::Blackhole, 100);
    a.from = Some(ip(from));
    let mut p = vec![2, 2];
    p.extend_from_slice(&asn.to_be_bytes());
    p.extend_from_slice(&65000u32.to_be_bytes());
    a.put(AttrCode::BGP_AS_PATH, AttrFlags(0x40), AttrRef::AsPath(&p));
    if originator != 0 {
        let f = AttrFlags(0x80);
        a.put(AttrCode::BGP_ORIGINATOR_ID, f, AttrRef::U32(originator));
    }
    a
}
fn put(i: &mut Importer, net: Net, a: Option<RouteAttrs>) {
    let src = i.source(0);
    let attrs = a.map(Arc::new);
    i.update(RouteUpdate { net, src, attrs });
    i.flush_wait();
}
/// 一条目的前缀是 `dst`、端口是 `k` 的规则。
fn rule(i: &mut Importer, k: u32, dst: (&str, u8), r: FlowRule) {
    let mut b = Builder::default();
    b.prefix(ty::DST, ip(dst.0), dst.1, 0);
    b.ops(ty::DPORT, &[(OP_EQ, k)]);
    let (n, _pin) = b.finish(false).unwrap().into_net().unwrap();
    let mut a = learned("192.0.2.1", r.asn, r.originator);
    a.dest = Dest::None;
    a.recursive = Some(Arc::new(Recursive {
        table: T,
        via: ip(dst.0),
        ll: None,
        labels: Default::default(),
        flow: Some(Arc::new(r)),
    }));
    put(i, n, Some(a));
}
fn by(dst: (&str, u8), asn: u32, originator: u32, from: &str) -> FlowRule {
    FlowRule {
        dst: net(dst.0, dst.1),
        asn,
        originator,
        from: Some(ip(from)),
        interior: false,
    }
}
/// 各端口的规则通没通过,等到和 `want` 一样为止。
fn expect(rib: &Rib, want: &[(u32, bool)], why: &str) {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        rib.settle();
        let mut got: Vec<(u32, bool)> = dump(rib, F)
            .values()
            .flatten()
            .map(|r| {
                let s = r.net.to_string();
                let port = s.split("dport ").nth(1).unwrap();
                let port = port.split(';').next().unwrap().parse().unwrap();
                (port, r.attrs.dest == Dest::None)
            })
            .collect();
        got.sort();
        if got == want {
            return;
        }
        assert!(Instant::now() < end, "{why}: {got:?},应为 {want:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn follows_the_unicast_table() {
    let (rib, _) = rib(3, Tuning::default());
    rib.create_table(T, TableConfig::new("m4", NetType::Ip4))
        .unwrap();
    rib.create_table(F, TableConfig::new("f4", NetType::Flow4))
        .unwrap();
    let (a, b, c) = (
        open(&rib, 1, T, "ipv4"),
        open(&rib, 2, T, "ipv4"),
        open(&rib, 3, F, "flow4"),
    );
    let (mut a, mut b, mut f) = (a.importer(), b.importer(), c.importer());
    const P: (&str, u8) = ("198.51.100.0", 24);
    let near = || learned("192.0.2.1", 64501, 0);

    // 单播表里什么也没有:都不通过
    rule(&mut f, 1, P, by(P, 64501, 0, "192.0.2.1"));
    rule(&mut f, 2, P, by(P, 64502, 0, "192.0.2.1"));
    rule(&mut f, 3, P, by(P, 64501, 0, "192.0.2.9"));
    rule(&mut f, 4, P, by(P, 64501, 5, "192.0.2.1"));
    let none = [(1, false), (2, false), (3, false), (4, false)];
    let first = [(1, true), (2, false), (3, false), (4, false)];
    expect(&rib, &none, "没有单播路由");
    // 盖着它的前缀是同一个邻居给的:只有 AS 和来历都对的通过
    put(&mut a, net("198.51.0.0", 16), Some(near()));
    expect(&rib, &first, "同一个邻居");
    // 更具体的前缀换了 AS:不通过;撤了又通过
    put(
        &mut b,
        net("198.51.100.64", 26),
        Some(learned("192.0.2.2", 64502, 0)),
    );
    expect(&rib, &none, "更具体的是别家的");
    put(&mut b, net("198.51.100.64", 26), None);
    expect(&rib, &first, "更具体的撤了");
    // 更具体的是同一个 AS,别的邻居给的也行
    put(
        &mut b,
        net("198.51.100.64", 26),
        Some(learned("192.0.2.2", 64501, 0)),
    );
    expect(&rib, &first, "更具体的是同一个 AS");
    // 不归它管的前缀怎么变都不相干
    put(
        &mut b,
        net("198.51.101.0", 24),
        Some(learned("192.0.2.2", 64502, 0)),
    );
    expect(&rib, &first, "旁边的前缀");
    // 更长的匹配是别的邻居给的
    put(
        &mut b,
        net("198.51.100.0", 24),
        Some(learned("192.0.2.9", 64501, 0)),
    );
    let third = [(1, false), (2, false), (3, true), (4, false)];
    expect(&rib, &third, "最长匹配换了邻居");
    // ORIGINATOR_ID 对上的,不看邻居
    put(
        &mut b,
        net("198.51.100.0", 24),
        Some(learned("192.0.2.9", 64501, 5)),
    );
    let fourth = [(1, false), (2, false), (3, false), (4, true)];
    expect(&rib, &fourth, "ORIGINATOR_ID");
    // 不是 BGP 学来的
    let fixed = RouteAttrs::new(RtsSource::Static, Dest::Blackhole, 200);
    put(&mut b, net("198.51.100.0", 24), Some(fixed));
    expect(&rib, &none, "静态路由");
    put(&mut b, net("198.51.100.0", 24), None);
    expect(&rib, &first, "又回到同一个邻居");
    // 单播表已经灌好时新来的规则,一进表就有结果
    rule(&mut f, 5, P, by(P, 64501, 0, "192.0.2.1"));
    let five = [(1, true), (2, false), (3, false), (4, false), (5, true)];
    expect(&rib, &five, "后来的规则");
    put(&mut a, net("198.51.0.0", 16), None);
    let gone = [(1, false), (2, false), (3, false), (4, false), (5, false)];
    expect(&rib, &gone, "单播路由撤了");
}

#[derive(Debug)]
struct OnlyValid;
impl RouteFilter for OnlyValid {
    fn name(&self) -> &str {
        "only_valid"
    }
    fn run(&self, _: &FilterCtx<'_>, r: &mut Route) -> Verdict {
        match r.attrs.dest {
            Dest::None => Verdict::Accept,
            _ => Verdict::Reject,
        }
    }
    fn same(&self, _: &dyn RouteFilter) -> bool {
        false
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// 单播表早就满了才来第一条规则:要等灌完一遍再答,不能先当不通过(入方向过滤器只跑一次)。
#[test]
fn the_first_rule_waits_for_the_table() {
    let (rib, _) = rib(3, Tuning::default());
    rib.create_table(T, TableConfig::new("m4", NetType::Ip4))
        .unwrap();
    rib.create_table(F, TableConfig::new("f4", NetType::Flow4))
        .unwrap();
    let a = open(&rib, 1, T, "ipv4");
    rib.add_proto(ProtoId(3), "p3", ProtoClass::Bgp);
    let mut c = ChannelConfig::new(ChannelId(3), ProtoId(3), "flow4", F);
    c.in_filter = FilterSpec::Filter(Arc::new(OnlyValid));
    let c = rib.open_channel(c).unwrap();
    let (mut a, mut f) = (a.importer(), c.importer());
    for k in 0..30_000u32 {
        let src = a.source(0);
        let n = Prefix4::masked((0x0a00_0000 + (k << 8)).into(), 24).unwrap();
        let attrs = Some(Arc::new(learned("192.0.2.1", 64501, 0)));
        let net = Net::Ip4(n);
        a.update(RouteUpdate { net, src, attrs });
    }
    a.flush_wait();
    const P: (&str, u8) = ("10.1.2.0", 24);
    rule(&mut f, 1, P, by(P, 64501, 0, "192.0.2.1"));
    expect(&rib, &[(1, true)], "过滤器看到的是通过");
}
