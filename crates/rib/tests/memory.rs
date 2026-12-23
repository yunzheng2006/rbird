//! 量整个进程的占用,所以单独一个程序,免得别的测试同时在分配。
mod common;
use common::*;
use rbird_core::*;
use rbird_rib::*;
use std::sync::Arc;

fn table(rib: &Rib, id: TableId, name: &str, t: NetType) {
    rib.create_table(id, TableConfig::new(name, t)).unwrap();
}
fn chan(rib: &Rib, id: u32, t: TableId, f: impl FnOnce(&mut ChannelConfig)) -> Channel {
    rib.add_proto(ProtoId(id), &format!("p{id}"), ProtoClass::Static);
    let mut c = ChannelConfig::new(ChannelId(id), ProtoId(id), "ipv4", t);
    f(&mut c);
    rib.open_channel(c).unwrap()
}

fn rss() -> usize {
    rbird_sys::process::trim_heap();
    let s = std::fs::read_to_string("/proc/self/statm").unwrap();
    s.split(' ').nth(1).unwrap().parse::<usize>().unwrap() * 4096
}
fn flat(at: &[usize]) {
    let kb: Vec<_> = at.iter().map(|b| b / 1024).collect();
    println!("常驻 KB {kb:?}");
    assert!(at[at.len() - 1] < at[1] + 512 * 1024, "一直在涨:{kb:?}");
}

/// 反复断线再恢复:接口停用、IGP 路由撤掉又回来,递归路由跟着变不可达再变回来。
#[test]
fn flapping_links_do_not_grow() {
    let (rib, _) = rib(2, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    table(&rib, T1, "igp", NetType::Ip4);
    let mut igp = chan(&rib, 1, T1, |_| {}).importer();
    let mut bgp = chan(&rib, 2, T0, |_| {}).importer();
    let mut e = chan(&rib, 9, T0, |c| c.out_filter = FilterSpec::Accept).exporter(no_waker());
    e.start();
    let src = bgp.source(0);
    for n in 0..500u32 {
        let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::None, 100);
        a.recursive = Some(Arc::new(Recursive {
            table: T1,
            via: format!("203.0.113.{}", n % 20).parse().unwrap(),
            ll: None,
            labels: Default::default(),
        }));
        a.put(AttrCode::BGP_MED, AttrFlags(0x80), AttrRef::U32(n / 4));
        bgp.update(RouteUpdate {
            net: Net::Ip4(Prefix4::masked((0x0a00_0000 | n << 8).into(), 24).unwrap()),
            src,
            attrs: Some(Arc::new(a)),
        });
    }
    bgp.flush_wait();
    let src = igp.source(0);
    let mut at = Vec::new();
    for k in 0..3000u32 {
        for up in [true, false] {
            for (n, m) in [
                ("203.0.113.0/28", 10),
                ("203.0.113.16/28", 20),
                ("203.0.113.0/24", 99),
            ] {
                let mut a = attrs(150, &format!("198.51.100.{}", 1 + k % 5));
                a.put(
                    AttrCode::IGP_METRIC,
                    AttrFlags::NONE,
                    AttrRef::U32(m + k % 3),
                );
                igp.update(RouteUpdate {
                    net: net(n),
                    src,
                    attrs: up.then(|| Arc::new(a)),
                });
            }
            igp.flush_wait();
            let ifc = Iface {
                index: IfIndex(1),
                name: "eth0".into(),
                flags: IfaceFlags {
                    admin_up: up,
                    multiaccess: true,
                    ..Default::default()
                },
                addrs: vec![IfaceAddr::new("198.51.100.254".parse().unwrap(), 24, None)],
                ..Default::default()
            };
            rib.iface_event(&IfaceEvent::Update(Arc::new(ifc)));
            rib.settle();
            collect(&rib, &mut e);
        }
        if k % 500 == 499 {
            at.push(rss());
        }
    }
    flat(&at);
}

/// 反复关开通道、换过滤器、重启 pipe:归还空闲内存之后,占用不随轮数增长。
#[test]
fn reopening_does_not_grow() {
    let (rib, _) = rib(2, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    table(&rib, T1, "other", NetType::Ip4);
    rib.add_proto(ProtoId(50), "pipe", ProtoClass::Pipe);
    let pipe = |k: u32| PipeConfig {
        proto: ProtoId(50),
        router_id: RouterId(1),
        primary: ChannelId(100),
        primary_table: T0,
        peer: ChannelId(101),
        peer_table: T1,
        import: FilterSpec::Reject,
        export: filter("p", move |_, r| r.attrs.preference != k as u16 % 7),
        import_limit: None,
        export_limit: None,
        trace_routes: false,
        trace_filters: false,
    };
    rib.open_pipe(pipe(0)).unwrap();
    let mut e = chan(&rib, 9, T0, |c| c.out_filter = FilterSpec::Accept).exporter(no_waker());
    e.start();
    let mut at = Vec::new();
    for k in 0..1200u32 {
        let mut cfg = None;
        let c = chan(&rib, 1, T0, |c| cfg = Some(c.clone()));
        let mut i = c.importer();
        for n in 0..200u32 {
            let net = Net::Ip4(Prefix4::masked((0x0a00_0000 | n << 8).into(), 24).unwrap());
            let mut a = attrs((k + n) as u16 % 9, "198.51.100.1");
            a.put(
                AttrCode::BGP_MED,
                AttrFlags(0x80),
                AttrRef::U32(k * 1000 + n / 4),
            );
            let src = i.source(0);
            i.update(RouteUpdate {
                net,
                src,
                attrs: Some(Arc::new(a)),
            });
        }
        i.flush_wait();
        rib.settle();
        collect(&rib, &mut e);
        // 换过滤器
        let mut n = cfg.unwrap();
        n.in_filter = filter("f", move |_, r| r.attrs.preference != k as u16 % 5);
        rib.reconfigure_channel(n).unwrap();
        // 重启 pipe
        rib.close_pipe(ProtoId(50)).unwrap();
        rib.settle();
        rib.close_channel(ChannelId(100)).unwrap();
        rib.close_channel(ChannelId(101)).unwrap();
        rib.open_pipe(pipe(k)).unwrap();
        i.op(ChannelOp::Flush);
        i.flush_wait();
        rib.settle();
        drop(i);
        rib.close_channel(ChannelId(1)).unwrap();
        collect(&rib, &mut e);
        if k % 200 == 199 {
            at.push(rss());
        }
    }
    flat(&at);
}
