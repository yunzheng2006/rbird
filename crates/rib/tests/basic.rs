mod common;
use common::*;
use rbird_core::*;
use rbird_rib::*;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn table(rib: &Rib, id: TableId, name: &str, t: NetType) {
    rib.create_table(id, TableConfig::new(name, t)).unwrap();
}
fn chan(rib: &Rib, id: u32, t: TableId, f: impl FnOnce(&mut ChannelConfig)) -> Channel {
    rib.add_proto(ProtoId(id), &format!("p{id}"), ProtoClass::Static);
    let mut c = ChannelConfig::new(ChannelId(id), ProtoId(id), "ipv4", t);
    f(&mut c);
    rib.open_channel(c).unwrap()
}
fn send(i: &mut Importer, n: &str, a: Option<RouteAttrs>) {
    let src = i.source(0);
    i.update(RouteUpdate {
        net: net(n),
        src,
        attrs: a.map(Arc::new),
    });
    assert!(i.flush());
}
fn gw_of(rib: &Rib, t: TableId, ip: &str) -> Option<String> {
    let r = rib.lookup(t, ip.parse().unwrap())?;
    Some(match &r.attrs.dest {
        Dest::Unicast(n) => n
            .iter()
            .map(|h| h.gw.map_or("direct".into(), |g| g.to_string()))
            .collect::<Vec<_>>()
            .join(","),
        d => d.as_str().into(),
    })
}
fn until(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(5), "等不到:{what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn best_replace_withdraw() {
    let (rib, _) = rib(3, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let c = [100, 101].map(|i| chan(&rib, i, T0, |_| {}));
    let [mut a, mut b] = [c[0].importer(), c[1].importer()];
    send(&mut a, "192.0.2.0/24", Some(attrs(100, "198.51.100.1")));
    send(&mut b, "192.0.2.0/24", Some(attrs(200, "198.51.100.2")));
    rib.settle();
    assert_eq!(gw_of(&rib, T0, "192.0.2.9").unwrap(), "198.51.100.2");
    let s = rib.channel_stats(ChannelId(101)).unwrap();
    assert_eq!((s.imp_routes, s.pref_routes), (1, 1));
    assert_eq!(rib.channel_stats(ChannelId(100)).unwrap().pref_routes, 0);
    send(&mut b, "192.0.2.0/24", None);
    send(&mut b, "192.0.2.0/24", None);
    rib.settle();
    assert_eq!(gw_of(&rib, T0, "192.0.2.9").unwrap(), "198.51.100.1");
    let s = rib.channel_stats(ChannelId(101)).unwrap();
    assert_eq!(
        (
            s.imp_withdraws_received,
            s.imp_withdraws_accepted,
            s.imp_withdraws_ignored
        ),
        (2, 1, 1)
    );
    send(&mut a, "192.0.2.0/24", Some(attrs(100, "198.51.100.1")));
    send(&mut a, "127.0.0.0/8", Some(attrs(100, "198.51.100.1")));
    rib.settle();
    let s = rib.channel_stats(ChannelId(100)).unwrap();
    assert_eq!((s.imp_updates_ignored, s.imp_updates_invalid), (1, 1));
}

#[test]
fn export_follows_filter_and_refeed() {
    let (rib, _) = rib(4, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let mut i = chan(&rib, 1, T0, |_| {}).importer();
    for k in 0..50 {
        send(
            &mut i,
            &format!("10.0.{k}.0/24"),
            Some(attrs(100 + k, "198.51.100.1")),
        );
    }
    let even = || filter("even", |_, r| r.attrs.preference % 2 == 0);
    let out = chan(&rib, 2, T0, |c| c.out_filter = even());
    let mut e = out.exporter(no_waker());
    let mut p = Peer::default();
    e.start();
    p.apply(collect(&rib, &mut e));
    assert_eq!((p.have.len(), p.feeds.clone()), (25, vec![(1, true)]));
    // 内容变得过不了:撤销
    send(&mut i, "10.0.0.0/24", Some(attrs(7, "198.51.100.1")));
    p.apply(collect(&rib, &mut e));
    assert_eq!(p.have.len(), 24);
    // 换过滤器后重发:原来的撤,新的加
    let mut c = (*rib.channel_config(ChannelId(2)).unwrap()).clone();
    assert_eq!(
        rib.reconfigure_channel(c.clone(), true),
        Ok(Changed::default())
    );
    c.out_filter = filter("odd", |_, r| r.attrs.preference % 2 == 1);
    assert!(rib.reconfigure_channel(c, true).unwrap().export);
    e.refeed();
    p.apply(collect(&rib, &mut e));
    assert_eq!(p.have.len(), 26);
    assert!(p.have.values().all(|r| r.attrs.preference % 2 == 1));
    assert_eq!(rib.channel_stats(ChannelId(2)).unwrap().exp_routes, 26);
    // 单条重发:有就重报,没有就不出声
    e.resend(net("10.0.1.0/24"));
    e.resend(net("203.0.113.0/24"));
    let ev = collect(&rib, &mut e);
    assert_eq!(ev.len(), 1);
    p.apply(ev);
    let q = |v| {
        rib.query_count(Query {
            export: Some((ChannelId(2), v)),
            ..Query::all(T0)
        })
        .shown
    };
    assert_eq!(
        [
            ExportView::PreExport,
            ExportView::Export,
            ExportView::NoExport,
            ExportView::Exported
        ]
        .map(q),
        [50, 26, 24, 26]
    );
}

/// 不取事件时分片不堵,同一前缀的变化合并;撤销先到。
#[test]
fn slow_consumer_coalesces() {
    let t = Tuning {
        export_window: 1,
        export_batch: 4,
        ..Default::default()
    };
    let (rib, _) = rib(1, t);
    table(&rib, T0, "master4", NetType::Ip4);
    let mut i = chan(&rib, 1, T0, |_| {}).importer();
    let mut e = chan(&rib, 2, T0, |c| c.out_filter = FilterSpec::Accept).exporter(no_waker());
    e.start();
    let mut p = Peer::default();
    p.apply(collect(&rib, &mut e));
    for round in 0..200u16 {
        for k in 0..30 {
            send(
                &mut i,
                &format!("10.0.{k}.0/24"),
                Some(attrs(round, "198.51.100.1")),
            );
        }
    }
    for k in 20..30 {
        send(&mut i, &format!("10.0.{k}.0/24"), None);
    }
    let ev = collect(&rib, &mut e);
    assert!(ev.len() < 60, "{}", ev.len());
    p.apply(ev);
    assert_eq!(p.have.len(), 20);
    assert!(p.have.values().all(|r| r.attrs.preference == 199));
}

#[test]
fn limits() {
    let (rib, log) = rib(4, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let block = |n| {
        Some(Limit {
            max: n,
            action: LimitAction::Block,
        })
    };
    let mut i = chan(&rib, 1, T0, |c| c.limits.import = block(10)).importer();
    let mut e = chan(&rib, 2, T0, |c| {
        c.out_filter = FilterSpec::Accept;
        c.limits.export = block(4);
    })
    .exporter(no_waker());
    e.start();
    for k in 0..40 {
        send(
            &mut i,
            &format!("10.0.{k}.0/24"),
            Some(attrs(100, "198.51.100.1")),
        );
    }
    let mut p = Peer::default();
    p.apply(collect(&rib, &mut e));
    let s = rib.channel_stats(ChannelId(1)).unwrap();
    assert_eq!((s.imp_routes, s.imp_updates_ignored), (10, 30));
    assert_eq!(p.have.len(), 4);
    let mut l = log.limits.lock().unwrap().clone();
    l.sort_by_key(|x| x.0);
    assert_eq!(
        l,
        [
            (ChannelId(1), LimitDir::Import),
            (ChannelId(2), LimitDir::Export)
        ]
    );
    // 撤掉几条也不放开,直到重置
    let had: Vec<Net> = dump(&rib, T0).into_keys().collect();
    for n in &had[..5] {
        send(&mut i, &n.to_string(), None);
    }
    send(&mut i, "10.1.0.0/24", Some(attrs(100, "198.51.100.1")));
    rib.settle();
    assert_eq!(rib.channel_stats(ChannelId(1)).unwrap().imp_routes, 5);
    i.reset_limits();
    send(&mut i, "10.1.0.0/24", Some(attrs(100, "198.51.100.1")));
    rib.settle();
    assert_eq!(rib.channel_stats(ChannelId(1)).unwrap().imp_routes, 6);
}

#[test]
fn refresh_and_flush() {
    let (rib, log) = rib(4, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let mut i = chan(&rib, 1, T0, |_| {}).importer();
    let a = || Some(attrs(100, "198.51.100.1"));
    for k in 0..20 {
        send(&mut i, &format!("10.0.{k}.0/24"), a());
    }
    i.op(ChannelOp::RefreshBegin);
    for k in 0..5 {
        send(&mut i, &format!("10.0.{k}.0/24"), a());
    }
    rib.settle();
    assert_eq!(dump(&rib, T0).len(), 20);
    i.op(ChannelOp::RefreshEnd);
    rib.settle();
    assert_eq!(dump(&rib, T0).len(), 5);
    // 清空途中新来的不受影响
    i.op(ChannelOp::Flush);
    send(&mut i, "10.9.0.0/24", a());
    until("清空", || !log.flushed.lock().unwrap().is_empty());
    rib.settle();
    assert_eq!(dump(&rib, T0).len(), 1);
    assert_eq!(rib.delete_table(T0), Err(RibError::InUse));
    i.op(ChannelOp::Flush);
    until("清空", || log.flushed.lock().unwrap().len() == 2);
    drop(i);
    rib.close_channel(ChannelId(1)).unwrap();
    rib.delete_table(T0).unwrap();
}

/// 递归下一跳:新路由一进表就带着解析结果;IGP 变了跟着变;解析不到变不可达而不是撤销。
#[test]
fn recursive_next_hop() {
    let (rib, log) = rib(4, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    table(&rib, T1, "igp", NetType::Ip4);
    let ifc = Iface {
        index: IfIndex(1),
        name: "eth0".into(),
        flags: IfaceFlags {
            admin_up: true,
            multiaccess: true,
            ..Default::default()
        },
        addrs: vec![IfaceAddr::new("198.51.100.254".parse().unwrap(), 24, None)],
        ..Default::default()
    };
    rib.iface_event(&IfaceEvent::Update(Arc::new(ifc)));
    let mut igp = chan(&rib, 1, T1, |_| {}).importer();
    let mut ibgp = chan(&rib, 2, T0, |_| {}).importer();
    let metric = |gw: &str, m| {
        let mut a = attrs(150, gw);
        a.put(AttrCode::IGP_METRIC, AttrFlags::NONE, AttrRef::U32(m));
        Some(a)
    };
    let via = |gw: &str| {
        let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::None, 100);
        a.recursive = Some(Arc::new(Recursive {
            table: T1,
            via: gw.parse().unwrap(),
            ll: None,
            labels: Default::default(),
            flow: None,
        }));
        Some(a)
    };
    send(&mut igp, "203.0.113.0/24", metric("198.51.100.1", 10));
    rib.settle();
    send(&mut ibgp, "10.0.0.0/8", via("203.0.113.7"));
    rib.settle();
    let r = rib.lookup(T0, "10.1.1.1".parse().unwrap()).unwrap();
    assert_eq!(gw_of(&rib, T0, "10.1.1.1").unwrap(), "198.51.100.1");
    assert_eq!(r.attrs.igp_metric, 10);
    let mut e = chan(&rib, 3, T0, |c| c.out_filter = FilterSpec::Accept).exporter(no_waker());
    e.start();
    let mut p = Peer::default();
    p.apply(collect(&rib, &mut e));
    // 更具体的出现、消失
    send(&mut igp, "203.0.113.7/32", metric("198.51.100.2", 5));
    until("更具体", || {
        gw_of(&rib, T0, "10.1.1.1").unwrap() == "198.51.100.2"
    });
    let ev = collect(&rib, &mut e);
    let ExportEvent::Route(c) = &ev[0] else {
        panic!()
    };
    assert!(c.replaces && c.nh_group.is_some());
    assert_eq!(c.new.as_ref().unwrap().attrs.igp_metric, 5);
    p.apply(ev);
    send(&mut igp, "203.0.113.7/32", None);
    until("退回", || {
        gw_of(&rib, T0, "10.1.1.1").unwrap() == "198.51.100.1"
    });
    send(&mut igp, "203.0.113.0/24", None);
    until("不可达", || {
        gw_of(&rib, T0, "10.1.1.1").unwrap() == "unreachable"
    });
    p.apply(collect(&rib, &mut e));
    assert_eq!(p.have.len(), 1);
    // 直连网段:下一跳就是自己;本机地址则拒绝
    let mut dev = attrs(240, "0.0.0.1");
    dev.dest = Dest::device(IfIndex(1));
    dev.source = RtsSource::Device;
    send(&mut igp, "198.51.100.0/24", Some(dev));
    send(&mut ibgp, "10.0.0.0/8", via("198.51.100.77"));
    send(&mut ibgp, "172.16.0.0/12", via("198.51.100.254"));
    until("直连", || {
        gw_of(&rib, T0, "10.1.1.1").unwrap() == "198.51.100.77"
    });
    until("本机地址", || {
        gw_of(&rib, T0, "172.16.1.1").unwrap() == "unreachable"
    });
    assert!(log
        .warns
        .lock()
        .unwrap()
        .iter()
        .any(|w| w == "Next hop address 198.51.100.254 is a local address of iface eth0"));
    // 递归路由不能再拿来解析
    send(&mut ibgp, "192.168.0.0/16", {
        let mut a = via("10.5.5.5").unwrap();
        a.recursive = Some(Arc::new(Recursive {
            table: T0,
            ..(**a.recursive.as_ref().unwrap()).clone()
        }));
        Some(a)
    });
    rib.settle();
    assert_eq!(gw_of(&rib, T0, "192.168.0.1").unwrap(), "unreachable");
}

#[test]
fn pipe_both_ways_no_loop() {
    let (rib, log) = rib(4, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    table(&rib, T1, "other", NetType::Ip4);
    let mut a = chan(&rib, 1, T0, |_| {}).importer();
    let mut b = chan(&rib, 2, T1, |_| {}).importer();
    send(&mut a, "10.0.0.0/24", Some(attrs(100, "198.51.100.1")));
    rib.add_proto(ProtoId(9), "pipe1", ProtoClass::Pipe);
    let cfg = PipeConfig {
        proto: ProtoId(9),
        router_id: RouterId(1),
        primary: ChannelId(10),
        primary_table: T0,
        peer: ChannelId(11),
        peer_table: T1,
        import: FilterSpec::Accept,
        export: filter("x", |_, r| {
            Arc::make_mut(&mut r.attrs).preference = 55;
            true
        }),
        import_limit: None,
        export_limit: None,
        trace_routes: false,
        trace_filters: false,
    };
    rib.open_pipe(cfg.clone()).unwrap();
    send(&mut b, "10.0.1.0/24", Some(attrs(100, "198.51.100.2")));
    send(&mut a, "10.0.2.0/24", Some(attrs(100, "198.51.100.1")));
    rib.settle();
    let (t0, t1) = (dump(&rib, T0), dump(&rib, T1));
    assert_eq!((t0.len(), t1.len()), (3, 3));
    let r = &t1[&net("10.0.0.0/24")][0];
    assert_eq!(
        (r.src.proto, r.sender, r.attrs.preference),
        (ProtoId(1), ChannelId(11), 55)
    );
    // 来源不变:`show route protocol p2` 在两张表里都找得到
    let n = rib.query_count(Query {
        proto: Some(ProtoId(2)),
        ..Query::all(T0)
    });
    assert_eq!((n.shown, n.routes, n.networks), (1, 3, 3));
    // `show route exported pipe1`:真送过去的,别的协议放在对端表里的、反方向来的都不算
    let went = |table, from| {
        let q = Query {
            export: Some((ChannelId(from), ExportView::Exported)),
            bird_order: true,
            ..Query::all(table)
        };
        let mut v: Vec<_> = rib.query(q).unwrap().map(|n| n.net.to_string()).collect();
        v.sort();
        v
    };
    assert_eq!(went(T0, 10), ["10.0.0.0/24", "10.0.2.0/24"]);
    assert_eq!(went(T1, 11), ["10.0.1.0/24"]);
    // 同一来源再从另一条 pipe 进来:报冲突,不覆盖
    rib.add_proto(ProtoId(8), "pipe2", ProtoClass::Pipe);
    rib.open_pipe(PipeConfig {
        proto: ProtoId(8),
        primary: ChannelId(12),
        peer: ChannelId(13),
        ..cfg.clone()
    })
    .unwrap();
    rib.settle();
    assert!(log
        .warns
        .lock()
        .unwrap()
        .iter()
        .any(|w| w.starts_with("Pipe collision detected when sending 10.0.0.0/24 to table other")));
    same(&t1, &dump(&rib, T1));
    rib.close_pipe(ProtoId(8)).unwrap();
    until("pipe2 清空", || log.flushed.lock().unwrap().len() == 2);
    // 换过滤器
    let c = rib.reconfigure_pipe(PipeConfig {
        export: FilterSpec::Reject,
        ..cfg
    });
    assert_eq!(
        c,
        Ok(Changed {
            import: false,
            export: true
        })
    );
    rib.reload_pipe(ProtoId(9), false, true);
    rib.settle();
    assert_eq!(dump(&rib, T1).len(), 1);
    assert_eq!(dump(&rib, T0).len(), 3);
    // 被过滤器拒掉的没有送过去,哪怕之前送过
    let none: Vec<String> = Vec::new();
    assert_eq!(went(T0, 10), none);
    send(&mut a, "10.0.3.0/24", Some(attrs(100, "198.51.100.1")));
    rib.settle();
    assert_eq!(went(T0, 10), none);
    assert_eq!(went(T1, 11), ["10.0.1.0/24"]);
    send(&mut a, "10.0.3.0/24", None);
    rib.close_pipe(ProtoId(9)).unwrap();
    until("pipe1 清空", || log.flushed.lock().unwrap().len() == 4);
    assert_eq!((dump(&rib, T0).len(), dump(&rib, T1).len()), (2, 1));
}
/// 每个前缀的条数和属性都一致。
fn same(a: &BTreeMap<Net, Vec<Route>>, b: &BTreeMap<Net, Vec<Route>>) {
    assert!(a.keys().eq(b.keys()));
    for (k, v) in a {
        assert_eq!(v.len(), b[k].len(), "{k}");
        assert!(v.iter().zip(&b[k]).all(|(x, y)| *x.attrs == *y.attrs));
    }
}

#[test]
fn roa_snapshot_reaches_filters() {
    let (rib, log) = rib(2, Tuning::default());
    let mut c = TableConfig::new("r4", NetType::Roa4);
    c.min_settle = BTime(20_000);
    rib.create_table(T1, c).unwrap();
    let mut i = chan(&rib, 1, T1, |_| {}).importer();
    let env = rib.filter_env();
    let n = net("192.0.2.0/24");
    assert_eq!(env.roa_check(T1, &n, 64496), RoaResult::Unknown);
    let src = i.source(0);
    let roa = Net::Roa4 {
        prefix: Prefix4::new("192.0.2.0".parse().unwrap(), 24).unwrap(),
        max_len: 24,
        asn: 64496,
    };
    let a = Arc::new(RouteAttrs::new(RtsSource::Rpki, Dest::None, 100));
    i.update(RouteUpdate {
        net: roa,
        src,
        attrs: Some(a),
    });
    i.flush();
    until("ROA 生效", || {
        env.roa_check(T1, &n, 64496) == RoaResult::Valid
    });
    assert_eq!(env.roa_check(T1, &n, 64497), RoaResult::Invalid);
    until("安静后通知", || {
        log.roa.lock().unwrap().as_slice() == [T1]
    });
    i.update(RouteUpdate {
        net: roa,
        src,
        attrs: None,
    });
    i.flush();
    until("ROA 撤销", || {
        env.roa_check(T1, &n, 64497) == RoaResult::Unknown
    });
}

/// 丢弃:只丢另有去路的;停收期间已有路由照常更新、撤销。
#[test]
fn shedding_keeps_sole_paths() {
    let (rib, _) = rib(4, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let mut a = chan(&rib, 1, T0, |_| {}).importer();
    let mut b = chan(&rib, 2, T0, |_| {}).importer();
    let at = |p| Some(attrs(p, "198.51.100.1"));
    for k in 0..10 {
        send(&mut a, &format!("10.0.{k}.0/24"), at(200));
        if k < 4 {
            send(&mut b, &format!("10.0.{k}.0/24"), at(100));
        }
    }
    rib.settle();
    rib.shed(ChannelId(1));
    rib.settle();
    let s = rib.channel_stats(ChannelId(1)).unwrap();
    assert_eq!((s.imp_routes, s.shed_routes), (6, 4));
    assert_eq!(dump(&rib, T0).len(), 10);
    send(&mut a, "10.0.0.0/24", at(200)); // 已丢的不再收
    send(&mut a, "10.0.9.0/24", at(150)); // 还在的照常更新
    send(&mut a, "10.0.8.0/24", None);
    rib.settle();
    assert_eq!(rib.channel_stats(ChannelId(1)).unwrap().imp_routes, 5);
    assert_eq!(
        rib.lookup(T0, "10.0.9.1".parse().unwrap())
            .unwrap()
            .attrs
            .preference,
        150
    );
    // 有别处来的默认路由,就都有去路了
    send(&mut b, "0.0.0.0/0", at(100));
    rib.settle();
    rib.shed(ChannelId(1));
    rib.settle();
    assert_eq!(rib.channel_stats(ChannelId(1)).unwrap().imp_routes, 0);
    rib.set_intake(ChannelId(1), Intake::Open);
    send(&mut a, "10.0.0.0/24", at(200));
    rib.settle();
    assert_eq!(rib.channel_stats(ChannelId(1)).unwrap().imp_routes, 1);
}

#[test]
fn merged_and_accepted_modes() {
    let (rib, _) = rib(2, Tuning::default());
    let mut c = TableConfig::new("master4", NetType::Ip4);
    c.sorted = true;
    rib.create_table(T0, c).unwrap();
    let mut im: Vec<Importer> = (1..4)
        .map(|k| chan(&rib, k, T0, |_| {}).importer())
        .collect();
    let mut m = chan(&rib, 8, T0, |c| {
        c.out_filter = FilterSpec::Accept;
        c.mode = ExportMode::Merged(2);
    })
    .exporter(no_waker());
    let mut s = chan(&rib, 9, T0, |c| {
        c.out_filter = filter("low", |_, r| r.attrs.preference < 200);
        c.mode = ExportMode::Accepted;
    })
    .exporter(no_waker());
    m.start();
    s.start();
    let (mut pm, mut ps) = (Peer::default(), Peer::default());
    for (k, gw) in ["198.51.100.3", "198.51.100.1", "198.51.100.2"]
        .iter()
        .enumerate()
    {
        send(&mut im[k], "10.0.0.0/24", Some(attrs(100, gw)));
    }
    pm.apply(collect(&rib, &mut m));
    let hops = |p: &Peer| {
        let r = p.have.values().next().unwrap();
        r.attrs
            .dest
            .next_hops()
            .iter()
            .map(|n| n.gw.unwrap().to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(hops(&pm), ["198.51.100.1", "198.51.100.2"]);
    // 非最优的一条变了,合并结果也要更新
    send(&mut im[1], "10.0.0.0/24", None);
    pm.apply(collect(&rib, &mut m));
    assert_eq!(hops(&pm), ["198.51.100.2", "198.51.100.3"]);
    // 最优的过不了过滤器:退到下一条
    send(&mut im[1], "10.0.0.0/24", Some(attrs(250, "198.51.100.9")));
    ps.apply(collect(&rib, &mut s));
    assert_eq!(hops(&ps).len(), 1);
    assert_ne!(hops(&ps), ["198.51.100.9"]);
}

/// 小表按 BIRD 的次序输出:`addr * 2902958171 ^ plen << 26` 升序;有 trie 的表 `in` 查询按前缀。
#[test]
fn bird_output_order() {
    let (rib, _) = rib(4, Tuning::default());
    let mut c = TableConfig::new("master4", NetType::Ip4);
    c.trie = true;
    rib.create_table(T0, c).unwrap();
    let mut i = chan(&rib, 1, T0, |_| {}).importer();
    // 次序取自官方 bird 的实际输出
    let want = [
        "198.51.100.0/24",
        "10.0.3.0/24",
        "10.0.4.0/24",
        "10.0.0.0/24",
        "10.0.1.0/24",
        "10.0.2.0/24",
    ];
    for n in want.iter().rev() {
        send(&mut i, n, Some(attrs(100, "198.51.100.1")));
    }
    rib.settle();
    let list = |pick| -> Vec<String> {
        let q = Query {
            bird_order: true,
            pick,
            ..Query::all(T0)
        };
        rib.query(q).unwrap().map(|n| n.net.to_string()).collect()
    };
    assert_eq!(list(Pick::Within(None)), want);
    assert_eq!(
        list(Pick::Within(Some(net("10.0.0.0/22")))),
        ["10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"]
    );
}

/// 旧导出句柄晚于通道关闭才释放,不能误停后来占用同一编号的订阅。
#[test]
fn late_drop_does_not_stop_successor() {
    let (rib, _) = rib(2, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let mut i = chan(&rib, 1, T0, |_| {}).importer();
    let open = || {
        let c = chan(&rib, 2, T0, |c| c.out_filter = FilterSpec::Accept);
        let mut e = c.exporter(no_waker());
        e.start();
        e
    };
    let old = open();
    rib.close_channel(ChannelId(2)).unwrap();
    let mut new = open();
    drop(old);
    send(&mut i, "10.0.0.0/24", Some(attrs(100, "198.51.100.1")));
    let mut p = Peer::default();
    p.apply(collect(&rib, &mut new));
    assert_eq!(p.have.len(), 1);
}

/// 有压力时完整下发变慢但做得完,撤销照常。
#[test]
fn feed_completes_under_pressure() {
    for level in [
        PressureLevel::Elevated,
        PressureLevel::High,
        PressureLevel::Critical,
    ] {
        let p = Arc::new(Pressure::default());
        let rib = Rib::new(RibConfig {
            shards: 2,
            pressure: p.clone(),
            ..RibConfig::new(Arc::new(Log::default()))
        });
        table(&rib, T0, "master4", NetType::Ip4);
        let mut i = chan(&rib, 1, T0, |_| {}).importer();
        for k in 0..300 {
            let n = format!("10.{}.{}.0/24", k / 200, k % 200);
            send(&mut i, &n, Some(attrs(100, "198.51.100.1")));
        }
        rib.settle();
        p.set(level, PressureLevel::Normal);
        let mut e = chan(&rib, 2, T0, |c| c.out_filter = FilterSpec::Accept).exporter(no_waker());
        e.start();
        let mut seen = Peer::default();
        let mut v = Vec::new();
        send(&mut i, "10.0.7.0/24", None);
        until("下发完", || {
            e.poll(50, &mut v);
            seen.apply(std::mem::take(&mut v));
            seen.feeds.last().is_some_and(|f| f.1)
        });
        send(&mut i, "10.0.8.0/24", None);
        until("撤销到", || {
            e.poll(50, &mut v);
            seen.apply(std::mem::take(&mut v));
            seen.have.len() == 298
        });
        assert_eq!(rib.query(Query::all(T0)).unwrap().count(), 298);
        assert_eq!(rib.query_count(Query::all(T0)).networks, 298);
    }
}

/// `import keep filtered` 存的是过滤器改过的样子。
#[test]
fn filtered_routes_keep_modifications() {
    let (rib, _) = rib(2, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let mut i = chan(&rib, 1, T0, |c| {
        c.keep_filtered = true;
        c.in_filter = filter("mark", |_, r| {
            Arc::make_mut(&mut r.attrs).preference = 7;
            false
        });
    })
    .importer();
    send(&mut i, "10.0.0.0/24", Some(attrs(100, "198.51.100.1")));
    rib.settle();
    assert!(dump(&rib, T0).is_empty());
    let q = Query {
        filtered: true,
        ..Query::all(T0)
    };
    let n: Vec<ShownNet> = rib.query(q).unwrap().collect();
    assert_eq!(n[0].routes[0].route.attrs.preference, 7);
}

fn trial(rib: &Rib, new: ChannelConfig, deadline: BTime) -> TrialResult {
    let (tx, rx) = std::sync::mpsc::channel();
    let jobs = vec![Trial {
        channel: new.id,
        new,
    }];
    rib.trial_export(jobs, deadline, Box::new(move |r| tx.send(r).unwrap()));
    let mut r = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    // 恰好一次:发送端随闭包释放,再收就是断开
    assert!(rx.recv_timeout(Duration::from_secs(1)).is_err());
    r.pop().unwrap()
}

#[test]
fn trial_counts_differences_and_changes_nothing() {
    let (rib, log) = rib(4, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let mut im = [1, 3].map(|k| chan(&rib, k, T0, |_| {}).importer());
    for k in 0..60u16 {
        let n = format!("10.0.{k}.0/24");
        send(&mut im[0], &n, Some(attrs(100 + k, "198.51.100.1")));
        send(&mut im[1], &n, Some(attrs(10, "198.51.100.2")));
    }
    for (id, mode, per_net) in [(8, ExportMode::Optimal, 1), (9, ExportMode::Any, 2)] {
        // 现在宣告 100..140;新规则宣告 130..160,其中 150 以上还改了属性、130..135 也改
        let c = chan(&rib, id, T0, |c| {
            c.mode = mode;
            c.out_filter = filter("old", |_, r| r.attrs.preference < 140);
        });
        let mut e = c.exporter(no_waker());
        e.start();
        let mut p = Peer::default();
        p.apply(collect(&rib, &mut e));
        let before = (rib.channel_stats(ChannelId(id)), p.have.len());
        let mut new = (*rib.channel_config(ChannelId(id)).unwrap()).clone();
        new.trace_filters = true;
        new.out_filter = filter("new", |_, r| {
            let k = r.attrs.preference;
            if (130..135).contains(&k) {
                Arc::make_mut(&mut r.attrs).preference = 1;
            }
            k >= 130
        });
        let far = BTime(BTime::now().0 + 60_000_000);
        let r = trial(&rib, new.clone(), far);
        assert!(r.complete);
        // Any 模式另有 60 条优先级 10 的,现在宣告、以后不宣告
        let extra = (per_net - 1) * 60;
        assert_eq!(
            (r.now, r.added, r.withdrawn, r.changed),
            (40 + extra, 20, 30 + extra, 5),
            "{mode:?}"
        );
        assert_eq!(r.sample.len(), 20);
        assert!(r.sample.iter().all(|s| s.1 == TrialKind::Withdrawn));
        // 同一套规则:没有差别
        let same = (*rib.channel_config(ChannelId(id)).unwrap()).clone();
        let r = trial(&rib, same, far);
        assert_eq!((r.added, r.withdrawn, r.changed), (0, 0, 0));
        assert!(!trial(&rib, new.clone(), BTime(0)).complete);
        assert_eq!((rib.channel_stats(ChannelId(id)), p.have.len()), before);
        assert!(!e.has_pending());
        rib.close_channel(ChannelId(id)).unwrap();
        assert!(!trial(&rib, new, far).complete);
    }
    assert!(log.traces.lock().unwrap().is_empty());
}

/// 退出时没算完的试算也要回调。
#[test]
fn trial_answers_on_shutdown() {
    let (rib, _) = rib(2, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let c = chan(&rib, 1, T0, |_| {});
    let new = (*rib.channel_config(c.id()).unwrap()).clone();
    let jobs = vec![
        Trial {
            channel: new.id,
            new,
        };
        200
    ];
    let (tx, rx) = std::sync::mpsc::channel();
    let far = BTime(BTime::now().0 + 60_000_000);
    rib.trial_export(jobs, far, Box::new(move |r| tx.send(r.len()).unwrap()));
    drop(rib);
    assert_eq!(rx.try_recv(), Ok(200));
}

/// 前缀在,只是不符合条件:总数里要看得出来。
#[test]
fn totals_count_routes_that_do_not_match() {
    let (rib, _) = rib(3, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let mut a = chan(&rib, 1, T0, |_| {}).importer();
    let mut b = chan(&rib, 2, T0, |_| {}).importer();
    send(&mut a, "192.0.2.0/24", Some(attrs(100, "198.51.100.1")));
    send(&mut b, "192.0.2.0/24", Some(attrs(200, "198.51.100.2")));
    rib.settle();
    let ask = |pick, primary| {
        let mut q = rib
            .query(Query {
                pick,
                primary,
                proto: Some(ProtoId(1)),
                ..Query::all(T0)
            })
            .unwrap();
        assert_eq!(q.by_ref().count(), !primary as usize, "{pick:?}");
        let t = q.totals();
        (t.shown, t.routes, t.networks)
    };
    let n = net("192.0.2.0/24");
    for pick in [
        Pick::Exact(n),
        Pick::Longest(net("192.0.2.1/32")),
        Pick::Within(Some(n)),
    ] {
        // 只看最优的,而最优的不是它的
        assert_eq!(ask(pick, true), (0, 1, 1), "{pick:?}");
        assert_eq!(ask(pick, false), (1, 2, 1), "{pick:?}");
    }
    let mut q = rib
        .query(Query {
            pick: Pick::Exact(net("203.0.113.0/24")),
            ..Query::all(T0)
        })
        .unwrap();
    assert!(q.next().is_none());
    assert_eq!(q.totals(), Totals::default());
}

/// `export table`:过滤后和上次一样就不再发;重新下发时照发;能查。
#[test]
fn export_table_suppresses_duplicates() {
    let (rib, _) = rib(3, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let mut i = chan(&rib, 1, T0, |_| {}).importer();
    for mode in [ExportMode::Optimal, ExportMode::Any] {
        let mut e = chan(&rib, 2, T0, |c| {
            c.mode = mode;
            c.export_table = true;
            c.out_filter = filter("flat", |_, r| {
                let a = Arc::make_mut(&mut r.attrs);
                let ok = a.preference < 500;
                a.preference = 1;
                a.set(AttrCode::BGP_MED, AttrFlags::NONE, &AttrValue::U32(5));
                ok
            });
        })
        .exporter(no_waker());
        for k in 0..10 {
            send(
                &mut i,
                &format!("10.0.{k}.0/24"),
                Some(attrs(100, "198.51.100.1")),
            );
        }
        e.start();
        let mut p = Peer::default();
        p.apply(collect(&rib, &mut e));
        assert_eq!(p.have.len(), 10);
        // 刚设过的标记要留给协议看(MED 要不要发)
        let r = p.have.values().next().unwrap();
        let f = r.attrs.entry(AttrCode::BGP_MED).unwrap().flags;
        assert!(f.contains(AttrFlags::FRESH));
        // 只有优先级变,过滤器抹平了:不用再发
        send(&mut i, "10.0.3.0/24", Some(attrs(120, "198.51.100.1")));
        assert!(collect(&rib, &mut e).is_empty());
        // 真变了、撤销、过不了过滤器,都要发
        send(&mut i, "10.0.3.0/24", Some(attrs(120, "198.51.100.2")));
        send(&mut i, "10.0.4.0/24", None);
        send(&mut i, "10.0.5.0/24", Some(attrs(900, "198.51.100.1")));
        let ev = collect(&rib, &mut e);
        assert_eq!(ev.len(), 3);
        p.apply(ev);
        let q = |pick| Query {
            store: Store::Export(ChannelId(2)),
            pick,
            ..Query::all(T0)
        };
        assert_eq!(rib.query_count(q(Pick::Within(None))).shown, 8);
        let one: Vec<ShownNet> = rib
            .query(q(Pick::Exact(net("10.0.3.0/24"))))
            .unwrap()
            .collect();
        assert_eq!(one[0].routes[0].route.attrs.preference, 1);
        let far = rib.query(q(Pick::Longest(net("10.0.7.9/32")))).unwrap();
        assert_eq!(far.map(|n| n.net).collect::<Vec<_>>(), [net("10.0.7.0/24")]);
        e.refeed();
        let ev = collect(&rib, &mut e);
        assert_eq!(ev.len(), 8 + 2);
        p.apply(ev);
        assert_eq!(rib.channel_stats(ChannelId(2)).unwrap().exp_routes, 8);
        drop(e);
        rib.close_channel(ChannelId(2)).unwrap();
    }
}

/// 宣告表一小批一小批地拷:查到一半表空了,后面的就看不到了,没有先整张拷下来。不受打扰时一条不少、一条不重;
/// 编号中间有空的、只有很少几条符合,也走得完。
#[test]
fn export_table_is_copied_in_batches() {
    const N: u32 = 20_000;
    for shards in [1, 3] {
        let (rib, _) = rib(shards, Tuning::default());
        table(&rib, T0, "master4", NetType::Ip4);
        let mut i = chan(&rib, 1, T0, |_| {}).importer();
        let mut e = chan(&rib, 2, T0, |c| {
            c.export_table = true;
            c.out_filter = FilterSpec::Accept;
        })
        .exporter(no_waker());
        let name = |k: u32| net(&format!("20.{}.{}.0/24", k >> 8, k & 255));
        let a = Arc::new(attrs(100, "198.51.100.1"));
        let mut put = |k: std::ops::Range<u32>, on: bool| {
            let src = i.source(0);
            for k in k {
                i.update(RouteUpdate {
                    net: name(k),
                    src,
                    attrs: on.then(|| a.clone()),
                });
            }
            i.flush_wait();
        };
        e.start();
        // 收到真的没有了为止。分片压够几批就停,取走了才接着给:这边比它快时一轮只拿到一千来条,转几轮要看快慢
        let mut poll = || loop {
            rib.settle();
            if !e.has_pending() {
                break;
            }
            while e.poll(4096, &mut Vec::new()) {}
        };
        put(0..N, true);
        // 编号靠前的一大截空出来
        put(0..N / 2, false);
        poll();
        let ask = |pick| {
            let q = Query {
                store: Store::Export(ChannelId(2)),
                pick,
                ..Query::all(T0)
            };
            rib.query(q).unwrap()
        };
        let mut all: Vec<Net> = ask(Pick::Within(None)).map(|n| n.net).collect();
        all.sort();
        let mut want: Vec<Net> = (N / 2..N).map(name).collect();
        want.sort();
        assert_eq!(all, want);
        let one = |pick| ask(pick).map(|n| n.net).collect::<Vec<_>>();
        let last = name(N - 1);
        assert_eq!(one(Pick::Exact(last)), [last]);
        assert!(one(Pick::Exact(name(0))).is_empty());
        assert_eq!(one(Pick::Longest(net("20.78.31.7/32"))), [last]);
        assert_eq!(one(Pick::Within(Some(last))), [last]);
        // 查到第一条时表空了
        let mut it = ask(Pick::Within(None));
        assert!(it.next().is_some());
        put(N / 2..N, false);
        poll();
        let rest = Iterator::count(it);
        assert!(rest <= 256, "已经拷出来 {rest} 条");
        assert!(one(Pick::Within(None)).is_empty());
    }
}

/// 重放途中对端照常更新:新的不会被重放出来的旧内容盖掉;接收上限在过滤前数。
#[test]
fn replay_never_overwrites_newer() {
    let tuning = Tuning {
        inbox_limit: 512,
        ..Default::default()
    };
    let (rib, log) = rib(2, tuning);
    table(&rib, T0, "master4", NetType::Ip4);
    let c = chan(&rib, 1, T0, |c| {
        c.import_table = true;
        c.in_filter = FilterSpec::Reject;
        c.limits.receive = Some(Limit {
            max: 3000,
            action: LimitAction::Block,
        });
    });
    // 两个导入线程:一个重放,一个继续收
    let (mut a, mut b) = (c.importer(), c.importer());
    let name = |k: u32| format!("10.{}.{}.0/24", k / 250, k % 250);
    let put = move |i: &mut Importer, k: u32, p: u16| {
        let src = i.source(0);
        i.update(RouteUpdate {
            net: net(&name(k)),
            src,
            attrs: Some(Arc::new(attrs(p, "198.51.100.1"))),
        });
    };
    (0..3100).for_each(|k| put(&mut a, k, 100));
    a.flush_wait();
    rib.settle();
    assert_eq!(dump(&rib, T0).len(), 0);
    assert_eq!(log.limits.lock().unwrap().len(), 1);
    let q = Query {
        store: Store::Import(ChannelId(1)),
        ..Query::all(T0)
    };
    assert_eq!(rib.query_count(q.clone()).shown, 3000);
    let mut cfg = (*rib.channel_config(ChannelId(1)).unwrap()).clone();
    cfg.in_filter = FilterSpec::Accept;
    assert!(rib.reconfigure_channel(cfg, true).unwrap().import);
    assert!(a.start_reload());
    let t = std::thread::spawn(move || {
        for round in 0..20u16 {
            for k in 0..500 {
                put(&mut b, k, 200 + round);
            }
            b.flush_wait();
        }
    });
    while a.step_reload() {}
    a.flush_wait();
    t.join().unwrap();
    rib.settle();
    let d = dump(&rib, T0);
    assert_eq!(d.len(), 3000);
    for k in 0..500 {
        // 上限挡住的不在里面;在的必须是最后一轮的
        if let Some(r) = d.get(&net(&name(k))) {
            assert_eq!(r[0].attrs.preference, 219, "{k}");
        }
    }
    assert!(!chan(&rib, 2, T0, |_| {}).importer().start_reload());
}

/// 收到的更新、撤销先攒着再记:平常送出、当场处理、句柄直接丢弃,都恰好记一次。
#[test]
fn received_counts_are_exact_on_every_path() {
    let (rib, _) = rib(2, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let c = chan(&rib, 1, T0, |_| {});
    let mut owed = rib.owed();
    let (mut up, mut down) = (0, 0);
    for round in 0..300u32 {
        let mut i = c.importer();
        let src = i.source(0);
        for k in 0..=round % 4 {
            let n = Net::Ip4(
                Prefix4::masked((0xf000_0000 | ((round + k) % 50) << 8).into(), 24).unwrap(),
            );
            let gone = (round + k) % 3 == 0;
            i.update(RouteUpdate {
                net: n,
                src,
                attrs: (!gone).then(|| Arc::new(attrs((round % 7) as u16, "198.51.100.1"))),
            });
            if gone {
                down += 1
            } else {
                up += 1
            }
            if k == 1 && round % 5 == 0 {
                i.flush_direct(&mut owed);
                owed.settle();
            }
        }
        match round % 3 {
            0 => i.flush_wait(),
            1 => {
                i.flush_direct(&mut owed);
                owed.settle();
            }
            _ => {} // 直接丢掉
        }
    }
    rib.settle();
    let s = rib.channel_stats(ChannelId(1)).unwrap();
    assert_eq!(
        (s.imp_updates_received, s.imp_withdraws_received),
        (up, down)
    );
}

/// 取到标记通过为止;不等分片闲下来。
fn drain_to_mark(e: &mut Exporter, p: &mut Peer) {
    let m = e.mark();
    until("标记通过", || {
        let mut v = Vec::new();
        e.poll(4096, &mut v);
        p.apply(v);
        e.passed(m)
    });
}

/// 四级链:每级一条递归路由,在上一级经 pipe 得到的表里解析。最底下换一次下一跳,栅栏返回、
/// 标记通过之后,最末一级必须已经是新的;旁边一直有别的更新,也照样要能返回。
#[test]
fn fence_covers_whole_recursive_chain() {
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    const LEVELS: u32 = 4;
    let (rib, _) = rib(4, Tuning::default());
    // 表 2k 收第 k 级的路由,经 pipe 到表 2k+1,第 k+1 级在那里解析。pipe 的过滤器改写网关,
    // 所以到了那边不再是递归路由
    for k in 0..=LEVELS {
        for t in [2 * k, 2 * k + 1] {
            rib.create_table(TableId(t), TableConfig::new("t", NetType::Ip4))
                .unwrap();
        }
        rib.add_proto(ProtoId(50 + k), "pipe", ProtoClass::Pipe);
        rib.open_pipe(PipeConfig {
            proto: ProtoId(50 + k),
            primary: ChannelId(100 + 2 * k),
            primary_table: TableId(2 * k),
            peer: ChannelId(101 + 2 * k),
            peer_table: TableId(2 * k + 1),
            router_id: RouterId(1),
            import: FilterSpec::Reject,
            export: filter("relay", |_, r| {
                Arc::make_mut(&mut r.attrs).recursive = None;
                true
            }),
            import_limit: None,
            export_limit: None,
            trace_routes: false,
            trace_filters: false,
        })
        .unwrap();
    }
    let mut im: Vec<_> = (0..=LEVELS)
        .map(|k| chan(&rib, k, TableId(2 * k), |_| {}).importer())
        .collect();
    for k in 1..=LEVELS {
        let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::None, 100);
        a.recursive = Some(Arc::new(Recursive {
            table: TableId(2 * k - 1),
            via: format!("10.{}.0.1", k - 1).parse().unwrap(),
            ll: None,
            labels: Default::default(),
            flow: None,
        }));
        send(&mut im[k as usize], &format!("10.{k}.0.0/24"), Some(a));
    }
    let mut e = chan(&rib, 90, TableId(2 * LEVELS), |c| {
        c.out_filter = FilterSpec::Accept
    })
    .exporter(no_waker());
    e.start();
    let mut noise = chan(&rib, 91, TableId(2 * LEVELS), |_| {}).importer();
    let stop = AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            let src = noise.source(0);
            for k in 0u32.. {
                if stop.load(Relaxed) {
                    break;
                }
                noise.update(RouteUpdate {
                    net: Net::Ip4(
                        Prefix4::masked((0xf000_0000 | (k % 500) << 8).into(), 24).unwrap(),
                    ),
                    src,
                    attrs: Some(Arc::new(attrs((k % 7) as u16, "198.51.100.9"))),
                });
                if k % 64 == 0 {
                    while !noise.flush() && !stop.load(Relaxed) {
                        std::thread::sleep(Duration::from_micros(100));
                    }
                }
            }
        });
        // 断言失败时也要让旁边那个线程停下,否则等不到它结束
        struct Stop<'a>(&'a AtomicBool);
        impl Drop for Stop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Relaxed);
            }
        }
        let _stop = Stop(&stop);
        let mut p = Peer::default();
        let end = net(&format!("10.{LEVELS}.0.0/24"));
        for i in 0..20u32 {
            let gw = format!("198.51.100.{}", 1 + i % 200);
            send(&mut im[0], "10.0.0.0/24", Some(attrs(200, &gw)));
            assert!(
                rib.fence().wait(Duration::from_secs(5)),
                "第 {i} 次等不到头"
            );
            drain_to_mark(&mut e, &mut p);
            let r = p.have.iter().find(|x| x.0 .0 == end).unwrap().1;
            let got = r.attrs.dest.next_hops()[0].gw.map(|g| g.to_string());
            assert_eq!(got.as_deref(), Some(gw.as_str()), "第 {i} 次");
        }
    });
}

/// 完整下发没走完,栅栏也放行,之前提交的都查得到:`show route` 靠它,不该等着给别的会话发整张表。
#[test]
fn fence_does_not_wait_for_a_full_feed() {
    let t = Tuning {
        export_window: 1,
        export_batch: 4,
        ..Default::default()
    };
    let (rib, _) = rib(2, t);
    table(&rib, T0, "master4", NetType::Ip4);
    let mut i = chan(&rib, 1, T0, |_| {}).importer();
    for k in 0..1000 {
        let n = format!("10.{}.{}.0/24", k / 200, k % 200);
        send(&mut i, &n, Some(attrs(100, "198.51.100.1")));
    }
    rib.settle();
    let mut e = chan(&rib, 2, T0, |c| c.out_filter = FilterSpec::Accept).exporter(no_waker());
    e.start();
    for k in 0..50 {
        let n = format!("192.0.2.{k}/32");
        send(&mut i, &n, Some(attrs(100, "198.51.100.1")));
        assert!(rib.fence().wait(Duration::from_secs(5)));
        let q = Query {
            pick: Pick::Exact(net(&n)),
            ..Query::all(T0)
        };
        assert_eq!(rib.query(q).unwrap().count(), 1, "{n}");
    }
    // 没人取,下发一定还没完
    assert!(e.is_feeding());
}

/// 标记只管放下那一刻已经在排的;停过之后不再等。
#[test]
fn marks_bound_the_wait() {
    let t = Tuning {
        export_window: 1,
        export_batch: 4,
        ..Default::default()
    };
    let (rib, _) = rib(2, t);
    table(&rib, T0, "master4", NetType::Ip4);
    let mut i = chan(&rib, 1, T0, |_| {}).importer();
    for k in 0..100 {
        send(
            &mut i,
            &format!("10.0.{k}.0/24"),
            Some(attrs(1, "198.51.100.1")),
        );
    }
    let mut e = chan(&rib, 2, T0, |c| c.out_filter = FilterSpec::Accept).exporter(no_waker());
    // 没开始:没有要等的
    let m = e.mark();
    assert!(e.passed(m));
    e.start();
    // 完整下发也算在内
    let m = e.mark();
    rib.settle();
    assert!(!e.passed(m));
    let mut p = Peer::default();
    let mut round = 1000u16;
    until("标记通过", || {
        // 每取一批就再来一轮变化:撤一半、改一半
        round += 1;
        for k in 0..20 {
            let a = (k % 2 == 0).then(|| attrs(round, "198.51.100.1"));
            send(&mut i, &format!("10.1.{k}.0/24"), a);
        }
        rib.settle();
        let mut v = Vec::new();
        e.poll(4, &mut v);
        p.apply(v);
        e.passed(m)
    });
    let old = |p: &Peer| {
        p.have
            .keys()
            .filter(|k| net("10.0.0.0/16").covers(&k.0))
            .count()
    };
    assert_eq!(old(&p), 100);
    // 积着的都取完
    p.apply(collect(&rib, &mut e));
    assert_eq!(e.pending(), 0);
    // 停掉之后不用再等
    for k in 0..50 {
        send(
            &mut i,
            &format!("10.2.{k}.0/24"),
            Some(attrs(1, "198.51.100.1")),
        );
    }
    rib.settle();
    assert!(e.pending() > 0);
    let m = e.mark();
    assert!(!e.passed(m));
    e.stop();
    assert!(e.passed(m));
}

/// 对端按地址从小到大发来的全表,会话断开时不能也从小到大地撤:那是内核删 IPv4 路由最慢的次序
/// (设计文档 5.7)。看任意时刻"已经连续撤空的开头"有多长。
#[test]
fn flush_does_not_withdraw_in_address_order() {
    const N: u32 = 40_000;
    let (rib, _) = rib(1, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let c = chan(&rib, 1, T0, |_| {});
    let mut i = c.importer();
    let a = Arc::new(attrs(100, "198.51.100.1"));
    let src = i.source(0);
    for k in 0..N {
        i.update(RouteUpdate {
            net: Net::Ip4(Prefix4::masked((0xf000_0000 | k << 8).into(), 24).unwrap()),
            src,
            attrs: Some(a.clone()),
        });
    }
    i.flush_wait();
    let mut e = chan(&rib, 2, T0, |c| c.out_filter = FilterSpec::Accept).exporter(no_waker());
    e.start();
    assert_eq!(collect(&rib, &mut e).len(), N as usize + 2);
    i.op(ChannelOp::Flush);
    i.flush_wait();
    let mut gone = vec![false; N as usize];
    let (mut front, mut worst, mut n) = (0, 0, 0);
    for x in collect(&rib, &mut e) {
        let ExportEvent::Route(RouteChange {
            net: Net::Ip4(p),
            new: None,
            ..
        }) = x
        else {
            continue;
        };
        gone[(p.bits() >> 8 & 0xf_ffff) as usize] = true;
        n += 1;
        while front < N as usize && gone[front] {
            front += 1;
        }
        if n == N / 2 {
            worst = front;
        }
    }
    assert_eq!(n, N);
    assert!(
        worst < N as usize / 8,
        "撤到一半时开头已经连着空了 {worst} 条"
    );
}

/// 下一跳变了的排在大批新增前面:晚了流量还在往坏的下一跳送。
#[test]
fn next_hop_changes_go_first() {
    let t = Tuning {
        export_window: 1,
        export_batch: 4,
        ..Default::default()
    };
    let (rib, _) = rib(1, t);
    table(&rib, T0, "master4", NetType::Ip4);
    table(&rib, T1, "igp", NetType::Ip4);
    let mut igp = chan(&rib, 1, T1, |_| {}).importer();
    let mut i = chan(&rib, 2, T0, |_| {}).importer();
    send(&mut igp, "203.0.113.0/24", Some(attrs(200, "198.51.100.1")));
    let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::None, 100);
    a.bgp = Some(some_peer(1));
    a.recursive = Some(Arc::new(Recursive {
        table: T1,
        via: "203.0.113.7".parse().unwrap(),
        ll: None,
        labels: Default::default(),
        flow: None,
    }));
    send(&mut i, "192.0.2.0/24", Some(a));
    let mut e = chan(&rib, 3, T0, |c| c.out_filter = FilterSpec::Accept).exporter(no_waker());
    e.start();
    let mut p = Peer::default();
    p.apply(collect(&rib, &mut e));
    // 不取的时候来了一批新前缀,然后 IGP 换了下一跳
    for k in 0..100 {
        send(&mut i, &format!("10.0.{k}.0/24"), Some(learnt(100)));
    }
    rib.settle();
    send(&mut igp, "203.0.113.0/24", Some(attrs(200, "198.51.100.2")));
    rib.settle();
    let ev = collect(&rib, &mut e);
    let at = ev
        .iter()
        .position(|x| matches!(x, ExportEvent::Route(c) if c.net == net("192.0.2.0/24")));
    // 前面有停取之前已经排好的那一批,最多再加一条普通的:每四个名额里有一个先给普通的(`Lane::order`),
    // 轮到哪个要看之前取过几条
    assert!(at.is_some_and(|n| n <= 5), "{at:?}");
    assert_eq!(ev.len(), 101);
}

/// 从 BGP 对端学来的。别的来源一律当要紧的发,测普通变化时不能用。
fn from_peer(mut a: RouteAttrs) -> RouteAttrs {
    a.source = RtsSource::Bgp;
    a.bgp = Some(some_peer(1));
    a
}

fn learnt(pref: u16) -> RouteAttrs {
    from_peer(attrs(pref, "198.51.100.1"))
}

/// 去邻居的路(不是从 BGP 对端学来的)和默认路由不排在整表后面;再多也不把撤销挤慢,
/// 普通变化也不会一直轮不到。
#[test]
fn routes_to_neighbours_do_not_wait_behind_a_full_table() {
    const N: usize = 1600;
    let t = Tuning {
        export_window: 1,
        export_batch: 4,
        ..Default::default()
    };
    let (rib, _) = rib(1, t);
    table(&rib, T0, "master4", NetType::Ip4);
    let mut own = chan(&rib, 1, T0, |_| {}).importer();
    let mut bgp = chan(&rib, 2, T0, |_| {}).importer();
    let mut e = chan(&rib, 3, T0, |c| c.out_filter = FilterSpec::Accept).exporter(no_waker());
    e.start();
    let nth = |a: u32, k: usize| format!("{a}.{}.{}.0/24", k >> 8, k & 255);
    let class = |x: &ExportEvent| match x {
        ExportEvent::Route(RouteChange {
            net: Net::Ip4(p), ..
        }) => p.bits() >> 24,
        _ => 0,
    };
    let route = |a: u32| (a != 11).then(|| learnt(100));
    (0..N).for_each(|k| send(&mut bgp, &nth(11, k), Some(learnt(100))));
    assert_eq!(
        collect(&rib, &mut e)
            .iter()
            .filter(|x| class(x) == 11)
            .count(),
        N
    );

    // 整表在补(12)、整表在撤(11):这时各来一条
    for a in [12, 11] {
        (0..N).for_each(|k| send(&mut bgp, &nth(a, k), route(a)));
        send(&mut own, "192.0.2.1/32", Some(attrs(200, "198.51.100.1")));
        send(&mut bgp, "0.0.0.0/0", Some(learnt(100 + a as u16)));
        let ev = collect(&rib, &mut e);
        for what in ["192.0.2.1/32", "0.0.0.0/0"] {
            let at = |x: &ExportEvent| matches!(x, ExportEvent::Route(c) if c.net == net(what));
            let at = ev.iter().position(at);
            // 停取之前排好的一批,加上最多两轮名额
            assert!(at.is_some_and(|n| n < 4 + 32), "{a} {what} {at:?}");
        }
        assert_eq!(ev.iter().filter(|x| class(x) == a).count(), N);
        send(&mut own, "192.0.2.1/32", None);
        collect(&rib, &mut e);
    }

    // 三样一起压满:撤 12、新增 13、去邻居的 10
    for k in 0..N {
        send(&mut bgp, &nth(12, k), None);
        send(&mut bgp, &nth(13, k), Some(learnt(100)));
        send(&mut own, &nth(10, k), Some(attrs(200, "198.51.100.1")));
    }
    let ev: Vec<_> = collect(&rib, &mut e).iter().map(class).collect();
    assert_eq!(ev.len(), 3 * N);
    let count = |v: &[u32], a| v.iter().filter(|x| **x == a).count();
    let near = |n: usize, want: usize| n.abs_diff(want) <= 5;
    let full = &ev[4..][..N];
    let got = [12, 13, 10].map(|a| count(full, a));
    assert!(
        near(got[0], N * 12 / 16) && near(got[1], N * 3 / 16),
        "{got:?}"
    );
    // 撤完之后去邻居的占大头,普通的还是有它那一份
    let end = ev.iter().rposition(|a| *a == 12).unwrap() + 1;
    let got = [13, 10].map(|a| count(&ev[end..][..800], a));
    assert!(near(got[0], 150) && near(got[1], 650), "{got:?}");
}

/// 取的一方歇着时:普通变化只攒不叫;急的一来就叫,而且把攒着的一起带走,同一前缀先后不乱,
/// 最后一次一定是最新的样子。
#[test]
fn urgent_changes_take_the_gathered_ones_along() {
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    let (rib, _) = rib(2, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let mut i = chan(&rib, 1, T0, |_| {}).importer();
    // 只换属性,下一跳不动;换了几回看度量
    let to = |g: u8| {
        let mut a = from_peer(attrs(200, "198.51.100.1"));
        a.igp_metric = g as u32;
        Some(a)
    };
    // 这个前缀另有一条次优的:最优撤了它顶上
    let mut spare = chan(&rib, 3, T0, |_| {}).importer();
    send(
        &mut spare,
        "10.0.5.0/24",
        to(8).map(|mut a| {
            a.preference = 100;
            a
        }),
    );
    for k in 0..20 {
        send(&mut i, &format!("10.0.{k}.0/24"), to(1));
    }
    let n = Arc::new(AtomicUsize::new(0));
    let m = n.clone();
    let wake: Waker = Arc::new(move || {
        m.fetch_add(1, Relaxed);
    });
    let mut e = chan(&rib, 2, T0, |c| c.out_filter = FilterSpec::Accept).exporter(wake);
    e.gather();
    e.start();
    collect(&rib, &mut e);
    for (urgent, then) in [
        ("10.0.3.0/24", None),
        ("10.0.5.0/24", Some(8)),
        ("0.0.0.0/0", Some(9)),
    ] {
        assert!(e.rest());
        n.store(0, Relaxed);
        // 先攒着:每个前缀来回改,包括马上要撤的那个
        for g in [2, 3, 4] {
            for k in 0..20 {
                send(&mut i, &format!("10.0.{k}.0/24"), to(g));
            }
            rib.settle();
        }
        assert_eq!(n.load(Relaxed), 0, "普通变化不该叫");
        send(&mut i, urgent, if then == Some(9) { to(9) } else { None });
        rib.settle();
        assert_eq!(n.load(Relaxed), 1);
        let mut now: BTreeMap<Net, Vec<Option<u32>>> = BTreeMap::new();
        for x in collect(&rib, &mut e) {
            if let ExportEvent::Route(c) = x {
                let g = c.new.map(|r| r.attrs.igp_metric);
                now.entry(c.net).or_default().push(g);
            }
        }
        let g = |g: u8| Some(g as u32);
        let u = now.remove(&net(urgent)).unwrap();
        assert_eq!(u.last(), Some(&then.and_then(g)));
        assert!(now.len() >= 19, "攒着的没有一起带走");
        for (k, v) in now {
            assert!(v.is_sorted() && v.last() == Some(&g(4)), "{k}: {v:?}");
        }
        // 前一轮撤掉的加回来,取干净再歇
        for back in ["10.0.3.0/24", "10.0.5.0/24"] {
            send(&mut i, back, to(1));
        }
        rib.settle();
        collect(&rib, &mut e);
    }
}

/// 取的一方歇着时:下一跳换了、失效了,靠它的路由都要马上叫,一条都不能等。
#[test]
fn a_changed_or_lost_next_hop_wakes_a_resting_consumer() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    let (rib, _) = rib(2, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    table(&rib, T1, "igp", NetType::Ip4);
    let mut igp = chan(&rib, 1, T1, |_| {}).importer();
    let mut i = chan(&rib, 2, T0, |_| {}).importer();
    send(&mut igp, "203.0.113.0/24", Some(attrs(200, "198.51.100.1")));
    let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::None, 100);
    a.recursive = Some(Arc::new(Recursive {
        table: T1,
        via: "203.0.113.7".parse().unwrap(),
        ll: None,
        labels: Default::default(),
        flow: None,
    }));
    for k in 0..20 {
        send(&mut i, &format!("10.0.{k}.0/24"), Some(a.clone()));
    }
    let calls = Arc::new(AtomicUsize::new(0));
    let c = calls.clone();
    let wake: Waker = Arc::new(move || {
        c.fetch_add(1, SeqCst);
    });
    let mut e = chan(&rib, 3, T0, |c| c.out_filter = FilterSpec::Accept).exporter(wake);
    e.gather();
    e.start();
    rib.settle();
    collect(&rib, &mut e);
    for (what, to) in [
        ("换了", Some(attrs(200, "198.51.100.2"))),
        ("失效", None),
        ("又有了", Some(attrs(200, "198.51.100.3"))),
    ] {
        assert!(e.rest());
        calls.store(0, SeqCst);
        send(&mut igp, "203.0.113.0/24", to);
        rib.settle();
        assert!(calls.load(SeqCst) > 0, "下一跳{what}没叫");
        assert_eq!(collect(&rib, &mut e).len(), 20, "下一跳{what}");
    }
}

/// 取的一方歇着时会话断了:成批切到备份,马上叫,一条不落。
#[test]
fn a_lost_session_wakes_a_resting_consumer() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    const N: usize = 500;
    let (rib, _) = rib(2, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let mut im = [1, 2].map(|k| chan(&rib, k, T0, |_| {}).importer());
    for k in 0..N {
        let n = format!("10.{}.{}.0/24", k >> 8, k & 255);
        send(&mut im[0], &n, Some(from_peer(attrs(200, "198.51.100.1"))));
        send(&mut im[1], &n, Some(from_peer(attrs(100, "198.51.100.2"))));
    }
    let calls = Arc::new(AtomicUsize::new(0));
    let c = calls.clone();
    let wake: Waker = Arc::new(move || {
        c.fetch_add(1, SeqCst);
    });
    let mut e = chan(&rib, 3, T0, |c| c.out_filter = FilterSpec::Accept).exporter(wake);
    e.gather();
    e.start();
    collect(&rib, &mut e);
    assert!(e.rest());
    calls.store(0, SeqCst);
    im[0].op(ChannelOp::Flush);
    rib.settle();
    assert!(calls.load(SeqCst) > 0, "没叫");
    let back = |x: &ExportEvent| {
        let ExportEvent::Route(c) = x else {
            return false;
        };
        let r = c.new.as_ref().unwrap();
        r.attrs.dest.next_hops()[0].gw == Some("198.51.100.2".parse().unwrap())
    };
    assert_eq!(collect(&rib, &mut e).iter().filter(|x| back(x)).count(), N);
}

/// 同优先级的几条静态:启动时按声明次序定最优,与到达先后无关;启动之后先到先得。
#[test]
fn ties_follow_declaration_order_while_starting() {
    // 三条(声明次序 1、2、3)按六种先后到达
    for order in [
        [1, 2, 3],
        [1, 3, 2],
        [2, 1, 3],
        [2, 3, 1],
        [3, 1, 2],
        [3, 2, 1],
    ] {
        let (rib, _) = rib(1, Tuning::default());
        rib.set_starting(true);
        table(&rib, T0, "a", NetType::Ip4);
        let gw = |k: u32| format!("198.51.100.{k}");
        let mut im: Vec<_> = (1..=3)
            .map(|k| chan(&rib, k, T0, |_| {}).importer())
            .collect();
        for k in order {
            send(
                &mut im[k as usize - 1],
                "10.0.0.0/24",
                Some(attrs(200, &gw(k))),
            );
            // 优先级高的总是赢,不看声明次序
            let p = if k == 3 { 201 } else { 200 };
            send(
                &mut im[k as usize - 1],
                "10.0.1.0/24",
                Some(attrs(p, &gw(k))),
            );
        }
        rib.settle();
        let best = |ip| gw_of(&rib, T0, ip).unwrap();
        assert_eq!(
            (best("10.0.0.1"), best("10.0.1.1")),
            (gw(1), gw(3)),
            "{order:?}"
        );
        rib.set_starting(false);
        // 启动之后:最优的撤了再来,排到后面,不抢回去
        send(&mut im[0], "10.0.0.0/24", None);
        rib.settle();
        let second = best("10.0.0.1");
        send(&mut im[0], "10.0.0.0/24", Some(attrs(200, &gw(1))));
        rib.settle();
        assert_eq!(best("10.0.0.1"), second, "{order:?}");
    }
}

/// add-path 通道的导出计数按事件算,与 BIRD 2.17.5 相同:同前缀里没变的那几条不再数一遍,
/// 从没宣告过的被撤销也算收到一次撤销。
#[test]
fn add_path_counters_follow_events() {
    let (rib, _) = rib(1, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let mut im: Vec<_> = (1..=3)
        .map(|k| chan(&rib, k, T0, |_| {}).importer())
        .collect();
    // 来源 1 放行,2、3 被过滤
    let mut e = chan(&rib, 9, T0, |c| {
        c.mode = ExportMode::Any;
        c.out_filter = filter("one", |_, r| r.attrs.preference == 1);
    })
    .exporter(no_waker());
    for k in 1..=3 {
        send(
            &mut im[k - 1],
            "10.0.0.0/24",
            Some(attrs(k as u16, "198.51.100.1")),
        );
    }
    e.start();
    collect(&rib, &mut e);
    let get = || {
        let s = rib.channel_stats(ChannelId(9)).unwrap();
        [
            s.exp_updates_received,
            s.exp_updates_filtered,
            s.exp_updates_accepted,
            s.exp_withdraws_received,
            s.exp_withdraws_accepted,
        ]
    };
    assert_eq!(get(), [3, 2, 1, 0, 0]);
    let mut step = |k: usize, up: bool, want: [u32; 5]| {
        send(
            &mut im[k - 1],
            "10.0.0.0/24",
            up.then(|| attrs(k as u16, "198.51.100.1")),
        );
        collect(&rib, &mut e);
        assert_eq!(get(), want, "来源 {k} {up}");
    };
    step(2, false, [3, 2, 1, 1, 0]);
    step(2, true, [4, 3, 1, 1, 0]);
    step(1, false, [4, 3, 1, 2, 1]);
    step(1, true, [5, 3, 2, 2, 1]);
    // 下一跳解析结果变了,用着它的那条算收到一次;同前缀的其余几条不算
    let mut r = RouteAttrs::new(RtsSource::Static, Dest::None, 1);
    r.recursive = Some(Arc::new(Recursive {
        table: T0,
        via: "203.0.113.7".parse().unwrap(),
        ll: None,
        labels: Default::default(),
        flow: None,
    }));
    send(&mut im[0], "10.0.0.0/24", Some(r));
    collect(&rib, &mut e);
    let [a, b, c, ..] = get();
    assert_eq!([a, b, c], [6, 3, 3]);
    // 来源 2 的路由被过滤,自己算收到一次、过滤一次
    send(&mut im[1], "203.0.113.0/24", Some(attrs(2, "198.51.100.1")));
    collect(&rib, &mut e);
    let [a, b, c, ..] = get();
    assert_eq!([a, b, c], [8, 4, 4]);
    send(&mut im[1], "203.0.113.0/24", None);
    collect(&rib, &mut e);
    let [a, b, c, ..] = get();
    assert_eq!([a, b, c], [9, 4, 5]);
}

/// 一个对端用三十万个不同的路径编号,多得来源编号在路由条目里放不下:照样一条不少,也不影响
/// 别的对端;撤掉之后一点不剩。
#[test]
fn too_many_sources_still_kept() {
    const N: u32 = 300_000;
    let (rib, log) = rib(1, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let mut bad = chan(&rib, 1, T0, |_| {}).importer();
    let mut good = chan(&rib, 2, T0, |_| {}).importer();
    let a = Arc::new(attrs(100, "198.51.100.1"));
    let put = |i: &mut Importer, net, id, up: bool| {
        let src = i.source(id);
        i.update(RouteUpdate {
            net,
            src,
            attrs: up.then(|| a.clone()),
        });
    };
    let net = |k: u32| Net::Ip4(Prefix4::masked((0x0a00_0000 | k << 8).into(), 24).unwrap());
    for k in 0..N {
        put(&mut bad, net(k % 30_000), k + 1, true);
    }
    bad.flush_wait();
    for k in 0..1000 {
        put(&mut good, net(k), 0, true);
    }
    good.flush_wait();
    rib.settle();
    let count = |p: Option<u32>| {
        let q = Query {
            proto: p.map(ProtoId),
            ..Query::all(T0)
        };
        rib.query_count(q).shown
    };
    assert_eq!((count(Some(1)), count(Some(2))), (N as u64, 1000));
    // 编号超出的那些也认得出是谁的:原样再来一遍算没变,改一条只多不出一条
    for k in N - 100..N {
        put(&mut bad, net(k % 30_000), k + 1, true);
    }
    bad.flush_wait();
    rib.settle();
    let s = rib.channel_stats(ChannelId(1)).unwrap();
    assert_eq!((s.imp_updates_ignored, s.imp_routes), (100, N));
    for k in 0..N {
        put(&mut bad, net(k % 30_000), k + 1, false);
    }
    bad.flush_wait();
    rib.settle();
    assert_eq!((count(Some(1)), count(Some(2))), (0, 1000));
    assert!(log.warns.lock().unwrap().is_empty());
}

/// 对端对同一个前缀把路径编号换个不停(撤了再发),而另一头的 add-path 会话一直不来取:占用不涨,
/// 每条的处理时间也不升,别的对端照常。
#[test]
fn changing_path_ids_do_not_pile_up() {
    let p = Arc::new(Pressure::default());
    let rib = Rib::new(RibConfig {
        shards: 1,
        pressure: p.clone(),
        ..RibConfig::new(Arc::new(Log::default()))
    });
    table(&rib, T0, "master4", NetType::Ip4);
    let mut bad = chan(&rib, 1, T0, |_| {}).importer();
    let mut good = chan(&rib, 2, T0, |_| {}).importer();
    let mut e = chan(&rib, 9, T0, |c| {
        c.mode = ExportMode::Any;
        c.out_filter = FilterSpec::Accept;
    })
    .exporter(no_waker());
    send(&mut good, "10.0.0.0/24", Some(attrs(5, "198.51.100.2")));
    e.start();
    let mut peer = Peer::default();
    peer.apply(collect(&rib, &mut e));
    let a = Arc::new(attrs(100, "198.51.100.1"));
    let round = |i: &mut Importer, from: u32, keep: bool| {
        let t = Instant::now();
        for id in from..from + 50_000 {
            let src = i.source(id);
            for up in [true, false] {
                i.update(RouteUpdate {
                    net: net("10.0.0.0/24"),
                    src,
                    attrs: (up || keep && id < from + 100).then(|| a.clone()),
                });
            }
        }
        i.flush_wait();
        rib.settle();
        let used = p.accounts().iter().map(|x| x.1).sum::<usize>();
        (t.elapsed(), used)
    };
    let (t0, m0) = round(&mut bad, 1, false);
    let (t1, m1) = round(&mut bad, 50_001, false);
    assert!(m1 < m0 + 64 * 1024, "{m0} {m1}");
    assert!(t1 < t0 * 5, "{t0:?} {t1:?}");
    // 留下一百条,超过逐个记的上限:一条不少
    round(&mut bad, 100_001, true);
    peer.apply(collect(&rib, &mut e));
    assert_eq!(peer.have.len(), 101);
    send(&mut good, "10.0.0.0/24", Some(attrs(6, "198.51.100.2")));
    peer.apply(collect(&rib, &mut e));
    let src = good.source(0).global;
    let got = peer.have.iter().find(|r| r.0 .1 == src).unwrap().1;
    assert_eq!(got.attrs.preference, 6);
}

/// 必定被协议检查挡下的不往外送,但计数、撤销、查询都和送过去再挡一样。
#[test]
fn early_rejects_look_the_same() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
    // 只收协议 1 的;`early` 为真时让路由表先挡
    struct Only {
        early: bool,
        open: AtomicBool,
        asked: AtomicUsize,
    }
    impl ExportPolicy for Only {
        fn preexport(&self, r: &Route) -> PreExport {
            self.asked.fetch_add(1, Relaxed);
            match r.src.proto == ProtoId(1) || self.open.load(Relaxed) {
                true => PreExport::Process,
                false => PreExport::Reject,
            }
        }
        fn never(&self, src: ProtoId, _: Option<&PeerRef>) -> bool {
            self.early && src != ProtoId(1) && !self.open.load(Relaxed)
        }
    }
    let run = |early: bool| {
        let (rib, _) = rib(1, Tuning::default());
        table(&rib, T0, "master4", NetType::Ip4);
        let mut im: Vec<_> = (1..=2)
            .map(|k| chan(&rib, k, T0, |_| {}).importer())
            .collect();
        let pol = |open| {
            Arc::new(Only {
                early,
                open: AtomicBool::new(open),
                asked: AtomicUsize::new(0),
            })
        };
        let p = pol(false);
        let mut cfg = None;
        let ch = chan(&rib, 9, T0, |c| {
            c.policy = p.clone();
            c.out_filter = FilterSpec::Accept;
            cfg = Some(c.clone());
        });
        let mut e = ch.exporter(no_waker());
        // 首次下发时已经在表里的
        for k in 1..=2 {
            let n = format!("10.0.{k}.0/24");
            send(&mut im[k - 1], &n, Some(attrs(100, "198.51.100.1")));
        }
        e.start();
        let mut peer = Peer::default();
        let mut log = Vec::new();
        let mut look = |e: &mut Exporter, what: &str| {
            peer.apply(collect(&rib, e));
            let s = rib.channel_stats(ChannelId(9)).unwrap();
            let q = |v| {
                rib.query(Query {
                    export: Some((ChannelId(9), v)),
                    ..Query::all(T0)
                })
                .unwrap()
                .map(|n| n.net.to_string())
                .collect::<std::collections::BTreeSet<_>>()
            };
            log.push(format!(
                "{what}: {:?} 收{} 拒{} 滤{} 撤{} 撤成{} 现{} | {:?} {:?} {:?}",
                peer.have
                    .keys()
                    .map(|n| n.0.to_string())
                    .collect::<Vec<_>>(),
                s.exp_updates_received,
                s.exp_updates_rejected,
                s.exp_updates_filtered,
                s.exp_withdraws_received,
                s.exp_withdraws_accepted,
                s.exp_routes,
                q(ExportView::Exported),
                q(ExportView::Export),
                q(ExportView::NoExport),
            ));
        };
        look(&mut e, "下发");
        let x = "10.0.9.0/24";
        send(&mut im[0], x, Some(attrs(100, "198.51.100.1")));
        look(&mut e, "能发的来了");
        send(&mut im[1], x, Some(attrs(200, "198.51.100.1")));
        look(&mut e, "最优换成不能发的,要撤销");
        send(&mut im[1], x, Some(attrs(300, "198.51.100.1")));
        look(&mut e, "不能发的又变了");
        send(&mut im[1], x, None);
        look(&mut e, "不能发的没了,换回来");
        send(&mut im[0], x, None);
        look(&mut e, "都没了");
        send(&mut im[1], "10.0.2.0/24", None);
        look(&mut e, "没发过的没了");
        send(&mut im[1], "10.0.2.0/24", Some(attrs(1, "198.51.100.1")));
        look(&mut e, "没发过的又来了");
        let asked = p.asked.load(Relaxed);
        // 换配置放开,重新下发
        let mut c = cfg.unwrap();
        c.policy = pol(true);
        rib.reconfigure_channel(c.clone(), true).unwrap();
        e.refeed();
        look(&mut e, "放开之后重新下发");
        c.policy = p.clone();
        rib.reconfigure_channel(c, true).unwrap();
        e.refeed();
        look(&mut e, "又收紧,要撤销");
        (log, asked)
    };
    let (slow, n) = run(false);
    let (fast, m) = run(true);
    assert_eq!(slow, fast);
    assert!(m < n, "没有省下来:{m} {n}");
}

/// 查询可以放到别的线程里跑,中途能取消;期间表照常增删,连表都可以删掉。
#[test]
fn queries_run_elsewhere_and_can_be_cancelled() {
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    let (rib, _) = rib(4, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let c = chan(&rib, 1, T0, |_| {});
    let mut i = c.importer();
    for k in 0..20_000u32 {
        let net = Net::Ip4(Prefix4::masked((0xf000_0000 | k << 8).into(), 24).unwrap());
        let src = i.source(0);
        i.update(RouteUpdate {
            net,
            src,
            attrs: Some(Arc::new(attrs(1, "198.51.100.1"))),
        });
    }
    i.flush_wait();
    rib.settle();
    let stop = Arc::new(AtomicBool::new(false));
    // 一条都不符合:不取消就要翻完整张表
    let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (s2, n) = (stop.clone(), seen.clone());
    let q = Query {
        filter: match filter("none", move |_, _| {
            if n.fetch_add(1, Relaxed) == 1000 {
                s2.store(true, Relaxed);
            }
            false
        }) {
            FilterSpec::Filter(f) => Some(f),
            _ => None,
        },
        cancel: Some(stop.clone()),
        ..Query::all(T0)
    };
    let mut it = rib.query(q.clone()).unwrap();
    let t = std::thread::spawn(move || it.next().is_none());
    assert!(t.join().unwrap());
    assert!((1000..2000).contains(&seen.load(Relaxed)), "{seen:?}");
    assert_eq!(rib.query_count(q).shown, 0);
    // 已经置位的,不带过滤器的计数也不走完
    let plain = Query {
        cancel: Some(stop),
        ..Query::all(T0)
    };
    assert!(rib.query_count(plain).routes < 20_000);
    // 查到一半把通道和表都删了:照常结束
    let mut it = rib.query(Query::all(T0)).unwrap();
    assert!(it.next().is_some());
    i.op(ChannelOp::Flush);
    i.flush_wait();
    rib.settle();
    drop(i);
    rib.close_channel(ChannelId(1)).unwrap();
    rib.delete_table(T0).unwrap();
    let left = std::thread::spawn(move || it.count());
    assert!(left.join().unwrap() < 20_000);
}

/// 压力再大也不拒绝查询;歇着的时候照样能取消。歇多久见 `query::pause` 的用例。
#[test]
fn queries_slow_down_but_are_never_refused() {
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    let p = Arc::new(Pressure::default());
    let rib = Rib::new(RibConfig {
        shards: 2,
        pressure: p.clone(),
        ..RibConfig::new(Arc::new(Log::default()))
    });
    table(&rib, T0, "master4", NetType::Ip4);
    let mut i = chan(&rib, 1, T0, |_| {}).importer();
    for k in 0..5000u32 {
        let net = Net::Ip4(Prefix4::masked((0xf000_0000 | k << 8).into(), 24).unwrap());
        let src = i.source(0);
        let attrs = Some(Arc::new(attrs(1, "198.51.100.1")));
        i.update(RouteUpdate { net, src, attrs });
    }
    i.flush_wait();
    rib.settle();
    p.set(PressureLevel::Critical, PressureLevel::Normal);
    assert_eq!(rib.query(Query::all(T0)).unwrap().count(), 5000);
    // 只数个数的在分片里数,一批能走几千个前缀,本来就快
    assert_eq!(rib.query_count(Query::all(T0)).routes, 5000);
    // 取消随时生效
    let stop = Arc::new(AtomicBool::new(false));
    let q = Query {
        cancel: Some(stop.clone()),
        ..Query::all(T0)
    };
    let mut it = rib.query(q).unwrap();
    assert!(it.next().is_some());
    stop.store(true, Relaxed);
    assert!(it.count() < 512);
}

/// 两条 pipe 连着同样两张表,路由先在:与 BIRD 2.17.5 一样报一次环、两边各报一次冲突。
#[test]
fn parallel_pipes_report_like_bird() {
    let (rib, log) = rib(1, Tuning::default());
    table(&rib, T0, "loop_a", NetType::Ip4);
    table(&rib, T1, "loop_b", NetType::Ip4);
    let mut i = chan(&rib, 1, T0, |_| {}).importer();
    send(&mut i, "10.0.0.0/24", Some(attrs(100, "198.51.100.1")));
    for k in [10, 20] {
        rib.add_proto(ProtoId(k), "pipe", ProtoClass::Pipe);
        rib.open_pipe(PipeConfig {
            proto: ProtoId(k),
            router_id: RouterId(1),
            primary: ChannelId(k),
            primary_table: T0,
            peer: ChannelId(k + 1),
            peer_table: T1,
            import: FilterSpec::Accept,
            export: FilterSpec::Accept,
            import_limit: None,
            export_limit: None,
            trace_routes: false,
            trace_filters: false,
        })
        .unwrap();
    }
    rib.settle();
    let mut w = log.warns.lock().unwrap().clone();
    w.sort();
    let n = "when sending 10.0.0.0/24 to table";
    let want = [
        format!("Pipe collision detected {n} loop_a"),
        format!("Pipe collision detected {n} loop_b"),
        format!("Pipe loop detected {n} loop_a"),
    ];
    // 两次开 pipe 之间分片可能已经把前一条做完,那就没有"环"那一句,其余不变
    assert!(w == want || w == want[..2], "{w:?}");
}

/// 平滑重启回来 add-path 可能变了:通道留着,导出停着时可以换方式,正在导出时不行。
#[test]
fn export_mode_changes_only_while_stopped() {
    let (rib, _) = rib(2, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let mut a = chan(&rib, 1, T0, |_| {}).importer();
    let mut b = chan(&rib, 3, T0, |_| {}).importer();
    for (i, gw) in [(&mut a, "198.51.100.1"), (&mut b, "198.51.100.2")] {
        for k in 0..20 {
            send(i, &format!("10.0.{k}.0/24"), Some(attrs(100, gw)));
        }
    }
    rib.settle();
    let mut e = chan(&rib, 2, T0, |c| c.out_filter = FilterSpec::Accept).exporter(no_waker());
    let set = |m| {
        let mut c = (*rib.channel_config(ChannelId(2)).unwrap()).clone();
        c.mode = m;
        rib.reconfigure_channel(c, true)
    };
    let routes = |e: &mut Exporter| {
        let mut p = Peer::default();
        p.apply(collect(&rib, e));
        p.have.len()
    };
    e.start();
    assert_eq!(routes(&mut e), 20);
    assert_eq!(set(ExportMode::Any), Err(RibError::Mismatch));
    e.stop();
    assert!(set(ExportMode::Any).unwrap().export);
    e.start();
    assert_eq!(routes(&mut e), 40);
    assert_eq!(set(ExportMode::Optimal), Err(RibError::Mismatch));
    e.stop();
    // 表没有排序,给不了"第一条被接受的"
    assert_eq!(set(ExportMode::Accepted), Err(RibError::Mismatch));
    set(ExportMode::Optimal).unwrap();
    e.start();
    assert_eq!(routes(&mut e), 20);
    assert_eq!(rib.channel_stats(ChannelId(2)).unwrap().exp_routes, 20);
}

/// 换配置时上限的状态从头算,配置一字没改也算;只换别的参数(`debug` 命令)的不算。
#[test]
fn reconfigure_restarts_limits() {
    let (rib, log) = rib(4, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let block = |max| {
        let action = LimitAction::Block;
        Some(Limit { max, action })
    };
    let mut i = chan(&rib, 1, T0, |c| c.limits.import = block(4)).importer();
    let mut give = |k: u32, on: bool| {
        let a = on.then(|| attrs(100, "198.51.100.1"));
        send(&mut i, &format!("10.0.{k}.0/24"), a);
        rib.settle();
        rib.channel_stats(ChannelId(1)).unwrap().imp_routes
    };
    let set = |max, configure| {
        let mut c = (*rib.channel_config(ChannelId(1)).unwrap()).clone();
        c.limits.import = block(max);
        rib.reconfigure_channel(c, configure).unwrap();
        rib.settle();
        let hit = rib.limit_state(ChannelId(1)).unwrap().1;
        (hit, log.limits.lock().unwrap().len())
    };
    for k in 0..6 {
        give(k, true);
    }
    // 没进表的那两条再撤一次不影响条数
    assert_eq!((give(5, false), give(0, false)), (4, 3));
    assert_eq!(give(6, true), 3);
    assert_eq!(set(4, false), (true, 1));
    assert_eq!(give(6, true), 3);
    // 原样再换一次就放开,再顶到又报
    assert_eq!(set(4, true), (false, 1));
    assert_eq!((give(6, true), give(7, true)), (4, 4));
    assert_eq!(set(4, true), (false, 2));
    // 降到现有条数以下:当场报、挡住;抬上去:放开
    assert_eq!(set(3, true), (true, 3));
    assert_eq!(give(7, true), 4);
    assert_eq!(set(9, true), (false, 3));
    assert_eq!(give(7, true), 5);
}

/// 同一次换配置里先删了一批路由,再核上限:删的还没轮到做,不能按删之前的条数报。
#[test]
fn limits_are_verified_after_earlier_withdrawals() {
    let (rib, log) = rib(4, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let max = 3;
    let warn = Some(Limit {
        max,
        action: LimitAction::Warn,
    });
    let mut i = chan(&rib, 1, T0, |_| {}).importer();
    let src = i.source(0);
    let mut all = |on: bool| {
        for k in 0..20_000u32 {
            i.update(RouteUpdate {
                net: net(&format!("10.{}.{}.0/24", k >> 8, k & 255)),
                src,
                attrs: on.then(|| Arc::new(attrs(100, "198.51.100.1"))),
            });
        }
        while !i.flush() {
            std::thread::yield_now();
        }
    };
    all(true);
    rib.settle();
    all(false);
    let mut c = (*rib.channel_config(ChannelId(1)).unwrap()).clone();
    c.limits.import = warn;
    rib.reconfigure_channel(c, true).unwrap();
    rib.settle();
    assert_eq!(rib.channel_stats(ChannelId(1)).unwrap().imp_routes, 0);
    assert!(log.limits.lock().unwrap().is_empty());
}

/// 同一次换配置里先加了一批路由,撞上了上限,随后才轮到通道:状态仍从头算。
#[test]
fn limits_restart_after_earlier_additions() {
    for (action, want) in [
        (LimitAction::Block, (false, 1)),
        (LimitAction::Warn, (true, 2)),
    ] {
        let (rib, log) = rib(4, Tuning::default());
        table(&rib, T0, "master4", NetType::Ip4);
        let limit = Some(Limit { max: 3, action });
        let mut i = chan(&rib, 1, T0, |c| c.limits.import = limit).importer();
        let src = i.source(0);
        for k in 0..20_000u32 {
            i.update(RouteUpdate {
                net: net(&format!("10.{}.{}.0/24", k >> 8, k & 255)),
                src,
                attrs: Some(Arc::new(attrs(100, "198.51.100.1"))),
            });
        }
        i.flush_wait();
        let c = (*rib.channel_config(ChannelId(1)).unwrap()).clone();
        rib.reconfigure_channel(c, true).unwrap();
        rib.settle();
        let hit = rib.limit_state(ChannelId(1)).unwrap().1;
        assert_eq!((hit, log.limits.lock().unwrap().len()), want);
    }
}

/// 把一个分片停在回调里,等放行。`armed` 之前的回调不停。
struct Stop {
    armed: std::sync::atomic::AtomicBool,
    at: std::sync::mpsc::SyncSender<()>,
    go: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}
impl Stop {
    fn stop(&self) {
        if !self.armed.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let go = self.go.lock().unwrap().take();
        if let Some(go) = go {
            self.at.send(()).unwrap();
            go.recv_timeout(Duration::from_secs(20)).unwrap();
        }
    }
}
impl RibHooks for Stop {
    fn warn(&self, _: &str) {}
    fn limit_hit(&self, _: ChannelId, _: LimitDir, _: Limit) {
        self.stop();
    }
    fn trace(&self, _: &Trace<'_>) {
        self.stop();
    }
    fn flushed(&self, _: ChannelId) {}
    fn roa_changed(&self, _: TableId) {}
}
type Stopped = (
    Rib,
    Arc<Stop>,
    std::sync::mpsc::Receiver<()>,
    std::sync::mpsc::Sender<()>,
);
fn stoppable(shards: usize, armed: bool) -> Stopped {
    let (at, stopped) = std::sync::mpsc::sync_channel(1);
    let (go, wait) = std::sync::mpsc::channel();
    let hooks = Arc::new(Stop {
        armed: armed.into(),
        at,
        go: Mutex::new(Some(wait)),
    });
    let rib = Rib::new(RibConfig {
        shards,
        ..RibConfig::new(hooks.clone())
    });
    (rib, hooks, stopped, go)
}
fn block_import(rib: &Rib, max: u32) {
    let mut c = (*rib.channel_config(ChannelId(1)).unwrap()).clone();
    let action = LimitAction::Block;
    c.limits.import = Some(Limit { max, action });
    rib.reconfigure_channel(c, true).unwrap();
}
/// 一批里给 `range` 这些前缀。
fn give_many(i: &mut Importer, range: std::ops::Range<u32>, on: bool) {
    let src = i.source(0);
    for k in range {
        i.update(RouteUpdate {
            net: net(&format!("10.{}.{}.0/24", k >> 8, k & 255)),
            src,
            attrs: on.then(|| Arc::new(attrs(100, "198.51.100.1"))),
        });
    }
    i.flush_wait();
}
fn imported(rib: &Rib) -> (u32, bool) {
    let n = rib.channel_stats(ChannelId(1)).unwrap().imp_routes;
    (n, rib.limit_state(ChannelId(1)).unwrap().1)
}

/// 换配置时分片正处理到一批的中间,手里还是旧上限:不能把刚从头算的状态又标成挡住,
/// 新上限没到,后来的都要收。连着换两次也一样。
#[test]
fn raised_limit_is_not_undone_by_a_busy_shard() {
    for then in [vec![100], vec![100, 4]] {
        let (rib, _hooks, stopped, go) = stoppable(1, true);
        table(&rib, T0, "master4", NetType::Ip4);
        let mut i = chan(&rib, 1, T0, |c| {
            let action = LimitAction::Block;
            c.limits.import = Some(Limit { max: 2, action });
        })
        .importer();
        // 十条在同一批里,第三条撞上限
        give_many(&mut i, 0..10, true);
        stopped.recv_timeout(Duration::from_secs(10)).unwrap();
        for max in &then {
            block_import(&rib, *max);
        }
        go.send(()).unwrap();
        rib.settle();
        assert_eq!(imported(&rib), (2, false), "{then:?}");
        give_many(&mut i, 20..22, true);
        rib.settle();
        assert_eq!(imported(&rib), (4, false), "{then:?}");
    }
}

/// 通道刚开、分片还没轮到加它,配置又连着换了两次:已有的条数只能数一遍。
#[test]
fn routes_are_counted_once_when_reconfigured_right_after_opening() {
    let (rib, _hooks, stopped, go) = stoppable(1, true);
    table(&rib, T0, "master4", NetType::Ip4);
    let mut busy = chan(&rib, 2, T0, |c| {
        let action = LimitAction::Block;
        c.limits.import = Some(Limit { max: 1, action });
    })
    .importer();
    give_many(&mut busy, 100..103, true);
    stopped.recv_timeout(Duration::from_secs(10)).unwrap();
    let mut i = chan(&rib, 1, T0, |_| {}).importer();
    give_many(&mut i, 0..3, true);
    block_import(&rib, 50);
    block_import(&rib, 4);
    go.send(()).unwrap();
    rib.settle();
    assert_eq!(imported(&rib), (3, false));
    give_many(&mut i, 3..4, true);
    rib.settle();
    assert_eq!(imported(&rib), (4, false));
}

/// 同一次换配置里先删一大批、再设上限、又加几条,而有一个分片删得慢:别的分片不能拿还没删完的
/// 条数去判新上限。
#[test]
fn a_slow_shard_does_not_count_against_the_new_limit() {
    let (rib, hooks, stopped, go) = stoppable(4, false);
    table(&rib, T0, "master4", NetType::Ip4);
    let mut i = chan(&rib, 1, T0, |c| c.trace_routes = true).importer();
    give_many(&mut i, 0..2000, true);
    rib.settle();
    assert_eq!(imported(&rib), (2000, false));
    hooks.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    give_many(&mut i, 5..2000, false);
    stopped.recv_timeout(Duration::from_secs(10)).unwrap();
    // 另外三个删完了,停着的那个还剩一大半
    let mut last = 0;
    until("另外几个分片删完", || {
        let n = imported(&rib).0;
        std::thread::sleep(Duration::from_millis(20));
        std::mem::replace(&mut last, n) == n && n < 1000
    });
    assert!(last > 100, "{last}");
    block_import(&rib, 50);
    give_many(&mut i, 3000..3040, true);
    std::thread::sleep(Duration::from_millis(100));
    go.send(()).unwrap();
    rib.settle();
    assert_eq!(imported(&rib), (45, false));
}

/// 开着 `import table` 时改接收上限:按过滤前的条数检查,不是主表的。
#[test]
fn receive_limit_counts_import_table_on_reconfigure() {
    let (rib, log) = rib(2, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let mut i = chan(&rib, 1, T0, |c| {
        c.import_table = true;
        c.in_filter = FilterSpec::Reject;
    })
    .importer();
    for k in 0..20 {
        send(
            &mut i,
            &format!("10.0.{k}.0/24"),
            Some(attrs(100, "198.51.100.1")),
        );
    }
    rib.settle();
    let s = rib.channel_stats(ChannelId(1)).unwrap();
    assert_eq!((s.raw_routes, s.imp_routes, s.filt_routes), (20, 0, 0));
    let set = |max| {
        let mut c = (*rib.channel_config(ChannelId(1)).unwrap()).clone();
        let action = LimitAction::Disable;
        c.limits.receive = Some(Limit { max, action });
        rib.reconfigure_channel(c, true).unwrap();
        rib.settle();
        log.limits.lock().unwrap().len()
    };
    assert_eq!(set(20), 0);
    assert_eq!(set(19), 1);
    assert_eq!(
        log.limits.lock().unwrap()[0],
        (ChannelId(1), LimitDir::Receive)
    );
}

/// 开着 `import table` 丢弃、恢复、对端原样重发:一条不少。
#[test]
fn shed_with_import_table_recovers_by_resend() {
    let (rib, _) = rib(3, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let mut a = chan(&rib, 1, T0, |c| {
        c.import_table = true;
        c.in_filter = filter("low", |_, r| r.attrs.preference < 150);
    })
    .importer();
    let mut b = chan(&rib, 2, T0, |_| {}).importer();
    send(&mut b, "0.0.0.0/0", Some(attrs(50, "198.51.100.2")));
    let all = |i: &mut Importer| {
        for k in 0..30u16 {
            // 十条过不了过滤器,只在 import table 里
            let p = if k < 20 { 100 } else { 200 };
            send(i, &format!("10.0.{k}.0/24"), Some(attrs(p, "198.51.100.1")));
        }
        rib.settle();
        let s = rib.channel_stats(ChannelId(1)).unwrap();
        (s.imp_routes, s.raw_routes)
    };
    assert_eq!(all(&mut a), (20, 30));
    rib.shed(ChannelId(1));
    rib.settle();
    let s = rib.channel_stats(ChannelId(1)).unwrap();
    assert_eq!((s.imp_routes, s.raw_routes, s.shed_routes), (0, 0, 30));
    // 还没恢复:重发也不收
    assert_eq!(all(&mut a), (0, 0));
    rib.set_intake(ChannelId(1), Intake::Open);
    assert_eq!(all(&mut a), (20, 30));
}

/// 安静投递一条,不处理。
fn quiet(i: &mut Importer, owed: &mut Owed, n: &str, a: RouteAttrs) {
    let src = i.source(0);
    i.update(RouteUpdate {
        net: net(n),
        src,
        attrs: Some(Arc::new(a)),
    });
    assert!(i.flush_direct(owed));
}

/// 条数从计数里看,不查表:查表会叫醒分片,就试不出有没有漏叫。
fn routes(rib: &Rib, id: u32) -> u32 {
    rib.channel_stats(ChannelId(id)).unwrap().imp_routes
}

/// 分片闲着时,`settle` 返回就已经进了表,不靠别的线程。
#[test]
fn a_few_updates_are_handled_on_the_spot() {
    let (rib, _) = rib(1, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let mut i = chan(&rib, 100, T0, |_| {}).importer();
    let mut owed = rib.owed();
    let mut spot = 0;
    for k in 0..200 {
        let a = attrs(100, "198.51.100.1");
        quiet(&mut i, &mut owed, &format!("10.0.{k}.0/24"), a);
        owed.settle();
        spot += (routes(&rib, 100) == k + 1) as u32;
        until("进表", || routes(&rib, 100) == k + 1);
    }
    // 分片线程还没睡下、机器又忙时会让给它做,所以只要求有过
    assert!(spot > 0);
}

/// 会话线程半路退出,没来得及处理:丢弃时叫醒分片,不滞留。
#[test]
fn dropped_debts_are_still_handled() {
    let (rib, _) = rib(2, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let mut i = chan(&rib, 100, T0, |_| {}).importer();
    for k in 0..20 {
        let mut owed = rib.owed();
        let a = attrs(100, "198.51.100.1");
        quiet(&mut i, &mut owed, &format!("10.0.{k}.0/24"), a);
        drop(owed);
        until("进表", || routes(&rib, 100) == k + 1);
    }
}

/// 同一轮里先有零散更新、再来一个没见过的下一跳:等它解析时,前面那些不会把分片憋住。
#[test]
fn a_new_next_hop_after_quiet_updates_does_not_stall() {
    let (rib, _) = rib(2, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let mut i = chan(&rib, 100, T0, |_| {}).importer();
    let mut igp = chan(&rib, 101, T0, |_| {}).importer();
    send(&mut igp, "203.0.113.0/24", Some(attrs(100, "198.51.100.9")));
    rib.settle();
    let mut owed = rib.owed();
    for k in 0..20 {
        let a = attrs(100, "198.51.100.1");
        quiet(&mut i, &mut owed, &format!("10.1.{k}.0/24"), a);
        let mut a = attrs(100, "198.51.100.1");
        a.dest = Dest::None;
        a.recursive = Some(Arc::new(Recursive {
            table: T0,
            via: format!("203.0.113.{}", k + 1).parse().unwrap(),
            ll: None,
            labels: Default::default(),
            flow: None,
        }));
        let t = Instant::now();
        quiet(&mut i, &mut owed, &format!("10.2.{k}.0/24"), a);
        assert!(t.elapsed() < Duration::from_millis(400), "等满了时限");
        owed.settle();
        let ip = format!("10.2.{k}.1");
        until("解析", || {
            gw_of(&rib, T0, &ip).as_deref() == Some("198.51.100.9")
        });
    }
}

/// 对端发很多份各不相同的大属性(开了扩展报文,一份能到 64 KB)又撤掉:导入的一方不能一直攒着。
#[test]
fn big_attributes_are_not_hoarded() {
    use std::sync::{Mutex, Weak};
    type Seen = Arc<Mutex<Vec<Weak<RouteAttrs>>>>;
    struct Tag(Seen);
    impl RouteFilter for Tag {
        fn run(&self, _: &FilterCtx<'_>, r: &mut Route) -> Verdict {
            let c = AttrRef::Clist(&[(64496 << 16) | 1]);
            let a = Arc::make_mut(&mut r.attrs);
            a.put(AttrCode::BGP_COMMUNITY, AttrFlags(0xc0), c);
            self.0.lock().unwrap().push(Arc::downgrade(&r.attrs));
            Verdict::Accept
        }
        fn same(&self, _: &dyn RouteFilter) -> bool {
            false
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
        fn name(&self) -> &str {
            "tag"
        }
    }
    for size in [200, 60_000] {
        let (rib, _) = rib(2, Tuning::default());
        table(&rib, T0, "master4", NetType::Ip4);
        let seen = Seen::default();
        let mut i = chan(&rib, 1, T0, |c| {
            c.in_filter = FilterSpec::Filter(Arc::new(Tag(seen.clone())));
        })
        .importer();
        let nets: Vec<String> = (0..3000)
            .map(|k| format!("10.{}.{}.0/24", k / 256, k % 256))
            .collect();
        for (k, n) in nets.iter().enumerate() {
            let mut a = attrs(100, "198.51.100.1");
            let mut raw = vec![0u8; size];
            raw[..4].copy_from_slice(&(k as u32).to_be_bytes());
            let code = AttrCode::new(ProtoClass::Bgp, 200);
            a.put(code, AttrFlags(0xc0), AttrRef::Opaque(&raw));
            let a = Arc::new(a);
            seen.lock().unwrap().push(Arc::downgrade(&a));
            let src = i.source(0);
            i.update(RouteUpdate {
                net: net(n),
                src,
                attrs: Some(a),
            });
            assert!(i.flush());
            // 用完就撤,表里也不留
            send(&mut i, n, None);
        }
        rib.settle();
        let mut held: Vec<ExtAttrs> = Vec::new();
        for a in seen.lock().unwrap().iter().filter_map(Weak::upgrade) {
            if !held.iter().any(|x| x.ptr_eq(&a.ext)) {
                held.push(a.ext.clone());
            }
        }
        let bytes: usize = held.iter().map(ExtAttrs::heap_bytes).sum();
        println!("每份 {size} 字节:留着 {} 份,{} KB", held.len(), bytes >> 10);
        assert!(bytes < 1 << 20, "{bytes}");
    }
}

/// 过滤器凭来源就必拒 BGP 的(OSPF 只引入本机地址):全表怎么变都不叫醒它,轮到它的事一次不能漏叫。
///
/// 收的一方照真的来:叫了才去取。与总是送过去的老办法逐步比:手里的路由、各项计数都要一样。
#[test]
fn a_channel_that_never_takes_bgp_is_not_woken_for_it() {
    use std::sync::atomic::{AtomicUsize, Ordering::*};
    struct OnlyDevice(bool);
    impl RouteFilter for OnlyDevice {
        fn run(&self, _: &FilterCtx<'_>, r: &mut Route) -> Verdict {
            match r.attrs.source == RtsSource::Device {
                true => Verdict::Accept,
                false => Verdict::Reject,
            }
        }
        fn same(&self, _: &dyn RouteFilter) -> bool {
            false
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
        fn name(&self) -> &str {
            "only_device"
        }
        fn rejects_source(&self, s: RtsSource) -> bool {
            self.0 && s == RtsSource::Bgp
        }
    }
    struct NotOwn(ProtoId);
    impl ExportPolicy for NotOwn {
        fn preexport(&self, r: &Route) -> PreExport {
            match r.src.proto == self.0 {
                true => PreExport::Reject,
                false => PreExport::Process,
            }
        }
        fn never(&self, src: ProtoId, _: Option<&PeerRef>) -> bool {
            src == self.0
        }
        fn origin_only(&self) -> bool {
            true
        }
    }
    let run = |early: bool| {
        let (rib, _) = rib(3, Tuning::default());
        table(&rib, T0, "master4", NetType::Ip4);
        // 1、2 是 BGP,3 是直连,4 是静态,9 是收的一方自己
        let mut im: Vec<_> = [1, 2, 3, 4]
            .map(|k| chan(&rib, k, T0, |_| {}).importer())
            .into();
        let ch = chan(&rib, 9, T0, |c| {
            c.policy = Arc::new(NotOwn(ProtoId(9)));
            c.out_filter = FilterSpec::Filter(Arc::new(OnlyDevice(early)));
        });
        im.push(ch.importer());
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let mut e = ch.exporter(Arc::new(move || {
            c.fetch_add(1, SeqCst);
        }));
        let route = |r: &mut Rng, k: usize| {
            let gw = format!("198.51.100.{}", 1 + r.below(3));
            let mut a = attrs(100 + r.below(3) as u16, &gw);
            match k {
                0 | 1 => {
                    a.source = RtsSource::Bgp;
                    a.bgp = Some(some_peer(k as u32 + 1));
                }
                2 => a.source = RtsSource::Device,
                4 => a.source = RtsSource::Ospf,
                _ => {}
            }
            // 带着对端信息、来源却不是 BGP 的,现在没有代码会造出来;真出现了也不能漏
            if k == 2 && r.below(2) == 0 {
                a.bgp = Some(some_peer(3));
            }
            a
        };
        let mut r = Rng(7);
        let (mut peer, mut log, mut seen, mut idle) = (Peer::default(), vec![], 0, 0);
        // 先有一些,再开始下发
        for step in 0..6000 {
            if step == 300 {
                e.start();
                // 开始和下一条变化谁先到分片不一定,计数会差一条
                rib.settle();
            }
            // 大半是 BGP 的变化,与真的一样
            let k = [0, 0, 0, 0, 1, 1, 1, 2, 3, 4][r.below(10) as usize];
            // 一半的 BGP 变化落在别人不碰的前缀上:这些一次都不该叫
            let pure = k < 2 && r.below(2) == 0;
            let n = format!("10.{}.{}.0/24", pure as u8, r.below(60));
            let a = (r.below(3) > 0).then(|| route(&mut r, k));
            send(&mut im[k], &n, a);
            rib.settle();
            let now = calls.load(SeqCst);
            if now != seen {
                // 叫了才取,取到空为止
                seen = now;
                let mut v = vec![];
                while e.poll(1000, &mut v) {}
                idle += (pure && step >= 300) as usize;
                peer.apply(v);
            }
            // 该有的:最优路由是直连的那些
            let want: Vec<Net> = dump(&rib, T0)
                .into_iter()
                .filter(|(_, l)| l[0].attrs.source == RtsSource::Device)
                .map(|x| x.0)
                .collect();
            let have: Vec<Net> = peer.have.keys().map(|k| k.0).collect();
            if step >= 300 {
                assert_eq!(have, want, "第 {step} 步,漏叫了");
            }
            if step % 50 == 0 {
                log.push(format!("{:?}", rib.channel_stats(ChannelId(9)).unwrap()));
            }
        }
        (log, idle, seen)
    };
    let (slow, idle, all) = run(false);
    let (fast, wasted, few) = run(true);
    assert_eq!(slow, fast);
    println!("叫了 {all} 次,只有 BGP 的前缀占 {idle} 次;改后 {few} 次,占 {wasted} 次");
    assert!(
        idle > 500 && wasted == 0 && few < all / 2,
        "{idle} {wasted}"
    );
}

/// 判断来源只看 `source`:带对端信息的直连路由照样要叫、要送到;不带对端信息的 BGP 路由照样挡下。
#[test]
fn the_origin_gate_looks_at_source_not_at_the_peer() {
    use std::sync::atomic::{AtomicUsize, Ordering::*};
    struct NoBgp;
    impl RouteFilter for NoBgp {
        fn run(&self, _: &FilterCtx<'_>, r: &mut Route) -> Verdict {
            match r.attrs.source == RtsSource::Bgp {
                true => Verdict::Reject,
                false => Verdict::Accept,
            }
        }
        fn same(&self, _: &dyn RouteFilter) -> bool {
            true
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
        fn name(&self) -> &str {
            "no_bgp"
        }
        fn rejects_source(&self, s: RtsSource) -> bool {
            s == RtsSource::Bgp
        }
    }
    let (rib, _) = rib(1, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    let mut i = chan(&rib, 1, T0, |_| {}).importer();
    let ch = chan(&rib, 9, T0, |c| {
        c.out_filter = FilterSpec::Filter(Arc::new(NoBgp));
    });
    let calls = Arc::new(AtomicUsize::new(0));
    let c = calls.clone();
    let mut e = ch.exporter(Arc::new(move || {
        c.fetch_add(1, SeqCst);
    }));
    e.start();
    let mut peer = Peer::default();
    peer.apply(collect(&rib, &mut e));
    // 同一个来源、同一个对端,只有 `source` 不同:记着上一次结果的也不能弄混
    let mut put = |n: &str, source, with_peer: bool| {
        let mut a = attrs(100, "198.51.100.1");
        a.source = source;
        a.bgp = with_peer.then(|| some_peer(1));
        let before = calls.load(SeqCst);
        send(&mut i, n, Some(a));
        rib.settle();
        let woken = calls.load(SeqCst) - before;
        peer.apply(collect(&rib, &mut e));
        (woken, peer.have.len())
    };
    assert_eq!(put("10.0.1.0/24", RtsSource::Bgp, true), (0, 0));
    assert_eq!(put("10.0.2.0/24", RtsSource::Device, true), (1, 1));
    assert_eq!(put("10.0.3.0/24", RtsSource::Bgp, true), (0, 1));
    assert_eq!(put("10.0.4.0/24", RtsSource::Bgp, false), (0, 1));
    assert_eq!(put("10.0.5.0/24", RtsSource::Static, true), (1, 2));
    // 换成 BGP 的要撤销
    assert_eq!(put("10.0.2.0/24", RtsSource::Bgp, true), (1, 1));
}

fn some_peer(id: u32) -> PeerRef {
    PeerRef(Arc::new(BgpPeer {
        proto: ProtoId(id),
        remote_ip: std::net::Ipv4Addr::from(0xc000_0200 + id).into(),
        iface: IfIndex(0),
        vrf: None,
        local_as: 64496,
        remote_as: 64500 + id,
        confederation: 0,
        remote_id: RouterId(id),
        rr_cluster_id: 0,
        is_internal: false,
        is_interior: false,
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

/// pipe 灌完才报:每一侧各报一次,报的时候对端表里已经齐了;重灌再报,表空也报;灌到一半停掉不报。
#[test]
fn pipe_reports_when_fed() {
    const N: usize = 3000;
    for shards in [1, 4] {
        let t = Tuning {
            quantum: 8,
            ..Tuning::default()
        };
        let (rib, log) = rib(shards, t);
        table(&rib, T0, "master4", NetType::Ip4);
        table(&rib, T1, "other", NetType::Ip4);
        let mut i = chan(&rib, 1, T0, |_| {}).importer();
        for k in 0..N {
            let n = format!("10.{}.{}.0/24", k >> 8, k & 255);
            send(&mut i, &n, Some(attrs(100, "198.51.100.1")));
        }
        rib.settle();
        rib.add_proto(ProtoId(9), "pipe1", ProtoClass::Pipe);
        let cfg = PipeConfig {
            proto: ProtoId(9),
            router_id: RouterId(1),
            primary: ChannelId(10),
            primary_table: T0,
            peer: ChannelId(11),
            peer_table: T1,
            import: FilterSpec::Accept,
            export: FilterSpec::Accept,
            import_limit: None,
            export_limit: None,
            trace_routes: false,
            trace_filters: false,
        };
        let (a, b) = (cfg.primary, cfg.peer);
        let take = || {
            let mut v = std::mem::take(&mut *log.fed.lock().unwrap());
            v.sort();
            v
        };
        // 首灌;对端表是空的,那一侧照样报
        rib.open_pipe(cfg.clone()).unwrap();
        until("灌完", || log.fed.lock().unwrap().contains(&a));
        assert_eq!(dump(&rib, T1).len(), N, "报早了");
        rib.settle();
        assert_eq!(take(), [a, b]);
        // 只重灌一个方向
        rib.reload_pipe(cfg.proto, false, true);
        rib.settle();
        assert_eq!(take(), [a]);
        // 软重配置:只换过滤器,已有的不动,也不报;`reload` 才重新过
        let shut = PipeConfig {
            export: FilterSpec::Reject,
            ..cfg.clone()
        };
        rib.reconfigure_pipe(shut).unwrap();
        rib.settle();
        assert_eq!((take(), dump(&rib, T1).len()), (vec![], N));
        rib.reload_pipe(cfg.proto, false, true);
        rib.settle();
        assert_eq!((take(), dump(&rib, T1).len()), (vec![a], 0));
        // 换过滤器引起的重灌
        let gate = Arc::new(std::sync::Mutex::new(()));
        let g = gate.clone();
        let less = PipeConfig {
            export: filter("gate", move |_, _| {
                drop(g.lock().unwrap());
                true
            }),
            ..cfg.clone()
        };
        assert!(rib.reconfigure_pipe(less).unwrap().export);
        rib.reload_pipe(cfg.proto, false, true);
        rib.settle();
        assert_eq!(take(), [a]);
        // 灌到一半又重灌:只报最后一遍。过滤器卡着,各分片都走不完第一遍
        let hold = gate.lock().unwrap();
        for _ in 0..5 {
            rib.reload_pipe(cfg.proto, false, true);
        }
        drop(hold);
        rib.settle();
        assert_eq!(take(), [a]);
        // 灌到一半停掉
        let hold = gate.lock().unwrap();
        rib.reload_pipe(cfg.proto, false, true);
        rib.close_pipe(cfg.proto).unwrap();
        drop(hold);
        rib.settle();
        assert_eq!(take(), []);
        assert_eq!(dump(&rib, T1).len(), 0);
    }
}

/// 守护进程里的样子:路由先在,pipe 后开,一条也没放行过。
#[test]
fn a_pipe_that_never_passed_anything_exported_nothing() {
    for (peer, shards) in [(ChannelId(11), 4), (ChannelId(10 | 1 << 14), 1)] {
        let (rib, _) = rib(shards, Tuning::default());
        table(&rib, T0, "master4", NetType::Ip4);
        table(&rib, T1, "other", NetType::Ip4);
        let mut a = chan(&rib, 1, T0, |_| {}).importer();
        send(&mut a, "10.0.0.0/24", Some(attrs(100, "198.51.100.1")));
        rib.settle();
        rib.add_proto(ProtoId(9), "pp", ProtoClass::Pipe);
        rib.open_pipe(PipeConfig {
            proto: ProtoId(9),
            router_id: RouterId(1),
            primary: ChannelId(10),
            primary_table: T0,
            peer,
            peer_table: T1,
            import: FilterSpec::Reject,
            export: filter("no", |_, _| false),
            import_limit: None,
            export_limit: None,
            trace_routes: false,
            trace_filters: false,
        })
        .unwrap();
        rib.settle();
        let q = Query {
            export: Some((ChannelId(10), ExportView::Exported)),
            bird_order: true,
            ..Query::all(T0)
        };
        assert_eq!(rib.query_count(q.clone()).shown, 0, "{peer:?}");
        assert_eq!(rib.query(q).unwrap().count(), 0, "{peer:?}");
    }
}

/// `debug routes`:送出的一侧也写,在对端表收下那一行之前,与 BIRD 的 `do_rt_notify()` 一样。
#[test]
fn a_pipe_traces_what_it_sends() {
    let (rib, log) = rib(1, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    table(&rib, T1, "other", NetType::Ip4);
    let mut a = chan(&rib, 1, T0, |_| {}).importer();
    rib.add_proto(ProtoId(9), "pp", ProtoClass::Pipe);
    rib.open_pipe(PipeConfig {
        proto: ProtoId(9),
        router_id: RouterId(1),
        primary: ChannelId(10),
        primary_table: T0,
        peer: ChannelId(11),
        peer_table: T1,
        import: FilterSpec::Reject,
        export: filter("low", |_, r| r.attrs.preference < 1000),
        import_limit: None,
        export_limit: None,
        trace_routes: true,
        trace_filters: false,
    })
    .unwrap();
    // 首次灌完再送,不然同一条会经两条路到
    rib.settle();
    let mut step = |pref: Option<u16>| {
        let to = pref.map(|p| attrs(p, "198.51.100.1"));
        send(&mut a, "10.0.0.0/24", to);
        rib.settle();
        std::mem::take(&mut *log.traces.lock().unwrap())
    };
    let line = |s: &str| format!("{s} 10.0.0.0/24 unicast");
    let [out, back] = ["10 <", "11 >"];
    let both = |x: &str, y: &str| [line(&format!("{out} {x}")), line(&format!("{back} {y}"))];
    assert_eq!(step(Some(100)), both("added", "added [best]"));
    assert_eq!(step(Some(200)), both("replaced", "added [best]"));
    assert_eq!(step(None), both("removed", "removed [sole]"));
    assert_eq!(step(Some(100)), both("added", "added [best]"));
    // 变得过不去了,也是撤
    assert_eq!(step(Some(2000)), both("removed", "removed [sole]"));
    // 本来就没送过去
    assert!(step(None).is_empty());
}

/// 同一次换配置里既换过滤器又删路由:先删,再重灌,对端表里一下都不该出现。重灌排在前面就会先送过去再撤。
#[test]
fn a_pipe_feeds_after_the_withdrawals() {
    let (rib, log) = rib(1, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    table(&rib, T1, "other", NetType::Ip4);
    let mut a = chan(&rib, 1, T0, |_| {}).importer();
    rib.add_proto(ProtoId(9), "pp", ProtoClass::Pipe);
    let cfg = PipeConfig {
        proto: ProtoId(9),
        router_id: RouterId(1),
        primary: ChannelId(10),
        primary_table: T0,
        peer: ChannelId(11),
        peer_table: T1,
        import: FilterSpec::Reject,
        export: FilterSpec::Reject,
        import_limit: None,
        export_limit: None,
        trace_routes: true,
        trace_filters: false,
    };
    rib.open_pipe(cfg.clone()).unwrap();
    let mut all = |on: bool| {
        for k in 0..100 {
            let to = on.then(|| attrs(100, "198.51.100.1"));
            send(&mut a, &format!("10.0.{k}.0/24"), to);
        }
    };
    all(true);
    rib.settle();
    let export = FilterSpec::Accept;
    let c = rib.reconfigure_pipe(PipeConfig { export, ..cfg }).unwrap();
    all(false);
    rib.reload_pipe(ProtoId(9), c.import, c.export);
    rib.settle();
    assert_eq!(dump(&rib, T1).len(), 0);
    let seen = log.traces.lock().unwrap();
    assert!(seen.is_empty(), "{:?}", &seen[..seen.len().min(4)]);
}

/// 记下来要重灌的 pipe,轮到时已经关了:什么都不做,也灌不到顶替它的那个上。
#[test]
fn a_pipe_that_is_gone_is_not_fed() {
    let (rib, log) = rib(2, Tuning::default());
    table(&rib, T0, "master4", NetType::Ip4);
    table(&rib, T1, "other", NetType::Ip4);
    let mut a = chan(&rib, 1, T0, |_| {}).importer();
    for k in 0..100 {
        let to = Some(attrs(100, "198.51.100.1"));
        send(&mut a, &format!("10.0.{k}.0/24"), to);
    }
    let pipe = |id: u32, export| PipeConfig {
        proto: ProtoId(id),
        router_id: RouterId(1),
        primary: ChannelId(10 * id),
        primary_table: T0,
        peer: ChannelId(10 * id + 1),
        peer_table: T1,
        import: FilterSpec::Reject,
        export,
        import_limit: None,
        export_limit: None,
        trace_routes: true,
        trace_filters: false,
    };
    rib.add_proto(ProtoId(8), "old", ProtoClass::Pipe);
    rib.add_proto(ProtoId(9), "new", ProtoClass::Pipe);
    rib.open_pipe(pipe(8, FilterSpec::Reject)).unwrap();
    rib.settle();
    let c = rib.reconfigure_pipe(pipe(8, FilterSpec::Accept)).unwrap();
    assert!(c.export);
    rib.close_pipe(ProtoId(8)).unwrap();
    rib.reload_pipe(ProtoId(8), c.import, c.export);
    until("清空", || log.flushed.lock().unwrap().len() == 2);
    rib.settle();
    assert_eq!(dump(&rib, T1).len(), 0);
    rib.open_pipe(pipe(9, FilterSpec::Accept)).unwrap();
    rib.settle();
    let traces = || log.traces.lock().unwrap().len();
    let was = traces();
    assert_eq!((dump(&rib, T1).len(), was > 0), (100, true));
    rib.reload_pipe(ProtoId(8), c.import, c.export);
    rib.settle();
    assert_eq!((dump(&rib, T1).len(), traces()), (100, was));
}

/// 取的一方歇着时:内核里那条走不通了(撤了、被过滤掉、换了下一跳),哪怕有别的顶上,也要马上叫,
/// 更好的那条已经送出、还没取走时也一样;来了更好的、同一来源只换属性,旧的还走得通,攒着等它自己回来。
#[test]
fn losing_the_best_route_wakes_a_resting_consumer() {
    use std::sync::atomic::{AtomicUsize, Ordering::*};
    struct Low;
    impl RouteFilter for Low {
        fn run(&self, _: &FilterCtx<'_>, r: &mut Route) -> Verdict {
            match r.attrs.preference < 1000 {
                true => Verdict::Accept,
                false => Verdict::Reject,
            }
        }
        fn same(&self, _: &dyn RouteFilter) -> bool {
            false
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
        fn name(&self) -> &str {
            "low"
        }
    }
    // (第几个对端, 优先级和下一跳的末位);空的是撤销。一开始 0 号是 200、走 1,1 号是 100、走 2。
    // 最后一步叫不叫看第三栏,之前的都不该叫
    type Step = (usize, Option<(u16, u8)>);
    let cases: [(&str, &[Step], bool); 13] = [
        ("最优撤了,次优顶上", &[(0, None)], true),
        ("最优被过滤掉,次优顶上", &[(0, Some((1000, 1)))], true),
        ("最优只换属性", &[(0, Some((210, 1)))], false),
        ("最优换了下一跳", &[(0, Some((210, 3)))], true),
        ("最优变差,让给次优", &[(0, Some((50, 1)))], false),
        ("最优换了下一跳,让给次优", &[(0, Some((50, 3)))], true),
        ("来了更好的", &[(1, Some((300, 2)))], false),
        ("撤的是落选的", &[(1, None)], false),
        ("落选的换下一跳", &[(1, Some((90, 3)))], false),
        (
            "更好的攒着时,内核里那条撤了",
            &[(1, Some((300, 2))), (0, None)],
            true,
        ),
        (
            "更好的攒着时,内核里那条换下一跳",
            &[(1, Some((300, 2))), (0, Some((200, 3)))],
            true,
        ),
        (
            "更好的攒着时,内核里那条只换属性",
            &[(1, Some((300, 2))), (0, Some((210, 1)))],
            false,
        ),
        ("更好的攒着,又撤了", &[(1, Some((300, 2))), (1, None)], true),
    ];
    for mode in [ExportMode::Optimal, ExportMode::Any] {
        for (what, steps, urgent) in cases {
            let (rib, _) = rib(2, Tuning::default());
            table(&rib, T0, "master4", NetType::Ip4);
            let mut im = [1, 2].map(|k| {
                let c = chan(&rib, k, T0, |c| {
                    c.in_filter = FilterSpec::Filter(Arc::new(Low));
                });
                c.importer()
            });
            let n = "10.0.0.0/24";
            send(&mut im[0], n, Some(from_peer(attrs(200, "198.51.100.1"))));
            send(&mut im[1], n, Some(from_peer(attrs(100, "198.51.100.2"))));
            let calls = Arc::new(AtomicUsize::new(0));
            let c = calls.clone();
            let mut e = chan(&rib, 9, T0, |c| {
                c.mode = mode;
                // 必拒的不叫醒,要看叫不叫得放行
                c.out_filter = FilterSpec::Accept;
            })
            .exporter(Arc::new(move || {
                c.fetch_add(1, SeqCst);
            }));
            e.gather();
            e.start();
            rib.settle();
            let mut v = vec![];
            while e.poll(100, &mut v) {}
            assert!(e.rest());
            // 逐条导出的不写内核,落选的变化另算,只看最优的
            if mode == ExportMode::Any && steps.len() > 1 {
                continue;
            }
            for (i, &(who, to)) in steps.iter().enumerate() {
                let from = calls.load(SeqCst);
                let to = to.map(|(p, g)| from_peer(attrs(p, &format!("198.51.100.{g}"))));
                send(&mut im[who], n, to);
                rib.settle();
                let want = urgent && i + 1 == steps.len();
                assert_eq!(calls.load(SeqCst) > from, want, "{mode:?} {what} 第 {i} 步");
            }
        }
    }
}

fn roa(k: u32, asn: u32) -> Net {
    Net::Roa4 {
        prefix: Prefix4::masked((0x0b00_0000 + (k << 8)).into(), 24).unwrap(),
        max_len: 24,
        asn,
    }
}
fn covered(k: u32) -> Net {
    Net::Ip4(Prefix4::masked((0x0b00_0000 + (k << 8)).into(), 24).unwrap())
}
fn give(i: &mut Importer, a: &Arc<RouteAttrs>, k: u32, asn: u32, on: bool) {
    let src = i.source(0);
    i.update(RouteUpdate {
        net: roa(k, asn),
        src,
        attrs: on.then(|| a.clone()),
    });
}
fn roa_table(rib: &Rib, settle: i64) {
    let mut c = TableConfig::new("r4", NetType::Roa4);
    c.min_settle = BTime::from_secs(settle);
    c.max_settle = BTime::from_secs(settle);
    rib.create_table(T1, c).unwrap();
}

/// 收下的 ROA 当场生效,不等分片;走原路的这时还没到(不然什么也没测到)。之后不管表里有没有变化,
/// 结果都不倒退,也不因此多通知重载。
#[test]
fn accepted_roas_count_at_once() {
    const N: u32 = 100_000;
    let (rib, log) = rib(1, Tuning::default());
    roa_table(&rib, 60);
    let a = Arc::new(RouteAttrs::new(RtsSource::Rpki, Dest::None, 100));
    let mut r = chan(&rib, 1, T1, |_| {}).importer();
    let env = rib.filter_env();
    let at = |k: u32, asn: u32| env.roa_check(T1, &covered(k), asn);
    (0..N).for_each(|k| give(&mut r, &a, k, 1, true));
    // 分片收不下这么多,送不完;看得见的不受影响
    assert!(!r.flush(), "一次就送完了,用例测不出东西");
    assert_eq!(
        (at(N - 1, 1), at(N - 1, 2)),
        (RoaResult::Valid, RoaResult::Invalid)
    );
    r.flush_wait();
    let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
    rib.settle();
    // 整表重报:分片那边一条变化也没有。这期间一直查,一刻都不能没有
    for _ in 0..3 {
        (0..N).for_each(|k| give(&mut r, &a, k, 1, true));
        r.flush_wait();
        for k in (0..N).step_by(997) {
            assert_eq!(at(k, 1), RoaResult::Valid, "{k}");
        }
    }
    rib.settle();
    assert!((0..N).step_by(97).all(|k| at(k, 1) == RoaResult::Valid));
    assert!(std::time::Instant::now() < end + std::time::Duration::from_secs(60));
    // 撤掉的最后要没有
    (0..N).for_each(|k| give(&mut r, &a, k, 1, false));
    r.flush_wait();
    until("撤销生效", || {
        (0..N).step_by(97).all(|k| at(k, 1) == RoaResult::Unknown)
    });
    assert!(log.roa.lock().unwrap().is_empty(), "不能多通知重载");
}

/// 没被收下的,不留在过滤器看的那份里;另一个来源还有的,撤一个不受影响;句柄没送完就没了也一样收尾。
#[test]
fn early_roas_leave_no_trace() {
    let (rib, _) = rib(2, Tuning::default());
    roa_table(&rib, 1);
    let a = Arc::new(RouteAttrs::new(RtsSource::Rpki, Dest::None, 100));
    let env = rib.filter_env();
    let at = |k: u32, asn: u32| env.roa_check(T1, &covered(k), asn);
    let mut one = chan(&rib, 1, T1, |_| {}).importer();
    let mut two = chan(&rib, 2, T1, |_| {}).importer();
    // 加了马上撤
    give(&mut one, &a, 1, 1, true);
    give(&mut one, &a, 1, 1, false);
    // 两个来源都有,撤一个
    give(&mut one, &a, 2, 1, true);
    give(&mut two, &a, 2, 1, true);
    one.flush_wait();
    two.flush_wait();
    give(&mut one, &a, 2, 1, false);
    one.flush_wait();
    until("加了又撤的没了", || at(1, 1) == RoaResult::Unknown);
    rib.settle();
    assert_eq!(at(2, 1), RoaResult::Valid);
    // 被过滤器拒的,`import keep filtered` 也不生效
    let no = |c: &mut ChannelConfig| {
        c.in_filter = FilterSpec::Reject;
        c.keep_filtered = true;
    };
    let mut kept = chan(&rib, 3, T1, no).importer();
    give(&mut kept, &a, 3, 1, true);
    kept.flush();
    assert_eq!(at(3, 1), RoaResult::Unknown);
    // 有条数上限的走原路
    let lim = |c: &mut ChannelConfig| {
        c.limits.import = Some(Limit {
            max: 1,
            action: LimitAction::Block,
        });
    };
    let mut few = chan(&rib, 4, T1, lim).importer();
    // 名额各分片共用,谁先处理谁占:一起给的话,占到的不一定是第一条
    for k in 10..13 {
        give(&mut few, &a, k, 1, true);
        few.flush_wait();
        rib.settle();
    }
    until("上限内的生效", || at(10, 1) == RoaResult::Valid);
    assert_eq!(
        (at(11, 1), at(12, 1)),
        (RoaResult::Unknown, RoaResult::Unknown)
    );
    // 句柄没送完就丢:送出去的照常,清空之后什么都不剩
    (100..60_100).for_each(|k| give(&mut two, &a, k, 1, true));
    two.flush();
    two.op(ChannelOp::Flush);
    drop(two);
    until("清空", || {
        [2, 100, 30_000, 60_099]
            .iter()
            .all(|k| at(*k, 1) == RoaResult::Unknown)
    });
}

fn later(i: &mut Importer, a: &Arc<RouteAttrs>, k: u32, asn: u32, on: bool) {
    let src = i.source(0);
    i.put_off(RouteUpdate {
        net: roa(k, asn),
        src,
        attrs: on.then(|| a.clone()),
    });
}

/// 先收下、后进表:生效不等进表,也不往分片送;进表的次序与收到的一样。随机增删、刷新、随时送一点,
/// 和逐条照做的比。
#[test]
fn roas_read_ahead_keep_their_order() {
    let (rib, _) = rib(3, Tuning::default());
    roa_table(&rib, 60);
    let a = Arc::new(RouteAttrs::new(RtsSource::Rpki, Dest::None, 100));
    // 属性换了要另起一段
    let b = Arc::new(RouteAttrs::new(RtsSource::Rpki, Dest::None, 101));
    let mut r = chan(&rib, 1, T1, |_| {}).importer();
    let env = rib.filter_env();
    let at = |k: u32, asn: u32| env.roa_check(T1, &covered(k), asn);
    later(&mut r, &a, 9999, 1, true);
    assert_eq!(at(9999, 1), RoaResult::Unknown, "还没说这一轮收完了");
    r.take_effect();
    assert_eq!(at(9999, 1), RoaResult::Valid);
    assert!(r.behind().len > 0);
    assert_eq!(r.progress(), (1, 0), "不该送出去");
    r.flush_wait();
    assert_eq!((r.behind().len, r.progress()), (0, (1, 1)));

    const KEYS: u32 = 400;
    let mut rng = Rng(11);
    // 值是"这一次刷新里报过没有"
    let mut want = std::collections::HashMap::from([((9999, 1), true)]);
    let mut fresh = false;
    for step in 0..40_000 {
        let (k, asn) = (rng.below(KEYS as u64) as u32, 1 + rng.below(3) as u32);
        match rng.below(1000) {
            0 if !fresh => {
                fresh = true;
                want.values_mut().for_each(|v| *v = false);
                r.op(ChannelOp::RefreshBegin);
            }
            1..4 if fresh => {
                fresh = false;
                want.retain(|_, v| *v);
                r.op(ChannelOp::RefreshEnd);
            }
            4..8 => drop(r.flush()),
            8..20 => r.take_effect(),
            x => {
                let on = x % 5 < 3;
                let with = if x % 7 == 0 { &b } else { &a };
                // 混着走原路的,也不能抢先
                let f = if x % 11 == 0 { give } else { later };
                f(&mut r, with, k, asn, on);
                if on {
                    want.insert((k, asn), true);
                } else {
                    want.remove(&(k, asn));
                }
            }
        }
        if step % 4000 == 3999 {
            r.flush_wait();
            let (all, done) = r.progress();
            assert_eq!(all, done);
            until("和逐条照做的一样", || {
                (0..KEYS).all(|k| {
                    let any = (1..4).any(|n| want.contains_key(&(k, n)));
                    (1..4).all(|n| {
                        let to = match (want.contains_key(&(k, n)), any) {
                            (true, _) => RoaResult::Valid,
                            (_, true) => RoaResult::Invalid,
                            _ => RoaResult::Unknown,
                        };
                        at(k, n) == to
                    })
                })
            });
        }
    }
}

/// 分片卡住时来源一直灌:攒到上限就停读,占的内存也记在账上;要逐条过滤的通道一堵就停。通了以后都收完。
#[test]
fn a_stuck_shard_stops_the_reading() {
    const TURN: u32 = 13_000;
    let ours: FilterSpec = FilterSpec::Filter(Arc::new(F("all", Box::new(|_, _| true))));
    // (要逐条过滤, 内存级别, 最多攒多少)
    for (filter, level, cap) in [
        (false, PressureLevel::Normal, 1 << 20),
        (false, PressureLevel::Elevated, 32 * 1024),
        (true, PressureLevel::Normal, 32 * 1024),
    ] {
        let p = Arc::new(Pressure::default());
        p.set(level, PressureLevel::Normal);
        p.set_now(level, PressureLevel::Normal);
        let log = Arc::new(Log::default());
        let rib = Rib::new(RibConfig {
            shards: 1,
            pressure: p.clone(),
            ..RibConfig::new(log.clone())
        });
        roa_table(&rib, 60);
        let a = Arc::new(RouteAttrs::new(RtsSource::Rpki, Dest::None, 100));
        let mut r = chan(&rib, 1, T1, |c| {
            if filter {
                c.in_filter = ours.clone();
            }
        })
        .importer();
        // "清空做完了"是在分片线程里报的:拿着这把锁,它就停在那里
        let held = log.flushed.lock().unwrap();
        chan(&rib, 2, T1, |_| {}).importer().op(ChannelOp::Flush);
        // 照收报文的线程那样:停读之前一轮接一轮
        let (mut k, mut full) = (0, false);
        // 排着的都取出来了、只堵着半路上的:照样算有没送完的,收的一方靠这个定时
        while r.flush() {
            assert_eq!(r.behind().due, None);
            for _ in 0..1000 {
                later(&mut r, &a, k % 0xffff, 1 + k / 0xffff, true);
                k += 1;
            }
            assert!(k < 100_000, "堵不住");
        }
        let b = r.behind();
        assert!(b.len > 0 && b.len <= 1000 && b.due.is_some(), "{b:?}");
        while !full {
            for _ in 0..TURN {
                later(&mut r, &a, k % 0xffff, 1 + k / 0xffff, true);
                k += 1;
            }
            r.take_effect();
            r.flush();
            full = r.behind().full(false);
            assert!(k < 3_000_000, "停不下来");
        }
        let b = r.behind();
        assert!(
            b.len <= cap + TURN as usize && k as usize <= cap + 32 * 1024 + 2 * TURN as usize,
            "{b:?} {k}"
        );
        let used: usize = p
            .accounts()
            .iter()
            .filter(|x| x.0.ends_with(" queue"))
            .map(|x| x.1)
            .sum();
        // `len` 是折合的,每一段多折了 64 条;整段整段的差不到百分之一
        assert!(used >= b.len * 24 / 100 * 99, "{used} {b:?}");
        println!(
            "{filter} {level:?}: 上限 {}, 灌了 {k}, 攒着 {}, 记账 {used} 字节",
            b.max, b.len
        );
        r.flush();
        assert!(r.behind().full(true), "没腾出位置,不能又去读");
        drop(held);
        r.flush_wait();
        assert!(!r.behind().full(true));
        assert_eq!(r.behind().len, 0);
    }
}

/// 来源一轮里塞进来的:一对空刷新、一条零散的 ROA,重复 `n` 次。
fn scraps(r: &mut Importer, a: &Arc<RouteAttrs>, k: &mut u32, n: u32) {
    for _ in 0..n {
        r.op(ChannelOp::RefreshBegin);
        later(r, a, *k % 0xffff, 1, true);
        r.op(ChannelOp::RefreshEnd);
        *k += 1;
    }
}

/// 来源不等我们查询,连着报"整个重来"和单条的 ROA,分片又卡住:很快就停读,不按条数攒到一百万步。
#[test]
fn a_flood_of_scraps_stops_the_reading() {
    let p = Arc::new(Pressure::default());
    let log = Arc::new(Log::default());
    let rib = Rib::new(RibConfig {
        shards: 1,
        pressure: p.clone(),
        ..RibConfig::new(log.clone())
    });
    roa_table(&rib, 60);
    let a = Arc::new(RouteAttrs::new(RtsSource::Rpki, Dest::None, 100));
    let mut r = chan(&rib, 1, T1, |_| {}).importer();
    let held = log.flushed.lock().unwrap();
    chan(&rib, 2, T1, |_| {}).importer().op(ChannelOp::Flush);
    let mut k = 0;
    // 一开头就排着,不走直接送的路
    later(&mut r, &a, 0xffff, 1, true);
    while !r.behind().full(false) {
        scraps(&mut r, &a, &mut k, 2000);
        r.take_effect();
        r.flush_some();
        assert!(k <= 10_000, "停不下来:{:?}", r.behind());
    }
    let used: usize = p
        .accounts()
        .iter()
        .filter(|x| x.0.ends_with(" queue"))
        .map(|x| x.1)
        .sum();
    // 一步至少几十字节,每次三步
    assert!(used >= k as usize * 3 * 40 && used < 16 << 20, "{used} {k}");
    drop(held);
    r.flush_wait();
    assert_eq!(r.behind().len, 0);
}

/// 同样的来源一直不停,分片不堵:中间夹的一条撤销几轮之内就送出去,不会一轮只送一步、排在后头等。
#[test]
fn a_withdrawal_among_scraps_is_not_left_behind() {
    let (rib, _) = rib(1, Tuning::default());
    roa_table(&rib, 60);
    let a = Arc::new(RouteAttrs::new(RtsSource::Rpki, Dest::None, 100));
    let mut r = chan(&rib, 1, T1, |_| {}).importer();
    let mut k = 0;
    later(&mut r, &a, 0xffff, 1, true);
    scraps(&mut r, &a, &mut k, 500);
    later(&mut r, &a, 0xffff, 1, false);
    let to = r.progress().0;
    let mut turns = 0;
    let end = Instant::now() + Duration::from_secs(30);
    while r.progress().1 < to {
        assert!(Instant::now() < end, "{:?}", r.progress());
        match r.flush_some() {
            // 分片忙是另一回事,不算轮数
            Sent::Stuck => std::thread::sleep(Duration::from_millis(1)),
            _ => turns += 1,
        }
        if !r.behind().full(false) {
            scraps(&mut r, &a, &mut k, 500);
        }
        assert!(turns <= 20, "{:?}", r.progress());
    }
}

/// 灌到一半协议停了、句柄没了:排着的和提前生效的都不留。
#[test]
fn roas_read_ahead_vanish_with_the_channel() {
    const N: u32 = 100_000;
    let (rib, _) = rib(1, Tuning::default());
    roa_table(&rib, 60);
    let a = Arc::new(RouteAttrs::new(RtsSource::Rpki, Dest::None, 100));
    let env = rib.filter_env();
    let at = |k: u32| env.roa_check(T1, &covered(k), 1);
    let gone = |what| {
        until(what, || {
            (0..N).step_by(997).all(|k| at(k) == RoaResult::Unknown)
        })
    };
    let load = |id| {
        let mut r = chan(&rib, id, T1, |_| {}).importer();
        (0..N).for_each(|k| later(&mut r, &a, k, 1, true));
        r.take_effect();
        assert_eq!(at(N - 1), RoaResult::Valid);
        assert!(!r.flush() && r.behind().len > 0, "一次就送完了,测不出东西");
        r
    };
    let mut r = load(1);
    r.op(ChannelOp::Flush);
    r.flush_wait();
    gone("停掉之后");
    // 还能照常用
    later(&mut r, &a, 5, 1, true);
    r.take_effect();
    r.flush_wait();
    until("重新来的", || at(5) == RoaResult::Valid);
    r.op(ChannelOp::Flush);
    drop(r);
    gone("再清一次");
    // 没清空就放手:收下的照样进表
    drop(load(2));
    rib.settle();
    until("放手的也进表", || {
        (0..N).step_by(997).all(|k| at(k) == RoaResult::Valid)
    });
}

/// 加了马上又撤,表里从头到尾没有变化。可这期间收到的路由可能已经照它判了,要通知开了 `import table` 的重判。
#[test]
fn a_roa_seen_only_briefly_is_still_reported() {
    let (rib, log) = rib(1, Tuning::default());
    let mut c = TableConfig::new("r4", NetType::Roa4);
    c.min_settle = BTime(20_000);
    rib.create_table(T1, c).unwrap();
    let a = Arc::new(RouteAttrs::new(RtsSource::Rpki, Dest::None, 100));
    let mut r = chan(&rib, 1, T1, |_| {}).importer();
    let env = rib.filter_env();
    let n = || log.roa.lock().unwrap().len();
    // 一直有的那条:重报不算变
    give(&mut r, &a, 1, 1, true);
    r.flush_wait();
    until("头一次的通知", || n() == 1);
    give(&mut r, &a, 1, 1, true);
    r.flush_wait();
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(n(), 1, "重报不该通知");
    give(&mut r, &a, 2, 1, true);
    give(&mut r, &a, 2, 1, false);
    r.flush_wait();
    until("闪过一下的也要通知", || n() == 2);
    assert_eq!(env.roa_check(T1, &covered(2), 1), RoaResult::Unknown);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(n(), 2, "只通知一次");
}
