//! 两个会话面对面:状态机、协商、收发、平滑重启、刷新、过载。

mod common;
use common::*;
use rbird_bgp::af::Af;
use rbird_bgp::attrs::BgpExt;
use rbird_bgp::config::*;
use rbird_bgp::types::attr;
use rbird_bgp::*;
use rbird_core::*;

const E: [u32; 2] = [64496, 65551];

fn pair(f: impl Fn(&mut BgpConfig)) -> Pair {
    let (mut a, mut b) = (config(A, E), config(B, E));
    f(&mut a);
    f(&mut b);
    Pair::establish(a, b)
}

#[test]
fn ebgp_establish_and_exchange() {
    let mut p = pair(|_| {});
    p.announce(A, 0, "198.51.100.0/24", Some(static_route()), 0);
    p.run(1);
    let r = &p.n[B].rib[&("198.51.100.0/24".into(), 0)];
    assert_eq!(aspath::format(r.ext.path().unwrap()), "64496");
    assert_eq!(r.ext.next_hop().unwrap().addr, ip("192.0.2.1"));
    assert_eq!(r.dest, Dest::via(ip("192.0.2.1"), IfIndex(1)));
    assert_eq!(r.ext.u32(attr::LOCAL_PREF), Some(100));
    assert_eq!(r.bgp.as_ref().unwrap().remote_as, 64496);
    assert_eq!(show::route_info(r, &r.dest, 0, false), " (100) [AS64496i]");
    p.announce(A, 0, "198.51.100.0/24", None, 0);
    p.run(1);
    assert!(p.n[B].rib.is_empty());

    let now = p.now;
    let i = p.n[A].s.info(now);
    let mut out = vec![];
    show::show_proto(&i, &mut |_, l| out.push(l.to_string()));
    let has = |s: &str| assert!(out.iter().any(|l| l == s), "{s}\n{out:#?}");
    has("  BGP state:          Established");
    has("    Neighbor ID:      10.0.0.2");
    has("    Session:          external AS4");
    has("        AF announced: ipv4");
    has("      4-octet AS numbers");
    assert_eq!(p.n[A].s.status().trim_end(), "Established");
}

#[test]
fn keepalives_hold_the_session() {
    let mut p = pair(|c| c.hold_time = 9);
    p.run(3600);
    assert!(p.is_up());
    assert_eq!(p.n[A].ups, 1);
}

#[test]
fn hold_timer_and_error_wait() {
    let mut p = pair(|c| {
        c.hold_time = 9;
        c.gr_mode = GrMode::Off;
        c.llgr_mode = None;
    });
    p.cut = true;
    p.run(12);
    // 计时有抖动,哪一端先到点不一定
    let h = if p.logged(A, "Error: Hold timer expired") {
        A
    } else {
        B
    };
    assert!(p.logged(h, "Error: Hold timer expired"), "{:?}", p.n[h].log);
    // 恢复后要等满 error wait time(60 秒,抖动后至少 45 秒)才重连
    p.cut = false;
    p.run(20);
    assert!(!p.is_up());
    assert!(p.n[h].s.info(p.now).error_wait.is_some());
    assert_eq!(
        p.n[h].s.info(p.now).last_error.unwrap(),
        "BGP Error: Hold timer expired"
    );
    p.run(120);
    assert!(p.is_up());
}

#[test]
fn wrong_as_is_refused() {
    let (a, mut b) = (config(A, E), config(B, E));
    b.local_as = 64999;
    let mut p = Pair::new(a, b);
    p.run(10);
    assert!(!p.is_up());
    assert!(p.logged(A, "Error: Bad peer AS: 64999"), "{:?}", p.n[A].log);
    assert!(
        p.logged(B, "Received: Bad peer AS: 64999"),
        "{:?}",
        p.n[B].log
    );
}

#[test]
fn two_byte_session_carries_big_asn() {
    let (mut a, mut b) = (config(A, [64496, 64497]), config(B, [64496, 64497]));
    a.enable_as4 = false;
    b.rs_client = false;
    let mut p = Pair::establish(a, b);
    let mut r = static_route();
    r.put(
        AttrCode::BGP_AS_PATH,
        AttrFlags(0x40),
        AttrRef::AsPath(&[2, 2, 0, 1, 0, 15, 0, 0, 0, 7]),
    );
    p.announce(B, 0, "198.51.100.0/24", Some(r), 0);
    p.run(1);
    let r = &p.n[A].rib[&("198.51.100.0/24".into(), 0)];
    assert_eq!(aspath::format(r.ext.path().unwrap()), "64497 65551 7");
    assert!(!r.ext.has(attr::AS4_PATH));
}

#[test]
fn next_hop_med_and_communities_on_export() {
    let mut p = pair(|_| {});
    let mut r = static_route();
    r.set(AttrCode::BGP_MED, AttrFlags(0x80), &AttrValue::U32(5));
    r.set(
        AttrCode::BGP_COMMUNITY,
        AttrFlags(0xc0),
        &AttrValue::Clist([9, 3].into()),
    );
    p.announce(A, 0, "198.51.100.0/24", Some(r.clone()), 0);
    r.ext.normalize(); // 进过表:不再算出方向过滤器设的
    p.announce(A, 0, "203.0.113.0/24", Some(r), 0);
    p.run(1);
    let x = &p.n[B].rib[&("198.51.100.0/24".into(), 0)];
    assert_eq!(x.ext.u32(attr::MED), Some(5));
    assert_eq!(x.ext.clist(attr::COMMUNITY), Some(&[3, 9][..]));
    let y = &p.n[B].rib[&("203.0.113.0/24".into(), 0)];
    assert_eq!(y.ext.u32(attr::MED), None);
}

#[test]
fn ipv6_with_link_local_next_hop() {
    let mut p = pair(|c| {
        c.channels.push(channel(Af::IPV6));
        c.channels[1].add_path = 3;
    });
    p.announce(A, 1, "2001:db8:1::/48", Some(static_route()), 5);
    p.announce(A, 1, "2001:db8:1::/48", Some(static_route()), 6);
    p.run(1);
    assert_eq!(p.n[B].rib.len(), 2, "add-path 两条都在");
    let r = &p.n[B].rib[&("2001:db8:1::/48".into(), 6)];
    let nh = r.ext.next_hop().unwrap();
    assert_eq!(
        (nh.addr, nh.ll),
        (ip("2001:db8::1"), Some("fe80::1".parse().unwrap()))
    );
    let mut line = String::new();
    show::show_attr(&r.ext.find(attr::NEXT_HOP).unwrap(), &mut |_, l| {
        line = l.into()
    });
    assert_eq!(line, "\tBGP.next_hop: 2001:db8::1 fe80::1");
    p.announce(A, 1, "2001:db8:1::/48", None, 5);
    p.run(1);
    assert_eq!(p.n[B].rib.len(), 1);
}

fn sync(p: &mut Pair, h: usize, n: u32, initial: bool) {
    p.n[h].s.feed_begin(0, initial);
    for i in 0..n {
        while p.n[h].s.room(0) == 0 {
            p.step();
        }
        let r = Some(static_route());
        p.announce(h, 0, &format!("10.{}.{}.0/24", i >> 8 & 255, i & 255), r, 0);
    }
    p.n[h].s.feed_end(0);
    p.drain(h);
}

#[test]
fn route_refresh_both_kinds() {
    for enhanced in [true, false] {
        let mut p = pair(|c| c.enable_enhanced_refresh = enhanced);
        sync(&mut p, A, 1000, true);
        p.run(1);
        assert_eq!(p.n[B].rib.len(), 1000);
        assert!(p.logged(B, "Got END-OF-RIB"));
        let now = p.now;
        assert!(p.n[B].s.request_refresh(now, 0));
        p.drain(B);
        p.run(1);
        assert_eq!(p.n[A].feeds, [0]);
        sync(&mut p, A, 900, false);
        p.run(1);
        // 只有增强刷新能发现少了 100 条
        assert_eq!(p.n[B].rib.len(), if enhanced { 900 } else { 1000 });
    }
}

fn gr_pair(llgr: bool) -> Pair {
    let mut p = pair(|c| {
        c.gr_mode = GrMode::Able;
        c.gr_time = 30;
        if llgr {
            c.llgr_mode = Some(GrMode::Able);
            c.llgr_time = 100;
        }
    });
    sync(&mut p, A, 50, true);
    p.run(1);
    assert_eq!(p.n[B].rib.len(), 50);
    p.auto_restart = false;
    p
}

#[test]
fn graceful_restart_keeps_then_replaces_routes() {
    let mut p = gr_pair(false);
    let now = p.now;
    p.n[A].s.shutdown(now, Shutdown::Graceful);
    p.drain(A);
    p.run(2);
    assert_eq!(p.n[A].state, ProtoState::Down);
    assert_eq!(p.n[B].state, ProtoState::Start);
    assert_eq!(p.n[B].rib.len(), 50, "路由还留着");
    assert!(p.n[B].s.info(p.now).gr_active);
    p.up(A, true);
    p.run(10);
    assert!(p.is_up(), "{:#?}", p.n[B].log);
    assert_eq!(p.n[B].rib.len(), 50);
    sync(&mut p, A, 40, true);
    p.run(1);
    assert_eq!(p.n[B].rib.len(), 40, "收完 End-of-RIB 后去掉没再出现的");
    assert!(p.logged(B, "Neighbor graceful restart done"));
}

#[test]
fn graceful_restart_timeout() {
    let mut p = gr_pair(false);
    let now = p.now;
    p.n[A].s.shutdown(now, Shutdown::Graceful);
    p.drain(A);
    p.run(40);
    assert!(p.n[B].rib.is_empty());
    assert!(p.logged(B, "Neighbor graceful restart timeout"));

    let mut p = gr_pair(true);
    let now = p.now;
    p.n[A].s.shutdown(now, Shutdown::Graceful);
    p.drain(A);
    p.run(40);
    assert!(p.n[B].ops.contains(&ChannelOp::ModifyStale));
    assert_eq!(p.n[B].rib.len(), 50);
    p.run(100);
    assert!(p.n[B].rib.is_empty(), "长期重启也到期");
}

#[test]
fn shutdown_message_and_limits() {
    let mut p = pair(|_| {});
    let now = p.now;
    p.auto_restart = false;
    p.n[A]
        .s
        .shutdown(now, Shutdown::AdminDown(Some("maintenance".into())));
    p.drain(A);
    p.run(1);
    assert!(
        p.logged(B, "Received: Administrative shutdown: \"maintenance\""),
        "{:?}",
        p.n[B].log
    );
    assert_eq!(p.n[B].s.message(), Some("maintenance"));
    assert_eq!(p.n[A].s.status(), "");
    let mut p = pair(|_| {});
    let now = p.now;
    p.auto_restart = false;
    p.n[A].s.shutdown(now, Shutdown::InLimit { restart: false });
    p.drain(A);
    p.run(1);
    assert!(p.logged(B, "Received: Maximum number of prefixes reached"));
    assert_eq!(
        p.n[A].s.status(),
        "Automatic shutdown: Route limit exceeded"
    );
}

#[test]
fn roles() {
    let mk = |l, r| {
        let (mut a, mut b) = (config(A, E), config(B, E));
        a.local_role = Some(l);
        b.local_role = Some(r);
        (a, b)
    };
    let (a, b) = mk(Role::Provider, Role::Provider);
    let mut p = Pair::new(a, b);
    p.run(5);
    assert!(p.logged(A, "Role mismatch (provider)") || p.logged(B, "Role mismatch (provider)"));
    let (a, b) = mk(Role::Provider, Role::Customer);
    let mut p = Pair::establish(a, b);
    p.announce(A, 0, "198.51.100.0/24", Some(static_route()), 0);
    p.run(1);
    let r = p.n[B].rib[&("198.51.100.0/24".into(), 0)].clone();
    assert_eq!(r.ext.u32(attr::OTC), Some(64496));
}

#[test]
fn reconfigure_kinds() {
    let mut p = pair(|_| {});
    let now = p.now;
    let base = (**p.n[A].s.config()).clone();
    let id = RouterId(0x0a000001);
    let mut go = |f: &dyn Fn(&mut BgpConfig)| {
        let mut c = base.clone();
        f(&mut c);
        p.n[A].s.reconfigure(now, c.into(), id, "")
    };
    assert_eq!(
        go(&|_| {}),
        Reconfigure::Applied(vec![ReloadNeed::default()])
    );
    assert_eq!(go(&|c| c.hold_time = 90), Reconfigure::Restart);
    assert_eq!(
        go(&|c| c.require_gr = true),
        Reconfigure::Applied(vec![ReloadNeed::default()])
    );
    assert_eq!(
        go(&|c| c.require_llgr = true),
        Reconfigure::Applied(vec![ReloadNeed::default()])
    );
    assert_eq!(
        go(&|c| c.require_extended_messages = true),
        Reconfigure::Restart
    );
    let export = ReloadNeed {
        import: false,
        export: true,
    };
    assert_eq!(
        go(&|c| c.channels[0].next_hop_self = NhMode::All),
        Reconfigure::Applied(vec![export])
    );
    assert_eq!(go(&|c| c.channels[0].add_path = 3), Reconfigure::Restart);
}

#[test]
fn neighbor_and_bfd_loss() {
    let mut p = pair(|c| c.bfd = Some(BfdMode::Down));
    let now = p.now;
    p.n[A].s.bfd_down(now);
    p.drain(A);
    p.run(1);
    assert!(!p.is_up());
    assert_eq!(
        p.n[A].s.info(p.now).last_error.unwrap(),
        "Error: BFD session down"
    );

    let mut p = pair(|_| {});
    let now = p.now;
    p.auto_restart = false;
    p.n[A].s.ifaces(now, iface(A, false));
    p.drain(A);
    p.run(1);
    assert_eq!(p.n[A].state, ProtoState::Down);
    assert_eq!(p.n[A].s.status(), "Error: Link down");
    // 链路没好就等着,好了自己起来
    p.n[A].s.start(now, iface(A, false), false);
    p.n[A].s.acquired(now);
    p.drain(A);
    assert!(p.logged(A, "Waiting for link on eth0"));
    p.n[A].s.ifaces(now, iface(A, true));
    p.drain(A);
    p.auto_restart = true;
    p.up(B, false);
    p.run(200);
    assert!(p.is_up());
}

/// 对端猛发更新,我方限速读:会话不断,缓冲不涨破上限,最后一条不少。
#[test]
fn flood_with_slow_reader_keeps_session() {
    let mut p = pair(|c| {
        c.hold_time = 9;
        c.gr_mode = GrMode::Off;
        c.llgr_mode = None;
    });
    let now = p.now;
    p.n[B].s.set_rx_rate(now, Some(1)); // 会被抬到保底速率
    let before = p.n[B].s.info(now).stats.rx_bytes;
    let mut peak = 0;
    for round in 0..120 {
        for i in 0..2000u32 {
            let mut r = static_route();
            r.set(
                AttrCode::BGP_MED,
                AttrFlags(0x80),
                &AttrValue::U32(round * 7 + i % 50),
            );
            p.announce(A, 0, &format!("10.{}.{}.0/24", i >> 8, i & 255), Some(r), 0);
        }
        p.run(1);
        peak = peak.max(p.n[A].s.buffer_bytes() + p.n[B].s.buffer_bytes());
        assert!(
            p.is_up(),
            "第 {round} 秒断了:{:?} {:?}",
            p.n[A].log.last(),
            p.n[B].log.last()
        );
    }
    let i = p.n[B].s.info(p.now);
    let rate = (i.stats.rx_bytes - before) / 120;
    assert!(
        rate <= 2 * p.n[B].s.rx_floor() as u64,
        "限速没起作用:{rate} B/s"
    );
    assert!(peak < 1 << 20, "缓冲涨到 {peak} 字节");
    let now = p.now;
    p.n[B].s.set_rx_rate(now, None);
    p.run(5);
    assert_eq!(p.n[B].rib.len(), 2000);
    let last = 119 * 7;
    let ok = |a: &RouteAttrs| (last..last + 50).contains(&a.ext.u32(attr::MED).unwrap());
    assert!(p.n[B].rib.values().all(|a| ok(a)), "最后状态要对");
    assert_eq!(p.n[B].ups, 1);
}

/// 完全停读一个保持时间以内也不断。
#[test]
fn full_stop_within_hold_time() {
    let mut p = pair(|c| c.hold_time = 90);
    p.no_read[B] = true;
    for i in 0..5000u32 {
        let r = Some(static_route());
        p.announce(A, 0, &format!("10.{}.{}.0/24", i >> 8, i & 255), r, 0);
    }
    p.run(85);
    assert!(p.is_up());
    p.no_read[B] = false;
    p.run(1);
    assert_eq!(p.n[B].rib.len(), 5000);
}

#[test]
fn shed_and_recover() {
    for enhanced in [true, false] {
        let mut p = pair(|c| c.enable_enhanced_refresh = enhanced);
        p.announce(B, 0, "203.0.113.0/24", Some(static_route()), 0);
        sync(&mut p, A, 500, true);
        p.run(1);
        let now = p.now;
        assert_eq!(p.n[B].s.shed(now, 0), Ok(()));
        p.n[B].rib.clear(); // 路由表丢掉
        p.run(30);
        assert!(p.is_up());
        assert_eq!(p.n[A].rib.len(), 1, "我方宣告不变");
        let now = p.now;
        p.n[B].s.recover(now, 0);
        p.drain(B);
        p.run(1);
        assert_eq!(p.n[A].feeds, [0]);
        sync(&mut p, A, 500, false);
        p.run(1);
        assert_eq!(p.n[B].rib.len(), 500);
        assert_eq!(p.n[B].recovered, usize::from(enhanced));
        p.run(40);
        assert_eq!(p.n[B].recovered, 1);
    }
    let mut p = pair(|c| c.enable_refresh = false);
    let now = p.now;
    assert_eq!(p.n[B].s.shed(now, 0), Err(ShedRefused::NoRefresh));
    let (a, b) = (config(A, [64496; 2]), config(B, [64496; 2]));
    let mut p = Pair::establish(a, b);
    assert_eq!(p.n[B].s.shed(now, 0), Err(ShedRefused::Internal));
}

/// 会话里任意改动字节:不 panic,状态仍然自洽。
#[test]
fn corrupted_stream_never_panics() {
    let mut r = util::Rng::new(11);
    for seed in 0..300u64 {
        let mut p = pair(|c| c.channels.push(channel(Af::IPV6)));
        p.auto_restart = false;
        let Some(s) = p.n[B].sock else { panic!() };
        for _ in 0..40 {
            let mut m = vec![0xff; 16];
            let n = 19 + r.below(120) as usize;
            m.extend_from_slice(&(n as u16).to_be_bytes());
            m.push(if seed % 3 == 0 { r.below(7) as u8 } else { 2 });
            m.extend((19..n).map(|_| match r.below(4) {
                0 => r.next() as u8,
                1 => 0x40,
                2 => 0,
                _ => r.below(36) as u8,
            }));
            let now = p.now;
            p.n[B].s.recv(now, s, &m);
            p.drain(B);
        }
        p.run(20);
    }
}
