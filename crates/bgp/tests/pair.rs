//! 两个会话面对面:状态机、协商、收发、平滑重启、刷新、过载。

mod common;
use common::*;
use rbird_bgp::af::Af;
use rbird_bgp::attrs::BgpExt;
use rbird_bgp::config::*;
use rbird_bgp::types::attr;
use rbird_bgp::*;
use rbird_core::*;
use std::collections::VecDeque;
use std::sync::Arc;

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

/// 旁听记下的旧状态是真实的上一个;连接超时重连状态没变,不记。
#[test]
fn tapped_states_while_connecting() {
    let mut cf = config(A, E);
    cf.connect_retry_time = 5;
    let mut s = session_with(A, cf, |p| p.tap = tap::STATES);
    let mut now = BTime(1_000_000);
    s.start(now, iface(A, true), false);
    s.acquired(now);
    let (mut states, mut dials, mut last) = (vec![], 0, None);
    loop {
        while let Some(o) = s.poll() {
            match o {
                Output::Tap(t) => match t.what {
                    Tapped::State { old, new } => states.push((old, new)),
                    w => panic!("{w:?}"),
                },
                Output::Connect(id, _) => (dials, last) = (dials + 1, Some(id)),
                _ => {}
            }
        }
        // 第一次是延时到点,后两次是连接超时
        if dials == 3 {
            break;
        }
        now = s.next_timeout().unwrap();
        s.timeout(now, false);
    }
    assert_eq!(states, [(1, 3), (3, 2)]);
    // 连不上:回到 Idle,再重新等
    states.clear();
    s.closed(now, last.unwrap(), 111);
    while let Some(o) = s.poll() {
        if let Output::Tap(t) = o {
            states.push(match t.what {
                Tapped::State { old, new } => (old, new),
                w => panic!("{w:?}"),
            });
        }
    }
    assert_eq!(states[0], (2, 1));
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
    b.local_as = 64511;
    let mut p = Pair::new(a, b);
    p.run(10);
    assert!(!p.is_up());
    assert!(p.logged(A, "Error: Bad peer AS: 64511"), "{:?}", p.n[A].log);
    assert!(
        p.logged(B, "Received: Bad peer AS: 64511"),
        "{:?}",
        p.n[B].log
    );
}

/// NOTIFICATION 一写完,会话马上就说不要这条连接了:守护进程据此当场关,不等前面的输出处理完。
#[test]
fn notification_is_followed_by_close_at_once() {
    let mut p = pair(|_| {});
    let (now, k) = (p.now, p.n[A].sock.unwrap());
    let s = &mut p.n[A].s;
    s.recv(now, k, &[0; 19]);
    let mut o = vec![];
    assert_eq!(s.transmit(now, k, &mut o, 4096), Transmit::Data);
    assert_eq!(o[18], 3);
    assert!(s.holds(k), "还没写出去,不能关");
    assert_eq!(s.transmit(now, k, &mut vec![], 4096), Transmit::Idle);
    assert!(!s.holds(k));
    let outs: Vec<_> = std::iter::from_fn(|| s.poll()).collect();
    let at = |f: &dyn Fn(&Output) -> bool| outs.iter().position(f).unwrap();
    let close = at(&|x| matches!(x, Output::Close(i) if *i == k));
    // 排在停止之后,所以不能等它
    assert!(close > at(&|x| matches!(x, Output::State(ProtoState::Stop))));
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

/// 官方收发 UPDATE 各写一行调试日志,全部会话合起来每秒 1 条、最多攒 5 条,
/// 被限的头一条写成不带协议名的 `...`。
#[test]
fn update_trace_is_limited_across_sessions() {
    let mut p = pair(|_| {});
    let shared = Arc::<UpdateLog>::default();
    for n in &mut p.n {
        n.s.share_update_log(shared.clone());
        n.log.clear();
    }
    let send = |p: &mut Pair, k: u8| {
        for h in [A, B] {
            p.announce(h, 0, &format!("10.{h}.{k}.0/24"), Some(static_route()), 0);
        }
        p.run(0);
    };
    for k in 0..6 {
        send(&mut p, k);
    }
    let count = |p: &Pair, what: &str| {
        let all = p.n.iter().flat_map(|n| &n.log);
        all.filter(|l| l.ends_with(what)).count()
    };
    assert_eq!(count(&p, ": Sending UPDATE"), 5);
    assert_eq!(count(&p, ": Got UPDATE"), 5);
    let dots = |p: &Pair| {
        p.n.iter()
            .flat_map(|n| &n.log)
            .filter(|l| *l == "...")
            .count()
    };
    assert_eq!(dots(&p), 2, "收发各一行");
    // 过两秒攒回两条
    p.run(2);
    for k in 6..8 {
        send(&mut p, k);
    }
    assert_eq!(count(&p, ": Sending UPDATE"), 7);
    assert_eq!(dots(&p), 4);
    // 没开 packets 调试就一行都不写
    for n in &mut p.n {
        n.s.set_debug(0);
        n.log.clear();
    }
    p.run(10);
    send(&mut p, 9);
    assert!(p.n.iter().all(|n| n.log.is_empty()));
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
    // 路由表按这几项提前挡掉导出(`never`):改了必须重来,否则会少宣告
    assert_eq!(go(&|c| c.rr_client = !c.rr_client), Reconfigure::Restart);
    assert_eq!(go(&|c| c.local_as = 64511), Reconfigure::Restart);
    assert_eq!(go(&|c| c.remote_as = 64511), Reconfigure::Restart);
    assert_eq!(
        go(&|c| c.local_role = Some(Role::Peer)),
        Reconfigure::Restart
    );
}

/// 相邻路由属性相同时沿用上一条改好的结果;配置变了就不能再沿用。
#[test]
fn repeated_attributes_follow_the_config() {
    let mut p = pair(|_| {});
    let mut r = static_route();
    let keep = AttrRef::NextHop(ip("192.0.2.9"), None);
    r.ext.put(AttrCode::BGP_NEXT_HOP, AttrFlags(0x40), keep);
    let nh = |p: &Pair, n: &str| {
        let r = &p.n[B].rib[&(n.into(), 0)];
        r.ext.next_hop().unwrap().addr
    };
    let mut other = r.clone();
    other.ext.put_bgp(attr::COMMUNITY, AttrRef::Clist(&[7]));
    p.announce(A, 0, "198.51.100.0/26", Some(r.clone()), 0);
    p.announce(A, 0, "198.51.100.64/26", Some(r.clone()), 0);
    p.announce(A, 0, "198.51.100.128/26", Some(other), 0);
    p.announce(A, 0, "198.51.100.192/26", Some(r.clone()), 0);
    p.run(1);
    for (n, c) in [("0", 0), ("64", 0), ("128", 1), ("192", 0)] {
        let n = format!("198.51.100.{n}/26");
        assert_eq!(nh(&p, &n), ip("192.0.2.1"));
        let l = p.n[B].rib[&(n, 0)].ext.clist(attr::COMMUNITY);
        assert_eq!(l.map_or(0, |l| l.len()), c);
    }
    let mut c = (**p.n[A].s.config()).clone();
    c.channels[0].next_hop_keep = Some(NhMode::All);
    let now = p.now;
    p.n[A]
        .s
        .reconfigure(now, c.into(), RouterId(0x0a000001), "");
    p.announce(A, 0, "198.51.100.0/26", Some(r), 0);
    p.run(1);
    assert_eq!(nh(&p, "198.51.100.0/26"), ip("192.0.2.9"));
}

/// 发空时说明后面没有了,之后有新的还会再要求写;没发空的不能这么说。
#[test]
fn transmit_says_when_it_is_drained() {
    let mut p = pair(|_| {});
    let (now, s) = (p.now, p.n[A].sock.unwrap());
    let mut o = vec![];
    for round in 0..3u32 {
        for i in 0..50u32 {
            // 属性条条不同,各成一条报文
            let mut r = static_route();
            r.ext
                .put_bgp(attr::COMMUNITY, AttrRef::Clist(&[round * 100 + i]));
            p.announce(A, 0, &format!("198.51.{i}.0/24"), Some(r), 0);
        }
        o.clear();
        assert_eq!(p.n[A].s.transmit(now, s, &mut o, 500), Transmit::Data);
        assert_eq!(p.n[A].s.transmit(now, s, &mut o, 1 << 16), Transmit::Last);
        assert_eq!(p.n[A].s.transmit(now, s, &mut vec![], 500), Transmit::Idle);
    }
}

/// 隔了别的更新再收到同样的属性,给出的是同一份(后面各处按指针认);接口一变就重新解析。
#[test]
fn seen_attributes_come_back_shared() {
    let mut p = pair(|_| {});
    let get = |p: &Pair, n: &str| p.n[B].rib[&(n.to_string(), 0)].clone();
    let mut shared = 0;
    for k in 0..8u32 {
        let mut r = static_route();
        let mut other = r.clone();
        r.ext.put_bgp(attr::COMMUNITY, AttrRef::Clist(&[k]));
        other.ext.put_bgp(attr::COMMUNITY, AttrRef::Clist(&[k, 7]));
        let nets = [1, 2, 3, 4].map(|i| format!("198.{}.{i}.0/24", 51 + k));
        for (n, r) in nets.iter().zip([&r, &other, &r]) {
            p.announce(A, 0, n, Some(r.clone()), 0);
            p.run(1);
        }
        shared += Arc::ptr_eq(&get(&p, &nets[0]), &get(&p, &nets[2])) as u32;
        assert_eq!(get(&p, &nets[0]), get(&p, &nets[2]));
        assert_ne!(get(&p, &nets[0]), get(&p, &nets[1]));
        let now = p.now;
        p.n[B].s.ifaces(now, iface(B, true));
        p.announce(A, 0, &nets[3], Some(r), 0);
        p.run(1);
        assert!(!Arc::ptr_eq(&get(&p, &nets[2]), &get(&p, &nets[3])));
        assert_eq!(get(&p, &nets[2]), get(&p, &nets[3]));
    }
    // 表是直接映射的,哈希的种子每次不同:两份落进同一格时(1/256)后来的会挤掉前面的
    assert!(shared >= 6, "{shared}");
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
        assert!(p.n[B].s.recover(now, 0));
        p.drain(B);
        p.run(1);
        assert_eq!(p.n[A].feeds, [0]);
        sync(&mut p, A, 500, false);
        p.run(1);
        assert_eq!(p.n[B].rib.len(), 500);
        assert_eq!(p.n[B].recovered, usize::from(enhanced));
        p.run(40);
        assert_eq!(p.n[B].recovered, 1);
        // 不标明起止的对端,由会话给出重发的头尾
        let resend = [ChannelOp::ResendBegin, ChannelOp::ResendEnd];
        let ops = p.n[B].ops.iter().filter(|o| resend.contains(o));
        let want: &[_] = if enhanced { &[] } else { &resend };
        assert!(ops.eq(want), "{:?}", p.n[B].ops);
    }
    let mut p = pair(|c| c.enable_refresh = false);
    let now = p.now;
    assert_eq!(p.n[B].s.shed(now, 0), Err(ShedRefused::NoRefresh));
    let (a, b) = (config(A, [64496; 2]), config(B, [64496; 2]));
    let mut p = Pair::establish(a, b);
    assert_eq!(p.n[B].s.shed(now, 0), Err(ShedRefused::Internal));
}

/// 没丢过路由,只请对端重发一遍:不算缺口,不写过载的日志,我方宣告和已收的都不动;结果正好报一次。
#[test]
fn resend_without_a_gap() {
    for enhanced in [true, false] {
        let mut p = pair(|c| c.enable_enhanced_refresh = enhanced);
        p.announce(B, 0, "203.0.113.0/24", Some(static_route()), 0);
        let now = p.now;
        // 头一遍还没发完:这时请,对端重发的开头会被当成不该来的
        assert_eq!(p.n[B].s.resend(now, 0, false), Err(ResendRefused::Busy));
        sync(&mut p, A, 500, true);
        p.run(1);
        let now = p.now;
        assert_eq!(p.n[B].s.resend(now, 0, false), Ok(()));
        assert_eq!(p.n[B].s.resend(now, 0, false), Err(ResendRefused::Busy));
        assert!(!p.n[B].s.recover(now, 0), "没有缺口");
        p.drain(B);
        p.run(1);
        assert_eq!((p.n[A].feeds.as_slice(), p.n[B].rib.len()), (&[0][..], 500));
        sync(&mut p, A, 500, false);
        p.run(1);
        assert_eq!(p.n[B].resent.len(), usize::from(enhanced));
        p.run(40);
        // 不标明结尾的只能说静下来了
        let end = if enhanced {
            Resent::Done
        } else {
            Resent::Unmarked
        };
        assert_eq!(p.n[B].resent, [end]);
        assert_eq!((p.n[A].rib.len(), p.n[B].rib.len()), (1, 500));
        assert_eq!(p.n[B].recovered, 0);
        assert!(!p.logged(B, "Overload"), "不是过载");
        let gap = [ChannelOp::ResendBegin, ChannelOp::ResendEnd];
        assert!(!p.n[B].ops.iter().any(|o| gap.contains(o)));
        // 做完了可以再来
        let now = p.now;
        assert_eq!(p.n[B].s.resend(now, 0, false), Ok(()));
    }
    // iBGP 也可以;不支持刷新的说清楚
    let (a, b) = (config(A, [64496; 2]), config(B, [64496; 2]));
    let mut p = Pair::establish(a, b);
    sync(&mut p, A, 10, true);
    p.run(1);
    let now = p.now;
    assert_eq!(p.n[B].s.resend(now, 0, false), Ok(()));
    let mut p = pair(|c| c.enable_refresh = false);
    let now = p.now;
    assert_eq!(
        p.n[B].s.resend(now, 0, false),
        Err(ResendRefused::NoRefresh)
    );
}

/// 对端没理会、会话断了、中途要丢路由:都要报,而且不能说成收完了。
#[test]
fn resend_that_does_not_finish() {
    for enhanced in [true, false] {
        let mut p = pair(|c| c.enable_enhanced_refresh = enhanced);
        sync(&mut p, A, 10, true);
        p.run(1);
        let now = p.now;
        assert_eq!(p.n[B].s.resend(now, 0, false), Ok(()));
        p.drain(B);
        p.run(if enhanced { 590 } else { 25 });
        assert!(p.n[B].resent.is_empty());
        p.run(20);
        assert_eq!(p.n[B].resent, [Resent::Timeout]);
    }
    let mut p = pair(|c| {
        c.gr_mode = GrMode::Off;
        c.llgr_mode = None;
    });
    sync(&mut p, A, 10, true);
    p.run(1);
    let now = p.now;
    assert_eq!(p.n[B].s.resend(now, 0, false), Ok(()));
    let s = p.n[B].sock.unwrap();
    p.n[B].s.closed(now, s, 104);
    p.drain(B);
    assert_eq!(p.n[B].resent, [Resent::Closed]);
    assert_eq!(
        p.n[B].s.resend(now, 0, false),
        Err(ResendRefused::NotEstablished)
    );
    p.run(300);
    assert_eq!((p.n[B].resent.len(), p.n[B].recovered), (1, 0));

    let mut p = pair(|_| {});
    sync(&mut p, A, 10, true);
    p.run(1);
    let now = p.now;
    assert_eq!(p.n[B].s.resend(now, 0, false), Ok(()));
    assert_eq!(p.n[B].s.shed(now, 0), Ok(()));
    p.drain(B);
    assert_eq!(
        (p.n[B].resent.as_slice(), p.n[B].recovered),
        (&[Resent::Shed][..], 0)
    );
    assert_eq!(p.n[B].s.resend(now, 0, false), Err(ResendRefused::Busy));
    assert!(p.n[B].s.recover(now, 0));
}

/// 对端上一遍一直没说发完:平常不请,硬请的能请出去,但只能算没有标明,它晚到的 End-of-RIB 也不算这一遍的结尾。
#[test]
fn resend_to_a_peer_that_never_finished() {
    for enhanced in [true, false] {
        // 头一遍没有 End-of-RIB
        let mut p = pair(|c| c.enable_enhanced_refresh = enhanced);
        let now = p.now;
        assert_eq!(p.n[B].s.resend(now, 0, false), Err(ResendRefused::Busy));
        assert_eq!(p.n[B].s.resend(now, 0, true), Ok(()));
        assert_eq!(p.n[B].s.resend(now, 0, true), Err(ResendRefused::Busy));
        p.drain(B);
        p.run(1);
        assert_eq!(p.n[A].feeds, [0]);
        sync(&mut p, A, 10, true);
        p.run(1);
        assert!(p.n[B].resent.is_empty(), "{:?}", p.n[B].resent);
        p.run(40);
        let end = if enhanced {
            Resent::Mixed
        } else {
            Resent::Unmarked
        };
        assert_eq!(p.n[B].resent, [end]);
    }
}

/// 不标明起止的对端:还有数据没读、根本没理会请求的,都不能当成重发完了。
#[test]
fn resend_end_needs_real_silence() {
    let mut p = pair(|c| c.enable_enhanced_refresh = false);
    sync(&mut p, A, 50, true);
    p.run(1);
    let end = |p: &Pair| p.n[B].ops.contains(&ChannelOp::ResendEnd);
    // 请求之后一条都没来
    let now = p.now;
    assert_eq!(p.n[B].s.shed(now, 0), Ok(()));
    assert!(p.n[B].s.recover(now, 0));
    p.drain(B);
    p.run(60);
    assert_eq!((p.n[B].recovered, end(&p)), (1, false));
    // 重发了一半,我们停读:对端的数据还压着
    let now = p.now;
    assert_eq!(p.n[B].s.shed(now, 0), Ok(()));
    assert!(p.n[B].s.recover(now, 0));
    p.drain(B);
    p.run(1);
    sync(&mut p, A, 20, false);
    p.run(1);
    p.no_read[B] = true;
    sync(&mut p, A, 50, false);
    p.run(60);
    assert_eq!((p.n[B].recovered, end(&p)), (1, false), "还有数据没读");
    p.no_read[B] = false;
    p.run(40);
    assert_eq!((p.n[B].recovered, end(&p)), (2, true));
}

/// 限速的速率反复变(压力在两级之间来回):额度不能每变一次就白等,否则一直读不到、保持时间到了断开。
#[test]
fn a_rate_that_keeps_changing_still_reads() {
    let mut p = pair(|c| c.hold_time = 9);
    let floor = i64::from(p.n[B].s.rx_floor());
    let got = |p: &mut Pair| p.n[B].s.info(p.now).stats.rx_bytes;
    let (start, t0) = (got(&mut p), p.now);
    let mut k = 0u32;
    // 对端一直在灌;每十分之一秒左右换一次速率,都低于保底
    while p.now.0 - t0.0 < 60_000_000 {
        k += 1;
        let now = p.now;
        p.n[B].s.set_rx_rate(now, Some(1 + k % 2));
        if p.n[A].s.room(0) > 0 {
            for i in 0..200u32 {
                let r = Some(static_route());
                let n = format!("10.{}.{}.0/24", (k + i) >> 8 & 255, (k + i) & 255);
                p.announce(A, 0, &n, r, k + i);
            }
        }
        p.run_us(97_000);
        assert!(p.is_up(), "{:#?}", p.n[B].log);
    }
    assert_eq!(p.n[B].ups, 1);
    let rate = (got(&mut p) - start) as i64 / 60;
    assert!(rate >= floor * 8 / 10, "{rate} < {floor}");
    // 也不能因此多给:开头那一口算在内,不超过一成半
    assert!(rate <= floor * 115 / 100, "{rate} > {floor}");
}

/// 对端收得慢,路由表按批给、每批都放不下:一条不丢、次序不变、不要求整张表重发,
/// 队列也不超过上限。add-path 时一个前缀有几条路径就给几条。
#[test]
fn a_slow_peer_is_fed_once() {
    for paths in [1, 8, 32] {
        slow_peer(paths);
    }
}
fn slow_peer(paths: u32) {
    const CAP: usize = 3000;
    let on = |h| {
        let mut c = config(h, E);
        c.channels[0].add_path = if paths > 1 { 3 } else { 0 };
        c
    };
    let mut p = Pair::new(on(A), on(B));
    p.n[A].s = session_with(A, on(A), |x| x.tx_cap = CAP);
    p.up(A, false);
    p.run(5);
    assert!(p.is_up());
    let name = |i: u32| format!("10.{}.{}.0/24", i >> 8, i & 255);
    let (mut held, mut ev) = (VecDeque::new(), vec![]);
    let (mut i, mut full, mut gone) = (0u32, 0, 0);
    // 结尾交进去过几次;结尾先留下来、后来才交的有几次
    let (mut ended, mut late) = (0, 0);
    let top = 20_000 / paths;
    ev.push(ExportEvent::FeedBegin {
        feed: 1,
        initial: true,
    });
    while i < top || !held.is_empty() {
        let h = p.n[A].s.export(0, &mut held, &mut ev);
        ended += h.ended;
        late += h.ended;
        // 只在后面什么都不剩的那次报:所有路由都已经交进去了
        assert!(h.ended == 0 || i >= top && held.is_empty() && !h.stuck);
        if h.stuck {
            // 满了才让它发一点
            full += 1;
            p.drain(A);
            p.step();
            continue;
        }
        if i >= top {
            break;
        }
        for _ in 0..128 {
            for path in 0..paths {
                let c = p.change(A, 0, &name(i), Some(static_route()), path);
                ev.push(ExportEvent::Route(c));
            }
            // 每批撤掉一条刚给的:留着的里面也要保持先后
            if i % 128 == 100 {
                gone += 1;
                let c = p.change(A, 0, &name(i), None, 0);
                ev.push(ExportEvent::Route(c));
            }
            i += 1;
        }
        if i >= top {
            ev.push(ExportEvent::FeedEnd { feed: 1 });
        }
        let h = p.n[A].s.export(0, &mut held, &mut ev);
        ended += h.ended;
        assert!(h.ended == 0 || i >= top && held.is_empty() && !h.stuck);
        let n = p.n[A].s.info(p.now).channels[0].tx_pending.0;
        assert!(n <= CAP, "{n}");
    }
    p.drain(A);
    p.run(1);
    assert!(full > 3, "没有真的满过");
    assert_eq!(ended, 1, "结尾要恰好报一次");
    // 一批比队列还大时,结尾必定先被留下,后来才交进去
    assert!(late == 1 || (paths * 128) as usize <= CAP);
    assert_eq!(p.n[A].feeds, [], "要求整张表重发");
    assert!(p.logged(B, "Got END-OF-RIB"));
    assert_eq!(p.n[B].rib.len(), (i * paths - gone) as usize);
}

/// 上限也按字节算:一批里全是各不相同的特大属性,改写后的副本不能都堆在队列里。
#[test]
fn a_batch_of_huge_attributes_is_held_back() {
    let on = |h| {
        let mut c = config(h, E);
        c.enable_extended_messages = true;
        c
    };
    let mut p = Pair::establish(on(A), on(B));
    let (mut held, mut ev) = (VecDeque::new(), vec![]);
    const N: u32 = 800;
    for i in 0..N {
        let mut a = static_route();
        let l: Vec<u32> = (i..i + 15_000).collect();
        a.ext.put_bgp(attr::COMMUNITY, AttrRef::Clist(&l));
        let n = format!("10.{}.{}.0/24", i >> 8, i & 255);
        ev.push(ExportEvent::Route(p.change(A, 0, &n, Some(a), 0)));
    }
    assert!(p.n[A].s.export(0, &mut held, &mut ev).stuck);
    let n = p.n[A].s.info(p.now).channels[0].tx_pending.0;
    assert!((n - 1) * 60_000 < 32 << 20, "{n}");
    assert_eq!(n + held.len(), N as usize);
    while p.n[A].s.export(0, &mut held, &mut ev).stuck {
        p.drain(A);
        p.step();
    }
    p.drain(A);
    p.run(1);
    assert_eq!(p.n[B].rib.len(), N as usize);
}

/// 对端狂发刷新请求:一次下发期间不管来多少,只再补一遍。
#[test]
fn refresh_requests_are_merged() {
    let mut p = pair(|_| {});
    let s = p.n[A].sock.unwrap();
    let mut m = vec![0xff; 16];
    m.extend_from_slice(&[0, 23, 5, 0, 1, 0, 1]);
    let now = p.now;
    for _ in 0..1000 {
        p.n[A].s.recv(now, s, &m);
    }
    p.drain(A);
    assert_eq!(p.n[A].feeds.len(), 1);
    sync(&mut p, A, 10, false);
    assert_eq!(p.n[A].feeds.len(), 2);
    sync(&mut p, A, 10, false);
    assert_eq!(p.n[A].feeds.len(), 2);
}

fn message(ty: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![0xff; 16];
    m.extend_from_slice(&(19 + body.len() as u16).to_be_bytes());
    m.push(ty);
    m.extend_from_slice(body);
    m
}
fn open(asn: u32, id: u32) -> Vec<u8> {
    let mut caps = msg::Caps {
        as4: Some(asn),
        ..Default::default()
    };
    let mut af = msg::AfCaps::new(Af::IPV4);
    af.ready = true;
    caps.afs.push(af);
    let mut b = vec![];
    msg::put_open(&mut b, asn, 90, id, Some(&mut caps));
    message(1, &b)
}

/// 坏报文的日志次序和条数与官方 bird 对过(互通脚本 `malformed`),这里留住两处容易弄错的。
#[test]
fn error_logs_follow_bird() {
    let mut p = pair(|_| {});
    let s = p.n[A].sock.unwrap();
    let update = |nh: [u8; 4], extra: &[u8]| {
        let mut a = vec![0x40, 1, 1, 0, 0x40, 2, 6, 2, 1, 0, 1, 0, 15, 0x40, 3, 4];
        a.extend_from_slice(&nh);
        a.extend_from_slice(extra);
        let mut b = vec![0, 0, 0, a.len() as u8];
        b.extend(a);
        b.extend_from_slice(&[24, 198, 51, 100]);
        message(2, &b)
    };
    let mut run = |m: Vec<u8>| {
        p.n[A].log.clear();
        let now = p.now;
        p.n[A].s.recv(now, s, &m);
        p.drain(A);
        let keep = |l: &&String| !l.contains("Got ") && !l.contains("Sending ");
        p.n[A].log.iter().filter(keep).cloned().collect::<Vec<_>>()
    };
    // AIGP 坏了已经丢掉,仍会再报一次"这个会话不收 AIGP"
    assert_eq!(
        run(update([192, 0, 2, 2], &[0x80, 26, 1, 1])),
        [
            "a: Malformed AIGP attribute - TLV framing error (1) at 0",
            "a: Discarding AIGP attribute received on non-AIGP session",
        ]
    );
    // 下一跳有问题也接着查 AIGP
    assert_eq!(
        run(update(
            [203, 0, 113, 1],
            &[0x80, 26, 11, 1, 0, 11, 0, 0, 0, 0, 0, 0, 0, 1]
        )),
        [
            "a: Invalid NEXT_HOP attribute - address 203.0.113.1 not directly reachable",
            "a: Discarding AIGP attribute received on non-AIGP session",
            "a: Invalid route 198.51.100.0/24 withdrawn",
        ]
    );
    assert!(p.is_up());
}

/// 两边同时连上:留下路由器号大的那一方发起的(RFC 4271 6.8)。
#[test]
fn connection_collision() {
    // 对端的号比本机(10.0.0.1)大、小各一次
    for (peer_id, keep_incoming) in [(0x0a000002, true), (0x09000001, false)] {
        for incoming_first in [true, false] {
            let mut s = session(A, config(A, E));
            let mut now = BTime(1);
            s.start(now, iface(A, true), false);
            s.acquired(now);
            let mut out = None;
            while out.is_none() {
                now = s.next_timeout().unwrap();
                s.timeout(now, false);
                while let Some(o) = s.poll() {
                    if let Output::Connect(id, _) = o {
                        out = Some(id);
                    }
                }
            }
            let out = out.unwrap();
            let i = Incoming {
                remote: ip("192.0.2.2"),
                remote_port: 1,
                local: ip("192.0.2.1"),
                local_port: 179,
                iface: IfIndex(1),
                vrf: IfIndex(0),
            };
            assert_eq!(s.matches(&i), Some(false));
            let Accept::Yes(inc, _) = s.accept(now, &i) else {
                panic!()
            };
            s.connected(now, out, ip("192.0.2.1"));
            for k in [out, inc] {
                s.transmit(now, k, &mut vec![], 100);
            }
            let (a, b) = if incoming_first {
                (inc, out)
            } else {
                (out, inc)
            };
            s.recv(now, a, &open(65551, peer_id));
            s.recv(now, b, &open(65551, peer_id));
            // 被放弃的那条发 Cease / 7,发完关掉
            let (keep, lose) = if keep_incoming {
                (inc, out)
            } else {
                (out, inc)
            };
            let mut d = vec![];
            s.transmit(now, lose, &mut d, 4096);
            assert_eq!(d[18..21], [3, 6, 7], "{peer_id:x} {incoming_first}");
            s.transmit(now, lose, &mut d, 4096);
            s.recv(now, keep, &message(4, &[]));
            assert_eq!(s.state(), ProtoState::Up);
            let mut closed = vec![];
            while let Some(o) = s.poll() {
                if let Output::Close(x) = o {
                    closed.push(x);
                }
            }
            assert_eq!(closed, [lose]);
        }
    }
}

/// 主动连接已经连上、OPEN 已发出的会话,和它那条连接。
fn dialed() -> (Session, BTime, SockId) {
    let mut cf = config(A, E);
    cf.gr_mode = GrMode::Able;
    let mut s = session(A, cf);
    let mut now = BTime(1);
    s.start(now, iface(A, true), false);
    s.acquired(now);
    loop {
        now = s.next_timeout().unwrap();
        s.timeout(now, false);
        while let Some(o) = s.poll() {
            if let Output::Connect(id, _) = o {
                s.connected(now, id, ip("192.0.2.1"));
                s.transmit(now, id, &mut vec![], 100);
                return (s, now, id);
            }
        }
    }
}
fn from_peer() -> Incoming {
    Incoming {
        remote: ip("192.0.2.2"),
        remote_port: 1,
        local: ip("192.0.2.1"),
        local_port: 179,
        iface: IfIndex(1),
        vrf: IfIndex(0),
    }
}
/// 带平滑重启能力的 OPEN。
fn open_gr(id: u32) -> Vec<u8> {
    let mut caps = msg::Caps {
        as4: Some(65551),
        gr_aware: true,
        gr_time: 120,
        ..Default::default()
    };
    let mut af = msg::AfCaps::new(Af::IPV4);
    (af.ready, af.gr_able) = (true, true);
    caps.afs.push(af);
    let mut b = vec![];
    msg::put_open(&mut b, 65551, 90, id, Some(&mut caps));
    message(1, &b)
}

/// 两边同时连上,该留的是对端发起的那条,而对端先在另一条上走完了 OPEN 和 KEEPALIVE:先不建立,等那条的 OPEN。
/// 抢着建了的话,两边各放弃一条,全没了,对端按平滑重启留着的路由也跟着没了。
#[test]
fn the_connection_about_to_be_given_up_is_not_established() {
    const PEER: u32 = 0x0a000002;
    let both = || {
        let (mut s, now, out) = dialed();
        let Accept::Yes(inc, _) = s.accept(now, &from_peer()) else {
            panic!()
        };
        s.transmit(now, inc, &mut vec![], 100);
        s.recv(now, out, &open_gr(PEER));
        s.recv(now, out, &message(4, &[]));
        assert_eq!(s.state(), ProtoState::Start, "抢着建了");
        (s, now, out, inc)
    };
    let up = |s: &Session| s.state() == ProtoState::Up;
    // 对端的 OPEN 到了:留它那条
    let (mut s, now, out, inc) = both();
    s.recv(now, inc, &open_gr(PEER));
    let mut d = vec![];
    s.transmit(now, out, &mut d, 4096);
    assert!(d.windows(3).any(|w| w == [3, 6, 7]), "{d:?}");
    s.recv(now, inc, &message(4, &[]));
    assert!(up(&s));
    s.closed(now, out, 0);
    assert!(up(&s));
    // 对端放弃了它那条
    let (mut s, now, _, inc) = both();
    s.closed(now, inc, 0);
    assert!(up(&s));
    // 对端已经在这条上建好了,接着发别的
    for m in [
        message(4, &[]),
        message(2, &[0, 0, 0, 0]),
        message(5, &[0, 1, 0, 1]),
    ] {
        let (mut s, now, out, _) = both();
        s.recv(now, out, &m);
        assert!(up(&s), "{m:?}");
    }
    // 那条一直没有动静:不能一直等
    let (mut s, mut now, ..) = both();
    let end = now.0 + 5_000_000;
    while !up(&s) {
        now = s.next_timeout().unwrap();
        assert!(now.0 < end);
        s.timeout(now, false);
    }
    // 该留的就是这条,不等
    let (mut s, now, out) = dialed();
    let Accept::Yes(..) = s.accept(now, &from_peer()) else {
        panic!()
    };
    s.recv(now, out, &open_gr(0x09000001));
    s.recv(now, out, &message(4, &[]));
    assert!(up(&s));
}

/// 我们连过去的那条还没等到对端的 OPEN:在对端那条上先不发 KEEPALIVE,免得它建好之后才取出我们那条、当成我们重启。
#[test]
fn keepalive_waits_until_the_peer_has_taken_our_connection() {
    let sent = |s: &mut Session, now, k| {
        let mut d = vec![];
        s.transmit(now, k, &mut d, 4096);
        d.windows(19)
            .filter(|w| w[..16] == [0xff; 16] && w[18] == 4)
            .count()
    };
    for peer in [0x0a000002, 0x09000001] {
        let both = || {
            let (mut s, now, out) = dialed();
            let Accept::Yes(inc, _) = s.accept(now, &from_peer()) else {
                panic!()
            };
            s.transmit(now, inc, &mut vec![], 100);
            s.recv(now, inc, &open_gr(peer));
            assert_eq!(sent(&mut s, now, inc), 0);
            // 对端可能已经发了它的
            s.recv(now, inc, &message(4, &[]));
            assert_eq!((sent(&mut s, now, inc), s.state()), (0, ProtoState::Start));
            (s, now, out, inc)
        };
        let up = |s: &mut Session, now, inc| {
            assert_eq!((sent(s, now, inc), s.state()), (1, ProtoState::Up));
        };
        // 对端取走了、不要了
        let (mut s, now, out, inc) = both();
        s.closed(now, out, 0);
        up(&mut s, now, inc);
        // 一直没动静
        let (mut s, mut now, _, inc) = both();
        let end = now.0 + 5_000_000;
        while s.state() != ProtoState::Up {
            now = s.next_timeout().unwrap();
            assert!(now.0 < end);
            s.timeout(now, false);
        }
        up(&mut s, now, inc);
        // 对端在我们那条上发了 OPEN:照规矩留一条
        let (mut s, now, out, inc) = both();
        s.recv(now, out, &open_gr(peer));
        if peer > 0x0a000001 {
            up(&mut s, now, inc);
        } else {
            assert_eq!(sent(&mut s, now, out), 1);
            s.recv(now, out, &message(4, &[]));
            assert_eq!(s.state(), ProtoState::Up);
        }
    }
}

/// 会话刚建好才轮到处理的连接,是同时互连时剩下的,不是对端重启了;过一阵再来的才是。
#[test]
fn a_leftover_connection_is_not_a_restart() {
    let (mut s, mut now, out) = dialed();
    s.recv(now, out, &open_gr(0x0a000002));
    s.recv(now, out, &message(4, &[]));
    assert_eq!(s.state(), ProtoState::Up);
    now.0 += 1_000_000;
    s.transmit(now, out, &mut vec![], 4096);
    assert!(matches!(s.accept(now, &from_peer()), Accept::No));
    assert_eq!(s.state(), ProtoState::Up);
    // 顺手探一下老连接:对端真重启过的话会回 RST
    let mut d = vec![];
    s.transmit(now, out, &mut d, 4096);
    assert_eq!(d, message(4, &[]));
    now.0 += 10_000_000;
    assert!(matches!(s.accept(now, &from_peer()), Accept::Yes(..)));
    assert_eq!(s.state(), ProtoState::Start);
}

#[test]
fn dynamic_neighbor() {
    let mut cf = config(A, E);
    cf.remote_ip = None;
    cf.remote_range = Some(IpRange {
        addr: ip("192.0.2.0"),
        len: 25,
    });
    cf.multihop = Some(1);
    cf.check_link = Some(false);
    let now = BTime(1);
    let mut parent = session(A, cf.clone());
    parent.start(now, iface(A, true), false);
    parent.acquired(now);
    assert_eq!(parent.status().trim_end(), "Passive");
    let mut i = Incoming {
        remote: ip("192.0.2.200"),
        remote_port: 1,
        local: ip("192.0.2.1"),
        local_port: 179,
        iface: IfIndex(1),
        vrf: IfIndex(0),
    };
    assert_eq!(parent.matches(&i), None);
    i.remote = ip("192.0.2.2");
    assert_eq!(parent.matches(&i), Some(true));
    assert!(matches!(parent.accept(now, &i), Accept::Spawn(_)));
    let mut child = session_with(A, cf, |p| p.dynamic_ip = Some(ip("192.0.2.2")));
    child.start(now, iface(A, true), false);
    child.acquired(now);
    assert_eq!(child.matches(&i), Some(false));
    // 还没起好就到的连接先收着;这时断了也要交代关掉
    let mut early = session_with(A, (**child.config()).clone(), |p| {
        p.dynamic_ip = Some(ip("192.0.2.2"))
    });
    early.start(now, iface(A, true), false);
    let Accept::Yes(s, _) = early.accept(now, &i) else {
        panic!()
    };
    early.closed(now, s, 104);
    let closes =
        std::iter::from_fn(|| early.poll()).filter(|o| matches!(o, Output::Close(x) if *x == s));
    assert_eq!(closes.count(), 1);

    let Accept::Yes(s, _) = child.accept(now, &i) else {
        panic!()
    };
    child.recv(now, s, &open(65551, 0x0a000002));
    child.recv(now, s, &message(4, &[]));
    assert_eq!(child.state(), ProtoState::Up);
}

/// 结构基本正确、细节随机的 UPDATE:解析不 panic,吃下的都能原样编回去。
#[test]
fn update_decoder_fuzz() {
    let mut r = util::Rng::new(5);
    let cf = config(A, E);
    let c = update::Ctx {
        as4: true,
        local_as: E[0],
        public_as: E[0],
        remote_as: E[1],
        local_id: 1,
        rr_cluster_id: 0,
    };
    let mut accepted = 0;
    let mut scratch = update::Scratch::default();
    for _ in 0..200_000 {
        let mut attrs = vec![];
        if r.below(4) > 0 {
            // 多数样本带齐必有属性,才走得到后面的检查;随机部分里再出现就是重复属性
            attrs.extend_from_slice(&[0x40, 1, 1, r.below(3) as u8]);
            attrs.extend_from_slice(&[0x40, 2, 6, 2, 1, 0, 0, 0, 9]);
            attrs.extend_from_slice(&[0x40, 3, 4, 192, 0, 2, 1]);
        }
        for _ in 0..r.below(8) {
            let t =
                [1, 2, 3, 4, 5, 6, 7, 8, 14, 15, 16, 17, 18, 26, 32, 35, 77][r.below(17) as usize];
            let std = attr::known(t).map_or(0xc0, |k| k.1);
            let flags = if r.below(20) == 0 {
                r.next() as u8
            } else {
                std
            };
            let mut d: Vec<u8> = (0..[0, 1, 4, 8, 12, 24][r.below(6) as usize])
                .map(|_| r.below(4) as u8)
                .collect();
            if t == attr::AS_PATH && r.below(4) > 0 {
                d = vec![2, 1, 0, 0, 0, 9];
            }
            if t == attr::ORIGIN && r.below(4) > 0 {
                d = vec![r.below(3) as u8];
            }
            let wrong = r.below(30) == 0;
            let len = if wrong {
                r.below(40) as u8
            } else {
                d.len() as u8
            };
            if flags & attr::EXT_LEN != 0 {
                attrs.extend_from_slice(&[flags, t, 0, len]);
            } else {
                attrs.extend_from_slice(&[flags, t, len]);
            }
            attrs.extend(d);
        }
        let mut b = vec![0, 0];
        b.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
        b.extend(&attrs);
        b.extend((0..r.below(12)).map(|_| r.below(26) as u8));
        let mut log = vec![];
        let Ok(u) = update::decode(&c, &cf, &b, &mut log, &mut scratch) else {
            continue;
        };
        for (mut d, v4) in [(u.ip_reach, true), (u.ip_reach, false)] {
            while !d.is_empty() {
                let whole = d;
                let Ok((id, n)) = update::next_nlri(&mut d, v4, false) else {
                    break;
                };
                let mut o = vec![];
                update::put_nlri(&mut o, None, &n);
                assert_eq!((id, o.len()), (0, whole.len() - d.len()));
            }
        }
        // 缓冲里不能留下上一条(多半是坏的)的东西
        let clean = update::decode(&c, &cf, &b, &mut vec![], &mut Default::default());
        assert_eq!(clean.unwrap().attrs, u.attrs);
        let Some(mut a) = u.attrs else { continue };
        accepted += 1;
        let mut o = vec![];
        update::put_attrs(&mut o, &a, true, true, 4000).unwrap();
        let mut again = vec![0, 0];
        // MP 模式不带 NEXT_HOP,补一个才过得了必有属性检查
        o.extend_from_slice(&[0x40, attr::NEXT_HOP, 4, 192, 0, 2, 1]);
        again.extend_from_slice(&(o.len() as u16).to_be_bytes());
        again.extend(&o);
        again.push(0);
        let mut c2 = cf.clone();
        c2.allow_local_pref = true;
        let u2 = update::decode(&c, &c2, &again, &mut vec![], &mut scratch).unwrap();
        let mut a2 = u2.attrs.unwrap();
        for x in [&mut a, &mut a2] {
            x.unset(AttrCode::BGP_NEXT_HOP); // 第二遍的是上面补的
            x.normalize();
        }
        if !a.has(attr::LOCAL_PREF) {
            // 第一遍丢弃了外部邻居给的 LOCAL_PREF 又不补默认值(同 BIRD),第二遍没见过就会补
            a2.unset(AttrCode::BGP_LOCAL_PREF);
            a2.normalize();
        }
        assert_eq!(a2, a, "{log:?}");
    }
    assert!(accepted > 10_000, "用例太偏:只有 {accepted} 条被接受");
}

/// 平滑重启后通道没关过,调用方会把第一轮下发当成重发:照样要以 End-of-RIB 结尾,
/// 否则对端清不掉旧路由。
#[test]
fn first_feed_of_a_session_always_ends_with_eor() {
    let mut p = gr_pair(false);
    let now = p.now;
    p.n[A].s.shutdown(now, Shutdown::Graceful);
    p.drain(A);
    p.run(2);
    p.up(A, true);
    p.run(10);
    assert!(p.is_up());
    sync(&mut p, A, 40, false);
    p.run(1);
    assert!(p.logged(B, "Got END-OF-RIB"));
    assert!(!p.logged(B, "BEGIN-OF-RR"));
    assert_eq!(p.n[B].rib.len(), 40);
}

/// 恢复期过去以后,重连时不能再说自己"正在重启"。
#[test]
fn restart_bit_is_cleared_after_recovery() {
    let mut p = gr_pair(false);
    let now = p.now;
    let restart = |p: &mut Pair| {
        let c = p.n[B].s.info(p.now).up.unwrap().local_caps;
        (
            c.gr_flags,
            c.af(Af::IPV4).gr_af_flags,
            p.n[B].infos[0].gr_wait,
        )
    };
    // 我方(B)平滑重启,带着恢复标志起来
    p.n[B].s.shutdown(now, Shutdown::Graceful);
    p.drain(B);
    p.run(1);
    p.up(B, true);
    p.run(10);
    assert!(p.is_up());
    assert_eq!(
        restart(&mut p),
        (msg::GRF_RESTART, msg::GRF_FORWARDING, true)
    );
    p.n[B].s.gr_recovery_done();
    // 之后对端平滑重启:B 不经过 Down 就重连
    let now = p.now;
    p.n[A].s.shutdown(now, Shutdown::Graceful);
    p.drain(A);
    p.run(1);
    assert_eq!(p.n[B].state, ProtoState::Start);
    p.up(A, false);
    p.run(10);
    assert!(p.is_up());
    assert_eq!(restart(&mut p), (0, 0, false));
}

/// 有缺口或正在取回时会话断了:必须告诉调用方不用再等。
#[test]
fn session_loss_ends_recovery() {
    for recovering in [false, true] {
        let mut p = pair(|c| {
            c.gr_mode = GrMode::Off;
            c.llgr_mode = None;
        });
        let now = p.now;
        p.n[B].s.shed(now, 0).unwrap();
        if recovering {
            assert!(p.n[B].s.recover(now, 0));
        }
        let s = p.n[B].sock.unwrap();
        p.n[B].s.closed(now, s, 104);
        p.drain(B);
        assert_eq!(p.n[B].recovered, 1);
        assert!(!p.n[B].s.recover(now, 0), "没有缺口了,不用等");
        p.run(300);
        assert_eq!(p.n[B].recovered, 1);
    }
}

/// 对端一直有更新:不支持增强刷新时也要在期限内收尾;支持的则一定等到 EoRR。
#[test]
fn recovery_ends_despite_constant_updates() {
    for enhanced in [false, true] {
        let mut p = pair(|c| c.enable_enhanced_refresh = enhanced);
        sync(&mut p, A, 10, true);
        p.run(1);
        let now = p.now;
        p.n[B].s.shed(now, 0).unwrap();
        assert!(p.n[B].s.recover(now, 0));
        p.drain(B);
        let mut done = None;
        for i in 0..1000u32 {
            // 前 100 秒每秒都有;之后安静,增强刷新的不能因此提前算完
            if !enhanced || i < 100 {
                let mut r = static_route();
                r.set(AttrCode::BGP_MED, AttrFlags(0x80), &AttrValue::U32(i));
                p.announce(A, 0, "198.51.100.0/24", Some(r), 0);
            }
            if enhanced && i == 300 {
                assert_eq!(p.n[B].recovered, 0, "还没收到 EoRR");
                sync(&mut p, A, 10, false);
            }
            p.run(1);
            if p.n[B].recovered > 0 {
                done = Some(i);
                break;
            }
        }
        match done {
            Some(i) if enhanced => assert_eq!(i, 300),
            Some(i) => assert!(i <= 600, "用了 {i} 秒"),
            None => panic!("一直不收尾"),
        }
    }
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

/// 两头只有 flow4 的会话:规则过得去、撤得掉;撤没见过的规则,全进程共用的规则表一条不多。
#[test]
fn flowspec_rules_come_and_go() {
    use rbird_core::flow::*;
    let rule = |k: u32| {
        let mut b = Builder::default();
        b.prefix(ty::DST, ip("198.51.100.0"), 24, 0);
        b.ops(ty::DPORT, &[(OP_EQ, k)]);
        b.finish(false).unwrap()
    };
    let mut p = pair(|c| c.channels = vec![channel(Af::FLOW4)]);
    let ch = |net, new: Option<RouteAttrs>| RouteChange {
        net,
        path: None,
        new: new.map(|a| Route {
            net,
            src: RouteSrc {
                proto: ProtoId(9),
                private: 0,
                global: 1,
            },
            sender: ChannelId(9),
            attrs: Arc::new(a),
            lastmod: BTime(0),
            filtered: false,
        }),
        replaces: false,
        nh_group: None,
        pin: FlowPin::of(&net),
    };
    let local = || RouteAttrs::new(RtsSource::Static, Dest::None, 200);
    let (net, pin) = rule(40_001).into_net().unwrap();
    p.n[A].s.announce(0, &ch(net, Some(local())));
    p.run(1);
    let got: Vec<_> = p.n[B].rib.iter().collect();
    assert_eq!(got.len(), 1, "{:?}", p.n[B].log);
    let ((n, _), a) = got[0];
    assert_eq!(n, "flow4 { dst 198.51.100.0/24; dport 40001; }");
    assert_eq!(a.dest, Dest::None);
    assert!(a.ext.next_hop().is_none(), "flowspec 没有下一跳");
    p.n[A].s.announce(0, &ch(net, None));
    p.run(1);
    assert!(p.n[B].rib.is_empty());
    drop(pin);

    // 一条报文里撤几百条谁也没在用的规则:会话不断,什么也不留下,也不报给路由表
    let ks = 41_000..41_300u32;
    let mut d = vec![0, 1, 133];
    ks.clone().for_each(|k| d.extend_from_slice(rule(k).wire()));
    let mut m = vec![0, 0];
    m.extend_from_slice(&(d.len() as u16 + 4).to_be_bytes());
    m.extend_from_slice(&[0x90, 15]);
    m.extend_from_slice(&(d.len() as u16).to_be_bytes());
    m.extend_from_slice(&d);
    p.inject(B, 2, &m);
    p.run(1);
    assert!(p.is_up());
    assert!(ks.into_iter().all(|k| rule(k).known().is_none()));
}

/// 开了校验的一方:没写目的前缀的当场不通过;其余的带上要和单播表对的几样,各前缀各带各的。
#[test]
fn flowspec_rules_carry_what_validation_needs() {
    use rbird_core::flow::*;
    let rule = |dst: Option<&str>, k: u32| {
        let mut b = Builder::default();
        if let Some(d) = dst {
            b.prefix(ty::DST, ip(d), 24, 0);
        }
        b.ops(ty::DPORT, &[(OP_EQ, k)]);
        b.finish(false).unwrap()
    };
    let mut p = pair(|c| {
        c.channels = vec![channel(Af::FLOW4)];
        c.channels[0].validate = true;
        c.channels[0].base_table = Some(TableId(1));
    });
    let mut d = vec![0, 1, 133, 0, 0];
    for r in [
        rule(Some("198.51.100.0"), 42_001),
        rule(Some("198.51.100.0"), 42_002),
        rule(None, 42_003),
        rule(Some("203.0.113.0"), 42_004),
    ] {
        d.extend_from_slice(r.wire());
    }
    let mut a = vec![0x40, 1, 1, 0, 0x40, 2, 6, 2, 1];
    a.extend_from_slice(&64496u32.to_be_bytes());
    a.extend_from_slice(&[0x90, 14]);
    a.extend_from_slice(&(d.len() as u16).to_be_bytes());
    a.extend_from_slice(&d);
    let mut m = vec![0, 0];
    m.extend_from_slice(&(a.len() as u16).to_be_bytes());
    m.extend_from_slice(&a);
    p.inject(B, 2, &m);
    p.run(1);
    assert!(p.is_up());
    let from = p.n[B].rib.values().next().unwrap().from;
    let got: Vec<_> = (42_001..42_005)
        .map(|k| {
            let mut all = p.n[B].rib.iter();
            let a = all.find(|x| x.0 .0.contains(&k.to_string())).unwrap().1;
            let r = a.recursive.as_ref();
            (
                r.map(|r| (r.table, (**r.flow.as_ref().unwrap()).clone())),
                a.dest.clone(),
            )
        })
        .collect();
    let want = |s: &str| {
        let r = FlowRule {
            dst: Net::Ip4(Prefix4::masked(s.parse().unwrap(), 24).unwrap()),
            asn: 64496,
            originator: 0,
            from,
            interior: false,
        };
        (Some((TableId(1), r)), Dest::None)
    };
    let one = want("198.51.100.0");
    let no = (None, Dest::Unreachable);
    assert_eq!(got, [one.clone(), one, no, want("203.0.113.0")]);
}

/// 内部邻居、路径长度是 0 的不用看单播表;只有联盟段的长度也是 0。
#[test]
fn flowspec_from_inside_with_an_empty_path_is_accepted() {
    use rbird_core::flow::*;
    let mut p = pair(|c| {
        (c.local_as, c.remote_as) = (64496, 64496);
        c.confederation = 64500;
        c.confederation_member = true;
        c.channels = vec![channel(Af::FLOW4)];
        c.channels[0].validate = true;
        c.channels[0].base_table = Some(TableId(1));
    });
    let send = |p: &mut Pair, port: u32, path: &[u8]| {
        let mut b = Builder::default();
        b.prefix(ty::DST, ip("198.51.100.0"), 24, 0);
        b.ops(ty::DPORT, &[(OP_EQ, port)]);
        let mut d = vec![0, 1, 133, 0, 0];
        d.extend_from_slice(b.finish(false).unwrap().wire());
        let mut a = vec![0x40, 1, 1, 0, 0x40, 2, path.len() as u8];
        a.extend_from_slice(path);
        a.extend_from_slice(&[0x40, 5, 4, 0, 0, 0, 100, 0x80, 14, d.len() as u8]);
        a.extend_from_slice(&d);
        let mut m = vec![0, 0];
        m.extend_from_slice(&(a.len() as u16).to_be_bytes());
        m.extend_from_slice(&a);
        p.inject(B, 2, &m);
        p.run(1);
        assert!(p.is_up());
        let mut all = p.n[B].rib.iter();
        let r = all.find(|x| x.0 .0.contains(&port.to_string())).unwrap().1;
        (r.recursive.is_none(), r.dest.clone())
    };
    let ok = (true, Dest::None);
    assert_eq!(send(&mut p, 43_001, &[]), ok);
    assert_eq!(send(&mut p, 43_002, &[3, 1, 0, 0, 0xfb, 0xf1]), ok);
    assert!(!send(&mut p, 43_003, &[2, 1, 0, 0, 0xfb, 0xf1]).0);
}
