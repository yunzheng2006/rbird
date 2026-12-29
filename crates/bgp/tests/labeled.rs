//! 带标签单播和 VPN 走完整个会话:协商、发布、标签从哪来、收到后放到哪、撤销。

mod common;
use common::*;
use rbird_bgp::af::Af;
use rbird_bgp::attrs::BgpExt;
use rbird_bgp::config::*;
use rbird_bgp::types::attr;
use rbird_bgp::*;
use rbird_core::*;
use std::sync::Arc;

const E: [u32; 2] = [64496, 65551];
const AFS: [Af; 4] = [Af::IPV4_MPLS, Af::IPV6_MPLS, Af::VPN4_MPLS, Af::VPN6_MPLS];

fn pair(asns: [u32; 2], f: impl Fn(&mut BgpConfig)) -> Pair {
    let mk = |h| {
        let mut c = config(h, asns);
        c.channels = AFS.map(channel).to_vec();
        f(&mut c);
        c
    };
    Pair::establish(mk(A), mk(B))
}
fn nets() -> [Net; 4] {
    let (a, b) = (net("198.51.100.0/24"), net("2001:db8:1::/48"));
    let (Net::Ip4(p), Net::Ip6(q)) = (a, b) else {
        unreachable!()
    };
    let rd = Rd(0x0000_fbf0_0000_0007);
    [a, b, Net::Vpn4(rd, p), Net::Vpn6(rd, q)]
}
fn labeled(l: u32) -> RouteAttrs {
    let mut r = static_route();
    r.put(AttrCode::MPLS_LABEL, AttrFlags::NONE, AttrRef::U32(l));
    r
}
fn got(p: &Pair, n: &Net) -> Arc<RouteAttrs> {
    p.n[B].rib[&(n.to_string(), 0)].clone()
}
fn stack(a: &RouteAttrs) -> Vec<u32> {
    a.stack().to_vec()
}
fn hop_labels(a: &RouteAttrs) -> Vec<u32> {
    let Dest::Unicast(n) = &a.dest else {
        panic!("{:?}", a.dest)
    };
    n[0].labels.iter().map(|l| l.0).collect()
}

/// 四个地址族各来一条:本机分配的标签发出去,对端记进属性和下一跳;换标签、撤销都到位。
#[test]
fn local_labels_reach_the_peer() {
    let mut p = pair(E, |_| {});
    for (i, n) in nets().iter().enumerate() {
        p.announce_net(A, i, *n, Some(labeled(1000 + i as u32)), 0);
    }
    p.run(1);
    assert_eq!(p.n[B].rib.len(), 4);
    for (i, n) in nets().iter().enumerate() {
        let (a, l) = (got(&p, n), vec![1000 + i as u32]);
        assert_eq!((stack(&a), hop_labels(&a)), (l.clone(), l), "{n}");
        let want = if i % 2 == 0 {
            "192.0.2.1"
        } else {
            "2001:db8::1"
        };
        assert_eq!(a.ext.next_hop().unwrap().addr, ip(want), "{n}");
        assert!(a.get_u32(AttrCode::MPLS_POLICY).is_none());
    }
    let n = nets()[2];
    p.announce_net(A, 2, n, Some(labeled(77)), 0);
    p.announce_net(A, 3, nets()[3], None, 0);
    p.run(1);
    assert_eq!(hop_labels(&got(&p, &n)), [77]);
    assert_eq!(p.n[B].rib.len(), 3);
    assert!(p.is_up());
}

/// 没有本机标签就发隐式空标签;收到它等于没有标签,属性里仍看得到。
#[test]
fn implicit_null() {
    let mut p = pair(E, |c| c.mpls_policy = Some(3));
    let n = nets()[0];
    p.announce_net(A, 0, n, Some(static_route()), 0);
    p.run(1);
    let a = got(&p, &n);
    assert_eq!((stack(&a), hop_labels(&a)), (vec![3], vec![]));
    // 有 mpls 通道时,标签策略写在路由上,由导入端去分配
    assert_eq!(a.get_u32(AttrCode::MPLS_POLICY), Some(3));
}

/// 一批多得要分成几条报文,带 add-path:一条不少,标签各是各的。
#[test]
fn many_prefixes_with_path_ids() {
    let mut p = pair(E, |c| c.channels.iter_mut().for_each(|c| c.add_path = 3));
    let Net::Vpn6(rd, _) = nets()[3] else {
        unreachable!()
    };
    let one = |i: u32| {
        let a: std::net::Ipv6Addr = (0x2001_0db8_u128 << 96 | (i as u128) << 64).into();
        Net::Vpn6(rd, Prefix6::new(a, 64).unwrap())
    };
    for i in 0..600 {
        p.announce_net(A, 3, one(i), Some(labeled(100 + i % 3)), 5);
    }
    p.run(1);
    assert_eq!(p.n[B].rib.len(), 600);
    for i in 0..600 {
        let a = &p.n[B].rib[&(one(i).to_string(), 6)];
        assert_eq!(stack(a), [100 + i % 3]);
    }
    for i in 0..600 {
        p.announce_net(A, 3, one(i), None, 5);
    }
    p.run(1);
    assert!(p.n[B].rib.is_empty() && p.is_up());
}

/// 下一跳照旧(反射)时标签也照旧;没有标签的、标签多得放不下的不能发,写日志并撤销。
#[test]
fn kept_next_hop_keeps_the_stack() {
    let mut p = pair([64496, 64496], |c| {
        c.rr_client = c.local_ip == Some(ip("192.0.2.1"))
    });
    let n = nets()[2];
    let with = |l: Option<&[u32]>| {
        let mut a = static_route();
        let nh = AttrRef::NextHop(ip("192.0.2.9"), None);
        a.ext.put_bgp(attr::NEXT_HOP, nh);
        if let Some(l) = l {
            a.set_stack(l);
        }
        a.put(AttrCode::MPLS_LABEL, AttrFlags::NONE, AttrRef::U32(55));
        a
    };
    p.announce_net(A, 2, n, Some(with(Some(&[20, 30]))), 0);
    p.run(1);
    assert_eq!(stack(&got(&p, &n)), [20, 30]);
    assert_eq!(got(&p, &n).ext.next_hop().unwrap().addr, ip("192.0.2.9"));
    let bad: [(Option<&[u32]>, &str); 3] = [
        (None, "Missing MPLS stack"),
        (
            Some(&[1 << 20]),
            "Malformed MPLS stack - invalid label (1048576)",
        ),
        (Some(&[16; 7]), "Malformed MPLS stack - too many labels (7)"),
    ];
    for (l, why) in bad {
        p.announce_net(A, 2, n, Some(with(Some(&[20]))), 0);
        p.run(1);
        assert_eq!(p.n[B].rib.len(), 1);
        p.announce_net(A, 2, n, Some(with(l)), 0);
        p.run(1);
        assert!(p.logged(A, why), "{why}: {:?}", p.n[A].log);
        assert!(p.n[B].rib.is_empty(), "{why}");
    }
    assert!(p.is_up());
}

/// 普通单播:下一跳换成自己就丢掉标签;留着原来的下一跳又带着标签,不能发。
#[test]
fn plain_unicast_does_not_leak_labels() {
    let mut p = pair([64496, 64496], |c| c.channels = vec![channel(Af::IPV4)]);
    let mut a = static_route();
    a.set_stack(&[20]);
    p.announce(A, 0, "198.51.100.0/24", Some(a.clone()), 0);
    p.run(1);
    let r = got(&p, &nets()[0]);
    assert!(r.stack().is_empty());
    let nh = AttrRef::NextHop(ip("192.0.2.9"), None);
    a.ext.put_bgp(attr::NEXT_HOP, nh);
    p.announce(A, 0, "198.51.100.0/24", Some(a), 0);
    p.run(1);
    assert!(p.logged(A, "Unexpected MPLS stack"));
    assert!(p.n[B].rib.is_empty());
}

fn update(attrs: &[u8]) -> Vec<u8> {
    let mut m = vec![0xff; 16];
    m.extend((23 + attrs.len() as u16).to_be_bytes());
    m.extend([2, 0, 0]);
    m.extend((attrs.len() as u16).to_be_bytes());
    m.extend(attrs);
    m
}
/// ORIGIN、AS_PATH 65551、带标签 IPv4 的 `MP_REACH`(下一跳 192.0.2.2)。
fn reach(nlri: &[u8], extra: &[u8]) -> Vec<u8> {
    let mut a = vec![0x40, 1, 1, 0, 0x40, 2, 6, 2, 1, 0, 1, 0, 15];
    a.extend([0x80, 14, 9 + nlri.len() as u8, 0, 1, 4, 4, 192, 0, 2, 2, 0]);
    a.extend(nlri);
    a.extend(extra);
    update(&a)
}
fn feed(p: &mut Pair, m: &[u8]) -> Vec<RouteBatch> {
    let (now, s) = (p.now, p.n[A].sock.unwrap());
    p.n[A].s.recv(now, s, m);
    let mut v = vec![];
    while let Some(o) = p.n[A].s.poll() {
        match o {
            Output::Routes(b) => v.push(b),
            Output::Log(_, l) => p.n[A].log.push(l),
            _ => {}
        }
    }
    v
}

/// 一条报文里标签不同的前缀:相邻、标签相同的在一批,各批属性只差标签。
#[test]
fn labels_differ_within_a_message() {
    let mut p = pair(E, |_| {});
    let one = |l: [u8; 3], c: u8| [&[48][..], &l, &[198, 51, c]].concat();
    let (x, y) = ([0, 6, 0x41], [0, 0, 0x31]);
    let nlri = [one(x, 1), one(x, 2), one(y, 3), one(x, 4)].concat();
    // 第二遍走"以前解析过"的捷径,结果一样
    for _ in 0..2 {
        let v = feed(&mut p, &reach(&nlri, &[]));
        let n: Vec<_> = v.iter().map(|b| b.nets.len()).collect();
        assert_eq!(n, [2, 1, 1]);
        let at = |i: usize| v[i].attrs.clone().unwrap();
        assert_eq!((stack(&at(0)), hop_labels(&at(0))), (vec![100], vec![100]));
        assert_eq!((stack(&at(1)), hop_labels(&at(1))), (vec![3], vec![]));
        assert_eq!(at(0), at(2));
    }
    // 撤销:标签栏随便填什么都不看
    let mut a = vec![0x80, 15, 10, 0, 1, 4];
    a.extend(one([0x80, 0, 0], 1));
    let v = feed(&mut p, &update(&a));
    assert_eq!((v.len(), v[0].nets.len()), (1, 1));
    assert!(v[0].attrs.is_none() && p.is_up());
}

/// 下一跳上最多 8 个标签,再多就当不可达;线路上的 254 号属性不收。
#[test]
fn odd_updates() {
    let mut p = pair(E, |_| {});
    let mut nlri = vec![9 * 24 + 24];
    (0..9).for_each(|i| nlri.extend([0, 1, (i == 8) as u8]));
    nlri.extend([198, 51, 100]);
    let v = feed(&mut p, &reach(&nlri, &[]));
    let a = v[0].attrs.clone().unwrap();
    assert_eq!((stack(&a).len(), &a.dest), (9, &Dest::Unreachable));
    assert!(p.logged(A, "Too many MPLS labels ($u)"));
    let ok = [48, 0, 6, 0x41, 198, 51, 100];
    let v = feed(&mut p, &reach(&ok, &[0, 254, 1, 9]));
    assert_eq!(stack(v[0].attrs.as_ref().unwrap()), [100]);
    assert!(p.logged(A, "Discarding received attribute #0"));
    // 没有栈底标记,读过头:断会话
    feed(&mut p, &reach(&[48, 0, 6, 0x40, 198, 51, 100], &[]));
    assert_ne!(p.n[A].s.state(), ProtoState::Up);
}

/// 多跳:标签跟着递归下一跳走。
#[test]
fn recursive_next_hop_carries_labels() {
    let mut p = pair(E, |c| c.multihop = Some(2));
    let n = nets()[0];
    p.announce_net(A, 0, n, Some(labeled(300)), 0);
    p.run(1);
    let a = got(&p, &n);
    let r = a.recursive.as_ref().unwrap();
    assert_eq!((r.via, &r.labels[..]), (ip("192.0.2.1"), &[Label(300)][..]));
    p.announce_net(A, 0, n, Some(static_route()), 0);
    p.run(1);
    assert!(got(&p, &n).recursive.as_ref().unwrap().labels.is_empty());
}

/// 换标签策略不断会话,只重新导入带标签的地址族;策略从无到有(加了 `mpls` 通道)要重启。
#[test]
fn changing_the_label_policy_keeps_the_session() {
    let mut p = pair(E, |c| {
        c.mpls_policy = Some(2);
        c.channels.push(channel(Af::IPV4));
    });
    let id = RouterId(0x0a000001);
    let mut go = |policy| {
        let mut c = (**p.n[A].s.config()).clone();
        c.mpls_policy = policy;
        p.n[A].s.reconfigure(p.now, c.into(), id, "")
    };
    let import = |import| ReloadNeed {
        import,
        ..Default::default()
    };
    let want = [true, true, true, true, false].map(import).to_vec();
    assert_eq!(go(Some(3)), Reconfigure::Applied(want));
    assert_eq!(go(None), Reconfigure::Restart);
}

/// 标签栈在 `show route all` 里按 BIRD 的名字和写法显示。
#[test]
fn label_stack_is_shown_by_name() {
    let mut a = static_route();
    a.put(
        AttrCode::BGP_MPLS_LABEL_STACK,
        AttrFlags::NONE,
        AttrRef::Clist(&[100, 200]),
    );
    let mut out = vec![];
    for e in a.attrs() {
        show::show_attr(&e, &mut |_, l| out.push(l.to_string()));
    }
    assert!(
        out.contains(&"\tBGP.mpls_label_stack: 100/200".into()),
        "{out:?}"
    );
}
