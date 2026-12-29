//! 在真实内核上验证路由同步。要在独立网络命名空间里、有 CAP_NET_ADMIN 时跑:
//! 在有网络权限的独立网络命名空间里跑:`cargo test -p rbird-sys --test kernel -- --ignored`

use rbird_core::{Dest, IfIndex, Net, NextHop, Prefix4, Prefix6};
use rbird_sys::krt::{scan, KrtConfig, KrtId, NetlinkIo, Syncer};
use rbird_sys::nl::route::{Family, KAttrs, KRoute, Metric};
use rbird_sys::nl::{Socket, RX_BUF};
use std::process::Command;
use std::sync::Arc;

fn ip(args: &str) -> String {
    guard();
    let o = Command::new("ip").args(args.split(' ')).output().unwrap();
    assert!(
        o.status.success(),
        "ip {args}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap()
}
fn p4(s: &str, l: u8) -> Net {
    Net::Ip4(Prefix4::new(s.parse().unwrap(), l).unwrap())
}
fn p6(s: &str, l: u8) -> Net {
    Net::Ip6(Prefix6::new(s.parse().unwrap(), l).unwrap())
}

/// 不看 `/sys/class/net`:只换网络命名空间时那里还是原来的网卡。
fn ifindex(name: &str) -> u32 {
    let o = ip(&format!("-o link show {name}"));
    o.split(':').next().unwrap().trim().parse().unwrap()
}

/// 只许在实验虚拟机里、独立的网络命名空间里跑:下面会改写路由和网卡。
fn guard() {
    let ns = |p: &str| std::fs::read_link(format!("/proc/{p}/ns/net")).ok();
    assert!(
        std::path::Path::new("/etc/rbird-lab").exists() && ns("self") != ns("1"),
        "只能在实验虚拟机的独立网络命名空间里跑"
    );
}

struct Rig {
    s: Syncer<NetlinkIo>,
    sock: Socket,
    seq: u32,
}
impl Rig {
    fn new() -> Self {
        let sock = Socket::open(0).unwrap();
        sock.set_strict().unwrap();
        Self {
            s: Syncer::new(NetlinkIo::new().unwrap()),
            sock,
            seq: 0,
        }
    }
    /// 返回扫描到的不是自己写的路由。
    fn finish(&mut self) {
        while self.s.busy() {
            self.s.step();
        }
    }
    fn sync(&mut self, id: KrtId) -> Vec<KRoute> {
        let q = self.s.begin_scan(id).unwrap();
        self.seq += 1;
        let mut all = Vec::new();
        let ok = scan(&self.sock, &q, self.seq, &mut vec![0; RX_BUF], 100, |v| {
            all.extend(v)
        })
        .unwrap();
        let mut alien = Vec::new();
        for r in all {
            alien.extend(self.s.scanned(&q, r));
        }
        self.s.end_scan(&q, ok);
        self.finish();
        alien
    }
}

#[test]
#[ignore = "需要独立网络命名空间和 CAP_NET_ADMIN"]
fn real_kernel_round_trip() {
    guard();
    ip("link add d0 type dummy");
    ip("link set d0 up");
    ip("addr add 192.0.2.1/24 dev d0");
    ip("addr add 2001:db8::1/64 dev d0 nodad");
    let ifi: u32 = ifindex("d0");
    let ifi = IfIndex(ifi);
    let hop = |gw: &str| NextHop::new(Some(gw.parse().unwrap()), ifi);
    let via = |gw: &str| Dest::via(gw.parse().unwrap(), ifi);

    let mut full = KAttrs::new(via("192.0.2.2"), 77);
    full.prefsrc = Some("192.0.2.1".parse().unwrap());
    full.metrics = vec![Metric::Num(2, 1400), Metric::Num(8, 1360)];
    let mut on = hop("203.0.113.1");
    on.onlink = true;
    let mut heavy = hop("192.0.2.3");
    heavy.weight = 4;
    let v4 = vec![
        (p4("198.51.100.0", 24), full),
        (
            p4("0.0.0.0", 0),
            KAttrs::new(Dest::Unicast([on].into_iter().collect()), 32),
        ),
        (p4("198.51.101.0", 24), KAttrs::new(Dest::device(ifi), 32)),
        (
            p4("198.51.102.0", 24),
            KAttrs::new(
                Dest::multipath([hop("192.0.2.2"), heavy].into_iter().collect()),
                32,
            ),
        ),
        (p4("198.51.103.0", 24), KAttrs::new(Dest::Blackhole, 32)),
        (p4("198.51.104.0", 24), KAttrs::new(Dest::Unreachable, 32)),
        (p4("198.51.105.0", 24), KAttrs::new(Dest::Prohibit, 32)),
    ];
    let mut src6 = KAttrs::new(via("2001:db8::2"), 32);
    src6.prefsrc = Some("2001:db8::1".parse().unwrap());
    let v6 = vec![
        (p6("2001:db8:1::", 48), src6),
        (p6("2001:db8:2::", 48), KAttrs::new(Dest::Unreachable, 32)),
        (p6("2001:db8:3::", 48), KAttrs::new(Dest::device(ifi), 32)),
        (p6("2001:db8:4::", 48), KAttrs::new(Dest::Blackhole, 0)),
        (
            p6("2001:db8:5::", 48),
            KAttrs::new(
                Dest::multipath(
                    [hop("2001:db8::2"), hop("2001:db8::3")]
                        .into_iter()
                        .collect(),
                ),
                32,
            ),
        ),
        (p6("::", 0), KAttrs::new(via("fe80::1"), 32)),
    ];
    // 表号大于 255,走 RTA_TABLE
    let (a, b) = (KrtId(4), KrtId(6));
    let table = 1001;
    ip("route add 198.51.110.0/24 via 192.0.2.9 table 1001 proto static");
    ip("route add 198.51.111.0/24 via 192.0.2.9 table 1001 proto bird metric 5");
    ip("route add 198.51.112.0/24 via 192.0.2.9 proto bird");

    let mut r = Rig::new();
    let s4 =
        r.s.add(
            a,
            KrtConfig {
                family: Family::V4,
                table,
            },
        )
        .unwrap();
    r.s.add(
        b,
        KrtConfig {
            family: Family::V6,
            table,
        },
    )
    .unwrap();
    // 表还不存在时也能扫
    assert!(r.sync(b).is_empty());
    for (n, k) in &v4 {
        r.s.set(a, *n, Some(Arc::new(k.clone())));
    }
    for (n, k) in &v6 {
        r.s.set(b, *n, Some(Arc::new(k.clone())));
    }
    r.s.feed_end(a);
    r.s.feed_end(b);
    assert_eq!(r.sync(a).len(), 1, "应当看到一条别人写的");
    r.sync(b);
    assert_eq!(r.s.notices, []);
    for (n, _) in &v4 {
        assert!(!s4.is_unsynced(n), "{n}");
    }
    let show = ip("route show table 1001");
    println!("{show}{}", ip("-6 route show table 1001"));
    assert!(show.contains("198.51.110.0/24") && !show.contains("198.51.111.0/24"));
    assert!(ip("route show").contains("198.51.112.0/24"), "别的表不能动");

    // 相当于重启:新进程对账,内容一致就一条都不写
    drop(r);
    let mut mon = Command::new("ip")
        .args(["monitor", "route"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(300));
    let mut r = Rig::new();
    r.s.add(
        a,
        KrtConfig {
            family: Family::V4,
            table,
        },
    )
    .unwrap();
    r.s.add(
        b,
        KrtConfig {
            family: Family::V6,
            table,
        },
    )
    .unwrap();
    for (id, v) in [(a, &v4), (b, &v6)] {
        for (n, k) in v {
            r.s.set(id, *n, Some(Arc::new(k.clone())));
        }
        r.s.feed_end(id);
        r.sync(id);
        r.sync(id);
    }
    // 反证:最后自己加一条,听到的必须正好是它。一条都没听到,说明旁听没起来或输出没写出来,
    // 那前面的"没动过"就不算数。这里总共十来条,撑不满它的接收缓冲
    ip("route add 198.51.119.0/24 via 192.0.2.9 table 1001 proto static");
    std::thread::sleep(std::time::Duration::from_millis(300));
    mon.kill().unwrap();
    let out = mon.wait_with_output().unwrap();
    let heard = String::from_utf8_lossy(&out.stdout);
    let heard: Vec<_> = heard.lines().collect();
    assert_eq!(heard.len(), 1, "对账不该改动内核:{heard:?}");
    assert!(heard[0].starts_with("198.51.119.0/24"), "{heard:?}");
    ip("route del 198.51.119.0/24 table 1001");

    // IPv6 从带网关换成不可达:要删了重加,不能变成两条
    let n = p6("2001:db8:1::", 48);
    r.s.set(b, n, Some(Arc::new(KAttrs::new(Dest::Unreachable, 32))));
    r.s.flush();
    let six = ip("-6 route show table 1001 2001:db8:1::/48");
    assert_eq!(six.lines().count(), 1, "{six}");
    assert!(six.starts_with("unreachable"), "{six}");

    // 内核拒绝的要报出来
    let mut bad = KAttrs::new(via("192.0.2.2"), 32);
    bad.prefsrc = Some("203.0.113.77".parse().unwrap());
    r.s.set(a, p4("198.51.120.0", 24), Some(Arc::new(bad)));
    r.s.flush();
    assert_eq!(r.s.notices.len(), 1, "{:?}", r.s.notices);

    r.s.remove(a, true);
    r.s.remove(b, true);
    r.finish();
    let show = ip("route show table 1001");
    assert_eq!(show.lines().count(), 1, "只剩别人的:{show}");
    assert_eq!(ip("-6 route show table 1001"), "");
}

/// 真内核上的写失败:一批里坏一条不影响别的;别人动过的删除照样算删掉;
/// 被内核悄悄清走的要补回来;清空之后一条都不剩。残留的旧路由会把流量带进黑洞。
#[test]
#[ignore = "需要独立网络命名空间和 CAP_NET_ADMIN"]
fn real_kernel_write_failures() {
    const ROUTES: u32 = 300;
    guard();
    ip("link add d1 type dummy");
    ip("link set d1 up");
    ip("addr add 192.0.2.129/25 dev d1");
    let ifi: u32 = ifindex("d1");
    let to = |gw: &str| {
        let d = Dest::via(gw.parse().unwrap(), IfIndex(ifi));
        Arc::new(KAttrs::new(d, 32))
    };
    let net = |i: u32| {
        let a = std::net::Ipv4Addr::from(0xc612_0000 + (i << 8));
        p4(&a.to_string(), 24)
    };
    let table = 1002;
    let lines = || ip("route show table 1002").lines().count();
    let id = KrtId(7);
    let mut r = Rig::new();
    let st =
        r.s.add(
            id,
            KrtConfig {
                family: Family::V4,
                table,
            },
        )
        .unwrap();
    r.s.feed_end(id);
    r.sync(id);

    // 每 50 条夹一条网关不可达的
    let bad = |i: u32| i % 50 == 7;
    for i in 0..ROUTES {
        let gw = if bad(i) { "203.0.113.9" } else { "192.0.2.130" };
        r.s.set(id, net(i), Some(to(gw)));
    }
    r.s.flush();
    let n_bad = (0..ROUTES).filter(|i| bad(*i)).count();
    assert_eq!(lines(), ROUTES as usize - n_bad);
    assert_eq!(r.s.notices.len(), n_bad, "{:?}", r.s.notices);
    r.s.notices.clear();
    for i in 0..ROUTES {
        assert_eq!(st.is_unsynced(&net(i)), bad(i), "{i}");
    }

    // 网关可达之后,下一次扫描补上
    ip("addr add 203.0.113.1/24 dev d1");
    r.sync(id);
    assert_eq!((lines(), st.failed_count()), (ROUTES as usize, 0));

    // 被别人删掉的再撤销:内核答"没有这条",就是已经没了
    ip("route del 198.18.0.0/24 table 1002");
    r.s.set(id, net(0), None);
    r.s.set(id, net(1), None);
    r.s.flush();
    assert_eq!(lines(), ROUTES as usize - 2);
    assert_eq!(r.s.notices, [], "删已经不在的不算出错");

    // 接口关掉时内核不声不响清走路由;再打开后扫描补齐
    ip("link set d1 down");
    assert_eq!(lines(), 0);
    r.sync(id);
    r.s.notices.clear();
    ip("link set d1 up");
    r.sync(id);
    assert_eq!(lines(), ROUTES as usize - 2);

    // 清空途中有一部分已经不在、有一部分被换了内容
    ip("route del 198.18.5.0/24 table 1002");
    ip("route replace 198.18.6.0/24 via 192.0.2.131 table 1002 proto bird metric 32");
    r.s.notices.clear();
    r.s.remove(id, true);
    r.finish();
    assert_eq!(ip("route show table 1002"), "", "{:?}", r.s.notices);
}
