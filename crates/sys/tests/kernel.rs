//! 在真实内核上验证路由同步。要在独立网络命名空间里、有 CAP_NET_ADMIN 时跑:
//! 在有网络权限的独立网络命名空间里跑:`cargo test -p rbird-sys --test kernel -- --ignored`

use rbird_core::{Dest, IfIndex, Net, NextHop, Prefix4, Prefix6};
use rbird_sys::krt::{scan, KrtConfig, KrtId, NetlinkIo, Syncer};
use rbird_sys::nl::route::{KAttrs, KRoute, Metric};
use rbird_sys::nl::{Socket, RX_BUF};
use rbird_sys::sock::AddrFamily as Af;
use std::process::Command;
use std::sync::Arc;

/// 不是专用实验机、或还在主网络命名空间里就停(与 `compat/harness/guard.py` 同一套规则)。
fn guard() {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata("/etc/rbird-lab").expect("拒绝:这不是专用的实验机");
    assert!(m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0);
    let ns = |p: &str| std::fs::read_link(format!("/proc/{p}/ns/net")).unwrap();
    assert_ne!(ns("self"), ns("1"), "拒绝:当前是主网络命名空间");
}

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
    let ifi: u32 = std::fs::read_to_string("/sys/class/net/d0/ifindex")
        .unwrap()
        .trim()
        .parse()
        .unwrap();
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
    let s4 = r.s.add(a, KrtConfig { af: Af::V4, table }).unwrap();
    r.s.add(b, KrtConfig { af: Af::V6, table }).unwrap();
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
    r.s.add(a, KrtConfig { af: Af::V4, table }).unwrap();
    r.s.add(b, KrtConfig { af: Af::V6, table }).unwrap();
    for (id, v) in [(a, &v4), (b, &v6)] {
        for (n, k) in v {
            r.s.set(id, *n, Some(Arc::new(k.clone())));
        }
        r.s.feed_end(id);
        r.sync(id);
        r.sync(id);
    }
    std::thread::sleep(std::time::Duration::from_millis(300));
    mon.kill().unwrap();
    let out = mon.wait_with_output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout), "", "对账不该改动内核");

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
