//! 进程内模拟:多台路由器、虚拟时钟,可以丢包、重复、乱序、断链。几秒钟能跑完几小时。

use crate::config::*;
use crate::iface::IState;
use crate::lsa::*;
use crate::lsdb::LsaId;
use crate::*;
use rbird_bfd::auth::{Alg, Password};
use rbird_bfd::ifs::*;
use rbird_bfd::util::{Level, Rng};
use rbird_core::time::BTime;
use rbird_core::{IfIndex, Iface, IfaceAddr, IfaceEvent, IfaceFlags, Net, RouterId, RtsSource};
use std::collections::{BTreeMap, BinaryHeap};
use std::net::IpAddr;
use std::sync::Arc;

const S: i64 = 1_000_000;
/// 调试版慢很多,随机测试的量减到十分之一上下。
const SLOW: u64 = if cfg!(debug_assertions) { 6 } else { 1 };

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}
pub(crate) fn net(s: &str) -> Net {
    let (a, l) = s.split_once('/').unwrap();
    net_of(ip(a), l.parse().unwrap()).unwrap()
}

struct Port {
    link: usize,
    dev: Iface,
}

struct Node {
    p: Ospf,
    ports: Vec<Port>,
    socks: BTreeMap<IfaceId, SocketSpec>,
    routes: BTreeMap<Net, OspfRoute>,
    logs: Vec<(Level, String)>,
    /// 模拟计算线程被饿着:任务压到这个时刻才还回来。
    spf_delay: i64,
    spf: Option<(BTime, Box<SpfJob>)>,
    dead: bool,
    updates: usize,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Pkt {
    at: std::cmp::Reverse<(BTime, u64)>,
    link: usize,
    from: usize,
    src: IpAddr,
    dst: IpAddr,
    ttl: u8,
    data: Vec<u8>,
}

struct Sim {
    v2: bool,
    n: Vec<Node>,
    now: BTime,
    q: BinaryHeap<Pkt>,
    seq: u64,
    rng: Rng,
    /// 各条链路通不通。
    up: Vec<bool>,
    loss: u32,
    check: bool,
    /// 报文每秒整点一起到,同一刻到的收完才处理输出:守护进程忙时就是这样。
    batch: bool,
    /// 应答按守护进程的办法取:同一个邻居一口气只取一点,到点再接着。
    paced: bool,
    late: bool,
    /// 这一台发得出、收不到。
    deaf: Option<usize>,
}

fn flags(lo: bool) -> IfaceFlags {
    IfaceFlags {
        up: true,
        admin_up: true,
        link_up: true,
        loopback: lo,
        broadcast: !lo,
        multicast: !lo,
        multiaccess: true,
        ..Default::default()
    }
}

fn addr(a: IpAddr, plen: u8) -> IfaceAddr {
    IfaceAddr::new(a, plen, None)
}

fn base(v2: bool, id: u32) -> OspfConfig {
    let mut c = OspfConfig::new("ospf1", if v2 { Version::V2 } else { Version::V3 });
    c.router_id = RouterId(id);
    c
}

fn iface_cf(name: &str, kind: IfaceKind, cost: u32) -> IfaceConfig {
    IfaceConfig {
        pattern: IfacePattern::name(name),
        kind: Some(kind),
        cost,
        hello: 2,
        dead: 8,
        wait: 8,
        ..IfaceConfig::default()
    }
}

impl Sim {
    fn new(v2: bool, links: usize) -> Self {
        Sim {
            v2,
            n: vec![],
            now: BTime(0),
            q: BinaryHeap::new(),
            seq: 0,
            rng: Rng(42),
            up: vec![true; links],
            loss: 0,
            check: true,
            batch: false,
            paced: false,
            late: false,
            deaf: None,
        }
    }

    /// 接口地址:第 `l` 条链路上第 `h` 台。
    fn link_ip(v2: bool, l: usize, h: usize) -> Vec<IfaceAddr> {
        if v2 {
            let a = [10, (l >> 8) as u8, l as u8, h as u8 + 1];
            vec![addr(IpAddr::from(a), 24)]
        } else {
            let ll = format!("fe80::{:x}:{:x}", l + 1, h + 1);
            let g = format!("2001:db8:{:x}::{:x}", l + 1, h + 1);
            vec![addr(ip(&ll), 64), addr(ip(&g), 64)]
        }
    }

    fn loopback(v2: bool, h: usize) -> Net {
        if v2 {
            net(&format!("192.0.2.{}/32", h + 1))
        } else {
            net(&format!("2001:db8:ffff::{:x}/128", h + 1))
        }
    }

    /// `ports`:(接口名, 链路);接口编号从 2 起。
    fn add(&mut self, mut cf: OspfConfig, ports: &[(&str, usize)], limits: Limits) {
        let h = self.n.len();
        cf.finish(false).unwrap();
        let mut p = Ospf::new(Arc::new(cf), limits, h as u64 + 1, self.now);
        p.set_wall_base(1_000_000 * S);
        let ports: Vec<Port> = ports
            .iter()
            .enumerate()
            .map(|(i, (name, link))| Port {
                link: *link,
                dev: Iface {
                    index: IfIndex(i as u32 + 2),
                    name: name.to_string(),
                    mtu: 1500,
                    flags: flags(false),
                    addrs: Self::link_ip(self.v2, *link, h),
                    ..Default::default()
                },
            })
            .collect();
        let lo = Iface {
            index: IfIndex(1),
            name: "lo".into(),
            mtu: 65536,
            flags: flags(true),
            addrs: vec![addr(
                net_addr(&Self::loopback(self.v2, h)),
                if self.v2 { 32 } else { 128 },
            )],
            ..Default::default()
        };
        p.handle(self.now, Input::Iface(IfaceEvent::Update(Arc::new(lo))));
        for x in &ports {
            let ev = IfaceEvent::Update(Arc::new(x.dev.clone()));
            p.handle(self.now, Input::Iface(ev));
        }
        self.n.push(Node {
            p,
            ports,
            socks: BTreeMap::new(),
            routes: BTreeMap::new(),
            logs: vec![],
            spf_delay: 0,
            spf: None,
            dead: false,
            updates: 0,
        });
    }

    fn drain(&mut self, i: usize) {
        let now = self.now;
        loop {
            let n = &mut self.n[i];
            n.p.poll(now);
            let mut any = false;
            let mut room = usize::MAX;
            while let Some(o) = match self.paced {
                true => n.p.pop_output_within(&mut room, now),
                false => n.p.pop_output(now),
            } {
                any = true;
                match o {
                    Output::Open(s) => {
                        let iface = s.iface;
                        n.socks.insert(iface, s);
                        let r = Input::SocketReady {
                            iface,
                            result: Ok(()),
                        };
                        n.p.handle(now, r);
                    }
                    Output::Close(x) => {
                        n.socks.remove(&x);
                    }
                    Output::Send { iface, dst, data } => {
                        let s = &n.socks[&iface];
                        let port = n.ports.iter().find(|p| p.dev.index == s.ifindex).unwrap();
                        let link = port.link;
                        let copies = match self.rng.below(100) {
                            x if x < self.loss => 0,
                            x if x < self.loss * 2 => 2,
                            _ => 1,
                        };
                        for _ in 0..copies {
                            // 有丢包时延迟也不固定,于是会乱序
                            let j = if self.loss > 0 {
                                self.rng.below(30_000)
                            } else {
                                0
                            };
                            self.seq += 1;
                            let at = match self.batch {
                                true => BTime((now.0 / S + 1) * S),
                                false => BTime(now.0 + 1000 + j as i64),
                            };
                            self.q.push(Pkt {
                                at: std::cmp::Reverse((at, self.seq)),
                                link,
                                from: i,
                                src: s.local,
                                dst,
                                ttl: s.ttl,
                                data: data.clone(),
                            });
                        }
                        n.p.recycle(data);
                    }
                    Output::RunSpf(mut j) => {
                        j.run();
                        n.spf = Some((BTime(now.0 + n.spf_delay), j));
                    }
                    Output::Log(l, m) => n.logs.push((l, m)),
                    _ => {}
                }
            }
            if n.spf.as_ref().is_some_and(|s| s.0 <= now) {
                let (_, j) = n.spf.take().unwrap();
                n.p.handle(now, Input::SpfDone(j));
                any = true;
            }
            while let Some((net, r)) = n.p.next_route() {
                n.updates += 1;
                match r {
                    Some(r) => n.routes.insert(net, r),
                    None => n.routes.remove(&net),
                };
            }
            if self.check {
                n.p.check_invariants();
            }
            if !any {
                return;
            }
        }
    }

    fn deliver(&mut self, k: Pkt) {
        if !self.up[k.link] {
            return;
        }
        for i in 0..self.n.len() {
            if i == k.from || self.n[i].dead || self.deaf == Some(i) {
                continue;
            }
            let n = &mut self.n[i];
            let ix: Vec<IfIndex> = n
                .ports
                .iter()
                .filter(|p| p.link == k.link)
                .filter(|p| k.dst.is_multicast() || p.dev.addrs.iter().any(|a| a.ip == k.dst))
                .map(|p| p.dev.index)
                .collect();
            let socks: Vec<IfaceId> = n
                .socks
                .values()
                .filter(|s| ix.contains(&s.ifindex))
                .map(|s| s.iface)
                .collect();
            for iface in socks {
                n.p.rx(
                    self.now,
                    Rx {
                        iface,
                        src: k.src,
                        dst: k.dst,
                        ttl: Some(k.ttl),
                        data: &k.data,
                    },
                );
            }
            if self.batch {
                self.late = true;
            } else if !ix.is_empty() {
                self.drain(i);
            }
        }
    }

    fn run(&mut self, secs: i64) {
        self.run_ms(secs * 1000)
    }
    fn run_ms(&mut self, ms: i64) {
        let end = BTime(self.now.0 + ms * 1000);
        for i in 0..self.n.len() {
            self.drain(i);
        }
        while self.step(end) {}
        self.now = end;
    }

    /// 处理下一件事(一个报文,或者到点的计时器);`end` 之前没有了就返回假。
    fn step(&mut self, end: BTime) -> bool {
        let pkt = self.q.peek().map(|p| p.at.0 .0);
        if self.late && pkt.is_none_or(|p| p > self.now) {
            self.late = false;
            for i in 0..self.n.len() {
                self.drain(i);
            }
            return true;
        }
        let t = self
            .n
            .iter()
            .filter(|n| !n.dead)
            .flat_map(|n| [n.p.next_deadline(), n.spf.as_ref().map(|s| s.0)])
            .flatten()
            .min();
        let Some(next) = [pkt, t].into_iter().flatten().min().filter(|t| *t <= end) else {
            return false;
        };
        self.now = self.now.max(next);
        if pkt.is_some_and(|p| p <= self.now) {
            let k = self.q.pop().unwrap();
            self.deliver(k);
            return true;
        }
        for i in 0..self.n.len() {
            let n = &self.n[i];
            let due = |t: Option<BTime>| t.is_some_and(|t| t <= self.now);
            if !n.dead && (due(n.p.next_deadline()) || due(n.spf.as_ref().map(|s| s.0))) {
                self.drain(i);
            }
        }
        true
    }

    fn reconfigure(&mut self, i: usize, f: impl Fn(&mut OspfConfig)) {
        let mut c = (**self.n[i].p.config()).clone();
        f(&mut c);
        assert!(self.n[i].p.reconfigure(self.now, Arc::new(c)));
        self.drain(i);
    }

    fn fulls(&self) -> Vec<usize> {
        self.n.iter().map(|n| n.p.full_neighbors()).collect()
    }

    fn export(&mut self, i: usize, n: &str, r: Option<ExportRoute>) {
        let e = Input::Export {
            net: net(n),
            route: r,
        };
        self.n[i].p.handle(self.now, e);
        self.drain(i);
    }

    fn lines(&self, i: usize, f: impl Fn(&Ospf, show::Writer<'_>)) -> String {
        let mut s = String::new();
        f(&self.n[i].p, &mut |_, l| {
            s += l;
            s.push('\n');
        });
        s
    }
}

/// 参照模型:只按配置算出每台到每个网段的最小开销,与 OSPF 代码无关。
struct Model {
    /// (链路, [(节点, 开销)])
    links: Vec<Vec<(usize, u32)>>,
}

impl Model {
    fn dist(&self, up: &[bool], dead: &[bool], from: usize, n: usize) -> Vec<u32> {
        let mut d = vec![u32::MAX; n];
        d[from] = 0;
        for _ in 0..n {
            for (l, ends) in self.links.iter().enumerate().filter(|(l, _)| up[*l]) {
                let _ = l;
                for (a, c) in ends {
                    if d[*a] == u32::MAX || dead[*a] {
                        continue;
                    }
                    for (b, _) in ends.iter().filter(|(b, _)| b != a && !dead[*b]) {
                        d[*b] = d[*b].min(d[*a] + c);
                    }
                }
            }
        }
        d
    }
}

/// 随机连通图:一条链保证连通,再加若干点对点和一个广播网。
fn random_net(v2: bool, n: usize, seed: u64) -> (Sim, Model) {
    let mut r = Rng(seed);
    let mut links: Vec<Vec<(usize, u32)>> = Vec::new();
    for i in 1..n {
        let a = r.below(i as u32) as usize;
        links.push(vec![(a, 1 + r.below(5)), (i, 1 + r.below(5))]);
    }
    for _ in 0..n / 2 {
        let (a, b) = (r.below(n as u32) as usize, r.below(n as u32) as usize);
        if a != b {
            links.push(vec![(a, 1 + r.below(5)), (b, 1 + r.below(5))]);
        }
    }
    let mut lan: Vec<(usize, u32)> = vec![];
    for i in 0..n {
        if r.below(2) == 0 {
            lan.push((i, 1 + r.below(5)));
        }
    }
    if lan.len() > 2 {
        links.push(lan);
    }
    let mut s = Sim::new(v2, links.len());
    for i in 0..n {
        let mut c = base(v2, 0x0a00_0001 + i as u32);
        let mut a = AreaConfig::new(RouterId(0));
        let names: Vec<String> = (0..links.len()).map(|l| format!("l{l}")).collect();
        let mut ports = vec![];
        for (l, ends) in links.iter().enumerate() {
            if let Some((_, cost)) = ends.iter().find(|e| e.0 == i) {
                let k = if ends.len() == 2 {
                    IfaceKind::Ptp
                } else {
                    IfaceKind::Broadcast
                };
                a.ifaces.push(iface_cf(&names[l], k, *cost));
                ports.push((names[l].as_str(), l));
            }
        }
        a.stubnets.push(Stubnet {
            prefix: Sim::loopback(v2, i),
            cost: 1,
            hidden: false,
            summary: false,
        });
        c.areas.push(a);
        s.add(c, &ports, Limits::default());
    }
    (s, Model { links })
}

fn check_routes(s: &Sim, m: &Model, what: &str) {
    let n = s.n.len();
    let dead: Vec<bool> = s.n.iter().map(|n| n.dead).collect();
    for i in (0..n).filter(|i| !dead[*i]) {
        let d = m.dist(&s.up, &dead, i, n);
        for (j, &dj) in d.iter().enumerate() {
            if i == j {
                continue;
            }
            let got = s.n[i].routes.get(&Sim::loopback(s.v2, j));
            let want = (dj != u32::MAX && !dead[j]).then(|| dj + 1);
            assert_eq!(got.map(|r| r.metric1), want, "{what}: {i} → {j}");
            // 每个下一跳都必须落在最短路上
            for h in got.iter().flat_map(|r| &r.nexthops) {
                let port = s.n[i]
                    .ports
                    .iter()
                    .find(|p| p.dev.index == h.iface)
                    .unwrap();
                let ends = &m.links[port.link];
                let via = s.n.iter().enumerate().find(|(k, x)| {
                    *k != i
                        && x.ports
                            .iter()
                            .any(|p| p.dev.addrs.iter().any(|a| Some(a.ip) == h.gw))
                });
                let (k, _) = via.expect("下一跳是某个邻居的地址");
                let c = ends.iter().find(|e| e.0 == i).unwrap().1;
                let rest = m.dist(&s.up, &dead, k, n)[j];
                assert_eq!(c + rest, dj, "{what}: {i} → {j} 经 {k}");
            }
        }
    }
}

#[test]
fn random_topologies_converge() {
    for v2 in [true, false] {
        for seed in 0..12 / SLOW {
            let (mut s, mut m) = random_net(v2, 7, seed);
            s.run(60);
            check_routes(&s, &m, &format!("v2={v2} seed={seed} 初次"));
            // 断链
            let l = s.rng.below(m.links.len() as u32) as usize;
            s.up[l] = false;
            s.run(40);
            check_routes(&s, &m, &format!("v2={v2} seed={seed} 断链 {l}"));
            s.up[l] = true;
            s.run(60);
            // 改 cost
            let l = s.rng.below(m.links.len() as u32) as usize;
            for (i, c) in m.links[l].iter_mut() {
                *c += 7;
                let (name, c) = (format!("l{l}"), *c);
                s.reconfigure(*i, |x| {
                    for f in &mut x.areas[0].ifaces {
                        if f.pattern == IfacePattern::name(&name) {
                            f.cost = c;
                        }
                    }
                });
            }
            s.run(30);
            check_routes(&s, &m, &format!("v2={v2} seed={seed} 改 cost"));
        }
    }
}

#[test]
fn converges_under_loss_and_reordering() {
    for v2 in [true, false] {
        for seed in 20..24 {
            let (mut s, m) = random_net(v2, 6, seed);
            s.loss = 10;
            s.run(300);
            s.loss = 0;
            s.run(60);
            check_routes(&s, &m, &format!("v2={v2} seed={seed}"));
        }
    }
}

fn pair(v2: bool, kind: IfaceKind, f: impl Fn(&mut OspfConfig)) -> Sim {
    let mut s = Sim::new(v2, 1);
    for i in 0..2 {
        let mut c = base(v2, 0x0a00_0001 + i);
        let mut a = AreaConfig::new(RouterId(0));
        a.ifaces.push(iface_cf("eth0", kind, 10));
        a.ifaces.push(IfaceConfig {
            pattern: IfacePattern::name("lo"),
            stub: true,
            ..IfaceConfig::default()
        });
        c.areas.push(a);
        f(&mut c);
        s.add(c, &[("eth0", 0)], Limits::default());
    }
    s
}

/// 换 0 号 eth0 的地址:v3 再带上它的全局地址。
fn set_addrs(s: &mut Sim, l: &[&str]) {
    let d = &mut s.n[0].ports[0].dev;
    let global = d.addrs.iter().find(|a| !is_link_local(a.ip)).cloned();
    d.addrs = l.iter().map(|a| addr(ip(a), 64)).chain(global).collect();
    let e = IfaceEvent::Update(Arc::new(d.clone()));
    s.n[0].p.handle(s.now, Input::Iface(e));
    s.drain(0);
}

/// 0 号 eth0 上各接口的 (地址, 启用没有),按先后。
fn who(s: &Sim) -> Vec<(String, bool)> {
    let l = s.n[0].p.ifaces.values().filter(|i| i.name == "eth0");
    l.map(|i| (i.addr.ip.to_string(), i.state > IState::Loop))
        .collect()
}

/// 1 号眼里的邻居地址。
fn seen_from(s: &Sim) -> Vec<String> {
    s.n[1].p.neighs.values().map(|n| n.ip.to_string()).collect()
}

const A: &str = "fe80::1:1";
const B: &str = "fe80::1:99";

/// 走 `secs` 秒,每件事之后都看:1 号那头的邻居一刻也没离开过 Full。
fn stays_full(s: &mut Sim, secs: i64) {
    let end = BTime(s.now.0 + secs * S);
    while s.step(end) {
        assert_eq!(s.fulls(), [1, 1], "{:?}", s.now);
    }
    s.now = end;
}

/// v3 一个接口两个链路本地地址:只用先来的;它撤掉了另一个才接上;撤掉又加回的排到后面。
#[test]
fn a_second_link_local_address_waits_for_the_first() {
    let on = |a: &str| (a.to_string(), true);
    let off = |a: &str| (a.to_string(), false);
    for kind in [IfaceKind::Ptp, IfaceKind::Broadcast] {
        let mut s = pair(false, kind, |_| {});
        s.run(60);
        assert_eq!((s.fulls(), who(&s)), (vec![1, 1], vec![on(A)]));
        set_addrs(&mut s, &[A, B]);
        stays_full(&mut s, 60);
        assert_eq!(who(&s), [on(A), off(B)]);
        assert_eq!(s.n[0].socks.len(), 1);
        // 排队的撤掉:没有动静
        set_addrs(&mut s, &[A]);
        stays_full(&mut s, 30);
        set_addrs(&mut s, &[A, B]);
        // 在用的撤掉:换一个,重新连上
        set_addrs(&mut s, &[B]);
        s.run(60);
        assert_eq!((s.fulls(), who(&s)), (vec![1, 1], vec![on(B)]));
        assert_eq!(seen_from(&s), [B]);
        // 加回来的不抢
        set_addrs(&mut s, &[A, B]);
        stays_full(&mut s, 60);
        assert_eq!(who(&s), [on(B), off(A)]);
        // 整个接口断开又接上:都重新来过,只启用一个
        for up in [false, true] {
            s.n[0].ports[0].dev.flags.up = up;
            set_addrs(&mut s, &[A, B]);
        }
        s.run(60);
        assert_eq!((s.fulls(), who(&s)), (vec![1, 1], vec![on(A), off(B)]));
        // 重配置里要重来的:在用的重来时排队的接上,与 bird 相同
        s.reconfigure(0, |c| c.areas[0].ifaces[0].tx_priority = 3);
        s.run(60);
        assert_eq!(s.fulls(), [1, 1]);
        assert_eq!(who(&s).iter().filter(|x| x.1).count(), 1);
        let bad: Vec<_> = s.n[1].logs.iter().filter(|l| l.1.contains("Bad")).collect();
        assert!(bad.is_empty(), "{bad:?}");
    }
}

/// 起来之前就有两个:也只用一个,接手时的恢复期不等排队的那个。
#[test]
fn two_link_local_addresses_from_the_start() {
    let mut s = pair(false, IfaceKind::Ptp, |_| {});
    s.run(60);
    let d = &mut s.n[0].ports[0].dev;
    d.addrs.insert(1, addr(ip(B), 64));
    take_over(&mut s, 0);
    assert!(until_first(&mut s, 0, 30_000).is_some());
    stays_full(&mut s, 60);
    assert_eq!(who(&s), [(A.to_string(), true), (B.to_string(), false)]);
}

#[test]
fn long_run_has_no_leak() {
    for v2 in [true, false] {
        let (mut s, m) = random_net(v2, 5, 3);
        s.export(
            0,
            if v2 {
                "198.51.100.0/24"
            } else {
                "2001:db8:aaaa::/48"
            },
            Some(ExportRoute::default()),
        );
        s.run(120);
        s.check = false;
        let before: Vec<_> =
            s.n.iter()
                .map(|n| (n.p.db.len(), n.p.stats().spf_runs))
                .collect();
        let seqs = |s: &Sim| -> BTreeMap<_, _> {
            s.n[0].p.db.iter().map(|(_, e)| (e.key, e.hdr.sn)).collect()
        };
        let s0 = seqs(&s);
        s.run(4 * 3600);
        s.check = true;
        s.run(2);
        check_routes(&s, &m, "四小时后");
        for (n, b) in s.n.iter().zip(before) {
            assert_eq!(n.p.db.len(), b.0, "LSA 条数不变");
            assert_eq!(n.p.stats().spf_runs, b.1, "刷新不触发计算");
        }
        // 每 30 分钟刷新一次
        for (k, sn) in seqs(&s) {
            let d = sn - s0[&k];
            assert!((7..=9).contains(&d), "{k:?} 刷新了 {d} 次");
        }
    }
}

#[test]
fn external_routes_come_and_go() {
    for v2 in [true, false] {
        let mut s = pair(v2, IfaceKind::Ptp, |_| {});
        s.run(30);
        let (a, b, c) = if v2 {
            ("198.51.100.0/24", "198.51.100.0/25", "198.51.100.128/25")
        } else {
            ("2001:db8:a::/48", "2001:db8:a::/49", "2001:db8:a:8000::/49")
        };
        let r = |m1, m2, tag| {
            Some(ExportRoute {
                metric1: m1,
                metric2: m2,
                tag,
                gw: None,
            })
        };
        s.export(0, a, r(None, None, 0));
        s.export(0, b, r(Some(20), None, 7));
        s.export(0, c, r(Some(5), Some(30), 0));
        s.run(10);
        let get = |s: &Sim, n: &str| s.n[1].routes.get(&net(n)).cloned();
        let x = get(&s, a).unwrap();
        assert_eq!(
            (x.source, x.metric1, x.metric2),
            (RtsSource::OspfExt2, 10, 10000)
        );
        let x = get(&s, b).unwrap();
        assert_eq!((x.source, x.metric1, x.tag), (RtsSource::OspfExt1, 30, 7));
        let x = get(&s, c).unwrap();
        assert_eq!(
            (x.source, x.metric1, x.metric2),
            (RtsSource::OspfExt2, 10, 31)
        );
        // 完整下发里没再出现的要撤掉
        s.n[0].p.handle(s.now, Input::FeedBegin);
        s.export(0, a, r(None, None, 0));
        s.n[0].p.handle(s.now, Input::FeedEnd);
        s.run(10);
        assert!(get(&s, a).is_some() && get(&s, b).is_none() && get(&s, c).is_none());
        s.export(0, a, None);
        s.run(3700);
        for n in &s.n {
            assert!(
                n.p.db.iter().all(|(_, e)| !is_external(e.key.ty)),
                "撤掉的 LSA 要清干净"
            );
        }
    }
}

#[test]
fn authentication() {
    let algs = [
        None,
        Some(Alg::Sha1),
        Some(Alg::HmacSha256),
        Some(Alg::HmacSha512),
        Some(Alg::HmacSha1),
    ];
    for v2 in [true, false] {
        for alg in algs {
            if !v2 && alg == Some(Alg::Sha1) {
                continue;
            }
            let pw = move |k: &str| -> Arc<[Password]> { Arc::new([Password::new(3, k, alg)]) };
            let set = move |c: &mut OspfConfig, k: &str| {
                c.areas[0].ifaces[0].auth = AuthType::Cryptographic;
                c.areas[0].ifaces[0].passwords = pw(k);
            };
            let mut s = pair(v2, IfaceKind::Ptp, |c| set(c, "one"));
            s.run(30);
            assert_eq!(s.fulls(), [1, 1], "v2={v2} {alg:?}");
            s.reconfigure(0, |c| {
                set(c, "two");
                c.finish(false).unwrap();
            });
            s.run(30);
            assert_eq!(s.fulls(), [0, 0], "v2={v2} {alg:?} 口令不同");
            assert!(s.n[1].logs.iter().any(|l| l.0 == Level::Auth));
        }
    }
    let simple = |c: &mut OspfConfig| {
        c.areas[0].ifaces[0].auth = AuthType::Simple;
        c.areas[0].ifaces[0].passwords = Arc::new([Password::new(1, "abc", None)]);
    };
    let mut s = pair(true, IfaceKind::Ptp, simple);
    s.run(30);
    assert_eq!(s.fulls(), [1, 1]);
}

/// 系统校时:口令到期、生效都按新时间;往回拨又能用;v2 的序号只在头一次取时间,之后只增。
#[test]
fn clock_steps_apply_to_passwords_at_once() {
    const BASE: i64 = 1_000_000 * S;
    const HOUR: i64 = 3600 * S;
    let step = |s: &mut Sim, by: i64| s.n.iter_mut().for_each(|n| n.p.set_wall_base(BASE + by));
    for v2 in [true, false] {
        let key = |id: u8, from: i64, to: i64| {
            let mut p = Password::new(id, format!("key{id}"), Some(Alg::HmacSha256));
            (p.accept_from, p.accept_to) = (from, to);
            (p.generate_from, p.generate_to) = (from, to);
            p
        };
        let with = |l: Vec<Password>| {
            let mut s = pair(v2, IfaceKind::Ptp, |c| {
                c.areas[0].ifaces[0].auth = AuthType::Cryptographic;
                c.areas[0].ifaces[0].passwords = l.clone().into();
            });
            s.run(30);
            assert_eq!(s.fulls(), [1, 1], "v2={v2}");
            s
        };
        let csn = |s: &Sim| s.n[0].p.ifaces.values().map(|i| i.csn).max().unwrap();
        // 唯一的口令到期:断开;拨回来:又连上
        let mut s = with(vec![key(1, 0, BASE + HOUR)]);
        step(&mut s, 2 * HOUR);
        s.run(20);
        assert_eq!(s.fulls(), [0, 0], "v2={v2} 口令过期还连着");
        let none = "No suitable password found";
        assert!(s.n[0].logs.iter().any(|l| l.1.contains(none)));
        step(&mut s, 0);
        s.run(60);
        assert_eq!(s.fulls(), [1, 1], "v2={v2} 拨回来之后");
        // 一个到期、另一个同时生效:换过去,邻居不断
        let mut s = with(vec![key(1, 0, BASE + HOUR), key(2, BASE + HOUR, i64::MAX)]);
        step(&mut s, 2 * HOUR);
        stays_full(&mut s, 30);
        // 往回拨一天:序号接着增,对端照收
        let was = csn(&s);
        step(&mut s, -24 * HOUR);
        stays_full(&mut s, 30);
        let now = csn(&s);
        assert!(!v2 || (was..=was + 31).contains(&now), "{was} → {now}");
    }
}

#[test]
fn broadcast_election() {
    for v2 in [true, false] {
        let mut s = Sim::new(v2, 1);
        for i in 0..5 {
            let mut c = base(v2, 1 + i);
            let mut a = AreaConfig::new(RouterId(0));
            let mut f = iface_cf("eth0", IfaceKind::Broadcast, 10);
            f.priority = [1, 10, 5, 0, 1][i as usize];
            a.ifaces.push(f);
            c.areas.push(a);
            s.add(c, &[("eth0", 0)], Limits::default());
        }
        s.run(40);
        let st = |s: &Sim| -> Vec<_> {
            s.n.iter()
                .map(|n| n.p.iface_state_of("eth0").unwrap())
                .collect()
        };
        assert_eq!(st(&s), ["DROther", "DR", "Backup", "DROther", "DROther"]);
        assert_eq!(s.fulls(), [2, 4, 4, 2, 2]);
        // DR 没了,BDR 接手,其余里再选一个 BDR
        s.n[1].dead = true;
        s.run(40);
        assert_eq!(st(&s)[2], "DR");
        assert_eq!(st(&s)[4], "Backup");
        assert_eq!(s.n[0].p.full_neighbors(), 2);
    }
}

#[test]
fn nbma_and_ptmp() {
    for kind in [IfaceKind::Nbma, IfaceKind::Ptmp] {
        for v2 in [true, false] {
            let mut s = Sim::new(v2, 1);
            for i in 0..3usize {
                let mut c = base(v2, 1 + i as u32);
                let mut a = AreaConfig::new(RouterId(0));
                let mut f = iface_cf("eth0", kind, 10);
                f.poll = 5;
                f.neighbors = (0..3)
                    .filter(|j| *j != i)
                    .map(|j| NbmaNeighbor {
                        ip: Sim::link_ip(v2, 0, j)[0].ip,
                        eligible: true,
                    })
                    .collect();
                a.ifaces.push(f);
                a.stubnets.push(Stubnet {
                    prefix: Sim::loopback(v2, i),
                    cost: 1,
                    hidden: false,
                    summary: false,
                });
                c.areas.push(a);
                s.add(c, &[("eth0", 0)], Limits::default());
            }
            s.run(90);
            assert_eq!(s.fulls(), [2, 2, 2], "{kind:?} v2={v2}");
            let r = &s.n[0].routes[&Sim::loopback(v2, 2)];
            assert_eq!(r.metric1, 11);
        }
    }
}

/// 三个区:骨干 — 普通区、stub、NSSA。
#[test]
fn areas() {
    for v2 in [true, false] {
        // 0 –(区 0)– 1 –(区 1:stub)– 2;0 –(区 2:NSSA)– 3;0 –(区 3:普通)– 4
        let mut s = Sim::new(v2, 4);
        let areas: [&[(u32, usize)]; 5] = [
            &[(0, 0), (2, 2), (3, 3)],
            &[(0, 0), (1, 1)],
            &[(1, 1)],
            &[(2, 2)],
            &[(3, 3)],
        ];
        for (i, l) in areas.iter().enumerate() {
            let mut c = base(v2, 1 + i as u32);
            let names: Vec<(String, usize)> =
                l.iter().map(|x| (format!("l{}", x.1), x.1)).collect();
            for (id, link) in *l {
                let mut a = AreaConfig::new(RouterId(*id));
                a.kind = [
                    AreaKind::Normal,
                    AreaKind::Stub,
                    AreaKind::Nssa,
                    AreaKind::Normal,
                ][*id as usize];
                a.ifaces
                    .push(iface_cf(&format!("l{link}"), IfaceKind::Ptp, 10));
                if *id == 3 && i == 0 {
                    // 区 3 的前缀汇总后再给别的区
                    let p = if v2 { "10.0.3.0/24" } else { "2001:db8:4::/48" };
                    a.networks.push(AreaNet {
                        prefix: net(p),
                        hidden: false,
                        tag: 0,
                    });
                }
                c.areas.push(a);
            }
            c.areas[0].stubnets.push(Stubnet {
                prefix: Sim::loopback(v2, i),
                cost: 1,
                hidden: false,
                summary: false,
            });
            let ports: Vec<(&str, usize)> = names.iter().map(|x| (x.0.as_str(), x.1)).collect();
            let none = i == 2;
            // stub 区里不能引入外部路由
            if none {
                c.finish(true).unwrap();
                let c = Arc::new(c);
                let mut p = (*c).clone();
                p.asbr = false;
                s.add_ready(p, &ports);
            } else {
                s.add(c, &ports, Limits::default());
            }
        }
        s.run(60);
        let x = if v2 {
            "198.51.100.0/24"
        } else {
            "2001:db8:a::/48"
        };
        s.export(
            3,
            x,
            Some(ExportRoute {
                metric1: Some(5),
                ..Default::default()
            }),
        );
        s.run(30);
        let at = |i: usize, n: Net| s.n[i].routes.get(&n).map(|r| (r.source, r.metric1));
        let lo = |i| Sim::loopback(v2, i);
        // 骨干到 NSSA 内部是区间路由
        assert_eq!(at(1, lo(3)), Some((RtsSource::OspfIa, 21)));
        assert_eq!(at(4, lo(3)), Some((RtsSource::OspfIa, 21)));
        // 7 类转成 5 类
        assert_eq!(at(0, net(x)).unwrap().0, RtsSource::OspfExt1);
        assert_eq!(at(1, net(x)).unwrap().0, RtsSource::OspfExt1);
        assert_eq!(at(4, net(x)).unwrap().0, RtsSource::OspfExt1);
        // stub 区只有默认路由,既没有外部也没有(未开 summary 时)区间路由
        let d = net(if v2 { "0.0.0.0/0" } else { "::/0" });
        assert_eq!(at(2, d), Some((RtsSource::OspfIa, 1010)));
        assert_eq!(at(2, net(x)), None);
        assert_eq!(at(2, lo(3)), None);
        // 汇总
        let sum = net(if v2 { "10.0.3.0/24" } else { "2001:db8:4::/48" });
        assert_eq!(at(1, sum).unwrap().0, RtsSource::OspfIa);
        let sh = s.lines(0, |p, w| p.show(w));
        assert!(
            sh.contains("Area networks:") && sh.contains("Active"),
            "{sh}"
        );
        s.export(3, x, None);
        s.run(30);
        assert!(!s.n[4].routes.contains_key(&net(x)));
    }
}

impl Sim {
    /// 已经 finish 过的配置。
    fn add_ready(&mut self, c: OspfConfig, ports: &[(&str, usize)]) {
        let id = c.router_id;
        let mut x = base(self.v2, id.0);
        x.areas = vec![AreaConfig::new(RouterId(0))];
        self.add(x, ports, Limits::default());
        let h = self.n.len() - 1;
        let now = self.now;
        let n = &mut self.n[h];
        n.p = Ospf::new(Arc::new(c), Limits::default(), h as u64 + 1, now);
        for p in &n.ports {
            let ev = IfaceEvent::Update(Arc::new(p.dev.clone()));
            n.p.handle(now, Input::Iface(ev));
        }
    }
}

#[test]
fn restart_recovers_own_lsas() {
    for v2 in [true, false] {
        let mut s = pair(v2, IfaceKind::Ptp, |_| {});
        s.run(30);
        s.export(
            0,
            if v2 {
                "198.51.100.0/24"
            } else {
                "2001:db8:a::/48"
            },
            Some(ExportRoute::default()),
        );
        // 让序号涨上去
        s.run(3700);
        let old = s.n[1].p.db.iter().map(|(_, e)| e.hdr.sn).max().unwrap();
        // 突然重启:没有打招呼,邻居手里还有旧的 LSA
        let c = s.n[0].p.config().clone();
        s.n[0].p = Ospf::new(c, Limits::default(), 99, s.now);
        s.n[0].socks.clear();
        let ev = IfaceEvent::Update(Arc::new(s.n[0].ports[0].dev.clone()));
        s.n[0].p.handle(s.now, Input::Iface(ev));
        s.run(60);
        assert_eq!(s.fulls(), [1, 1]);
        let rid = 0x0a00_0001;
        let own = |i: usize| -> BTreeMap<Key, i32> {
            let l = s.n[i].p.db.iter();
            l.filter(|(_, e)| e.key.rt == rid && e.body.is_some() && lsa_scope(e.key.ty) != S_LINK)
                .map(|(_, e)| (e.key, e.hdr.sn))
                .collect()
        };
        assert_eq!(own(0), own(1));
        assert!(own(0).values().any(|x| *x > old), "序号要接着旧的往上走");
        assert!(
            own(0).keys().all(|k| !is_external(k.ty)),
            "重启前引入的要撤掉"
        );
    }
}

/// 接手:停的一台先跟邻居打过招呼,新的当场起来,手里什么都没有。
fn take_over(s: &mut Sim, i: usize) {
    s.n[i].p.shutdown(s.now);
    s.drain(i);
    let c = s.n[i].p.config().clone();
    let n = &mut s.n[i];
    n.p = Ospf::new(c, Limits::default(), 99, s.now);
    n.p.set_wall_base(1_000_100 * S);
    n.socks.clear();
    n.routes.clear();
    n.spf = None;
    for p in &n.ports {
        let ev = IfaceEvent::Update(Arc::new(p.dev.clone()));
        n.p.handle(s.now, Input::Iface(ev));
    }
}

/// 一直走到头一次算完,返回用了几毫秒;`most` 毫秒还没完就返回 `None`。
fn until_first(s: &mut Sim, i: usize, most: i64) -> Option<i64> {
    let t0 = s.now;
    while s.now.0 - t0.0 <= most * 1000 {
        for k in 0..s.n.len() {
            s.drain(k);
        }
        if s.n[i].p.first_done(s.now, &|_| false) {
            return Some((s.now.0 - t0.0) / 1000);
        }
        s.run_ms(50);
    }
    None
}

/// 说算完了,路由就必须已经和最后的一模一样:不能先走一条,之后再改。
#[test]
fn first_routes_are_the_final_ones() {
    let (mut after_full, mut twins) = (0, 0);
    for v2 in [true, false] {
        for seed in 0..40 / SLOW {
            let (mut s, m) = random_net(v2, 5, seed);
            s.run(60);
            let i = seed as usize % 5;
            let ends = |l: &Vec<(usize, u32)>| {
                (l.len() == 2).then(|| (l[0].0.min(l[1].0), l[0].0.max(l[1].0)))
            };
            let mut pairs: Vec<_> = (m.links.iter().filter_map(ends))
                .filter(|p| p.0 == i || p.1 == i)
                .collect();
            pairs.sort();
            twins += i32::from(pairs.windows(2).any(|w| w[0] == w[1]));
            take_over(&mut s, i);
            let (t0, mut full) = (s.now, None);
            let done = loop {
                for k in 0..5 {
                    s.drain(k);
                }
                let l = m.links.iter().filter(|l| l.iter().any(|e| e.0 == i));
                let want: usize = l.filter(|l| l.len() == 2).count();
                if full.is_none() && s.n[i].p.full_neighbors() >= want {
                    full = Some(s.now);
                }
                if s.n[i].p.first_done(s.now, &|_| false) {
                    break s.now;
                }
                assert!(s.now.0 - t0.0 < 40 * S, "v2={v2} seed={seed}:一直没算完");
                s.run_ms(50);
            };
            after_full += i32::from(full.is_some_and(|f| done.0 - f.0 > S));
            let first = s.n[i].routes.clone();
            // 那一刻别的几台还没收敛,全网对不对要等静下来再看
            s.run(60);
            check_routes(&s, &m, &format!("v2={v2} seed={seed}"));
            for (net, r) in &s.n[i].routes {
                assert_eq!(
                    first.get(net),
                    Some(r),
                    "v2={v2} seed={seed}:算完之后又改了 {net}"
                );
            }
            assert_eq!(
                first.len(),
                s.n[i].routes.len(),
                "v2={v2} seed={seed}:算完时多出来的"
            );
        }
    }
    assert!(
        after_full > 0,
        "没有一遍是到了 Full 之后还要等的,没测到东西"
    );
    println!("到 Full 之后还等了的 {after_full} 遍,有平行链路的 {twins} 遍");
    assert!(cfg!(debug_assertions) || twins > 0, "没有一遍有平行链路");
}

/// 后一个邻居晚 5 秒才有 hello:先到的那个连好了也不算完。
#[test]
fn a_neighbor_that_shows_up_late_is_waited_for() {
    for v2 in [true, false] {
        let mut s = star(v2, 2);
        s.run(60);
        let want = s.n[0].routes.clone();
        assert!(!want.is_empty());
        take_over(&mut s, 0);
        s.up[1] = false;
        assert_eq!(until_first(&mut s, 0, 5000), None);
        s.up[1] = true;
        assert!(until_first(&mut s, 0, 30_000).is_some());
        assert!(s.n[0].routes == want);
    }
}

/// 两台之间有主备两条链路,主用的那条晚 3 秒才通:两头的 LSA 先只有备用的,这时不算完。
#[test]
fn parallel_links_are_each_waited_for() {
    // 第三种:对方的 LSA 里写接口号,只能数条数
    for (v2, numbered) in [(true, true), (false, true), (true, false)] {
        for gap in [1000, 3000, 5000] {
            let mut s = Sim::new(v2, 2);
            for h in 0..2 {
                let mut c = base(v2, h + 1);
                let mut a = AreaConfig::new(RouterId(0));
                for (n, cost) in [("l0", 100), ("l1", 10)] {
                    let mut f = iface_cf(n, IfaceKind::Ptp, cost);
                    f.ptp_address = v2.then_some(numbered);
                    a.ifaces.push(f);
                }
                a.stubnets.push(Stubnet {
                    prefix: Sim::loopback(v2, h as usize),
                    cost: 1,
                    hidden: false,
                    summary: false,
                });
                c.areas.push(a);
                s.add(c, &[("l0", 0), ("l1", 1)], Limits::default());
            }
            s.run(60);
            let far = Sim::loopback(v2, 1);
            assert_eq!(s.n[0].routes[&far].metric1, 11);
            take_over(&mut s, 0);
            s.up[1] = false;
            assert_eq!(until_first(&mut s, 0, gap), None);
            s.up[1] = true;
            // 对照:主用的还没进 LSA 时,经备用的已经算得出来了
            let mut early = false;
            let done = loop {
                for k in 0..2 {
                    s.drain(k);
                }
                if s.n[0].p.first_done(s.now, &|_| false) {
                    break s.n[0].routes[&far].metric1;
                }
                early |= s.n[0].routes.get(&far).is_some_and(|r| r.metric1 == 101);
                s.run_ms(50);
            };
            assert_eq!(done, 11, "v2={v2} 有编号={numbered} 晚 {gap}:先走了备用的");
            println!("v2={v2} 有编号={numbered} 晚 {gap} 毫秒:先算出过备用的 {early}");
            s.run(30);
            assert_eq!(s.n[0].routes[&far].metric1, 11);
        }
    }
}

/// 算完之后邻居又断了(停机前的 BFD 会话这时才超时):重新算没好,等它连回来、再算完才好。
#[test]
fn losing_a_neighbor_starts_the_wait_again() {
    for v2 in [true, false] {
        // 只有对方开 BFD:没开的收到 BfdDown 什么都不做;我们这头不开,免得等会话
        let mut s = pair(v2, IfaceKind::Ptp, |c| {
            c.areas[0].ifaces[0].bfd = c.router_id.0 == 0x0a00_0002;
        });
        s.run(30);
        take_over(&mut s, 0);
        assert!(until_first(&mut s, 0, 30_000).is_some());
        let want = s.n[0].routes.clone();
        // 对方那头断开:它把我们删掉,再从 hello 重来
        let (now, id) = (s.now, *s.n[1].p.neighs.keys().next().unwrap());
        s.n[1].p.handle(now, Input::BfdDown(id));
        assert!(s.n[1].p.neighs.is_empty(), "v2={v2}:对方没有断开");
        // 与真程序一样,每处理完一件事就看一次:断开又连好只要几毫秒,隔一阵才看会错过
        let mut lost = None;
        while lost.is_none() && s.step(BTime(now.0 + 5 * S)) {
            let up = s.n[0].p.first_up(s.now, &|_| false);
            if s.n[0].p.full_neighbors() == 0 {
                assert!(!up, "v2={v2}:邻居不在 Full,接口却算好");
            }
            if !up {
                assert!(
                    !s.n[0].p.first_done(s.now, &|_| false),
                    "v2={v2}:邻居重来了还算好"
                );
                lost = Some((s.now.0 - now.0) / 1000);
            }
        }
        let lost = lost.unwrap_or_else(|| panic!("v2={v2}:一直没看出邻居断过"));
        let back = until_first(&mut s, 0, 30_000).unwrap();
        println!("v2={v2} 断开后 {lost} 毫秒看出来,再过 {back} 毫秒算完");
        assert!(s.n[0].routes == want);
        s.run(30);
        assert!(s.n[0].routes == want, "v2={v2}:算完之后又变了");
    }
}

/// 开了 BFD:会话没到 Up 之前,别的都好了也不算;到了就算。又断过的要重新看。
#[test]
fn bfd_has_to_come_up_again() {
    for v2 in [true, false] {
        let mut s = pair(v2, IfaceKind::Ptp, |c| {
            let f = &mut c.areas[0].ifaces[0];
            (f.bfd, f.dead) = (true, 30);
        });
        s.run(60);
        take_over(&mut s, 0);
        assert_eq!(until_first(&mut s, 0, 20_000), None, "v2={v2}");
        assert_eq!(s.fulls(), [1, 1]);
        let id = *s.n[0].p.neighs.keys().next().unwrap();
        let now = s.now;
        s.n[0].p.handle(now, Input::BfdUp(id));
        assert!(s.n[0].p.first_done(now, &|_| false), "v2={v2}");
        // 对方把我们删掉、说不认识我们:标记跟着清掉
        let peer = *s.n[1].p.neighs.keys().next().unwrap();
        s.n[1].p.handle(now, Input::BfdDown(peer));
        s.run(3);
        assert!(!s.n[0].p.first_done(s.now, &|_| false));
        assert!(s.n[0].p.neighs.values().all(|n| !n.bfd_up), "v2={v2}");
    }
}

/// 对方没开 BFD,会话一直到不了 Up:满一个失联时间就不等它;没有协议接管的一开始就不等。
#[test]
fn a_neighbor_without_bfd_is_not_waited_for_beyond_the_dead_time() {
    for v2 in [true, false] {
        let mut s = pair(v2, IfaceKind::Ptp, |c| {
            let f = &mut c.areas[0].ifaces[0];
            (f.bfd, f.dead) = (true, 20);
        });
        s.run(60);
        take_over(&mut s, 0);
        let t = until_first(&mut s, 0, 40_000).unwrap();
        assert!((20_000..=22_000).contains(&t), "v2={v2}:{t}");
        take_over(&mut s, 0);
        let mut t = 0;
        while !s.n[0].p.first_done(s.now, &|_| true) {
            s.run_ms(100);
            t += 100;
            assert!(t < 20_000, "v2={v2}:没有协议接管也在等");
        }
    }
}

/// 库很大时看一次要多久;恢复期里每 0.1 秒看一次。
#[test]
fn looking_at_a_large_database_is_cheap() {
    for v2 in [true, false] {
        let s = loaded(v2, 10_000, 100);
        let n = s.n.iter().max_by_key(|n| n.p.db.len()).unwrap();
        let t = std::time::Instant::now();
        for _ in 0..100 {
            std::hint::black_box(n.p.first_waits(s.now, &|_| false));
        }
        println!(
            "v2={v2} {} 条 LSA:看一次 {} 微秒",
            n.p.db.len(),
            t.elapsed().as_micros() / 100
        );
        assert!(n.p.db.len() >= 10_000);
    }
}

/// 没有邻居:能建邻居的口等满一个失联时间(8 秒)就算完;只有 stub 口的不用等。
#[test]
fn interfaces_without_neighbors_do_not_hold_it_back() {
    for v2 in [true, false] {
        for kind in [IfaceKind::Ptp, IfaceKind::Broadcast] {
            let mut s = pair(v2, kind, |_| {});
            s.up[0] = false;
            let t = until_first(&mut s, 0, 20_000).unwrap();
            assert!((8000..=11_000).contains(&t), "{t}");
        }
        let mut s = pair(v2, IfaceKind::Ptp, |c| c.areas[0].ifaces[0].stub = true);
        s.up[0] = false;
        let t = until_first(&mut s, 0, 20_000).unwrap();
        assert!(t <= 2000, "{t}");
    }
}

/// 听得到邻居、连不上:一直不算完,上限由调用方管。
#[test]
fn a_neighbor_that_never_gets_full_is_never_done() {
    for v2 in [true, false] {
        let mut s = pair(v2, IfaceKind::Ptp, |_| {});
        s.run(30);
        take_over(&mut s, 0);
        s.deaf = Some(1);
        assert_eq!(until_first(&mut s, 0, 60_000), None);
        s.deaf = None;
        assert!(until_first(&mut s, 0, 60_000).is_some());
    }
}

#[test]
fn sequence_number_wraps() {
    let mut s = pair(true, IfaceKind::Ptp, |_| {});
    s.run(30);
    let rid = 0x0a00_0001;
    let find = |s: &Sim, i: usize| {
        let d = &s.n[i].p.db;
        let l = d.iter().find(|(_, e)| e.key.ty == T_RT && e.key.rt == rid);
        l.map(|(i, e)| (i, e.hdr)).unwrap()
    };
    for i in 0..2 {
        let (l, _) = find(&s, i);
        let e = s.n[i].p.db.get_mut(l);
        e.hdr.sn = MAXSEQ;
        e.hdr.checksum = checksum(&e.hdr, e.body.as_ref().unwrap());
    }
    s.reconfigure(0, |c| c.areas[0].ifaces[0].cost = 33);
    s.run(30);
    for i in 0..2 {
        let (_, h) = find(&s, i);
        assert!(h.sn < ZEROSEQ + 10 && h.age < MAXAGE, "从头编号:{h:?}");
    }
    assert_eq!(s.fulls(), [1, 1]);
    assert_eq!(s.n[0].routes[&Sim::loopback(true, 1)].metric1, 33);
}

/// 计算线程被饿 60 秒:邻居不能掉,结果迟到但正确。
#[test]
fn slow_spf_does_not_delay_hello() {
    let (mut s, m) = random_net(true, 5, 2);
    s.run(60);
    for n in &mut s.n {
        n.spf_delay = 60 * S;
    }
    let f = s.fulls();
    let l = m.links.len() - 1;
    s.reconfigure(0, |c| c.areas[0].stubnets[0].cost = 2);
    for _ in 0..5 {
        s.run(10);
        assert_eq!(s.fulls(), f);
        assert!(s.n.iter().all(|n| n.p.stats().hello_late.max_us == 0));
    }
    s.reconfigure(0, |c| c.areas[0].stubnets[0].cost = 1);
    s.run(200);
    let _ = l;
    check_routes(&s, &m, "迟到的计算");
}

/// 标记过了,本机刚改的开销就必须已经反映在路由里;别处一直在变也不能永远不过。
#[test]
fn calc_marks() {
    for v2 in [true, false] {
        for seed in 0..12 / SLOW {
            let (mut s, mut m) = random_net(v2, 5, seed);
            s.run(60);
            let k = s.n[0].p.calc_mark();
            assert!(s.n[0].p.calc_passed(k), "没有变化时当场就过");
            for n in &mut s.n {
                n.spf_delay = [0, 300_000, 2 * S][seed as usize % 3];
            }
            let noisy = seed % 2 == 0;
            let me = m.links[0][0].0;
            let mut slowest = 0;
            for k in 0..6u32 {
                // 连改几次,后面的会被本机 LSA 的最短间隔压住
                for c in m.links[0].iter_mut().filter(|c| c.0 == me) {
                    c.1 = 1 + (c.1 + 3 * k) % 17;
                    let c = c.1;
                    s.reconfigure(me, |x| {
                        for f in &mut x.areas[0].ifaces {
                            if f.pattern == IfacePattern::name("l0") {
                                f.cost = c;
                            }
                        }
                    });
                }
                let mark = s.n[me].p.calc_mark();
                assert!(!s.n[me].p.calc_passed(mark));
                let mut t = 0;
                while !s.n[me].p.calc_passed(mark) {
                    let e = if v2 {
                        "198.51.100.0/24"
                    } else {
                        "2001:db8:a::/48"
                    };
                    if noisy && t % 5 == 0 {
                        // 邻居不停地增减外部路由,每次都引发计算
                        let r = (t % 10 == 0).then(ExportRoute::default);
                        s.export((me + 1) % 5, e, r);
                    }
                    for i in 0..5 {
                        s.drain(i);
                    }
                    s.run_ms(100);
                    t += 1;
                    assert!(t < 150, "v2={v2} seed={seed}:标记一直不过");
                }
                slowest = slowest.max(t);
                // 只有本机改了开销,别人的 LSA 没动,本机的路由应当已经对了
                let up = s.up.clone();
                let d = m.dist(&up, &[false; 5], me, 5);
                for j in (0..5).filter(|j| *j != me) {
                    let got = s.n[me].routes.get(&Sim::loopback(v2, j)).map(|r| r.metric1);
                    assert_eq!(got, Some(d[j] + 1), "v2={v2} seed={seed} 第 {k} 次:到 {j}");
                }
            }
            assert!(slowest >= 10, "没有等到过最短间隔,这个测试没测到东西");
        }
    }
}

/// 正在算时又有变化:旧快照那轮算完不算过,要等下一轮;换配置作废的那轮也不算。
#[test]
fn calc_mark_waits_for_the_next_round() {
    let mut s = pair(true, IfaceKind::Ptp, |_| {});
    s.run(30);
    s.n[0].spf_delay = 10 * S;
    s.export(1, "198.51.100.0/24", Some(ExportRoute::default()));
    s.run(3);
    let first = s.n[0].p.calc_mark();
    assert!(!s.n[0].p.calc_passed(first));
    s.export(1, "203.0.113.0/24", Some(ExportRoute::default()));
    s.run(2);
    let second = s.n[0].p.calc_mark();
    let has = |s: &Sim, n: &str| s.n[0].routes.contains_key(&net(n));
    while !s.n[0].p.calc_passed(first) {
        s.run(1);
    }
    assert!(has(&s, "198.51.100.0/24") && !has(&s, "203.0.113.0/24"));
    assert!(!s.n[0].p.calc_passed(second));
    while !s.n[0].p.calc_passed(second) {
        s.run(1);
    }
    assert!(has(&s, "203.0.113.0/24"));
    // 算到一半换配置:结果作废,标记跟到重算的那轮
    s.export(1, "192.0.2.128/25", Some(ExportRoute::default()));
    s.run(3);
    let third = s.n[0].p.calc_mark();
    s.reconfigure(0, |c| c.merge_external = true);
    let runs = s.n[0].p.stats().spf_runs;
    while !s.n[0].p.calc_passed(third) {
        s.run(1);
    }
    assert!(s.n[0].p.stats().spf_runs >= runs + 2);
    assert!(has(&s, "192.0.2.128/25"));
}

#[test]
fn shutdown_tells_neighbours() {
    let mut s = pair(true, IfaceKind::Ptp, |_| {});
    s.run(30);
    s.n[0].p.shutdown(s.now);
    let mut sent = false;
    while let Some(o) = s.n[0].p.pop_output(s.now) {
        if let Output::Send { iface, dst, data } = o {
            let src = s.n[0].socks[&iface].local;
            sent = true;
            let r = Rx {
                iface: IfaceId(1),
                src,
                dst,
                ttl: Some(1),
                data: &data,
            };
            s.n[1].p.rx(s.now, r);
        }
    }
    s.n[0].dead = true;
    assert!(sent);
    assert_eq!(s.n[1].p.full_neighbors(), 0);
    s.run(8);
    assert!(s.n[1].routes.is_empty() || !s.n[1].routes.contains_key(&Sim::loopback(true, 0)));
}

#[test]
fn bfd_down_drops_neighbour() {
    let mut s = pair(true, IfaceKind::Ptp, |c| c.areas[0].ifaces[0].bfd = true);
    s.run(30);
    let id = *s.n[0].p.neighs.keys().next().unwrap();
    s.n[0].p.handle(s.now, Input::BfdDown(id));
    assert!(s.n[0].p.neighs.is_empty());
    assert!(matches!(s.n[0].p.pop_output(s.now), Some(Output::BfdDel(x)) if x == id));
    s.run(30);
    assert_eq!(s.fulls(), [1, 1]);
}

/// 内核不替原始套接字拦 TTL。
#[test]
fn ttl_security() {
    for v2 in [true, false] {
        let mut s = pair(v2, IfaceKind::Ptp, |c| {
            if c.router_id.0 == 0x0a00_0001 {
                c.areas[0].ifaces[0].ttl_security = TtlSecurity::On;
            }
        });
        s.run(30);
        assert_eq!(s.n[0].p.neighs.len(), 0, "对方 TTL 是 1,全部丢弃");
        assert!(s.n[0].logs.iter().any(|l| l.1.contains("wrong TTL (1)")));
        let mut s = pair(v2, IfaceKind::Ptp, |c| {
            c.areas[0].ifaces[0].ttl_security = TtlSecurity::On;
        });
        s.run(30);
        assert_eq!(s.fulls(), [1, 1]);
        // 建立之后来的 254、1、取不到 TTL 的都不算数:连失联计时也不能续
        let k = s.n[1].p.config().router_id;
        let left = s.n[0].p.neighbors(None, s.now)[0].dead_left;
        s.up[0] = false;
        s.q.clear();
        s.now.0 += 1000;
        let mut hello = vec![];
        let peer = *s.n[1].socks.keys().next().unwrap();
        s.n[1]
            .p
            .send_hello(peer, crate::packet::Hello::Normal, None, s.now);
        while let Some(o) = s.n[1].p.pop_output(s.now) {
            if let Output::Send { dst, data, .. } = o {
                hello.push((dst, data));
            }
        }
        let src = Sim::link_ip(v2, 0, 1)[0].ip;
        let iface = *s.n[0].socks.keys().next().unwrap();
        for ttl in [Some(254), Some(1), None] {
            for (dst, data) in &hello {
                s.n[0].p.rx(
                    s.now,
                    Rx {
                        iface,
                        src,
                        dst: *dst,
                        ttl,
                        data,
                    },
                );
            }
            assert_eq!(s.n[0].p.neighbors(None, s.now)[0].dead_left, left - 1000);
        }
        let (dst, data) = &hello[0];
        s.n[0].p.rx(
            s.now,
            Rx {
                iface,
                src,
                dst: *dst,
                ttl: Some(255),
                data,
            },
        );
        let n = &s.n[0].p.neighbors(None, s.now)[0];
        assert_eq!((n.router_id, n.dead_left), (k, 8 * S));
    }
}

#[test]
fn fast_spf_reacts_sooner() {
    let time = |fast| {
        let mut s = pair(true, IfaceKind::Ptp, |c| {
            c.fast_spf = fast;
            c.tick = 5;
        });
        s.run(60);
        s.reconfigure(0, |c| c.tick = 5);
        s.run(11);
        s.n[1].updates = 0;
        s.export(0, "198.51.100.0/24", Some(ExportRoute::default()));
        let t = s.now;
        while s.n[1].updates == 0 {
            s.up[0] = true;
            let e = s.now.0 + 10_000;
            s.run(0);
            s.now = BTime(e);
        }
        s.now.0 - t.0
    };
    // 一直抖动时调度次数要被加倍的间隔压住:20 秒里每 50 毫秒变一次
    let mut s = pair(true, IfaceKind::Ptp, |c| {
        c.fast_spf = Some(FastSpf::default())
    });
    s.run(30);
    let before = s.n[1].p.stats().spf_runs;
    for i in 0..400 {
        s.reconfigure(0, |c| {
            c.areas[0].stubnets = vec![Stubnet {
                prefix: net("203.0.113.0/24"),
                cost: 1 + i,
                hidden: false,
                summary: false,
            }]
        });
        let e = s.now.0 + 50_000;
        s.run(0);
        s.now = BTime(e);
    }
    let n = s.n[1].p.stats().spf_runs - before;
    assert!(n <= 40, "抖动时算了 {n} 次");
    let (slow, fast) = (time(None), time(Some(FastSpf::default())));
    assert!(fast <= 60_000, "{fast}");
    assert!(slow > fast * 10, "{slow} {fast}");
}

/// 外部 LSA 太多:多出的确认后丢弃,邻居照常 Full,拓扑 LSA 不受影响。
#[test]
fn full_database_keeps_adjacency() {
    let mut s = Sim::new(true, 1);
    let small = Limits {
        lsas: 50,
        ..Limits::default()
    };
    for (i, l) in [Limits::default(), small].into_iter().enumerate() {
        let mut c = base(true, 1 + i as u32);
        let mut a = AreaConfig::new(RouterId(0));
        a.ifaces.push(iface_cf("eth0", IfaceKind::Ptp, 10));
        c.areas.push(a);
        s.add(c, &[("eth0", 0)], l);
    }
    for i in 0..200 {
        s.export(
            0,
            &format!("198.51.{}.{}/30", i / 64, i % 64 * 4),
            Some(ExportRoute::default()),
        );
    }
    s.run(60);
    assert_eq!(s.fulls(), [1, 1]);
    assert_eq!(s.n[1].p.db.external, 40);
    assert!(s.n[1].p.stats().lsa_refused > 0);
    assert!(
        s.n[1].routes.contains_key(&net("10.0.0.0/24")),
        "拓扑 LSA 照收"
    );
    let n: u32 = s.n[0].p.db.iter().map(|(_, e)| e.ret_count).sum();
    assert_eq!(n, 0, "没有一直重传的");
    // 空出位置后,最迟下次刷新时补上
    for i in 0..170 {
        s.export(0, &format!("198.51.{}.{}/30", i / 64, i % 64 * 4), None);
    }
    s.run(4000);
    assert_eq!(s.n[1].p.db.external, 30);
}

/// 任意报文都不能 panic,也不能破坏内部计数。
/// 坏报文的日志限速:先是若干条原文,开始丢弃时记一行光秃秃的 `...`,之后不记。
#[test]
fn bad_packet_log_is_limited_like_bird() {
    let mut s = pair(true, IfaceKind::Ptp, |_| {});
    s.run(20);
    s.n[0].logs.clear();
    let local = |s: &Sim, i: usize| s.n[i].socks.values().next().unwrap().local;
    let (me, peer) = (local(&s, 0), local(&s, 1));
    let iface = *s.n[0].socks.keys().next().unwrap();
    for _ in 0..20 {
        let r = Rx {
            iface,
            src: peer,
            dst: me,
            ttl: Some(1),
            data: &[9, 9, 9],
        };
        s.n[0].p.rx(s.now, r);
    }
    s.drain(0);
    let l: Vec<&str> = s.n[0].logs.iter().map(|x| x.1.as_str()).collect();
    assert_eq!(l.len(), 6, "{l:?}");
    assert!(l[..5].iter().all(|m| m.starts_with("ospf1: ")), "{l:?}");
    assert_eq!(l[5], "...");
}

#[test]
fn random_packets() {
    for v2 in [true, false] {
        for kind in [IfaceKind::Ptp, IfaceKind::Broadcast] {
            let mut s = pair(v2, kind, |_| {});
            s.run(20);
            // 收集正常报文当种子
            let mut seeds: Vec<Vec<u8>> = vec![];
            s.reconfigure(1, |c| c.areas[0].ifaces[0].cost = 5);
            for _ in 0..40 {
                s.run(1);
                seeds.extend(s.q.iter().map(|p| p.data.clone()));
                if s.now.0 % (7 * S) == 0 {
                    s.reconfigure(1, |c| c.areas[0].ifaces[0].cost += 1);
                }
            }
            let (l, _) = s.n[1].p.db.iter().next().unwrap();
            let ne = *s.n[1].p.neighs.keys().next().unwrap();
            for _ in 0..3 {
                s.n[1].p.retransmit(ne, s.now);
                s.n[1].p.send_lsreq(ne, s.now);
                s.n[1].p.flood_lsa(l, None, s.now);
                s.n[1].p.flood_event(s.now);
                s.n[1].p.send_dbdes(ne, s.now);
            }
            while let Some(o) = s.n[1].p.pop_output(s.now) {
                if let Output::Send { data, .. } = o {
                    seeds.push(data);
                }
            }
            assert!(seeds.len() > 5);
            let iface = *s.n[0].socks.keys().next().unwrap();
            let me = Sim::link_ip(v2, 0, 0)[0].ip;
            let src = Sim::link_ip(v2, 0, 1)[0].ip;
            let all = s.n[0].p.ifaces[&iface].all_routers.unwrap();
            let mut r = Rng(9);
            for k in 0..60_000 / SLOW {
                let mut d = seeds[r.below(seeds.len() as u32) as usize].clone();
                for _ in 0..r.below(6) {
                    let i = r.below(d.len() as u32) as usize;
                    d[i] = match r.below(3) {
                        0 => 0,
                        1 => d[i] ^ (1 << r.below(8)),
                        _ => r.next_u32() as u8,
                    };
                }
                match r.below(6) {
                    0 => d.truncate(r.below(d.len() as u32) as usize),
                    1 => d[1] = 1 + r.below(5) as u8,
                    2 => d.extend((0..r.below(200)).map(|_| r.next_u32() as u8)),
                    _ => {}
                }
                fix(v2, &mut d);
                let dst = if k % 2 == 0 { me } else { all };
                let x = Rx {
                    iface,
                    src,
                    dst,
                    ttl: Some(1),
                    data: &d,
                };
                s.n[0].p.rx(s.now, x);
                s.now.0 += r.below(200_000) as i64;
                s.q.clear();
                s.drain(0);
            }
        }
    }
}

/// 把长度、LSA 校验和、报文检验和改对,让变异后的报文走得更深。
fn fix(v2: bool, d: &mut Vec<u8>) {
    while !d.len().is_multiple_of(4) {
        d.pop();
    }
    let h = if v2 { 24 } else { 16 };
    if d.len() < h {
        return;
    }
    let l = d.len() as u16;
    d[2..4].copy_from_slice(&l.to_be_bytes());
    if d[1] == 4 {
        let mut o = h + 4;
        while o + HDR <= d.len() {
            let mut x = LsaHdr::parse(&d[o..]).unwrap();
            let n = (x.length as usize).clamp(HDR, d.len() - o) & !3;
            x.length = n as u16;
            x.checksum = checksum(&x, &d[o + HDR..o + n]);
            d[o..o + HDR].copy_from_slice(&x.bytes());
            o += n;
        }
    }
    if v2 {
        d[12] = 0;
        d[13] = 0;
        let mut s: u32 = 0;
        for (i, c) in d.chunks(2).enumerate() {
            if !(8..12).contains(&i) {
                s += (c[0] as u32) << 8 | c[1] as u32;
            }
        }
        while s >> 16 != 0 {
            s = (s & 0xffff) + (s >> 16);
        }
        d[12..14].copy_from_slice(&(!(s as u16)).to_be_bytes());
    }
}

/// 缺省的上限。写死在这里:拿掉上限的程序也要能跑这几个测试,并且判不过。
const PENDING_MAX: usize = 32 << 20;

/// 等着答的条数。
fn owed(s: &Sim, i: usize) -> usize {
    let p = &s.n[i].p;
    let n = p.turns.iter().map(|t| t.1.len()).sum();
    assert_eq!(p.owed.len(), n, "去重的集合与队列不符");
    n
}
/// 上限改成 `n` 条。
fn limit(s: &mut Sim, n: usize) {
    s.n[0].p.limits.reply_total = n * REPLY_COST;
}

/// 直接数待发列表里的报文,不用程序自己的计数。返回 (缓冲容量之和, LSUPD 个数)。
fn pending(s: &Sim, i: usize) -> (usize, usize) {
    let l = s.n[i].p.out.iter().filter_map(|o| match o {
        Output::Send { data, .. } => Some(data),
        _ => None,
    });
    let l: Vec<_> = l.collect();
    (
        l.iter().map(|d| d.capacity()).sum(),
        l.iter().filter(|d| d[1] == 4).count(),
    )
}

/// 冒充 `from` 号节点发给 0 号的报文,走它俩之间的链路。`body` 不含报头。
fn forged(s: &Sim, from: usize, ty: u8, body: &[u8]) -> (IfaceId, Pkt) {
    let mut d = vec![0; if s.v2 { 24 } else { 16 }];
    d[0] = if s.v2 { 2 } else { 3 };
    d[1] = ty;
    d[4..8].copy_from_slice(&s.n[from].p.config().router_id.0.to_be_bytes());
    d.extend_from_slice(body);
    fix(s.v2, &mut d);
    let link = s.n[from].ports[0].link;
    let ix = s.n[0]
        .ports
        .iter()
        .find(|p| p.link == link)
        .unwrap()
        .dev
        .index;
    let to = s.n[0].socks.values().find(|k| k.ifindex == ix).unwrap();
    let k = Pkt {
        at: std::cmp::Reverse((s.now, 0)),
        link,
        from,
        src: s.n[from].socks.values().next().unwrap().local,
        dst: to.local,
        ttl: 1,
        data: d,
    };
    (to.iface, k)
}

/// 冒充 1 号节点,直接交给 0 号,不取待发的。
fn forge(s: &mut Sim, ty: u8, body: &[u8]) {
    let (iface, k) = forged(s, 1, ty, body);
    let r = Rx {
        iface,
        src: k.src,
        dst: k.dst,
        ttl: Some(k.ttl),
        data: &k.data,
    };
    s.n[0].p.rx(s.now, r);
}

const SN: i32 = i32::MIN + 100;

/// 别人名下的一条 Router-LSA,正文约 `len` 字节;路由器号用 `rt` 区分。
fn foreign(v2: bool, rt: u32, sn: i32, len: usize) -> Vec<u8> {
    let step = if v2 { 12 } else { 16 };
    let n = (len - 4) / step;
    let mut body = if v2 { n as u32 } else { 0x13 }.to_be_bytes().to_vec();
    for i in 0..n as u32 {
        let mut l = vec![0; step];
        if v2 {
            l[..4].copy_from_slice(&(0xc633_0000 + i).to_be_bytes());
            l[4..8].fill(0xff);
            l[8] = 3;
        } else {
            l[0] = 1;
            l[12..].copy_from_slice(&(0xc633_0000 + i).to_be_bytes());
        }
        body.extend(l);
    }
    let h = LsaHdr {
        age: 1,
        type_raw: if v2 { 0x0201 } else { 0x2001 },
        id: if v2 { rt } else { 0 },
        rt,
        sn,
        checksum: 0,
        length: (HDR + body.len()) as u16,
    };
    let mut b = h.bytes().to_vec();
    b.extend(body);
    b
}

fn update(l: &[Vec<u8>]) -> Vec<u8> {
    let mut b = (l.len() as u32).to_be_bytes().to_vec();
    l.iter().for_each(|x| b.extend(x));
    b
}

fn request(v2: bool, rts: impl Iterator<Item = u32>) -> Vec<u8> {
    rts.flat_map(|rt| {
        let ty: u32 = if v2 { 1 } else { 0x2001 };
        [ty, if v2 { rt } else { 0 }, rt]
    })
    .flat_map(u32::to_be_bytes)
    .collect()
}

const FAR: u32 = 0x0a00_ff00;

/// 两台到 Full,0 号手里另有 `n` 条别人的大 LSA。
fn loaded(v2: bool, n: u32, len: usize) -> Sim {
    let mut s = pair(v2, IfaceKind::Ptp, |_| {});
    s.check = false;
    s.run(30);
    assert_eq!(s.fulls(), [1, 1]);
    for i in 0..n {
        forge(&mut s, 4, &update(&[foreign(v2, FAR + i, SN, len)]));
        s.drain(0);
    }
    let have = s.n[0].p.db.iter().filter(|(_, e)| e.key.rt >= FAR);
    assert_eq!(have.count(), n as usize, "大 LSA 没收下");
    s
}

/// 一个报文里几千次要同一条 64 KB 的 LSA:只答一次;发出去之后再要,照答。
#[test]
fn asking_for_the_same_lsa_over_and_over_answers_once() {
    for v2 in [true, false] {
        let mut s = loaded(v2, 1, 65_400);
        let ask = request(v2, std::iter::repeat_n(FAR, 5_400));
        for _ in 0..2 {
            for _ in 0..64 {
                forge(&mut s, 3, &ask);
                assert_eq!((owed(&s, 0), pending(&s, 0)), (1, (0, 0)));
            }
            let mut n = 0;
            while let Some(o) = s.n[0].p.pop_output(s.now) {
                n += matches!(o, Output::Send { data, .. } if data[1] == 4) as u32;
            }
            assert_eq!((n, owed(&s, 0)), (1, 0));
            s.drain(0);
            assert_eq!(s.n[0].p.out_bytes, 0);
        }
        assert_eq!(s.n[0].p.out_stats.dropped, 0);
        s.run(20);
        assert_eq!(s.fulls(), [1, 1]);
    }
}

/// 塞满旧版本的更新:每条旧版本换一份新的,同一批里也只换一次。
#[test]
fn old_copies_of_an_lsa_are_answered_once() {
    for v2 in [true, false] {
        let mut s = loaded(v2, 1, 65_400);
        let old = foreign(v2, FAR, SN - 1, 4);
        assert_eq!(old.len(), 24, "越短装得越多");
        let pkt = update(&vec![old; 2_700]);
        for _ in 0..64 {
            forge(&mut s, 4, &pkt);
            assert_eq!((owed(&s, 0), pending(&s, 0).1), (1, 0));
        }
        s.drain(0);
        s.run(20);
        assert_eq!(s.fulls(), [1, 1]);
    }
}

/// 各不相同地要:去重帮不上,靠上限。没答的再要几回都能拿到。
#[test]
fn distinct_lsas_stop_at_the_limit_and_come_on_retry() {
    for v2 in [true, false] {
        let mut s = loaded(v2, 300, 5_000);
        // 一个邻居最多占一半
        limit(&mut s, 240);
        let mut left: Vec<u32> = (0..300).map(|i| FAR + i).collect();
        for want in [120, 120, 60] {
            for _ in 0..8 {
                forge(&mut s, 3, &request(v2, left.iter().copied()));
                assert_eq!((owed(&s, 0), pending(&s, 0).1), (want, 0));
            }
            let p = &s.n[0].p;
            left.retain(|rt| !p.owed.iter().any(|o| o.1.rt == *rt));
            s.drain(0);
        }
        assert!(left.is_empty() && s.n[0].p.out_stats.dropped > 0);
        s.run(60);
        assert_eq!(s.fulls(), [1, 1]);
    }
}
/// 缺省的上限:库收到顶(十万条),一个邻居一次全要也记得下;记着的占多少内存,实量不超过按条数算的。
#[test]
fn the_default_limit_holds_a_whole_database() {
    let l = Limits::default();
    assert!(l.lsas * 2 * REPLY_COST <= l.reply_total && l.reply_total <= PENDING_MAX);
    let mut s = loaded(true, 0, 100);
    for i in 0..5_000 {
        forge(&mut s, 4, &update(&[foreign(true, FAR + i, SN, 100)]));
        s.drain(0);
    }
    let ask = request(true, (0..5_000).map(|i| FAR + i));
    let was = live::bytes();
    forge(&mut s, 3, &ask);
    let grew = live::bytes() - was;
    println!("5000: {grew} 字节");
    assert_eq!(owed(&s, 0), 5_000);
    assert!(grew <= (5_000 * REPLY_COST) as i64, "{grew}");
    s.drain(0);
    assert_eq!((owed(&s, 0), s.n[0].p.out_stats.dropped), (0, 0));
}

/// 应答到了上限,hello、确认、泛洪照样进得去。
#[test]
fn the_limit_only_holds_back_replies() {
    let mut s = loaded(true, 300, 5_000);
    limit(&mut s, 100);
    let all = request(true, (0..300).map(|i| FAR + i));
    forge(&mut s, 3, &all);
    assert!(s.n[0].p.out_stats.dropped > 0);
    s.n[0].p.limits.reply_total = 0;
    let had = owed(&s, 0);
    let kinds = |s: &Sim| {
        let mut n = [0; 6];
        for o in &s.n[0].p.out {
            if let Output::Send { data, .. } = o {
                n[data[1] as usize] += 1;
            }
        }
        n
    };
    let was = kinds(&s);
    let iface = *s.n[0].socks.keys().next().unwrap();
    s.n[0]
        .p
        .send_hello(iface, crate::packet::Hello::Normal, None, s.now);
    // 收到同一份:直接确认
    let same = foreign(true, FAR, SN, 5_000);
    forge(&mut s, 4, &update(&[same]));
    // 自己的一条新 LSA:泛洪
    let (net, now) = (net("198.51.100.0/24"), s.now);
    let route = Some(ExportRoute::default());
    s.n[0].p.handle(now, Input::Export { net, route });
    s.n[0].p.flood_event(now);
    let is = kinds(&s);
    assert_eq!(is[1], was[1] + 1, "hello");
    assert_eq!(is[4], was[4] + 1, "泛洪");
    assert_eq!(is[5], was[5] + 1, "确认");
    forge(&mut s, 3, &all);
    assert_eq!((kinds(&s), owed(&s, 0)), (is, had), "应答不该再进");
}

/// 几个邻居同时来要大库:一家一个轮着发;一次只许取一点时到量就停,别的报文不受限;
/// 一家的发完了,它再要同一条就照答,不管别家还排着多少。
#[test]
fn replies_take_turns_between_neighbors() {
    let mut s = star(true, 3);
    s.run(30);
    for i in 0..30 {
        let big = foreign(true, FAR + i, SN, 65_400);
        forge(&mut s, 4, &update(&[big]));
        s.drain(0);
        s.q.clear();
    }
    s.run(30);
    let ids: Vec<NeighId> = s.n[0].p.neighs.keys().copied().collect();
    let link = |s: &Sim, o: &Output| match o {
        Output::Send { iface, data, .. } if data[1] == 4 => {
            let of = |n: &NeighId| s.n[0].p.neighs[n].iface == *iface;
            Some(ids.iter().position(of).unwrap())
        }
        _ => None,
    };
    let ask = |s: &mut Sim, from: usize, r: std::ops::Range<u32>| {
        let now = s.now;
        let (iface, k) = forged(s, from, 3, &request(true, r.map(|i| FAR + i)));
        let r = Rx {
            iface,
            src: k.src,
            dst: k.dst,
            ttl: Some(k.ttl),
            data: &k.data,
        };
        s.n[0].p.rx(now, r);
    };
    // 头一家要 10 条,后两家各 5 条
    ask(&mut s, 1, 0..10);
    ask(&mut s, 2, 0..5);
    ask(&mut s, 3, 10..15);
    let mut order = vec![];
    // 一次只许取两个
    while owed(&s, 0) > 0 {
        let (mut room, mut n) = (120 << 10, 0);
        while let Some(o) = s.n[0].p.pop_output_within(&mut room, s.now) {
            order.extend(link(&s, &o));
            n += 1;
        }
        assert!((1..=2).contains(&n), "{n}");
        s.now.0 += 10_000;
        // 头一家还排着时,第二家的已经发完:再要就照答
        if order.len() == 14 {
            ask(&mut s, 2, 0..1);
        }
    }
    let want: Vec<usize> = std::iter::repeat_n([0, 1, 2], 5).flatten().collect();
    assert_eq!(order[..14], want[..14]);
    assert_eq!(order.iter().filter(|x| **x == 1).count(), 6, "{order:?}");
    assert_eq!(order.len(), 21);
    assert_eq!((s.n[0].p.out_bytes, owed(&s, 0)), (0, 0));
}

/// 同一个邻居一口气最多两个大报文,隔 10 毫秒再发;不碍别的邻居,也不碍泛洪和 hello。到点由计时器接着发。
#[test]
fn a_burst_to_one_neighbor_is_paced() {
    let mut s = star(true, 2);
    s.run(30);
    for i in 0..30 {
        let big = foreign(true, FAR + i, SN, 65_400);
        forge(&mut s, 4, &update(&[big]));
        s.drain(0);
        s.q.clear();
    }
    s.run(30);
    let all: Vec<LsaId> = s.n[0].p.db.iter().map(|x| x.0).collect();
    let big: Vec<LsaId> = {
        let l = s.n[0].p.db.iter().filter(|(_, e)| e.key.rt >= FAR);
        l.map(|x| x.0).collect()
    };
    let nb: Vec<NeighId> = s.n[0].p.neighs.keys().copied().collect();
    let link = |s: &Sim, i: IfaceId| nb.iter().position(|n| s.n[0].p.neighs[n].iface == i);
    let start = s.now;
    s.n[0].p.send_reply(nb[0], &all, start);
    s.n[0].p.send_reply(nb[1], &big[..5], start);
    let mut sent: Vec<(i64, usize)> = vec![];
    loop {
        s.n[0].p.poll(s.now);
        // 照守护进程的做法取:每轮 120 KB,还能发就再来一轮
        loop {
            let mut room = 120 << 10;
            while let Some(o) = s.n[0].p.pop_output_within(&mut room, s.now) {
                if let Output::Send { iface, data, .. } = o {
                    if data.len() > 60_000 {
                        sent.push((s.now.0 - start.0, link(&s, iface).unwrap()));
                    }
                }
            }
            if !s.n[0].p.has_replies() {
                break;
            }
        }
        if owed(&s, 0) == 0 {
            break;
        }
        s.now = s.n[0].p.next_deadline().unwrap().max(s.now);
        assert!(s.now.0 - start.0 < S, "停住了,没有计时器来接着发");
    }
    let to = |n: usize| -> Vec<i64> { sent.iter().filter(|x| x.1 == n).map(|x| x.0).collect() };
    let (a, b) = (to(0), to(1));
    assert_eq!((a.len(), b.len()), (30, 5));
    for l in [&a, &b] {
        for w in l.windows(3) {
            assert!(w[2] - w[0] >= 10_000, "10 毫秒里发了三个:{l:?}");
        }
    }
    // 第二家不用等第一家;第一家一共十五口气
    assert_eq!((b[4], a[29] / 10_000), (20_000, 14), "{a:?} {b:?}");
}

/// 有的 LSA 大得这个接口发不了:跳过它接着往下发,不对着它空转,也不卡住排在后面的和别的邻居;再要一次也一样。
#[test]
fn an_lsa_too_big_to_send_is_skipped() {
    let (tx, rx) = std::sync::mpsc::channel();
    let t = std::thread::spawn(move || {
        for v2 in [true, false] {
            skips_the_too_big(v2);
        }
        tx.send(()).unwrap();
    });
    // 空转的话永远等不到
    let r = rx.recv_timeout(std::time::Duration::from_secs(60));
    assert_ne!(r, Err(std::sync::mpsc::RecvTimeoutError::Timeout), "空转");
    t.join().unwrap();
}
fn skips_the_too_big(v2: bool) {
    let mut s = star(v2, 2);
    s.run(30);
    for (i, len) in [5_000, 200, 5_000, 200].into_iter().enumerate() {
        let x = foreign(v2, FAR + i as u32, SN, len);
        forge(&mut s, 4, &update(&[x]));
        s.drain(0);
    }
    for i in s.n[0].p.ifaces.values_mut() {
        i.cf.rx_buffer = 2_000;
    }
    let nb: Vec<NeighId> = s.n[0].p.neighs.keys().copied().collect();
    let ids: Vec<LsaId> = (0..4)
        .map(|i| {
            let mut l = s.n[0].p.db.iter();
            l.find(|(_, e)| e.key.rt == FAR + i).unwrap().0
        })
        .collect();
    // 只有太大的;太大的在最前、夹在中间、在最后
    for (a, b, want) in [
        (&ids[..1], &ids[..0], [vec![], vec![]]),
        (&ids[..], &ids[1..3], [vec![1, 3], vec![1]]),
    ] {
        for _ in 0..2 {
            s.n[0].logs.clear();
            s.n[0].p.send_reply(nb[0], a, s.now);
            s.n[0].p.send_reply(nb[1], b, s.now);
            let mut got = [vec![], vec![]];
            let mut room = usize::MAX;
            while let Some(o) = s.n[0].p.pop_output_within(&mut room, s.now) {
                let Output::Send { iface, data, .. } = o else {
                    if let Output::Log(l, m) = o {
                        s.n[0].logs.push((l, m));
                    }
                    continue;
                };
                assert_eq!(data[1], 4);
                let to = nb.iter().position(|n| s.n[0].p.neighs[n].iface == iface);
                let mut l = &data[if v2 { 28 } else { 20 }..];
                while let Some(h) = LsaHdr::parse(l) {
                    got[to.unwrap()].push(h.rt - FAR);
                    l = &l[h.length as usize..];
                }
            }
            assert_eq!(got, want, "v2={v2}");
            assert_eq!((owed(&s, 0), s.n[0].p.has_replies()), (0, false));
            assert_eq!(s.n[0].p.reply_at, None);
            s.now.0 += S;
        }
    }
    assert!(said(&s, 0, "LSA too large to send"));
}

/// 各家都刚发过一口气、又没有别的要发:睡到最早的那家到点,不早醒也不睡过头;到点只发到点的那家。
#[test]
fn all_neighbors_paced_sleeps_until_the_first_is_due() {
    let mut s = star(true, 2);
    s.run(30);
    for i in 0..6 {
        let big = foreign(true, FAR + i, SN, 65_400);
        forge(&mut s, 4, &update(&[big]));
        s.drain(0);
        s.q.clear();
    }
    s.run(30);
    let big: Vec<LsaId> = {
        let l = s.n[0].p.db.iter().filter(|(_, e)| e.key.rt >= FAR);
        l.map(|x| x.0).collect()
    };
    let nb: Vec<NeighId> = s.n[0].p.neighs.keys().copied().collect();
    let start = s.now;
    // 到 `at` 醒来,照守护进程的做法取;返回两家各发了几个、下次几时醒
    let wake = |s: &mut Sim, at: i64| {
        s.now = BTime(start.0 + at);
        s.n[0].p.poll(s.now);
        let mut sent = [0, 0];
        loop {
            let mut room = 120 << 10;
            while let Some(o) = s.n[0].p.pop_output_within(&mut room, s.now) {
                if let Output::Send { iface, .. } = o {
                    sent[(s.n[0].p.neighs[&nb[1]].iface == iface) as usize] += 1;
                }
            }
            if !s.n[0].p.has_replies() {
                break;
            }
        }
        assert!(s.n[0].p.out.is_empty());
        (sent, s.n[0].p.next_deadline().unwrap().0 - start.0)
    };
    // 两家前后差 4 毫秒
    s.n[0].p.send_reply(nb[0], &big, start);
    assert_eq!(wake(&mut s, 0), ([2, 0], 10_000));
    s.n[0].p.send_reply(nb[1], &big, s.now);
    assert_eq!(wake(&mut s, 4_000), ([0, 2], 10_000));
    // 为别的事提前醒来:不发,时刻不变
    assert_eq!(wake(&mut s, 9_999), ([0, 0], 10_000));
    assert_eq!(wake(&mut s, 10_000), ([2, 0], 14_000));
    assert_eq!(wake(&mut s, 14_000), ([0, 2], 20_000));
    // 醒晚了:两家都到点,一起发
    assert_eq!(wake(&mut s, 30_000).0, [2, 2]);
    assert_eq!((owed(&s, 0), s.n[0].p.reply_at), (0, None));
}

/// 上限很小、一批答不完:每过一个重传间隔补一段,最后到 Full,库也齐。
#[test]
fn adjacency_completes_even_when_replies_are_dropped() {
    let mut s = loaded(true, 300, 5_000);
    s.up[0] = false;
    s.run(20);
    assert_eq!(s.fulls(), [0, 0]);
    limit(&mut s, 80);
    s.up[0] = true;
    s.run(200);
    assert!(s.n[0].p.out_stats.dropped > 0, "没碰到上限,没测到");
    assert_eq!(s.fulls(), [1, 1]);
    assert_eq!(s.n[1].p.db.len(), s.n[0].p.db.len());
}

/// 0 号接 `n` 条链路,另 `n` 台各接一条。
fn star(v2: bool, n: usize) -> Sim {
    let mut s = Sim::new(v2, n);
    s.check = false;
    let names: Vec<String> = (0..n).map(|l| format!("l{l}")).collect();
    let links: Vec<(&str, usize)> = names.iter().map(|n| n.as_str()).zip(0..).collect();
    for h in 0..=n {
        let mut c = base(v2, h as u32 + 1);
        let mut a = AreaConfig::new(RouterId(0));
        let ports = match h {
            0 => links.clone(),
            _ => vec![links[h - 1]],
        };
        for (n, _) in &ports {
            a.ifaces.push(iface_cf(n, IfaceKind::Ptp, 10));
        }
        c.areas.push(a);
        s.add(c, &ports, Limits::default());
    }
    s
}

/// 七个邻居同时初次同步,库 130 条和 1300 条:一条不丢。
#[test]
fn seven_neighbors_syncing_at_once_lose_nothing() {
    for v2 in [true, false] {
        for lsas in [130, 1300] {
            let mut s = star(v2, 7);
            s.up.fill(false);
            for i in 0..lsas {
                let n = match v2 {
                    true => format!("198.{}.{}.{}/30", 18 + i / 16384, i / 64 % 256, i % 64 * 4),
                    false => format!("2001:db8:{i:x}::/48"),
                };
                s.export(0, &n, Some(ExportRoute::default()));
            }
            s.run(5);
            s.up.fill(true);
            s.paced = true;
            s.batch = true;
            s.run(150);
            assert_eq!(s.fulls(), [7, 1, 1, 1, 1, 1, 1, 1]);
            // 只在一条链路上传的(v3)各家本来就不同,不比
            let shared = |n: &Node| {
                let l = n.p.db.iter();
                l.filter(|(_, e)| lsa_scope(e.key.ty) != S_LINK).count()
            };
            for n in &s.n {
                assert_eq!(shared(n), shared(&s.n[0]));
                assert_eq!((n.p.out_stats.dropped, n.p.db.external), (0, lsas));
            }
            let o = s.n[0].p.out_stats;
            println!("v{} {lsas} 条:{o:?}", if v2 { 2 } else { 3 });
            // 确实一起要过,不是一个个来:一批里答的比单个邻居的几倍还多
            assert!(
                o.neigh_peak > 0 && o.reply_peak >= 5 * o.neigh_peak,
                "{o:?}"
            );
            assert!(o.reply_peak < PENDING_MAX / 8, "{o:?}");
        }
    }
}

/// 0 号已有六个邻居,其中 `bad` 个每一批都抢在前面把库全要一遍;这时第七个才接上。返回它几秒到 Full。
fn sync_beside(bad: usize, lsas: u32) -> i64 {
    const OLD: usize = 6;
    const GOOD: usize = 7;
    let mut s = star(true, GOOD);
    s.up[GOOD - 1] = false;
    s.run(30);
    assert_eq!(s.n[0].p.full_neighbors(), OLD);
    for i in 0..lsas {
        let big = foreign(true, FAR + i, SN, 65_400);
        forge(&mut s, 4, &update(&[big]));
        s.drain(0);
    }
    // 等它们都确认:欠着确认的要重传,重传不归这个上限管,混进来就分不清是谁占的
    s.run(10);
    let owed: usize = s.n[0].p.neighs.values().map(|n| n.lsrt.len()).sum();
    assert_eq!(owed, 0, "还有没确认的");
    // 一共记 512 条:四个坏的各要 100 条就快满了
    const ROOM: usize = 512;
    limit(&mut s, ROOM);
    // 原来六台从此只由这里冒充:停掉,不收不发。发来的请求也让 0 号认为它们还在
    let now = s.now;
    for n in &mut s.n[1..=OLD] {
        n.p.shutdown(now);
        while n.p.pop_output(now).is_some() {}
        n.dead = true;
    }
    s.batch = true;
    s.up[GOOD - 1] = true;
    s.n[0].p.out_stats = OutStats::default();
    let all = request(true, (0..lsas).map(|i| FAR + i));
    let one = request(true, std::iter::once(FAR));
    while s.n[GOOD].p.full_neighbors() == 0 {
        for from in 1..=OLD {
            let (_, mut k) = forged(&s, from, 3, if from <= bad { &all } else { &one });
            // 与别的报文同一刻到,排在最前
            k.at = std::cmp::Reverse((BTime((s.now.0 / S + 1) * S), 0));
            s.q.push(k);
        }
        s.run(1);
        assert!(s.now.0 - now.0 < 300 * S, "{bad} 个坏邻居:一直到不了 Full");
    }
    let o = s.n[0].p.out_stats;
    println!("{bad} 个坏邻居:{o:?}");
    assert!(o.reply_peak <= ROOM * REPLY_COST, "{o:?}");
    assert_eq!(s.n[0].p.full_neighbors(), GOOD, "原来的邻居掉了,没测到");
    assert_eq!(s.n[GOOD].p.db.len(), s.n[0].p.db.len());
    if bad > 0 {
        assert!(
            o.dropped > 0 && o.reply_peak > ROOM * REPLY_COST / 2,
            "没占满:{o:?}"
        );
    }
    (s.now.0 - now.0) / S
}

/// 坏邻居把合计占满,正常邻居的首次同步也要能到 Full。
#[test]
fn a_good_neighbor_syncs_while_bad_ones_fill_the_queue() {
    // 库 6.5 MB,每条 64 KB:比实际部署的大几百倍,一次补不完才看得出多花几回
    let alone = sync_beside(0, 100);
    // 界的来历:按上限的算式逐个报文推。库里总共 100 条,坏邻居最多也只能要 100 条。轮到正常邻居时,四个坏的给它剩得下 55 条,两次补完;
    // 六个坏的先占去 100、100、100、100、56、28 条,只剩得下 14 条,八次补完。
    // 每多一次等一个重传间隔(5 秒);报文每秒才到一批,另留一个间隔
    for (bad, extra) in [(4, 1), (6, 7)] {
        let t = sync_beside(bad, 100);
        println!(
            "没有坏邻居 {alone} 秒,{bad} 个坏邻居 {t} 秒,多 {} 秒",
            t - alone
        );
        assert!(
            t - alone <= (extra + 1) * 5,
            "{bad} 个坏邻居:{t} 秒,没有时 {alone} 秒"
        );
    }
}

/// 二十兆的库,七个正常邻居同时来要:只记着要哪几条,碰不到上限,一条不丢,不比独自同步慢。
#[test]
fn a_huge_database_reaches_everyone_at_once() {
    const LSAS: u32 = 300;
    let time = |links: usize| {
        let mut s = star(true, 7);
        s.up[1..].fill(false);
        s.run(30);
        for i in 0..LSAS {
            let big = foreign(true, FAR + i, SN, 65_400);
            forge(&mut s, 4, &update(&[big]));
            s.drain(0);
            s.q.clear();
        }
        // 1 号只用来灌库,换它也从头同步
        s.up.fill(false);
        s.run(20);
        assert_eq!(s.n[0].p.full_neighbors(), 0);
        s.n[0].p.out_stats = OutStats::default();
        s.paced = true;
        s.batch = true;
        s.up[..links].fill(true);
        let start = s.now.0;
        while s.n[0].p.full_neighbors() < links
            || s.n[1..=links].iter().any(|n| n.p.full_neighbors() == 0)
        {
            s.run(1);
            assert!(s.now.0 - start < 300 * S, "{links} 个邻居:到不了 Full");
        }
        for n in &s.n[1..=links] {
            assert_eq!(n.p.db.len(), s.n[0].p.db.len());
        }
        ((s.now.0 - start) / S, s.n[0].p.out_stats)
    };
    let ((alone, _), (all, o)) = (time(1), time(7));
    println!("一个邻居 {alone} 秒,七个 {all} 秒;{o:?}");
    assert_eq!(o.dropped, 0);
    assert!(o.reply_peak > 0 && o.reply_peak < 1 << 20, "{o:?}");
    assert!(all <= alone + 1, "一个 {alone} 秒,七个 {all} 秒");
}

/// 0 号接 1 号,带认证,库里另有三百条;`k` 是口令编号。
fn signed(v2: bool, alg: Option<Alg>) -> Sim {
    let mut s = pair(v2, IfaceKind::Ptp, |c| key(c, 1, alg));
    s.check = false;
    s.run(30);
    for i in 0..300 {
        let n = match v2 {
            true => format!("198.18.{}.{}/30", i / 64, i % 64 * 4),
            false => format!("2001:db8:{i:x}::/48"),
        };
        s.export(0, &n, Some(ExportRoute::default()));
    }
    s.run(30);
    assert_eq!(s.fulls(), [1, 1]);
    s
}
fn key(c: &mut OspfConfig, id: u8, alg: Option<Alg>) {
    c.areas[0].ifaces[0].auth = AuthType::Cryptographic;
    c.areas[0].ifaces[0].passwords = Arc::new([Password::new(id, format!("key{id}"), alg)]);
}
/// 1 号把整库要一遍,先不取。
fn ask_all(s: &mut Sim) {
    let ids: Vec<LsaId> = s.n[0].p.db.iter().map(|x| x.0).collect();
    let nb = *s.n[0].p.neighs.keys().next().unwrap();
    s.n[0].p.send_reply(nb, &ids, s.now);
    assert!(s.n[0].p.has_replies());
}
fn refused(s: &mut Sim) -> Vec<String> {
    s.drain(1);
    let l = s.n[1].logs.iter().filter(|l| l.0 == Level::Auth);
    l.map(|l| l.1.clone()).collect()
}

/// 应答排着队时不停地泛洪,泛洪先发:认证的序号要照发出的次序,不能是排队的次序,不然对方把应答当重放丢掉。
#[test]
fn replies_are_signed_when_they_leave() {
    let mut bad = vec![];
    // v2 的 `None` 是 MD5
    for (v2, alg) in [
        (true, None),
        (true, Some(Alg::HmacSha256)),
        (false, Some(Alg::HmacSha256)),
    ] {
        let mut s = signed(v2, alg);
        ask_all(&mut s);
        let (mut floods, mut updates) = (0, 0);
        while s.n[0].p.has_replies() {
            // v2 的序号隔一秒以上才加
            s.now.0 += 2 * S;
            for m in 0..20 {
                let (n, now) = (
                    if v2 {
                        "203.0.113.0/24"
                    } else {
                        "2001:db8:ffff::/48"
                    },
                    s.now,
                );
                let r = (m % 2 == 0).then(ExportRoute::default);
                s.n[0].p.handle(
                    now,
                    Input::Export {
                        net: net(n),
                        route: r,
                    },
                );
                s.n[0].p.flood_event(now);
            }
            floods += pending(&s, 0).1;
            let mut room = 1;
            while let Some(l) = carry(&mut s, 0, &mut room) {
                updates += !l.is_empty() as usize;
            }
        }
        assert!(floods > 0 && updates >= floods + 5, "{floods} {updates}");
        if let Some(l) = refused(&mut s).first() {
            bad.push(format!("v2={v2} {alg:?}:{l}"));
            continue;
        }
        s.run(60);
        assert_eq!(s.fulls(), [1, 1]);
    }
    assert!(bad.is_empty(), "{bad:#?}");
}
/// 应答排着队时两头换了口令:排着的也用新的。
#[test]
fn queued_replies_use_the_new_key() {
    let mut bad = vec![];
    for (v2, alg) in [
        (true, None),
        (true, Some(Alg::HmacSha256)),
        (false, Some(Alg::HmacSha256)),
    ] {
        let mut s = signed(v2, alg);
        ask_all(&mut s);
        for i in 0..2 {
            let mut c = (**s.n[i].p.config()).clone();
            key(&mut c, 2, alg);
            c.finish(false).unwrap();
            assert!(s.n[i].p.reconfigure(s.now, Arc::new(c)));
        }
        let (mut n, mut room) = (0, usize::MAX);
        while carry(&mut s, 0, &mut room).is_some() {
            n += 1;
        }
        assert!(n >= 5, "{n}");
        if let Some(l) = refused(&mut s).first() {
            bad.push(format!("v2={v2} {alg:?}:{l}"));
            continue;
        }
        s.run(60);
        assert_eq!(s.fulls(), [1, 1]);
    }
    assert!(bad.is_empty(), "{bad:#?}");
}
/// 从 `from` 号取一个报文交给对面那台。返回里面带的 LSA(不是 LSUPD 的为空);没有了返回 `None`。
fn carry(s: &mut Sim, from: usize, room: &mut usize) -> Option<Vec<LsaHdr>> {
    let at = if s.v2 { 28 } else { 20 };
    loop {
        let o = s.n[from].p.pop_output_within(room, s.now)?;
        let Output::Send { iface, dst, data } = o else {
            continue;
        };
        let r = Rx {
            iface: *s.n[1 - from].socks.keys().next().unwrap(),
            src: s.n[from].socks[&iface].local,
            dst,
            ttl: Some(1),
            data: &data,
        };
        s.n[1 - from].p.rx(s.now, r);
        let (mut l, mut at) = (vec![], at);
        while data[1] == 4 && at + HDR <= data.len() {
            let h = LsaHdr::parse(&data[at..]).unwrap();
            at += h.length as usize;
            l.push(h);
        }
        return Some(l);
    }
}
/// 应答排着队时,一条换了新版本、一条撤掉并且对方确认了、一条没动:对端收到的是新的那版和没动的,撤掉的不能再来。
#[test]
fn replies_carry_what_the_database_has_now() {
    let mut bad = vec![];
    for v2 in [true, false] {
        let mut s = pair(v2, IfaceKind::Ptp, |_| {});
        s.check = false;
        s.run(30);
        let nets = match v2 {
            true => ["198.18.0.0/24", "198.18.1.0/24", "198.18.2.0/24"],
            false => ["2001:db8:1::/48", "2001:db8:2::/48", "2001:db8:3::/48"],
        };
        // 各条在库里的身份,按加进去的次序
        let mut keys: Vec<Key> = vec![];
        for n in nets {
            s.export(0, n, Some(ExportRoute::default()));
            s.run(1);
            let l = s.n[0].p.db.iter().map(|x| x.1.key);
            let new: Vec<Key> = l
                .filter(|k| is_external(k.ty) && !keys.contains(k))
                .collect();
            assert_eq!(new.len(), 1);
            keys.extend(new);
        }
        // 自己的 LSA 隔 5 秒才许换新版本
        s.run(20);
        let has = |s: &Sim, i: usize, k: &Key| {
            let p = &s.n[i].p;
            p.db.find(k).map(|x| p.db.get(x).hdr)
        };
        let old: Vec<i32> = keys.iter().map(|k| has(&s, 0, k).unwrap().sn).collect();
        let ids: Vec<LsaId> = keys.iter().map(|k| s.n[0].p.db.find(k).unwrap()).collect();
        let nb = *s.n[0].p.neighs.keys().next().unwrap();
        s.n[0].p.send_reply(nb, &ids, s.now);
        let better = ExportRoute {
            metric2: Some(77),
            ..Default::default()
        };
        for (n, route) in [(nets[0], Some(better)), (nets[1], None)] {
            let e = Input::Export { net: net(n), route };
            s.n[0].p.handle(s.now, e);
        }
        // 泛洪、确认照常来回,应答一条也不许取
        for _ in 0..20 {
            s.now.0 += S / 2;
            for i in 0..2 {
                s.n[i].p.poll(s.now);
                while carry(&mut s, i, &mut if i == 0 { 0 } else { usize::MAX }).is_some() {}
            }
        }
        let now = has(&s, 0, &keys[0]).unwrap().sn;
        assert!(now > old[0], "没换成新版本,没测到");
        for i in 0..2 {
            assert!(has(&s, i, &keys[1]).is_none(), "{i} 号还没撤干净,没测到");
        }
        assert!(s.n[0].p.has_replies());
        let (mut got, mut room) = (vec![], usize::MAX);
        while let Some(l) = carry(&mut s, 0, &mut room) {
            got.extend(l.into_iter().map(|h| (h.id, h.sn)));
        }
        if got.iter().any(|g| g.0 == keys[1].id) {
            bad.push(format!("v2={v2} 对端收到了已经撤掉的 LSA:{got:x?}"));
        }
        got.retain(|g| g.0 != keys[1].id);
        let want = [(keys[0].id, now), (keys[2].id, old[2])];
        if got != want {
            bad.push(format!(
                "v2={v2} 对端收到的版本不对:{got:x?},该是 {want:x?}"
            ));
        }
        if has(&s, 1, &keys[1]).is_some() {
            bad.push(format!("v2={v2} 撤掉的又回来了"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}
/// 邻接从头来过,以前要的不作数。
#[test]
fn a_restarted_adjacency_forgets_what_it_asked() {
    let mut s = loaded(true, 3, 1_000);
    forge(&mut s, 3, &request(true, std::iter::once(FAR)));
    assert!(s.n[0].p.has_replies());
    let n = s.n[0].p.neighs.values_mut().next().unwrap();
    n.state = crate::neigh::NState::ExStart;
    while let Some(o) = s.n[0].p.pop_output(s.now) {
        assert!(!matches!(o, Output::Send { data, .. } if data[1] == 4));
    }
    assert_eq!(owed(&s, 0), 0);
}

/// 一个邻居一直不确认、每次重传超过 32 MiB,正常邻居的首次同步照样到 Full,而且不比没有它时慢。
#[test]
fn a_neighbor_that_never_acks_does_not_hold_back_others() {
    const LSAS: u32 = 600;
    let time = |silent: bool| {
        // 1 号灌库,2 号不确认,3 号是后接上的正常邻居
        let mut s = star(true, 3);
        // 一次重传 2 × (发送长度 ÷ 24) 条:这条链路按巨帧算才够 32 MiB
        s.reconfigure(0, |c| c.areas[0].ifaces[1].tx_length = 9000);
        s.up[2] = false;
        s.run(30);
        assert_eq!(s.n[0].p.full_neighbors(), 2);
        if silent {
            // 停掉、不收不发:光标成停掉的话,模拟器还会替它发 hello
            let now = s.now;
            s.n[2].p.shutdown(now);
            while s.n[2].p.pop_output(s.now).is_some() {}
            s.n[2].dead = true;
        }
        let ids: Vec<NeighId> = s.n[0].p.neighs.keys().copied().collect();
        // 只由这里让 0 号认为 2 号还在:每秒来要一条
        let alive = |s: &mut Sim| {
            if silent {
                let (_, mut k) = forged(s, 2, 3, &request(true, std::iter::once(FAR)));
                k.at = std::cmp::Reverse((BTime((s.now.0 / S + 1) * S), 0));
                s.q.push(k);
            }
            s.run(1);
        };
        for i in 0..LSAS {
            let big = foreign(true, FAR + i, SN, 65_400);
            forge(&mut s, 4, &update(&[big]));
            s.drain(0);
        }
        for _ in 0..10 {
            alive(&mut s);
        }
        let owed: Vec<usize> = ids.iter().map(|n| s.n[0].p.neighs[n].lsrt.len()).collect();
        assert_eq!(owed.iter().any(|n| *n >= LSAS as usize), silent, "{owed:?}");
        s.batch = true;
        s.up[2] = true;
        s.n[0].p.out_stats = OutStats::default();
        let start = s.now.0;
        while s.n[3].p.full_neighbors() == 0 {
            alive(&mut s);
            assert!(s.now.0 - start < 300 * S, "到不了 Full");
        }
        assert_eq!(s.n[3].p.db.len(), s.n[0].p.db.len());
        ((s.now.0 - start) / S, s.n[0].p.out_stats)
    };
    let ((alone, _), (beside, o)) = (time(false), time(true));
    println!("都确认 {alone} 秒,有一个不确认 {beside} 秒;{o:?}");
    assert!(o.peak > PENDING_MAX, "重传没到 32 MiB,没测到:{o:?}");
    assert!(o.reply_peak <= PENDING_MAX, "{o:?}");
    assert!(beside <= alone + 1, "{alone} → {beside} 秒");
}

/// 同一批里先有一个邻居灌来大 LSA、泛洪已经攒过 32 MiB,别人随后来要的照答。
#[test]
fn flooding_does_not_use_up_the_replies() {
    let mut s = star(true, 7);
    s.run(30);
    assert_eq!(s.n[0].p.full_neighbors(), 7);
    for i in 0..100 {
        forge(&mut s, 4, &update(&[foreign(true, FAR + i, SN, 65_400)]));
    }
    let (bytes, had) = pending(&s, 0);
    assert!(bytes > PENDING_MAX, "泛洪只有 {bytes} 字节,没测到");
    let (iface, k) = forged(&s, 7, 3, &request(true, (0..100).map(|i| FAR + i)));
    let r = Rx {
        iface,
        src: k.src,
        dst: k.dst,
        ttl: Some(1),
        data: &k.data,
    };
    s.n[0].p.rx(s.now, r);
    assert_eq!((pending(&s, 0).1, owed(&s, 0)), (had, 100), "要了 100 条");
    assert_eq!(s.n[0].p.out_stats.dropped, 0);
}

/// 本线程手上还没释放的堆字节数。
mod live {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    thread_local!(static LIVE: Cell<i64> = const { Cell::new(0) });
    struct Counting;
    fn add(n: i64) {
        let _ = LIVE.try_with(|x| x.set(x.get() + n));
    }
    // SAFETY: 只在测试里用;参数原样转给系统分配器,约束由它保证。
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            add(l.size() as i64);
            // SAFETY: 同上。
            unsafe { System.alloc(l) }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            add(-(l.size() as i64));
            // SAFETY: 同上。
            unsafe { System.dealloc(p, l) }
        }
    }
    #[global_allocator]
    static G: Counting = Counting;
    pub fn bytes() -> i64 {
        LIVE.with(Cell::get)
    }
}

/// 接口反复断开又接上,手上的内存不能越来越多。
#[test]
fn flapping_an_interface_does_not_accumulate() {
    for v2 in [true, false] {
        let mut s = Sim::new(v2, 2);
        s.check = false;
        for h in 0..2 {
            let mut c = base(v2, h + 1);
            let mut a = AreaConfig::new(RouterId(0));
            for n in ["a", "b"] {
                let mut i = iface_cf(n, IfaceKind::Ptp, 10);
                i.bfd = true;
                a.ifaces.push(i);
            }
            c.areas.push(a);
            s.add(c, &[("a", 0), ("b", 1)], Limits::default());
        }
        s.run(60);
        let mut seen = vec![];
        for round in 1..=600 {
            for up in [false, true] {
                let mut d = s.n[0].ports[1].dev.clone();
                (d.flags.up, d.flags.link_up) = (up, up);
                s.up[1] = up;
                let e = IfaceEvent::Update(Arc::new(d));
                s.n[0].p.handle(s.now, Input::Iface(e));
                s.run(15);
            }
            s.n.iter_mut().for_each(|n| n.logs = vec![]);
            if round % 100 == 0 {
                assert_eq!(s.fulls(), [2, 2]);
                s.q.shrink_to_fit();
                seen.push(live::bytes());
            }
        }
        // 头一百轮里各种缓冲长到够用为止;之后只有 `seen` 自己会长一点
        assert!(seen[5] - seen[0] < 1000, "{seen:?}");
    }
}

/// 0 号停住 `secs` 再恢复,期间收发全丢(整机停住)。
fn stall(s: &mut Sim, secs: i64, gone: bool) {
    let due = s.n[0].p.next_deadline().unwrap();
    s.n[0].dead = true;
    s.run(secs);
    s.n[0].dead = false;
    s.up[0] = !gone;
    let now = s.now;
    s.n[0].p.stalled(now, now.0 - due.0);
    s.drain(0);
}

fn steady_pair(v2: bool, hello: u32, dead: u32) -> Sim {
    let mut s = Sim::new(v2, 1);
    for h in 0..2 {
        let mut c = base(v2, h + 1);
        let mut a = AreaConfig::new(RouterId(0));
        let mut i = iface_cf("a", IfaceKind::Ptp, 10);
        (i.hello, i.dead, i.wait) = (hello as u16, dead, dead);
        a.ifaces.push(i);
        c.areas.push(a);
        s.add(c, &[("a", 0)], Limits::default());
    }
    s.run(90);
    assert_eq!(s.fulls(), [1, 1]);
    s
}

/// 等到 0 号没有邻居,返回过了多久。
fn lost_after(s: &mut Sim) -> i64 {
    let t = s.now;
    while !s.n[0].p.neighs.is_empty() {
        assert!(s.now.0 - t.0 < 100 * S, "一直没断");
        s.run_ms(10);
    }
    s.now.0 - t.0
}

#[test]
fn a_stall_of_our_own_gives_neighbors_two_more_hellos() {
    // (hello, dead, 宽限)
    for (hello, dead, grace) in [(10, 40, 20), (2, 8, 4), (1, 4, 3), (1, 2, 2)] {
        for v2 in [true, false] {
            // 链路好着:邻居不删,自己恢复到 Full
            let mut s = steady_pair(v2, hello, dead);
            stall(&mut s, 60, false);
            for _ in 0..900 {
                assert_eq!(s.n[0].p.neighs.len(), 1, "{hello} {dead}");
                s.run_ms(100);
            }
            assert_eq!(s.fulls(), [1, 1]);
            // 又有一次;这回对端真的没了,到期必断
            stall(&mut s, 60, true);
            assert_eq!(s.n[0].p.neighs.len(), 1);
            let l = lost_after(&mut s);
            assert!(
                (grace * S..grace * S + 20_000).contains(&l),
                "{hello} {dead}: {l}"
            );
        }
    }
}

#[test]
fn repeated_stalls_do_not_keep_a_dead_neighbor() {
    // 一直停顿:宽限只有一次
    let mut s = steady_pair(true, 2, 8);
    stall(&mut s, 60, true);
    s.up[0] = false;
    stall(&mut s, 20, true);
    assert!(s.n[0].p.neighs.is_empty());
    // 短于失联时间的不给宽限:从最后一个 hello 起算,到点就断
    let mut s = steady_pair(true, 2, 8);
    s.up[0] = false;
    for _ in 0..4 {
        stall(&mut s, 3, true);
    }
    assert!(s.n[0].p.neighs.is_empty());
}

/// 没有攒着延迟确认时不为它醒;攒了的仍在一拍(重传间隔的一半)之内发出,对方不用重传。
#[test]
fn idle_neighbors_do_not_wake_us_and_acks_still_go_out() {
    for v2 in [true, false] {
        let mut s = steady_pair(v2, 10, 40);
        let (end, mut n) = (s.now.0 + 100 * S, 0);
        while let Some(t) = s.n[0].p.next_deadline().filter(|t| t.0 < end) {
            s.run_ms((t.0 - s.now.0) / 1000 + 1);
            n += 1;
        }
        // 每秒一次的检查和每 10 秒一次的 hello;原来每 2.5 秒还要多醒一次
        assert!((95..=112).contains(&n), "{n}");
        let (net, r) = match v2 {
            true => ("203.0.113.0/24", ExportRoute::default()),
            false => ("2001:db8:113::/48", ExportRoute::default()),
        };
        for _ in 0..5 {
            s.export(1, net, Some(r));
            let owed = |s: &Sim| -> usize {
                let e = s.n[1].p.db.iter();
                e.map(|(_, e)| e.ret_count as usize).sum()
            };
            let mut late = 0;
            for _ in 0..27 {
                s.run_ms(100);
                late += (owed(&s) > 0) as usize;
            }
            assert!(late > 0, "确认没有攒着,没测到");
            assert_eq!(owed(&s), 0, "一拍过了还没收到确认");
            s.export(1, net, None);
            s.run_ms(7_300);
        }
    }
}

// ---- 本机的平滑重启 ----

fn able(c: &mut OspfConfig) {
    c.gr_able = true;
}

/// 第 `i` 台平滑地停,`secs` 秒之后新的带恢复起来;回环口也给它。
fn graceful(s: &mut Sim, i: usize, secs: i64) {
    s.n[i].p.shutdown_graceful(s.now);
    s.drain(i);
    s.n[i].dead = true;
    s.run(secs);
    let c = s.n[i].p.config().clone();
    let lo = s.n[i].p.ifs.get(IfIndex(1)).cloned().unwrap();
    s.run_ms(QUIET / 1000);
    let n = &mut s.n[i];
    n.dead = false;
    n.p = Ospf::recover(c, Limits::default(), 99, s.now);
    n.p.set_wall_base(1_000_100 * S);
    n.socks.clear();
    n.routes.clear();
    n.spf = None;
    let devs = n.ports.iter().map(|p| Arc::new(p.dev.clone()));
    for d in std::iter::once(lo).chain(devs) {
        n.p.handle(s.now, Input::Iface(IfaceEvent::Update(d)));
    }
}

/// 恢复完返回用了几毫秒。
fn until_recovered(s: &mut Sim, i: usize, most: i64) -> Option<i64> {
    let t0 = s.now;
    while s.now.0 - t0.0 <= most * 1000 {
        if !s.n[i].p.recovering() {
            return Some((s.now.0 - t0.0) / 1000);
        }
        s.run_ms(50);
    }
    None
}

fn said(s: &Sim, i: usize, w: &str) -> bool {
    s.n[i].logs.iter().any(|(_, m)| m.contains(w))
}

/// 邻居和更远的一台从头到尾一条路由都没动过;重启的那台算出来的和重启前一样;库最后一致。
#[test]
fn a_graceful_restart_moves_no_route_elsewhere() {
    for v2 in [true, false] {
        for kind in [IfaceKind::Ptp, IfaceKind::Broadcast] {
            for (down, ext) in [(0, false), (7, true), (60, true)] {
                // 0 — 1 — 2,停的是中间那台
                let mut s = Sim::new(v2, 2);
                for (i, ports) in [
                    vec![("eth0", 0)],
                    vec![("eth0", 0), ("eth1", 1)],
                    vec![("eth0", 1)],
                ]
                .iter()
                .enumerate()
                {
                    let mut c = base(v2, 0x0a00_0001 + i as u32);
                    c.debug.events = true;
                    let mut a = AreaConfig::new(RouterId(0));
                    for p in ports {
                        a.ifaces.push(iface_cf(p.0, kind, 10));
                    }
                    a.ifaces.push(IfaceConfig {
                        pattern: IfacePattern::name("lo"),
                        stub: true,
                        ..IfaceConfig::default()
                    });
                    c.areas.push(a);
                    if i == 1 {
                        able(&mut c);
                    }
                    s.add(c, ports, Limits::default());
                }
                s.run(100);
                let far = if v2 {
                    "198.51.100.0/24"
                } else {
                    "2001:db8:a::/48"
                };
                if ext {
                    s.export(1, far, Some(ExportRoute::default()));
                    s.run(20);
                }
                let what = format!("v2 {v2} {kind:?} 停 {down} 秒 {ext}");
                assert_eq!(s.fulls(), [1, 2, 1], "{what}");
                let was: Vec<_> = s.n.iter().map(|n| (n.updates, n.routes.clone())).collect();
                assert_eq!(was[0].1.contains_key(&net(far)), ext, "{what}");
                graceful(&mut s, 1, down);
                let took = until_recovered(&mut s, 1, 130_000);
                assert!(took.is_some_and(|t| t < 60_000), "{what}:{took:?}");
                assert!(said(&s, 1, "Graceful restart finished"), "{what}");
                // 恢复完才把要引入的整张重灌
                s.n[1].p.handle(s.now, Input::FeedBegin);
                if ext {
                    s.export(1, far, Some(ExportRoute::default()));
                }
                s.n[1].p.handle(s.now, Input::FeedEnd);
                s.run(60);
                assert_eq!(s.fulls(), [1, 2, 1], "{what}");
                for i in [0, 2] {
                    assert_eq!(s.n[i].updates, was[i].0, "{what}:第 {i} 台的路由动过");
                }
                for (n, w) in s.n.iter().zip(&was) {
                    assert_eq!(n.routes, w.1, "{what}");
                }
                assert!(
                    !said(&s, 0, "canceled") && !said(&s, 2, "canceled"),
                    "{what}"
                );
                let own = |i: usize| -> BTreeMap<Key, i32> {
                    let l = s.n[i].p.db.iter();
                    l.filter(|(_, e)| e.body.is_some() && lsa_scope(e.key.ty) != S_LINK)
                        .map(|(_, e)| (e.key, e.hdr.sn))
                        .collect()
                };
                assert_eq!(own(0), own(1), "{what}");
                assert_eq!(own(0), own(2), "{what}");
                assert!(s.n[1].p.db.iter().all(|(_, e)| !e.gr_dirty), "{what}");
            }
        }
    }
}

/// 重启后不再引入的外部路由,重灌完就撤。
#[test]
fn externals_not_fed_again_are_withdrawn() {
    let mut s = pair(true, IfaceKind::Ptp, able);
    s.run(30);
    let far = "198.51.100.0/24";
    s.export(0, far, Some(ExportRoute::default()));
    s.run(20);
    graceful(&mut s, 0, 0);
    assert!(until_recovered(&mut s, 0, 60_000).is_some());
    s.run(20);
    assert!(s.n[1].routes.contains_key(&net(far)), "还没重灌,先留着");
    s.n[0].p.handle(s.now, Input::FeedBegin);
    s.n[0].p.handle(s.now, Input::FeedEnd);
    s.run(20);
    assert!(!s.n[1].routes.contains_key(&net(far)));
}

/// 邻居不在了:等满时限才结束。
#[test]
fn a_graceful_restart_gives_up_after_the_grace_period() {
    let mut s = pair(true, IfaceKind::Ptp, |c| {
        able(c);
        c.gr_time = 30;
    });
    s.run(30);
    graceful(&mut s, 0, 0);
    s.n[1].dead = true;
    let took = until_recovered(&mut s, 0, 60_000).unwrap();
    assert!((30_000..34_000).contains(&took), "{took}");
    assert!(said(&s, 0, "Graceful restart ended - grace period expired"));
}

/// 停得太久,邻居已经不等了:照平常重新连上,不会卡住。
#[test]
fn a_restart_after_the_grace_period_still_converges() {
    for v2 in [true, false] {
        let mut s = pair(v2, IfaceKind::Ptp, |c| {
            able(c);
            c.gr_time = 20;
        });
        s.run(60);
        let was = s.n[1].routes.clone();
        graceful(&mut s, 0, 80);
        // v3 的环回口没有链路本地地址,不建接口:只剩直连网段,看不出撤没撤
        assert!(!v2 || s.n[1].routes != was);
        assert!(until_recovered(&mut s, 0, 40_000).is_some());
        s.run(60);
        assert_eq!((s.fulls(), &s.n[1].routes), (vec![1, 1], &was));
    }
}

/// 没写 `graceful restart yes`:两种停法、两种起法发出的东西一模一样。
#[test]
fn without_the_option_nothing_differs() {
    let run = |g: bool| {
        let mut s = pair(true, IfaceKind::Ptp, |_| {});
        s.run(30);
        if g {
            s.n[0].p.shutdown_graceful(s.now);
        } else {
            s.n[0].p.shutdown(s.now);
        }
        let mut out: Vec<String> = vec![];
        while let Some(o) = s.n[0].p.pop_output(s.now) {
            out.push(format!("{o:?}"));
        }
        let c = s.n[0].p.config().clone();
        let make = if g { Ospf::recover } else { Ospf::new };
        let p = make(c, Limits::default(), 7, s.now);
        assert!(!p.recovering());
        out
    };
    assert_eq!(run(true), run(false));
}

/// 开了 BFD:邻居都到 Full 了,新会话没建好就不算恢复完,邻居一直在帮忙。
#[test]
fn a_graceful_restart_waits_for_bfd() {
    let mut s = pair(true, IfaceKind::Ptp, |c| {
        able(c);
        c.areas[0].ifaces[0].bfd = true;
    });
    s.run(60);
    graceful(&mut s, 0, 0);
    // 失联时间 8 秒之内
    s.run(6);
    assert_eq!(s.fulls(), [1, 1]);
    assert!(s.n[0].p.recovering() && s.n[1].p.neighs.values().all(|n| n.gr_active));
    let n = *s.n[0].p.neighs.keys().next().unwrap();
    s.n[0].p.handle(s.now, Input::BfdUp(n));
    assert!(until_recovered(&mut s, 0, 10_000).is_some());
    s.run(5);
    assert!(s.n[1].p.neighs.values().all(|n| !n.gr_active));
}

/// 恢复期里把自己的 LSA 收回来也受库的上限管,已有的一条变大也算;平时只提序号、不存正文的不受限。
#[test]
fn own_lsas_taken_back_count_against_the_limit() {
    for v2 in [true, false] {
        let mut s = pair(v2, IfaceKind::Ptp, |c| {
            able(c);
            c.areas[0].ifaces[0].bfd = true;
        });
        s.check = false;
        s.run(60);
        let me = s.n[0].p.router_id();
        graceful(&mut s, 0, 0);
        s.run(5);
        assert_eq!(s.fulls(), [1, 1]);
        assert!(s.n[0].p.recovering(), "等着 BFD,还在恢复");
        const MAX: usize = 100_000;
        s.n[0].p.limits.lsa_bytes = MAX;
        // 编号不同的几条,都从很小的开始:v2 用外部 LSA,v3 用什么正文都收的路由器信息 LSA
        let ext = |id: u32, sn: i32, len: usize| {
            let mut b = vec![0; len];
            if v2 {
                b[0] = 0xff;
            }
            let h = LsaHdr {
                age: 1,
                type_raw: if v2 { 0x0205 } else { 0xc00c },
                id: if v2 { 0xc633_6400 + id * 256 } else { id },
                rt: me,
                sn,
                checksum: 0,
                length: (HDR + b.len()) as u16,
            };
            let mut x = h.bytes().to_vec();
            x.extend(b);
            x
        };
        for id in 1..=20 {
            forge(&mut s, 4, &update(&[ext(id, SN, 16)]));
        }
        let was = s.n[0].p.db.bytes;
        let own = |s: &Sim| s.n[0].p.db.iter().filter(|(_, e)| e.gr_dirty).count();
        assert!(own(&s) >= 20, "v2={v2} {}", own(&s));
        // 隔过 MinLSArrival,个个改大
        s.run(3);
        for id in 1..=20 {
            forge(&mut s, 4, &update(&[ext(id, SN + 1, 60_000)]));
        }
        let p = &s.n[0].p;
        assert!(p.recovering());
        assert!(p.db.bytes <= MAX, "v2={v2} {} → {}", was, p.db.bytes);
        assert!(p.db.external_bytes <= MAX * 4 / 5, "外部的另有份额");
        assert!(p.stats().lsa_refused >= 19, "{}", p.stats().lsa_refused);

        // 恢复完:库里已经满了,自己的照样能提序号压过去,一个字节也不多存
        let mut s = pair(v2, IfaceKind::Ptp, |_| {});
        s.check = false;
        s.run(30);
        let bytes = s.n[0].p.db.bytes;
        s.n[0].p.limits.lsa_bytes = bytes;
        forge(
            &mut s,
            4,
            &update(&[foreign(v2, me, SN + (1 << 20), 60_000)]),
        );
        let p = &s.n[0].p;
        assert_eq!((p.db.bytes, p.stats().lsa_refused), (bytes, 0), "v2={v2}");
        let sn = p.db.iter().filter(|(_, e)| e.key.rt == me);
        assert_eq!(sn.map(|(_, e)| e.hdr.sn).max(), Some(SN + (1 << 20) + 1));
    }
}

/// 加密认证时重启后序号接着增:邻居不当成重放,路由一条不动。
#[test]
fn a_graceful_restart_with_cryptographic_authentication() {
    for v2 in [true, false] {
        let mut s = pair(v2, IfaceKind::Ptp, |c| {
            able(c);
            c.debug.events = true;
            c.areas[0].ifaces[0].auth = AuthType::Cryptographic;
            let p = Password::new(1, "key", Some(Alg::HmacSha256));
            c.areas[0].ifaces[0].passwords = Arc::new([p]);
        });
        s.n.iter_mut()
            .for_each(|n| n.p.set_wall_base(1_000_000 * S));
        s.run(200);
        let was = (s.n[1].updates, s.n[1].routes.clone());
        let old = s.n[0].p.csn64;
        graceful(&mut s, 0, 5);
        let took = until_recovered(&mut s, 0, 130_000);
        assert!(took.is_some_and(|t| t < 30_000), "v2={v2} {took:?}");
        assert!(said(&s, 0, "Graceful restart finished"), "v2={v2}");
        s.run(30);
        assert_eq!((s.n[1].updates, s.n[1].routes.clone()), was, "v2={v2}");
        assert!(!s.n[1].logs.iter().any(|l| l.0 == Level::Auth), "v2={v2}");
        let new = s.n[0].p.csn64;
        assert!(
            v2 && (old, new) == (0, 0) || old >> 32 > 0 && new > old,
            "{old:x} {new:x}"
        );
    }
}

/// 收回来的 Router-LSA 里写几千条连接、库里有两万条别人的:查一遍恢复进度的时间和连接数、库的大小成正比,
/// 不是两者的乘积。
#[test]
fn checking_recovery_stays_cheap_with_a_big_database() {
    for v2 in [true, false] {
        let mut s = pair(v2, IfaceKind::Ptp, |c| {
            able(c);
            c.areas[0].ifaces[0].bfd = true;
        });
        s.check = false;
        s.run(60);
        let me = s.n[0].p.router_id();
        graceful(&mut s, 0, 0);
        s.run(5);
        assert_eq!(s.fulls(), [1, 1]);
        assert_eq!(s.n[0].p.recovered(), Ok(true));
        for i in 0..20_000 {
            forge(&mut s, 4, &update(&[foreign(v2, FAR + i, SN, 100)]));
            while s.n[0].p.pop_output(s.now).is_some() {}
        }
        // 自己那份里的连接重复几千遍,最后一条的开销不同
        let p = &s.n[0].p;
        let e = p.db.router_lsas(0, me).next().unwrap();
        let (mut h, body) = (e.hdr, e.body.clone().unwrap());
        let step = if v2 { 12 } else { 16 };
        let link = (body[4..].chunks(step)).find(|l| l[if v2 { 8 } else { 0 }] == L_PTP);
        let link = link.unwrap().to_vec();
        let n = 60_000 / step;
        let mut b = body[..4].to_vec();
        if v2 {
            b[2..4].copy_from_slice(&(n as u16).to_be_bytes());
        }
        (0..n).for_each(|_| b.extend(&link));
        h.sn += 1;
        h.length = (HDR + b.len()) as u16;
        let mut l = h.bytes().to_vec();
        l.extend(b);
        s.run(3);
        forge(&mut s, 4, &update(&[l]));
        let p = &s.n[0].p;
        let got = p.db.router_lsas(0, me).next().unwrap();
        assert_eq!(got.body.as_ref().unwrap().len(), 4 + n * step, "没装上");
        let t = std::time::Instant::now();
        assert_eq!(p.recovered(), Ok(true));
        let t = t.elapsed();
        println!("v2={v2} 库里 {} 条,连接 {n} 条:{t:?}", p.db.len());
        assert!(t.as_millis() < 200, "v2={v2} {t:?}");
    }
}
