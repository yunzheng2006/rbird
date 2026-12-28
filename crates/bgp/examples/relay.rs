//! 互通测试用的小路由器:标准库套接字加一张最简单的路由表。
//!
//! 用法:`relay <配置文件> <结果文件>`。配置每行一条 `键=值`,`[会话名]` 开始一个会话。
//! 收到的路由按 `birdc show route all` 的写法存进结果文件;同时把最优的转发给其他会话。
//! 往标准输入写命令:`dump`、`refresh <会话>`、`quit`。

use rbird_bgp::af::Af;
use rbird_bgp::config::*;
use rbird_bgp::*;
use rbird_core::*;
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::{mpsc, Arc};
use std::time::Duration;

struct T;
impl TableInfo for T {
    fn net_type(&self, t: TableId) -> Option<NetType> {
        Some(if t.0 == 1 { NetType::Ip4 } else { NetType::Ip6 })
    }
    fn sorted(&self, _: TableId) -> bool {
        false
    }
    fn default_table(&self, t: NetType) -> Option<TableId> {
        Some(TableId(if t == NetType::Ip4 { 1 } else { 2 }))
    }
}

struct Peer {
    name: String,
    s: Session,
    /// 非动态会话各一条主动、一条被动。
    socks: HashMap<SockId, (TcpStream, Vec<u8>)>,
    infos: Vec<ChannelInfo>,
    rules: Vec<Option<ExportRules>>,
    stale: HashMap<usize, Vec<(Net, RouteSrc)>>,
}

type Key = (Net, u32);

struct Relay {
    peers: Vec<Peer>,
    ifaces: neigh::Ifaces,
    /// 来源(全局编号)→ 路由
    rib: BTreeMap<Key, (usize, usize, RouteSrc, Arc<RouteAttrs>)>,
    srcs: HashMap<(usize, u32), RouteSrc>,
    best: HashMap<Net, u32>,
    /// 本机平滑重启恢复中。
    recovering: bool,
    dials: mpsc::Sender<(usize, SockId, std::io::Result<TcpStream>)>,
}

fn parse(text: &str) -> (HashMap<String, String>, Vec<(String, BgpConfig)>) {
    let mut global = HashMap::new();
    let mut out: Vec<(String, BgpConfig)> = vec![];
    for l in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(n) = l.strip_prefix('[') {
            let c = BgpConfig {
                connect_delay_time: 1,
                error_delay_time_min: 1,
                error_delay_time_max: 2,
                ..Default::default()
            };
            out.push((n.trim_end_matches(']').into(), c));
            continue;
        }
        let (k, v) = l.split_once('=').unwrap_or((l, "1"));
        let Some((_, c)) = out.last_mut() else {
            global.insert(k.into(), v.into());
            continue;
        };
        let n = || v.parse::<u32>().unwrap();
        let on = v == "1";
        let mode = match v {
            "1" => NhMode::All,
            "ibgp" => NhMode::Ibgp,
            "ebgp" => NhMode::Ebgp,
            _ => NhMode::No,
        };
        let last = c.channels.len().wrapping_sub(1);
        match k {
            "local" => c.local_ip = v.parse().ok(),
            "local_as" => c.local_as = n(),
            "remote" => c.remote_ip = v.parse().ok(),
            "remote_as" => c.remote_as = n(),
            "multihop" => c.multihop = Some(n() as u8),
            "direct" => c.multihop = Some(0),
            "rr_client" => c.rr_client = on,
            "rr_cluster_id" => c.rr_cluster_id = n(),
            "rs_client" => c.rs_client = on,
            "as4" => c.enable_as4 = on,
            "hold" => c.hold_time = n(),
            "ext_messages" => c.enable_extended_messages = on,
            "allow_local_as" => c.allow_local_as = Some(n()),
            "allow_med" => c.allow_med = on,
            "confederation" => c.confederation = n(),
            "confederation_member" => c.confederation_member = on,
            "gr" => c.gr_mode = GrMode::Able,
            "gr_time" => c.gr_time = n(),
            "llgr_time" => c.llgr_time = n(),
            "llgr" => c.llgr_mode = Some(GrMode::Able),
            "passive" => c.passive = on,
            "enforce_first_as" => c.enforce_first_as = on,
            "role" => {
                c.local_role = Some(match v {
                    "provider" => Role::Provider,
                    "customer" => Role::Customer,
                    "peer" => Role::Peer,
                    "rs_server" => Role::RsServer,
                    _ => Role::RsClient,
                })
            }
            "channel" => {
                let v6 = v == "ipv6";
                let mut ch = BgpChannelConfig::new(
                    if v6 { Af::IPV6 } else { Af::IPV4 },
                    TableId(1 + v6 as u32),
                );
                ch.import_set = true;
                ch.export_set = true;
                c.channels.push(ch);
            }
            "nh_self" => c.channels[last].next_hop_self = mode,
            "nh_keep" => c.channels[last].next_hop_keep = Some(mode),
            "add_path" => c.channels[last].add_path = n() as u8,
            "ext_nh" => c.channels[last].ext_next_hop = on,
            "aigp" => c.channels[last].aigp = Some(on),
            _ => panic!("不认识的配置 {k}"),
        }
    }
    (global, out)
}

impl Relay {
    fn src(&mut self, p: usize, id: u32) -> RouteSrc {
        let next = self.srcs.len() as u32 + 1;
        *self.srcs.entry((p, id)).or_insert(RouteSrc {
            proto: ProtoId(p as u32 + 1),
            private: id,
            global: next,
        })
    }

    /// 递归下一跳:直连就用它,否则算不可达。
    fn resolve(&self, a: &Arc<RouteAttrs>) -> Arc<RouteAttrs> {
        let Some(r) = &a.recursive else {
            return a.clone();
        };
        let mut b = (**a).clone();
        match neigh::find(&self.ifaces, None, r.via, None) {
            Some(n) if !n.is_local => b.dest = Dest::via(r.ll.unwrap_or(r.via), n.iface),
            _ => b.dest = Dest::Unreachable,
        }
        Arc::new(b)
    }

    fn change(
        &mut self,
        net: Net,
        src: RouteSrc,
        new: Option<(usize, usize, Arc<RouteAttrs>)>,
        now: BTime,
    ) {
        let replaces = match new {
            Some((p, c, a)) => {
                let a = self.resolve(&a);
                self.rib.insert((net, src.global), (p, c, src, a)).is_some()
            }
            None => {
                if self.rib.remove(&(net, src.global)).is_none() {
                    return;
                }
                true
            }
        };
        self.announce(net, Some((src, replaces)), None, now);
    }

    fn route(&self, net: Net, g: u32, now: BTime) -> Option<Route> {
        let (_, _, src, a) = self.rib.get(&(net, g))?;
        Some(Route {
            net,
            src: *src,
            sender: ChannelId(0),
            attrs: a.clone(),
            lastmod: now,
            filtered: false,
        })
    }

    /// 把一个前缀的现状告诉各会话。`only` 给定时只给那个会话的那个通道(完整下发)。
    fn announce(
        &mut self,
        net: Net,
        changed: Option<(RouteSrc, bool)>,
        only: Option<(usize, usize)>,
        now: BTime,
    ) {
        use rbird_bgp::types::select::BgpOps;
        let all: Vec<u32> = self
            .rib
            .range((net, 0)..=(net, u32::MAX))
            .map(|(k, _)| k.1)
            .collect();
        let view = |g: &u32| {
            let (_, _, src, a) = &self.rib[&(net, *g)];
            RouteView {
                src: *src,
                attrs: a,
                dest: &a.dest,
                igp_metric: a.igp_metric,
                pflags: 0,
            }
        };
        let best = all.iter().copied().reduce(|b, x| {
            if BgpOps.better(&view(&x), &view(&b)) {
                x
            } else {
                b
            }
        });
        let old = match best {
            Some(b) => self.best.insert(net, b),
            None => self.best.remove(&net),
        };
        let af = if matches!(net, Net::Ip4(_)) {
            Af::IPV4
        } else {
            Af::IPV6
        };
        if self.recovering {
            return;
        }
        for p in 0..self.peers.len() {
            let Some(ch) = self.peers[p]
                .s
                .config()
                .channels
                .iter()
                .position(|c| c.af == af)
            else {
                continue;
            };
            if only.is_some_and(|o| o != (p, ch)) || self.peers[p].infos.is_empty() {
                continue;
            }
            let any = self.peers[p].infos[ch].export_mode == ExportMode::Any;
            let list: Vec<(Option<u32>, Option<RouteSrc>)> = if any {
                match changed {
                    Some((s, _)) => vec![(
                        self.rib.contains_key(&(net, s.global)).then_some(s.global),
                        Some(s),
                    )],
                    None => all
                        .iter()
                        .map(|g| (Some(*g), Some(self.rib[&(net, *g)].2)))
                        .collect(),
                }
            } else {
                vec![(best, None)]
            };
            for (g, path) in list {
                let rules = self.peers[p].rules[ch].as_ref();
                let new = g
                    .and_then(|g| self.route(net, g, now))
                    .filter(|r| r.attrs.dest != Dest::Unreachable)
                    .filter(|r| rules.is_some_and(|x| x.allows(r)));
                if new.is_none()
                    && (only.is_some() || (old.is_none() && changed.is_none_or(|c| !c.1)))
                {
                    continue;
                }
                let c = RouteChange {
                    net,
                    path,
                    replaces: new.is_none(),
                    new,
                    nh_group: None,
                    pin: None,
                };
                self.peers[p].s.announce(ch, &c);
            }
        }
    }

    fn feed(&mut self, p: usize, ch: usize, initial: bool, now: BTime) {
        self.peers[p].s.feed_begin(ch, initial);
        let v4 = self.peers[p].s.config().channels[ch].af.is_ipv4();
        let mut nets: Vec<Net> = self.rib.keys().map(|k| k.0).collect();
        nets.dedup();
        for n in nets.into_iter().filter(|n| matches!(n, Net::Ip4(_)) == v4) {
            self.announce(n, None, Some((p, ch)), now);
        }
        self.peers[p].s.feed_end(ch);
    }

    fn drop_routes(&mut self, keys: Vec<(Net, RouteSrc)>, now: BTime) {
        for (n, s) in keys {
            self.change(n, s, None, now);
        }
    }
    fn keys(&self, p: usize, ch: usize) -> Vec<(Net, RouteSrc)> {
        let mine = |(_, v): &(&Key, &(usize, usize, RouteSrc, _))| v.0 == p && v.1 == ch;
        self.rib
            .iter()
            .filter(mine)
            .map(|(k, v)| (k.0, v.2))
            .collect()
    }

    fn drain(&mut self, p: usize, now: BTime) -> bool {
        let mut any = false;
        while let Some(o) = self.peers[p].s.poll() {
            any = true;
            match o {
                Output::Log(c, l) => println!("<{c:?}> {l}"),
                Output::Connect(id, sp) => {
                    let tx = self.dials.clone();
                    std::thread::spawn(move || {
                        let a = SocketAddr::new(sp.remote, sp.port);
                        let r = TcpStream::connect_timeout(&a, Duration::from_secs(3));
                        let _ = tx.send((p, id, r));
                    });
                }
                Output::Close(id) => {
                    self.peers[p].socks.remove(&id);
                }
                Output::Established(_, i) => {
                    self.peers[p].rules = (0..i.len())
                        .map(|c| self.peers[p].s.export_rules(c))
                        .collect();
                    self.peers[p].infos = i;
                }
                Output::State(ProtoState::Up) => {
                    for ch in 0..self.peers[p].infos.len() {
                        // 恢复期内先不发:等源会话收完 End-of-RIB,否则对端会提前清掉旧路由
                        if self.peers[p].infos[ch].active && !self.recovering {
                            self.feed(p, ch, true, now);
                        }
                    }
                }
                Output::State(s) => {
                    self.peers[p].infos.clear();
                    if s == ProtoState::Stop {
                        self.peers[p].stale.clear();
                        for ch in 0..self.peers[p].s.config().channels.len() {
                            let k = self.keys(p, ch);
                            self.drop_routes(k, now);
                        }
                    }
                    if s == ProtoState::Down {
                        let i = self.ifaces.clone();
                        self.peers[p].s.start(now, i, false);
                        self.peers[p].s.acquired(now);
                    }
                }
                Output::Routes(b) => {
                    for (n, id) in b.nets {
                        let src = self.src(p, id);
                        if let Some(s) = self.peers[p].stale.get_mut(&b.channel) {
                            s.retain(|x| x.0 != n || x.1 != src);
                        }
                        // 和 rte_validate() 一样不收组播、回环一类的前缀
                        let a = b.attrs.clone().filter(|_| n.is_routable());
                        self.change(n, src, a.map(|a| (p, b.channel, a)), now);
                    }
                }
                Output::Channel(ch, ChannelOp::RefreshBegin) => {
                    let k = self.keys(p, ch);
                    self.peers[p].stale.insert(ch, k);
                }
                Output::Channel(ch, ChannelOp::RefreshEnd) => {
                    let k = self.peers[p].stale.remove(&ch).unwrap_or_default();
                    println!("refresh end: {} stale routes", k.len());
                    self.drop_routes(k, now);
                }
                Output::GrUnlock(_) if self.recovering && self.peers[p].name == "s" => {
                    println!("recovery done");
                    self.recovering = false;
                    for q in 0..self.peers.len() {
                        self.peers[q].s.gr_recovery_done();
                        for ch in 0..self.peers[q].infos.len() {
                            if self.peers[q].infos[ch].active {
                                self.feed(q, ch, true, now);
                            }
                        }
                    }
                }
                Output::Channel(ch, ChannelOp::ModifyStale) => {
                    use rbird_bgp::types::select::BgpOps;
                    let old = self.peers[p].stale.get(&ch).cloned().unwrap_or_default();
                    for (n, src) in old {
                        let Some(v) = self.rib.get(&(n, src.global)) else {
                            continue;
                        };
                        match BgpOps.modify_stale(&v.3) {
                            StaleAction::Keep => {}
                            StaleAction::Drop => self.change(n, src, None, now),
                            StaleAction::Replace(a) => {
                                self.change(n, src, Some((p, ch, Arc::new(a))), now)
                            }
                        }
                    }
                }
                Output::RequestFeed(ch) => self.feed(p, ch, false, now),
                _ => {}
            }
        }
        any
    }

    fn dump(&self, file: &str) {
        let mut o = String::new();
        for ((n, _), (p, _, src, a)) in &self.rib {
            let info = show::route_info(a, &a.dest, a.igp_metric, false);
            o += &format!("{n} {} {} |{info}\n", self.peers[*p].name, src.private);
            if let Some(h) = a.dest.next_hops().first() {
                o += &format!("\tvia {}\n", h.gw.unwrap());
            }
            for e in a.ext.iter() {
                show::show_attr(&e, &mut |_, l| {
                    o += l;
                    o.push('\n');
                });
            }
        }
        let tmp = format!("{file}.tmp");
        std::fs::write(&tmp, o).unwrap();
        std::fs::rename(tmp, file).unwrap();
        println!("dumped {} routes", self.rib.len());
    }
}

fn addr(a: &str, l: u8) -> IfaceAddr {
    let mut a = IfaceAddr::new(a.parse().unwrap(), l, None);
    a.primary = true;
    a
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (g, list) = parse(&std::fs::read_to_string(&args[1]).unwrap());
    let flags = IfaceFlags {
        up: true,
        admin_up: true,
        link_up: true,
        ..Default::default()
    };
    let ifaces: neigh::Ifaces = Arc::new([Arc::new(Iface {
        index: IfIndex(1),
        name: "br0".into(),
        flags,
        addrs: vec![
            addr(&g["addr4"], 24),
            addr(&g["addr6"], 64),
            addr(&g["ll"], 64),
        ],
        ..Default::default()
    })]);
    let rid: std::net::Ipv4Addr = g["router_id"].parse().unwrap();
    let (tx, dialed) = mpsc::channel();
    let mut r = Relay {
        peers: vec![],
        ifaces: ifaces.clone(),
        rib: BTreeMap::new(),
        srcs: HashMap::new(),
        best: HashMap::new(),
        recovering: g.contains_key("recovering"),
        dials: tx,
    };
    let now = BTime::now();
    for (i, (name, mut cf)) in list.into_iter().enumerate() {
        println!("{:?}", cf.finalize(&T).unwrap().warnings);
        let p = SessionParams {
            proto: ProtoId(i as u32 + 1),
            name: name.as_str().into(),
            router_id: RouterId(rid.into()),
            hostname: String::new(),
            vrf: None,
            dynamic_ip: None,
            seed: i as u64 + 1,
            debug: if g.contains_key("debug") {
                0xff
            } else {
                D_EVENTS
            },
            tap: 0,
            tx_cap: g.get("tx_cap").map_or(100_000, |v| v.parse().unwrap()),
            log_rate: 0,
        };
        let mut s = Session::new(p, Arc::new(cf));
        s.start(now, ifaces.clone(), r.recovering);
        s.acquired(now);
        let n = s.config().channels.len();
        r.peers.push(Peer {
            name,
            s,
            socks: HashMap::new(),
            infos: vec![],
            rules: vec![None; n],
            stale: HashMap::new(),
        });
    }
    let listen = |a: &str| {
        let l = TcpListener::bind((a.parse::<IpAddr>().unwrap(), 179)).unwrap();
        l.set_nonblocking(true).unwrap();
        l
    };
    let listeners = [listen(&g["addr4"]), listen(&g["addr6"])];
    let (ctx, cmds) = mpsc::channel();
    std::thread::spawn(move || {
        for l in std::io::stdin().lock().lines().map_while(Result::ok) {
            if ctx.send(l).is_err() {
                break;
            }
        }
    });
    let mut buf = vec![0; 1 << 16];
    loop {
        let now = BTime::now();
        let mut busy = false;
        for l in &listeners {
            let Ok((s, from)) = l.accept() else { continue };
            let local = s.local_addr().unwrap();
            let i = Incoming {
                remote: from.ip(),
                remote_port: from.port(),
                local: local.ip(),
                local_port: local.port(),
                iface: IfIndex(1),
                vrf: IfIndex(0),
            };
            let Some(p) = r.peers.iter().position(|p| p.s.matches(&i).is_some()) else {
                continue;
            };
            if let Accept::Yes(id, _) = r.peers[p].s.accept(now, &i) {
                s.set_nonblocking(true).unwrap();
                let _ = s.set_nodelay(true);
                r.peers[p].socks.insert(id, (s, vec![]));
            }
            busy = true;
        }
        while let Ok((p, id, res)) = dialed.try_recv() {
            match res {
                Ok(s) => {
                    let local = s.local_addr().unwrap().ip();
                    s.set_nonblocking(true).unwrap();
                    let _ = s.set_nodelay(true);
                    r.peers[p].socks.insert(id, (s, vec![]));
                    r.peers[p].s.connected(now, id, local);
                }
                Err(e) => r.peers[p]
                    .s
                    .closed(now, id, e.raw_os_error().unwrap_or(110)),
            }
        }
        for p in 0..r.peers.len() {
            busy |= r.drain(p, now);
            for id in r.peers[p].socks.keys().copied().collect::<Vec<_>>() {
                let mut dead = None;
                {
                    let pr = &mut r.peers[p];
                    let Some((s, out)) = pr.socks.get_mut(&id) else {
                        continue;
                    };
                    if out.is_empty() {
                        pr.s.transmit(now, id, out, 65536);
                    }
                    if !out.is_empty() {
                        match s.write(out) {
                            Ok(n) => {
                                out.drain(..n);
                                busy = true;
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                            Err(e) => dead = e.raw_os_error(),
                        }
                    }
                    match s.read(&mut buf) {
                        Ok(0) => dead = dead.or(Some(0)),
                        Ok(n) => {
                            pr.s.recv(now, id, &buf[..n]);
                            busy = true;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                        Err(e) => dead = dead.or(e.raw_os_error()),
                    }
                    if let Some(e) = dead {
                        pr.s.closed(now, id, e);
                        pr.socks.remove(&id);
                    }
                }
                r.drain(p, now);
            }
            if r.peers[p].s.next_timeout().is_some_and(|t| t <= now) {
                r.peers[p].s.timeout(now, false);
                r.drain(p, now);
            }
        }
        while let Ok(c) = cmds.try_recv() {
            let mut w = c.split_whitespace();
            match w.next() {
                Some("dump") => r.dump(&args[2]),
                Some("refresh") => {
                    let n = w.next().unwrap();
                    let p = r.peers.iter().position(|p| p.name == n).unwrap();
                    println!("refresh {}", r.peers[p].s.request_refresh(now, 0));
                }
                Some("show") => {
                    for p in &mut r.peers {
                        println!("{} {}", p.name, p.s.status());
                        let i = p.s.info(now);
                        show::show_proto(&i, &mut |c, l| println!("{c}-{l}"));
                        for c in &i.channels {
                            show::show_channel(c, &|t| format!("t{}", t.0), &mut |c, l| {
                                println!("{c}-{l}")
                            });
                        }
                    }
                }
                Some("quit") => return,
                _ => {}
            }
        }
        let _ = std::io::stdout().flush();
        if !busy {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}
