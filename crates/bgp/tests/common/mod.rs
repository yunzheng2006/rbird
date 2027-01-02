//! 两个会话面对面跑的模拟网络:没有套接字,时间自己推进。
#![allow(dead_code)]

use rbird_bgp::af::Af;
use rbird_bgp::config::*;
use rbird_bgp::*;
use rbird_core::*;
use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;

pub struct T;
impl TableInfo for T {
    fn net_type(&self, t: TableId) -> Option<NetType> {
        [
            None,
            Some(NetType::Ip4),
            Some(NetType::Ip6),
            Some(NetType::Flow4),
            Some(NetType::Flow6),
            Some(NetType::Vpn4),
            Some(NetType::Vpn6),
        ]
        .get(t.index())
        .copied()
        .flatten()
    }
    fn sorted(&self, _: TableId) -> bool {
        false
    }
    fn default_table(&self, t: NetType) -> Option<TableId> {
        match t {
            NetType::Ip4 => Some(TableId(1)),
            NetType::Ip6 => Some(TableId(2)),
            _ => None,
        }
    }
}

pub fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}
pub fn net(s: &str) -> Net {
    let (a, l) = s.split_once('/').unwrap();
    let l = l.parse().unwrap();
    match ip(a) {
        IpAddr::V4(a) => Net::Ip4(Prefix4::masked(a, l).unwrap()),
        IpAddr::V6(a) => Net::Ip6(Prefix6::masked(a, l).unwrap()),
    }
}

pub fn channel(af: Af) -> BgpChannelConfig {
    // 单播 1、2,flow 3、4,VPN 5、6
    let kind = if af.is_flow() {
        2
    } else {
        4 * (af.safi() == 128) as u32
    };
    let t = if af.is_ipv4() { 1 } else { 2 };
    let mut c = BgpChannelConfig::new(af, TableId(t + kind));
    c.import_set = true;
    c.export_set = true;
    c
}

pub const A: usize = 0;
pub const B: usize = 1;

pub fn iface(host: usize, link: bool) -> Arc<[Arc<Iface>]> {
    let n = host + 1;
    let mut addrs = vec![
        IfaceAddr::new(ip(&format!("192.0.2.{n}")), 24, None),
        IfaceAddr::new(ip(&format!("2001:db8::{n}")), 64, None),
        IfaceAddr::new(ip(&format!("fe80::{n}")), 64, None),
    ];
    addrs.iter_mut().for_each(|a| a.primary = true);
    let flags = IfaceFlags {
        up: true,
        admin_up: true,
        link_up: link,
        ..Default::default()
    };
    Arc::new([Arc::new(Iface {
        index: IfIndex(1),
        name: "eth0".into(),
        flags,
        addrs,
        ..Default::default()
    })])
}

/// A 在 192.0.2.1、B 在 192.0.2.2 的一对配置。
pub fn config(host: usize, asns: [u32; 2]) -> BgpConfig {
    BgpConfig {
        local_as: asns[host],
        remote_as: asns[1 - host],
        remote_ip: Some(ip(&format!("192.0.2.{}", 2 - host))),
        local_ip: Some(ip(&format!("192.0.2.{}", host + 1))),
        connect_delay_time: 1,
        channels: vec![channel(Af::IPV4)],
        ..Default::default()
    }
}

/// 一端:会话加上它看到的一切。
pub struct Node {
    pub s: Session,
    pub state: ProtoState,
    pub sock: Option<SockId>,
    pub rib: BTreeMap<(String, u32), Arc<RouteAttrs>>,
    /// 刷新开始后还没重新出现的。
    pub stale: Option<Vec<(String, u32)>>,
    pub log: Vec<String>,
    pub feeds: Vec<usize>,
    pub ops: Vec<ChannelOp>,
    pub disabled: bool,
    pub infos: Vec<ChannelInfo>,
    pub ups: usize,
    pub recovered: usize,
    pub resent: Vec<Resent>,
    /// 正在连:对方还没应答。
    dialing: Option<SockId>,
    inbox: VecDeque<u8>,
}

pub struct Pair {
    pub now: BTime,
    pub n: [Node; 2],
    /// 断网:连接请求没有回应。
    pub cut: bool,
    /// 单向堵塞:这一端不读。
    pub no_read: [bool; 2],
    /// 收件缓冲上限,相当于 TCP 窗口。
    pub window: usize,
    pub auto_restart: bool,
}

pub fn session(host: usize, cf: BgpConfig) -> Session {
    session_with(host, cf, |_| {})
}
pub fn session_with(host: usize, mut cf: BgpConfig, f: impl Fn(&mut SessionParams)) -> Session {
    cf.finalize(&T).unwrap();
    let mut p = SessionParams {
        proto: ProtoId(host as u32 + 1),
        name: ["a", "b"][host].into(),
        router_id: RouterId(0x0a000001 + host as u32),
        hostname: String::new(),
        vrf: None,
        dynamic_ip: None,
        seed: host as u64 + 7,
        debug: 0xff,
        tap: 0,
        tx_cap: 200_000,
        log_rate: session::DEFAULT_LOG_RATE,
    };
    f(&mut p);
    Session::new(p, Arc::new(cf))
}

impl Pair {
    pub fn new(a: BgpConfig, b: BgpConfig) -> Pair {
        let node = |h: usize, cf| Node {
            s: session(h, cf),
            state: ProtoState::Down,
            sock: None,
            rib: BTreeMap::new(),
            stale: None,
            log: vec![],
            feeds: vec![],
            ops: vec![],
            disabled: false,
            infos: vec![],
            ups: 0,
            recovered: 0,
            resent: vec![],
            dialing: None,
            inbox: VecDeque::new(),
        };
        let mut p = Pair {
            now: BTime(1_000_000),
            n: [node(A, a), node(B, b)],
            cut: false,
            no_read: [false; 2],
            window: 1 << 16,
            auto_restart: true,
        };
        for h in [A, B] {
            p.up(h, false);
        }
        p
    }
    pub fn up(&mut self, h: usize, gr: bool) {
        self.n[h].s.start(self.now, iface(h, true), gr);
        self.n[h].s.acquired(self.now);
        self.drain(h);
    }

    /// 处理一端的输出。
    pub fn drain(&mut self, h: usize) {
        while let Some(o) = self.n[h].s.poll() {
            let now = self.now;
            match o {
                Output::State(s) => {
                    self.n[h].state = s;
                    if s == ProtoState::Up {
                        self.n[h].ups += 1;
                    }
                    if s == ProtoState::Stop || s == ProtoState::Down {
                        self.n[h].rib.clear();
                        self.n[h].stale = None;
                    }
                    if s == ProtoState::Down && self.auto_restart && !self.n[h].disabled {
                        self.n[h].s.start(now, iface(h, true), false);
                        self.n[h].s.acquired(now);
                    }
                }
                Output::Disabled => self.n[h].disabled = true,
                Output::Connect(id, spec) => {
                    assert_eq!(spec.remote, ip(&format!("192.0.2.{}", 2 - h)));
                    self.n[h].dialing = Some(id);
                }
                Output::Close(id) => {
                    if self.n[h].dialing == Some(id) {
                        self.n[h].dialing = None;
                    }
                    if self.n[h].sock == Some(id) {
                        self.n[h].sock = None;
                        self.n[h].inbox.clear();
                        let o = 1 - h;
                        // 对端先读完在途的数据,再看到关闭
                        self.deliver(o, usize::MAX);
                        if let Some(p) = self.n[o].sock.take() {
                            self.n[o].s.closed(now, p, 0);
                            self.drain(o);
                        }
                    }
                }
                Output::Routes(b) => {
                    for (n, id) in b.nets {
                        let k = (n.to_string(), id);
                        if let Some(s) = &mut self.n[h].stale {
                            s.retain(|x| *x != k);
                        }
                        match &b.attrs {
                            Some(a) => self.n[h].rib.insert(k, a.clone()),
                            None => self.n[h].rib.remove(&k),
                        };
                    }
                }
                Output::Channel(_, op) => {
                    let n = &mut self.n[h];
                    n.ops.push(op);
                    match op {
                        ChannelOp::RefreshBegin => n.stale = Some(n.rib.keys().cloned().collect()),
                        ChannelOp::RefreshEnd => {
                            for k in n.stale.take().unwrap_or_default() {
                                n.rib.remove(&k);
                            }
                        }
                        _ => {}
                    }
                }
                Output::Established(_, i) => self.n[h].infos = i,
                Output::RequestFeed(c) => self.n[h].feeds.push(c),
                Output::Recovered(_) => self.n[h].recovered += 1,
                Output::Resent(_, r) => self.n[h].resent.push(r),
                Output::Log(_, l) => self.n[h].log.push(l),
                _ => {}
            }
        }
    }

    fn deliver(&mut self, h: usize, max: usize) {
        if let Some(s) = self.n[h].sock {
            let n = self.n[h].inbox.len().min(max);
            if n > 0 {
                let d: Vec<u8> = self.n[h].inbox.drain(..n).collect();
                // 切碎了喂,顺带测重组
                for c in d.chunks(777) {
                    self.n[h].s.recv(self.now, s, c);
                }
                self.drain(h);
            }
        }
    }

    /// 往这一端塞一条现成的报文,当是对端发来的。
    pub fn inject(&mut self, h: usize, ty: u8, body: &[u8]) {
        let i = &mut self.n[h].inbox;
        i.extend([0xff; 16]);
        i.extend((body.len() as u16 + 19).to_be_bytes());
        i.push_back(ty);
        i.extend(body);
    }

    /// 把能做的都做完,时间不动。返回有没有进展。
    pub fn step(&mut self) -> bool {
        let mut any = false;
        for h in [A, B] {
            let o = 1 - h;
            if let Some(id) = self.n[h].dialing.filter(|_| !self.cut) {
                self.n[h].dialing = None;
                any = true;
                let i = Incoming {
                    remote: ip(&format!("192.0.2.{}", h + 1)),
                    remote_port: 40000,
                    local: ip(&format!("192.0.2.{}", o + 1)),
                    local_port: 179,
                    iface: IfIndex(1),
                    vrf: IfIndex(0),
                };
                // 模拟只支持一条连接:对方也在连就先放掉对方那条
                let busy = self.n[o].sock.is_some() || self.n[o].state == ProtoState::Down;
                match if busy {
                    Accept::No
                } else {
                    self.n[o].s.accept(self.now, &i)
                } {
                    Accept::Yes(sid, _) => {
                        self.drain(o);
                        if let Some(old) = self.n[h].sock.replace(id) {
                            self.n[h].s.closed(self.now, old, 0);
                        }
                        self.n[o].sock = Some(sid);
                        self.n[h].inbox.clear();
                        self.n[o].inbox.clear();
                        self.n[h]
                            .s
                            .connected(self.now, id, ip(&format!("192.0.2.{}", h + 1)));
                    }
                    _ => {
                        self.drain(o);
                        self.n[h].s.closed(self.now, id, 111);
                    }
                }
                self.drain(h);
            }
            if let (Some(s), true) = (self.n[h].sock, self.n[o].inbox.len() < self.window) {
                let mut buf = vec![];
                self.n[h].s.transmit(self.now, s, &mut buf, 4096);
                if !buf.is_empty() && !self.cut {
                    any = true;
                    self.n[o].inbox.extend(buf);
                }
                self.drain(h);
            }
            if !self.no_read[h] && !self.n[h].inbox.is_empty() {
                let (max, _) = match self.n[h].sock {
                    Some(s) => self.n[h].s.read_budget(self.now, s),
                    None => (0, None),
                };
                if max > 0 {
                    any = true;
                    self.deliver(h, max.min(16384));
                }
            }
        }
        any
    }

    /// 跑 `secs` 秒。
    pub fn run(&mut self, secs: i64) {
        self.run_us(secs * 1_000_000);
    }
    pub fn run_us(&mut self, us: i64) {
        let end = self.now.0 + us;
        loop {
            while self.step() {}
            let next = [A, B]
                .iter()
                .filter_map(|h| {
                    let budget = self.n[*h].sock.and_then(|s| {
                        let has = !self.n[*h].inbox.is_empty() && !self.no_read[*h];
                        has.then(|| self.n[*h].s.read_budget(self.now, s).1)
                            .flatten()
                    });
                    [self.n[*h].s.next_timeout(), budget]
                        .into_iter()
                        .flatten()
                        .min()
                })
                .min();
            match next {
                Some(t) if t.0 <= end => self.now = BTime(t.0.max(self.now.0)),
                _ => break,
            }
            for h in [A, B] {
                let pending = !self.n[h].inbox.is_empty();
                self.n[h].s.timeout(self.now, pending);
                self.drain(h);
            }
        }
        self.now = BTime(end);
    }

    pub fn establish(a: BgpConfig, b: BgpConfig) -> Pair {
        let mut p = Pair::new(a, b);
        p.run(5);
        assert!(p.is_up(), "{:#?}\n{:#?}", p.n[A].log, p.n[B].log);
        p
    }
    pub fn is_up(&self) -> bool {
        self.n.iter().all(|n| n.state == ProtoState::Up)
    }

    /// 从 `h` 发布一条(当作来自静态协议)。
    pub fn announce(&mut self, h: usize, ch: usize, n: &str, r: Option<RouteAttrs>, path: u32) {
        self.announce_net(h, ch, net(n), r, path);
    }
    pub fn announce_net(
        &mut self,
        h: usize,
        ch: usize,
        net: Net,
        r: Option<RouteAttrs>,
        path: u32,
    ) {
        let c = self.change_net(h, ch, net, r, path);
        self.n[h].s.announce(ch, &c);
        self.drain(h);
    }
    /// 同上,只造出这条变化。
    pub fn change(
        &self,
        h: usize,
        ch: usize,
        n: &str,
        r: Option<RouteAttrs>,
        path: u32,
    ) -> RouteChange {
        self.change_net(h, ch, net(n), r, path)
    }
    fn change_net(
        &self,
        h: usize,
        ch: usize,
        net: Net,
        r: Option<RouteAttrs>,
        path: u32,
    ) -> RouteChange {
        let src = RouteSrc {
            proto: ProtoId(99),
            private: path,
            global: path + 1,
        };
        let new = r.map(|a| Route {
            net,
            src,
            sender: ChannelId(0),
            attrs: Arc::new(a),
            lastmod: self.now,
            filtered: false,
        });
        let any = self.n[h].infos[ch].export_mode == ExportMode::Any;
        RouteChange {
            net,
            path: any.then_some(src),
            replaces: new.is_none(),
            new,
            nh_group: None,
            pin: None,
        }
    }
    pub fn logged(&self, h: usize, s: &str) -> bool {
        self.n[h].log.iter().any(|l| l.contains(s))
    }
}

pub fn static_route() -> RouteAttrs {
    RouteAttrs::new(RtsSource::Static, Dest::Blackhole, 200)
}
