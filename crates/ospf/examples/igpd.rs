//! 只有 OSPF 和 BFD 的小守护进程,用来和官方 bird 互通、对拍、压测。不写内核路由。
//!
//! `igpd <bird.conf> <控制套接字>`:与 bird 用同一份配置;只看其中的 OSPF 与 BFD,过滤器不执行。
//! 控制口每次连接收一行命令,回应若干行后关闭:
//! `show ospf neighbors|interface|topology [all]|state [all]|lsadb [实例]`、`show ospf [实例]`、
//! `show bfd sessions [all]`、`routes`、`stats`、`configure`、`export <实例> <网段> [m1]`、
//! `withdraw <实例> <网段>`、`down`。
//!
//! 线程与正式守护进程的安排一致:每个 OSPF 实例一个、BFD 一个(都是关键线程),
//! 路由计算单独一个,主线程管接口与控制口。

use rbird_bfd as bfd;
use rbird_bfd::ifs::net_of;
use rbird_bfd::util::{Lateness, Level};
use rbird_core::time::BTime;
use rbird_core::{IfIndex, IfaceEvent, Net};
use rbird_ospf::config::*;
use rbird_ospf::*;
use rbird_sys::event::*;
use rbird_sys::fd::Af as SysAf;
use rbird_sys::iface::{IfaceNotice, Monitor, Snapshot};
use rbird_sys::sock::*;
use rbird_sys::thread::{lock_stack, spawn, Class, SchedPolicy};
use std::collections::{BTreeMap, HashMap};
use std::io::ErrorKind;
use std::net::IpAddr;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;

type Res<T> = Result<T, String>;

// ---- 配置 ----

struct Conf {
    ospf: Vec<OspfConfig>,
    bfd: Option<bfd::BfdConfig>,
}

fn load(path: &str) -> Res<Conf> {
    let c = rbird_conf::parse(path).map_err(|e| e.to_string())?;
    let rid = c.router_id.ok_or("要写 router id")?;
    let mut r = Conf {
        ospf: vec![],
        bfd: None,
    };
    for p in c.protos.iter().filter(|p| !p.disabled) {
        match p.kind {
            rbird_conf::ProtoKind::Ospf(_) => {
                let id = p.router_id.unwrap_or(rid);
                let mut o = rbird_ospf::from_conf::config(p, id, None)?;
                if std::env::var_os("FAST_SPF").is_some() {
                    o.fast_spf = Some(FastSpf::default());
                }
                r.ospf.push(o);
            }
            rbird_conf::ProtoKind::Bfd(_) => r.bfd = bfd::from_conf::config(p, None),
            _ => {}
        }
    }
    Ok(r)
}

// ---- 线程之间的消息 ----

enum OMsg {
    Iface(IfaceEvent),
    Spf(Box<SpfJob>),
    BfdDown(NeighId),
    Export(Net, Option<ExportRoute>),
    Conf(Arc<OspfConfig>),
    Cmd(String, Sender<String>),
    Down(Sender<()>),
}

enum BMsg {
    Cmd(bfd::Command),
    Conf(Arc<bfd::BfdConfig>),
    Show(bool, Sender<String>),
    Stats(Sender<String>),
}

fn log(l: Level, m: &str) {
    let t = wall(BTime::now());
    eprintln!("{t} <{}> {m}", l.as_str());
}

fn wall_base() -> i64 {
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    d.map_or(0, |d| d.as_micros() as i64) - BTime::now().0
}

fn wall(t: BTime) -> String {
    rbird_sys::log::format_time("%T.%3f", wall_base() + t.0)
}

fn af(a: IpAddr) -> SysAf {
    if a.is_ipv4() {
        SysAf::V4
    } else {
        SysAf::V6
    }
}

fn late(n: &str, l: &Lateness) -> String {
    format!(
        "{n}: 次数 {} 中位 {} p99 {} p99.9 {} 最大 {} 微秒\n",
        l.count,
        l.quantile(0.5),
        l.quantile(0.99),
        l.quantile(0.999),
        l.max_us
    )
}

// ---- OSPF 线程 ----

struct OspfThread {
    p: Ospf,
    idx: u64,
    r: Reactor<OMsg>,
    socks: HashMap<IfaceId, (DgramSocket, SocketSpec)>,
    names: BTreeMap<IfIndex, String>,
    spf: Sender<(u64, Box<SpfJob>)>,
    bfd: Option<Mailbox<BMsg>>,
    routes: BTreeMap<Net, OspfRoute>,
}

impl OspfThread {
    fn open(&self, s: &SocketSpec) -> std::io::Result<DgramSocket> {
        let name = self.names.get(&s.ifindex).cloned();
        let o = DgramOpts {
            common: SockOpts {
                bind_dev: name,
                ttl: Some(s.ttl),
                tos: Some(s.tos),
                priority: Some(s.priority),
                ..Default::default()
            },
            want_dst: true,
            want_ttl: s.want_ttl,
            rcvbuf: 1 << 20,
            ..Default::default()
        };
        let k = DgramSocket::raw(af(s.local), 89, &o)?;
        if s.kernel_checksum {
            k.set_ipv6_checksum(12)?;
        }
        if s.broadcast {
            k.set_broadcast()?;
        }
        if let Some(g) = s.join {
            k.setup_multicast(s.ifindex, s.ttl)?;
            k.join_group(g, s.ifindex)?;
        }
        Ok(k)
    }

    fn outputs(&mut self) {
        while let Some(o) = self.p.pop_output(BTime::now()) {
            match o {
                Output::Open(s) => {
                    let iface = s.iface;
                    let r = self.open(&s).and_then(|k| {
                        self.r.register(&k, Token(iface.0 as u64), Interest::READ)?;
                        self.socks.insert(iface, (k, s));
                        Ok(())
                    });
                    let result = r.map_err(|e| e.to_string());
                    let i = Input::SocketReady { iface, result };
                    self.p.handle(BTime::now(), i);
                }
                Output::Close(i) => {
                    if let Some((k, _)) = self.socks.remove(&i) {
                        let _ = self.r.deregister(&k);
                    }
                }
                Output::KernelChecksum(i, on) => {
                    if let Some((k, _)) = self.socks.get(&i) {
                        let _ = k.set_ipv6_checksum(if on { 12 } else { -1 });
                    }
                }
                Output::JoinDr(i, g) | Output::LeaveDr(i, g) => {
                    let join = matches!(o, Output::JoinDr(..));
                    if let Some((k, s)) = self.socks.get(&i) {
                        let r = if join {
                            k.join_group(g, s.ifindex)
                        } else {
                            k.leave_group(g, s.ifindex)
                        };
                        if let Err(e) = r {
                            log(Level::Error, &e.to_string());
                        }
                    }
                }
                Output::Send { iface, dst, data } => {
                    if let Some((k, s)) = self.socks.get(&iface) {
                        if let Err(e) = k.send_to(&data, dst, 0, Some(s.local), s.ifindex) {
                            if e.kind() != ErrorKind::WouldBlock {
                                log(Level::Error, &format!("发送到 {dst}:{e}"));
                            }
                        }
                    }
                    self.p.recycle(data);
                }
                Output::BfdAdd {
                    neigh,
                    addr,
                    local,
                    ifindex,
                } => {
                    if let Some(b) = &self.bfd {
                        let c = bfd::Command::Request {
                            id: bfd::ReqId(self.idx << 32 | neigh.0 as u64),
                            addr,
                            local,
                            iface: Some(ifindex),
                            opts: Default::default(),
                        };
                        let _ = b.try_send(Lane::Control, BMsg::Cmd(c));
                    }
                }
                Output::BfdDel(n) => {
                    if let Some(b) = &self.bfd {
                        let id = bfd::ReqId(self.idx << 32 | n.0 as u64);
                        let c = bfd::Command::Cancel(id);
                        let _ = b.try_send(Lane::Control, BMsg::Cmd(c));
                    }
                }
                Output::RunSpf(j) => {
                    let _ = self.spf.send((self.idx, j));
                }
                Output::Log(l, m) => log(l, &m),
            }
        }
        while let Some((n, r)) = self.p.next_route() {
            match r {
                Some(r) => self.routes.insert(n, r),
                None => self.routes.remove(&n),
            };
        }
    }

    fn cmd(&mut self, c: &str) -> String {
        let mut s = String::new();
        let mut w = |_: u16, l: &str| {
            s += l;
            s.push('\n');
        };
        let now = BTime::now();
        match c {
            "" => self.p.show(&mut w),
            "neighbors" => self.p.show_neighbors(None, now, &mut w),
            "interface" => self.p.show_interface(None, &mut w),
            "topology" => self.p.show_topology(false, &mut w),
            "topology all" => self.p.show_topology(true, &mut w),
            "state" => self.p.show_state(false, &mut w),
            "state all" => self.p.show_state(true, &mut w),
            "lsadb" => self.p.show_lsadb(&Default::default(), &mut w),
            "routes" => {
                for (n, r) in &self.routes {
                    let info = route_info(&r.to_attrs(150));
                    for h in &r.nexthops {
                        let i = self.names.get(&h.iface).map_or("?", |n| n);
                        let gw = h.gw.map_or("-".into(), |g| g.to_string());
                        w(0, &format!("{n} {info} {gw} {i} {}", h.weight + 1));
                    }
                }
            }
            "stats" => {
                let t = self.p.stats();
                let l = late(
                    &format!("{} hello 迟到", self.p.config().name),
                    &t.hello_late,
                );
                w(0, l.trim_end());
                w(
                    0,
                    &format!(
                        "收 {} 发 {} 计算 {} 次 最长 {} 微秒 拒收 LSA {}",
                        t.rx, t.tx, t.spf_runs, t.spf_max_us, t.lsa_refused
                    ),
                );
                self.p.reset_late();
            }
            x => w(0, &format!("不认识:{x}")),
        }
        s
    }

    fn run(mut self) {
        let _ = lock_stack(128 * 1024);
        self.p.set_wall_base(wall_base());
        let mut ev = Vec::new();
        let mut buf = vec![0u8; 65536];
        loop {
            self.p.poll(BTime::now());
            self.outputs();
            match self.p.next_deadline() {
                Some(t) => self.r.timers.set(TimerId(0), t),
                None => self.r.timers.cancel(TimerId(0)),
            }
            ev.clear();
            if self.r.poll(&mut ev).is_err() {
                continue;
            }
            for e in ev.drain(..) {
                let now = BTime::now();
                match e {
                    Event::Io { token, .. } => {
                        let id = IfaceId(token.0 as u32);
                        for _ in 0..32 {
                            let Some((k, _)) = self.socks.get(&id) else {
                                break;
                            };
                            match k.recv(&mut buf) {
                                Ok(x) => {
                                    let r = Rx {
                                        iface: id,
                                        src: x.src,
                                        dst: x.dst.unwrap_or(x.src),
                                        ttl: x.ttl,
                                        data: &buf[x.start..x.end],
                                    };
                                    self.p.rx(now, r);
                                }
                                Err(e) if e.kind() == ErrorKind::InvalidData => {}
                                Err(_) => break,
                            }
                        }
                    }
                    Event::Msg(OMsg::Iface(i)) => {
                        if let IfaceEvent::Update(i) = &i {
                            self.names.insert(i.index, i.name.clone());
                        }
                        self.p.handle(now, Input::Iface(i));
                    }
                    Event::Msg(OMsg::Spf(j)) => self.p.handle(now, Input::SpfDone(j)),
                    Event::Msg(OMsg::BfdDown(n)) => self.p.handle(now, Input::BfdDown(n)),
                    Event::Msg(OMsg::Export(net, route)) => {
                        self.p.handle(now, Input::Export { net, route })
                    }
                    Event::Msg(OMsg::Conf(c)) => {
                        if !self.p.reconfigure(now, c) {
                            log(Level::Error, "这次改动要重启实例,没有执行");
                        }
                    }
                    Event::Msg(OMsg::Cmd(c, tx)) => {
                        let _ = tx.send(self.cmd(&c));
                    }
                    Event::Msg(OMsg::Down(tx)) => {
                        self.p.shutdown(now);
                        self.outputs();
                        let _ = tx.send(());
                        return;
                    }
                    _ => {}
                }
            }
        }
    }
}

// ---- BFD 线程 ----

struct BfdThread {
    b: bfd::Bfd,
    r: Reactor<BMsg>,
    rx: Vec<DgramSocket>,
    tx: HashMap<bfd::SockId, (DgramSocket, bfd::TxSocket)>,
    names: BTreeMap<IfIndex, String>,
    ospf: Vec<Mailbox<OMsg>>,
}

impl BfdThread {
    fn outputs(&mut self) {
        while let Some(o) = self.b.pop_output() {
            match o {
                bfd::Output::Open(s) => {
                    let o = DgramOpts {
                        common: SockOpts {
                            bind_dev: s.iface.and_then(|i| self.names.get(&i).cloned()),
                            scope: s.iface.unwrap_or_default(),
                            ttl: s.ttl,
                            tos: Some(0xc0),
                            priority: Some(7),
                            ..Default::default()
                        },
                        bind: Some(s.local),
                        ..Default::default()
                    };
                    let from = 49152 + (BTime::now().0 % 16000) as u16;
                    match DgramSocket::udp_port_range(af(s.local), 49152, 65535, from, &o) {
                        Ok(k) => {
                            self.tx.insert(s.id, (k, s));
                        }
                        Err(e) => log(Level::Error, &format!("BFD 套接字:{e}")),
                    }
                }
                bfd::Output::Close(i) => {
                    self.tx.remove(&i);
                }
                bfd::Output::Send { sock, dst, pkt } => {
                    if let Some((k, s)) = self.tx.get(&sock) {
                        let ix = s.iface.unwrap_or_default();
                        let _ = k.send_to(pkt.bytes(), dst, s.dport, Some(s.local), ix);
                    }
                }
                bfd::Output::Notify(e) => {
                    if e.down {
                        let n = NeighId(e.id.0 as u32);
                        if let Some(m) = self.ospf.get((e.id.0 >> 32) as usize) {
                            let _ = m.try_send(Lane::Control, OMsg::BfdDown(n));
                        }
                    }
                }
                bfd::Output::Log(l, m) => log(l, &m),
            }
        }
    }

    fn run(mut self) {
        let _ = lock_stack(128 * 1024);
        self.b.set_wall_base(wall_base());
        for (i, s) in self.rx.iter().enumerate() {
            let _ = self.r.register(s, Token(i as u64), Interest::READ);
        }
        let mut ev = Vec::with_capacity(64);
        let mut buf = [0u8; 256];
        loop {
            self.outputs();
            match self.b.next_deadline() {
                Some(t) => self.r.timers.set(TimerId(0), t),
                None => self.r.timers.cancel(TimerId(0)),
            }
            ev.clear();
            if self.r.poll(&mut ev).is_err() {
                continue;
            }
            for e in ev.drain(..) {
                let now = BTime::now();
                match e {
                    Event::Msg(BMsg::Cmd(c)) => {
                        if let bfd::Command::Iface(IfaceEvent::Update(i)) = &c {
                            self.names.insert(i.index, i.name.clone());
                        }
                        self.b.command(now, c);
                    }
                    Event::Msg(BMsg::Conf(c)) => {
                        self.b.reconfigure(now, c);
                    }
                    Event::Msg(BMsg::Show(all, tx)) => {
                        let mut s = format!("{}:\n", self.b.config().name);
                        if !all {
                            s = s + bfd::TABLE_HEADER + "\n";
                        }
                        for i in self.b.sessions(&Default::default(), now) {
                            let t = wall(i.since);
                            let name = i.iface.and_then(|x| self.names.get(&x));
                            let name = name.map_or("?", |n| n);
                            let l = if all {
                                i.detail(name, &t)
                            } else {
                                vec![i.line(name, &t)]
                            };
                            s = s + &l.join("\n") + "\n";
                        }
                        let _ = tx.send(s);
                    }
                    Event::Msg(BMsg::Stats(tx)) => {
                        let t = self.b.stats();
                        let s =
                            late("BFD 发送迟到", &t.tx_late) + &late("BFD 超时迟到", &t.hold_late);
                        let _ = tx.send(format!("{s}收 {} 发 {} 坏 {}\n", t.rx, t.tx, t.rx_bad));
                        self.b.reset_stats();
                    }
                    _ => {}
                }
                self.outputs();
            }
            // 先读空套接字,再判超时
            for (n, s) in self.rx.iter().enumerate() {
                while let Ok(x) = s.recv(&mut buf) {
                    let r = bfd::Rx {
                        multihop: n >= 2,
                        iface: x.ifindex,
                        src: x.src,
                        ttl: x.ttl,
                        data: &buf[x.start..x.end],
                    };
                    self.b.rx(BTime::now(), r);
                }
            }
            self.b.poll(BTime::now());
        }
    }
}

// ---- 主线程 ----

struct Main {
    conf: String,
    ospf: Vec<(String, Mailbox<OMsg>)>,
    bfd: Option<Mailbox<BMsg>>,
}

fn ask<M>(m: &Mailbox<M>, f: impl FnOnce(Sender<String>) -> M) -> String {
    let (tx, rx): (_, Receiver<String>) = channel();
    let _ = m.send_wait(Lane::Control, f(tx));
    rx.recv_timeout(std::time::Duration::from_secs(5))
        .unwrap_or("没有回应\n".into())
}

impl Main {
    fn command(&self, l: &str) -> String {
        let w: Vec<&str> = l.split_whitespace().collect();
        match w[..] {
            ["show", "bfd", "sessions", ..] => match &self.bfd {
                Some(b) => ask(b, |t| BMsg::Show(w.contains(&"all"), t)),
                None => String::new(),
            },
            ["show", "ospf", ref rest @ ..] => {
                let named = |x: &&str| self.ospf.iter().any(|o| o.0 == **x);
                let inst = rest.iter().find(|x| named(x));
                let c: Vec<&str> = rest.iter().filter(|x| !named(x)).copied().collect();
                self.each(inst.copied(), &c.join(" "))
            }
            ["routes", ref rest @ ..] => self.each(rest.first().copied(), "routes"),
            ["stats"] => {
                let b = self.bfd.as_ref().map(|b| ask(b, BMsg::Stats));
                self.each(None, "stats") + &b.unwrap_or_default()
            }
            ["configure"] => match load(&self.conf) {
                Err(e) => e + "\n",
                Ok(c) => {
                    for (o, m) in c.ospf.into_iter().zip(&self.ospf) {
                        let _ = m.1.send_wait(Lane::Control, OMsg::Conf(Arc::new(o)));
                    }
                    if let (Some(b), Some(m)) = (c.bfd, &self.bfd) {
                        let _ = m.send_wait(Lane::Control, BMsg::Conf(Arc::new(b)));
                    }
                    "Reconfigured\n".into()
                }
            },
            ["export" | "withdraw", inst, net, ref rest @ ..] => {
                let n = net
                    .split_once('/')
                    .and_then(|(a, l)| net_of(a.parse().ok()?, l.parse().ok()?));
                let (Some(n), Some(o)) = (n, self.ospf.iter().find(|o| o.0 == inst)) else {
                    return "参数不对\n".into();
                };
                let r = (w[0] == "export").then(|| ExportRoute {
                    metric1: rest.first().and_then(|m| m.parse().ok()),
                    tag: rest.get(1).and_then(|m| m.parse().ok()).unwrap_or(0),
                    ..Default::default()
                });
                let _ = o.1.send_wait(Lane::Control, OMsg::Export(n, r));
                String::new()
            }
            ["down"] => {
                for o in &self.ospf {
                    let (tx, rx) = channel();
                    let _ = o.1.send_wait(Lane::Control, OMsg::Down(tx));
                    let _ = rx.recv_timeout(std::time::Duration::from_secs(5));
                }
                std::process::exit(0)
            }
            _ => "不认识的命令\n".into(),
        }
    }
    fn each(&self, inst: Option<&str>, c: &str) -> String {
        self.ospf
            .iter()
            .filter(|o| inst.is_none_or(|i| i == o.0))
            .map(|o| ask(&o.1, |t| OMsg::Cmd(c.into(), t)))
            .collect()
    }

    fn iface(&self, n: IfaceNotice) {
        let ev = match n {
            IfaceNotice::Update(i, _) => IfaceEvent::Update(i),
            IfaceNotice::Gone(i) => IfaceEvent::Gone(i.index),
        };
        for o in &self.ospf {
            let _ = o.1.send_wait(Lane::Control, OMsg::Iface(ev.clone()));
        }
        if let Some(b) = &self.bfd {
            let _ = b.send_wait(Lane::Control, BMsg::Cmd(bfd::Command::Iface(ev)));
        }
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let c = load(&a[1]).unwrap_or_else(|e| panic!("{}: {e}", a[1]));
    let size = ReactorSize {
        queue: 1024,
        flags: 0,
        preallocate: true,
    };
    let seed = wall_base() as u64;
    let warn: fn(&str) = |m| log(Level::Warn, m);
    let policy = SchedPolicy::default();
    // 过载测试用:NORT 全部用普通优先级,LOCKALL 把整个进程锁在内存里
    let critical = match std::env::var_os("NORT") {
        Some(_) => Class::Normal,
        None => Class::Critical,
    };
    if std::env::var_os("LOCKALL").is_some() {
        rbird_sys::thread::lock_all().expect("锁内存");
    }

    let (spf_tx, spf_rx) = channel::<(u64, Box<SpfJob>)>();
    let mut boxes = vec![];
    let mut threads = vec![];
    let (bfd_r, bfd_box) = Reactor::<BMsg>::new(size).expect("事件循环");
    let has_bfd = c.bfd.is_some();
    for (i, o) in c.ospf.into_iter().enumerate() {
        let (r, m) = Reactor::<OMsg>::new(size).expect("事件循环");
        boxes.push((o.name.clone(), m));
        threads.push(OspfThread {
            p: Ospf::new(
                Arc::new(o),
                Limits::default(),
                seed + i as u64,
                BTime::now(),
            ),
            idx: i as u64,
            r,
            socks: HashMap::new(),
            names: BTreeMap::new(),
            spf: spf_tx.clone(),
            bfd: has_bfd.then(|| bfd_box.clone()),
            routes: BTreeMap::new(),
        });
    }
    let back: Vec<Mailbox<OMsg>> = boxes.iter().map(|b| b.1.clone()).collect();
    spawn("spf", Class::Worker, policy, warn, move || {
        for (i, mut j) in spf_rx {
            j.run();
            let _ = back[i as usize].send_wait(Lane::Data, OMsg::Spf(j));
        }
    })
    .expect("线程");
    for t in threads {
        spawn("ospf", critical, policy, warn, move || t.run()).expect("线程");
    }
    if let Some(b) = c.bfd {
        let open = |a, port| {
            let o = DgramOpts {
                want_dst: true,
                want_ttl: true,
                rcvbuf: 1 << 20,
                ..Default::default()
            };
            DgramSocket::udp(a, port, &o).expect("BFD 接收套接字")
        };
        let t = BfdThread {
            b: bfd::Bfd::new(Arc::new(b), Default::default(), seed ^ 0x5555, BTime::now()),
            r: bfd_r,
            rx: vec![
                open(SysAf::V4, bfd::CONTROL_PORT),
                open(SysAf::V6, bfd::CONTROL_PORT),
                open(SysAf::V4, bfd::MULTIHOP_PORT),
                open(SysAf::V6, bfd::MULTIHOP_PORT),
            ],
            tx: HashMap::new(),
            names: BTreeMap::new(),
            ospf: boxes.iter().map(|b| b.1.clone()).collect(),
        };
        spawn("bfd", critical, policy, warn, move || t.run()).expect("线程");
    }
    let m = Main {
        conf: a[1].clone(),
        ospf: boxes,
        bfd: has_bfd.then_some(bfd_box),
    };

    let (mut r, _mb) = Reactor::<()>::new(ReactorSize::default()).expect("事件循环");
    let mut mon = Monitor::new().expect("netlink");
    mon.rescan().expect("扫描接口");
    let first: Vec<IfaceNotice> = mon.table.flush();
    let _: Snapshot = mon.table.snapshot();
    first.into_iter().for_each(|n| m.iface(n));
    let ctl = UnixListener::bind(std::path::Path::new(&a[2])).expect("控制套接字");
    r.register(&mon, Token(1), Interest::READ).expect("登记");
    r.register(&ctl, Token(2), Interest::READ).expect("登记");
    let mut ev = Vec::new();
    loop {
        ev.clear();
        let _ = r.poll(&mut ev);
        if let Ok(rbird_sys::iface::Poll::Overrun) = mon.handle() {
            let _ = mon.rescan();
        }
        mon.table.flush().into_iter().for_each(|n| m.iface(n));
        while let Ok(s) = ctl.accept() {
            let mut b = [0u8; 512];
            let mut n = 0;
            for _ in 0..500 {
                match s.read(&mut b) {
                    Ok(x) => {
                        n = x;
                        break;
                    }
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(2)),
                }
            }
            let l = String::from_utf8_lossy(&b[..n]).into_owned();
            let out = m.command(l.trim());
            let mut o = out.as_bytes();
            while !o.is_empty() {
                match s.write(o) {
                    Ok(x) => o = &o[x..],
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(1))
                    }
                    Err(_) => break,
                }
            }
        }
    }
}
