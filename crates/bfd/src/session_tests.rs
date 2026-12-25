use super::*;
use crate::auth::Password;
use rbird_core::{Iface, IfaceAddr, IfaceFlags};

const MS: i64 = 1000;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn iface_event(ix: u32, name: &str, a: &str) -> IfaceEvent {
    IfaceEvent::Update(Arc::new(Iface {
        index: IfIndex(ix),
        name: name.into(),
        mtu: 1500,
        flags: IfaceFlags {
            up: true,
            admin_up: true,
            link_up: true,
            broadcast: true,
            multicast: true,
            multiaccess: true,
            ..Default::default()
        },
        addrs: vec![IfaceAddr::new(ip(a), 24, None)],
        ..Default::default()
    }))
}

fn opts() -> IfaceOptions {
    IfaceOptions {
        min_rx: 50_000,
        min_tx: 50_000,
        multiplier: 3,
        ..IfaceOptions::default()
    }
}

fn node(o: IfaceOptions, seed: u64, addr: &str) -> Bfd {
    let mut c = BfdConfig::new("bfd1");
    c.ifaces.push((IfacePattern::name("*"), o));
    let mut b = Bfd::new(
        Arc::new(c),
        Limits {
            sessions: 8,
            requests: 16,
        },
        seed,
        BTime(0),
    );
    b.command(BTime(0), Command::Iface(iface_event(1, "eth0", addr)));
    b
}

/// 两台机器一条链路,虚拟时钟;`cut` 为真时报文全丢。
struct Pair {
    n: [Bfd; 2],
    now: BTime,
    cut: bool,
    events: Vec<(usize, BTime, Event)>,
    sent: [Vec<BTime>; 2],
    /// 0 号停住了:不跑,收到的报文积压着。
    frozen: bool,
    backlog: Vec<Vec<u8>>,
    /// 停顿一结束,对端就没了。
    gone: bool,
}

const A: [&str; 2] = ["192.0.2.1", "192.0.2.2"];

impl Pair {
    fn new(o: IfaceOptions) -> Self {
        let n = [node(o.clone(), 1, A[0]), node(o, 2, A[1])];
        let mut p = Pair {
            n,
            now: BTime(0),
            cut: false,
            events: vec![],
            sent: [vec![], vec![]],
            frozen: false,
            backlog: vec![],
            gone: false,
        };
        for i in 0..2 {
            p.request(i, 1, RequestOptions::default());
        }
        p
    }
    fn request(&mut self, i: usize, id: u64, opts: RequestOptions) {
        self.n[i].command(
            self.now,
            Command::Request {
                id: ReqId(id),
                addr: ip(A[1 - i]),
                local: ip(A[i]),
                iface: Some(IfIndex(1)),
                opts,
            },
        );
    }
    fn drain(&mut self) {
        loop {
            let mut idle = true;
            for i in self.frozen as usize..2 {
                while let Some(o) = self.n[i].pop_output() {
                    idle = false;
                    match o {
                        Output::Send { pkt, dst, .. } => {
                            assert_eq!(dst, ip(A[1 - i]));
                            self.sent[i].push(self.now);
                            if self.cut {
                            } else if self.frozen {
                                self.backlog.push(pkt.bytes().to_vec());
                            } else {
                                self.n[1 - i].rx(
                                    self.now,
                                    Rx {
                                        multihop: false,
                                        iface: IfIndex(1),
                                        src: ip(A[i]),
                                        ttl: Some(255),
                                        data: pkt.bytes(),
                                    },
                                );
                            }
                        }
                        Output::Notify(e) => self.events.push((i, self.now, e)),
                        _ => {}
                    }
                }
            }
            if idle {
                return;
            }
        }
    }
    fn run(&mut self, us: i64) {
        let end = self.now.0 + us;
        loop {
            self.drain();
            let run = self.frozen as usize..2;
            let next = self.n[run.clone()]
                .iter()
                .filter_map(|b| b.next_deadline())
                .min();
            match next {
                Some(t) if t.0 <= end => self.now = self.now.max(t),
                _ => break,
            }
            for b in &mut self.n[run] {
                b.poll(self.now);
            }
        }
        self.now = BTime(end);
    }
    /// 0 号停住 `us` 再恢复。`host`:整机停住,期间的报文都丢了,醒来没有积压。
    fn stall(&mut self, us: i64, host: bool) {
        let due = self.n[0].next_deadline().unwrap();
        let cut = self.cut;
        self.cut |= host;
        self.frozen = true;
        self.run(us);
        self.frozen = false;
        self.cut = cut || self.gone;
        self.n[0].stalled(self.now, self.now.0 - due.0);
        for d in std::mem::take(&mut self.backlog) {
            let r = Rx {
                multihop: false,
                iface: IfIndex(1),
                src: ip(A[1]),
                ttl: Some(255),
                data: &d,
            };
            self.n[0].rx(self.now, r);
        }
        self.n[0].poll(self.now);
        self.drain();
    }
    fn downs(&self) -> Vec<BTime> {
        let l = self.events.iter().filter(|e| e.0 == 0 && e.2.down);
        l.map(|e| e.1).collect()
    }
    fn info(&self, i: usize) -> SessionInfo {
        self.n[i]
            .sessions(&SessionQuery::default(), self.now)
            .remove(0)
    }
}

#[test]
fn comes_up_and_detects_loss_in_time() {
    let mut p = Pair::new(opts());
    p.run(5_000 * MS);
    for i in 0..2 {
        let s = p.info(i);
        assert_eq!((s.state, s.remote_state), (State::Up, State::Up));
        assert_eq!((s.interval, s.timeout), (50 * MS, 150 * MS));
        assert_eq!(s.iface, Some(IfIndex(1)));
    }
    // 虚拟时钟下从不迟到;建立时间隔由 1 秒缩短,不能算成迟到
    assert_eq!(p.n[0].stats().tx_late.max_us, 0);
    p.events.clear();
    p.sent = [vec![], vec![]];
    p.run(1_000 * MS);
    // 间隔应落在 75%–90%
    for w in p.sent[0].windows(2) {
        let d = w[1].0 - w[0].0;
        assert!((37_500..=45_000).contains(&d), "{d}");
    }
    let last = [0, 1].map(|i| p.sent[1 - i].last().unwrap().0);
    p.cut = true;
    p.run(500 * MS);
    for (i, last) in last.into_iter().enumerate() {
        let (_, t, e) = *p.events.iter().find(|e| e.0 == i).unwrap();
        assert!(e.down && e.state == State::Down && e.diag == Diag::TIMEOUT);
        assert_eq!(t.0 - last, 150 * MS);
    }
    p.cut = false;
    p.run(5_000 * MS);
    assert_eq!(p.info(0).state, State::Up);
}

#[test]
fn requests_share_a_session() {
    let mut p = Pair::new(opts());
    p.run(5_000 * MS);
    p.events.clear();
    let o = RequestOptions {
        min_rx: Some(500_000),
        ..Default::default()
    };
    p.request(0, 2, o);
    p.drain();
    // 后来的请求立即得到当前状态,但不改参数
    assert_eq!(p.events.len(), 1);
    assert_eq!(p.events[0].2.state, State::Up);
    assert_eq!(p.n[0].sessions(&SessionQuery::default(), p.now).len(), 1);
    assert_eq!(p.info(0).min_rx, 50_000);
    p.n[0].command(p.now, Command::Cancel(ReqId(1)));
    assert_eq!(p.n[0].sessions(&SessionQuery::default(), p.now).len(), 1);
    p.n[0].command(p.now, Command::Cancel(ReqId(2)));
    assert!(p.n[0].sessions(&SessionQuery::default(), p.now).is_empty());
    assert!(p.n[0].next_deadline().is_none());
}

#[test]
fn reconfigure_uses_poll_sequence() {
    let mut p = Pair::new(opts());
    p.run(5_000 * MS);
    p.events.clear();
    let mut c = (**p.n[0].config()).clone();
    c.ifaces[0].1.min_tx = 200_000;
    c.ifaces[0].1.min_rx = 20_000;
    assert!(p.n[0].reconfigure(p.now, Arc::new(c)));
    // 对方确认前仍按旧值
    assert_eq!((p.info(0).min_tx, p.info(0).min_rx), (50_000, 50_000));
    p.run(2_000 * MS);
    assert_eq!((p.info(0).min_tx, p.info(0).min_rx), (200_000, 20_000));
    assert_eq!(p.info(1).timeout, 600 * MS);
    assert!(p.events.is_empty(), "改参数不应掉会话");
}

#[test]
fn authentication() {
    for a in [
        AuthType::Simple,
        AuthType::KeyedMd5,
        AuthType::MeticulousKeyedMd5,
        AuthType::KeyedSha1,
        AuthType::MeticulousKeyedSha1,
    ] {
        let mut o = opts();
        o.auth = a;
        o.passwords = Arc::new([Password::new(7, "secret-key", None)]);
        let mut p = Pair::new(o.clone());
        p.run(5_000 * MS);
        assert_eq!(p.info(0).state, State::Up, "{a:?}");
        // 换成不同口令后应超时断开
        let mut c = (**p.n[0].config()).clone();
        c.ifaces[0].1.passwords = Arc::new([Password::new(7, "other", None)]);
        assert!(p.n[0].reconfigure(p.now, Arc::new(c)));
        p.run(5_000 * MS);
        assert_eq!(p.info(0).state, State::Down, "{a:?}");
    }
}

/// 系统校时:口令到期、生效都按新时间,往回拨又能用。
#[test]
fn clock_steps_apply_to_passwords_at_once() {
    const HOUR: i64 = 3_600_000 * MS;
    let key = |id: u8, from: i64, to: i64| {
        let mut p = Password::new(id, format!("key{id}"), None);
        (p.accept_from, p.accept_to) = (from, to);
        (p.generate_from, p.generate_to) = (from, to);
        p
    };
    let start = |l: Vec<Password>| {
        let mut o = opts();
        (o.auth, o.passwords) = (AuthType::KeyedSha1, l.into());
        let mut p = Pair::new(o);
        step(&mut p, 0);
        p.run(5_000 * MS);
        assert_eq!(p.info(0).state, State::Up);
        p
    };
    // 起点放在一天之后,往回拨不会拨成负数
    fn step(p: &mut Pair, by: i64) {
        p.n.iter_mut().for_each(|b| b.set_wall_base(24 * HOUR + by));
    }
    let mut p = start(vec![key(1, 0, 25 * HOUR)]);
    step(&mut p, 2 * HOUR);
    p.run(5_000 * MS);
    assert_ne!(p.info(0).state, State::Up, "口令过期还通着");
    step(&mut p, 0);
    p.run(8_000 * MS);
    assert_eq!(p.info(0).state, State::Up, "拨回来之后");
    let mut p = start(vec![key(1, 0, 25 * HOUR), key(2, 25 * HOUR, i64::MAX)]);
    for by in [2 * HOUR, -12 * HOUR] {
        step(&mut p, by);
        p.run(5_000 * MS);
        assert_eq!((p.info(0).state, p.downs()), (State::Up, vec![]), "{by}");
    }
}

#[test]
fn passive_side_waits() {
    let mut o = opts();
    o.passive = true;
    let mut p = Pair::new(o);
    p.run(5_000 * MS);
    assert!(p.sent[0].is_empty() && p.sent[1].is_empty());
}

/// 内核不会替 UDP 拦 TTL,只有这里一道检查:TTL 不是 255 的单跳报文不得影响会话。
#[test]
fn single_hop_needs_ttl_255() {
    let mut p = Pair::new(opts());
    p.run(5_000 * MS);
    let (loc, rem) = (p.info(0).loc_id, p.info(0).rem_id);
    let down = packet::encode(&Ctl {
        state: State::Down as u8,
        mult: 3,
        snd_id: rem,
        rcv_id: loc,
        ..Default::default()
    });
    let before = p.info(0);
    p.now.0 += 5 * MS;
    let left = p.info(0).detect_left;
    let mut r = Rx {
        multihop: false,
        iface: IfIndex(1),
        src: ip(A[1]),
        ttl: None,
        data: down.bytes(),
    };
    for ttl in [Some(254), Some(1), None] {
        r.ttl = ttl;
        p.n[0].rx(p.now, r);
        assert_eq!(p.info(0).state, State::Up);
        assert_eq!(p.info(0).detect_left, left, "检测计时不得被推后");
        assert_eq!(p.info(0).since, before.since);
    }
    assert_eq!(p.n[0].stats().rx_bad, 3);
    // 同一个报文 TTL 对了就生效
    r.ttl = Some(255);
    p.n[0].rx(p.now, r);
    assert_eq!(p.info(0).state, State::Down);
}

#[test]
fn multihop_ignores_ttl() {
    let mut b = node(opts(), 1, A[0]);
    b.command(
        BTime(0),
        Command::Request {
            id: ReqId(1),
            addr: ip("203.0.113.9"),
            local: ip(A[0]),
            iface: None,
            opts: RequestOptions::default(),
        },
    );
    let d = Ctl {
        state: 1,
        mult: 3,
        snd_id: 9,
        min_rx: 1,
        ..Default::default()
    };
    let pkt = packet::encode(&d);
    for ttl in [Some(3), None] {
        b.rx(
            BTime(1),
            Rx {
                multihop: true,
                iface: IfIndex(1),
                src: ip("203.0.113.9"),
                ttl,
                data: pkt.bytes(),
            },
        );
    }
    let s = b.sessions(&SessionQuery::default(), BTime(1)).remove(0);
    assert_eq!(s.state, State::Init);
    assert_eq!(b.stats().rx_bad, 0);
}

/// 会话编号猜中了也没用:端口、接口(多跳还有源地址)不符就丢,会话和检测计时都不受影响。
#[test]
fn session_id_does_not_prove_origin() {
    let mut b = node(opts(), 1, A[0]);
    b.command(BTime(0), Command::Iface(iface_event(2, "eth1", "10.0.0.1")));
    let far = "203.0.113.9";
    for (id, addr, iface) in [(1, A[1], Some(IfIndex(1))), (2, far, None)] {
        b.command(
            BTime(0),
            Command::Request {
                id: ReqId(id),
                addr: ip(addr),
                local: ip(A[0]),
                iface,
                opts: RequestOptions::default(),
            },
        );
    }
    let get = |b: &Bfd, a: &str| {
        let mut v = b.sessions(&SessionQuery::default(), BTime(9));
        v.retain(|s| s.addr == ip(a));
        v.remove(0)
    };
    let send = |b: &mut Bfd, st: State, to: u32, multihop, ix, src: &str| {
        let d = packet::encode(&Ctl {
            state: st as u8,
            mult: 3,
            snd_id: 77,
            rcv_id: to,
            min_tx: 50_000,
            min_rx: 50_000,
            ..Default::default()
        });
        let r = Rx {
            multihop,
            iface: IfIndex(ix),
            src: ip(src),
            ttl: Some(255),
            data: d.bytes(),
        };
        b.rx(BTime(9), r);
    };
    let (one, multi) = (get(&b, A[1]).loc_id, get(&b, far).loc_id);
    // (会话, 对端, 多跳端口, 接口, 源地址)
    let bad = [
        (multi, far, true, 1, A[1]),
        (one, A[1], true, 1, A[1]),
        (one, A[1], true, 1, far),
        (one, A[1], false, 2, A[1]),
        (one, A[1], false, 0, A[1]),
        (multi, far, false, 1, far),
        (multi, far, false, 0, far),
    ];
    for up in [false, true] {
        for (k, (id, peer, mh, ix, src)) in bad.into_iter().enumerate() {
            let old = get(&b, peer);
            let n = b.stats().rx_bad;
            // 掉线的会话用 Init 去推,已建立的用 Down 去拆
            let st = if up { State::Down } else { State::Init };
            send(&mut b, st, id, mh, ix, src);
            let new = get(&b, peer);
            assert_eq!(b.stats().rx_bad, n + 1, "{up} {k}");
            assert_eq!((new.state, new.rem_id), (old.state, old.rem_id), "{up} {k}");
            assert_eq!(new.detect_left, old.detect_left, "{up} {k}");
        }
        if !up {
            let mut l = vec![];
            while let Some(o) = b.pop_output() {
                if let Output::Log(Level::Remote, m) = o {
                    l.push(m);
                }
            }
            let want = format!(
                "from {} - wrong source address, session expects {far}",
                A[1]
            );
            assert!(l.iter().any(|m| m.contains(&want)), "{l:?}");
            // 来源对的照常建立:单跳时对方可以换同一链路上的地址,多跳不管从哪个接口进来
            send(&mut b, State::Init, one, false, 1, "192.0.2.3");
            send(&mut b, State::Init, multi, true, 2, far);
            assert_eq!(get(&b, A[1]).state, State::Up);
            assert_eq!(get(&b, far).state, State::Up);
        }
    }
    // 不带编号、按地址找的那条路:端口不对也不行
    let mut b = node(opts(), 1, A[0]);
    b.command(
        BTime(0),
        Command::Request {
            id: ReqId(1),
            addr: ip(far),
            local: ip(A[0]),
            iface: None,
            opts: RequestOptions::default(),
        },
    );
    send(&mut b, State::Down, 0, false, 0, far);
    assert_eq!(get(&b, far).state, State::Down);
    assert_eq!(b.stats().rx_bad, 1);
}

#[test]
fn configured_neighbours() {
    let mut c = BfdConfig::new("bfd1");
    c.neighbors.push(NeighborConfig {
        addr: ip("192.0.2.9"),
        local: None,
        iface: None,
        multihop: false,
    });
    c.neighbors.push(NeighborConfig {
        addr: ip("203.0.113.1"),
        local: Some(ip("198.51.100.1")),
        iface: None,
        multihop: true,
    });
    let mut b = Bfd::new(Arc::new(c), Limits::default(), 1, BTime(0));
    let count = |b: &Bfd| b.sessions(&SessionQuery::default(), BTime(0)).len();
    assert_eq!(count(&b), 1);
    b.command(BTime(0), Command::Iface(iface_event(1, "eth0", A[0])));
    assert_eq!(count(&b), 2);
    b.command(BTime(0), Command::Iface(IfaceEvent::Gone(IfIndex(1))));
    assert_eq!(count(&b), 1);
}

#[test]
fn limits_refuse_new_and_keep_old() {
    let mut b = node(opts(), 1, A[0]);
    for i in 0..10u64 {
        b.command(
            BTime(0),
            Command::Request {
                id: ReqId(i),
                addr: ip(&format!("192.0.2.{}", 10 + i)),
                local: ip(A[0]),
                iface: Some(IfIndex(1)),
                opts: RequestOptions::default(),
            },
        );
    }
    assert_eq!(b.sessions(&SessionQuery::default(), BTime(0)).len(), 8);
    assert_eq!(b.stats().refused, 2);
    b.command(BTime(0), Command::Cancel(ReqId(0)));
    assert_eq!(b.sessions(&SessionQuery::default(), BTime(0)).len(), 7);
}

/// 任意字节都不能 panic;一半样本由合法报文改出来,让解析走得更深。
#[test]
fn random_input() {
    let mut r = Rng(3);
    let mut o = opts();
    o.auth = AuthType::KeyedSha1;
    o.passwords = Arc::new([Password::new(1, "k", None)]);
    for o in [opts(), o] {
        let mut p = Pair::new(o);
        p.run(3_000 * MS);
        let id = p.info(0).loc_id;
        let mut good = packet::encode(&Ctl {
            state: 3,
            mult: 3,
            snd_id: 5,
            rcv_id: id,
            ..Default::default()
        });
        let mut csn = Csn::default();
        let cf = p.n[0].sessions[7]
            .as_ref()
            .or(p.n[0].sessions[0].as_ref())
            .unwrap()
            .cf
            .clone();
        packet::sign(&mut good, &cf, &mut csn, 0, 1);
        for k in 0..200_000 {
            let mut d: Vec<u8> = if k % 2 == 0 {
                good.bytes().to_vec()
            } else {
                (0..r.below(80)).map(|_| r.next_u32() as u8).collect()
            };
            for _ in 0..r.below(4) {
                if !d.is_empty() {
                    let i = r.below(d.len() as u32) as usize;
                    d[i] = r.next_u32() as u8;
                }
            }
            d.truncate(d.len().saturating_sub(r.below(3) as usize));
            let x = Rx {
                multihop: k % 5 == 0,
                iface: IfIndex(1),
                src: ip(A[1]),
                ttl: Some(255),
                data: &d,
            };
            p.n[0].rx(p.now, x);
            p.now.0 += 1;
            p.n[0].poll(p.now);
            while p.n[0].pop_output().is_some() {}
        }
    }
}

#[test]
fn show_layout() {
    let mut p = Pair::new(opts());
    p.run(5_000 * MS);
    let s = p.info(0);
    assert_eq!(
        s.line("eth0", "12:00:00.000"),
        "192.0.2.2                 eth0       Up         12:00:00.000    0.050    0.150"
    );
    assert_eq!(s.detail("eth0", "x").last().map(String::as_str), Some(""));
}

/// 跑到 0 号稳定在 Up。
fn settled() -> Pair {
    let mut p = Pair::new(opts());
    p.run(10_000 * MS);
    assert_eq!(p.info(0).state, State::Up);
    p.events.clear();
    p
}

#[test]
fn a_stall_of_our_own_is_not_a_lost_peer() {
    for host in [false, true] {
        for secs in [1, 60, 130] {
            let mut p = settled();
            p.stall(secs * 1000 * MS, host);
            // 没有积压时,这时一定不是 Up(有积压的,模拟里往返不花时间,已经重新握完手)
            assert!(!host || p.info(0).state != State::Up, "{secs}");
            p.run(10_000 * MS);
            assert_eq!(p.info(0).state, State::Up);
            let mine: Vec<_> = p.events.iter().filter(|e| e.0 == 0).collect();
            assert!(mine.is_empty(), "{host} {secs}: {mine:?}");
            // 之后真断照常按检测时间报
            let last = *p.sent[1].last().unwrap();
            p.cut = true;
            p.run(1_000 * MS);
            assert_eq!(p.downs(), [BTime(last.0 + 150 * MS)]);
        }
    }
}

#[test]
fn a_peer_gone_during_the_stall_is_reported_when_the_grace_ends() {
    for host in [false, true] {
        let mut p = settled();
        p.gone = true;
        p.stall(60_000 * MS, host);
        assert_ne!(p.info(0).state, State::Up);
        let t = p.now;
        p.run(60_000 * MS);
        assert_eq!(p.downs(), [BTime(t.0 + RECHECK)], "{host}");
    }
    // 对端活着但一直只发 Down(比如它那边收不到我们):期限不因新的报文往后推
    let mut p = settled();
    p.stall(60_000 * MS, true);
    let t = p.now;
    p.n[1].poll(BTime(p.now.0 + 2_000 * MS));
    let mut d = loop {
        match p.n[1].pop_output().unwrap() {
            Output::Send { pkt, .. } => break pkt.bytes().to_vec(),
            _ => continue,
        }
    };
    d[1] = d[1] & 0x3f | (State::Down as u8) << 6;
    p.cut = true;
    for _ in 0..50 {
        let r = Rx {
            multihop: false,
            iface: IfIndex(1),
            src: ip(A[1]),
            ttl: Some(255),
            data: &d,
        };
        p.n[0].rx(p.now, r);
        p.run(100 * MS);
    }
    assert_eq!(p.downs(), [BTime(t.0 + RECHECK)]);
}

#[test]
fn only_one_grace_until_it_has_been_quiet_again() {
    let mut p = settled();
    p.stall(1_000 * MS, true);
    // 还没回到 Up 又停:不延长
    let t = p.now;
    p.cut = true;
    for _ in 0..5 {
        p.stall(1_000 * MS, true);
    }
    assert_eq!(p.downs(), [BTime(t.0 + RECHECK)]);
    // 恢复后安静过一个检测时间,又有一次
    p.cut = false;
    p.run(10_000 * MS);
    p.events.clear();
    p.stall(1_000 * MS, true);
    p.run(10_000 * MS);
    assert!(p.downs().is_empty());
    // 刚回到 Up 马上再停,没有第二次
    p.stall(1_000 * MS, true);
    while p.info(0).state != State::Up {
        p.run(MS);
    }
    p.stall(1_000 * MS, true);
    assert_eq!(p.downs(), [p.now]);
}

#[test]
fn stalls_shorter_than_the_detection_time_change_nothing() {
    let mut p = settled();
    p.cut = true;
    let last = p.sent[1].last().unwrap().0;
    while p.now.0 < last + 1_000 * MS {
        p.stall(60 * MS, true);
    }
    let d = p.downs();
    assert!(
        d.len() == 1 && d[0].0 - last < (150 + 60) * MS,
        "{d:?} {last}"
    );
}

#[test]
fn an_admin_down_does_not_wait() {
    let mut p = settled();
    p.stall(1_000 * MS, true);
    assert!(p.events.iter().all(|e| e.0 != 0));
    // 对端回一个 AdminDown:状态位清零
    p.n[1].poll(BTime(p.now.0 + 1_000 * MS));
    let mut d = loop {
        match p.n[1].pop_output().unwrap() {
            Output::Send { pkt, .. } => break pkt.bytes().to_vec(),
            _ => continue,
        }
    };
    d[1] &= 0x3f;
    let r = Rx {
        multihop: false,
        iface: IfIndex(1),
        src: ip(A[1]),
        ttl: Some(255),
        data: &d,
    };
    p.n[0].rx(p.now, r);
    p.cut = true;
    p.drain();
    // 立即告诉请求方,但与平时一样不算失联
    let e: Vec<_> = p.events.iter().filter(|e| e.0 == 0).collect();
    assert!(e.len() == 1 && e[0].1 == p.now && !e[0].2.down, "{e:?}");
    assert_ne!(e[0].2.state, State::Up);
}

/// 醒晚了多少才算停顿,以最短的检测时间为界;比它短时一个会话都不看。
#[test]
fn only_a_stall_as_long_as_the_shortest_detection_time_counts() {
    let mut p = settled();
    let detect = p.info(0).timeout;
    assert_eq!((detect, p.n[0].min_detect), (150 * MS, 150 * MS));
    let graced = |b: &Bfd| b.sessions.iter().flatten().any(|s| s.recheck.is_some());
    p.n[0].stalled(p.now, detect - 1);
    assert!(!graced(&p.n[0]) && p.n[0].pop_output().is_none());
    // 刚好等于就给
    p.n[0].stalled(p.now, detect);
    assert!(graced(&p.n[0]));
    p.drain();

    // 对端改快了:界限跟着变短
    let mut p = settled();
    let o = RequestOptions {
        min_rx: Some(10_000),
        min_tx: Some(10_000),
        ..Default::default()
    };
    for i in 0..2 {
        p.n[i].command(
            p.now,
            Command::Update {
                id: ReqId(1),
                opts: o.clone(),
            },
        );
    }
    p.run(5_000 * MS);
    let detect = p.info(0).timeout;
    assert!(detect < 150 * MS && p.n[0].min_detect <= detect, "{detect}");
    p.n[0].stalled(p.now, detect);
    assert!(graced(&p.n[0]));

    // 改慢了:界限可以偏短,真碰到时再重新算准;判断本身不变
    let mut p = settled();
    let o = RequestOptions {
        min_rx: Some(400_000),
        min_tx: Some(400_000),
        ..Default::default()
    };
    for i in 0..2 {
        p.n[i].command(
            p.now,
            Command::Update {
                id: ReqId(1),
                opts: o.clone(),
            },
        );
    }
    p.run(20_000 * MS);
    let detect = p.info(0).timeout;
    assert!(detect > 150 * MS);
    p.n[0].stalled(p.now, detect - 1);
    assert!(!graced(&p.n[0]));
    assert_eq!(p.n[0].min_detect, detect);
    p.n[0].stalled(p.now, detect);
    assert!(graced(&p.n[0]));

    // 没有 Up 的会话:多久都不算
    let mut b = node(opts(), 1, A[0]);
    b.stalled(BTime(0), i64::MAX - 1);
    assert!(b.pop_output().is_none());
}

/// 只管发包的那种处理:遇到要判超时的就停下,什么都不改,收空之后再判。
#[test]
fn sends_go_out_but_timeouts_wait_for_the_sockets() {
    let mut p = settled();
    p.cut = true;
    let end = p.now.0 + 1_000 * MS;
    let mut asked = 0;
    while p.now.0 < end && p.info(0).state == State::Up {
        p.now = p.now.max(p.n[0].next_deadline().unwrap());
        let sent = p.sent[0].len();
        if !p.n[0].poll_sends(p.now) {
            asked += 1;
            // 还没判:等调用方收空
            assert_eq!(p.info(0).state, State::Up);
            assert!(p.events.is_empty());
            p.n[0].poll(p.now);
        }
        while let Some(o) = p.n[0].pop_output() {
            match o {
                Output::Send { .. } => p.sent[0].push(p.now),
                Output::Notify(e) => p.events.push((0, p.now, e)),
                _ => {}
            }
        }
        assert!(p.sent[0].len() > sent || asked > 0);
    }
    assert_eq!(
        (asked, p.info(0).state, p.downs().len()),
        (1, State::Down, 1)
    );
}

/// 一台对 12 台,各跑 `secs` 秒:中间那台醒了几次、每条会话相邻两次发出隔多久、每一刻同时发了几条。
fn hub(early: i64, secs: i64) -> (usize, Vec<i64>, Vec<usize>) {
    const N: usize = 12;
    let o = IfaceOptions {
        min_rx: 1_000_000,
        min_tx: 1_000_000,
        ..opts()
    };
    let addr = |i: usize| format!("192.0.2.{}", 10 + i);
    let mut n: Vec<Bfd> = (0..=N)
        .map(|i| {
            let mut c = BfdConfig::new("bfd1");
            c.ifaces.push((IfacePattern::name("*"), o.clone()));
            let l = Limits {
                sessions: 16,
                requests: 16,
            };
            let mut b = Bfd::new(Arc::new(c), l, 100 + i as u64, BTime(0));
            b.early = early;
            b.command(BTime(0), Command::Iface(iface_event(1, "eth0", &addr(i))));
            b
        })
        .collect();
    let mut ask = |a: usize, b: usize, at: i64| {
        n[a].command(
            BTime(at),
            Command::Request {
                id: ReqId(b as u64 + 1),
                addr: ip(&addr(b)),
                local: ip(&addr(a)),
                iface: Some(IfIndex(1)),
                opts: RequestOptions::default(),
            },
        );
    };
    for i in 1..=N {
        ask(0, i, 0);
        ask(i, 0, 0);
    }
    // 在路上的:(到达时刻, 发的, 收的, 内容)。各条链路快慢不同
    let mut wire: Vec<(i64, usize, usize, Vec<u8>)> = vec![];
    let (mut now, warm) = (0, 20_000_000);
    let (mut wakes, mut gaps, mut same) = (0, vec![], vec![]);
    let mut last = [0i64; N + 1];
    while now < warm + secs * 1_000_000 {
        for (i, b) in n.iter_mut().enumerate() {
            let mut k = 0;
            while let Some(o) = b.pop_output() {
                let Output::Send { pkt, dst, .. } = o else {
                    continue;
                };
                let to = (0..=N).find(|j| ip(&addr(*j)) == dst).unwrap();
                let lag = 1_000 + 1_700 * (i + to) as i64;
                wire.push((now + lag, i, to, pkt.bytes().to_vec()));
                k += 1;
                if i == 0 {
                    if now > warm {
                        gaps.push(now - last[to]);
                    }
                    last[to] = now;
                }
            }
            if i == 0 && k > 0 && now > warm {
                same.push(k);
            }
        }
        let due = n.iter().filter_map(|b| b.next_deadline()).map(|t| t.0);
        now = due.chain(wire.iter().map(|w| w.0)).min().unwrap().max(now);
        let mut woke = [false; N + 1];
        while let Some(p) = wire.iter().position(|w| w.0 <= now) {
            let (_, from, to, data) = wire.swap_remove(p);
            woke[to] = true;
            let src = ip(&addr(from));
            let r = Rx {
                multihop: false,
                iface: IfIndex(1),
                src,
                ttl: Some(255),
                data: &data,
            };
            n[to].rx(BTime(now), r);
        }
        for (b, w) in n.iter_mut().zip(&mut woke) {
            *w |= b.next_deadline().is_some_and(|t| t.0 <= now);
            if *w {
                b.poll(BTime(now));
            }
        }
        wakes += (woke[0] && now > warm) as usize;
    }
    assert!(n[0]
        .sessions
        .iter()
        .flatten()
        .all(|s| s.loc_state == State::Up));
    (wakes, gaps, same)
}

/// 顺手提前发:少醒,间隔仍在 75% 到 90% 之间,也不会让会话慢慢并到同一拍上。
#[test]
fn sending_a_little_early_saves_wakeups_without_falling_into_step() {
    // 一刻发出一半以上会话的,占全部发出的几成
    let step = |same: &[usize]| {
        let all: usize = same.iter().sum();
        let big: usize = same.iter().filter(|k| **k >= 6).sum();
        100 * big / all
    };
    let (before, gaps, same) = hub(0, 600);
    assert!(gaps.iter().all(|g| (750_000..=900_000).contains(g)));
    assert_eq!(step(&same), 0);
    let (after, gaps, same) = hub(EARLY, 600);
    println!("醒 {before} -> {after} 次");
    assert!(after * 100 < before * 80, "{before} -> {after}");
    assert!(gaps.iter().all(|g| (750_000..=900_000).contains(g)));
    assert!(step(&same) < 5, "{}%", step(&same));
    // 反证:过了 75% 就一起发的话,这里看得出来
    let (_, _, same) = hub(1, 600);
    assert!(step(&same) > 80, "{}%", step(&same));
}
