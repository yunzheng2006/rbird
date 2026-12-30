//! 客户端对着一个假的缓存服务器跑。

use rbird_core::*;
use rbird_rpki::pdu::Pdu;
use rbird_rpki::*;
use std::collections::BTreeSet;
use std::sync::Arc;

struct H {
    c: Rpki,
    now: BTime,
    sock: Option<SockId>,
    state: ProtoState,
    roas: BTreeSet<String>,
    stale: Option<BTreeSet<String>>,
    sent: Vec<Vec<u8>>,
    log: Vec<String>,
    connects: usize,
    spent: usize,
    /// 标过几次旧。
    marks: usize,
    /// 现在这条连上了。
    connected: bool,
}

impl H {
    fn new(f: impl Fn(&mut RpkiConfig)) -> H {
        let mut cf = RpkiConfig {
            host: "192.0.2.1".into(),
            roa4: true,
            roa6: true,
            ..Default::default()
        };
        f(&mut cf);
        cf.check().unwrap();
        let mut h = H {
            c: Rpki::new("rpki1", Arc::new(cf), [100; 3], 0xff),
            now: BTime(SEC),
            sock: None,
            state: ProtoState::Down,
            roas: BTreeSet::new(),
            stale: None,
            sent: vec![],
            log: vec![],
            connects: 0,
            spent: 0,
            marks: 0,
            connected: false,
        };
        h.c.start(h.now);
        h.drain();
        h
    }
    fn drain(&mut self) {
        while let Some(o) = self.c.poll() {
            match o {
                Output::State(s) => {
                    self.state = s;
                    if s == ProtoState::Down {
                        self.roas.clear();
                        self.c.start(self.now);
                    }
                }
                Output::Connect(s) => {
                    self.sock = Some(s);
                    self.connected = false;
                    self.connects += 1;
                }
                Output::Close(s) => {
                    if self.sock == Some(s) {
                        self.sock = None;
                    }
                }
                Output::Send(_, d) => self.sent.push(d),
                Output::Route(_, n, a) => {
                    let n = n.to_string();
                    if let Some(s) = &mut self.stale {
                        s.remove(&n);
                    }
                    if a.is_some() {
                        self.roas.insert(n);
                    } else {
                        self.roas.remove(&n);
                    }
                }
                Output::Channel(Chan::Roa4, ChannelOp::RefreshBegin) => {
                    self.marks += 1;
                    self.stale = Some(self.roas.clone())
                }
                Output::Channel(Chan::Roa4, ChannelOp::RefreshEnd) => {
                    for n in self.stale.take().unwrap() {
                        self.roas.remove(&n);
                    }
                }
                Output::Channel(..) => {}
                Output::Spent => self.spent += 1,
                Output::Log(_, l) => self.log.push(l),
            }
        }
    }
    fn connect(&mut self) {
        let s = self.sock.unwrap();
        self.connected = true;
        self.c.connected(self.now, s);
        self.drain();
    }
    fn rx(&mut self, ver: u8, p: &[Pdu]) {
        let d: Vec<u8> = p.iter().flat_map(|p| p.encode(ver)).collect();
        for c in d.chunks(7) {
            let Some(s) = self.sock else { return };
            self.c.recv(self.now, s, c);
            self.drain();
        }
    }
    fn run(&mut self, secs: i64) {
        let end = self.now.0 + secs * SEC;
        while let Some(t) = self.c.next_timeout().filter(|t| t.0 <= end) {
            self.now = BTime(t.0.max(self.now.0));
            self.c.timeout(self.now, false);
            self.drain();
        }
        self.now = BTime(end);
    }
    fn last(&self) -> Pdu<'_> {
        Pdu::decode(self.sent.last().unwrap()).unwrap()
    }
}
const SEC: i64 = 1_000_000;

fn roa(add: bool, ip: &str, len: u8, max_len: u8, asn: u32) -> Pdu<'static> {
    let ip = ip.parse().unwrap();
    Pdu::Prefix {
        add,
        ip,
        len,
        max_len,
        asn,
    }
}
fn eod(serial: u32, timers: Option<[u32; 3]>) -> Pdu<'static> {
    Pdu::EndOfData {
        session: 7,
        serial,
        timers,
    }
}
/// 版本 2 的 ASPA:没有通道时跳过;有通道时一条就是整份,加、换、撤;跟踪的文字同官方。
#[test]
fn aspa_records() {
    let l = |v: &[u32]| -> Vec<u8> { v.iter().flat_map(|a| a.to_be_bytes()).collect() };
    let (one, many) = (l(&[64501, 64502]), l(&(65000..65100).collect::<Vec<_>>()));
    let rec = |add, customer, providers| Pdu::Aspa {
        add,
        customer,
        providers,
    };
    let t = Some([100, 20, 900]);
    let mut h = H::new(|_| {});
    h.connect();
    h.rx(2, &[RESP, rec(true, 64500, &one), eod(1, t)]);
    assert!(h.roas.is_empty() && h.c.status() == "Established");
    let said = |h: &H, w: &str| h.log.iter().any(|l| l == w);
    assert!(said(&h, "rpki1: Skip AS64500, missing aspa channel"));

    let cf = RpkiConfig {
        host: "192.0.2.1".into(),
        aspa: true,
        ..Default::default()
    };
    cf.check().unwrap();
    let mut c = Rpki::new("rpki1", Arc::new(cf), [1, 2, 77], 0xff);
    let now = BTime(SEC);
    c.start(now);
    let mut got = vec![];
    let mut logs = vec![];
    let mut drain = |c: &mut Rpki| {
        let mut sock = None;
        while let Some(o) = c.poll() {
            match o {
                Output::Connect(s) => sock = Some(s),
                Output::Route(w, n, a) => got.push((w, n, a)),
                Output::Log(_, l) => logs.push(l),
                _ => {}
            }
        }
        sock
    };
    let s = drain(&mut c).unwrap();
    c.connected(now, s);
    let l = [
        RESP,
        rec(true, 64500, &one),
        rec(true, 64500, &many),
        rec(true, 64503, &[]),
        rec(false, 64500, &[]),
        eod(1, t),
    ];
    let d: Vec<u8> = l.iter().flat_map(|p| p.encode(2)).collect();
    c.recv(now, s, &d);
    drain(&mut c);
    let list = |k: usize| {
        let (w, n, a) = &got[k];
        let a = a.as_ref().unwrap();
        assert_eq!((*w, a.preference), (Chan::Aspa, 77));
        let Some(AttrRef::Clist(l)) = a.ext.get(AttrCode::ASPA_PROVIDERS) else {
            panic!("没带提供者");
        };
        (*n, l.to_vec())
    };
    assert_eq!(list(0), (Net::Aspa(64500), vec![64501, 64502]));
    assert_eq!(list(1), (Net::Aspa(64500), (65000..65100).collect()));
    assert_eq!(list(2), (Net::Aspa(64503), vec![]));
    assert!(got[3].1 == Net::Aspa(64500) && got[3].2.is_none() && got.len() == 4);
    let has = |w: &str| logs.iter().any(|l| l == w);
    assert!(
        has("rpki1: Received ASPA packet 64500 (providers 64501, 64502)"),
        "{logs:?}"
    );
    assert!(has("rpki1: Received ASPA packet 64503 transit"));
    let long = logs.iter().find(|l| l.contains("65000,")).unwrap();
    let long = long.strip_prefix("rpki1: Received ASPA packet ").unwrap();
    assert!(
        long.len() == 255 && long.ends_with("... <too long>)"),
        "{long}"
    );
}

const RESP: Pdu<'static> = Pdu::CacheResponse { session: 7 };

fn synced(ver: u8) -> H {
    let mut h = H::new(|_| {});
    h.connect();
    assert_eq!(h.last(), Pdu::ResetQuery);
    let t = (ver > 0).then_some([100, 20, 900]);
    h.rx(
        ver,
        &[
            RESP,
            roa(true, "192.0.2.0", 24, 24, 64496),
            roa(true, "198.51.100.0", 24, 25, 64497),
            roa(true, "2001:db8::", 32, 48, 64496),
            eod(1, t),
        ],
    );
    h
}

#[test]
fn full_then_incremental() {
    for ver in [0, 1, 2] {
        let mut h = synced(ver);
        assert_eq!(h.c.status(), "Established");
        assert_eq!(h.roas.len(), 3, "版本 {ver}:{:?}", h.log);
        h.rx(
            ver,
            &[Pdu::SerialNotify {
                session: 7,
                serial: 2,
            }],
        );
        assert_eq!(
            h.last(),
            Pdu::SerialQuery {
                session: 7,
                serial: 1
            }
        );
        assert_eq!(h.sent.last().unwrap()[0], ver, "版本降下来了");
        h.rx(
            ver,
            &[
                RESP,
                roa(false, "192.0.2.0", 24, 24, 64496),
                eod(2, (ver > 0).then_some([100, 20, 900])),
            ],
        );
        assert_eq!(h.roas.len(), 2);
        let mut out = vec![];
        h.c.show(h.now, &mut |_, l| out.push(l.to_string()));
        assert!(out.contains(&"  Serial number:    2".into()));
        assert!(out.contains(&format!("  Protocol version: {ver}")));
        assert!(out.contains(&"  Retry timer     : ---".into()), "{out:#?}");
    }
}

#[test]
fn periodic_refresh_and_expiry() {
    let mut h = synced(1);
    let n = h.sent.len();
    h.run(101);
    assert_eq!(h.sent.len(), n + 1, "到刷新时间就问");
    // 服务器不再应答:重连不上,过期后清空
    h.run(700);
    assert_eq!(h.roas.len(), 3);
    h.run(300);
    assert!(h.roas.is_empty());
    assert!(h.log.iter().any(|l| l.contains("All ROAs expired")));
}

/// 临到刷新时间才来通知,服务器还没答就到点了:照 BIRD 断开重连,日志不能说成整段时间没数据。
#[test]
fn notify_just_before_the_refresh_timer() {
    let mut h = synced(1);
    h.run(99);
    let n = Pdu::SerialNotify {
        session: 7,
        serial: 5,
    };
    h.rx(1, &[n]);
    h.run(2);
    assert!(h
        .log
        .iter()
        .any(|l| l.contains("update still unfinished when the refresh timer (100 s) ran out")));
    assert_eq!(h.roas.len(), 3);
    h.run(21);
    h.connect();
    assert_eq!(h.last(), Pdu::ResetQuery);
}

#[test]
fn reconnect_does_full_sync_and_prunes() {
    let mut h = synced(1);
    let s = h.sock.unwrap();
    h.c.closed(h.now, s, "Connection reset by peer");
    h.drain();
    assert_eq!(h.state, ProtoState::Start);
    assert_eq!(h.roas.len(), 3, "断线时先留着");
    h.run(21);
    h.connect();
    assert_eq!(h.last(), Pdu::ResetQuery);
    h.rx(
        1,
        &[
            RESP,
            roa(true, "192.0.2.0", 24, 24, 64496),
            roa(true, "2001:db8::", 32, 48, 64496),
            eod(9, Some([100, 20, 900])),
        ],
    );
    assert_eq!(h.roas.len(), 2);
}

#[test]
fn cache_reset_and_no_data() {
    let mut h = synced(1);
    h.rx(
        1,
        &[
            Pdu::SerialNotify {
                session: 7,
                serial: 5,
            },
            Pdu::CacheReset,
        ],
    );
    assert_eq!(h.c.status(), "No-Increment-Update-Available");
    h.run(21);
    assert_eq!(h.last(), Pdu::ResetQuery);
    h.rx(
        1,
        &[Pdu::Error {
            code: 2,
            pdu: &[],
            text: b"wait",
        }],
    );
    assert_eq!(h.c.status(), "Cache-Error-No-Data-Available");
    assert_eq!(h.roas.len(), 3);
}

#[test]
fn version_errors() {
    // 服务器拒绝版本 2,报它支持的 1:马上重连
    let mut h = H::new(|_| {});
    h.connect();
    h.rx(
        1,
        &[Pdu::Error {
            code: 4,
            pdu: &[],
            text: b"",
        }],
    );
    assert_eq!(h.connects, 2);
    h.connect();
    assert_eq!(h.sent.last().unwrap()[0], 1);
    // 低于最低版本
    let mut h = H::new(|c| c.min_version = 1);
    h.connect();
    h.rx(0, &[RESP]);
    assert!(matches!(h.last(), Pdu::Error { code: 4, .. }));
    // 致命错误后隔一秒再连,不来回猛连
    assert_eq!(h.connects, 1);
    h.run(2);
    assert_eq!(h.connects, 2);
}

impl H {
    fn drop_conn(&mut self, why: &str) {
        let s = self.sock.take().unwrap();
        self.c.closed(self.now, s, why);
        self.drain();
    }
    /// 连上,返回这次查询用的版本。
    fn ask(&mut self) -> u8 {
        self.connect();
        assert_eq!(self.last(), Pdu::ResetQuery);
        self.sent.last().unwrap()[0]
    }
    /// 正连着、问过了:没有回音就断,同一版再试一次还是这样。
    fn silent(&mut self, ver: u8) {
        self.drop_conn("");
        assert_eq!(self.ask(), ver, "同一版要再试一次:{:?}", self.log);
        self.drop_conn("");
    }
    fn warned(&self, s: &str) -> usize {
        self.log
            .iter()
            .filter(|l| l.contains("RTR server") && l.contains(s))
            .count()
    }
    fn said(&self, s: &str) -> usize {
        self.log.iter().filter(|l| l.contains(s)).count()
    }
}
fn full(serial: u32) -> [Pdu<'static>; 3] {
    let t = Some([100, 20, 900]);
    [RESP, roa(true, "192.0.2.0", 24, 24, 64496), eod(serial, t)]
}

/// 遇到不认识的版本一声不吭就断开的服务器:同一版再试一次,还是这样就降一版,都不等重试间隔。
#[test]
fn silent_close_downgrades_at_once() {
    for why in ["", "Connection reset by peer"] {
        let mut h = H::new(|_| {});
        assert_eq!(h.ask(), 2);
        h.drop_conn(why);
        assert_eq!(h.ask(), 2);
        h.drop_conn(why);
        assert_eq!(h.connects, 3, "没有等:{:?}", h.log);
        assert_eq!(h.ask(), 1);
        h.rx(1, &full(1));
        assert_eq!(h.c.status(), "Established");
        assert_eq!(h.roas.len(), 1);
        assert_eq!(h.warned("version 2: connection lost before any reply"), 2);
        assert_eq!(h.warned("synchronized, protocol version 1"), 1);
        // 已经收齐过:断一次线不再往下降,按重试间隔来
        h.drop_conn(why);
        assert_eq!(h.connects, 3);
        for n in 4..6 {
            h.run(21);
            assert_eq!((h.connects, h.ask()), (n, 1));
            h.drop_conn(why);
            assert_eq!(h.connects, n);
        }
        assert_eq!(h.roas.len(), 1, "断线时先留着");
    }
}

/// 服务器只是这一刻断了:同一版马上再试一次就好了,不降版。
#[test]
fn one_silent_close_is_not_about_the_version() {
    let mut h = H::new(|_| {});
    assert_eq!(h.ask(), 2);
    h.drop_conn("Connection reset by peer");
    assert_eq!((h.connects, h.ask()), (2, 2), "没有等,也没有降");
    h.rx(2, &full(1));
    assert_eq!((h.c.status(), h.roas.len()), ("Established", 1));
    assert_eq!(h.warned("trying version 2 once more now"), 1);
    assert_eq!(h.warned("trying version 1"), 0);
    // 收到过东西、连不上都从头数:中间隔着这些的两次不算接连
    let mut h = H::new(|c| c.retry.secs = 20);
    for gap in [true, false, true] {
        assert_eq!(h.ask(), 2, "{:?}", h.log);
        h.drop_conn("");
        if gap {
            assert_eq!(h.ask(), 2);
            let s = h.sock.unwrap();
            h.c.recv(h.now, s, &[2]);
            h.drop_conn("");
        } else {
            h.drop_conn("Connection refused");
        }
        h.run(21);
    }
    assert_eq!(h.warned("trying version 1"), 0, "{:?}", h.log);
}

/// 没有回音就断,接着连不上:是服务器停了,不是版本的事,起来以后还从最高版问。
#[test]
fn a_guess_is_dropped_when_the_server_turns_out_to_be_gone() {
    let refused = "Connection refused";
    let new = || {
        let mut h = H::new(|c| c.retry.secs = 20);
        assert_eq!(h.ask(), 2);
        h.silent(2);
        h
    };
    let mut h = new();
    h.drop_conn(refused);
    h.run(21);
    assert_eq!(h.ask(), 2, "{:?}", h.log);
    // 连接一直没有应答也一样
    let mut h = new();
    h.run(21);
    h.run(21);
    assert_eq!(h.ask(), 2, "{:?}", h.log);
    // 有别的地址时,换过去的那个也从最高版问
    let mut h = new();
    h.c.skipped(h.now, refused);
    assert_eq!(h.ask(), 2);
    // 真不认识版本 2 的:猜的那版收齐了,之后连不上也不往回换
    let mut h = new();
    assert_eq!(h.ask(), 1);
    h.rx(1, &full(1));
    h.drop_conn("");
    h.run(21);
    h.drop_conn(refused);
    h.run(21);
    assert_eq!(h.ask(), 1);
    // 对方说的版本不是猜的:连不上之后还用它
    let mut h = H::new(|c| c.retry.secs = 20);
    assert_eq!(h.ask(), 2);
    refuse(&mut h, 1);
    h.drop_conn(refused);
    h.run(21);
    assert_eq!(h.ask(), 1);
}

/// 几个地址轮着来,一个连不上,一个接受了就断:不等就重连的次数有封顶,之后真要等满重试间隔。
#[test]
fn immediate_reconnects_are_bounded() {
    // `refuse`:连上的那台有时回错误码 4 让降版,有时一声不吭
    for refuses in [false, true] {
        let mut h = H::new(|c| c.retry.secs = 20);
        for round in 0..30 {
            let mut n = 0;
            while h.sock.is_some() {
                h.c.skipped(h.now, "Connection refused");
                let v = h.ask();
                match refuses && v > 0 && n % 2 == 1 {
                    true => refuse(&mut h, v - 1),
                    false => h.drop_conn(""),
                }
                n += 1;
                assert!(n <= 5, "第 {round} 轮不停地连:{:?}", h.log);
            }
            let was = h.connects;
            h.run(19);
            assert_eq!(h.connects, was, "没等满就又连了");
            h.run(2);
            assert_eq!(h.connects, was + 1);
        }
    }
}

/// 收齐过之后一直没有回音:版本不动,一条不清,每隔一个重试间隔再来;接连三次换一个地址。
#[test]
fn after_sync_never_downgrades() {
    let mut h = synced(1);
    h.drop_conn("");
    for n in 2..12 {
        h.run(21);
        assert_eq!((h.connects, h.ask()), (n, 1), "没有多连");
        if n < 7 {
            h.drop_conn("");
        } else {
            // 不断也不理:等满一个重试间隔,自己断开
            h.run(20);
            assert_eq!(h.c.status(), "Transport-Error");
        }
        assert_eq!((h.connects, h.roas.len()), (n, 3), "{:?}", h.log);
    }
    assert_eq!(h.warned("trying version"), 0);
}

/// 收到过东西就重新数。
#[test]
fn after_sync_counts_from_zero_once_heard() {
    let mut h = synced(1);
    let mute = |h: &mut H| {
        h.run(21);
        assert_eq!(h.ask(), 1);
        h.drop_conn("");
    };
    h.drop_conn("");
    mute(&mut h);
    mute(&mut h);
    h.run(21);
    assert_eq!(h.ask(), 1);
    let s = h.sock.unwrap();
    h.c.recv(h.now, s, &[1]);
    h.drop_conn("");
    // 收到一个字节又断的算一次
    assert_eq!(h.spent, 1);
    mute(&mut h);
    mute(&mut h);
    assert_eq!(h.spent, 1);
    mute(&mut h);
    assert_eq!(h.spent, 2, "接连三次没有回音,换地址");
    assert_eq!(h.roas.len(), 3);
    // 恢复了接着用
    h.run(21);
    assert_eq!(h.ask(), 1);
    h.rx(1, &full(9));
    assert_eq!((h.c.status(), h.roas.len()), ("Established", 1));
}

/// 服务器回错误码 4,报文用版本 `v`。
fn refuse(h: &mut H, v: u8) {
    h.rx(
        v,
        &[Pdu::Error {
            code: 4,
            pdu: &[],
            text: &[],
        }],
    );
}

/// 收齐过之后版本来回对不上:错误码 4 要降就马上降(同 BIRD);降了之后落到只认高版本的,等一个重试间隔再升回去。
/// 从头到尾协议不重起,ROA 一条不少。BIRD 在往上那一步会重起、清空。
#[test]
fn version_disputes_keep_the_roas() {
    let mut h = synced(1);
    for round in 0..5 {
        h.drop_conn("");
        h.run(21);
        assert_eq!(h.ask(), 1);
        let n = h.connects;
        refuse(&mut h, 0);
        assert_eq!((h.connects, h.ask()), (n + 1, 0), "降是马上的");
        // 一半的轮次里低版本能收齐
        if round % 2 == 0 {
            h.rx(
                0,
                &[RESP, roa(true, "192.0.2.0", 24, 24, 64496), eod(5, None)],
            );
            assert_eq!(h.c.status(), "Established");
            h.drop_conn("");
            h.run(21);
            assert_eq!(h.ask(), 0, "收齐了就留在这一版");
        }
        let (n, held) = (h.connects, h.roas.len());
        // 只认版本 1 的两种答法:回错误码 4,或者直接用版本 1 答
        if round < 3 {
            refuse(&mut h, 1);
        } else {
            h.rx(1, &[RESP]);
            assert!(matches!(h.last(), Pdu::Error { code: 4, .. }));
        }
        assert_eq!((h.connects, h.roas.len()), (n, held), "升要等,不清空");
        assert_eq!(h.c.status(), "Transport-Error");
        h.run(19);
        assert_eq!(h.connects, n);
        h.run(2);
        assert_eq!((h.connects, h.ask()), (n + 1, 1));
        h.rx(1, &full(6 + round));
        assert_eq!((h.c.status(), h.roas.len()), ("Established", 1));
    }
}

/// 对方说的版本不在配置的范围里:不换,也不清空,接着等;从没收齐过的照旧重起。
#[test]
fn versions_out_of_range_keep_the_roas() {
    for (min, max, says) in [(1, 1, 0), (0, 1, 2), (0, 1, 1)] {
        let mut h = H::new(|c| (c.min_version, c.max_version) = (min, max));
        h.connect();
        h.rx(1, &full(1));
        h.drop_conn("");
        for _ in 0..3 {
            h.run(21);
            assert_eq!(h.ask(), 1);
            refuse(&mut h, says);
            assert_eq!((h.c.status(), h.roas.len()), ("Transport-Error", 1));
        }
    }
}

/// 哪一版都断开:高的两版各试两次,最低版一次,一轮五次;之后等重试间隔,从最高版重来。
#[test]
fn silent_close_on_every_version() {
    let mut h = H::new(|_| {});
    for round in 0..3 {
        for v in [2, 2, 1, 1, 0] {
            assert_eq!(h.ask(), v);
            h.drop_conn("");
        }
        assert_eq!(h.connects, 5 + 5 * round, "降到底就不再马上连");
        assert_eq!(h.spent, 1 + round);
        h.run(599);
        assert_eq!(h.connects, 5 + 5 * round);
        h.run(2);
        assert_eq!(h.connects, 6 + 5 * round);
    }
    // 不低于配置的最低版
    let mut h = H::new(|c| c.min_version = 1);
    for v in [2, 2, 1] {
        assert_eq!(h.ask(), v);
        h.drop_conn("");
    }
    assert_eq!(h.connects, 3);
}

/// 连得上但一直不回:等满重试间隔,降一版马上再试。
#[test]
fn no_reply_downgrades_after_retry() {
    let mut h = H::new(|c| c.retry.secs = 90);
    assert_eq!(h.ask(), 2);
    h.run(89);
    assert_eq!(h.connects, 1);
    h.run(2);
    assert_eq!((h.connects, h.ask()), (2, 1));
    h.rx(1, &full(1));
    assert_eq!(h.c.status(), "Established");
    assert_eq!(h.warned("version 2: no reply for 90 s"), 1);
}

/// 不是版本的事就不降:连不上,或已经开始回了才断。
#[test]
fn other_failures_keep_the_version() {
    let mut h = H::new(|c| c.retry.secs = 20);
    h.drop_conn("Connection refused");
    assert_eq!(h.connects, 1);
    h.run(21);
    assert_eq!(h.ask(), 2);
    let s = h.sock.unwrap();
    h.c.recv(h.now, s, &[2, 3]);
    h.drain();
    h.drop_conn("");
    assert_eq!(h.connects, 2);
    h.run(21);
    assert_eq!(h.ask(), 2);
}

/// 从没收齐过,断在半路的那半份也不能赖着:收齐之前留着用,收齐之后只剩最后那台给的。
#[test]
fn leftovers_of_an_unfinished_sync_go_away() {
    let r = |k: u8| roa(true, &format!("10.0.{k}.0"), 24, 24, 64496);
    let have = |h: &H| -> Vec<String> { h.roas.iter().map(|s| s[..8].into()).collect() };
    let t = Some([100, 20, 900]);
    let new = || H::new(|c| c.retry.secs = 20);
    // 第一次就完整收下:不用标旧
    let mut h = new();
    h.ask();
    h.rx(2, &[RESP, r(1), eod(1, t)]);
    assert_eq!((h.marks, have(&h)), (0, vec!["10.0.1.0".into()]));
    // 第一台给了两条就断,第二台只有其中一条
    let mut h = new();
    h.ask();
    h.rx(2, &[RESP, r(1), r(2)]);
    h.drop_conn("");
    h.run(21);
    h.ask();
    h.rx(2, &[RESP, r(2)]);
    assert_eq!(have(&h), ["10.0.1.0", "10.0.2.0"], "收齐之前先留着");
    h.rx(2, &[eod(1, t)]);
    assert_eq!((h.marks, have(&h)), (1, vec!["10.0.2.0".into()]));
    // 接连两台断在半路,第三台才收齐
    let mut h = new();
    for k in [1, 2] {
        h.ask();
        h.rx(2, &[RESP, r(k)]);
        h.drop_conn("");
        h.run(21);
    }
    assert_eq!(have(&h), ["10.0.1.0", "10.0.2.0"]);
    h.ask();
    h.rx(2, &[RESP, r(3), eod(1, t)]);
    assert_eq!(have(&h), ["10.0.3.0"]);
    // 协议重起时记录整个清掉了,又算第一次
    let mut h = new();
    h.ask();
    h.rx(2, &[RESP, r(1), Pdu::CacheResponse { session: 8 }]);
    assert!(h.roas.is_empty());
    h.run(2);
    h.ask();
    h.rx(2, &[RESP, r(2), eod(1, t)]);
    assert_eq!((h.marks, have(&h)), (0, vec!["10.0.2.0".into()]));
}

/// 这条连接上收齐过的断了还连它;回了几个字节却没收齐的,下次换地址,版本和记录都不动。
#[test]
fn only_a_full_sync_keeps_the_address() {
    let mut h = synced(2);
    h.drop_conn("");
    assert_eq!(h.spent, 0);
    h.run(21);
    h.ask();
    h.rx(2, &[RESP]);
    h.drop_conn("");
    assert_eq!((h.spent, h.roas.len()), (1, 3));
    h.run(21);
    assert_eq!(h.ask(), 2);
    // 开了头就没了下文
    h.rx(2, &[RESP]);
    h.run(21);
    assert_eq!((h.spent, h.sock.is_none()), (2, true));
    // 降版重连不算
    let mut h = H::new(|_| {});
    h.ask();
    h.silent(2);
    h.connect();
    let e = Pdu::Error {
        code: 4,
        pdu: &[],
        text: b"",
    };
    h.rx(0, &[e]);
    assert_eq!((h.spent, h.connects), (0, 4));
}

/// 服务器报错误码 4:直接用它报文里的版本,不逐版试。
#[test]
fn unsupported_version_takes_the_servers() {
    let e = |code| Pdu::Error {
        code,
        pdu: &[],
        text: b"",
    };
    for ver in [0, 1] {
        let mut h = H::new(|_| {});
        assert_eq!(h.ask(), 2);
        h.rx(ver, &[e(4)]);
        assert_eq!(h.connects, 2, "没有等");
        assert_eq!(h.ask(), ver);
        assert_eq!(h.warned("version 2: the server does not support"), 1);
        assert_eq!(h.warned(&format!("trying version {ver} now")), 1);
    }
}

#[test]
fn failures_are_logged_without_flooding() {
    let ip = |s: &str| s.parse().unwrap();
    let mut h = H::new(|c| {
        c.host = "rtr.example.net".into();
        c.retry.secs = 60;
    });
    let refused = "cannot connect: Connection refused";
    for _ in 0..59 {
        h.c.trying(ip("2001:db8::1"));
        h.c.skipped(h.now, "Connection refused");
        h.c.trying(ip("192.0.2.1"));
        h.drop_conn("Connection refused");
        h.run(60);
    }
    // 两个地址各一行
    assert_eq!(h.warned(refused), 2, "{:?}", h.log);
    assert_eq!(h.warned("rtr.example.net (2001:db8::1) port 323"), 1);
    assert_eq!(h.warned("trying the next address"), 1);
    assert_eq!(h.warned("next attempt in 60 s"), 1);
    // 一小时后再写一次;原因变了马上写
    h.run(120);
    h.drop_conn("Connection refused");
    assert_eq!(h.warned(refused), 3);
    h.run(61);
    h.drop_conn("No route to host");
    assert_eq!(h.warned("No route to host"), 1);
    // 好了写一行,之后重新算
    h.run(61);
    h.ask();
    h.rx(1, &full(1));
    assert_eq!(
        h.warned("(192.0.2.1) port 323: synchronized, protocol version 1"),
        1
    );
    h.drop_conn("");
    h.run(21);
    h.ask();
    h.rx(1, &full(2));
    assert_eq!(h.warned("connection lost: closed by the server"), 1);
    assert_eq!(h.warned("synchronized"), 2);
}

/// 坏服务器每秒让它重来一次:日志不能跟着刷。
#[test]
fn restarts_do_not_flood_the_log() {
    let mut h = H::new(|c| c.min_version = 1);
    for _ in 0..30 {
        h.ask();
        h.rx(0, &[RESP]);
        h.run(2);
    }
    assert!(h.connects > 20);
    assert_eq!(h.warned("bad data"), 1);
}

#[test]
fn server_timers_are_logged() {
    let mut h = synced(1);
    let line = "set refresh 100 s, retry 20 s, expire 900 s (configured 3600 s, 600 s, 7200 s)";
    assert_eq!(h.warned(line), 1, "{:?}", h.log);
    h.rx(
        1,
        &[Pdu::SerialNotify {
            session: 7,
            serial: 2,
        }],
    );
    h.rx(1, &[RESP, eod(2, Some([100, 20, 900]))]);
    assert_eq!(h.warned(line), 1, "没变就不再写");
    assert_eq!(synced(0).warned("set refresh"), 0, "版本 0 不带时间");
}

/// 版本 1 的服务器会带三个时间来:写了 `keep` 的用配置的,没写的听服务器的(与 BIRD 相同)。
#[test]
fn keep_decides_whose_timers() {
    for keep in [true, false] {
        let mut h = H::new(|c| {
            let i = |secs| Interval { secs, keep };
            (c.refresh, c.retry, c.expire) = (i(900), i(90), i(172800));
            c.max_version = 1;
        });
        assert_eq!(h.ask(), 1);
        let t = Some([3600, 600, 7200]);
        h.rx(1, &[RESP, roa(true, "192.0.2.0", 24, 24, 64496), eod(1, t)]);
        assert_eq!(h.c.status(), "Established");
        let (refresh, retry, expire) = if keep {
            (900, 90, 172800)
        } else {
            (3600, 600, 7200)
        };
        let mut out = vec![];
        h.c.show(h.now, &mut |_, l| out.push(l.to_string()));
        for s in [
            format!("  Refresh timer   : {refresh}.000/{refresh}"),
            format!("  Expire timer    : {expire}.000/{expire}"),
        ] {
            assert!(out.contains(&s), "{out:#?}");
        }
        assert_eq!(h.warned("server set refresh"), usize::from(!keep));
        // 到点真的按它来:先刷新,断线后按重试间隔再连,过期才清空
        let n = h.sent.len();
        h.run(refresh - 1);
        assert_eq!(h.sent.len(), n);
        h.run(2);
        assert_eq!(h.sent.len(), n + 1);
        h.drop_conn("");
        h.run(retry - 1);
        assert_eq!(h.connects, 1);
        h.run(2);
        assert_eq!(h.connects, 2);
        h.run(expire - refresh - retry - 10);
        assert_eq!(h.roas.len(), 1);
        h.run(20);
        assert!(h.roas.is_empty());
    }
}

#[test]
fn corrupt_data_is_refused() {
    for bad in [
        roa(true, "192.0.2.0", 25, 24, 1),
        roa(true, "192.0.2.0", 24, 33, 1),
    ] {
        let mut h = H::new(|_| {});
        h.connect();
        h.rx(1, &[RESP, bad]);
        assert!(matches!(h.last(), Pdu::Error { code: 0, .. }));
        assert!(h.roas.is_empty());
    }
    let mut h = synced(1);
    h.rx(1, &[Pdu::CacheResponse { session: 8 }]);
    assert!(matches!(h.last(), Pdu::Error { code: 0, .. }));
}

/// 改版本范围、`ignore max length`:能不动就不动,能重置就不重启,记录一直留着。
#[test]
fn reconfigure_versions() {
    type F = fn(&mut RpkiConfig);
    let run = |ver: u8, lost: bool, f: F| {
        let mut h = synced(ver);
        if lost {
            h.drop_conn("");
        }
        let (n, mut cf) = (h.sent.len(), (**h.c.config()).clone());
        f(&mut cf);
        let r = h.c.reconfigure(h.now, cf.into());
        h.drain();
        let asked = h.sent.len() > n;
        (r, h, asked)
    };
    // 连在版本 0,上限改成 1:什么都不用做
    let (r, h, asked) = run(0, false, |c| c.max_version = 1);
    assert_eq!((r, asked, h.roas.len()), (Reconfigure::Applied, false, 3));
    assert_eq!(h.c.status(), "Established");
    // 连在版本 2,上限改成 1:同一条连接上用版本 1 重新要一遍
    let (r, mut h, asked) = run(2, false, |c| c.max_version = 1);
    assert_eq!((r, asked, h.connects), (Reconfigure::Applied, true, 1));
    assert_eq!((h.last(), h.roas.len()), (Pdu::ResetQuery, 3));
    assert_eq!(h.sent.last().unwrap()[0], 1);
    h.rx(1, &full(2));
    assert_eq!((h.c.status(), h.roas.len()), ("Established", 1));
    // 同时改了周期:重连,也不清记录
    let (r, h, _) = run(2, false, |c| {
        c.max_version = 1;
        c.retry.secs = 90;
    });
    assert_eq!((r, h.connects, h.roas.len()), (Reconfigure::Applied, 2, 3));
    // 断着的时候要降、最低版比现在的高:重启
    let (r, ..) = run(2, true, |c| c.max_version = 1);
    assert_eq!(r, Reconfigure::Restart);
    let (r, ..) = run(0, false, |c| c.min_version = 1);
    assert_eq!(r, Reconfigure::Restart);
}

#[test]
fn reconfigure() {
    let mut h = synced(1);
    let mut cf = (**h.c.config()).clone();
    cf.port = 3323;
    assert_eq!(
        h.c.reconfigure(h.now, cf.clone().into()),
        Reconfigure::Restart
    );
    cf.port = 323;
    cf.ignore_max_length = true;
    assert_eq!(h.c.reconfigure(h.now, cf.into()), Reconfigure::Applied);
    h.drain();
    assert_eq!(h.last(), Pdu::ResetQuery);
    h.rx(
        1,
        &[
            RESP,
            roa(true, "192.0.2.0", 24, 24, 64496),
            eod(3, Some([100, 20, 900])),
        ],
    );
    assert_eq!(h.roas.iter().next().unwrap(), "192.0.2.0/24-32 AS64496");
}

#[test]
fn garbage_never_panics_or_grows() {
    let mut x = 1u64;
    let mut r = move |n: u64| {
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (x >> 33) % n
    };
    for _ in 0..3000 {
        let mut h = H::new(|_| {});
        h.connect();
        for _ in 0..20 {
            let mut p = vec![r(4) as u8, r(13) as u8, 0, r(9) as u8];
            let n = 8 + r(40) as u32;
            let claimed = if r(10) == 0 { r(1 << 32) as u32 } else { n };
            p.extend(claimed.to_be_bytes());
            p.extend((8..n).map(|_| if r(3) == 0 { r(256) as u8 } else { 0 }));
            let Some(s) = h.sock else { break };
            h.c.recv(h.now, s, &p);
            h.drain();
        }
        h.run(3000);
    }
}

/// 运行中改 SSH 的几样:都当场重连,记录一条不丢地留到收齐。换了核对服务器的依据,从头要一遍,新的没提到的清掉;
/// 只换登录用的,服务器还是核对过的那个,接着增量。正断着的时候改也一样,不清空。
#[test]
fn reconfigure_ssh() {
    type F = fn(&mut Ssh);
    let base = Ssh {
        user: "a".into(),
        private_key: Some("/k".into()),
        known_hosts: Some("/h".into()),
    };
    // 改哪样,要不要从头要,手里的算不算没核过
    let cases: [(F, bool, bool); 5] = [
        (|s| s.known_hosts = Some("/h2".into()), true, true),
        (|s| s.known_hosts = None, true, false),
        (|s| s.user = "b".into(), false, false),
        (|s| s.private_key = None, false, false),
        (
            |s| (s.user, s.known_hosts) = ("b".into(), Some("/h2".into())),
            true,
            true,
        ),
    ];
    for (f, full_again, doubt) in cases {
        for lost in [false, true] {
            let mut h = H::new(|c| c.ssh = Some(base.clone()));
            h.connect();
            let t = Some([100, 20, 900]);
            h.rx(
                h_version(&h),
                &[
                    RESP,
                    roa(true, "192.0.2.0", 24, 24, 64496),
                    roa(true, "198.51.100.0", 24, 25, 64497),
                    eod(1, t),
                ],
            );
            assert_eq!(h.roas.len(), 2);
            if lost {
                h.drop_conn("");
            }
            let (n, mut cf) = (h.connects, (**h.c.config()).clone());
            f(cf.ssh.as_mut().unwrap());
            assert_eq!(h.c.reconfigure(h.now, cf.into()), Reconfigure::Applied);
            h.drain();
            assert_eq!((h.connects, h.roas.len()), (n + 1, 2), "当场重连,不清空");
            assert_eq!(h.c.remark(h.now).is_empty(), !doubt, "看得出没核过");
            h.connect();
            // 断过的本来就从头要
            let all = full_again || lost;
            assert_eq!(h.last() == Pdu::ResetQuery, all, "{lost}");
            assert_eq!(h.roas.len(), 2, "收齐之前都在");
            if all {
                h.rx(h_version(&h), &full(1));
                assert_eq!(h.roas.len(), 1, "新的没提到的清掉");
            } else {
                h.rx(h_version(&h), &[RESP, eod(1, t)]);
                assert_eq!(h.roas.len(), 2);
            }
            assert_eq!((h.c.status(), &*h.c.remark(h.now)), ("Established", ""));
        }
    }
    // 换地址、换传输方式:重启协议,记录先清空再收,同 BIRD
    for f in [
        (|c| c.port = 2222) as fn(&mut RpkiConfig),
        |c| c.host = "192.0.2.99".into(),
        |c| c.ssh = None,
    ] {
        let mut h = H::new(|c| c.ssh = Some(base.clone()));
        h.connect();
        let mut cf = (**h.c.config()).clone();
        f(&mut cf);
        assert_eq!(h.c.reconfigure(h.now, cf.into()), Reconfigure::Restart);
    }
}
/// 还没收齐过、只有半份时换了核对的依据:没有到期的时候,不能留着,重起协议清掉。只换登录用的不用。
#[test]
fn half_a_copy_does_not_outlive_its_trust() {
    for (hosts, lost) in [(true, false), (true, true), (false, true)] {
        let mut h = H::new(|c| {
            c.ssh = Some(Ssh {
                user: "a".into(),
                private_key: None,
                known_hosts: Some("/h".into()),
            })
        });
        h.connect();
        h.rx(
            h_version(&h),
            &[RESP, roa(true, "192.0.2.0", 24, 24, 64496)],
        );
        assert_eq!(h.roas.len(), 1);
        if lost {
            h.drop_conn("");
        }
        let mut cf = (**h.c.config()).clone();
        let s = cf.ssh.as_mut().unwrap();
        if hosts {
            s.known_hosts = Some("/h2".into());
        } else {
            s.user = "b".into();
        }
        let want = match hosts {
            true => Reconfigure::Restart,
            false => Reconfigure::Applied,
        };
        assert_eq!(h.c.reconfigure(h.now, cf.into()), want);
    }
}

fn ssh(hosts: Option<&str>) -> Option<Ssh> {
    Some(Ssh {
        user: "a".into(),
        private_key: None,
        known_hosts: hosts.map(Into::into),
    })
}
/// 照 `from` 收齐 3 条,服务器给的过期时间是 `expire`;再改成 `to`。
fn retrusted(from: Option<&str>, to: Option<&str>, expire: u32) -> H {
    let mut h = H::new(|c| c.ssh = ssh(from));
    h.connect();
    h.rx(h_version(&h), &three(expire));
    trust(&mut h, to);
    h
}
fn trust(h: &mut H, to: Option<&str>) {
    let mut cf = (**h.c.config()).clone();
    cf.ssh = ssh(to);
    assert_eq!(h.c.reconfigure(h.now, cf.into()), Reconfigure::Applied);
    h.drain();
}
fn three(expire: u32) -> [Pdu<'static>; 5] {
    [
        RESP,
        roa(true, "192.0.2.0", 24, 24, 64496),
        roa(true, "198.51.100.0", 24, 25, 64497),
        roa(true, "203.0.113.0", 24, 24, 64498),
        eod(1, Some([100, 20, expire])),
    ]
}
/// 一直连不上,过 `secs` 秒。连接一开就报失败。
fn refused(h: &mut H, secs: i64, why: &str) {
    let end = h.now.0 + secs * SEC;
    while h.now.0 < end {
        if h.sock.is_some() {
            h.drop_conn(why);
        }
        let next = h.c.next_timeout().map_or(end, |t| t.0).min(end);
        h.run((next - h.now.0 + SEC - 1) / SEC);
    }
}

/// 换了公钥,新的一直核不过:旧的只留 10 分钟,不看服务器给的 `expire`;更短的 `expire` 照旧先到。
#[test]
fn distrusted_roas_last_ten_minutes() {
    for from in [None, Some("/h")] {
        let mut h = retrusted(from, Some("/h2"), 172800);
        assert_eq!(h.said("for 600 s at most"), 1);
        assert_eq!(h.c.remark(h.now), " (ROAs not confirmed, 600 s left)");
        refused(&mut h, 599, "bad key");
        assert_eq!(h.roas.len(), 3);
        assert_eq!(h.c.remark(h.now), " (ROAs not confirmed, 1 s left)");
        assert_eq!(h.said("removing the ROAs"), 0);
        refused(&mut h, 1, "bad key");
        assert!(h.roas.is_empty(), "到点清空");
        assert_eq!(h.said("removing the ROAs"), 1);
        assert_eq!(h.c.remark(h.now), "");
        refused(&mut h, 3000, "bad key");
        assert_eq!(h.said("removing the ROAs"), 1, "只清一次");
    }
    // 收齐 50 秒后才换,`expire` 先到
    let mut h = retrusted(Some("/h"), Some("/h"), 600);
    h.run(50);
    trust(&mut h, Some("/h2"));
    assert_eq!(h.c.remark(h.now), " (ROAs not confirmed, 550 s left)");
    refused(&mut h, 549, "bad key");
    assert_eq!(h.roas.len(), 3);
    refused(&mut h, 1, "bad key");
    assert_eq!((h.roas.len(), h.said("removing the ROAs")), (0, 0));
    let mut h = retrusted(Some("/h"), Some("/h2"), 172800);
    refused(&mut h, 300, "bad key");
    // 改来改去不重新计时
    trust(&mut h, Some("/h3"));
    trust(&mut h, Some("/h"));
    assert_eq!(h.c.remark(h.now), " (ROAs not confirmed, 300 s left)");
    refused(&mut h, 300, "bad key");
    assert!(h.roas.is_empty());
}

/// 到点之前核过了就一条不少,哪怕到点时还在收;收齐以后照旧按 `expire`。收到一半又断了的,到点就清。
#[test]
fn trusted_again_in_time() {
    for cut in [false, true] {
        let mut h = retrusted(None, Some("/h2"), 172800);
        refused(&mut h, 575, "bad key");
        while h.sock.is_none() {
            h.run(1);
        }
        assert!(h.now.0 < 600 * SEC, "{}", h.now.0);
        h.connect();
        let v = h_version(&h);
        let all = three(172800);
        h.rx(v, &all[..2]);
        for _ in 0..30 {
            h.run(1);
            h.rx(v, &all[1..2]);
        }
        assert_eq!(h.roas.len(), 3, "已经核过,正在收");
        assert!(!h.c.remark(h.now).is_empty());
        if cut {
            h.drop_conn("");
            h.run(2);
            assert!(h.roas.is_empty());
            continue;
        }
        h.rx(v, &all[2..]);
        assert_eq!((h.roas.len(), &*h.c.remark(h.now)), (3, ""));
        h.drop_conn("");
        refused(&mut h, 172700, "no route");
        assert_eq!(h.roas.len(), 3, "按 expire 留");
        refused(&mut h, 200, "no route");
        assert!(h.roas.is_empty());
        assert_eq!(h.said("removing the ROAs"), 0);
    }
}

/// 换了公钥之后核对通过了,却一直收不齐:旧的不能跟着一直留。`act` 每秒叫一次,返回清空时离换公钥几秒。
/// 清空以后从头问、收得全。
fn never_done(act: fn(&mut H, &mut bool)) -> i64 {
    let mut h = retrusted(Some("/h"), Some("/h2"), 172800);
    let (at, mut asked) = (h.now.0, false);
    while !h.roas.is_empty() && h.now.0 < at + 5000 * SEC {
        if h.sock.is_some() && !h.connected {
            h.connect();
            asked = true;
        }
        act(&mut h, &mut asked);
        h.run(1);
    }
    let took = (h.now.0 - at) / SEC;
    assert_eq!(h.said("removing the ROAs"), 1);
    assert_eq!(h.c.remark(h.now), "");
    // 清了照常从头收新的
    while h.sock.is_none() {
        h.run(1);
    }
    h.connect();
    assert_eq!(h.last(), Pdu::ResetQuery);
    h.rx(h_version(&h), &three(172800));
    assert_eq!((h.c.status(), h.roas.len()), ("Established", 3));
    took
}
/// 核过之后一直答"没有数据":不往前走,到点就清。
#[test]
fn a_trusted_server_without_data_buys_no_time() {
    let took = never_done(|h, _| {
        if h.last() == Pdu::ResetQuery && h.sock.is_some() && h.c.status() == "Sync-Start" {
            let v = h_version(h);
            h.rx(
                v,
                &[Pdu::Error {
                    code: 2,
                    pdu: &[],
                    text: b"",
                }],
            );
        }
    });
    assert!((600..=601).contains(&took), "{took}");
}
/// 核过之后不出声、又不断开:最多再等一小会儿。
#[test]
fn a_silent_trusted_server_buys_ten_seconds() {
    let took = never_done(|_, _| {});
    assert!((600..=611).contains(&took), "{took}");
}
/// 核过之后一直慢慢发、总也发不完:到硬上限就清。
#[test]
fn a_dripping_trusted_server_hits_the_hard_limit() {
    let took = never_done(|h, asked| {
        if h.sock.is_none() {
            return;
        }
        let v = h_version(h);
        if std::mem::take(asked) {
            h.rx(v, &[RESP]);
        }
        h.rx(v, &[roa(true, "192.0.2.0", 24, 24, 64496)]);
    });
    assert!((900..=901).contains(&took), "{took}");
}

/// 新公钥一直核不过:同一个原因只写一次日志,换了原因再写。
#[test]
fn ssh_failures_are_logged_once() {
    let mut h = retrusted(Some("/h"), Some("/h2"), 172800);
    refused(&mut h, 300, "bad key");
    refused(&mut h, 290, "no file");
    assert_eq!((h.warned("bad key"), h.warned("no file")), (1, 1));
}
fn h_version(h: &H) -> u8 {
    h.sent.last().unwrap()[0]
}
