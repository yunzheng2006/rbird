//! RPKI-RTR 客户端(RFC 6810、8210;参照 `proto/rpki/`)。不碰套接字,用法见 `docs/modules/rpki.md`。

pub mod pdu;

use pdu::{ErrorCode, Pdu};
use rbird_core::*;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Arc;

const SEC: i64 = 1_000_000;
/// 收发缓冲和单条报文的上限,同 BIRD。
pub const MAX_PDU: usize = 65536;
/// BIRD 的发送缓冲,决定 Error 报文里能附带多长的原报文。
const TX_BUFFER: usize = 4096;
/// 同样的失败隔这么久才再写一次日志。
const REPEAT: i64 = 3600 * SEC;
/// 收齐过之后,接连几次一个字节也没收到就换一个地址。
const MUTE_LIMIT: u8 = 3;
/// 两次等满重试间隔之间,最多几次不等就重连。正好够从版本 2 降到 0:高的两版各再试一次,各降一次。
const QUICK: u8 = 4;
/// 换了核对服务器的依据以后,照旧依据收的 ROA 最多再留几秒。留着是为了不让过滤一下子放空,
/// 但不能让已经不被信任的服务器决定留多久:`expire` 可能就是它给的,最多两天。
const DOUBT_LIMIT: u32 = 600;
/// 到点时核过的服务器正在发,再等它几秒。加起来是硬上限,收没收完都清:不然它一直不发完,旧的就一直留着。
const DOUBT_MORE: u32 = 300;
/// 到点时刚问过、还没收到记录的,只再等这么几秒。
const DOUBT_GRACE: u32 = 10;
/// 记着多少种写过日志的失败。
const MAX_FAILURES: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Interval {
    pub secs: u32,
    /// `keep`:不接受服务器给的值。
    pub keep: bool,
}

/// `transport ssh`。两个文件都可以不写。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Ssh {
    pub user: String,
    pub private_key: Option<String>,
    pub known_hosts: Option<String>,
}

/// 协议块的配置。默认值与 `config.Y` 相同。
#[derive(Clone, PartialEq, Debug)]
pub struct RpkiConfig {
    /// `remote` 后面写的地址或主机名,原样显示。
    pub host: String,
    /// 写的是地址时填;主机名由系统侧在每次连接时解析。
    pub ip: Option<IpAddr>,
    pub port: u16,
    pub local_ip: Option<IpAddr>,
    /// `authentication md5` 的密码。
    pub password: Option<Secret>,
    /// 走 SSH;隧道由系统侧架,这里收发的还是 RTR 报文。
    pub ssh: Option<Ssh>,
    pub refresh: Interval,
    pub retry: Interval,
    pub expire: Interval,
    pub ignore_max_length: bool,
    pub min_version: u8,
    pub max_version: u8,
    pub roa4: bool,
    pub roa6: bool,
    pub aspa: bool,
}

impl Default for RpkiConfig {
    fn default() -> Self {
        let i = |secs| Interval { secs, keep: false };
        RpkiConfig {
            host: String::new(),
            ip: None,
            port: 323,
            local_ip: None,
            password: None,
            ssh: None,
            refresh: i(3600),
            retry: i(600),
            expire: i(7200),
            ignore_max_length: false,
            min_version: 0,
            max_version: 2,
            roa4: false,
            roa6: false,
            aspa: false,
        }
    }
}

/// 三个时间的合法范围,配置和服务器给的值都按它查。文字同 BIRD。
pub fn check_refresh(s: u32) -> Result<(), &'static str> {
    match s {
        0 => Err("Minimum allowed refresh interval is 1 second"),
        86401.. => Err("Maximum allowed refresh interval is 86400 seconds"),
        _ => Ok(()),
    }
}
pub fn check_retry(s: u32) -> Result<(), &'static str> {
    match s {
        0 => Err("Minimum allowed retry interval is 1 second"),
        7201.. => Err("Maximum allowed retry interval is 7200 seconds"),
        _ => Ok(()),
    }
}
pub fn check_expire(s: u32) -> Result<(), &'static str> {
    match s {
        ..600 => Err("Minimum allowed expire interval is 600 seconds"),
        172801.. => Err("Maximum allowed expire interval is 172800 seconds"),
        _ => Ok(()),
    }
}

/// 定时器到点时这一轮还没收完,又有一阵没收到记录:等的是那 10 秒,不是整个 `secs`。
fn unfinished(timer: &str, secs: u32) -> String {
    format!("update still unfinished when the {timer} timer ({secs} s) ran out")
}

impl RpkiConfig {
    /// `rpki_check_config()` 与 `rpki_postconfig()`。
    pub fn check(&self) -> Result<(), String> {
        if self.min_version > self.max_version {
            return Err(format!(
                "Impossible min/max version for RPKI: {}/{}",
                self.min_version, self.max_version
            ));
        }
        if self.host.is_empty() {
            return Err("IP address or hostname of cache server must be set".into());
        }
        if !self.roa4 && !self.roa6 && !self.aspa {
            return Err("Channel not specified".into());
        }
        check_refresh(self.refresh.secs)?;
        check_retry(self.retry.secs)?;
        check_expire(self.expire.secs)?;
        Ok(())
    }
}

/// 缓存连接的状态;字样用在 `show protocols`。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Connecting,
    Established,
    Reset,
    SyncStart,
    SyncRunning,
    FastReconnect,
    NoIncrUpdate,
    NoData,
    Fatal,
    Transport,
    Down,
}
impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Connecting => "Connecting",
            State::Established => "Established",
            State::Reset => "Resetting",
            State::SyncStart => "Sync-Start",
            State::SyncRunning => "Sync-Running",
            State::FastReconnect => "Fast-Reconnect",
            State::NoIncrUpdate => "No-Increment-Update-Available",
            State::NoData => "Cache-Error-No-Data-Available",
            State::Fatal => "Fatal-Protocol-Error",
            State::Transport => "Transport-Error",
            State::Down => "Down",
        }
    }
}

/// 套接字编号,用过不再用;过期编号的事件会被忽略。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct SockId(pub u64);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LogClass {
    Trace,
    Info,
    Warn,
}

/// 哪个通道。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Chan {
    Roa4,
    Roa6,
    Aspa,
}

#[derive(Clone, Debug)]
pub enum Output {
    /// 协议状态。`Down` 之后要清掉通道的路由,没被停用就马上再 `start`。
    State(ProtoState),
    /// 按当前配置连接(需要时先解析主机名)。
    Connect(SockId),
    /// 先尽量把已给的字节写出去,再关。
    Close(SockId),
    /// 刚关掉的那条连接没用上:对方那个地址上哪一版都没有回音,或者回了但一次也没收齐。
    /// 主机名还有别的地址时,下次换一个。
    Spent,
    Send(SockId, Vec<u8>),
    /// 加(有属性)或撤一条 ROA、ASPA。来源编号用 0。
    Route(Chan, Net, Option<Arc<RouteAttrs>>),
    /// 与 `Route` 保序。
    Channel(Chan, ChannelOp),
    Log(LogClass, String),
}

/// 重配置结果。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reconfigure {
    Applied,
    Restart,
}

pub const D_ROUTES: u32 = 2;
pub const D_EVENTS: u32 = 16;
pub const D_PACKETS: u32 = 32;

pub struct Rpki {
    name: String,
    cf: Arc<RpkiConfig>,
    debug: u32,
    now: BTime,
    out: VecDeque<Output>,
    proto: ProtoState,
    state: State,
    sock: Option<SockId>,
    next_sock: u64,
    connected: bool,
    rx: Vec<u8>,
    attrs: [Arc<RouteAttrs>; 3],

    session_id: u16,
    /// 还没有会话号:下次要发 Reset Query。
    need_reset: bool,
    serial: u32,
    version: u8,
    last_update: Option<BTime>,
    last_rx_prefix: Option<BTime>,
    refreshing: bool,
    refresh: u32,
    retry: u32,
    expire: u32,
    t_refresh: Option<BTime>,
    t_retry: Option<BTime>,
    t_expire: Option<BTime>,
    /// 上次因致命错误停下的时刻,防止和坏服务器来回猛连。
    fatal_at: Option<BTime>,
    t_open: Option<BTime>,
    /// 这条连接连的是哪个地址。
    peer: Option<IpAddr>,
    /// 这条连接上收到过东西。
    heard: bool,
    /// 这条连接上收齐过。
    fed: bool,
    /// 接连几次连上了、查询发了、一个字节也没收到。收到任何东西就从头数。
    mute: u8,
    /// 现在的版本是没有回音时猜着降的,不是对方说的。
    guessed: bool,
    /// 这一版刚问过一次,没有回音就断了,正在再试。
    twice: bool,
    /// 上次等满重试间隔以来,不等就重连了几次,见 [`hurry`](Self::hurry)。
    quick: u8,
    /// 换过核对服务器的依据,手里的还是照旧依据收的:留到这时为止。收齐一次就不用管了。
    doubt: Option<BTime>,
    /// 什么时候看该不该清。
    t_doubt: Option<BTime>,
    /// 写过日志的失败(版本、地址、原因和怎么办)和写的时刻。收齐一次就清空。
    failures: Vec<(u8, Option<IpAddr>, String, BTime)>,
}

impl Rpki {
    /// `preference` 是三个通道的优先级(ROA4、ROA6、ASPA),默认 100。
    pub fn new(name: &str, cf: Arc<RpkiConfig>, preference: [u16; 3], debug: u32) -> Self {
        let a = |p| Arc::new(RouteAttrs::new(RtsSource::Rpki, Dest::None, p));
        Rpki {
            name: name.into(),
            debug,
            now: BTime(0),
            out: VecDeque::new(),
            proto: ProtoState::Down,
            state: State::Down,
            sock: None,
            next_sock: 0,
            connected: false,
            rx: vec![],
            attrs: preference.map(a),
            session_id: 0,
            need_reset: true,
            serial: 0,
            version: cf.max_version,
            last_update: None,
            last_rx_prefix: None,
            refreshing: false,
            refresh: cf.refresh.secs,
            retry: cf.retry.secs,
            expire: cf.expire.secs,
            t_refresh: None,
            t_retry: None,
            t_expire: None,
            fatal_at: None,
            t_open: None,
            peer: None,
            heard: false,
            fed: false,
            mute: 0,
            guessed: false,
            twice: false,
            quick: 0,
            doubt: None,
            t_doubt: None,
            failures: vec![],
            cf,
        }
    }

    pub fn poll(&mut self) -> Option<Output> {
        self.out.pop_front()
    }
    pub fn config(&self) -> &Arc<RpkiConfig> {
        &self.cf
    }
    pub fn set_debug(&mut self, debug: u32) {
        self.debug = debug;
    }

    fn trace(&mut self, flag: u32, s: impl std::fmt::Display) {
        if self.debug & flag != 0 {
            let t = format!("{}: {s}", self.name);
            self.out.push_back(Output::Log(LogClass::Trace, t));
        }
    }
    fn warn(&mut self, s: impl std::fmt::Display) {
        let t = format!("{}: {s}", self.name);
        self.out.push_back(Output::Log(LogClass::Warn, t));
    }
    fn info(&mut self, s: impl std::fmt::Display) {
        let t = format!("{}: {s}", self.name);
        self.out.push_back(Output::Log(LogClass::Info, t));
    }
    /// 日志里怎么称呼服务器。
    fn server(&self) -> String {
        let (h, p) = (&self.cf.host, self.cf.port);
        match self.peer {
            Some(ip) if self.cf.ip.is_none() => format!("{h} ({ip}) port {p}"),
            _ => format!("{h} port {p}"),
        }
    }
    /// 一次没成,`next` 是接下来怎么办。BIRD 这里只有调试日志;校验一直没起来必须看得见。
    fn failed(&mut self, why: &str, next: &str) {
        let (now, v, ip) = (self.now, self.version, self.peer);
        let what = format!("{why}; {next}");
        // 走 SSH 的只在原因变了时写,不按小时重复:钥匙不对要等人来改,状态在 `show protocols` 里看得到
        let once = self.cf.ssh.is_some();
        self.failures.retain(|f| once || now.0 - f.3 .0 < REPEAT);
        if self
            .failures
            .iter()
            .any(|f| (f.0, f.1, &f.2) == (v, ip, &what))
        {
            return;
        }
        if self.failures.len() >= MAX_FAILURES {
            self.failures.remove(0);
        }
        let s = self.server();
        self.warn(format_args!("RTR server {s}, protocol version {v}: {what}"));
        self.failures.push((v, ip, what, now));
    }
    fn next_retry(&self) -> String {
        format!("next attempt in {} s", self.retry)
    }

    fn set_proto(&mut self, s: ProtoState) {
        if self.proto != s {
            self.proto = s;
            self.out.push_back(Output::State(s));
        }
    }
    fn after(&self, s: u32) -> Option<BTime> {
        Some(BTime(self.now.0 + s as i64 * SEC))
    }

    pub fn start(&mut self, now: BTime) {
        self.now = now;
        if self.proto != ProtoState::Down {
            return;
        }
        let (cf, fatal) = (self.cf.clone(), self.fatal_at);
        // 一切从头来,只留下日志开关、套接字编号和还没取走的输出
        let mut n = Rpki::new(&self.name, cf, [0; 3], self.debug);
        n.attrs = self.attrs.clone();
        n.next_sock = self.next_sock;
        n.out = std::mem::take(&mut self.out);
        n.now = now;
        n.fatal_at = fatal;
        n.peer = self.peer;
        n.failures = std::mem::take(&mut self.failures);
        *self = n;
        self.set_proto(ProtoState::Start);
        self.go(State::Connecting);
    }

    pub fn shutdown(&mut self, now: BTime) {
        self.now = now;
        self.stop();
    }

    /// `rpki_force_restart_proto`
    fn stop(&mut self) {
        self.drop_sock();
        self.state = State::Down;
        self.t_refresh = None;
        self.t_retry = None;
        self.t_expire = None;
        self.t_open = None;
        (self.doubt, self.t_doubt) = (None, None);
        self.set_proto(ProtoState::Down);
    }

    fn drop_sock(&mut self) {
        self.connected = false;
        self.rx = vec![];
        self.t_open = None;
        if let Some(s) = self.sock.take() {
            self.out.push_back(Output::Close(s));
        }
    }

    fn open(&mut self) {
        self.trace(D_EVENTS, "Opening a connection");
        self.next_sock += 1;
        self.heard = false;
        self.fed = false;
        let s = SockId(self.next_sock);
        self.sock = Some(s);
        self.out.push_back(Output::Connect(s));
    }
    fn close(&mut self) {
        self.trace(D_EVENTS, "Closing a connection");
        self.drop_sock();
        self.set_proto(ProtoState::Start);
    }

    /// 状态转移(`rpki_cache_change_state`)。
    fn go(&mut self, new: State) {
        let old = self.state;
        if old == new {
            return;
        }
        self.state = new;
        self.trace(
            D_EVENTS,
            format_args!("Changing from {} to {} state", old.as_str(), new.as_str()),
        );
        match new {
            State::Connecting => {
                self.t_retry = self.after(self.retry);
                if self.sock.is_some() {
                    self.go(State::SyncStart);
                    return;
                }
                match self.fatal_at.take() {
                    // BIRD 会立刻重连;服务器每次都回坏数据时那是个死循环,这里隔一秒
                    Some(t) if self.now.0 - t.0 < SEC => self.t_open = self.after(1),
                    _ => self.open(),
                }
            }
            State::Established => {
                self.t_refresh = self.after(self.refresh);
                self.schedule_expire();
                self.t_retry = None;
                if !std::mem::take(&mut self.failures).is_empty() {
                    let (s, v) = (self.server(), self.version);
                    self.info(format_args!(
                        "RTR server {s}: synchronized, protocol version {v}"
                    ));
                }
            }
            State::Reset => {
                self.need_reset = true;
                self.serial = 0;
                self.go(State::SyncStart);
            }
            State::SyncStart => {
                let q = if self.need_reset {
                    Pdu::ResetQuery
                } else {
                    Pdu::SerialQuery {
                        session: self.session_id,
                        serial: self.serial,
                    }
                };
                self.send(&q);
            }
            State::NoIncrUpdate | State::NoData => {
                if old == State::Established {
                    self.go(State::Reset);
                } else {
                    self.t_retry = self.after(self.retry);
                }
            }
            State::Fatal => {
                self.fatal_at = Some(self.now);
                self.stop();
            }
            State::Transport => {
                self.close();
                self.t_retry = self.after(self.retry);
                self.t_refresh = None;
                self.need_reset = true;
            }
            State::FastReconnect => {
                self.close();
                self.go(State::Connecting);
            }
            State::SyncRunning | State::Down => {}
        }
    }

    fn schedule_expire(&mut self) {
        let end = self.last_update.unwrap_or(self.now).0 + self.expire as i64 * SEC;
        self.t_expire = Some(BTime(end.max(self.now.0 + SEC)));
    }

    fn send(&mut self, p: &Pdu<'_>) {
        if let Some(s) = self.sock.filter(|_| self.connected) {
            self.trace(D_PACKETS, format_args!("Sending {} packet {p}", p.name()));
            self.out.push_back(Output::Send(s, p.encode(self.version)));
        }
    }
    /// 回一条 Error 报文。出错的本身就是 Error 时不回。
    fn send_error(&mut self, code: ErrorCode, raw: &[u8], text: &str) {
        if raw.get(1) == Some(&pdu::ERROR) {
            return;
        }
        let text = &text[..text.len().min(127)];
        let room = (TX_BUFFER - 16 - text.len() - 1) & !3;
        let p = Pdu::Error {
            code: code as u16,
            pdu: &raw[..raw.len().min(room)],
            text: text.as_bytes(),
        };
        self.send(&p);
    }

    /// 连上了。
    pub fn connected(&mut self, now: BTime, s: SockId) {
        self.now = now;
        if self.sock != Some(s) || self.connected {
            return;
        }
        self.connected = true;
        self.trace(D_EVENTS, "Connected");
        self.set_proto(ProtoState::Up);
        self.go(State::SyncStart);
    }

    /// 连接失败或断开;`why` 为空表示对方正常关闭。主机名解析失败也报到这里。
    pub fn closed(&mut self, now: BTime, s: SockId, why: &str) {
        self.now = now;
        if self.sock != Some(s) {
            return;
        }
        if why.is_empty() {
            self.trace(D_EVENTS, "The other side closed a connection");
        } else {
            self.trace(D_EVENTS, format_args!("Lost connection: {why}"));
        }
        self.sock = None;
        let why = if why.is_empty() {
            "closed by the server"
        } else {
            why
        };
        if !self.connected {
            self.unguess();
            let n = self.next_retry();
            self.failed(&format!("cannot connect: {why}"), &n);
            self.go(State::Transport);
        } else if self.heard {
            self.lost(&format!("connection lost: {why}"));
        } else {
            self.ignored(&format!("connection lost before any reply: {why}"), true);
        }
    }

    /// 有过回音,后来断了或没了下文。这条连接上收齐过的,下次还连它;一次也没收齐的换一个,
    /// 不然碰上总是回一半就断的,别的地址好了也轮不到。
    fn lost(&mut self, why: &str) {
        let (fed, n) = (self.fed, self.next_retry());
        self.failed(why, &n);
        self.go(State::Transport);
        if !fed {
            self.out.push_back(Output::Spent);
        }
    }

    /// 查询发了,一个字节也没回来。有的服务器遇到不认识的版本不报错,直接断开或不理,
    /// 所以还没收齐过时降一版马上再试;BIRD 会一直用原来的版本等重试间隔。
    ///
    /// 断开(`cut`)的,同一版马上再试一次,接连两次才降:服务器正好在停,或者一个地址后面有许多台、
    /// 连着的那台撤了,看起来都一样,而降了以后不再往上试。不断也不理的已经等满了一个重试间隔,一次就降。
    ///
    /// 这次起动以来收齐过的不降,同 BIRD:这一版它认识,多半只是网络或服务器一时不行。降了反而危险:
    /// 对方不认识低版本、回个错误,协议就要重起,手里的 ROA 全清掉。
    fn ignored(&mut self, why: &str, cut: bool) {
        let first = self.last_update.is_none();
        if first && self.version > self.cf.min_version && self.hurry() {
            if cut && !std::mem::replace(&mut self.twice, true) {
                let v = self.version;
                self.failed(why, &format!("trying version {v} once more now"));
                self.go(State::FastReconnect);
                return;
            }
            self.twice = false;
            let v = self.version - 1;
            self.failed(why, &format!("trying version {v} now"));
            (self.version, self.guessed) = (v, true);
            self.go(State::FastReconnect);
            return;
        }
        let n = self.next_retry();
        self.failed(why, &n);
        self.mute = self.mute.saturating_add(1);
        // 这个地址哪一版都不行,或者接连几次都这样:下一轮换一个地址
        let spent = first || self.mute >= MUTE_LIMIT;
        self.twice = false;
        if first {
            (self.version, self.guessed) = (self.cf.max_version, false);
        }
        self.go(State::Transport);
        if spent {
            self.mute = 0;
            self.out.push_back(Output::Spent);
        }
    }

    /// 还能不能不等就重连。两次等满重试间隔之间最多 [`QUICK`] 次,只有等满了才重新数:
    /// 别的计数遇到"连不上"会从头来,几个地址轮着"接受了就断"和"连不上"时,光靠它们会一直猛连。
    fn hurry(&mut self) -> bool {
        let ok = self.quick < QUICK;
        self.quick += u8::from(ok);
        ok
    }

    /// 猜着降了版本,紧接着连都连不上:刚才没有回音是服务器正好停了,不是不认识版本,下一次从最高版来。
    /// 不然它起来以后就用低版本收齐,以后不再往上试;ASPA 只有版本 2 才有,会一直空着。
    ///
    /// 用猜的版本收齐过,就是猜对了,不动。
    fn unguess(&mut self) {
        self.twice = false;
        if std::mem::take(&mut self.guessed) && self.last_update.is_none() {
            self.version = self.cf.max_version;
        }
    }

    /// 手里有 ROA,哪怕只是没收齐的半份。
    fn holding(&self) -> bool {
        self.last_update.is_some() || self.last_rx_prefix.is_some()
    }
    /// 版本对不上,而手里有 ROA:断开,等一个重试间隔换成对方说的那一版再来(在配置的范围里才换),手里的留着。
    ///
    /// BIRD 这时重起协议,表先清空,收齐之前全是 NotFound。会碰到:同一个地址后面有几台服务器,认的版本不一样,
    /// 先被一台降到 0,重连又落到只认 1 的那台。只在这里往上换版本,而且要等,两台来回倒也不会猛连。
    fn disagree(&mut self, ver: u8, why: &str) {
        let v = self.version;
        if (self.cf.min_version..=self.cf.max_version).contains(&ver) && ver != v {
            let n = self.next_retry();
            self.failed(why, &format!("keeping the ROAs, {n} with version {ver}"));
            (self.version, self.guessed) = (ver, false);
            self.go(State::Transport);
        } else {
            self.lost(why);
        }
    }

    /// 接下来连的是这个地址。
    pub fn trying(&mut self, ip: IpAddr) {
        self.peer = Some(ip);
    }
    /// 这个地址连不上,马上换同一个主机名的下一个。
    pub fn skipped(&mut self, now: BTime, why: &str) {
        self.now = now;
        self.unguess();
        self.failed(&format!("cannot connect: {why}"), "trying the next address");
    }

    pub fn next_timeout(&self) -> Option<BTime> {
        [
            self.t_refresh,
            self.t_retry,
            self.t_expire,
            self.t_open,
            self.t_doubt,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// 照旧依据收的 ROA 留到 `end` 为止。到点了还能不能再等等,能的话下次什么时候看。
    ///
    /// 只等真的在发的。连着而不往前走的不等:服务器可能一直答"没有数据",或者一声不吭又不断开。
    fn spare(&self, end: BTime) -> Option<BTime> {
        let late = self.now.0 - end.0;
        let recent = self
            .last_rx_prefix
            .is_some_and(|t| self.now.0 - t.0 < i64::from(DOUBT_GRACE) * SEC);
        let limit = match self.state {
            State::SyncRunning if recent => DOUBT_MORE,
            State::SyncStart | State::SyncRunning => DOUBT_GRACE,
            _ => return None,
        };
        (self.connected && late < i64::from(limit) * SEC).then_some(BTime(self.now.0 + SEC))
    }

    /// 计时到点。`rx_pending`:套接字里还有没读的数据。
    pub fn timeout(&mut self, now: BTime, rx_pending: bool) {
        self.now = now;
        let due = |t: &mut Option<BTime>| {
            let d = t.is_some_and(|t| t <= now);
            if d {
                *t = None;
            }
            d
        };
        let stuck = !rx_pending && self.last_rx_prefix.is_none_or(|t| now.0 - t.0 > 10 * SEC);
        if due(&mut self.t_open) && self.state == State::Connecting {
            self.open();
        }
        if due(&mut self.t_expire) && self.last_update.is_some() {
            let left = self
                .last_update
                .map_or(0, |t| t.0 + self.expire as i64 * SEC - now.0);
            if left <= 0 {
                self.trace(D_EVENTS, "All ROAs expired");
                self.stop();
                return;
            }
            self.schedule_expire();
        }
        if due(&mut self.t_doubt) {
            if let Some(more) = self.doubt.and_then(|t| self.spare(t)) {
                self.t_doubt = Some(more);
            } else {
                self.warn("removing the ROAs received under the previous remote public key setting: no server that passed the new check sent a complete set in time");
                // 重起协议,序号一起作废,接着从头收
                self.stop();
                return;
            }
        }
        if due(&mut self.t_refresh) {
            match self.state {
                State::Established => self.go(State::SyncStart),
                State::SyncStart | State::SyncRunning if stuck => {
                    let r = self.refresh;
                    self.trace(
                        D_EVENTS,
                        format_args!(
                            "Sync takes more time than refresh interval {r}s, resetting connection"
                        ),
                    );
                    self.lost(&unfinished("refresh", r));
                }
                _ => {}
            }
            if !matches!(self.state, State::Down | State::Transport) {
                self.t_refresh = self.after(self.refresh);
            }
        }
        if due(&mut self.t_retry) {
            self.quick = 0;
            match self.state {
                State::Established | State::Down => {}
                State::Connecting | State::SyncStart | State::SyncRunning => {
                    if stuck {
                        let r = self.retry;
                        self.trace(D_EVENTS, format_args!("Sync takes more time than retry interval {r}s, resetting connection."));
                        if !self.connected {
                            self.unguess();
                            let n = self.next_retry();
                            self.failed(&format!("cannot connect: no answer for {r} s"), &n);
                            self.go(State::Transport);
                        } else if self.heard {
                            self.lost(&unfinished("retry", r));
                        } else {
                            self.ignored(&format!("no reply for {r} s"), false);
                        }
                    }
                }
                State::NoIncrUpdate | State::NoData => self.go(State::Reset),
                _ => self.go(State::Connecting),
            }
            if !matches!(self.state, State::Established | State::Down) {
                self.t_retry = self.after(self.retry);
            }
        }
    }

    pub fn recv(&mut self, now: BTime, s: SockId, data: &[u8]) {
        self.now = now;
        if self.sock != Some(s) || !self.connected {
            return;
        }
        if !data.is_empty() {
            self.heard = true;
            self.mute = 0;
            self.twice = false;
        }
        let mut buf = std::mem::take(&mut self.rx);
        buf.extend_from_slice(data);
        let mut d = &buf[..];
        while let Some(len) = pdu::length(d) {
            if !(pdu::HEADER..=MAX_PDU).contains(&len) {
                // 与 BIRD 相同:丢掉缓冲里的一切,连接留着
                self.warn(format_args!(
                    "Received invalid packet length {len}, purge the whole receiving buffer"
                ));
                return;
            }
            let Some(p) = d.get(..len) else { break };
            d = &d[len..];
            self.packet(p);
            if self.sock != Some(s) {
                return;
            }
        }
        // 剩下的不足一条,长度已经校验过,不超过 MAX_PDU
        self.rx = d.to_vec();
    }

    fn fatal(&mut self, code: ErrorCode, raw: &[u8], text: &str) {
        self.send_error(code, raw, text);
        self.failed(&format!("bad data: {text}"), "starting over");
        self.go(State::Fatal);
    }

    fn packet(&mut self, raw: &[u8]) {
        let (ver, ty) = (raw[0], raw[1]);
        if ver != self.version && ty != pdu::ERROR && self.need_reset && ty != pdu::SERIAL_NOTIFY {
            if self.last_update.is_none() && ver < self.version && ver >= self.cf.min_version {
                let (mut host, port, v) = (self.cf.host.clone(), self.cf.port, self.version);
                if let Some(s) = &self.cf.ssh {
                    host = format!("{}@{host}", s.user);
                }
                self.trace(
                    D_EVENTS,
                    format_args!("Downgrade session to {host}:{port} from {v} to {ver} version"),
                );
                (self.version, self.guessed) = (ver, false);
            } else if self.holding() {
                self.send_error(
                    ErrorCode::UnsupportedVersion,
                    raw,
                    "PDU with unsupported Protocol version received",
                );
                return self.disagree(ver, &format!("the server answered in version {ver}"));
            } else {
                return self.fatal(
                    ErrorCode::UnsupportedVersion,
                    raw,
                    "PDU with unsupported Protocol version received",
                );
            }
        }
        let Some(min) = pdu::min_len(ty, ver) else {
            let t = format!("Unsupported PDU type {ty} received");
            return self.fatal(ErrorCode::UnsupportedType, raw, &t);
        };
        if raw.len() < min {
            let t = format!(
                "Received {} packet with {} bytes, but expected at least {min} bytes",
                pdu::type_name(ty),
                raw.len()
            );
            return self.fatal(ErrorCode::Corrupt, raw, &t);
        }
        let Some(p) = Pdu::decode(raw) else { return };
        self.trace(D_PACKETS, format_args!("Received {} packet {p}", p.name()));
        match p {
            Pdu::ResetQuery | Pdu::SerialQuery { .. } => {
                self.warn(format_args!(
                    "Received a {} packet that is destined for cache server",
                    p.name()
                ));
            }
            Pdu::SerialNotify { serial, .. } => {
                if self.need_reset {
                    self.trace(
                        D_PACKETS,
                        "Ignore a Serial Notify packet during initial start-up period",
                    );
                } else if serial != self.serial {
                    self.go(State::SyncStart);
                }
            }
            Pdu::CacheResponse { session } => self.cache_response(raw, session),
            Pdu::Prefix {
                add,
                ip,
                len,
                max_len,
                asn,
            } => self.prefix(raw, add, ip, len, max_len, asn),
            Pdu::EndOfData {
                session,
                serial,
                timers,
            } => self.end_of_data(raw, session, serial, timers),
            Pdu::CacheReset => self.go(State::NoIncrUpdate),
            Pdu::Error { code, .. } => self.rx_error(ver, code),
            Pdu::Aspa {
                add,
                customer,
                providers,
            } => self.aspa(add, customer, providers),
            Pdu::RouterKey => {}
        }
    }

    fn channels(&self) -> impl Iterator<Item = Chan> {
        let cf = &self.cf;
        [
            (cf.roa4, Chan::Roa4),
            (cf.roa6, Chan::Roa6),
            (cf.aspa, Chan::Aspa),
        ]
        .into_iter()
        .filter(|c| c.0)
        .map(|c| c.1)
    }

    fn cache_response(&mut self, raw: &[u8], session: u16) {
        if self.need_reset {
            // 手里已经有了,哪怕是没收齐就断的那半份:收完后要去掉没再出现的。
            // BIRD 只在收齐过之后才这样,半份里多出来的会一直留着
            if self.last_update.is_some() || self.last_rx_prefix.is_some() {
                for c in self.channels() {
                    self.out
                        .push_back(Output::Channel(c, ChannelOp::RefreshBegin));
                }
                self.refreshing = true;
            }
            self.session_id = session;
            self.need_reset = false;
        } else if session != self.session_id {
            let t = format!("Wrong session_id {session} in Cache Response PDU");
            return self.fatal(ErrorCode::Corrupt, raw, &t);
        }
        self.go(State::SyncRunning);
    }

    /// 同一个客户 AS 再来一条就是整份换掉。
    fn aspa(&mut self, add: bool, customer: u32, providers: &[u8]) {
        if !self.cf.aspa {
            return self.trace(
                D_ROUTES,
                format_args!("Skip AS{customer}, missing aspa channel"),
            );
        }
        self.last_rx_prefix = Some(self.now);
        let a = add.then(|| {
            let mut a = self.attrs[Chan::Aspa as usize].clone();
            let l: Vec<u32> = pdu::asns(providers).collect();
            Arc::make_mut(&mut a).ext.set(
                AttrCode::ASPA_PROVIDERS,
                AttrFlags(0),
                AttrRef::Clist(&l),
            );
            a
        });
        self.out
            .push_back(Output::Route(Chan::Aspa, Net::Aspa(customer), a));
    }

    fn prefix(&mut self, raw: &[u8], add: bool, ip: IpAddr, len: u8, max_len: u8, asn: u32) {
        let bits = if ip.is_ipv4() { 32 } else { 128 };
        if len > max_len || max_len > bits {
            self.warn("Received corrupt packet from RPKI cache server: invalid pxlen or max_pxlen");
            return self.fatal(
                ErrorCode::Corrupt,
                raw,
                "Corrupted PDU: invalid pxlen or max_pxlen",
            );
        }
        let max_len = if self.cf.ignore_max_length {
            bits
        } else {
            max_len
        };
        let (chan, on, net) = match ip {
            IpAddr::V4(a) => (
                Chan::Roa4,
                self.cf.roa4,
                Prefix4::new(a, len).map(|prefix| Net::Roa4 {
                    prefix,
                    max_len,
                    asn,
                }),
            ),
            IpAddr::V6(a) => (
                Chan::Roa6,
                self.cf.roa6,
                Prefix6::new(a, len).map(|prefix| Net::Roa6 {
                    prefix,
                    max_len,
                    asn,
                }),
            ),
        };
        if !on {
            let n = if ip.is_ipv4() { "roa4" } else { "roa6" };
            return self.trace(
                D_ROUTES,
                format_args!("Skip {ip}/{len}-{max_len} AS{asn}, missing {n} channel"),
            );
        }
        self.last_rx_prefix = Some(self.now);
        let Some(net) = net else {
            return self.warn(format_args!(
                "Ignoring bogus route {ip}/{len}-{max_len} AS{asn}"
            ));
        };
        let a = add.then(|| self.attrs[chan as usize].clone());
        self.out.push_back(Output::Route(chan, net, a));
    }

    fn end_of_data(&mut self, raw: &[u8], session: u16, serial: u32, timers: Option<[u32; 3]>) {
        if session != self.session_id {
            let t = format!(
                "Received Session ID {session}, but expected {}",
                self.session_id
            );
            return self.fatal(ErrorCode::Corrupt, raw, &t);
        }
        if let Some([refresh, retry, expire]) = timers {
            type Check = fn(u32) -> Result<(), &'static str>;
            let cf = self.cf.clone();
            let mut take = |keep: bool, v: u32, check: Check, cur: u32| {
                if keep {
                    return cur;
                }
                match check(v) {
                    Ok(()) => v,
                    Err(e) => {
                        self.warn(format_args!("{e}, received {v} seconds"));
                        cur
                    }
                }
            };
            let (a, b, c) = (
                take(cf.refresh.keep, refresh, check_refresh, 0),
                take(cf.retry.keep, retry, check_retry, 0),
                take(cf.expire.keep, expire, check_expire, 0),
            );
            let old = (self.refresh, self.retry, self.expire);
            // 0 不是合法值,借它表示"沿用原来的"
            for (v, cur) in [
                (a, &mut self.refresh),
                (b, &mut self.retry),
                (c, &mut self.expire),
            ] {
                if v != 0 {
                    *cur = v;
                }
            }
            let new = (self.refresh, self.retry, self.expire);
            if new != old {
                let c = (cf.refresh.secs, cf.retry.secs, cf.expire.secs);
                self.info(format_args!(
                    "RTR server set refresh {} s, retry {} s, expire {} s (configured {} s, {} s, {} s)",
                    new.0, new.1, new.2, c.0, c.1, c.2
                ));
            }
            let k = |i: Interval| if i.keep { "keeps " } else { "" };
            let t = format!(
                "New interval values: refresh: {}{}s, retry: {}{}s, expire: {}{}s",
                k(cf.refresh),
                self.refresh,
                k(cf.retry),
                self.retry,
                k(cf.expire),
                self.expire
            );
            self.trace(D_EVENTS, t);
        }
        if std::mem::take(&mut self.refreshing) {
            for c in self.channels() {
                self.out
                    .push_back(Output::Channel(c, ChannelOp::RefreshEnd));
            }
        }
        self.t_doubt = None;
        if self.doubt.take().is_some() {
            self.info("ROAs confirmed by a server that passed the new check");
        }
        self.last_update = Some(self.now);
        self.fed = true;
        self.serial = serial;
        self.go(State::Established);
    }

    fn rx_error(&mut self, ver: u8, code: u16) {
        match code {
            2 => {
                let n = self.next_retry();
                self.failed("the server has no data yet", &n);
                self.go(State::NoData);
            }
            4 => {
                self.trace(D_PACKETS, "Client uses unsupported protocol version");
                let v = self.version;
                if ver < v && ver >= self.cf.min_version {
                    self.trace(
                        D_EVENTS,
                        format_args!("Downgrading from protocol version {v} to version {ver}"),
                    );
                    let now = self.hurry();
                    let then = match now {
                        true => format!("trying version {ver} now"),
                        false => format!("{} with version {ver}", self.next_retry()),
                    };
                    self.failed("the server does not support this version", &then);
                    (self.version, self.guessed) = (ver, false);
                    self.go(match now {
                        true => State::FastReconnect,
                        false => State::Transport,
                    });
                } else if self.holding() {
                    self.disagree(
                        ver,
                        &format!("the server rejected this version and answered in version {ver}"),
                    );
                } else {
                    self.trace(D_PACKETS, format_args!("Got UNSUPPORTED_PROTOCOL_VER error PDU with invalid values, current version: {v}, PDU version: {ver}"));
                    self.failed(
                        &format!("the server rejected this version and answered in version {ver}"),
                        "starting over",
                    );
                    self.go(State::Fatal);
                }
            }
            0 | 1 | 3 | 5 => {
                self.failed(
                    &format!("the server reported error {code}"),
                    "starting over",
                );
                self.go(State::Fatal);
            }
            _ => {
                self.trace(
                    D_PACKETS,
                    format_args!("Error unknown, server sent unsupported error code {code}"),
                );
                self.failed(
                    &format!("the server reported error {code}"),
                    "starting over",
                );
                self.go(State::Fatal);
            }
        }
    }

    /// 换新配置(`rpki_reconfigure_cache`)。返回 `Restart` 时没有改动任何东西。
    pub fn reconfigure(&mut self, now: BTime, new: Arc<RpkiConfig>) -> Reconfigure {
        self.now = now;
        let old = self.cf.clone();
        if old.host != new.host
            || old.ip != new.ip
            || old.port != new.port
            || old.local_ip != new.local_ip
            || old.password != new.password
            || old.ssh.is_some() != new.ssh.is_some()
            || (old.roa4, old.roa6, old.aspa) != (new.roa4, new.roa6, new.aspa)
            || new.min_version > self.version
        {
            return Reconfigure::Restart;
        }
        let lower = new.max_version < self.version;
        let reset = lower || old.ignore_max_length != new.ignore_max_length;
        // 换了核对服务器的依据:手里的是照旧依据收的,重连以后从头要一遍,新的没提到的清掉。收齐之前旧的留着
        let trust = |c: &RpkiConfig| c.ssh.as_ref().map(|s| s.known_hosts.clone());
        let timers = (old.refresh, old.retry, old.expire) != (new.refresh, new.retry, new.expire);
        if (reset || timers || self.state == State::Down) && self.state != State::Established {
            return Reconfigure::Restart;
        }
        // 只有没收齐过的半份,又是照旧依据收的:它没有到期的时候,新依据一直核不过就会一直留着。清掉重来
        if trust(&old) != trust(&new) && self.last_update.is_none() && self.last_rx_prefix.is_some()
        {
            return Reconfigure::Restart;
        }
        // 正断着时改钥匙也不重启协议:重启会先清空记录,BIRD 就是这样。马上照新的去连,手里的留到收齐
        let (reset, timers) = (
            reset || trust(&old) != trust(&new),
            timers || old.ssh != new.ssh,
        );
        if lower {
            (self.version, self.guessed) = (new.max_version, false);
        }
        for (o, n, cur) in [
            (old.refresh, new.refresh, &mut self.refresh),
            (old.retry, new.retry, &mut self.retry),
            (old.expire, new.expire, &mut self.expire),
        ] {
            if o != n {
                *cur = n.secs;
            }
        }
        // 改成不核对的不算:手里的是核对过的服务器给的。之前就没核过的接着算,再改一次也不重新计时
        let checked = new.ssh.as_ref().is_some_and(|s| s.known_hosts.is_some());
        let changed = trust(&old) != trust(&new) && checked && self.last_update.is_some();
        self.cf = new;
        if changed {
            if self.doubt.is_none() {
                self.doubt = self.after(DOUBT_LIMIT);
                self.t_doubt = self.doubt;
            }
            let left = self.doubt_left(now).unwrap_or(0);
            self.warn(format_args!(
                "remote public key setting changed: ROAs already received are kept until the server passes the new check, for {left} s at most"
            ));
        }
        if timers {
            if reset {
                self.need_reset = true;
                self.serial = 0;
            }
            self.go(State::FastReconnect);
        } else if reset {
            self.go(State::Reset);
        }
        Reconfigure::Applied
    }

    /// 起动以来收到过 End of Data。之后断开重连、ROA 过期,仍然为真。
    ///
    /// 只说明收齐了:此前的 `Output` 可能还没取走,更不等于已经进了路由表。
    pub fn loaded(&self) -> bool {
        self.last_update.is_some()
    }

    /// `show protocols` 的 info 栏。
    pub fn status(&self) -> &'static str {
        match self.proto {
            ProtoState::Down => "",
            _ => self.state.as_str(),
        }
    }

    /// 照旧依据收的 ROA 最多还能留几秒;`expire` 先到的按它。
    fn doubt_left(&self, now: BTime) -> Option<i64> {
        // 过了点还没清,是在等它收完,最多到硬上限
        let end = match self.doubt?.0 {
            end if end > now.0 => end,
            end => end + i64::from(DOUBT_MORE) * SEC,
        };
        let expire = self
            .last_update
            .map_or(end, |t| t.0 + self.expire as i64 * SEC);
        Some(((end.min(expire) - now.0) / SEC).max(0))
    }

    /// 跟在 [`status`](Self::status) 后面的话。
    pub fn remark(&self, now: BTime) -> String {
        self.doubt_left(now).map_or_else(String::new, |s| {
            format!(" (ROAs not confirmed, {s} s left)")
        })
    }

    /// `show protocols all` 里通道之前的部分,写行闭包收 `(应答编号, 文字)`。
    /// 之后按次序输出 roa4、roa6、aspa 通道;没有的通道输出 `  No roa4 channel` 一类。
    ///协议处于 down 时什么都不显示。
    pub fn show(&self, now: BTime, out: &mut dyn FnMut(u16, &str)) {
        if self.proto == ProtoState::Down {
            return;
        }
        let secs = |us: i64| format!("{}.{:03}", us / SEC, us / 1000 % 1000);
        let mut p = |s: String| out(1006, &s);
        p(format!("  Cache server:     {}", self.cf.host));
        let usual = if self.cf.ssh.is_some() { 22 } else { 323 };
        if self.cf.port != usual {
            p(format!("  Cache port:       {}", self.cf.port));
        }
        p(format!("  Status:           {}", self.state.as_str()));
        if let Some(s) = self.doubt_left(now) {
            p(format!("  ROAs:             received under the previous remote public key setting, not confirmed, {s} s left"));
        }
        let t = if self.cf.ssh.is_some() {
            "SSHv2"
        } else if self.cf.password.is_some() {
            "TCP-MD5"
        } else {
            "Unprotected over TCP"
        };
        p(format!("  Transport:        {t}"));
        p(format!("  Protocol version: {}", self.version));
        if self.need_reset {
            p("  Session ID:       ---".into());
        } else {
            p(format!("  Session ID:       {}", self.session_id));
        }
        match self.last_update {
            Some(t) => {
                p(format!("  Serial number:    {}", self.serial));
                p(format!(
                    "  Last update:      before {} s",
                    secs(now.0 - t.0)
                ));
            }
            None => {
                p("  Serial number:    ---".into());
                p("  Last update:      ---".into());
            }
        }
        for (n, t, total) in [
            ("Refresh timer", self.t_refresh, self.refresh),
            ("Retry timer", self.t_retry, self.retry),
            ("Expire timer", self.t_expire, self.expire),
        ] {
            match t {
                Some(t) => p(format!("  {n:<16}: {}/{total}", secs((t.0 - now.0).max(0)))),
                None => p(format!("  {n:<16}: ---")),
            }
        }
    }
}
