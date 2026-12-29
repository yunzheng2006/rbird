//! `show route`:选表、逐个前缀输出,对照 `nest/rt-show.c`。

use crate::msg::Msg;
use rbird_conf::Config;
use rbird_core::*;
use rbird_rib::{ExportView, Pick, Query, QueryIter, Rib, Shown, Totals};
use rbird_sys::krt::SyncStatus;
use rbird_sys::{Lane, Mailbox};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::{channel, Sender};
use std::sync::Arc;

pub struct TableJob {
    pub name: Arc<str>,
    pub q: Query,
    pub sync: Option<(ChannelId, Arc<SyncStatus>)>,
}

/// 一次 `show route` 的进度。大表分多次输出,中间照常处理别的事。
pub struct RouteShow {
    pub rib: Arc<Rib>,
    /// 开始时的配置;中途换了配置就停下来(8004)。
    pub cfg: Arc<Config>,
    pub jobs: VecDeque<TableJob>,
    pub cur: Option<(TableJob, QueryIter)>,
    pub verbose: bool,
    pub stats: bool,
    pub count: bool,
    /// 指名要看的表,没有路由也要列出表名。
    pub explicit: bool,
    /// 精确或最长匹配:什么都没有时答 8001。
    pub single: bool,
    /// 上一个输出过 `Table …:` 的表。
    pub last_table: bool,
    pub header_done: bool,
    pub total: Totals,
    pub tables: usize,
    /// 接口名,开始时取一份。
    pub ifaces: HashMap<IfIndex, String>,
    pub names: HashMap<ProtoId, Arc<str>>,
}

/// 一批输出多少个前缀。
const BATCH: usize = 64;
/// 客户端来不及收时,最多攒几批没送出去的。
const AHEAD: usize = 2;
/// 客户端让查询停下来等它收输出,前后加起来这么久、又有别人在排队,就断开它(微秒)。
pub const STALLED: i64 = 30_000_000;
/// 同时最多几个查询在跑,其余在各自的连接里等。只看一个前缀的很快,另有同样多的名额。
const MAX_QUERIES: usize = 16;
/// 其中受限口最多占几个:它占不满,主控制口总有名额。
const MAX_RESTRICTED: usize = 12;

/// 一个查询占的是哪种名额。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Slot {
    pub single: bool,
    pub restricted: bool,
}

/// 各种名额已经用掉多少。
#[derive(Default)]
pub struct Running([[usize; 2]; 2]);

impl Running {
    pub fn total(&self) -> usize {
        self.0.as_flattened().iter().sum()
    }
    pub fn of(&self, s: Slot) -> usize {
        self.0[usize::from(s.single)][usize::from(s.restricted)]
    }
    pub fn take(&mut self, s: Slot) {
        self.0[usize::from(s.single)][usize::from(s.restricted)] += 1;
    }
    pub fn give(&mut self, s: Slot) {
        self.0[usize::from(s.single)][usize::from(s.restricted)] -= 1;
    }
    pub fn room(&self, s: Slot) -> Room {
        let all: usize = self.0[usize::from(s.single)].iter().sum();
        if s.restricted && self.of(s) >= MAX_RESTRICTED {
            Room::NoRestricted
        } else if all >= MAX_QUERIES {
            Room::None
        } else {
            Room::Yes
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Room {
    Yes,
    /// 要等随便哪一个结束。
    None,
    /// 要等受限口的一个结束。
    NoRestricted,
}

/// 排着队的查询。只留命令本身:真正开始时才取接口、协议的快照。
pub struct Queued {
    pub seq: u64,
    pub q: Box<rbird_cli::command::ShowRoute>,
}

/// 主线程手里的一头。查询在自己的线程里跑:分片忙的时候要等,条件又可能要翻完整张表才有结果,
/// 这些都不能让主线程陪着——别的命令(看邻居、看会话)要随时能答。
pub struct Stream {
    pub query: u64,
    pub slot: Slot,
    pub cfg: Arc<Config>,
    /// 让查询线程再出一批;丢掉它就是叫停。
    more: Sender<()>,
    /// 收下了但还没叫它接着出的批数。
    pub owed: usize,
    /// 从什么时候起停下来等客户端收。
    pub blocked: Option<BTime>,
    /// 以前几次一共等了多久(微秒)。只看最近一次的话,每次收一点就能一直占着名额。
    waited: i64,
    cancel: Arc<AtomicBool>,
}

impl Drop for Stream {
    fn drop(&mut self) {
        // 正翻着表的也马上停
        self.cancel.store(true, Relaxed);
    }
}

impl Stream {
    pub fn resume(&mut self) {
        if let Some(t) = self.blocked.take() {
            self.waited += BTime::now().0 - t.0;
        }
        for _ in 0..std::mem::take(&mut self.owed) {
            let _ = self.more.send(());
        }
    }

    /// 前后一共等了客户端多久。
    pub fn stalled(&self, now: BTime) -> i64 {
        self.waited + self.blocked.map_or(0, |t| now.0 - t.0)
    }

    /// 不起线程的一头,连同查询线程那边收到的"接着出"。
    #[cfg(test)]
    pub fn idle(query: u64) -> (Self, std::sync::mpsc::Receiver<()>) {
        let (more, go) = channel();
        for _ in 0..AHEAD {
            let _ = more.send(());
        }
        let s = Self {
            query,
            slot: Slot {
                single: false,
                restricted: false,
            },
            cfg: Arc::new(
                rbird_conf::parse_text("t", "router id 192.0.2.1; protocol device {}\n", None)
                    .unwrap(),
            ),
            more,
            owed: 0,
            blocked: None,
            waited: 0,
            cancel: Arc::default(),
        };
        (s, go)
    }

    /// 起查询线程。结果由 `Msg::Rows` 送回。
    pub fn spawn(
        mut s: RouteShow,
        client: u64,
        query: u64,
        slot: Slot,
        main: Mailbox<Msg>,
        time: impl Fn(BTime) -> String + Send + 'static,
    ) -> std::io::Result<Self> {
        let (more, go) = channel();
        for _ in 0..AHEAD {
            let _ = more.send(());
        }
        let cfg = s.cfg.clone();
        let cancel: Arc<AtomicBool> = Arc::default();
        for j in &mut s.jobs {
            j.q.cancel = Some(cancel.clone());
        }
        std::thread::Builder::new()
            .name("query".into())
            .spawn(move || {
                while go.recv().is_ok() {
                    let mut lines = Vec::new();
                    let mut last = Line(0, String::new());
                    let done = matches!(s.step(BATCH, &time, &mut lines, &mut last), Step::Done);
                    if done && s.gap(&last) {
                        lines.push(Line(1007, String::new()));
                    }
                    let m = Msg::Rows {
                        client,
                        query,
                        lines,
                        last: done.then_some(last),
                    };
                    if main.send_wait(Lane::Data, m).is_err() || done {
                        break;
                    }
                }
                let _ = main.send_wait(Lane::Data, Msg::QueryEnded(slot));
            })?;
        Ok(Self {
            query,
            slot,
            cfg,
            more,
            owed: 0,
            blocked: None,
            waited: 0,
            cancel,
        })
    }
}

pub enum Step {
    More,
    Done,
}

pub struct Line(pub u16, pub String);

impl RouteShow {
    fn header(&mut self, name: &str, out: &mut Vec<Line>) {
        if self.count || self.header_done {
            return;
        }
        if self.last_table {
            out.push(Line(1007, String::new()));
        }
        out.push(Line(1007, format!("Table {name}:")));
        self.last_table = true;
        self.header_done = true;
    }

    /// 输出一批。`time` 把时刻变成文字;最后一行用应答编号大于等于 0 的约定由调用者处理:
    /// 完成时返回 `Done`,并把结尾行放进 `last`。
    pub fn step(
        &mut self,
        max: usize,
        time: &dyn Fn(BTime) -> String,
        out: &mut Vec<Line>,
        last: &mut Line,
    ) -> Step {
        let mut left = max;
        loop {
            if self.cur.is_none() {
                let Some(j) = self.jobs.pop_front() else {
                    return self.finish(last);
                };
                self.header_done = false;
                self.tables += 1;
                if self.count {
                    let t = self.rib.query_count(j.q.clone());
                    self.table_end(&j.name, t, out);
                    continue;
                }
                let it = match self.rib.query(j.q.clone()) {
                    Ok(it) => it,
                    // 不会发生:任何级别都不拒绝,只放慢。真发生了也要说出来,空着会被当成没有路由
                    Err(_) => {
                        *last = Line(8009, "Query failed".into());
                        self.jobs.clear();
                        return Step::Done;
                    }
                };
                if self.explicit && !self.single {
                    let n = j.name.clone();
                    self.header(&n, out);
                }
                self.cur = Some((j, it));
            }
            let Some((job, it)) = &mut self.cur else {
                continue;
            };
            match it.next() {
                Some(n) => {
                    let name = job.name.clone();
                    let sync = job.sync.clone();
                    if !n.routes.is_empty() {
                        self.header(&name, out);
                    }
                    let plain = match rbird_core::flow::of(&n.net) {
                        Some(f) => f.text(rbird_core::flow::ROUTE_TEXT),
                        None => n.net.to_string(),
                    };
                    let (mut head, mut last) = (plain.clone(), None);
                    for (k, r) in n.routes.iter().enumerate() {
                        let label = r.route.attrs.label();
                        if k == 0 || label != last {
                            head = match label {
                                Some(l) => format!("{plain} mpls {l}"),
                                None => plain.clone(),
                            };
                        }
                        last = label;
                        let bad = sync
                            .as_ref()
                            .is_some_and(|(_, s)| r.best && s.is_unsynced(&n.net));
                        self.route(&head, r, bad, time, out);
                        // 同一前缀只有第一条写前缀,标签变了再写一次
                        head.clear();
                    }
                    left = left.saturating_sub(1);
                    if left == 0 {
                        return Step::More;
                    }
                }
                None => {
                    let t = it.totals();
                    let name = job.name.clone();
                    self.cur = None;
                    self.table_end(&name, t, out);
                }
            }
        }
    }

    fn table_end(&mut self, name: &str, t: Totals, out: &mut Vec<Line>) {
        self.total.shown += t.shown;
        self.total.routes += t.routes;
        self.total.networks += t.networks;
        if self.stats && !self.single {
            self.header(name, out);
            out.push(Line(
                1007,
                format!(
                    "{} of {} routes for {} networks in table {name}",
                    t.shown, t.routes, t.networks
                ),
            ));
        }
    }

    fn finish(&mut self, last: &mut Line) -> Step {
        *last = if self.single && self.total.routes == 0 {
            Line(8001, "Network not found".into())
        } else if self.stats && !self.single && self.tables > 1 {
            // 前面空一行由 `finish_gap` 决定
            Line(
                14,
                format!(
                    "Total: {} of {} routes for {} networks in {} tables",
                    self.total.shown, self.total.routes, self.total.networks, self.tables
                ),
            )
        } else {
            Line(0, String::new())
        };
        Step::Done
    }

    /// `Total:` 之前要不要空一行。
    pub fn gap(&self, last: &Line) -> bool {
        last.0 == 14 && self.last_table
    }

    /// `rt_show_rte`
    fn route(
        &self,
        net: &str,
        s: &Shown,
        unsynced: bool,
        time: &dyn Fn(BTime) -> String,
        out: &mut Vec<Line>,
    ) {
        let r = &s.route;
        let a = &r.attrs;
        let hops = a.dest.next_hops();
        let from = match a.from {
            Some(f) if hops.first().and_then(|h| h.gw) != Some(f) => format!(" from {f}"),
            _ => String::new(),
        };
        let mark = match (s.best, unsynced) {
            (true, true) => " !",
            (true, false) => " *",
            _ => "",
        };
        let proto = self.names.get(&r.src.proto).map_or("?", |n| n);
        out.push(Line(
            1007,
            format!(
                "{net:<20} {} [{proto} {}{from}]{mark}{}",
                a.dest.as_str(),
                time(r.lastmod),
                info(a, s.pflags)
            ),
        ));
        for h in hops {
            let mut t = String::new();
            for (i, l) in h.labels.iter().enumerate() {
                t += if i == 0 { " mpls " } else { "/" };
                t += &l.0.to_string();
            }
            if h.onlink {
                t += " onlink";
            }
            if hops.len() > 1 {
                t += &format!(" weight {}", u32::from(h.weight) + 1);
            }
            let dev = self.ifaces.get(&h.iface).map_or("?", |s| s);
            out.push(Line(
                1007,
                match h.gw {
                    Some(gw) => format!("\tvia {gw} on {dev}{t}"),
                    None => format!("\tdev {dev}{t}"),
                },
            ));
        }
        if self.verbose {
            self.attrs(a, out);
        }
    }

    /// `rta_show`
    fn attrs(&self, a: &RouteAttrs, out: &mut Vec<Line>) {
        out.push(Line(
            1008,
            format!("\tType: {} {}", a.source.as_str(), a.scope.as_str()),
        ));
        for e in a.attrs() {
            let bgp = rbird_bgp::show::show_attr(&e, &mut |c, t| out.push(Line(c, t.to_string())));
            if bgp {
                continue;
            }
            if let (AttrCode::ASPA_PROVIDERS, AttrRef::Clist(l)) = (e.code, e.value) {
                // 只写一行,写不下的用 ` ...` 代替(`int_set_format()` 的 -1)
                const ROOM: usize = 500 - "aspa_providers: ".len() - 24;
                let mut s = String::new();
                for (i, p) in l.iter().enumerate() {
                    if s.len() > ROOM {
                        s += " ...";
                        break;
                    }
                    s += &format!("{}{p}", if i > 0 { " " } else { "" });
                }
                out.push(Line(1012, format!("\taspa_providers: {s}")));
                continue;
            }
            out.push(Line(
                1012,
                format!("\t{}", attr(&self.cfg, e.code, e.value)),
            ));
        }
    }
}

/// 行尾的优先级等信息(各协议的 `get_route_info`)。
fn info(a: &RouteAttrs, pflags: u8) -> String {
    match a.source {
        RtsSource::Bgp => {
            let lost = pflags & rbird_bgp::types::select::SUPPRESSED != 0;
            rbird_bgp::show::route_info(a, &a.dest, a.igp_metric, lost)
        }
        RtsSource::Ospf | RtsSource::OspfIa | RtsSource::OspfExt1 | RtsSource::OspfExt2 => {
            rbird_ospf::route_info(a)
        }
        RtsSource::Static => match a.get_u32(AttrCode::IGP_METRIC) {
            Some(m) => format!(" ({}/{m})", a.preference),
            None => format!(" ({})", a.preference),
        },
        RtsSource::L3vpn => match crate::vpn::metric(a, a.igp_metric) {
            m if m < IGP_METRIC_UNKNOWN => format!(" ({}/{m})", a.preference),
            _ => format!(" ({}/?)", a.preference),
        },
        _ => format!(" ({})", a.preference),
    }
}

const KRT_METRICS: [&str; 18] = [
    "",
    "lock",
    "mtu",
    "window",
    "rtt",
    "rttvar",
    "ssthresh",
    "cwnd",
    "advmss",
    "reordering",
    "hoplimit",
    "initcwnd",
    "features",
    "rto_min",
    "initrwnd",
    "quickack",
    "congctl",
    "fastopen_no_cookie",
];

/// 一个不是 BGP 的属性(`ea_show`)。
fn attr(cfg: &Config, code: AttrCode, v: AttrRef<'_>) -> String {
    let value = match v {
        AttrRef::U32(v) => v.to_string(),
        AttrRef::Bitfield(v) => format!("{v:08x}"),
        AttrRef::Ip(ip) => ip.to_string(),
        AttrRef::RouterId(r) => r.to_string(),
        AttrRef::Str(s) => s.to_string(),
        AttrRef::AsPath(p) => rbird_bgp::aspath::format(p),
        AttrRef::Clist(c) => join(c.iter().map(|c| format!("({},{})", c >> 16, c & 0xffff))),
        AttrRef::Lclist(c) => join(c.iter().map(|c| format!("({}, {}, {})", c[0], c[1], c[2]))),
        AttrRef::Eclist(c) => join(c.iter().map(|c| {
            let mut t = String::new();
            rbird_bgp::community::format_ext(&mut t, &c);
            t
        })),
        AttrRef::Opaque(b) => b
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" "),
        AttrRef::NextHop(a, b) => b.map_or(a.to_string(), |b| format!("{a} {b}")),
    };
    if code.is_custom() {
        let name = cfg.symbols.iter().find_map(|(n, s)| match s {
            rbird_conf::Symbol::Attr(a) if AttrCode::custom(a.code) == code => Some(n.to_string()),
            _ => None,
        });
        return format!(
            "{}: {value}",
            name.unwrap_or(format!("{:02x}.{:02x}", code.class_id(), code.id()))
        );
    }
    let id = code.id();
    let (class, name) = match code {
        AttrCode::IGP_METRIC => ("", "igp_metric"),
        AttrCode::MPLS_LABEL => ("", "mpls_label"),
        AttrCode::MPLS_POLICY => ("", "mpls_policy"),
        AttrCode::MPLS_CLASS => ("", "mpls_class"),
        AttrCode::OSPF_METRIC1 => ("OSPF.", "metric1"),
        AttrCode::OSPF_METRIC2 => ("OSPF.", "metric2"),
        AttrCode::OSPF_TAG => return format!("OSPF.tag: 0x{:08x}", v.as_u32().unwrap_or(0)),
        AttrCode::OSPF_ROUTER_ID => ("OSPF.", "router_id"),
        AttrCode::KRT_SOURCE => ("Kernel.", "source"),
        AttrCode::KRT_METRIC => ("Kernel.", "metric"),
        AttrCode::KRT_PREFSRC => ("Kernel.", "prefsrc"),
        AttrCode::KRT_REALM => ("Kernel.", "realm"),
        AttrCode::KRT_SCOPE => ("Kernel.", "scope"),
        c if c.class_id() == ProtoClass::Kernel as u8 => {
            let i = id.wrapping_sub(AttrCode::KRT_METRICS.id()) as usize;
            let bits = |names: &[&str], from: usize| {
                let mut left = v.as_u32().unwrap_or(0);
                let mut t = String::new();
                for (b, n) in names.iter().enumerate().skip(from) {
                    if left & 1 << b != 0 && !n.is_empty() {
                        t += &format!(" {n}");
                        left &= !(1 << b);
                    }
                }
                if left != 0 {
                    t += &format!(" {left:08x}");
                }
                t
            };
            match i {
                1 => return format!("Kernel.lock:{}", bits(&KRT_METRICS, 2)),
                12 => return format!("Kernel.features:{}", bits(&["ecn", "", "", "allfrag"], 0)),
                _ => match KRT_METRICS.get(i).filter(|n| !n.is_empty()) {
                    Some(n) => ("Kernel.", *n),
                    None => return format!("Kernel.{id:02x}: {value}"),
                },
            }
        }
        _ => return format!("{:02x}.{id:02x}: {value}", code.class_id()),
    };
    format!("{class}{name}: {value}")
}

fn join(i: impl Iterator<Item = String>) -> String {
    i.collect::<Vec<_>>().join(" ")
}

pub fn view(m: rbird_cli::command::ExportMode) -> ExportView {
    use rbird_cli::command::ExportMode as M;
    match m {
        M::Preexport => ExportView::PreExport,
        M::Export => ExportView::Export,
        M::Noexport => ExportView::NoExport,
        M::Exported => ExportView::Exported,
    }
}

pub fn pick(addr: Option<Net>, mode: rbird_cli::command::AddrMode) -> Pick {
    use rbird_cli::command::AddrMode as M;
    match (addr, mode) {
        (None, _) => Pick::Within(None),
        (Some(n), M::Equal) => Pick::Exact(n),
        (Some(n), M::For) => Pick::Longest(n),
        (Some(n), M::In) => Pick::Within(Some(n)),
    }
}
