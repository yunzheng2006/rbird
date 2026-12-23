//! `show route`:选表、逐个前缀输出,对照 `nest/rt-show.c`。

use rbird_conf::Config;
use rbird_core::*;
use rbird_rib::{ExportView, Pick, Query, QueryIter, Rib, Shown, Totals};
use rbird_sys::krt::SyncStatus;
use std::collections::{HashMap, VecDeque};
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
                    Err(_) => {
                        *last = Line(8009, "Overloaded, full table walk refused".into());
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
                    let mut head = n.net.to_string();
                    for r in &n.routes {
                        let bad = sync
                            .as_ref()
                            .is_some_and(|(_, s)| r.best && s.is_unsynced(&n.net));
                        self.route(&head, r, bad, time, out);
                        // 同一前缀只有第一条写前缀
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
                info(a)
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
        for e in a.ext.iter() {
            let bgp = rbird_bgp::show::show_attr(&e, &mut |c, t| out.push(Line(c, t.to_string())));
            if !bgp {
                out.push(Line(
                    1012,
                    format!("\t{}", attr(&self.cfg, e.code, e.value)),
                ));
            }
        }
    }
}

/// 行尾的优先级等信息(各协议的 `get_route_info`)。
fn info(a: &RouteAttrs) -> String {
    match a.source {
        RtsSource::Bgp => rbird_bgp::show::route_info(a, &a.dest, a.igp_metric, false),
        RtsSource::Ospf | RtsSource::OspfIa | RtsSource::OspfExt1 | RtsSource::OspfExt2 => {
            rbird_ospf::route_info(a)
        }
        RtsSource::Static => match a.get_u32(AttrCode::IGP_METRIC) {
            Some(m) => format!(" ({}/{m})", a.preference),
            None => format!(" ({})", a.preference),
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
