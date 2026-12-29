//! 命令行显示:`show protocols all` 的 BGP 部分、`show route` 行尾、BGP 属性行。
//!
//! 写行的闭包收 `(应答编号, 文字)`,编号与 BIRD 相同(1006、1012)。

use crate::api::*;
use crate::attrs::BgpExt;
use crate::msg::Caps;
use rbird_bgp_types::{aspath, attr, community as com};
use rbird_core::*;

/// 应答编号:协议信息、路由属性。
const INFO: u16 = 1006;
const ATTR: u16 = 1012;
/// BIRD 的 `CLI_MSG_SIZE`:一行的缓冲区。
const LINE: usize = 500;

/// `%t`:秒,三位小数。
fn t(us: i64) -> String {
    format!("{}.{:03}", us / 1_000_000, us / 1000 % 1000)
}
fn timer(v: &TimerInfo) -> String {
    format!("{}/{}", t(v.remains.unwrap_or(0)), v.total)
}

/// 通道信息之前的部分。
pub fn show_proto(i: &BgpInfo, out: &mut dyn FnMut(u16, &str)) {
    let mut p = |s: String| out(INFO, &s);
    p(format!("  BGP state:          {}", i.state));
    match &i.neighbor {
        NeighborInfo::Range(r) => p(format!("    Neighbor range:   {}/{}", r.addr, r.len)),
        NeighborInfo::Address(a, None) => p(format!("    Neighbor address: {a}")),
        NeighborInfo::Address(a, Some(n)) => p(format!("    Neighbor address: {a}%{n}")),
    }
    if let Some(n) = i.neighbor_port {
        p(format!("    Neighbor port:    {n}"));
    }
    p(format!("    Neighbor AS:      {}", i.neighbor_as));
    p(format!("    Local AS:         {}", i.local_as));
    if i.gr_active {
        p("    Neighbor graceful restart active".into());
    }
    if let Some(x) = &i.error_wait {
        p(format!("    Error wait:       {}", timer(x)));
    }
    if let Some(x) = &i.connect_delay {
        p(format!("    Connect delay:    {}", timer(x)));
    }
    if let Some(x) = &i.restart_timer {
        p(format!(
            "    Restart timer:    {}/-",
            t(x.remains.unwrap_or(0))
        ));
    }
    if let Some(u) = &i.up {
        p(format!("    Neighbor ID:      {}", u.neighbor_id));
        for (title, c) in [("Local", &u.local_caps), ("Neighbor", &u.neighbor_caps)] {
            p(format!("    {title} capabilities"));
            capability_lines(c).into_iter().for_each(&mut p);
        }
        p(format!("    Session:          {}", u.session));
        let src = u.source_address.map_or("::".into(), |a| a.to_string());
        p(format!("    Source address:   {src}"));
        p(format!("    Hold timer:       {}", timer(&u.hold)));
        p(format!("    Keepalive timer:  {}", timer(&u.keepalive)));
        p(format!("    Send hold timer:  {}", timer(&u.send_hold)));
    }
    if let Some(e) = &i.last_error {
        p(format!("    Last error:       {e}"));
    }
}

/// 接在每个通道的通用信息(`channel_show_info`)后面的几行。
pub fn show_channel(
    c: &BgpChannelInfo,
    table: &dyn Fn(TableId) -> String,
    out: &mut dyn FnMut(u16, &str),
) {
    let mut p = |s: String| out(INFO, &s);
    if let Some(g) = c.neighbor_gr {
        p(format!("    Neighbor GR:    {g}"));
    }
    if let Some(x) = &c.stale_timer {
        p(format!(
            "    LL stale timer: {}/-",
            t(x.remains.unwrap_or(0))
        ));
    }
    match c.next_hop {
        Some((a, None)) => p(format!("    BGP Next hop:   {a}")),
        Some((a, Some(l))) => p(format!("    BGP Next hop:   {a} {l}")),
        None => {}
    }
    if let Some(t) = c.igp_table_ip4 {
        p(format!("    IGP IPv4 table: {}", table(t)));
    }
    if let Some(t) = c.igp_table_ip6 {
        p(format!("    IGP IPv6 table: {}", table(t)));
    }
    if let Some(t) = c.base_table {
        p(format!("    Base table:     {}", table(t)));
    }
}

/// `show protocols all` 里能力部分的各行,已带缩进(`bgp_show_capabilities()`)。
pub fn capability_lines(c: &Caps) -> Vec<String> {
    use crate::msg::{AfCaps, GRF_FORWARDING, GRF_RESTART};
    let mut o: Vec<String> = vec![];
    let afis = |label: &str, f: &dyn Fn(&AfCaps) -> bool| {
        let mut s = format!("        {label}:");
        for a in c.afs.iter().filter(|a| f(a)) {
            match a.af.name() {
                Some(n) => s += &format!(" {n}"),
                None => s += &format!(" <{}/{}>", a.af.afi(), a.af.safi()),
            }
        }
        s
    };
    let any = |f: &dyn Fn(&AfCaps) -> bool| c.afs.iter().any(f);
    let line = |o: &mut Vec<String>, s: &str| o.push(format!("      {s}"));
    if any(&|a| a.ready) {
        line(&mut o, "Multiprotocol");
        o.push(afis("AF announced", &|a| a.ready));
    }
    if c.route_refresh {
        line(&mut o, "Route refresh");
    }
    if any(&|a| a.ext_next_hop) {
        line(&mut o, "Extended next hop");
        o.push(afis("IPv6 nexthop", &|a| a.ext_next_hop));
    }
    if c.ext_messages {
        line(&mut o, "Extended message");
    }
    if c.gr_aware {
        line(&mut o, "Graceful restart");
    }
    if any(&|a| a.gr_able) {
        o.push(format!("        Restart time: {}", c.gr_time));
        if c.gr_flags & GRF_RESTART != 0 {
            o.push("        Restart recovery".into());
        }
        o.push(afis("AF supported", &|a| a.gr_able));
        o.push(afis("AF preserved", &|a| {
            a.gr_af_flags & GRF_FORWARDING != 0
        }));
    }
    if c.as4.is_some() {
        line(&mut o, "4-octet AS numbers");
    }
    if any(&|a| a.add_path != 0) {
        line(&mut o, "ADD-PATH");
        o.push(afis("RX", &|a| a.add_path & 1 != 0));
        o.push(afis("TX", &|a| a.add_path & 2 != 0));
    }
    if c.enhanced_refresh {
        line(&mut o, "Enhanced refresh");
    }
    if c.llgr_aware {
        line(&mut o, "Long-lived graceful restart");
    }
    if any(&|a| a.llgr_able) {
        let t = c.afs.iter().map(|a| a.llgr_time).max().unwrap_or(0);
        o.push(format!("        LL stale time: {t}"));
        o.push(afis("AF supported", &|a| a.llgr_able && a.llgr_time != 0));
        o.push(afis("AF preserved", &|a| {
            a.llgr_flags & GRF_FORWARDING != 0
        }));
    }
    if let Some(h) = &c.hostname {
        line(&mut o, &format!("Hostname: {h}"));
    }
    if let Some(r) = c.role {
        line(
            &mut o,
            &format!("Role: {}", crate::config::Role::name(Some(r))),
        );
    }
    o
}

/// `show route` 行尾:` (100/10) [AS64496i]`,含开头的空格(`bgp_get_route_info`)。
///
/// `dest`、`igp_metric` 用路由表解析后的值;`suppressed` 是 `deterministic med` 压下的记号
/// ([`crate::types::select::SUPPRESSED`])。
pub fn route_info(a: &RouteAttrs, dest: &Dest, igp_metric: u32, suppressed: bool) -> String {
    let mut s = format!(" ({}", a.preference);
    if suppressed {
        s.push('-');
    }
    if a.ext
        .clist(attr::COMMUNITY)
        .is_some_and(|l| l.contains(&com::LLGR_STALE))
    {
        s.push('s');
    }
    let resolvable = *dest != Dest::Unreachable;
    if let Some(m) = crate::types::select::total_aigp(a, dest, igp_metric) {
        s += &format!("/{m}");
    } else if igp_metric != 0 {
        if !resolvable {
            s += "/-";
        } else if igp_metric >= IGP_METRIC_UNKNOWN {
            s += "/?";
        } else {
            s += &format!("/{igp_metric}");
        }
    }
    s += ") [";
    if let Some(o) = a.ext.path().and_then(aspath::last) {
        s += &format!("AS{o}");
    }
    if let Some(o) = a.ext.u32(attr::ORIGIN) {
        s.push(['i', 'e', '?'][(o as usize).min(2)]);
    }
    s.push(']');
    s
}

/// `show route all` 里一个 BGP 属性(`ea_show` 加 `bgp_get_attr`)。
/// 列表放不下一行时按 BIRD 的断点折行。不是 BGP 属性返回假。
pub fn show_attr(e: &ExtAttr<'_>, out: &mut dyn FnMut(u16, &str)) -> bool {
    let id = match e.code {
        // 标签栈存在自己的编号下(254 是线路上能写的号),名字照 BIRD 的
        AttrCode::BGP_MPLS_LABEL_STACK => attr::MPLS_LABEL_STACK,
        c => match attr::id(c) {
            Some(id) => id,
            None => return false,
        },
    };
    let mut head = match attr::known(id) {
        Some((n, _)) => format!("BGP.{n}: "),
        None if e.flags.contains(AttrFlags::TRANSITIVE) => format!("BGP.{id:02x} [t]: "),
        None => format!("BGP.{id:02x}: "),
    };
    match (e.value, id) {
        (AttrRef::Clist(l), attr::MPLS_LABEL_STACK) => {
            let l: Vec<_> = l.iter().map(u32::to_string).collect();
            head += &l.join("/");
        }
        (AttrRef::Clist(l), attr::CLUSTER_LIST) => {
            let size = LINE - head.len();
            let (s, more) =
                com::format_part(l, com::format_cluster, com::Margin::Community, 0, size);
            head += &s;
            if more.is_some() {
                head += " ...";
            }
        }
        (AttrRef::Clist(l), _) => {
            return list(l, com::format_community, com::Margin::Community, head, out)
        }
        (AttrRef::Lclist(l), _) => return list(l, com::format_large, com::Margin::Wide, head, out),
        (AttrRef::Eclist(l), _) => {
            let l: Vec<u64> = l.iter().collect();
            return list(&l, com::format_ext, com::Margin::Wide, head, out);
        }
        (AttrRef::U32(v), attr::ORIGIN) => head += attr::origin_name(v),
        (AttrRef::U32(v), _) => head += &v.to_string(),
        (AttrRef::Bitfield(v), _) => head += &format!("{v:08x}"),
        (AttrRef::RouterId(v), _) => head += &v.to_string(),
        (AttrRef::Ip(a) | AttrRef::NextHop(a, None), _) => head += &a.to_string(),
        (AttrRef::NextHop(a, Some(l)), _) => head += &format!("{a} {l}"),
        (AttrRef::AsPath(p), _) => {
            let room = LINE - head.len();
            let s = aspath::format(p);
            if s.len() < room {
                head += &s;
            } else {
                // BIRD 缓冲区写满时在末尾 12 字节处盖上 "..."
                head += &s[..room.saturating_sub(12)];
                head += "...";
            }
        }
        (AttrRef::Str(s), _) => head += s,
        (AttrRef::Opaque(b), attr::AGGREGATOR | attr::AS4_AGGREGATOR) => {
            head += &attr::format_aggregator(b)
        }
        (AttrRef::Opaque(b), attr::AIGP) => {
            head += &attr::aigp_metric(b).map_or("?".into(), |m| m.to_string())
        }
        (AttrRef::Opaque(b), _) => {
            let bound = LINE - head.len() - 10;
            let mut s = String::new();
            for (i, x) in b.iter().enumerate() {
                if s.len() > bound {
                    s += " ...";
                    break;
                }
                s += &if i > 0 {
                    format!(" {x:02x}")
                } else {
                    format!("{x:02x}")
                };
            }
            head += &s;
        }
    }
    out(ATTR, &format!("\t{head}"));
    true
}

fn list<T>(
    l: &[T],
    f: fn(&mut String, &T),
    m: com::Margin,
    head: String,
    out: &mut dyn FnMut(u16, &str),
) -> bool {
    let (s, mut next) = com::format_part(l, f, m, 0, LINE - head.len());
    out(ATTR, &format!("\t{head}{s}"));
    while let Some(i) = next {
        let (s, n) = com::format_part(l, f, m, i, LINE - 1);
        out(ATTR, &format!("\t\t{s}"));
        next = n;
    }
    true
}
