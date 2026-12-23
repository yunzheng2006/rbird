//! `show ospf …` 的数据与排版。字样、列宽逐字对照 `ospf.c`、`iface.c`、`neighbor.c`。
//!
//! 各命令都用 `w(应答编号, 一行)` 输出,不含结束行。实例没起来时由控制口输出
//! `<编号>-<实例名>: is not up`。

use crate::config::*;
use crate::iface::{IState, OIface};
use crate::lsa::*;
use crate::lsdb::*;
use crate::neigh::NState;
use crate::proto::*;
use rbird_bfd::ifs::*;
use rbird_bfd::util::fmt_time;
use rbird_core::time::BTime;
use rbird_core::{Net, RouterId};
use std::net::IpAddr;

/// 写一行:应答编号与文字。
pub type Writer<'a> = &'a mut dyn FnMut(u16, &str);

/// `show ospf neighbors` 的一行。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NeighborInfo {
    pub router_id: RouterId,
    pub priority: u8,
    /// 如 `Full`。
    pub state: &'static str,
    /// 如 `PtP  `,含补齐的空格。
    pub position: &'static str,
    /// 离判定失联还有多少微秒。
    pub dead_left: i64,
    pub iface: String,
    pub ip: IpAddr,
}

impl NeighborInfo {
    pub fn line(&self) -> String {
        format!(
            "{:<12}\t{:>3}\t{}/{}\t{}\t{:<10} {}",
            self.router_id.to_string(),
            self.priority,
            self.state,
            self.position,
            fmt_time(self.dead_left, 6),
            self.iface,
            self.ip
        )
    }
}

/// `show ospf lsadb` 的筛选。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct LsadbQuery {
    pub scope: Option<LsadbScope>,
    pub ty: Option<u16>,
    pub lsid: Option<u32>,
    /// `self` 传本机路由器号。
    pub router: Option<u32>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LsadbScope {
    Global,
    Area(u32),
    Link,
}

/// `show ospf lsadb` 的一条。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LsaInfo {
    pub scope: LsadbScope,
    /// 链路范围时是接口号。
    pub domain: u32,
    pub ty: u16,
    pub id: RouterId,
    pub router: RouterId,
    pub seq: u32,
    pub age: u16,
    pub checksum: u16,
}

/// `fib` 的遍历次序:按散列值。只用来让 `show ospf` 里网段的次序与 bird 一致。
fn fib_order(n: &Net) -> u32 {
    const P: u64 = 2902958171;
    match n {
        Net::Ip4(p) => p.bits().wrapping_mul(P as u32) ^ (p.plen() as u32) << 26,
        Net::Ip6(p) => {
            let a = p.bits();
            let w = |i: u32| (a >> (96 - 32 * i)) as u32 as u64;
            let mut h = 0u64;
            for i in 0..4 {
                h = h.wrapping_mul(P).wrapping_add(w(i));
            }
            (h.wrapping_mul(P) >> 32) as u32 ^ (p.plen() as u32) << 26
        }
        _ => 0,
    }
}

fn wanted(pattern: Option<&str>, name: &str) -> bool {
    pattern.is_none_or(|p| patmatch(p.as_bytes(), name.as_bytes()))
}

fn net_or_mask(id: u32, mask: u32) -> String {
    // 掩码不合法时 bird 显示 255
    let l = masklen(mask).map_or(255, |l| l as u32);
    format!("{}/{l}", RouterId(id & mask))
}

impl Ospf {
    /// `show ospf`(1014)
    pub fn show(&self, w: Writer<'_>) {
        let c = self.config();
        let yn = |b: bool| if b { "Yes" } else { "No" };
        let mut p = |s: String| w(1014, &s);
        p(format!("{}:", c.name));
        let en = if c.rfc1583 { "enabled" } else { "disabled" };
        p(format!("RFC1583 compatibility: {en}"));
        p(format!("Stub router: {}", yn(c.stub_router)));
        p(format!("RT scheduler tick: {}", c.tick));
        p(format!("Number of areas: {}", self.areas.len()));
        p(format!("Number of LSAs in DB:\t{}", self.db.len()));
        for a in &self.areas {
            let bb = if a.id == 0 { "[BACKBONE]" } else { "" };
            p(format!("\tArea: {} ({}) {bb}", RouterId(a.id), a.id));
            let ifs: Vec<&OIface> = self.ifaces.values().filter(|i| i.area == a.id).collect();
            let nssa = a.cf.kind == AreaKind::Nssa;
            p(format!("\t\tStub:\t{}", yn(a.cf.kind == AreaKind::Stub)));
            p(format!("\t\tNSSA:\t{}", yn(nssa)));
            p(format!("\t\tTransit:\t{}", yn(a.transit)));
            if nssa {
                p(format!(
                    "\t\tNSSA translation:\t{}{}",
                    yn(a.translate != Translate::Off),
                    if a.translate == Translate::Wait {
                        " (run down)"
                    } else {
                        ""
                    }
                ));
            }
            p(format!("\t\tNumber of interfaces:\t{}", ifs.len()));
            let n: usize = ifs.iter().map(|i| i.neighs.len()).sum();
            p(format!("\t\tNumber of neighbors:\t{n}"));
            let f: u32 = ifs.iter().map(|i| i.fadj).sum();
            p(format!("\t\tNumber of adjacent neighbors:\t{f}"));
            for (ext, head, l) in [
                (false, "\t\tArea networks:", &a.cf.networks),
                (true, "\t\tArea external networks:", &a.cf.external),
            ] {
                let mut l: Vec<&AreaNet> = l.iter().collect();
                l.sort_by_key(|n| fib_order(&n.prefix));
                if !l.is_empty() {
                    p(head.into());
                }
                let width = if c.af == Af::Ip4 { 18 } else { 43 };
                for n in l {
                    let hidden = if n.hidden { "Hidden" } else { "Advertise" };
                    let act = if a.active.contains(&(ext, n.prefix)) {
                        "Active"
                    } else {
                        ""
                    };
                    p(format!(
                        "\t\t\t{:>width$}\t{hidden}\t{act}",
                        n.prefix.to_string()
                    ));
                }
            }
        }
    }

    pub fn neighbors(&self, pattern: Option<&str>, now: BTime) -> Vec<NeighborInfo> {
        let mut v = Vec::new();
        for i in self.ifaces.values().filter(|i| wanted(pattern, &i.name)) {
            for n in i.neighs.iter().filter_map(|n| self.neighs.get(n)) {
                v.push(NeighborInfo {
                    router_id: RouterId(n.rid),
                    priority: n.priority,
                    state: n.state.as_str(),
                    position: match () {
                        _ if !i.is_dr_kind() => "PtP  ",
                        _ if n.rid == i.drid => "DR   ",
                        _ if n.rid == i.bdrid => "BDR  ",
                        _ => "Other",
                    },
                    dead_left: n.inactivity_at.map_or(0, |t| (t.0 - now.0).max(0)),
                    iface: i.name.clone(),
                    ip: n.ip,
                });
            }
        }
        v
    }

    /// `show ospf neighbors [<实例>] ["<接口>"]`(1013)
    pub fn show_neighbors(&self, pattern: Option<&str>, now: BTime, w: Writer<'_>) {
        w(1013, &format!("{}:", self.config().name));
        w(
            1013,
            &format!(
                "{:<12}\t{:>3}\t{:<15}\t{:<5}\t{:<10} {}",
                "Router ID", "Pri", "     State", "DTime", "Interface", "Router IP"
            ),
        );
        for n in self.neighbors(pattern, now) {
            w(1013, &n.line());
        }
    }

    /// `show ospf interface [<实例>] ["<接口>"]`(1015)
    pub fn show_interface(&self, pattern: Option<&str>, w: Writer<'_>) {
        let mut p = |s: String| w(1015, &s);
        p(format!("{}:", self.config().name));
        for i in self.ifaces.values().filter(|i| wanted(pattern, &i.name)) {
            let nb = matches!(i.kind, IfaceKind::Nbma | IfaceKind::Ptmp);
            let more = match () {
                _ if i.cf.strict_nonbroadcast && nb => " (strict)",
                _ if i.cf.real_broadcast && !nb => " (real)",
                _ => "",
            };
            let area = RouterId(i.area);
            p(match i.addr.peer {
                _ if !self.v2() => format!("Interface {} (IID {})", i.name, i.instance),
                Some(o) if i.addr.is_peer() => format!("Interface {} (peer {o})", i.name),
                _ => format!("Interface {} ({})", i.name, i.addr.prefix()),
            });
            p(format!("\tType: {}{more}", i.kind.as_str()));
            p(format!("\tArea: {area} ({})", i.area));
            let stub = if i.stub { " (stub)" } else { "" };
            p(format!("\tState: {}{stub}", i.state.as_str()));
            p(format!("\tPriority: {}", i.priority));
            p(format!("\tCost: {}", i.cost));
            if self.config().ecmp > 0 {
                p(format!("\tECMP weight: {}", i.cf.ecmp_weight as u32 + 1));
            }
            p(format!("\tHello timer: {}", i.cf.hello));
            if i.kind == IfaceKind::Nbma {
                p(format!("\tPoll timer: {}", i.cf.poll));
            }
            p(format!("\tWait timer: {}", i.cf.wait));
            p(format!("\tDead timer: {}", i.cf.dead));
            p(format!("\tRetransmit timer: {}", i.cf.retransmit));
            if i.is_dr_kind() {
                let r = RouterId;
                p(format!("\tDesignated router (ID): {}", r(i.drid)));
                p(format!("\tDesignated router (IP): {}", i.drip));
                p(format!("\tBackup designated router (ID): {}", r(i.bdrid)));
                p(format!("\tBackup designated router (IP): {}", i.bdrip));
            }
        }
    }

    // ---- topology / state ----

    fn body(e: &Entry) -> &[u8] {
        e.body.as_deref().unwrap_or(&[])
    }

    /// 排序用的身份:Prefix-LSA 跟在它引用的 LSA 后面。
    fn shown_as(e: &Entry) -> (u16, u32, u32, bool) {
        if e.key.ty == T_PREFIX {
            let (t, id, rt) = prefix_ref(Self::body(e));
            (t, id, rt, true)
        } else {
            (e.key.ty, e.key.id, e.key.rt, false)
        }
    }

    fn put_router(&self, e: &Entry, all: bool, w: &mut dyn FnMut(String)) {
        w(String::new());
        w(format!("\trouter {}", RouterId(e.key.rt)));
        Self::put_distance(e, w);
        let v2 = self.v2();
        let mut links = Vec::new();
        for (_, x) in self.db.iter() {
            let same = x.key.ty == T_RT && x.key.domain == e.key.domain && x.key.rt == e.key.rt;
            if (v2 && x.key == e.key) || (!v2 && same && !x.maxage()) {
                links.extend(rt_links(v2, Self::body(x)));
            }
        }
        for (kind, name) in [(L_VLNK, "vlink"), (L_PTP, "router")] {
            for l in links.iter().filter(|l| l.kind == kind) {
                w(format!("\t\t{name} {} metric {}", RouterId(l.id), l.metric));
            }
        }
        for l in links.iter().filter(|l| l.kind == L_NET) {
            if !v2 {
                w(format!(
                    "\t\tnetwork [{}-{}] metric {}",
                    RouterId(l.id),
                    l.nif,
                    l.metric
                ));
                continue;
            }
            let n = self
                .db
                .find_net2(e.key.domain, l.id)
                .map(|i| self.db.get(i));
            match n.filter(|n| !n.maxage()) {
                Some(n) => {
                    let net = net_or_mask(n.key.id, be32(Self::body(n), 0));
                    w(format!("\t\tnetwork {net} metric {}", l.metric));
                }
                None => w(format!(
                    "\t\tnetwork [{}] metric {}",
                    RouterId(l.id),
                    l.metric
                )),
            }
        }
        if v2 && all {
            for l in links.iter().filter(|l| l.kind == L_STUB) {
                let m = masklen(l.data).map_or(255, |l| l as u32);
                w(format!(
                    "\t\tstubnet {}/{m} metric {}",
                    RouterId(l.id),
                    l.metric
                ));
            }
        }
    }

    fn put_distance(e: &Entry, w: &mut dyn FnMut(String)) {
        w(match e.dist {
            Some(d) => format!("\t\tdistance {d}"),
            None => "\t\tunreachable".into(),
        });
    }

    fn put_network(&self, e: &Entry, w: &mut dyn FnMut(String)) {
        let b = Self::body(e);
        w(String::new());
        if self.v2() {
            w(format!("\tnetwork {}", net_or_mask(e.key.id, be32(b, 0))));
            w(format!("\t\tdr {}", RouterId(e.key.rt)));
        } else {
            w(format!("\tnetwork [{}-{}]", RouterId(e.key.rt), e.key.id));
        }
        Self::put_distance(e, w);
        for r in net_routers(b) {
            w(format!("\t\trouter {}", RouterId(r)));
        }
    }

    fn put_external(&self, e: &Entry, w: &mut dyn FnMut(String)) {
        let x = parse_ext(self.v2(), self.config().af, &e.hdr, Self::body(e));
        let name = if e.key.ty == T_NSSA {
            "nssa-ext"
        } else {
            "external"
        };
        let mut s = format!(
            "\t\t{name} {} metric{} {}",
            x.net.map_or("?".into(), |n| n.to_string()),
            if x.ebit { "2" } else { "" },
            x.metric
        );
        if let Some(a) = x.fwaddr {
            s += &format!(" via {a}");
        }
        if x.tag != 0 {
            s += &format!(" tag {:08x}", x.tag);
        }
        w(s);
    }

    fn put_prefixes(&self, e: &Entry, node: &Entry, w: &mut dyn FnMut(String)) {
        let b = Self::body(e);
        let (t, id, rt) = prefix_ref(b);
        if t != node.key.ty
            || rt != node.key.rt
            || (t == T_RT && id != 0)
            || (t == T_NET && id != node.key.id)
        {
            return;
        }
        for p in prefix_list(b, self.config().af) {
            let n = p.net.map_or("?".into(), |n| n.to_string());
            w(if t == T_RT {
                format!("\t\tstubnet {n} metric {}", p.rest)
            } else {
                format!("\t\taddress {n}")
            });
        }
    }

    /// `show ospf topology [all]`(1016)
    pub fn show_topology(&self, all: bool, w: Writer<'_>) {
        self.sh_state(false, !all, w)
    }

    /// `show ospf state [all]`(1016)
    pub fn show_state(&self, all: bool, w: Writer<'_>) {
        self.sh_state(true, !all, w)
    }

    /// 主节点(路由器、网络)按次序打开,从属的 LSA 排在它后面一起显示。
    fn sh_state(&self, verbose: bool, reachable: bool, out: Writer<'_>) {
        let mut put = |s: String| out(1016, &s);
        let w: &mut dyn FnMut(String) = &mut put;
        let mut area: Vec<&Entry> = Vec::new();
        let mut ext: Vec<(&Entry, bool)> = Vec::new();
        for (_, e) in self
            .db
            .iter()
            .filter(|(_, e)| !e.maxage() && e.body.is_some())
        {
            match e.key.ty {
                T_RT | T_NET => area.push(e),
                T_SUM_NET | T_SUM_RT | T_NSSA | T_PREFIX if verbose => area.push(e),
                T_EXT if verbose => ext.push((e, false)),
                _ => {}
            }
        }
        let v2 = self.v2();
        area.sort_by_key(|e| {
            let (t, id, rt, px) = Self::shown_as(e);
            let net = t == T_NET;
            // v3 的网络以 DR 的路由器号起头;v2 只看网络编号
            let major = if net && v2 { 0 } else { rt };
            let kind = if net { 0 } else { t };
            (e.key.domain, net, major, kind, id, px, e.hdr.sn)
        });
        ext.sort_by_key(|(e, _)| (e.key.rt, e.key.id, e.hdr.sn));

        let mut node: Option<&Entry> = None;
        let mut last_area = None;
        for (n, e) in area.iter().enumerate() {
            if node.is_none() {
                if !matches!(e.key.ty, T_RT | T_NET) || (reachable && e.dist.is_none()) {
                    continue;
                }
                node = Some(e);
                if last_area != Some(e.key.domain) {
                    w(String::new());
                    w(format!("area {}", RouterId(e.key.domain)));
                    last_area = Some(e.key.domain);
                }
            }
            let Some(c) = node else { continue };
            match e.key.ty {
                T_RT if e.key.id == c.key.id => self.put_router(e, verbose, w),
                T_NET => self.put_network(e, w),
                T_SUM_NET if c.key.ty == T_RT => {
                    let (p, m) = parse_sum_net(v2, self.config().af, &e.hdr, Self::body(e));
                    let n = p.net.map_or("?".into(), |n| n.to_string());
                    w(format!("\t\txnetwork {n} metric {m}"));
                }
                T_SUM_RT if c.key.ty == T_RT => {
                    let (r, m, _) = parse_sum_rt(v2, &e.hdr, Self::body(e));
                    w(format!("\t\txrouter {} metric {m}", RouterId(r)));
                }
                T_NSSA => self.put_external(e, w),
                T_PREFIX => self.put_prefixes(e, c, w),
                _ => {}
            }
            let close = area.get(n + 1).is_none_or(|x| {
                x.key.domain != c.key.domain || x.key.rt != c.key.rt || x.key.ty == T_NET
            });
            if close {
                for (x, shown) in ext.iter_mut().filter(|x| x.0.key.rt == c.key.rt) {
                    self.put_external(x, w);
                    *shown = true;
                }
                node = None;
            }
        }
        let mut last = None;
        for (e, _) in ext.iter().filter(|x| !x.1) {
            if reachable && e.dist.is_none() {
                continue;
            }
            if last.is_none() {
                w(String::new());
                w("other ASBRs".into());
            }
            if last != Some(e.key.rt) {
                w(String::new());
                w(format!("\trouter {}", RouterId(e.key.rt)));
                last = Some(e.key.rt);
            }
            self.put_external(e, w);
        }
    }

    // ---- lsadb ----

    pub fn lsadb(&self, q: &LsadbQuery) -> Vec<LsaInfo> {
        let mut v: Vec<&Entry> = Vec::new();
        for (_, e) in self.db.iter().filter(|(_, e)| e.body.is_some()) {
            let raw = self.shown_type(e);
            let s = lsa_scope(e.key.ty);
            let ok = match q.scope {
                None => true,
                Some(LsadbScope::Global) => s == S_AS,
                Some(LsadbScope::Area(a)) => s == S_AREA && e.key.domain == a,
                Some(LsadbScope::Link) => s == S_LINK,
            };
            if ok
                && q.ty.is_none_or(|t| t & 0xfff == raw & 0xfff)
                && q.lsid.is_none_or(|i| i == e.key.id)
                && q.router.is_none_or(|r| r == e.key.rt)
            {
                v.push(e);
            }
        }
        merge_sort(&mut v, &|a, b| {
            // 对照 lsa_compare_for_lsadb():32 位相减取符号,相差过半圈时大的反而在前
            let d = |a: u32, b: u32| (a.wrapping_sub(b) as i32).cmp(&0);
            let (x, y) = (&a.key, &b.key);
            (lsa_scope(y.ty).cmp(&lsa_scope(x.ty)))
                .then_with(|| d(x.domain, y.domain))
                .then_with(|| d(x.rt, y.rt))
                .then_with(|| d(x.id, y.id))
                .then_with(|| x.ty.cmp(&y.ty))
                .then_with(|| d(a.hdr.sn as u32, b.hdr.sn as u32))
        });
        v.iter()
            .map(|e| LsaInfo {
                scope: match lsa_scope(e.key.ty) {
                    S_AS => LsadbScope::Global,
                    S_AREA => LsadbScope::Area(e.key.domain),
                    _ => LsadbScope::Link,
                },
                domain: e.key.domain,
                ty: self.shown_type(e),
                id: RouterId(e.key.id),
                router: RouterId(e.key.rt),
                seq: e.hdr.sn as u32,
                age: e.hdr.age,
                checksum: e.hdr.checksum,
            })
            .collect()
    }

    fn shown_type(&self, e: &Entry) -> u16 {
        e.hdr.type_raw & if self.v2() { 0xff } else { 0xffff }
    }

    /// `show ospf lsadb …`(1017)
    pub fn show_lsadb(&self, q: &LsadbQuery, w: Writer<'_>) {
        let mut p = |s: &str| w(1017, s);
        let mut last = None;
        for l in self.lsadb(q) {
            if last != Some((l.scope, l.domain)) {
                last = Some((l.scope, l.domain));
                p("");
                match l.scope {
                    LsadbScope::Global => p("Global"),
                    LsadbScope::Area(a) => p(&format!("Area {}", RouterId(a))),
                    LsadbScope::Link => {
                        let i = rbird_core::IfIndex(l.domain);
                        p(&format!("Link {}", self.ifs.name(i)));
                    }
                }
                p("");
                p(" Type   LS ID           Router          Sequence   Age  Checksum");
            }
            p(&format!(
                " {:04x}  {:<15} {:<15}  {:08x} {:>5}    {:04x}",
                l.ty,
                l.id.to_string(),
                l.router.to_string(),
                l.seq,
                l.age,
                l.checksum
            ));
        }
    }

    /// 测试与监控用:各接口上已 Full 的邻居数之和。
    pub fn full_neighbors(&self) -> usize {
        self.neighs
            .values()
            .filter(|n| n.state == NState::Full)
            .count()
    }

    /// 接口的状态字样,测试用。
    pub fn iface_state_of(&self, name: &str) -> Option<&'static str> {
        self.ifaces
            .values()
            .find(|i| i.name == name && i.state != IState::Down)
            .map(|i| i.state.as_str())
    }
}

/// 归并排序,分法与 glibc 的 `qsort` 相同。bird 的比较不满足传递性,
/// 标准库的排序遇到会 panic,结果也对不上。
fn merge_sort<T: Copy>(v: &mut [T], cmp: &dyn Fn(&T, &T) -> std::cmp::Ordering) {
    if v.len() < 2 {
        return;
    }
    let n = v.len() / 2;
    let (l, r) = v.split_at_mut(n);
    merge_sort(l, cmp);
    merge_sort(r, cmp);
    let left = l.to_vec();
    let (mut i, mut j) = (0, n);
    while i < left.len() {
        let k = i + j - n;
        if j < v.len() && cmp(&left[i], &v[j]).is_gt() {
            v[k] = v[j];
            j += 1;
        } else {
            v[k] = left[i];
            i += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbird_bfd::util::Rng;

    #[test]
    fn sorts_like_bird() {
        let wrap = |a: &u32, b: &u32| (a.wrapping_sub(*b) as i32).cmp(&0);
        let mut v = [0x0a000300u32, 0xc0000204, 0x0aff0001, 0xc0000203];
        merge_sort(&mut v, &wrap);
        assert_eq!(v, [0xc0000203, 0xc0000204, 0x0a000300, 0x0aff0001]);
        // 比较不可传递时也不得 panic、不得丢元素;可传递时等于普通排序
        let mut r = Rng(9);
        for n in 0..200 {
            let a: Vec<u32> = (0..n).map(|_| r.next_u32()).collect();
            let (mut x, mut y, mut z) = (a.clone(), a.clone(), a);
            merge_sort(&mut x, &wrap);
            merge_sort(&mut y, &|a, b| a.cmp(b));
            z.sort();
            assert_eq!(y, z);
            x.sort();
            assert_eq!(x, z);
        }
    }
}
