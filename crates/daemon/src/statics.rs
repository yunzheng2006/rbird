//! `protocol static`,对照 `proto/static/static.c`。这里只管"现在该发布什么";
//! 路由后面的 `{ … }` 语句由提交方执行。

use crate::direct::Change;
use rbird_conf::{StaticConfig, StaticDest, StaticNexthop, StaticRoute};
use rbird_core::*;
use rbird_sys::iface::find_neighbor;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

/// 查 BFD 会话是不是通的;`None` 表示会话还没建立,按不通算。
pub type BfdUp<'a> = &'a dyn Fn(IpAddr, IfIndex) -> Option<bool>;

struct Item {
    cfg: StaticRoute,
    /// 同一前缀的第几条,作路由来源编号(`static_index_routes`)。
    index: u32,
    /// 每个下一跳此刻能不能用;不能用的显示 `(dormant)`。
    active: Vec<bool>,
    /// 现在发布着的去向;`None` 是没发布。
    announced: Option<Dest>,
    /// 没写提供者的 ASPA:报过警了。
    warned: bool,
}

pub struct Static {
    cfg: StaticConfig,
    /// 协议写的 `vrf`,只在它的接口里找直连的下一跳;写法同 [`find_neighbor`]。
    /// 点名了接口的不限,但进过这个 VRF 又搬走的不再用,与 BIRD 相同。
    vrf: Option<Option<IfIndex>>,
    /// 起来之后在这个 VRF 里见过的接口。
    seen: HashSet<IfIndex>,
    pub preference: u16,
    /// 有 `mpls` 通道时,它的标签策略。
    pub label_policy: Option<u32>,
    items: Vec<Item>,
}

/// 发布一条要交代的事:哪一条配置(用来找语句),以及变化本身。
pub struct Announce {
    pub cmds: Option<FilterId>,
    pub change: Change,
}

fn index(routes: &[StaticRoute]) -> Vec<Item> {
    let mut seen: HashMap<Net, u32> = HashMap::new();
    routes
        .iter()
        .map(|r| {
            let n = seen.entry(r.net).or_insert(0);
            *n += 1;
            Item {
                cfg: r.clone(),
                index: *n - 1,
                active: match &r.dest {
                    StaticDest::Nexthops(v) => vec![false; v.len()],
                    _ => Vec::new(),
                },
                announced: None,
                warned: false,
            }
        })
        .collect()
}

impl Static {
    pub fn new(cfg: StaticConfig, preference: u16, label_policy: Option<u32>) -> Self {
        Self {
            items: index(&cfg.routes),
            cfg,
            vrf: None,
            seen: HashSet::new(),
            preference,
            label_policy,
        }
    }

    /// `Invalid next hop … of static route …`:起来时要告警的下一跳。
    pub fn invalid(&self) -> Vec<String> {
        let mut v = Vec::new();
        for i in &self.items {
            let StaticDest::Nexthops(h) = &i.cfg.dest else {
                continue;
            };
            for n in h {
                let Some(via) = n.via else { continue };
                let scope = rbird_sys::iface::host_scope(via);
                let bad = match scope {
                    None | Some(Scope::Host) => true,
                    Some(Scope::Link) => n.iface.is_none(),
                    _ => n.onlink && n.iface.is_none(),
                };
                if bad {
                    v.push(format!(
                        "Invalid next hop {via} of static route {}",
                        i.cfg.net
                    ));
                }
            }
        }
        v
    }

    /// 点名的接口;搬出这个 VRF 的当作没有。
    fn named<'a>(&self, name: &str, ifaces: &'a [Arc<Iface>]) -> Option<&'a Arc<Iface>> {
        let i = ifaces.iter().find(|i| i.name == name)?;
        let left = self.vrf.is_some_and(|v| !i.in_vrf(v)) && self.seen.contains(&i.index);
        (!left).then_some(i)
    }

    /// 接口变了,[`bfd_wants`](Self::bfd_wants) 和 [`update`](Self::update) 之前先叫它。
    pub fn set_vrf(&mut self, vrf: Option<Option<IfIndex>>, ifaces: &[Arc<Iface>]) {
        self.vrf = vrf;
        if let Some(v) = vrf {
            let inside = ifaces.iter().filter(|i| i.in_vrf(v));
            self.seen.extend(inside.map(|i| i.index));
        }
    }

    /// 没写提供者的 ASPA,每条报一次;`name` 是协议名。
    pub fn warn_unlisted(&mut self, name: &str) {
        for i in self.items.iter_mut().filter(|i| !i.warned) {
            if let (Net::Aspa(a), StaticDest::None) = (i.cfg.net, &i.cfg.dest) {
                i.warned = true;
                crate::log!(
                    Warn,
                    "{name}: ASPA {a} configured with no provider list, ignoring the whole rule"
                );
            }
        }
    }

    fn hop(&self, n: &StaticNexthop, ifaces: &[Arc<Iface>], bfd: BfdUp) -> Option<NextHop> {
        let named = |name: &str| self.named(name, ifaces);
        let iface = match (&n.iface, n.via) {
            // 只写了接口:接口可用就行
            (Some(name), None) => named(name).filter(|i| i.flags.up)?.clone(),
            (want, Some(via)) => {
                let want = match want {
                    Some(name) => Some(named(name)?.index),
                    None => None,
                };
                let nb = find_neighbor(ifaces, via, want, n.onlink, self.vrf)?;
                // 是自己的地址时不查 BFD(`nb->scope > 0`),但下一跳照样算可用
                if n.bfd && nb.scope > Scope::Host && bfd(via, nb.iface.index) != Some(true) {
                    return None;
                }
                nb.iface
            }
            (None, None) => return None,
        };
        if self.cfg.check_link && !iface.flags.link_up {
            return None;
        }
        Some(NextHop {
            gw: n.via,
            iface: iface.index,
            onlink: n.onlink,
            weight: n.weight,
            labels: n.labels.iter().map(|l| Label(*l)).collect(),
        })
    }

    /// 现在需要哪些 BFD 会话:(对端, 接口, 本地地址)(`static_update_bfd`)。
    pub fn bfd_wants(&self, ifaces: &[Arc<Iface>]) -> Vec<(IpAddr, IfIndex)> {
        let mut v = Vec::new();
        for i in &self.items {
            let StaticDest::Nexthops(h) = &i.cfg.dest else {
                continue;
            };
            for n in h.iter().filter(|n| n.bfd) {
                let Some(via) = n.via else { continue };
                let want = match &n.iface {
                    Some(name) => match self.named(name, ifaces) {
                        Some(i) => Some(i.index),
                        None => continue,
                    },
                    None => None,
                };
                let nb = find_neighbor(ifaces, via, want, n.onlink, self.vrf);
                if let Some(nb) = nb.filter(|nb| nb.scope > Scope::Host) {
                    let k = (via, nb.iface.index);
                    if !v.contains(&k) {
                        v.push(k);
                    }
                }
            }
        }
        v
    }

    /// 按当前接口和 BFD 状态重算,给出变化。
    pub fn update(&mut self, ifaces: &[Arc<Iface>], bfd: BfdUp) -> Vec<Announce> {
        self.run(ifaces, bfd, false)
    }
    /// `reload in`:没变的也再报一遍。
    pub fn reload(&mut self, ifaces: &[Arc<Iface>], bfd: BfdUp) -> Vec<Announce> {
        self.run(ifaces, bfd, true)
    }

    fn run(&mut self, ifaces: &[Arc<Iface>], bfd: BfdUp, all: bool) -> Vec<Announce> {
        let mut out = Vec::new();
        let mut items = std::mem::take(&mut self.items);
        for i in &mut items {
            let dest = match &i.cfg.dest {
                // 没写提供者的整条不算(报过警)
                StaticDest::None if matches!(i.cfg.net, Net::Aspa(_)) => None,
                StaticDest::None | StaticDest::Aspa(_) => Some(Dest::None),
                StaticDest::Recursive { .. } => Some(Dest::None),
                StaticDest::Blackhole => Some(Dest::Blackhole),
                StaticDest::Unreachable => Some(Dest::Unreachable),
                StaticDest::Prohibit => Some(Dest::Prohibit),
                StaticDest::Nexthops(v) => {
                    let hops: Vec<_> = v.iter().map(|n| self.hop(n, ifaces, bfd)).collect();
                    i.active = hops.iter().map(Option::is_some).collect();
                    let nhs: NextHops = hops.into_iter().flatten().collect();
                    (!nhs.is_empty()).then(|| Dest::multipath(nhs))
                }
            };
            if dest == i.announced && !(all && dest.is_some()) {
                continue;
            }
            out.push(Announce {
                cmds: i.cfg.cmds,
                change: Change {
                    net: i.cfg.net,
                    private: i.index,
                    attrs: dest.clone().map(|d| self.attrs(&i.cfg, d)),
                },
            });
            i.announced = dest;
        }
        self.items = items;
        out
    }

    fn attrs(&self, r: &StaticRoute, dest: Dest) -> RouteAttrs {
        let mut a = RouteAttrs::new(RtsSource::Static, dest, self.preference);
        if let StaticDest::Aspa(p) = &r.dest {
            a.ext
                .set(AttrCode::ASPA_PROVIDERS, AttrFlags(0), AttrRef::Clist(p));
        }
        if let StaticDest::Recursive { via, labels } = &r.dest {
            let table = if via.is_ipv4() {
                self.cfg.igp_table4
            } else {
                self.cfg.igp_table6
            };
            a.recursive = table.map(|table| {
                Arc::new(Recursive {
                    table,
                    via: *via,
                    ll: None,
                    labels: labels.iter().map(|l| Label(*l)).collect(),
                    flow: None,
                })
            });
        }
        if let Some(p) = self.label_policy {
            let mut set = |c, v| a.ext.set(c, AttrFlags::default(), AttrRef::U32(v));
            match r.mpls_label {
                Some(l) => {
                    set(AttrCode::MPLS_POLICY, mpls::LabelPolicy::Static as u32);
                    a.set_label(Some(l));
                }
                None => set(AttrCode::MPLS_POLICY, p),
            }
        }
        a
    }

    /// 换配置:去掉的撤销,变了的重发,没变的不动。`same` 按内容比较两条路由。
    pub fn reconfigure(
        &mut self,
        cfg: StaticConfig,
        same: impl Fn(&StaticRoute, &StaticRoute) -> bool,
        ifaces: &[Arc<Iface>],
        bfd: BfdUp,
    ) -> Vec<Announce> {
        let mut old: HashMap<(Net, u32), Item> = std::mem::take(&mut self.items)
            .into_iter()
            .map(|i| ((i.cfg.net, i.index), i))
            .collect();
        self.items = index(&cfg.routes);
        self.cfg = cfg;
        for i in &mut self.items {
            if let Some(o) = old.remove(&(i.cfg.net, i.index)) {
                if same(&o.cfg, &i.cfg) {
                    i.announced = o.announced;
                    i.warned = o.warned;
                }
                // 变了的:announced 留空,下面必然重发;新样子不可用时要补一条撤销
                else if o.announced.is_some() {
                    old.insert((i.cfg.net, i.index), o);
                }
            }
        }
        let mut out = self.update(ifaces, bfd);
        let sent: HashSet<_> = out
            .iter()
            .map(|a| (a.change.net, a.change.private))
            .collect();
        let mut gone: Vec<_> = old
            .into_iter()
            .filter(|(k, o)| o.announced.is_some() && !sent.contains(k))
            .map(|(k, _)| k)
            .collect();
        gone.sort();
        out.splice(
            0..0,
            gone.into_iter().map(|(net, private)| Announce {
                cmds: None,
                change: Change {
                    net,
                    private,
                    attrs: None,
                },
            }),
        );
        out
    }

    /// 停协议:路由由通道统一清空,这里只忘掉状态。
    pub fn stop(&mut self) {
        self.items = index(&self.cfg.routes);
        self.seen.clear();
    }

    /// `show static`,应答编号 1009。
    pub fn show(&self, out: &mut dyn FnMut(&str)) {
        for i in &self.items {
            let n = i.cfg.net;
            match &i.cfg.dest {
                StaticDest::None | StaticDest::Aspa(_) => out(&format!("{n}\t")),
                StaticDest::Blackhole => out(&format!("{n}\tblackhole")),
                StaticDest::Unreachable => out(&format!("{n}\tunreachable")),
                StaticDest::Prohibit => out(&format!("{n}\tprohibited")),
                StaticDest::Recursive { via, .. } => out(&format!("{n}\trecursive {via}")),
                StaticDest::Nexthops(v) => {
                    out(&n.to_string());
                    for (h, active) in v.iter().zip(&i.active) {
                        let tail = if *active { "" } else { " (dormant)" };
                        let dev = h.iface.as_deref().unwrap_or("");
                        match h.via {
                            None => out(&format!("\tdev {dev}{tail}")),
                            Some(via) => {
                                let dev = if dev.is_empty() {
                                    String::new()
                                } else {
                                    format!("%{dev}")
                                };
                                let onlink = if h.onlink { " onlink" } else { "" };
                                let bfd = if h.bfd { " (bfd)" } else { "" };
                                out(&format!("\tvia {via}{dev}{onlink}{bfd}{tail}"));
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(i: u32, name: &str, ip: &str, plen: u8) -> Arc<Iface> {
        let mut f = Iface {
            index: IfIndex(i),
            name: name.into(),
            ..Default::default()
        };
        (f.flags.up, f.flags.link_up) = (true, true);
        f.addrs = vec![IfaceAddr::new(ip.parse().unwrap(), plen, None)];
        Arc::new(f)
    }
    fn net(s: &str) -> Net {
        let (a, l) = s.split_once('/').unwrap();
        Net::Ip4(Prefix4::new(a.parse().unwrap(), l.parse().unwrap()).unwrap())
    }
    fn via(ip: &str) -> StaticNexthop {
        StaticNexthop {
            via: Some(ip.parse().unwrap()),
            ..Default::default()
        }
    }
    fn route(n: &str, dest: StaticDest) -> StaticRoute {
        StaticRoute {
            net: net(n),
            dest,
            mpls_label: None,
            cmds: None,
        }
    }
    fn cfg(routes: Vec<StaticRoute>) -> StaticConfig {
        StaticConfig {
            routes,
            igp_table4: Some(TableId(0)),
            ..Default::default()
        }
    }
    fn show(v: &[Announce]) -> Vec<String> {
        v.iter()
            .map(|a| match &a.change.attrs {
                Some(x) => format!(
                    "+{}#{} {}{}",
                    a.change.net,
                    a.change.private,
                    x.dest.as_str(),
                    x.dest.next_hops().len()
                ),
                None => format!("-{}#{}", a.change.net, a.change.private),
            })
            .collect()
    }
    const NO: BfdUp = &|_, _| None;

    #[test]
    fn nexthops_follow_interfaces() {
        let mut dev = StaticNexthop {
            iface: Some("b".into()),
            ..Default::default()
        };
        let c = cfg(vec![
            route("198.51.100.0/24", StaticDest::Blackhole),
            route(
                "203.0.113.0/24",
                StaticDest::Nexthops(vec![via("192.0.2.9"), dev.clone()]),
            ),
        ]);
        let mut s = Static::new(c, 200, None);
        let a = iface(1, "a", "192.0.2.1", 24);
        let b = iface(2, "b", "198.51.100.1", 30);
        assert_eq!(
            show(&s.update(std::slice::from_ref(&a), NO)),
            [
                "+198.51.100.0/24#0 blackhole0",
                "+203.0.113.0/24#0 unicast1"
            ]
        );
        assert_eq!(
            show(&s.update(&[a.clone(), b.clone()], NO)),
            ["+203.0.113.0/24#0 unicast2"]
        );
        assert!(s.update(&[a.clone(), b.clone()], NO).is_empty());
        assert_eq!(s.reload(&[a, b], NO).len(), 2);
        assert_eq!(show(&s.update(&[], NO)), ["-203.0.113.0/24#0"]);
        let mut t = Vec::new();
        s.show(&mut |l| t.push(l.to_string()));
        assert_eq!(
            t,
            [
                "198.51.100.0/24\tblackhole",
                "203.0.113.0/24",
                "\tvia 192.0.2.9 (dormant)",
                "\tdev b (dormant)"
            ]
        );
        dev.weight = 1;
    }

    /// 写了 `vrf`:直连下一跳只在它的接口里找,BFD 也是;点名了接口的不限。
    #[test]
    fn next_hops_stay_inside_the_vrf() {
        let mut named = via("192.0.2.9");
        named.iface = Some("a".into());
        let mut plain = via("192.0.2.9");
        plain.bfd = true;
        let hops = |h| StaticDest::Nexthops(vec![h]);
        let mut s = Static::new(
            cfg(vec![
                route("203.0.113.0/25", hops(plain)),
                route("203.0.113.128/25", hops(named)),
            ]),
            200,
            None,
        );
        let a = iface(1, "a", "192.0.2.1", 24);
        let mut b = (*iface(2, "b", "192.0.2.5", 28)).clone();
        b.master = IfIndex(9);
        let all = [a, Arc::new(b)];
        let peer = "192.0.2.9".parse().unwrap();
        for (vrf, want) in [
            (None, Some(2)),
            (Some(None), Some(1)),
            (Some(Some(IfIndex(9))), Some(2)),
            (Some(Some(IfIndex(8))), None),
        ] {
            s.set_vrf(vrf, &[]);
            let want: Vec<_> = want.into_iter().map(|i| (peer, IfIndex(i))).collect();
            assert_eq!(s.bfd_wants(&all), want, "{vrf:?}");
        }
        assert_eq!(show(&s.update(&all, NO)), ["+203.0.113.128/25#0 unicast1"]);
        // 从没进过 VRF 9 的留着;进过默认 VRF、又搬走的停用,搬回来再用
        s.set_vrf(Some(Some(IfIndex(9))), &all);
        assert!(s.update(&all, NO).is_empty());
        s.set_vrf(Some(None), &all);
        let mut gone = (*all[0]).clone();
        gone.master = IfIndex(9);
        let away = [Arc::new(gone)];
        s.set_vrf(Some(None), &away);
        assert_eq!(show(&s.update(&away, NO)), ["-203.0.113.128/25#0"]);
        s.set_vrf(Some(None), &all);
        assert_eq!(s.update(&all, NO).len(), 1);
    }

    #[test]
    fn bfd_gates_the_next_hop() {
        let mut h = via("192.0.2.9");
        h.bfd = true;
        let mut s = Static::new(
            cfg(vec![route("203.0.113.0/24", StaticDest::Nexthops(vec![h]))]),
            200,
            None,
        );
        let a = [iface(1, "a", "192.0.2.1", 24)];
        assert!(s.update(&a, NO).is_empty());
        assert_eq!(s.update(&a, &|_, _| Some(true)).len(), 1);
        assert_eq!(
            show(&s.update(&a, &|_, _| Some(false))),
            ["-203.0.113.0/24#0"]
        );
    }

    #[test]
    fn reconfigure_touches_only_what_changed() {
        let r = |n: &str| route(n, StaticDest::Blackhole);
        let mut s = Static::new(
            cfg(vec![r("10.0.0.0/8"), r("10.0.0.0/8"), r("11.0.0.0/8")]),
            200,
            None,
        );
        assert_eq!(s.update(&[], NO).len(), 3);
        let same = |a: &StaticRoute, b: &StaticRoute| a == b;
        let new = cfg(vec![
            r("10.0.0.0/8"),
            route("11.0.0.0/8", StaticDest::Unreachable),
            r("12.0.0.0/8"),
        ]);
        assert_eq!(
            show(&s.reconfigure(new, same, &[], NO)),
            [
                "-10.0.0.0/8#1",
                "+11.0.0.0/8#0 unreachable0",
                "+12.0.0.0/8#0 blackhole0"
            ]
        );
        // 变成暂时不可用的:要撤掉旧的
        let new = cfg(vec![
            r("10.0.0.0/8"),
            route("11.0.0.0/8", StaticDest::Nexthops(vec![via("192.0.2.9")])),
            r("12.0.0.0/8"),
        ]);
        assert_eq!(show(&s.reconfigure(new, same, &[], NO)), ["-11.0.0.0/8#0"]);
    }

    #[test]
    fn invalid_next_hops_are_reported_like_bird() {
        let mut h = via("192.0.2.7");
        h.onlink = true;
        let s = Static::new(
            cfg(vec![route(
                "198.51.102.0/24",
                StaticDest::Nexthops(vec![h]),
            )]),
            200,
            None,
        );
        assert_eq!(
            s.invalid(),
            ["Invalid next hop 192.0.2.7 of static route 198.51.102.0/24"]
        );
    }
}
