//! `protocol direct`:把接口地址所在的网段变成路由,对照 `nest/rt-dev.c`。

use rbird_conf::iface::iface_match;
use rbird_conf::DirectConfig;
use rbird_core::{Dest, IfIndex, Iface, Net, RouteAttrs, RtsSource, Scope};
use std::collections::BTreeSet;
use std::sync::Arc;

/// 要提交的一条变化。`private` 是路由来源的编号。
#[derive(Clone, Debug, PartialEq)]
pub struct Change {
    pub net: Net,
    pub private: u32,
    pub attrs: Option<RouteAttrs>,
}

pub struct Direct {
    cfg: DirectConfig,
    /// 协议写的 `vrf`:只看它的接口;`None` 是没写,都看。
    pub vrf: Option<Option<IfIndex>>,
    pref4: u16,
    pref6: u16,
    announced: BTreeSet<(Net, IfIndex)>,
}

impl Direct {
    pub fn new(cfg: DirectConfig, pref4: u16, pref6: u16) -> Self {
        Self {
            cfg,
            vrf: None,
            pref4,
            pref6,
            announced: BTreeSet::new(),
        }
    }

    fn wanted(&self, i: &Iface) -> BTreeSet<(Net, IfIndex)> {
        if self.vrf.is_some_and(|v| !i.in_vrf(v)) {
            return BTreeSet::new();
        }
        if !i.flags.up || (self.cfg.check_link && !i.flags.link_up) {
            return BTreeSet::new();
        }
        i.addrs
            .iter()
            .filter(|a| !a.secondary && a.scope > Scope::Link)
            .filter(|a| {
                let m = |p: &Vec<_>| iface_match(p, &i.name, Some((a.ip, a.peer)));
                self.cfg.ifaces.is_empty() || self.cfg.ifaces.iter().any(m)
            })
            .filter_map(|a| Some((a.net()?, i.index)))
            .collect()
    }

    /// 重新看一遍所有接口,给出要提交的变化。先撤销,再发布。
    pub fn update(&mut self, ifaces: &[Arc<Iface>]) -> Vec<Change> {
        let want: BTreeSet<_> = ifaces.iter().flat_map(|i| self.wanted(i)).collect();
        let gone = self
            .announced
            .difference(&want)
            .map(|k| self.change(*k, false));
        let new = want
            .difference(&self.announced)
            .map(|k| self.change(*k, true));
        let v = gone.chain(new).collect();
        self.announced = want;
        v
    }

    /// `reload in`:原样再报一遍。
    pub fn reload(&self) -> Vec<Change> {
        self.announced
            .iter()
            .map(|k| self.change(*k, true))
            .collect()
    }

    pub fn set_preference(&mut self, pref4: u16, pref6: u16) {
        (self.pref4, self.pref6) = (pref4, pref6);
    }

    fn change(&self, (net, i): (Net, IfIndex), up: bool) -> Change {
        let pref = match net {
            Net::Ip4(_) => self.pref4,
            _ => self.pref6,
        };
        Change {
            net,
            private: i.0,
            attrs: up.then(|| RouteAttrs::new(RtsSource::Device, Dest::device(i), pref)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbird_conf::IfacePattern;
    use rbird_core::IfaceAddr;

    pub fn iface(i: u32, name: &str, addrs: &[(&str, u8)]) -> Arc<Iface> {
        let mut f = Iface {
            index: IfIndex(i),
            name: name.into(),
            ..Default::default()
        };
        (f.flags.up, f.flags.link_up) = (true, true);
        f.addrs = addrs
            .iter()
            .map(|(a, l)| IfaceAddr::new(a.parse().unwrap(), *l, None))
            .collect();
        Arc::new(f)
    }
    fn show(v: &[Change]) -> Vec<String> {
        let s = |c: &Change| if c.attrs.is_some() { "+" } else { "-" };
        v.iter().map(|c| format!("{}{}", s(c), c.net)).collect()
    }

    /// 写了 `vrf` 只收它的接口;接口搬走就撤。
    #[test]
    fn only_interfaces_of_the_vrf() {
        let cfg = DirectConfig {
            ifaces: vec![],
            check_link: false,
        };
        let mut d = Direct::new(cfg, 240, 240);
        let e0 = iface(2, "eth0", &[("192.0.2.1", 24)]);
        let mut e1 = (*iface(3, "eth1", &[("198.51.100.1", 24)])).clone();
        e1.master = IfIndex(9);
        let all = [e0.clone(), Arc::new(e1.clone())];
        d.vrf = Some(Some(IfIndex(9)));
        assert_eq!(show(&d.update(&all)), ["+198.51.100.0/24"]);
        d.vrf = Some(None);
        assert_eq!(show(&d.update(&all)), ["-198.51.100.0/24", "+192.0.2.0/24"]);
        d.vrf = None;
        assert_eq!(show(&d.update(&all)), ["+198.51.100.0/24"]);
        d.vrf = Some(Some(IfIndex(9)));
        e1.master = IfIndex(0);
        assert_eq!(d.update(&[e0, Arc::new(e1)]).len(), 2);
    }

    #[test]
    fn follows_addresses_and_interface_state() {
        let pat = |n: &str, positive| IfacePattern {
            positive,
            name: Some(n.into()),
            prefix: None,
        };
        let cfg = DirectConfig {
            ifaces: vec![vec![pat("lo", true), pat("eth1", false), pat("eth*", true)]],
            check_link: false,
        };
        let mut d = Direct::new(cfg, 240, 240);
        let e0 = iface(
            2,
            "eth0",
            &[("192.0.2.1", 24), ("fe80::1", 64), ("2001:db8::1", 64)],
        );
        let e1 = iface(3, "eth1", &[("198.51.100.1", 24)]);
        assert_eq!(
            show(&d.update(&[e0.clone(), e1])),
            ["+192.0.2.0/24", "+2001:db8::/64"]
        );
        assert!(d.update(std::slice::from_ref(&e0)).is_empty());
        let e0b = iface(2, "eth0", &[("192.0.2.1", 25)]);
        let ch = d.update(std::slice::from_ref(&e0b));
        assert_eq!(
            show(&ch),
            ["-192.0.2.0/24", "-2001:db8::/64", "+192.0.2.0/25"]
        );
        assert_eq!(ch[0].private, 2);
        let mut down = (*e0b).clone();
        down.flags.up = false;
        assert_eq!(show(&d.update(&[Arc::new(down)])), ["-192.0.2.0/25"]);
    }
}
