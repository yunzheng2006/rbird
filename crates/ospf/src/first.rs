//! 带 `-R` 接手时用:OSPF 学来的路由头一次算到位没有。
//!
//! 官方的恢复期只等 BGP。BGP 先收齐的话,内核里 OSPF 还没重新算出来的旧路由当场被清掉,靠它们解析下一跳的
//! BGP 路由也跟着变成不可达,要过几秒才补回来。所以这里比官方多等一步。
//!
//! 光看邻居到了 Full 不够:停机时两头都把这条链路从自己的 LSA 里去掉了,同一条 LSA 5 秒内又不能重发,
//! 实测到 Full 之后还要 5 秒多才算得出经它的路由。两台之间有几条链路时,每一条都要对上,不然先走了备用的那条再改回来。
//!
//! 开着 BFD 时,邻居手上停机前的旧会话要等它自己超时(1 秒 × 5 时约在停机后 4–5 秒),那时邻居当场把我们删掉。
//! 实测 bird 写 `graceful restart yes` 会在这之前就放开,放开之后路由又被撤掉。所以要等 BFD 会话换成新的。

use crate::api::NeighId;
use crate::config::IfaceKind;
use crate::iface::{IState, OIface};
use crate::lsa::*;
use crate::neigh::{NState, Neigh};
use crate::proto::Ospf;
use rbird_core::BTime;
use std::collections::HashMap;
use std::net::IpAddr;

/// 各台路由器的链路:(区域, 路由器号)。
type Links = HashMap<(u32, u32), Vec<RtLink>>;

fn ptp_to(l: &RtLink, rid: u32) -> bool {
    l.kind == L_PTP && l.id == rid
}

impl Ospf {
    /// 每个接口上听到的邻居都连好了、经它们的路由也算完了,而且结果都能从 [`next_route`](Self::next_route) 取到。
    ///
    /// 接口上过了一个失联时间还没听到 hello,就当没有邻居。邻居一直连不好时一直是假,上限由调用方管。
    /// 接口开了 BFD 的,会话也要重新建好;满一个失联时间还没建好,当作对方没开。`no_bfd`:这个邻居的会话没有协议接管,不等。
    /// 要在接口都告诉过它之后才问。
    pub fn first_done(&mut self, now: BTime, no_bfd: &dyn Fn(NeighId) -> bool) -> bool {
        if self.first_waits(now, no_bfd).is_some() {
            self.first_mark = None;
            return false;
        }
        let m = match self.first_mark {
            Some(m) => m,
            None => {
                let m = self.calc_mark();
                self.first_mark = Some(m);
                m
            }
        };
        self.calc_passed(m)
    }

    /// 只看接口和邻居的状态,不翻库:有没有哪个又断了。报过算完之后每批事件都看一眼用。
    pub fn first_up(&self, now: BTime, no_bfd: &dyn Fn(NeighId) -> bool) -> bool {
        self.ifaces
            .values()
            .all(|i| self.not_up(i, now, no_bfd).is_none())
    }

    /// 还在等哪个接口、等什么;接口都好了是 `None`(可能还在算)。
    pub fn first_waits(&self, now: BTime, no_bfd: &dyn Fn(NeighId) -> bool) -> Option<String> {
        let say = |i: &OIface, w: &str| Some(format!("{w} on {}", i.name));
        if self.recovering() {
            return Some("graceful restart".into());
        }
        // 先看状态,都到了才去翻库
        for i in self.ifaces.values() {
            if let Some(w) = self.not_up(i, now, no_bfd) {
                return say(i, w);
            }
        }
        let links = self.links();
        for i in self.ifaces.values().filter(|i| i.state > IState::Loop) {
            let mut l = self.heard(i).peekable();
            let ok = match i.kind {
                _ if i.stub || l.peek().is_none() => true,
                IfaceKind::Ptp | IfaceKind::Ptmp => l.all(|n| self.linked(&links, i, n)),
                IfaceKind::Broadcast | IfaceKind::Nbma => self.net_linked(&links, i),
            };
            if !ok {
                return say(i, "LSAs of neighbors");
            }
        }
        None
    }

    fn heard<'a>(&'a self, i: &'a OIface) -> impl Iterator<Item = &'a Neigh> {
        (i.neighs.iter())
            .filter_map(|n| self.neighs.get(n))
            .filter(|n| n.state >= NState::Init)
    }

    /// 接口上还差什么。没载波、环回、不建邻居的不用等。
    fn not_up(
        &self,
        i: &OIface,
        now: BTime,
        no_bfd: &dyn Fn(NeighId) -> bool,
    ) -> Option<&'static str> {
        if i.opening {
            return Some("socket");
        }
        if i.stub || i.state <= IState::Loop {
            return None;
        }
        let over = now.0 - self.began.0 >= i64::from(i.cf.dead) * 1_000_000;
        let mut l = self.heard(i).peekable();
        if l.peek().is_none() {
            return (!over).then_some("neighbors");
        }
        let net = matches!(i.kind, IfaceKind::Broadcast | IfaceKind::Nbma);
        if net && i.state == IState::Waiting {
            return Some("DR election");
        }
        // 广播网上两头都不是 DR、BDR 的,到 2-Way 就是正常
        let head = |rid| rid == i.drid || rid == i.bdrid;
        let all = !net || matches!(i.state, IState::Dr | IState::Backup);
        let up = |n: &Neigh| match all || head(n.rid) {
            true => n.state == NState::Full,
            false => n.state >= NState::TwoWay,
        };
        if !l.all(up) {
            return Some("adjacency");
        }
        let fresh = |n: &Neigh| !n.bfd || n.bfd_up || over || no_bfd(n.id);
        (!self.heard(i).all(fresh)).then_some("BFD")
    }

    fn links(&self) -> Links {
        let v2 = self.v2();
        let mut out = Links::new();
        for (_, e) in self.db.iter() {
            if e.key.ty != T_RT || e.maxage() {
                continue;
            }
            if let Some(b) = e.body.as_deref() {
                let at = out.entry((e.key.domain, e.key.rt)).or_default();
                at.extend(rt_links(v2, b));
            }
        }
        out
    }

    /// 点到点:两头的 LSA 里都有**这一条**链路。v3 用两端接口号对;v2 用 link data 对,它通常是接口地址。
    fn linked(&self, links: &Links, i: &OIface, n: &Neigh) -> bool {
        let get = |rid| links.get(&(i.area, rid)).map_or(&[][..], |l| l);
        let ours = || get(self.router_id()).iter().filter(|l| ptp_to(l, n.rid));
        let theirs = || get(n.rid).iter().filter(|l| ptp_to(l, self.router_id()));
        if !self.v2() {
            return ours().any(|l| l.lif == i.iface_id && l.nif == n.iface_id)
                && theirs().any(|l| l.nif == i.iface_id && l.lif == n.iface_id);
        }
        // 跟这台之间的各条链路。几条用同一个地址时分不出是哪条,就数够不够
        let all: Vec<(&OIface, &Neigh)> = (self.ifaces.values())
            .filter(|x| x.area == i.area && x.state > IState::Loop && !x.stub)
            .filter(|x| matches!(x.kind, IfaceKind::Ptp | IfaceKind::Ptmp))
            .flat_map(|x| self.heard(x).map(move |n| (x, n)))
            .filter(|x| x.1.rid == n.rid)
            .collect();
        let data = i.link_data();
        let have = ours().filter(|l| l.data == data).count();
        if have < all.iter().filter(|x| x.0.link_data() == data).count() {
            return false;
        }
        let addr = |n: &Neigh| match n.ip {
            IpAddr::V4(a) => u32::from(a),
            IpAddr::V6(_) => 0,
        };
        let by_addr = |a: u32| theirs().filter(|l| l.data == a).count();
        let have = by_addr(addr(n));
        if have > 0 {
            return have >= all.iter().filter(|x| x.1.ip == n.ip).count();
        }
        // 对方写的是它自己的接口号,我们不知道是哪条:这样的链路不能少于对不上地址的邻居
        let have = theirs().filter(|l| l.data >> 24 == 0).count();
        have >= all.iter().filter(|x| by_addr(addr(x.1)) == 0).count()
    }

    /// 广播网:网段的 LSA 里有我们和听到的邻居,这些路由器的 LSA 也都连着这个网段。
    fn net_linked(&self, links: &Links, i: &OIface) -> bool {
        if i.drid == 0 {
            // 谁都不肯当 DR,这个网段不通,没有可等的
            return true;
        }
        let v2 = self.v2();
        let (id, nif) = match (v2, i.drip) {
            (true, IpAddr::V4(a)) => (u32::from(a), 0),
            _ => (i.drid, i.dr_iface_id),
        };
        let net = match v2 {
            true => self.db.find_net2(i.area, id),
            false => self.db.find(&Key {
                domain: i.area,
                ty: T_NET,
                rt: id,
                id: nif,
            }),
        };
        let Some(net) = net.map(|x| self.db.get(x)).filter(|e| !e.maxage()) else {
            return false;
        };
        let Some(b) = net.body.as_deref() else {
            return false;
        };
        let on = |rid| {
            let l = links.get(&(i.area, rid)).map_or(&[][..], |l| l);
            net_routers(b).any(|r| r == rid)
                && l.iter()
                    .any(|l| l.kind == L_NET && l.id == id && l.nif == nif)
        };
        on(self.router_id()) && self.heard(i).all(|n| on(n.rid))
    }
}
