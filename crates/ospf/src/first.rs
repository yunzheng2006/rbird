//! 带 `-R` 接手时用:OSPF 学来的路由头一次算到位没有。
//!
//! 官方的恢复期只等 BGP。BGP 先收齐的话,内核里 OSPF 还没重新算出来的旧路由当场被清掉,靠它们解析下一跳的
//! BGP 路由也跟着变成不可达,要过几秒才补回来。所以这里比官方多等一步。
//!
//! 光看邻居到了 Full 不够:停机时两头都把这条链路从自己的 LSA 里去掉了,同一条 LSA 5 秒内又不能重发,
//! 实测到 Full 之后还要 5 秒多才算得出经它的路由。

use crate::config::IfaceKind;
use crate::iface::{IState, OIface};
use crate::lsa::*;
use crate::lsdb::Entry;
use crate::neigh::{NState, Neigh};
use crate::proto::Ospf;
use rbird_core::BTime;

impl Ospf {
    /// 每个接口上听到的邻居都连好了、经它们的路由也算完了,而且结果都能从 [`next_route`](Self::next_route) 取到。
    ///
    /// 接口上过了一个失联时间还没听到 hello,就当没有邻居。邻居一直连不好时一直是假,上限由调用方管。
    /// 要在接口都告诉过它之后才问;变成真之后不用再问。
    pub fn first_done(&mut self, now: BTime) -> bool {
        if !self.ifaces.values().all(|i| self.iface_ready(i, now)) {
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

    fn iface_ready(&self, i: &OIface, now: BTime) -> bool {
        if i.opening {
            return false;
        }
        // 没载波、环回、不建邻居的不用等
        if i.stub || i.state <= IState::Loop {
            return true;
        }
        let l: Vec<&Neigh> = (i.neighs.iter())
            .filter_map(|n| self.neighs.get(n))
            .filter(|n| n.state >= NState::Init)
            .collect();
        if l.is_empty() {
            return now.0 - self.began.0 >= i64::from(i.cf.dead) * 1_000_000;
        }
        match i.kind {
            IfaceKind::Ptp | IfaceKind::Ptmp => l.iter().all(|n| self.linked(i, n)),
            IfaceKind::Broadcast | IfaceKind::Nbma => self.net_ready(i, &l),
        }
    }

    /// 某台路由器在这个区域里的各条链路。
    fn router_links(&self, area: u32, rid: u32) -> impl Iterator<Item = RtLink> + '_ {
        let v2 = self.v2();
        let mine = move |e: &&Entry| e.key.ty == T_RT && e.key.rt == rid && e.key.domain == area;
        (self.db.iter().map(|(_, e)| e))
            .filter(mine)
            .filter(|e| !e.maxage())
            .filter_map(|e| e.body.as_deref())
            .flat_map(move |b| rt_links(v2, b))
    }

    /// 点到点:已经 Full,两头的 LSA 都有到对方的链路。v3 能核对是不是这一条。
    fn linked(&self, i: &OIface, n: &Neigh) -> bool {
        let (v2, me) = (self.v2(), self.router_id());
        n.state == NState::Full
            && self
                .router_links(i.area, me)
                .any(|l| l.kind == L_PTP && l.id == n.rid && (v2 || l.lif == i.iface_id))
            && self
                .router_links(i.area, n.rid)
                .any(|l| l.kind == L_PTP && l.id == me && (v2 || l.nif == i.iface_id))
    }

    /// 广播网:DR 选完了;跟 DR、BDR 要到 Full,两头都不是的到 2-Way 就是正常;
    /// 网段的 LSA 里有我们和这些邻居,两头的 LSA 也都连着这个网段。
    fn net_ready(&self, i: &OIface, l: &[&Neigh]) -> bool {
        if i.state == IState::Waiting {
            return false;
        }
        let head = |rid| rid == i.drid || rid == i.bdrid;
        let ours = matches!(i.state, IState::Dr | IState::Backup);
        let up = |n: &&Neigh| {
            let want = match ours || head(n.rid) {
                true => NState::Full,
                false => NState::TwoWay,
            };
            n.state >= want
        };
        if !l.iter().all(up) {
            return false;
        }
        if i.drid == 0 {
            // 谁都不肯当 DR,这个网段不通,没有可等的
            return true;
        }
        let me = self.router_id();
        let (id, nif) = match (self.v2(), i.drip) {
            (true, std::net::IpAddr::V4(a)) => (u32::from(a), 0),
            _ => (i.drid, i.dr_iface_id),
        };
        let net = match self.v2() {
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
            net_routers(b).any(|r| r == rid)
                && self
                    .router_links(i.area, rid)
                    .any(|l| l.kind == L_NET && l.id == id && l.nif == nif)
        };
        on(me) && l.iter().all(|n| on(n.rid))
    }
}
