//! 邻居状态机、指定路由器选举、帮助邻居优雅重启。对照 `proto/ospf/neighbor.c`。

use crate::api::*;
use crate::config::IfaceKind;
use crate::iface::{IEv, IState};
use crate::lsa::*;
use crate::lsdb::*;
use crate::proto::*;
use rbird_core::time::BTime;
use rbird_core::RouterId;
use std::collections::VecDeque;
use std::net::IpAddr;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(crate) enum NState {
    Down,
    /// 与 bird 一样不会用到,只为数值与 RFC 对应。
    #[allow(dead_code)]
    Attempt,
    Init,
    TwoWay,
    ExStart,
    Exchange,
    Loading,
    Full,
}

impl NState {
    pub fn as_str(self) -> &'static str {
        match self {
            NState::Down => "Down",
            NState::Attempt => "Attempt",
            NState::Init => "Init",
            NState::TwoWay => "2-Way",
            NState::ExStart => "ExStart",
            NState::Exchange => "Exchange",
            NState::Loading => "Loading",
            NState::Full => "Full",
        }
    }
}

/// 邻居状态机的事件。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Ev {
    Hello,
    TwoWay,
    NegDone,
    ExDone,
    LoadDone,
    AdjOk,
    /// 序号不符、错误的请求等:从 ExStart 重来。
    Restart,
    OneWay,
    Kill,
    Inactivity,
}

pub(crate) const DD_I: u8 = 4;
pub(crate) const DD_M: u8 = 2;
pub(crate) const DD_MS: u8 = 1;

#[derive(Debug)]
pub(crate) struct Neigh {
    pub id: NeighId,
    pub iface: IfaceId,
    pub rid: u32,
    pub ip: IpAddr,
    pub state: NState,
    pub priority: u8,
    pub options: u32,
    /// 对方认为的 DR / BDR:v2 是地址,v3 是路由器号。
    pub dr: u32,
    pub bdr: u32,
    pub iface_id: u32,
    pub imms: u8,
    pub myimms: u8,
    pub dds: u32,
    pub ddr: u32,
    /// 数据库描述发到哪了(LSA 插入序号)。
    pub db_pos: u64,
    /// 上一个数据库描述报文(未封装),重传用。
    pub last_dd: Option<Vec<u8>>,
    pub lsrq: LsaList,
    /// 请求表里第一个还没发出请求的;`None` 表示都发过了。
    pub lsrq_next: Option<u64>,
    pub lsrt: LsaList,
    pub ack_direct: VecDeque<LsaHdr>,
    pub ack_delay: VecDeque<LsaHdr>,
    pub inactivity_at: Option<BTime>,
    /// 停顿后给过宽限,还没再收到 hello。
    pub graced: bool,
    /// 在这之前再停顿也不给第二次宽限。
    pub grace_from: BTime,
    pub dbdes_at: Option<BTime>,
    pub lsrq_at: Option<BTime>,
    pub lsrt_at: Option<BTime>,
    /// 数据库应答这一口气从什么时候起、发了多少字节。
    pub reply_burst: (BTime, usize),
    /// 延迟确认的节拍。没有攒着的就不算计时器,免得每个邻居每 2.5 秒白醒一次;攒了第一条时再推到下一拍。
    pub ackd_at: Option<BTime>,
    pub gr_at: Option<BTime>,
    pub gr_active: bool,
    /// 对方的数据库描述里有我们(重启前)的 Router-LSA。
    pub got_my_rt: bool,
    pub csn: u32,
    pub csn64: [u64; 5],
    pub bfd: bool,
    /// BFD 会话到过 Up。
    pub bfd_up: bool,
    /// 会话到 Up 之后又收到过列着我们的 hello。
    pub bfd_seen: bool,
    /// 会话没有 BFD 协议接管。只有平滑重启的恢复期里看。
    pub bfd_none: bool,
}

impl Ospf {
    pub(crate) fn neigh_name(&self, id: NeighId) -> String {
        match self.neighs.get(&id) {
            None => "?".into(),
            Some(n) => {
                let i = self.ifaces.get(&n.iface).map_or("?", |i| &i.name);
                format!("{} on {i}", RouterId(n.rid))
            }
        }
    }

    /// 到邻居总数上限时返回 `None`。
    pub(crate) fn neigh_new(&mut self, iface: IfaceId, rid: u32, ip: IpAddr) -> Option<NeighId> {
        if self.neighs.len() >= self.limits.neighbors {
            return None;
        }
        let id = NeighId(self.next_neigh);
        self.next_neigh += 1;
        self.ifaces.get_mut(&iface)?.neighs.push(id);
        self.neighs.insert(
            id,
            Neigh {
                id,
                iface,
                rid,
                ip,
                state: NState::Down,
                priority: 0,
                options: 0,
                dr: 0,
                bdr: 0,
                iface_id: 0,
                imms: 0,
                myimms: 0,
                dds: 0,
                ddr: 0,
                db_pos: 0,
                last_dd: None,
                lsrq: LsaList::default(),
                lsrq_next: None,
                lsrt: LsaList::default(),
                ack_direct: VecDeque::new(),
                ack_delay: VecDeque::new(),
                inactivity_at: None,
                graced: false,
                grace_from: BTime(i64::MIN),
                dbdes_at: None,
                lsrq_at: None,
                lsrt_at: None,
                reply_burst: (BTime(0), 0),
                ackd_at: None,
                gr_at: None,
                gr_active: false,
                got_my_rt: false,
                csn: 0,
                csn64: [0; 5],
                bfd: false,
                bfd_up: false,
                bfd_seen: false,
                bfd_none: false,
            },
        );
        Some(id)
    }

    fn release_lsrt(&mut self, id: NeighId) {
        let Some(n) = self.neighs.get_mut(&id) else {
            return;
        };
        for (_, k, _) in n.lsrt.iter() {
            if let Some(i) = self.db.find_any(k) {
                self.db.get_mut(i).ret_count -= 1;
            }
        }
        n.lsrt.clear();
    }

    fn reset_lists(&mut self, id: NeighId) {
        self.release_lsrt(id);
        if let Some(n) = self.neighs.get_mut(&id) {
            n.lsrq.clear();
            n.lsrq_next = None;
            n.ack_delay.clear();
            n.dbdes_at = None;
            n.lsrq_at = None;
            n.lsrt_at = None;
            n.ackd_at = None;
        }
    }

    fn neigh_remove(&mut self, id: NeighId) {
        let name = self.neigh_name(id);
        self.release_lsrt(id);
        let Some(n) = self.neighs.remove(&id) else {
            return;
        };
        if let Some(i) = self.ifaces.get_mut(&n.iface) {
            i.neighs.retain(|x| *x != id);
            for b in i.nbma.iter_mut().filter(|b| b.ip == n.ip) {
                b.found = false;
            }
        }
        if n.bfd {
            self.out.push_back(Output::BfdDel(id));
        }
        self.trace(|| format!("Neighbor {name} removed"));
    }

    fn neigh_state(&mut self, id: NeighId, st: NState, now: BTime) {
        let name = self.neigh_name(id);
        let Some(n) = self.neighs.get_mut(&id) else {
            return;
        };
        let old = n.state;
        if old == st {
            return;
        }
        n.state = st;
        if st < NState::TwoWay {
            // 又断过:要重新看 BFD
            n.bfd_up = false;
            n.bfd_seen = false;
        }
        let (iface, gr) = (n.iface, n.gr_active);
        let part = |s| matches!(s, NState::Exchange | NState::Loading);
        self.padj = self.padj + part(st) as u32 - part(old) as u32;
        let rnd = self.rng.next_u32();
        let Some(i) = self.ifaces.get_mut(&iface) else {
            return;
        };
        let full = (st == NState::Full) as u32;
        let was = (old == NState::Full) as u32;
        i.fadj = i.fadj + full - was;
        let rxmt = i.cf.retransmit as i64 * SEC;
        let area = i.area;
        if full != was && !gr {
            i.update_net_lsa = true;
            self.notify_rt(area);
        }
        self.trace(|| {
            format!(
                "Neighbor {name} changed state from {} to {}",
                old.as_str(),
                st.as_str()
            )
        });
        let Some(n) = self.neighs.get_mut(&id) else {
            return;
        };
        if st == NState::ExStart {
            if old < NState::ExStart {
                n.dds = rnd;
            }
            n.dds = n.dds.wrapping_add(1);
            n.myimms = DD_I | DD_M | DD_MS;
            n.got_my_rt = false;
            n.dbdes_at = Some(now);
            n.ackd_at = Some(BTime(now.0 + rxmt / 2));
        }
        if st > NState::ExStart {
            n.myimms &= !DD_I;
        }
        if (st < NState::TwoWay) != (old < NState::TwoWay) && st <= NState::TwoWay && !gr {
            self.iface_sm(iface, IEv::NeighborChange, now);
        }
    }

    pub(crate) fn neigh_sm(&mut self, id: NeighId, ev: Ev, now: BTime) {
        let Some(n) = self.neighs.get_mut(&id) else {
            return;
        };
        let st = n.state;
        match ev {
            Ev::Hello => {
                let dead = self.ifaces.get(&n.iface).map_or(40, |i| i.cf.dead);
                n.inactivity_at = Some(after(now, dead));
                if std::mem::take(&mut n.graced) {
                    n.grace_from = after(now, dead);
                }
                if st < NState::Init {
                    self.neigh_state(id, NState::Init, now);
                }
            }
            Ev::TwoWay => {
                if st < NState::TwoWay {
                    self.neigh_state(id, NState::TwoWay, now);
                }
                self.start_adjacency(id, now);
            }
            Ev::NegDone => {
                n.db_pos = 0;
                self.neigh_state(id, NState::Exchange, now);
                self.add_flushed(id, now);
            }
            Ev::ExDone => {
                let empty = n.lsrq.is_empty();
                let s = if empty { NState::Full } else { NState::Loading };
                self.neigh_state(id, s, now);
            }
            Ev::LoadDone => self.neigh_state(id, NState::Full, now),
            Ev::AdjOk => {
                if st == NState::TwoWay {
                    self.start_adjacency(id, now);
                } else if st >= NState::ExStart && !self.can_adj(id) {
                    self.reset_lists(id);
                    self.neigh_state(id, NState::TwoWay, now);
                }
            }
            Ev::Restart => {
                if st >= NState::Exchange {
                    self.reset_lists(id);
                    self.neigh_state(id, NState::ExStart, now);
                }
            }
            Ev::OneWay => {
                self.reset_lists(id);
                self.neigh_state(id, NState::Init, now);
            }
            Ev::Inactivity if n.gr_active => {
                // 帮助重启期间只记为 Down,不删
                n.inactivity_at = None;
                self.reset_lists(id);
                self.neigh_state(id, NState::Down, now);
            }
            Ev::Kill | Ev::Inactivity => {
                if n.gr_active {
                    self.gr_stop(id, now);
                }
                self.neigh_state(id, NState::Down, now);
                self.neigh_remove(id);
            }
        }
    }

    fn start_adjacency(&mut self, id: NeighId, now: BTime) {
        let two = |n: &Neigh| n.state == NState::TwoWay;
        if self.neighs.get(&id).is_some_and(two) && self.can_adj(id) {
            self.neigh_state(id, NState::ExStart, now);
        }
    }

    fn can_adj(&self, id: NeighId) -> bool {
        let Some(n) = self.neighs.get(&id) else {
            return false;
        };
        let Some(i) = self.ifaces.get(&n.iface) else {
            return false;
        };
        if !i.is_dr_kind() {
            return true;
        }
        n.state >= NState::TwoWay
            && match i.state {
                IState::DrOther => n.rid == i.drid || n.rid == i.bdrid,
                IState::Ptp | IState::Backup | IState::Dr => true,
                _ => false,
            }
    }

    // ---- BFD ----

    pub(crate) fn neigh_bfd(&mut self, id: NeighId, on: bool) {
        let Some(n) = self.neighs.get_mut(&id).filter(|n| n.bfd != on) else {
            return;
        };
        n.bfd = on;
        let Some(i) = self.ifaces.get(&n.iface) else {
            return;
        };
        self.out.push_back(if on {
            Output::BfdAdd {
                neigh: id,
                addr: n.ip,
                local: i.addr.ip,
                ifindex: i.ifindex,
            }
        } else {
            Output::BfdDel(id)
        });
    }

    pub(crate) fn bfd_down(&mut self, id: NeighId, now: BTime) {
        if self.neighs.get(&id).is_some_and(|n| n.bfd) {
            let name = self.neigh_name(id);
            self.trace(|| format!("BFD session down for nbr {name}"));
            self.neigh_sm(id, Ev::Inactivity, now);
        }
    }

    // ---- 自身停顿 ----

    /// 本线程醒晚了 `late` 微秒(进程被停过、整机被抢占过、自己忙过头)。要在收包和 [`poll`](Self::poll) 之前调用。
    ///
    /// 停顿不短于失联时间的邻居,没收到 hello 说明不了它不在了:给一次宽限,期限定了不再改:两个 hello 间隔,至少 3 秒,
    /// 但不超过失联时间。邻居还在的话,一个间隔内必有 hello 到,留两个是防丢一个。
    /// 再收到 hello 并连续一个失联时间没再停顿,才有下一次。与 BFD 的规则相同,BIRD 没有这一层。
    pub fn stalled(&mut self, now: BTime, late: i64) {
        let mut count = 0;
        for n in self.neighs.values_mut() {
            let (hello, dead) = self
                .ifaces
                .get(&n.iface)
                .map_or((10, 40), |i| (u32::from(i.cf.hello), i.cf.dead));
            if n.graced || n.inactivity_at.is_none() || late < dead as i64 * SEC {
                continue;
            }
            let again = now < n.grace_from;
            n.grace_from = after(now, dead);
            if !again {
                n.graced = true;
                n.inactivity_at = Some(after(now, hello.saturating_mul(2).max(3).min(dead)));
                count += 1;
            }
        }
        if count > 0 {
            let (name, secs) = (&self.cf.name, late as f64 / 1e6);
            let m = format!("{name}: This process was stalled for {secs:.1} s, waiting for hello from {count} neighbors before dropping any");
            self.out
                .push_back(Output::Log(rbird_bfd::util::Level::Warn, m));
        }
    }

    /// 有没有邻居到了失联的时刻。有的话先把套接字收空再 [`poll`](Self::poll):hello 可能已经到了,只是还没读。
    pub fn inactivity_due(&self, now: BTime) -> bool {
        self.neighs
            .values()
            .any(|n| n.inactivity_at.is_some_and(|t| t <= now))
    }

    // ---- 计时器 ----

    pub(crate) fn neigh_timer(&mut self, k: Timer, id: NeighId, at: BTime, now: BTime) {
        let Some(n) = self.neighs.get_mut(&id) else {
            return;
        };
        let rxmt = self
            .ifaces
            .get(&n.iface)
            .map_or(5, |i| i.cf.retransmit as i64)
            * SEC;
        let master = n.myimms & DD_MS != 0;
        match k {
            Timer::Inactivity(_) if n.inactivity_at == Some(at) => {
                n.inactivity_at = None;
                let name = self.neigh_name(id);
                self.trace(|| format!("Inactivity timer expired for nbr {name}"));
                self.neigh_sm(id, Ev::Inactivity, now);
            }
            Timer::Gr(_) if n.gr_at == Some(at) => {
                let name = self.neigh_name(id);
                self.trace(|| format!("Graceful restart timer expired for nbr {name}"));
                self.gr_end(id, now);
            }
            Timer::AckDelay(_) if n.ackd_at == Some(at) => {
                n.ackd_at = Self::again(at, now, rxmt / 2);
                self.send_acks(id, false, now);
            }
            Timer::Dbdes(_) if n.dbdes_at == Some(at) => {
                n.dbdes_at = Self::again(at, now, rxmt);
                match n.state {
                    NState::ExStart => self.send_dbdes(id, now),
                    NState::Exchange if master => self.resend_dbdes(id, now),
                    NState::Full if !master => {
                        n.last_dd = None;
                        n.dbdes_at = None;
                    }
                    _ => {}
                }
            }
            Timer::Lsrq(_) if n.lsrq_at == Some(at) => {
                n.lsrq_at = Self::again(at, now, rxmt);
                if n.state >= NState::Exchange && !n.lsrq.is_empty() {
                    self.send_lsreq(id, now);
                }
            }
            Timer::Lsrt(_) if n.lsrt_at == Some(at) => {
                n.lsrt_at = Self::again(at, now, rxmt);
                if n.state >= NState::Exchange && !n.lsrt.is_empty() {
                    self.retransmit(id, now);
                }
            }
            _ => {}
        }
    }

    // ---- 帮助邻居优雅重启(RFC 3623) ----

    /// 收到(或撤销)Grace-LSA。
    pub(crate) fn grace_lsa(&mut self, from: NeighId, l: LsaId, now: BTime) {
        let e = self.db.get(l);
        let Some(body) = e.body.clone() else { return };
        let (rt, age) = (e.key.rt, e.hdr.age);
        let Some(iface) = self.neighs.get(&from).map(|n| n.iface) else {
            return;
        };
        let Some(i) = self.ifaces.get(&iface) else {
            return;
        };
        let by_ip = self.v2() && i.kind != IfaceKind::Ptp;
        let id = if by_ip {
            let Some((4, a)) = tlv(&body, GR_ADDRESS) else {
                return;
            };
            self.find_by_ip(iface, IpAddr::V4(a.into()))
        } else {
            self.find_by_rid(iface, rt)
        };
        let Some(n) = id.and_then(|i| self.neighs.get_mut(&i)) else {
            return;
        };
        let id = n.id;
        if age >= MAXAGE {
            if n.gr_active {
                let name = self.neigh_name(id);
                self.trace(|| format!("Neighbor {name} finished graceful restart"));
                self.gr_stop(id, now);
            }
            return;
        }
        let period = match tlv(&body, GR_PERIOD) {
            Some((4, p)) => p,
            _ => 0,
        };
        let left = period.saturating_sub(age as u32).min(3600);
        if n.gr_active {
            n.gr_at = Some(after(now, left));
            return;
        }
        let changes = n.lsrt.iter().any(|(_, k, _)| is_topology(k.ty));
        if n.state != NState::Full || changes || left == 0 || !self.cf.gr_aware {
            return;
        }
        n.gr_active = true;
        n.gr_at = Some(after(now, left));
        self.gr_count += 1;
        let name = self.neigh_name(id);
        self.trace(|| format!("Neighbor {name} started graceful restart"));
    }

    fn gr_stop(&mut self, id: NeighId, now: BTime) {
        let Some(n) = self.neighs.get_mut(&id).filter(|n| n.gr_active) else {
            return;
        };
        n.gr_active = false;
        n.gr_at = None;
        let iface = n.iface;
        self.gr_count -= 1;
        if let Some(i) = self.ifaces.get_mut(&iface) {
            i.update_net_lsa = true;
            let a = i.area;
            self.notify_rt(a);
        }
        self.iface_sm(iface, IEv::NeighborChange, now);
    }

    fn gr_end(&mut self, id: NeighId, now: BTime) {
        self.gr_stop(id, now);
        let down = |n: &Neigh| n.state == NState::Down;
        if self.neighs.get(&id).is_some_and(down) {
            self.neigh_remove(id);
        }
    }

    pub(crate) fn gr_cancel(&mut self, id: NeighId, now: BTime) {
        let name = self.neigh_name(id);
        self.trace(|| format!("Graceful restart canceled for nbr {name}"));
        self.gr_end(id, now);
    }

    /// 库有变化时停止帮助。
    pub(crate) fn lsadb_changed(&mut self, k: &Key, now: BTime) {
        if self.gr_count == 0 || !is_topology(k.ty) {
            return;
        }
        let l: Vec<NeighId> = self
            .neighs
            .values()
            .filter(|n| n.gr_active)
            .filter(|n| {
                self.ifaces
                    .get(&n.iface)
                    .is_some_and(|i| self.flooding_allowed(k, i))
            })
            .map(|n| n.id)
            .collect();
        for n in l {
            self.gr_cancel(n, now);
        }
    }

    // ---- 选举 ----

    pub(crate) fn find_by_rid(&self, iface: IfaceId, rid: u32) -> Option<NeighId> {
        self.find_neigh(iface, |n| n.rid == rid)
    }
    pub(crate) fn find_by_ip(&self, iface: IfaceId, ip: IpAddr) -> Option<NeighId> {
        self.find_neigh(iface, |n| n.ip == ip)
    }
    fn find_neigh(&self, iface: IfaceId, f: impl Fn(&Neigh) -> bool) -> Option<NeighId> {
        let i = self.ifaces.get(&iface)?;
        i.neighs
            .iter()
            .find(|n| self.neighs.get(n).is_some_and(&f))
            .copied()
    }

    /// RFC 2328 9.4
    pub(crate) fn dr_election(&mut self, id: IfaceId, now: BTime) {
        let v2 = self.v2();
        let me = self.router_id();
        let Some(i) = self.ifaces.get(&id) else {
            return;
        };
        let nid = |ip: IpAddr, rid: u32| match ip {
            IpAddr::V4(a) if v2 => u32::from(a),
            _ => rid,
        };
        let mut l: Vec<Cand> = i
            .neighs
            .iter()
            .filter_map(|n| self.neighs.get(n))
            .filter(|n| n.state >= NState::TwoWay)
            .map(|n| Cand {
                rid: n.rid,
                nid: nid(n.ip, n.rid),
                ip: n.ip,
                priority: n.priority,
                dr: n.dr,
                bdr: n.bdr,
                iface_id: n.iface_id,
            })
            .collect();
        l.push(Cand {
            rid: me,
            nid: nid(i.addr.ip, me),
            ip: i.addr.ip,
            priority: i.priority,
            dr: nid(i.drip, i.drid),
            bdr: nid(i.bdrip, i.bdrid),
            iface_id: i.iface_id,
        });
        let own = l.len() - 1;
        if self.gr_recovery && i.drid == 0 {
            // RFC 3623 2.2:重启前是 DR / BDR 的接着当,看邻居的 hello 就知道
            let nid = l[own].nid;
            let said = |f: fn(&Cand) -> u32| l[..own].iter().any(|c| f(c) == nid);
            let (dr, bdr) = (said(|c| c.dr), said(|c| c.bdr));
            l[own].dr = if dr { nid } else { 0 };
            l[own].bdr = if bdr && !dr { nid } else { 0 };
        }
        let (mut dr, mut bdr) = elect(&l);
        let (was_dr, was_bdr) = (i.drid == me, i.bdrid == me);
        if was_dr != (dr == Some(own)) || was_bdr != (bdr == Some(own)) {
            l[own].dr = dr.map_or(0, |x| l[x].nid);
            l[own].bdr = bdr.map_or(0, |x| l[x].nid);
            (dr, bdr) = elect(&l);
        }
        let none = if v2 {
            IpAddr::from([0u8; 4])
        } else {
            IpAddr::from([0u8; 16])
        };
        let get = |x: Option<usize>| x.map_or((0, none, 0), |x| (l[x].rid, l[x].ip, l[x].iface_id));
        let Some(i) = self.ifaces.get_mut(&id) else {
            return;
        };
        let old = (i.drid, i.bdrid);
        (i.drid, i.drip, i.dr_iface_id) = get(dr);
        (i.bdrid, i.bdrip, _) = get(bdr);
        let new = (i.drid, i.bdrid);
        let area = i.area;
        let neighs = i.neighs.clone();
        let st = if new.0 == me {
            IState::Dr
        } else if new.1 == me {
            IState::Backup
        } else {
            IState::DrOther
        };
        self.iface_state(id, st, now);
        if old != new {
            for n in neighs {
                if self
                    .neighs
                    .get(&n)
                    .is_some_and(|n| n.state >= NState::TwoWay)
                {
                    self.neigh_sm(n, Ev::AdjOk, now);
                }
            }
        }
        if old.0 != new.0 {
            self.notify_rt(area);
        }
    }
}

/// 参加选举的一方。
#[derive(Clone, Copy, Debug)]
struct Cand {
    rid: u32,
    /// 用来和 `dr`、`bdr` 比较的身份。
    nid: u32,
    ip: IpAddr,
    priority: u8,
    dr: u32,
    bdr: u32,
    iface_id: u32,
}

/// 返回 (DR, BDR) 的下标。
fn elect(l: &[Cand]) -> (Option<usize>, Option<usize>) {
    let best = |f: &dyn Fn(&Cand) -> bool| {
        l.iter()
            .enumerate()
            .filter(|(_, c)| c.priority > 0 && f(c))
            // 完全相同时取先出现的
            .rev()
            .max_by_key(|(_, c)| (c.priority, c.rid))
            .map(|x| x.0)
    };
    let bdr = best(&|c| c.dr != c.nid && c.bdr == c.nid).or_else(|| best(&|c| c.dr != c.nid));
    let dr = best(&|c| c.dr == c.nid).or(bdr);
    (dr, bdr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(rid: u32, priority: u8, dr: u32, bdr: u32) -> Cand {
        let ip = IpAddr::V4(rid.into());
        Cand {
            rid,
            nid: rid,
            ip,
            priority,
            dr,
            bdr,
            iface_id: 0,
        }
    }

    #[test]
    fn election() {
        // 都没宣称:优先级、路由器号最高的当 BDR,没有 DR 时顶上
        assert_eq!(elect(&[c(1, 1, 0, 0), c(2, 1, 0, 0)]), (Some(1), Some(1)));
        // 已有 DR 不抢占
        assert_eq!(elect(&[c(1, 1, 1, 0), c(9, 200, 1, 0)]), (Some(0), Some(1)));
        // 宣称 BDR 的优先于没宣称的
        let l = [c(1, 1, 1, 2), c(2, 1, 1, 2), c(9, 9, 1, 2)];
        assert_eq!(elect(&l), (Some(0), Some(1)));
        // 优先级 0 不参加
        assert_eq!(elect(&[c(1, 0, 0, 0)]), (None, None));
    }
}
