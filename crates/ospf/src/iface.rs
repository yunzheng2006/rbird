//! OSPF 接口:建立与撤除、状态机、重配置。对照 `proto/ospf/iface.c`。

use crate::api::*;
use crate::config::*;
use crate::lsa::Key;
use crate::lsdb::LsaId;
use crate::neigh::{Ev, NState};
use crate::proto::*;
use rbird_bfd::auth::max_mac_len;
use rbird_bfd::ifs::*;
use rbird_bfd::util::Level;
use rbird_core::time::BTime;
use rbird_core::{IfIndex, Iface, IfaceAddr, IfaceEvent, RouterId};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(crate) enum IState {
    Down,
    Loop,
    Waiting,
    Ptp,
    DrOther,
    Backup,
    Dr,
}

impl IState {
    pub fn as_str(self) -> &'static str {
        match self {
            IState::Down => "Down",
            IState::Loop => "Loopback",
            IState::Waiting => "Waiting",
            IState::Ptp => "PtP",
            IState::DrOther => "DROther",
            IState::Backup => "Backup",
            IState::Dr => "DR",
        }
    }
}

/// 接口状态机的事件。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum IEv {
    Up,
    WaitTimer,
    BackupSeen,
    NeighborChange,
    Loop,
    Unloop,
    Down,
}

#[derive(Clone, Debug)]
pub(crate) struct NbmaNode {
    pub ip: IpAddr,
    pub eligible: bool,
    pub found: bool,
}

#[derive(Debug)]
pub(crate) struct OIface {
    pub id: IfaceId,
    pub area: u32,
    pub cf: IfaceConfig,
    pub ifindex: IfIndex,
    pub name: String,
    pub addr: IfaceAddr,
    /// 宣告用的接口号,等于内核编号。
    pub iface_id: u32,
    pub instance: u8,
    pub kind: IfaceKind,
    pub stub: bool,
    pub state: IState,
    pub mtu: u32,
    pub cost: u32,
    pub priority: u8,
    pub neighs: Vec<NeighId>,
    pub drid: u32,
    pub bdrid: u32,
    pub drip: IpAddr,
    pub bdrip: IpAddr,
    pub dr_iface_id: u32,
    /// 套接字已就绪。
    pub sock: bool,
    /// 等待 [`Input::SocketReady`]。
    pub opening: bool,
    /// 同一把锁已经有别的接口占着,在排队:停在 Down,不开套接字、不收不发。见 [`Ospf::lock_key`]。
    pub queued: bool,
    pub sk_dr: bool,
    pub all_routers: Option<IpAddr>,
    pub des_routers: Option<IpAddr>,
    /// 在自己的 Router-LSA / Prefix-LSA 里占的位置,左闭右开。
    pub rt_pos: (u32, u32),
    pub px_pos: (u32, u32),
    pub link_lsa: Option<Key>,
    pub net_lsa: Option<Key>,
    pub pxn_lsa: Option<Key>,
    pub update_link_lsa: bool,
    pub update_net_lsa: bool,
    pub loopback_addr_used: bool,
    pub flood_queue: Vec<LsaId>,
    /// 已 Full 的邻居数。
    pub fadj: u32,
    pub nbma: Vec<NbmaNode>,
    pub hello_at: Option<BTime>,
    pub poll_at: Option<BTime>,
    pub wait_at: Option<BTime>,
    pub csn: u32,
    pub csn_use: BTime,
    pub tx_length: usize,
    pub ptp_netmask: bool,
    pub ptp_address: bool,
    pub marked: bool,
}

impl OIface {
    pub fn is_dr_kind(&self) -> bool {
        matches!(self.kind, IfaceKind::Broadcast | IfaceKind::Nbma)
    }
    /// 泛洪队列长度,也决定一次重传多少。
    pub fn queue_size(&self) -> usize {
        self.tx_length / 24
    }
    /// Router-LSA 里的 link data:无编号链路写接口号,其余写地址。没写 `graceful restart yes` 时缺省一律写地址
    /// (与 bird 的兼容做法相同);写了的,重启后要凭它认出接口,几条链路共用一个地址就认不出。
    pub fn link_data(&self) -> u32 {
        match self.addr.ip {
            IpAddr::V4(a) if self.kind != IfaceKind::Ptp || self.ptp_address => a.into(),
            _ => self.iface_id,
        }
    }
    /// 除去 IP 头与认证尾部,报文能有多长。
    pub fn max_packet(&self, v2: bool) -> usize {
        let mut h = if v2 { 20 } else { 40 };
        if self.cf.auth == AuthType::Cryptographic {
            h += if v2 { 0 } else { 16 } + max_mac_len(&self.cf.passwords);
        }
        self.tx_length.saturating_sub(h).max(64)
    }
    /// 单条 LSA 超过 MTU 时还能不能发(靠 IP 分片)。
    pub fn fits(&self, v2: bool, len: usize) -> bool {
        let h = self.tx_length - self.max_packet(v2).min(self.tx_length);
        let buf = (self.cf.rx_buffer as usize).max(self.tx_length);
        len + h <= buf || (self.cf.rx_buffer == 0 && len + h <= 0xffff)
    }
}

fn classify(cf: &IfaceConfig, i: &Iface, a: &IfaceAddr) -> IfaceKind {
    if let Some(k) = cf.kind {
        return k;
    }
    if a.opposite().is_some() {
        return if i.flags.multicast {
            IfaceKind::Ptp
        } else {
            IfaceKind::Ptmp
        };
    }
    match (i.flags.multiaccess, i.flags.multicast) {
        (true, true) => IfaceKind::Broadcast,
        (true, false) => IfaceKind::Nbma,
        _ => IfaceKind::Ptp,
    }
}

fn is_stub(cf: &IfaceConfig, i: &Iface, a: &IfaceAddr, k: IfaceKind) -> bool {
    (matches!(k, IfaceKind::Broadcast | IfaceKind::Nbma) && a.is_host())
        || i.flags.loopback
        || cf.stub
}

fn same_addr(a: &IfaceAddr, b: &IfaceAddr) -> bool {
    a.ip == b.ip && a.prefix() == b.prefix()
}

impl Ospf {
    fn none_addr(&self) -> IpAddr {
        if self.v2() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        }
    }

    // ---- 接口事件 ----

    pub(crate) fn iface_event(&mut self, ev: &IfaceEvent, now: BTime) {
        for c in self.ifs.apply(ev) {
            match c {
                IfChange::AddrUp(ix, a) => self.addr_change(ix, &a, true, now),
                IfChange::AddrDown(ix, a) => self.addr_change(ix, &a, false, now),
                IfChange::Up(_) => {}
                IfChange::Down(ix) => {
                    for i in self.on_device(ix) {
                        self.iface_remove(i, now);
                    }
                }
                IfChange::Link(ix) => {
                    let up = self.ifs.get(ix).is_some_and(|i| i.flags.link_up);
                    for i in self.on_device(ix) {
                        self.iface_sm(i, if up { IEv::Unloop } else { IEv::Loop }, now);
                    }
                }
                IfChange::Mtu(ix) => {
                    let mtu = self.ifs.get(ix).map_or(0, |i| i.mtu);
                    for i in self.on_device(ix) {
                        let Some(o) = self.ifaces.get_mut(&i) else {
                            continue;
                        };
                        o.mtu = mtu;
                        o.tx_length = Self::tx_length(&o.cf, mtu);
                        let name = o.name.clone();
                        self.trace(|| format!("Interface {name} changed MTU to {mtu}"));
                    }
                }
            }
        }
        self.wake_queued(now);
    }

    fn tx_length(cf: &IfaceConfig, mtu: u32) -> usize {
        match cf.tx_length {
            0 => mtu.clamp(256, 65535) as usize,
            l => l as usize,
        }
    }

    fn on_device(&self, ix: IfIndex) -> Vec<IfaceId> {
        self.ifaces
            .values()
            .filter(|i| i.ifindex == ix)
            .map(|i| i.id)
            .collect()
    }

    /// 这个地址会不会产生 OSPF 接口:v2 每个 IPv4 地址一个,v3 每个链路本地地址一个。
    fn makes_iface(&self, a: &IfaceAddr) -> bool {
        !a.secondary
            && if self.v2() {
                a.ip.is_ipv4() && a.scope() > SCOPE_LINK
            } else {
                a.ip.is_ipv6() && a.scope() == SCOPE_LINK
            }
    }

    fn addr_change(&mut self, ix: IfIndex, a: &IfaceAddr, up: bool, now: BTime) {
        if self.makes_iface(a) {
            if up {
                if let Some(i) = self.ifs.get(ix).cloned() {
                    for (area, cf) in self.matching(&i, a) {
                        self.iface_new(area, &i, a, cf, now);
                    }
                }
            } else {
                let l: Vec<IfaceId> = self
                    .ifaces
                    .values()
                    .filter(|i| i.ifindex == ix && same_addr(&i.addr, a))
                    .map(|i| i.id)
                    .collect();
                for i in l {
                    self.iface_remove(i, now);
                }
            }
            return;
        }
        if self.v2() || a.secondary || a.scope() < SCOPE_LINK {
            return;
        }
        // RFC 5340 4.4.3 事件 5:网段增删
        if a.ip.is_ipv4() == (self.cf.af == Af::Ip4) {
            for i in self.on_device(ix) {
                if let Some(o) = self.ifaces.get_mut(&i) {
                    o.update_link_lsa = true;
                    let area = o.area;
                    self.notify_rt(area);
                }
            }
        }
    }

    /// `ospf_walk_matching_iface_patts()`:每个实例号只在一个区里匹配一次。
    fn matching(&mut self, i: &Iface, a: &IfaceAddr) -> Vec<(u32, IfaceConfig)> {
        let addr = self.v2().then_some(a);
        let mut active = [false; 256];
        let mut out = Vec::new();
        let mut warn = false;
        for area in self.areas.iter().filter(|a| !a.marked) {
            let mut seen = [false; 256];
            for cf in &area.cf.ifaces {
                let id = cf.instance_id.unwrap_or(0) as usize;
                if seen[id] || !cf.pattern.matches(i, addr) {
                    continue;
                }
                seen[id] = true;
                if active[id] {
                    warn = true;
                    continue;
                }
                active[id] = true;
                out.push((area.id, cf.clone()));
            }
        }
        if warn {
            let m = format!("Interface {} matches for multiple areas", i.name);
            self.log(Level::Warn, m);
        }
        out
    }

    fn describe(&self, name: &str, instance: u8, a: &IfaceAddr) -> String {
        match a.peer {
            _ if !self.v2() => format!("{name} (IID {instance})"),
            Some(p) if a.is_peer() => format!("{name} (peer {p})"),
            _ => format!("{name} ({})", a.prefix()),
        }
    }

    fn iface_new(&mut self, area: u32, i: &Iface, a: &IfaceAddr, cf: IfaceConfig, now: BTime) {
        let instance = cf.instance_id.unwrap_or(0);
        let d = self.describe(&i.name, instance, a);
        self.trace(|| format!("Adding interface {d} to area {}", RouterId(area)));
        let mut kind = classify(&cf, i, a);
        let stub = is_stub(&cf, i, a, kind);
        // 接口做不到配置要求的类型时降级
        let want = kind;
        let v2 = self.v2();
        let multi = if cf.real_broadcast {
            i.flags.broadcast
        } else {
            i.flags.multicast
        };
        if v2 && a.is_peer() {
            kind = match kind {
                IfaceKind::Broadcast => IfaceKind::Ptp,
                IfaceKind::Nbma => IfaceKind::Ptmp,
                k => k,
            };
        }
        if !multi && !stub {
            kind = match kind {
                IfaceKind::Broadcast => IfaceKind::Nbma,
                IfaceKind::Ptp => IfaceKind::Ptmp,
                k => k,
            };
        }
        if kind != want {
            self.log(
                Level::Warn,
                format!(
                    "Cannot use interface {} as {}, forcing {}",
                    i.name,
                    want.as_str(),
                    kind.as_str()
                ),
            );
        }
        let id = IfaceId(self.next_iface);
        self.next_iface += 1;
        let numbered = !a.is_host() && !a.is_peer();
        let none = self.none_addr();
        let mut o = OIface {
            id,
            area,
            ifindex: i.index,
            name: i.name.clone(),
            addr: a.clone(),
            iface_id: i.index.0,
            instance,
            kind,
            stub,
            state: IState::Down,
            mtu: i.mtu,
            cost: cf.cost,
            priority: cf.priority,
            neighs: Vec::new(),
            drid: 0,
            bdrid: 0,
            drip: none,
            bdrip: none,
            dr_iface_id: 0,
            sock: false,
            opening: false,
            queued: false,
            sk_dr: false,
            all_routers: None,
            des_routers: None,
            rt_pos: (0, 0),
            px_pos: (0, 0),
            link_lsa: None,
            net_lsa: None,
            pxn_lsa: None,
            update_link_lsa: false,
            update_net_lsa: false,
            loopback_addr_used: false,
            flood_queue: Vec::new(),
            fadj: 0,
            nbma: Vec::new(),
            hello_at: None,
            poll_at: None,
            wait_at: None,
            csn: 0,
            csn_use: now,
            tx_length: Self::tx_length(&cf, i.mtu),
            ptp_netmask: cf.ptp_netmask.unwrap_or(numbered),
            ptp_address: cf.ptp_address.unwrap_or(numbered || !self.cf.gr_able),
            marked: false,
            cf,
        };
        self.update_nbma(&mut o);
        o.flood_queue.reserve(o.queue_size());
        if matches!(kind, IfaceKind::Broadcast | IfaceKind::Ptp) && !stub {
            if o.cf.real_broadcast {
                o.all_routers = a.brd;
            } else if v2 {
                o.all_routers = Some(Ipv4Addr::new(224, 0, 0, 5).into());
                o.des_routers = Some(Ipv4Addr::new(224, 0, 0, 6).into());
            } else {
                o.all_routers = Some(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 5).into());
                o.des_routers = Some(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 6).into());
            }
        }
        let key = self.lock_key(&o);
        o.queued = self.ifaces.values().any(|x| self.lock_key(x) == key);
        let queued = o.queued;
        self.ifaces.insert(id, o);
        if !queued {
            self.iface_open(id, now);
        }
    }

    /// 同一个接口上键相同的只启用一个,先来的占着,后来的按先后排队。
    /// 等同 bird 的对象锁(`ospf_iface_new()`):v3 不分地址,所以两个链路本地地址只用一个;v2 看网段地址,不看长度。
    /// 都启用的话,对端按路由器号认成同一个邻居,两个接口轮流把它打回重来。
    fn lock_key(&self, o: &OIface) -> (IfIndex, u8, Option<IpAddr>) {
        let net = self.v2().then(|| net_addr(&o.addr.prefix()));
        (o.ifindex, o.instance, net)
    }

    /// 占着的撤掉了,让排第一的接上。一批变化全处理完才调用:整个接口下线、
    /// 或者重配置要撤掉一串时,不会刚接上又撤。
    pub(crate) fn wake_queued(&mut self, now: BTime) {
        if !self.ifaces.values().any(|i| i.queued) {
            return;
        }
        let used = |q: bool| self.ifaces.values().filter(move |i| i.queued == q);
        let mut held: HashSet<_> = used(false).map(|i| self.lock_key(i)).collect();
        // 编号就是先后
        let next: Vec<IfaceId> = used(true)
            .filter(|i| held.insert(self.lock_key(i)))
            .map(|i| i.id)
            .collect();
        for id in next {
            if let Some(i) = self.ifaces.get_mut(&id) {
                i.queued = false;
            }
            self.iface_open(id, now);
        }
    }

    fn iface_open(&mut self, id: IfaceId, now: BTime) {
        let v2 = self.v2();
        let Some(o) = self.ifaces.get_mut(&id) else {
            return;
        };
        if o.stub {
            return self.iface_start(id, now);
        }
        o.opening = true;
        let spec = SocketSpec {
            iface: id,
            ifindex: o.ifindex,
            local: o.addr.ip,
            join: o.all_routers.filter(|_| !o.cf.real_broadcast),
            broadcast: o.cf.real_broadcast,
            ttl: if o.cf.ttl_security == TtlSecurity::Off {
                1
            } else {
                255
            },
            want_ttl: o.cf.ttl_security == TtlSecurity::On,
            tos: o.cf.tx_tos,
            priority: o.cf.tx_priority,
            kernel_checksum: !v2 && o.cf.auth == AuthType::None,
        };
        self.out.push_back(Output::Open(spec));
    }

    /// 按配置增删 NBMA 邻居,保留已有的状态。
    fn update_nbma(&mut self, o: &mut OIface) {
        let v2 = self.v2();
        let mut new = Vec::new();
        for n in &o.cf.neighbors {
            if v2 && !(in_net(n.ip, &o.addr.prefix()) || o.addr.is_host()) {
                continue;
            }
            if !v2 && !is_link_local(n.ip) {
                let m = format!(
                    "Configured neighbor address ({}) should be link-local",
                    n.ip
                );
                self.log(Level::Warn, m);
            }
            let known = o
                .neighs
                .iter()
                .filter_map(|i| self.neighs.get(i))
                .any(|x| x.ip == n.ip);
            let found = o
                .nbma
                .iter()
                .find(|x| x.ip == n.ip)
                .map_or(known, |x| x.found);
            new.push(NbmaNode {
                ip: n.ip,
                eligible: n.eligible,
                found,
            });
        }
        o.nbma = new;
    }

    pub(crate) fn socket_ready(&mut self, id: IfaceId, r: Result<(), String>, now: BTime) {
        let Some(i) = self.ifaces.get_mut(&id).filter(|i| i.opening) else {
            return;
        };
        i.opening = false;
        match r {
            Ok(()) => i.sock = true,
            Err(e) => {
                i.stub = true;
                let n = i.name.clone();
                self.log(Level::Error, format!("Socket error: {e}"));
                self.log(
                    Level::Error,
                    format!("Cannot open socket for {n}, declaring as stub"),
                );
            }
        }
        self.iface_start(id, now);
    }

    fn iface_start(&mut self, id: IfaceId, now: BTime) {
        let Some(i) = self.ifaces.get(&id) else {
            return;
        };
        let link = self.ifs.get(i.ifindex).is_some_and(|x| x.flags.link_up);
        if !i.cf.check_link || link {
            self.iface_sm(id, IEv::Up, now);
        } else {
            self.iface_state(id, IState::Loop, now);
        }
    }

    // ---- 状态机 ----

    pub(crate) fn iface_sm(&mut self, id: IfaceId, ev: IEv, now: BTime) {
        let Some(i) = self.ifaces.get(&id) else {
            return;
        };
        match ev {
            IEv::Up if i.state <= IState::Loop && !i.opening => {
                let (kind, prio) = (i.kind, i.priority);
                if matches!(kind, IfaceKind::Ptp | IfaceKind::Ptmp) {
                    self.iface_state(id, IState::Ptp, now);
                } else if prio == 0 {
                    self.iface_state(id, IState::DrOther, now);
                } else {
                    self.iface_state(id, IState::Waiting, now);
                }
                let Some(i) = self.ifaces.get_mut(&id) else {
                    return;
                };
                if !i.stub {
                    if i.state == IState::Waiting {
                        i.wait_at = Some(after(now, i.cf.wait));
                    }
                    i.hello_at = Some(after(now, i.cf.hello as u32));
                    if kind == IfaceKind::Nbma {
                        i.poll_at = Some(after(now, i.cf.poll));
                    }
                }
                self.send_hello(id, crate::packet::Hello::Normal, None, now);
            }
            IEv::BackupSeen | IEv::WaitTimer if i.state == IState::Waiting => {
                self.dr_election(id, now)
            }
            IEv::NeighborChange if i.state >= IState::DrOther => self.dr_election(id, now),
            IEv::Loop if i.state > IState::Loop && i.cf.check_link => {
                self.iface_state(id, IState::Loop, now)
            }
            IEv::Unloop if i.state == IState::Loop => self.iface_sm(id, IEv::Up, now),
            IEv::Down => self.iface_state(id, IState::Down, now),
            _ => {}
        }
    }

    pub(crate) fn iface_state(&mut self, id: IfaceId, st: IState, now: BTime) {
        let Some(i) = self.ifaces.get_mut(&id) else {
            return;
        };
        let old = i.state;
        if old == st {
            return;
        }
        i.state = st;
        let area = i.area;
        let name = i.name.clone();
        if let (IfaceKind::Broadcast, Some(g), true) = (i.kind, i.des_routers, i.sock) {
            let want = matches!(st, IState::Backup | IState::Dr);
            if want != i.sk_dr {
                i.sk_dr = want;
                self.out.push_back(if want {
                    Output::JoinDr(id, g)
                } else {
                    Output::LeaveDr(id, g)
                });
            }
        }
        self.trace(|| {
            format!(
                "Interface {name} changed state from {} to {}",
                old.as_str(),
                st.as_str()
            )
        });
        if old > IState::Loop && st <= IState::Loop {
            self.iface_down(id, now);
        }
        self.notify_rt(area);
        if let Some(i) = self.ifaces.get_mut(&id) {
            i.update_link_lsa = true;
            i.update_net_lsa = true;
        }
    }

    fn iface_down(&mut self, id: IfaceId, now: BTime) {
        let Some(i) = self.ifaces.get(&id) else {
            return;
        };
        let d = self.describe(&i.name, i.instance, &i.addr);
        let area = RouterId(i.area);
        let neighs = i.neighs.clone();
        self.trace(|| format!("Removing interface {d} from area {area}"));
        for n in neighs {
            self.neigh_sm(n, Ev::Kill, now);
        }
        let Some(i) = self.ifaces.get_mut(&id) else {
            return;
        };
        i.hello_at = None;
        i.poll_at = None;
        i.wait_at = None;
        i.rt_pos = (0, 0);
        i.px_pos = (0, 0);
        let l = [i.link_lsa.take(), i.net_lsa.take(), i.pxn_lsa.take()];
        for k in l.into_iter().flatten() {
            self.flush_key(&k, now);
        }
    }

    pub(crate) fn iface_remove(&mut self, id: IfaceId, now: BTime) {
        let Some(i) = self.ifaces.get_mut(&id) else {
            return;
        };
        for l in std::mem::take(&mut i.flood_queue) {
            self.db.get_mut(l).ret_count -= 1;
        }
        self.iface_sm(id, IEv::Down, now);
        if let Some(i) = self.ifaces.remove(&id) {
            // 撤 LSA 时可能又排进了队列
            for l in i.flood_queue {
                self.db.get_mut(l).ret_count -= 1;
            }
            if i.sock || i.opening {
                self.out.push_back(Output::Close(id));
            }
        }
    }

    pub(crate) fn iface_shutdown(&mut self, id: IfaceId, now: BTime) {
        self.send_hello(id, crate::packet::Hello::Shutdown, None, now);
    }

    pub(crate) fn iface_timer(&mut self, k: Timer, id: IfaceId, at: BTime, now: BTime) {
        use crate::packet::Hello;
        let Some(i) = self.ifaces.get_mut(&id) else {
            return;
        };
        match k {
            Timer::Hello(_) if i.hello_at == Some(at) => {
                i.hello_at = Self::again(at, now, i.cf.hello as i64 * SEC);
                self.stats.hello_late.add(now.0 - at.0);
                self.send_hello(id, Hello::Normal, None, now);
            }
            Timer::Poll(_) if i.poll_at == Some(at) => {
                i.poll_at = Self::again(at, now, i.cf.poll as i64 * SEC);
                self.send_hello(id, Hello::Poll, None, now);
            }
            Timer::Wait(_) if i.wait_at == Some(at) => {
                i.wait_at = None;
                let n = i.name.clone();
                self.trace(|| format!("Wait timer fired on {n}"));
                self.iface_sm(id, IEv::WaitTimer, now);
            }
            _ => {}
        }
    }

    // ---- 地址 ----

    /// v3 宣告的地址:本协议的地址族、非 secondary、范围大于链路。
    pub(crate) fn usable_addr(&self, a: &IfaceAddr) -> bool {
        a.ip.is_ipv4() == (self.cf.af == Af::Ip4) && !a.secondary && a.scope() > SCOPE_LINK
    }
    pub(crate) fn addr_pref(a: &IfaceAddr, stub: bool) -> u8 {
        if a.is_host() {
            3
        } else if stub {
            2
        } else {
            1
        }
    }

    // ---- 重配置 ----

    pub(crate) fn reconfigure_ifaces(&mut self, now: BTime) {
        let all: Vec<Arc<Iface>> = self.ifs.iter().filter(|i| i.flags.up).cloned().collect();
        for i in all {
            for a in i
                .addrs
                .iter()
                .filter(|a| self.makes_iface(a))
                .cloned()
                .collect::<Vec<_>>()
            {
                for (area, cf) in self.matching(&i, &a) {
                    let inst = cf.instance_id.unwrap_or(0);
                    let old = self
                        .ifaces
                        .values()
                        .find(|o| {
                            o.ifindex == i.index && same_addr(&o.addr, &a) && o.instance == inst
                        })
                        .map(|o| (o.id, o.area));
                    if let Some((id, oa)) = old {
                        if oa == area && self.iface_reconfigure(id, &i, &cf, now) {
                            continue;
                        }
                        let d = self.describe(&i.name, inst, &a);
                        let m = format!("Restarting interface {d} in area {}", RouterId(area));
                        self.log(Level::Info, m);
                        self.iface_shutdown(id, now);
                        self.iface_remove(id, now);
                    }
                    self.iface_new(area, &i, &a, cf, now);
                }
            }
        }
    }

    /// 返回 `false` 表示这个接口要重来。
    fn iface_reconfigure(
        &mut self,
        id: IfaceId,
        dev: &Iface,
        new: &IfaceConfig,
        now: BTime,
    ) -> bool {
        let Some(mut i) = self.ifaces.remove(&id) else {
            return false;
        };
        let old = i.cf.clone();
        let kind = classify(new, dev, &i.addr);
        if classify(&old, dev, &i.addr) != kind
            || is_stub(&old, dev, &i.addr, kind) != is_stub(new, dev, &i.addr, kind)
            || new.real_broadcast != old.real_broadcast
            || new.tx_tos != old.tx_tos
            || new.tx_priority != old.tx_priority
            || new.ttl_security != old.ttl_security
        {
            self.ifaces.insert(id, i);
            return false;
        }
        i.marked = false;
        i.cf = new.clone();
        let name = i.name.clone();
        let mut ch: Vec<String> = Vec::new();
        let mut note = |what: &str, a: u32, b: u32| {
            if a != b {
                ch.push(format!("Changing {what} of {name} from {a} to {b}"));
            }
            a != b
        };
        if note("hello interval", old.hello as u32, new.hello as u32) && i.hello_at.is_some() {
            i.hello_at = Some(after(now, new.hello as u32));
        }
        note("retransmit interval", old.retransmit, new.retransmit);
        if note("poll interval", old.poll, new.poll) && i.poll_at.is_some() {
            i.poll_at = Some(after(now, new.poll));
        }
        if note("wait interval", old.wait, new.wait) && i.wait_at.is_some() {
            i.wait_at = Some(after(now, new.wait));
        }
        note("dead interval", old.dead, new.dead);
        let delay = |c: &IfaceConfig| c.transmit_delay as u32;
        note("transmit delay", delay(&old), delay(new));
        note("cost", old.cost, new.cost);
        i.cost = new.cost;
        let prio = note("priority", old.priority as u32, new.priority as u32);
        i.priority = new.priority;
        let supp = matches!(i.kind, IfaceKind::Ptp | IfaceKind::Ptmp)
            && note(
                "link LSA suppression",
                old.link_lsa_suppression as u32,
                new.link_lsa_suppression as u32,
            );
        let numbered = !i.addr.is_host() && !i.addr.is_peer();
        i.ptp_netmask = new.ptp_netmask.unwrap_or(numbered);
        i.ptp_address = new.ptp_address.unwrap_or(numbered || !self.cf.gr_able);
        i.tx_length = Self::tx_length(new, i.mtu);
        self.update_nbma(&mut i);
        for m in ch {
            self.trace(|| m);
        }
        if !self.v2() && old.auth != new.auth && i.sock {
            let on = new.auth == AuthType::None;
            self.out.push_back(Output::KernelChecksum(id, on));
        }
        i.update_link_lsa |= prio || supp;
        let neighs = i.neighs.clone();
        self.ifaces.insert(id, i);
        if prio {
            self.iface_sm(id, IEv::NeighborChange, now);
        }
        if old.check_link != new.check_link && !dev.flags.link_up {
            let ev = if new.check_link {
                IEv::Loop
            } else {
                IEv::Unloop
            };
            self.iface_sm(id, ev, now);
        }
        for n in neighs {
            if !self.cf.gr_aware && self.neighs.get(&n).is_some_and(|n| n.gr_active) {
                self.gr_cancel(n, now);
            }
            self.neigh_bfd(n, new.bfd);
        }
        true
    }

    /// 广播网 / NBMA 上有没有可用的指定路由器。
    pub(crate) fn net_active(&self, i: &OIface) -> bool {
        i.is_dr_kind()
            && i.state != IState::Waiting
            && i.neighs.iter().any(|n| {
                self.neighs.get(n).is_some_and(|n| {
                    n.state == NState::Full && (n.rid == i.drid || i.state == IState::Dr)
                })
            })
    }
}
