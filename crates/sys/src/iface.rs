//! 接口表与邻居判断,对照 BIRD 的 `nest/iface.c`、`nest/neighbor.c`。
//!
//! `IfaceTable` 是纯状态机:喂进 netlink 报文,`flush` 给出变化;`Monitor` 负责套接字。
//! 别的线程只拿 `flush` 产生的只读快照。

use crate::fd::Af;
use crate::nl::link::{dump_addrs, dump_links, parse_addr, parse_link, AddrMsg, LinkMsg};
use crate::nl::{Builder, Msgs, Socket, RX_BUF};
use rbird_core::net::{host_scope4, host_scope6};
use rbird_core::{IfIndex, IfaceAddr, IfaceFlags, Net, Scope};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;

/// 单播地址的范围;组播、广播、无效地址返回 `None`(`ipa_classify`)。
pub fn host_scope(ip: IpAddr) -> Option<Scope> {
    match ip {
        IpAddr::V4(a) => host_scope4(a),
        IpAddr::V6(a) => host_scope6(a),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IfaKind {
    /// 普通网段地址。
    Net,
    /// 点对点:对端在 `opposite`,`prefix` 是对端的主机路由。
    Peer,
    /// /32 或 /128。
    Host,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Ifa {
    pub ip: IpAddr,
    /// 所在网段(主机位为 0);对端地址见 `IfaKind::Peer`。
    pub prefix: IpAddr,
    pub plen: u8,
    pub brd: Option<IpAddr>,
    /// 点对点对端,或 /30、/31、/127 的另一头。
    pub opposite: Option<IpAddr>,
    pub scope: Scope,
    pub kind: IfaKind,
    pub secondary: bool,
    /// 该接口在本地址族(IPv6 再分全局与本地链路)的首选地址。
    pub primary: bool,
}

impl Ifa {
    pub fn contains(&self, ip: IpAddr) -> bool {
        masked(ip, self.plen) == Some(self.prefix)
    }
    pub fn net(&self) -> Option<Net> {
        Some(match self.prefix {
            IpAddr::V4(a) => Net::Ip4(rbird_core::Prefix4::new(a, self.plen)?),
            IpAddr::V6(a) => Net::Ip6(rbird_core::Prefix6::new(a, self.plen)?),
        })
    }
}

fn masked(ip: IpAddr, plen: u8) -> Option<IpAddr> {
    Some(match ip {
        IpAddr::V4(a) => rbird_core::Prefix4::masked(a, plen)?.addr().into(),
        IpAddr::V6(a) => rbird_core::Prefix6::masked(a, plen)?.addr().into(),
    })
}

/// 接口标志,含义同 BIRD 的 `IF_*`。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct IfFlags {
    /// 可用:管理状态开启,且所属主设备已知。
    pub up: bool,
    pub admin_up: bool,
    pub link_up: bool,
    pub multiaccess: bool,
    pub broadcast: bool,
    pub multicast: bool,
    pub loopback: bool,
    /// 路由协议默认不用(环回)。
    pub ignore: bool,
    pub vrf: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IfaceInfo {
    pub index: IfIndex,
    pub name: String,
    pub mtu: u32,
    pub master: IfIndex,
    /// 主设备还没见到时为 `None`。
    pub master_name: Option<String>,
    pub flags: IfFlags,
    pub addrs: Vec<Ifa>,
}

impl IfaceInfo {
    pub fn addr4(&self) -> Option<&Ifa> {
        self.addrs.iter().find(|a| a.primary && a.ip.is_ipv4())
    }
    pub fn addr6(&self) -> Option<&Ifa> {
        self.addrs
            .iter()
            .find(|a| a.primary && a.ip.is_ipv6() && !crate::fd::is_v6_link_local(a.ip))
    }
    pub fn llv6(&self) -> Option<&Ifa> {
        self.addrs
            .iter()
            .find(|a| a.primary && crate::fd::is_v6_link_local(a.ip))
    }
    /// `if_in_vrf`:`vrf` 为 `None` 表示默认 VRF。
    pub fn in_vrf(&self, vrf: Option<IfIndex>) -> bool {
        if self.flags.vrf {
            vrf == Some(self.index)
        } else {
            vrf.unwrap_or(IfIndex(0)) == self.master
        }
    }
    pub fn to_core(&self) -> rbird_core::Iface {
        let f = self.flags;
        rbird_core::Iface {
            index: self.index,
            name: self.name.clone(),
            mtu: self.mtu,
            flags: IfaceFlags {
                up: f.up,
                ignore: f.ignore,
                vrf: f.vrf,
                admin_up: f.admin_up,
                link_up: f.link_up,
                loopback: f.loopback,
                broadcast: f.broadcast,
                multicast: f.multicast,
                multiaccess: f.multiaccess,
            },
            master: self.master,
            master_name: self.master_name.clone(),
            addrs: self
                .addrs
                .iter()
                .map(|a| IfaceAddr {
                    ip: a.ip,
                    prefix: a.prefix,
                    plen: a.plen,
                    peer: a.opposite,
                    brd: a.brd,
                    scope: a.scope,
                    kind: match a.kind {
                        IfaKind::Net => rbird_core::AddrKind::Net,
                        IfaKind::Peer => rbird_core::AddrKind::Peer,
                        IfaKind::Host => rbird_core::AddrKind::Host,
                    },
                    secondary: a.secondary,
                    primary: a.primary,
                })
                .collect(),
        }
    }
}

/// 某一时刻的全部接口,次序与 `show interfaces` 相同。
pub type Snapshot = Arc<Vec<Arc<IfaceInfo>>>;

/// 接口的变化。地址变化由使用者比较前后两份 `addrs`。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Change {
    pub created: bool,
    pub up: bool,
    pub down: bool,
    pub link: bool,
    pub mtu: bool,
    pub addrs: bool,
}

#[derive(Clone, Debug)]
pub enum IfaceNotice {
    /// 变化后的完整状态。
    Update(Arc<IfaceInfo>, Change),
    /// 接口消失,或者变化太大(换了类型、编号、VRF),随后会作为新接口再出现。
    Gone(Arc<IfaceInfo>),
}

/// `device` 协议里配置的首选地址。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Preferred {
    pub v4: Option<IpAddr>,
    pub v6: Option<IpAddr>,
    pub ll: Option<IpAddr>,
}

/// 按接口名给出首选地址。
pub type PreferredFn = Box<dyn Fn(&str) -> Preferred + Send>;

struct Entry {
    info: IfaceInfo,
    seen: bool,
    addr_seen: Vec<bool>,
}

#[derive(Default)]
pub struct IfaceTable {
    list: Vec<Entry>,
    published: Vec<Arc<IfaceInfo>>,
    /// `flush` 要当成先消失再出现的接口。
    broken: Vec<IfIndex>,
    preferred: Option<PreferredFn>,
}

impl IfaceTable {
    pub fn set_preferred(&mut self, f: PreferredFn) {
        self.preferred = Some(f);
    }

    /// 完整扫描开始:之后没再出现的接口和地址在 `end_scan` 时删除。
    pub fn begin_scan(&mut self) {
        for e in &mut self.list {
            e.seen = false;
            e.addr_seen.fill(false);
        }
    }
    pub fn end_scan(&mut self) {
        self.list.retain(|e| e.seen);
        for e in &mut self.list {
            let mut keep = e.addr_seen.iter().copied();
            e.info.addrs.retain(|_| keep.next().unwrap_or(false));
            e.addr_seen.retain(|s| *s);
        }
    }

    fn find(&mut self, i: IfIndex) -> Option<&mut Entry> {
        self.list.iter_mut().find(|e| e.info.index == i)
    }

    pub fn link(&mut self, m: LinkMsg) {
        if !m.new {
            self.list.retain(|e| e.info.index != m.index);
            return;
        }
        // 改名、或同名接口换了编号:旧的删掉重来。
        let broken = &mut self.broken;
        self.list.retain(|e| {
            let same = (e.info.index == m.index) == (e.info.name == m.name);
            if !same {
                broken.push(e.info.index);
            }
            same
        });
        let has = |f: libc::c_int| m.flags & f as u32 != 0;
        let mut fl = IfFlags {
            admin_up: has(libc::IFF_UP),
            link_up: has(libc::IFF_LOWER_UP),
            multicast: has(libc::IFF_MULTICAST),
            vrf: m.is_vrf,
            ..Default::default()
        };
        if has(libc::IFF_LOOPBACK) {
            (fl.multiaccess, fl.loopback, fl.ignore) = (true, true, true);
        } else if has(libc::IFF_POINTOPOINT) {
            fl.multicast = true;
        } else if has(libc::IFF_BROADCAST) {
            (fl.multiaccess, fl.broadcast, fl.multicast) = (true, true, true);
        } else {
            fl.multiaccess = true;
        }
        let too_much = |o: &IfaceInfo| {
            let strip = |f: IfFlags| IfFlags {
                up: false,
                admin_up: false,
                link_up: false,
                ..f
            };
            strip(o.flags) != strip(fl) || o.master != m.master
        };
        let mut addrs = Vec::new();
        let mut addr_seen = Vec::new();
        if let Some(p) = self.list.iter().position(|e| e.info.index == m.index) {
            if too_much(&self.list[p].info) {
                // 与 BIRD 相同:地址保留,但接口排到末尾重新出现。
                let e = self.list.remove(p);
                (addrs, addr_seen) = (e.info.addrs, e.addr_seen);
                self.broken.push(m.index);
            } else {
                let e = &mut self.list[p];
                (e.info.mtu, e.info.flags, e.seen) = (m.mtu, fl, true);
                return;
            }
        }
        self.list.push(Entry {
            info: IfaceInfo {
                index: m.index,
                name: m.name,
                mtu: m.mtu,
                master: m.master,
                master_name: None,
                flags: fl,
                addrs,
            },
            seen: true,
            addr_seen,
        });
    }

    /// 返回要写日志的错误。
    pub fn addr(&mut self, m: AddrMsg) -> Result<(), String> {
        let max = if m.address.or(m.local).is_some_and(|a| a.is_ipv4()) {
            32
        } else {
            128
        };
        let (ip, address) = match (m.local, m.address) {
            (_, None) => return Err("Malformed message received (missing IFA_ADDRESS)".into()),
            (None, Some(a)) if a.is_ipv4() => {
                return Err("Malformed message received (missing IFA_LOCAL)".into())
            }
            (l, Some(a)) => (l.unwrap_or(a), a),
        };
        let Some(e) = self.find(m.index) else {
            return Err(format!(
                "Received address message for unknown interface {}",
                m.index.0
            ));
        };
        if m.new && m.tentative {
            return Ok(());
        }
        let Some(scope) = host_scope(ip) else {
            return Err(format!(
                "Invalid interface address {ip} for {}",
                e.info.name
            ));
        };
        if m.plen > max {
            return Err(format!(
                "Invalid prefix length for interface {}: {}",
                e.info.name, m.plen
            ));
        }
        let mut a = Ifa {
            ip,
            prefix: address,
            plen: m.plen,
            brd: None,
            opposite: None,
            scope,
            kind: IfaKind::Net,
            secondary: m.secondary,
            primary: false,
        };
        if m.plen == max {
            a.brd = Some(address);
            if ip == address {
                a.kind = IfaKind::Host;
            } else {
                a.kind = IfaKind::Peer;
                a.opposite = Some(address);
            }
        } else {
            a.prefix = masked(ip, m.plen).unwrap_or(ip);
            match ip {
                IpAddr::V4(v) => {
                    let v = u32::from(v);
                    match m.plen {
                        31 => a.opposite = Some(Ipv4Addr::from(v ^ 1).into()),
                        30 => a.opposite = Some(Ipv4Addr::from(v ^ 3).into()),
                        _ => {}
                    }
                    if e.info.flags.broadcast {
                        a.brd = m.broadcast;
                        if a.brd.is_none() && m.plen < 31 {
                            let host = u32::MAX.checked_shr(m.plen.into()).unwrap_or(0);
                            a.brd = Some(Ipv4Addr::from(v | host).into());
                        }
                    }
                }
                IpAddr::V6(v) if m.plen == 127 => {
                    a.opposite = Some(Ipv6Addr::from(u128::from(v) ^ 1).into());
                }
                _ => {}
            }
        }
        let addrs = &mut e.info.addrs;
        let pos = addrs
            .iter()
            .position(|o| o.ip == a.ip && (o.prefix, o.plen) == (a.prefix, a.plen));
        if let Some(p) = pos {
            a.primary = addrs[p].primary;
            if m.new && addrs[p] == a {
                if let Some(s) = e.addr_seen.get_mut(p) {
                    *s = true;
                }
                return Ok(());
            }
            addrs.remove(p);
            e.addr_seen.remove(p);
            a.primary = false;
        }
        if m.new {
            addrs.push(a);
            e.addr_seen.push(true);
        }
        Ok(())
    }

    /// 重算派生状态,给出与上次 `flush` 相比的变化。先报消失的,再按次序报其余的。
    pub fn flush(&mut self) -> Vec<IfaceNotice> {
        let names: Vec<(IfIndex, String)> = self
            .list
            .iter()
            .map(|e| (e.info.index, e.info.name.clone()))
            .collect();
        for e in &mut self.list {
            let i = &mut e.info;
            i.master_name = names.iter().find(|n| n.0 == i.master).map(|n| n.1.clone());
            i.flags.up = i.flags.admin_up && (i.master.0 == 0 || i.master_name.is_some());
            let pref = self
                .preferred
                .as_ref()
                .map(|f| f(&i.name))
                .unwrap_or_default();
            choose_primary(&mut i.addrs, |a| a.is_ipv4(), pref.v4);
            choose_primary(
                &mut i.addrs,
                |a| a.is_ipv6() && !crate::fd::is_v6_link_local(*a),
                pref.v6,
            );
            choose_primary(&mut i.addrs, |a| crate::fd::is_v6_link_local(*a), pref.ll);
        }
        let mut out = Vec::new();
        let broken = std::mem::take(&mut self.broken);
        let list = &self.list;
        self.published.retain(|p| {
            let keep = !broken.contains(&p.index) && list.iter().any(|e| e.info.index == p.index);
            if !keep {
                out.push(IfaceNotice::Gone(p.clone()));
            }
            keep
        });
        let mut next = Vec::with_capacity(self.list.len());
        for e in &self.list {
            let n = &e.info;
            match self.published.iter().find(|p| p.index == n.index) {
                Some(o) if **o == *n => next.push(o.clone()),
                o => {
                    let n = Arc::new(n.clone());
                    let c = match o {
                        None => Change {
                            created: true,
                            up: n.flags.up,
                            mtu: true,
                            addrs: !n.addrs.is_empty(),
                            ..Default::default()
                        },
                        Some(o) => Change {
                            created: false,
                            up: n.flags.up && !o.flags.up,
                            down: !n.flags.up && o.flags.up,
                            link: n.flags.link_up != o.flags.link_up,
                            mtu: n.mtu != o.mtu,
                            addrs: n.addrs != o.addrs,
                        },
                    };
                    out.push(IfaceNotice::Update(n.clone(), c));
                    next.push(n);
                }
            }
        }
        self.published = next;
        out
    }

    pub fn snapshot(&self) -> Snapshot {
        Arc::new(self.published.clone())
    }
}

/// `if_recalc_preferred`:配置指定的 > 原来的 > 第一个;secondary 不选。
fn choose_primary(addrs: &mut [Ifa], of: impl Fn(&IpAddr) -> bool, pref: Option<IpAddr>) {
    let cand = |a: &Ifa| of(&a.ip) && !a.secondary;
    let best = addrs
        .iter()
        .position(|a| cand(a) && Some(a.ip) == pref)
        .or_else(|| addrs.iter().position(|a| cand(a) && a.primary))
        .or_else(|| addrs.iter().position(cand));
    for (i, a) in addrs.iter_mut().enumerate() {
        if of(&a.ip) {
            a.primary = Some(i) == best;
        }
    }
}

/// `if_choose_router_id`:可用接口上最小的非本地 IPv4 地址。`allow` 是 `router id from` 的匹配。
pub fn choose_router_id(
    s: &[Arc<IfaceInfo>],
    allow: impl Fn(&IfaceInfo, &Ifa) -> bool,
) -> Option<(Ipv4Addr, String)> {
    s.iter()
        .filter(|i| i.flags.admin_up)
        .flat_map(|i| i.addrs.iter().map(move |a| (i, a)))
        .filter(|(i, a)| !a.secondary && a.scope > Scope::Link && allow(i, a))
        .filter_map(|(i, a)| match a.ip {
            IpAddr::V4(v) => Some((v, i.name.clone())),
            _ => None,
        })
        .min_by_key(|e| e.0)
}

/// 直连邻居的判断结果。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Neighbor {
    pub iface: Arc<IfaceInfo>,
    /// 匹配到的本机地址;只靠 `onlink` 成立时为 `None`。
    pub ifa: Option<Ifa>,
    /// `Scope::Host` 表示这就是本机地址。
    pub scope: Scope,
}

/// `if_connected`
fn connected(ip: IpAddr, i: &Arc<IfaceInfo>, onlink: bool) -> Option<Neighbor> {
    let hit = |ifa: Option<&Ifa>, scope| {
        Some(Neighbor {
            iface: i.clone(),
            ifa: ifa.cloned(),
            scope,
        })
    };
    // 本机地址不看接口是否可用
    if let Some(a) = i.addrs.iter().find(|a| a.ip == ip) {
        return hit(Some(a), Scope::Host);
    }
    if !i.flags.up {
        return None;
    }
    let mut best: Option<&Ifa> = None;
    for a in &i.addrs {
        let better = best.is_none_or(|b| a.plen > b.plen);
        if a.kind == IfaKind::Peer {
            if a.opposite == Some(ip) && better {
                best = Some(a);
            }
        } else if a.contains(ip) && better {
            // 网络地址和广播地址不是邻居
            if ip.is_ipv4() && a.plen < 31 && (ip == a.prefix || Some(ip) == a.brd) {
                return None;
            }
            best = Some(a);
        }
    }
    match best {
        Some(a) => hit(Some(a), a.scope),
        None if onlink => hit(None, host_scope(ip)?),
        None => None,
    }
}

/// `neigh_find`:`ip` 是不是直连的,从哪个接口过去。
///
/// `vrf`:`None` 不限;`Some(None)` 限默认 VRF;`Some(Some(i))` 限指定 VRF。
/// 本地链路地址和 `onlink` 必须给出接口。
pub fn find_neighbor(
    s: &[Arc<IfaceInfo>],
    ip: IpAddr,
    iface: Option<IfIndex>,
    onlink: bool,
    vrf: Option<Option<IfIndex>>,
) -> Option<Neighbor> {
    match host_scope(ip)? {
        Scope::Host => return None,
        Scope::Link if iface.is_none() => return None,
        _ => {}
    }
    if let Some(i) = iface {
        return connected(ip, s.iter().find(|x| x.index == i)?, onlink);
    }
    if onlink {
        return None;
    }
    let plen = |n: &Neighbor| n.ifa.as_ref().map_or(0, |a| a.plen);
    let mut best: Option<Neighbor> = None;
    for i in s.iter().filter(|i| vrf.is_none_or(|v| i.in_vrf(v))) {
        let Some(n) = connected(ip, i, false) else {
            continue;
        };
        let better = match &best {
            None => true,
            Some(b) => match (n.scope == Scope::Host, b.scope == Scope::Host) {
                (true, false) => true,
                (false, false) => plen(&n) > plen(b),
                _ => false,
            },
        };
        if better {
            best = Some(n);
        }
    }
    best
}

/// 接口监听:一个套接字收通知,一个做扫描。由接口线程独占。
pub struct Monitor {
    async_: Socket,
    scan: Socket,
    seq: u32,
    buf: Vec<u8>,
    pub table: IfaceTable,
}

/// `Monitor::handle` 的结果。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Poll {
    Done,
    /// 内核丢了通知,应当立即重新扫描。
    Overrun,
}

impl Monitor {
    pub fn new() -> io::Result<Self> {
        let g = libc::RTMGRP_LINK | libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV6_IFADDR;
        let m = Self {
            async_: Socket::open(g as u32)?,
            scan: Socket::open(0)?,
            seq: 0,
            buf: vec![0; RX_BUF],
            table: IfaceTable::default(),
        };
        m.async_.set_rcvbuf(1 << 20)?;
        Ok(m)
    }

    /// 完整扫描一遍。调用者随后 `table.flush()`。
    pub fn rescan(&mut self) -> io::Result<()> {
        let Self {
            scan,
            seq,
            buf,
            table,
            ..
        } = self;
        let mut links = Vec::new();
        let mut addrs = Vec::new();
        let mut req = Builder::default();
        // 扫描途中表变了,内核会用 NLM_F_DUMP_INTR 标出;结果可能不全,重来几次。
        for attempt in 0..5 {
            links.clear();
            addrs.clear();
            let mut intr = false;
            *seq += 1;
            dump_links(&mut req, *seq);
            scan.dump(&req, *seq, buf, |m| {
                intr |= m.flags & libc::NLM_F_DUMP_INTR as u16 != 0;
                links.extend(parse_link(&m));
            })?;
            for af in [Af::V4, Af::V6] {
                *seq += 1;
                dump_addrs(&mut req, *seq, af);
                scan.dump(&req, *seq, buf, |m| {
                    intr |= m.flags & libc::NLM_F_DUMP_INTR as u16 != 0;
                    addrs.extend(parse_addr(&m));
                })?;
            }
            if !intr {
                break;
            }
            if attempt == 4 {
                crate::log!(Warn, "KIF: Interfaces kept changing during scan");
            }
        }
        table.begin_scan();
        for l in links {
            table.link(l);
        }
        for a in addrs {
            log_err(table.addr(a));
        }
        table.end_scan();
        Ok(())
    }

    /// 处理已经到达的通知,不阻塞。调用者随后 `table.flush()`。
    pub fn handle(&mut self) -> io::Result<Poll> {
        loop {
            let n = match self.async_.recv(&mut self.buf, false) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(Poll::Done),
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => return Ok(Poll::Overrun),
                Err(e) => return Err(e),
            };
            for m in Msgs(self.buf.get(..n).unwrap_or(&[])) {
                if let Some(l) = parse_link(&m) {
                    self.table.link(l);
                } else if let Some(a) = parse_addr(&m) {
                    log_err(self.table.addr(a));
                }
            }
        }
    }
}

fn log_err(r: Result<(), String>) {
    if let Err(e) = r {
        crate::log!(Err, "KIF: {e}");
    }
}

/// 收通知的描述符,登记到 `Reactor` 用。
impl AsRawFd for Monitor {
    fn as_raw_fd(&self) -> RawFd {
        self.async_.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UP: u32 = (libc::IFF_UP | libc::IFF_LOWER_UP | libc::IFF_BROADCAST) as u32;

    fn link(i: u32, name: &str, flags: u32) -> LinkMsg {
        LinkMsg {
            new: true,
            index: IfIndex(i),
            name: name.into(),
            mtu: 1500,
            master: IfIndex(0),
            flags,
            is_vrf: false,
        }
    }
    fn addr(i: u32, ip: &str, plen: u8) -> AddrMsg {
        let ip: IpAddr = ip.parse().unwrap();
        AddrMsg {
            new: true,
            index: IfIndex(i),
            plen,
            address: Some(ip),
            local: ip.is_ipv4().then_some(ip),
            broadcast: None,
            secondary: false,
            tentative: false,
        }
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn primary_address_moves_when_lost() {
        let mut t = IfaceTable::default();
        t.link(link(2, "eth0", UP));
        t.addr(addr(2, "192.0.2.1", 24)).unwrap();
        t.addr(addr(2, "198.51.100.1", 24)).unwrap();
        t.addr(addr(2, "fe80::1", 64)).unwrap();
        let ev = t.flush();
        assert!(matches!(&ev[..], [IfaceNotice::Update(_, c)] if c.created && c.up));
        let s = t.snapshot();
        assert_eq!(s[0].addr4().unwrap().ip, ip("192.0.2.1"));
        assert_eq!(s[0].addr4().unwrap().brd, Some(ip("192.0.2.255")));
        assert!(s[0].addr6().is_none() && s[0].llv6().is_some());
        t.addr(AddrMsg {
            new: false,
            ..addr(2, "192.0.2.1", 24)
        })
        .unwrap();
        let ev = t.flush();
        assert!(matches!(&ev[..], [IfaceNotice::Update(_, c)] if c.addrs && !c.up && !c.down));
        assert_eq!(t.snapshot()[0].addr4().unwrap().ip, ip("198.51.100.1"));
        assert!(t.flush().is_empty());
    }

    #[test]
    fn scan_removes_vanished_and_repeated_scan_is_silent() {
        let mut t = IfaceTable::default();
        for round in 0..2 {
            t.begin_scan();
            t.link(link(1, "a", UP));
            t.link(link(2, "b", UP));
            t.addr(addr(1, "192.0.2.1", 31)).unwrap();
            t.end_scan();
            assert_eq!(t.flush().len(), if round == 0 { 2 } else { 0 });
        }
        assert_eq!(t.snapshot()[0].addrs[0].opposite, Some(ip("192.0.2.0")));
        t.begin_scan();
        t.link(link(1, "a", UP));
        t.end_scan();
        let ev = t.flush();
        assert!(
            matches!(&ev[..], [IfaceNotice::Gone(g), IfaceNotice::Update(_, c)]
            if g.name == "b" && c.addrs)
        );
    }

    #[test]
    fn rename_and_type_change_come_back_as_new() {
        let mut t = IfaceTable::default();
        t.link(link(5, "old", UP));
        t.flush();
        t.link(link(5, "new", UP));
        let ev = t.flush();
        assert!(
            matches!(&ev[..], [IfaceNotice::Gone(g), IfaceNotice::Update(i, c)]
            if g.name == "old" && i.name == "new" && c.created)
        );
        t.link(LinkMsg {
            master: IfIndex(9),
            ..link(5, "new", UP)
        });
        let ev = t.flush();
        assert!(
            matches!(&ev[..], [IfaceNotice::Gone(g), IfaceNotice::Update(i, c)]
            if g.index == IfIndex(5) && !i.flags.up && c.created)
        );
        // 主设备出现后才算可用
        t.link(link(9, "vrf0", UP));
        let ev = t.flush();
        assert!(ev
            .iter()
            .any(|e| matches!(e, IfaceNotice::Update(i, c) if i.name == "new" && c.up)));
    }

    #[test]
    fn neighbor_rules() {
        let mut t = IfaceTable::default();
        t.link(link(1, "a", UP));
        t.link(link(2, "b", UP));
        t.link(link(3, "down", 0));
        t.addr(addr(1, "192.0.2.1", 24)).unwrap();
        t.addr(addr(2, "192.0.2.65", 26)).unwrap();
        t.addr(addr(3, "203.0.113.1", 24)).unwrap();
        t.addr(AddrMsg {
            address: Some(ip("198.51.100.9")),
            ..addr(2, "198.51.100.1", 32)
        })
        .unwrap();
        t.flush();
        let s = t.snapshot();
        let f = |a: &str| find_neighbor(&s, ip(a), None, false, None);
        assert_eq!(f("192.0.2.9").unwrap().iface.name, "a");
        assert_eq!(f("192.0.2.70").unwrap().iface.name, "b");
        assert_eq!(f("192.0.2.1").unwrap().scope, Scope::Host);
        assert_eq!(f("198.51.100.9").unwrap().iface.name, "b");
        assert!(f("192.0.2.0").is_none() && f("192.0.2.255").is_none());
        assert!(f("203.0.113.5").is_none());
        assert_eq!(f("203.0.113.1").unwrap().scope, Scope::Host);
        assert!(f("fe80::1").is_none());
        let on = |i, a: &str| find_neighbor(&s, ip(a), Some(IfIndex(i)), true, None);
        assert!(on(1, "203.0.113.99").unwrap().ifa.is_none());
        assert!(on(3, "203.0.113.99").is_none());
        let (id, _) = choose_router_id(&s, |_, _| true).unwrap();
        assert_eq!(IpAddr::V4(id), ip("192.0.2.1"));
    }

    #[test]
    fn monitor_sees_this_machine() {
        let mut m = Monitor::new().unwrap();
        m.rescan().unwrap();
        m.table.flush();
        let s = m.table.snapshot();
        assert!(s.iter().any(|i| i.flags.loopback && i.index.0 > 0));
        m.rescan().unwrap();
        assert!(m.table.flush().is_empty());
    }
}
