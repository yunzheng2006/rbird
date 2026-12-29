//! 报文:封装、认证、接收检查,以及五种报文的收发和泛洪。
//! 对照 `packet.c`、`hello.c`、`dbdes.c`、`lsreq.c`、`lsupd.c`、`lsack.c`。

use crate::api::*;
use crate::config::*;
use crate::iface::{IEv, IState, OIface};
use crate::lsa::*;
use crate::lsdb::*;
use crate::neigh::*;
use crate::proto::*;
use rbird_bfd::auth::{self, mac_eq, Alg, MAX_MAC};
use rbird_bfd::ifs::*;
use rbird_bfd::util::Level;
use rbird_core::time::BTime;
use rbird_core::RouterId;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Arc;

/// 给同一个邻居的数据库应答,一口气最多发多少字节左右(最大的报文两个),再发要隔多少微秒。
/// 缺省的收包缓冲装得下两个最大的;合每秒 12 MB,平常的库(几十 KB 以内)一口气发完,不用等。
const REPLY_BURST: usize = 120 << 10;
const REPLY_GAP: i64 = 10_000;
const P_HELLO: u8 = 1;
const P_DBDES: u8 = 2;
const P_LSREQ: u8 = 3;
const P_LSUPD: u8 = 4;
const P_LSACK: u8 = 5;
const NAMES: [&str; 6] = ["", "HELLO", "DBDES", "LSREQ", "LSUPD", "LSACK"];

const HMAC_MAGIC: [u8; 4] = [0x87, 0x8f, 0xe1, 0xf3];
const HELLO2_OPTS: u32 = OPT_E | OPT_N | OPT_L_V2;
const DBDES2_OPTS: u32 = OPT_E | OPT_L_V2 | OPT_O;
const HELLO3_OPTS: u32 = OPT_V6 | OPT_E | OPT_N | OPT_R | OPT_AF | OPT_L_V3 | OPT_AT;
const DBDES3_OPTS: u32 = OPT_V6 | OPT_E | OPT_R | OPT_AF | OPT_L_V3 | OPT_AT;

/// 认证尾部最长多少:v3 的尾部头 16 字节加认证码。
const TAIL: usize = 16 + MAX_MAC;

/// 延迟确认最多攒这么多就先发一批,免得队列随输入增长。
const MAX_ACKS: usize = 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Hello {
    Normal,
    Poll,
    Shutdown,
}

/// 丢弃原因与数值。
type Drop = (&'static str, u32);

fn w16(b: &mut [u8], o: usize, v: u16) {
    if let Some(x) = b.get_mut(o..o + 2) {
        x.copy_from_slice(&v.to_be_bytes());
    }
}
fn p16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_be_bytes());
}
fn p32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_be_bytes());
}

/// 反码和,不含求反。
fn ipsum(parts: [&[u8]; 2]) -> u16 {
    let mut s: u64 = 0;
    for p in parts {
        for c in p.chunks(2) {
            s += (c[0] as u64) << 8 | c.get(1).copied().unwrap_or(0) as u64;
        }
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}

/// 把认证码的位置先填上口令(散列类)或固定串(HMAC 类)。
fn fill_auth2(p: &auth::Password, alg: Alg, tail: &mut [u8]) {
    if alg.is_hmac() {
        for (i, b) in tail.iter_mut().enumerate() {
            *b = HMAC_MAGIC[i % 4];
        }
    } else {
        p.strncpy(tail);
    }
}

/// RFC 7166:认证码的位置先填源地址,其余填固定串;密钥后面接协议号 1。
fn mac3(p: &auth::Password, alg: Alg, src: IpAddr, pkt: &mut [u8], at: usize) -> [u8; MAX_MAC] {
    let a = match src {
        IpAddr::V6(a) => a.octets(),
        IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
    };
    for (i, b) in pkt[at..].iter_mut().enumerate() {
        *b = if i < 16 { a[i] } else { HMAC_MAGIC[i % 4] };
    }
    let mut key = p.password.expose().to_vec();
    key.extend_from_slice(&[0, 1]);
    let mut m = [0; MAX_MAC];
    alg.compute(&key, pkt, &mut m);
    m
}

impl Ospf {
    // ---- 发送 ----

    fn hdr_len(&self) -> usize {
        if self.v2() {
            24
        } else {
            16
        }
    }

    /// 起一个报文,只有报头;长度、检验和、认证在 [`Ospf::send_to`] 里补。
    fn packet(&mut self, i: IfaceId, ty: u8) -> Vec<u8> {
        let mut b = self.bufs.pop().unwrap_or_else(|| Vec::with_capacity(2048));
        b.clear();
        let Some(i) = self.ifaces.get(&i) else {
            return b;
        };
        b.push(if self.v2() { 2 } else { 3 });
        b.push(ty);
        p16(&mut b, 0);
        p32(&mut b, self.router_id());
        p32(&mut b, i.area);
        p16(&mut b, 0);
        b.push(i.instance);
        b.push(0);
        b.resize(self.hdr_len(), 0);
        b
    }

    fn done(&mut self, b: Vec<u8>) {
        self.recycle(b);
    }

    fn send_to(&mut self, id: IfaceId, pkt: &[u8], dst: IpAddr, now: BTime) {
        let v2 = self.v2();
        let wall = self.wall_base + now.0;
        let Some(i) = self.ifaces.get_mut(&id).filter(|i| i.sock) else {
            return;
        };
        let mut b = self.bufs.pop().unwrap_or_else(|| Vec::with_capacity(2048));
        b.clear();
        // 连尾部一起留够:补尾部时再扩,容量会翻倍
        b.reserve(pkt.len() + TAIL);
        b.extend_from_slice(pkt);
        let len = b.len();
        w16(&mut b, 2, len as u16);
        let mut missing = false;
        if v2 {
            b[15] = i.cf.auth as u8;
            match i.cf.auth {
                AuthType::Cryptographic => {
                    let p = auth::find(&i.cf.passwords, wall, false);
                    if let Some((p, alg)) = p.and_then(|p| Some((p, p.alg?))) {
                        if i.csn == 0 {
                            i.csn = (wall / SEC) as u32;
                            i.csn_use = now;
                        }
                        // 隔够 1 秒才加,避免网络里乱序时新旧序号交错
                        if now.0 - i.csn_use.0 > SEC {
                            i.csn = i.csn.wrapping_add(1);
                        }
                        i.csn_use = now;
                        let n = alg.mac_len();
                        b[18] = p.id;
                        b[19] = n as u8;
                        b[20..24].copy_from_slice(&i.csn.to_be_bytes());
                        b.resize(len + n, 0);
                        fill_auth2(p, alg, &mut b[len..]);
                        let mut m = [0; MAX_MAC];
                        alg.compute(p.password.expose(), &b, &mut m);
                        b[len..].copy_from_slice(&m[..n]);
                    } else {
                        missing = true;
                    }
                }
                a => {
                    if a == AuthType::Simple {
                        match auth::find(&i.cf.passwords, wall, true) {
                            Some(p) => p.strncpy(&mut b[16..24]),
                            None => missing = true,
                        }
                    }
                    // 检验和不含 8 字节的认证字段
                    let s = !ipsum([&b[..16], &b[24..]]);
                    w16(&mut b, 12, s);
                }
            }
        } else if i.cf.auth == AuthType::Cryptographic {
            let p = auth::find(&i.cf.passwords, wall, false);
            if let Some((p, alg)) = p.and_then(|p| Some((p, p.alg?))) {
                // 重启后也只许增(RFC 7166 4.1):头一次用此刻的秒数作高 32 位。官方从 1 开始,邻居
                // 手里还记着重启前的序号,会当成重放一直丢
                if self.csn64 == 0 {
                    self.csn64 = ((wall / SEC).max(0) as u64) << 32;
                }
                self.csn64 += 1;
                let n = alg.mac_len();
                p16(&mut b, 1);
                p16(&mut b, 16 + n as u16);
                p16(&mut b, 0);
                p16(&mut b, p.id as u16);
                b.extend_from_slice(&self.csn64.to_be_bytes());
                b.resize(len + 16 + n, 0);
                let m = mac3(p, alg, i.addr.ip, &mut b, len + 16);
                b[len + 16..].copy_from_slice(&m[..n]);
            } else {
                missing = true;
            }
        }
        if missing {
            self.warn_pkt(now, Level::Error, || {
                "No suitable password found for authentication".into()
            });
        }
        self.stats.tx += 1;
        self.out_bytes += b.capacity();
        self.out_stats.peak = self.out_stats.peak.max(self.out_bytes);
        self.out.push_back(Output::Send {
            iface: id,
            dst,
            data: b,
        });
    }

    fn send_to_neigh(&mut self, n: NeighId, pkt: &[u8], now: BTime) {
        let Some(n) = self.neighs.get(&n) else { return };
        let (id, ip) = (n.iface, n.ip);
        match self.ifaces.get(&id).map(|i| (i.kind, i.all_routers)) {
            Some((IfaceKind::Ptp, Some(a))) => self.send_to(id, pkt, a, now),
            Some(_) => self.send_to(id, pkt, ip, now),
            None => {}
        }
    }

    /// 发给接口上该收到泛洪的各方(`ospf_send_to_iface()`)。
    fn send_flood(&mut self, id: IfaceId, pkt: &[u8], now: BTime) {
        let Some(i) = self.ifaces.get(&id) else {
            return;
        };
        let dsts: Vec<IpAddr> = match i.kind {
            IfaceKind::Ptp => i.all_routers.into_iter().collect(),
            IfaceKind::Broadcast if matches!(i.state, IState::Dr | IState::Backup) => {
                i.all_routers.into_iter().collect()
            }
            IfaceKind::Broadcast => match i.des_routers {
                Some(a) => vec![a],
                None => [i.drip, i.bdrip]
                    .into_iter()
                    .filter(|a| !a.is_unspecified())
                    .collect(),
            },
            _ => i
                .neighs
                .iter()
                .filter_map(|n| self.neighs.get(n))
                .filter(|n| n.state >= NState::Exchange)
                .map(|n| n.ip)
                .collect(),
        };
        for d in dsts {
            self.send_to(id, pkt, d, now);
        }
    }

    fn max_packet(&self, id: IfaceId) -> usize {
        self.ifaces
            .get(&id)
            .map_or(1400, |i| i.max_packet(self.v2()))
    }

    // ---- hello ----

    pub(crate) fn send_hello(&mut self, id: IfaceId, kind: Hello, to: Option<IpAddr>, now: BTime) {
        let v2 = self.v2();
        let ok = |i: &&OIface| i.state > IState::Loop && !i.stub;
        if self.ifaces.get(&id).filter(ok).is_none() {
            return;
        }
        let mut b = self.packet(id, P_HELLO);
        let max = self.max_packet(id);
        let Some(i) = self.ifaces.get(&id) else {
            return;
        };
        let opts = self.area(i.area).map_or(0, |a| a.options);
        if v2 {
            let ip = |a: IpAddr| match a {
                IpAddr::V4(a) => u32::from(a),
                _ => 0,
            };
            let m = if i.kind == IfaceKind::Ptp && !i.ptp_netmask {
                0
            } else {
                mask4(i.addr.prefix().plen())
            };
            p32(&mut b, m);
            p16(&mut b, i.cf.hello);
            b.push((opts & HELLO2_OPTS) as u8);
            b.push(i.priority);
            p32(&mut b, i.cf.dead);
            p32(&mut b, ip(i.drip));
            p32(&mut b, ip(i.bdrip));
        } else {
            let at = if i.cf.auth == AuthType::Cryptographic {
                OPT_AT
            } else {
                0
            };
            p32(&mut b, i.iface_id);
            p32(
                &mut b,
                (opts | at) & HELLO3_OPTS | (i.priority as u32) << 24,
            );
            p16(&mut b, i.cf.hello);
            p16(&mut b, i.cf.dead as u16);
            p32(&mut b, i.drid);
            p32(&mut b, i.bdrid);
        }
        let mut full = false;
        if kind != Hello::Shutdown {
            for n in i.neighs.iter().filter_map(|n| self.neighs.get(n)) {
                if b.len() + 4 > max {
                    full = true;
                    break;
                }
                p32(&mut b, n.rid);
            }
        }
        let name = i.name.clone();
        let mut dsts: Vec<IpAddr> = Vec::new();
        match i.kind {
            IfaceKind::Broadcast | IfaceKind::Ptp => dsts.extend(i.all_routers),
            IfaceKind::Nbma => {
                let all = i.state > IState::DrOther;
                let me = i.priority > 0;
                if let Some(a) = to {
                    dsts.push(a);
                } else if kind == Hello::Poll {
                    let l = i.nbma.iter();
                    dsts.extend(
                        l.filter(|n| !n.found && (all || (me && n.eligible)))
                            .map(|n| n.ip),
                    );
                } else {
                    let l = i.neighs.iter().filter_map(|n| self.neighs.get(n));
                    dsts.extend(
                        l.filter(|n| {
                            all || (me && n.priority > 0) || n.rid == i.drid || n.rid == i.bdrid
                        })
                        .map(|n| n.ip),
                    );
                }
            }
            IfaceKind::Ptmp => {
                let l = i.neighs.iter().filter_map(|n| self.neighs.get(n));
                dsts.extend(l.map(|n| n.ip));
                dsts.extend(i.nbma.iter().filter(|n| !n.found).map(|n| n.ip));
                if !i.cf.strict_nonbroadcast && i.neighs.is_empty() && i.nbma.is_empty() {
                    dsts.extend(i.addr.opposite());
                }
            }
        }
        if full {
            self.warn_pkt(now, Level::Warn, || format!("Too many neighbors on {name}"));
        }
        self.trace_pkt(|| format!("HELLO packet sent via {name}"));
        for d in dsts {
            self.send_to(id, &b, d, now);
        }
        self.done(b);
    }

    fn rx_hello(
        &mut self,
        id: IfaceId,
        n: Option<NeighId>,
        rid: u32,
        src: IpAddr,
        b: &[u8],
        now: BTime,
    ) {
        if let Err((d, v)) = self.hello(id, n, rid, src, b, now) {
            let name = self.ifaces.get(&id).map_or("?".into(), |i| i.name.clone());
            self.warn_pkt(now, Level::Remote, || {
                format!(
                    "Bad HELLO packet from nbr {} on {name} - {d} ({v})",
                    RouterId(rid)
                )
            });
        }
    }

    fn hello(
        &mut self,
        id: IfaceId,
        mut n: Option<NeighId>,
        rid: u32,
        src: IpAddr,
        b: &[u8],
        now: BTime,
    ) -> Result<(), Drop> {
        let v2 = self.v2();
        let Some(i) = self.ifaces.get(&id) else {
            return Ok(());
        };
        let name = i.name.clone();
        let o = self.hdr_len();
        // 两个版本的固定部分都是 20 字节
        let fixed = 20;
        if b.len() < o + fixed {
            return Err(("too short", b.len() as u32));
        }
        let (hello, dead, opts, prio, iface_id);
        if v2 {
            let m = be32(b, o);
            let plen = masklen(m).map_or(255, |l| l as u32);
            if i.kind != IfaceKind::Ptp && plen != i.addr.prefix().plen() as u32 {
                return Err(("prefix length mismatch", plen));
            }
            iface_id = 0;
            hello = be16(b, o + 4);
            opts = b[o + 6] as u32;
            prio = b[o + 7];
            dead = be32(b, o + 8);
        } else {
            iface_id = be32(b, o);
            opts = be32(b, o + 4) & OPTIONS_MASK;
            prio = b[o + 4];
            hello = be16(b, o + 8);
            dead = be16(b, o + 10) as u32;
        }
        let (dr, bdr) = (be32(b, o + 12), be32(b, o + 16));
        if hello != i.cf.hello {
            return Err(("hello interval mismatch", hello as u32));
        }
        if dead != i.cf.dead {
            return Err(("dead interval mismatch", dead));
        }
        let loc = self.area(i.area).map_or(0, |a| a.options);
        if (opts ^ loc) & (OPT_E | OPT_N) != 0 {
            return Err(("area type mismatch", opts));
        }
        if loc & OPT_AF != 0 && loc & OPT_V6 == 0 && opts & OPT_AF == 0 {
            return Err(("AF-bit mismatch", opts));
        }
        let kind = i.kind;
        let own_prio = i.priority;
        if let Some(x) = n {
            let old = self.neigh_name(x);
            let Some(ne) = self.neighs.get_mut(&x) else {
                return Ok(());
            };
            if v2 && kind != IfaceKind::Ptp {
                // 以地址认人,路由器号可能变
                if ne.rid != rid {
                    let m = format!("Neighbor {old} changed Router ID to {}", RouterId(rid));
                    self.trace(|| m);
                    self.neigh_sm(x, Ev::Kill, now);
                    n = None;
                }
            } else if ne.ip != src {
                ne.ip = src;
                self.trace(|| format!("Neighbor {old} changed IP address to {src}"));
            }
            if let Some(ne) = self.neighs.get_mut(&x).filter(|_| !v2) {
                if (opts ^ ne.options) & OPT_AT != 0 {
                    ne.options = ne.options & !OPT_AT | opts & OPT_AT;
                    let on = if opts & OPT_AT != 0 {
                        "enabled"
                    } else {
                        "disabled"
                    };
                    self.trace(|| format!("Neighbor {old} {on} authentication"));
                }
            }
        }
        let id_n = match n {
            Some(x) => x,
            None => {
                let Some(i) = self.ifaces.get_mut(&id) else {
                    return Ok(());
                };
                if matches!(kind, IfaceKind::Nbma | IfaceKind::Ptmp) {
                    match i.nbma.iter_mut().find(|x| x.ip == src) {
                        None if i.cf.strict_nonbroadcast => return Err(("new neighbor denied", 0)),
                        None => {}
                        Some(x) => {
                            if kind == IfaceKind::Nbma && (prio > 0) != x.eligible {
                                return Err(("eligibility mismatch", prio as u32));
                            }
                            x.found = true;
                        }
                    }
                }
                let bfd = i.cf.bfd;
                let Some(x) = self.neigh_new(id, rid, src) else {
                    return Err(("too many neighbors", self.neighs.len() as u32));
                };
                let r = RouterId(rid);
                self.trace(|| format!("New neighbor {r} on {name}, IP address {src}"));
                if let Some(ne) = self.neighs.get_mut(&x) {
                    ne.dr = dr;
                    ne.bdr = bdr;
                    ne.priority = prio;
                    ne.iface_id = iface_id;
                    ne.options = if v2 { 0 } else { opts & OPT_AT };
                }
                if bfd {
                    self.neigh_bfd(x, true);
                }
                x
            }
        };
        let Some(ne) = self.neighs.get_mut(&id_n) else {
            return Ok(());
        };
        let nid = match ne.ip {
            IpAddr::V4(a) if v2 => a.into(),
            _ => ne.rid,
        };
        let old = (ne.dr, ne.bdr, ne.priority, ne.iface_id);
        ne.dr = dr;
        ne.bdr = bdr;
        ne.priority = prio;
        ne.iface_id = iface_id;
        self.neigh_sm(id_n, Ev::Hello, now);
        if kind == IfaceKind::Nbma && own_prio == 0 && prio > 0 {
            self.send_hello(id, Hello::Normal, Some(src), now);
        }
        let me = self.router_id();
        if !b[o + fixed..]
            .as_chunks::<4>()
            .0
            .iter()
            .any(|c| be32(c, 0) == me)
        {
            self.neigh_sm(id_n, Ev::OneWay, now);
            return Ok(());
        }
        self.neigh_sm(id_n, Ev::TwoWay, now);
        if let Some(n) = self.neighs.get_mut(&id_n) {
            n.bfd_seen = n.bfd_up;
        }
        let Some(i) = self.ifaces.get_mut(&id) else {
            return Ok(());
        };
        if iface_id != old.3 {
            if i.drid == rid {
                i.dr_iface_id = iface_id;
            }
            i.update_net_lsa = true;
            let a = i.area;
            self.notify_rt(a);
        }
        let Some(i) = self.ifaces.get(&id) else {
            return Ok(());
        };
        if i.state == IState::Waiting {
            // 对方自称 DR 且没有 BDR,或自称 BDR:不用再等
            // 平滑重启后,对方还认我们是 DR 或 BDR:也不用等
            let own = match i.addr.ip {
                IpAddr::V4(a) if v2 => a.into(),
                _ => me,
            };
            let kept = self.gr_recovery && (dr == own || bdr == own);
            if (dr == nid && bdr == 0) || bdr == nid || kept {
                self.iface_sm(id, IEv::BackupSeen, now);
            }
        } else if i.state >= IState::DrOther
            && (prio != old.2 || (dr == nid) != (old.0 == nid) || (bdr == nid) != (old.1 == nid))
        {
            self.iface_sm(id, IEv::NeighborChange, now);
        }
        Ok(())
    }

    // ---- 接收 ----

    pub fn rx(&mut self, now: BTime, r: Rx<'_>) {
        self.stats.rx += 1;
        // 校验认证码要改报文,先复制;缓冲复用
        let mut buf = std::mem::take(&mut self.scratch);
        buf.clear();
        buf.extend_from_slice(r.data);
        if let Err((d, v)) = self.receive(&r, &mut buf, now) {
            let name = self
                .ifaces
                .get(&r.iface)
                .map_or("?".into(), |i| i.name.clone());
            self.warn_pkt(now, Level::Remote, || {
                format!("Bad packet from {} via {name} - {d} ({v})", r.src)
            });
        }
        self.scratch = buf;
    }

    fn receive(&mut self, r: &Rx<'_>, b: &mut [u8], now: BTime) -> Result<(), Drop> {
        let v2 = self.v2();
        let id = r.iface;
        let Some(i) = self.ifaces.get(&id) else {
            return Ok(());
        };
        if i.state <= IState::Loop {
            return Ok(());
        }
        // 对照 ospf_ipa_local():无编号链路上所有地址都算本地
        let src_local = in_net(r.src, &i.addr.prefix()) || i.addr.is_host();
        let dst = Some(r.dst);
        let mcast = dst == i.all_routers || dst == i.des_routers;
        if v2 {
            // 同一设备上可能有别的 OSPF 接口(别的网段),不属于这里的不记日志
            if (mcast && !src_local) || (!mcast && r.dst != i.addr.ip) {
                return Ok(());
            }
            if i.cf.real_broadcast && r.src == i.addr.ip {
                return Ok(());
            }
        } else if mcast && !src_local {
            let (src, name) = (r.src, i.name.clone());
            self.warn_pkt(now, Level::Warn, || {
                format!("Multicast packet received from non-link-local {src} via {name}")
            });
        }
        let Some(i) = self.ifaces.get(&id) else {
            return Ok(());
        };
        let len = b.len();
        if len < 16 {
            return Err(("too short", len as u32));
        }
        if b[0] != if v2 { 2 } else { 3 } {
            return Err(("version mismatch", b[0] as u32));
        }
        let plen = be16(b, 2) as usize;
        let hlen = self.hdr_len();
        if plen < hlen || !plen.is_multiple_of(4) {
            return Err(("invalid length", plen as u32));
        }
        if plen > len {
            return Err(("length mismatch", plen as u32));
        }
        if v2 && b[15] != AuthType::Cryptographic as u8 && ipsum([&b[..16], &b[24..plen]]) != 0xffff
        {
            return Err(("invalid checksum", be16(b, 12) as u32));
        }
        let (rid, area) = (be32(b, 4), be32(b, 8));
        if area != i.area {
            // 可能是虚链路的报文,或者别的实例的
            if (area == 0 && !mcast) || b[14] != i.instance {
                return Ok(());
            }
            return Err(("area mismatch", area));
        }
        if b[14] != i.instance {
            return Ok(());
        }
        if v2 && !src_local {
            return Err(("strange source address", 0));
        }
        if i.stub || (dst == i.des_routers && !i.sk_dr) {
            return Ok(());
        }
        // 内核不替原始套接字拦 TTL,必须在这里查;取不到也算不合格
        if i.cf.ttl_security == TtlSecurity::On && r.ttl != Some(255) {
            return Err(("wrong TTL", r.ttl.unwrap_or(0) as u32));
        }
        if rid == self.router_id() {
            return Err(("my own router ID", 0));
        }
        if rid == 0 {
            return Err(("zero router ID", 0));
        }
        let ty = b[1];
        if !(P_HELLO..=P_LSACK).contains(&ty) {
            return Err(("invalid packet type", ty as u32));
        }
        let n = if v2 && i.kind != IfaceKind::Ptp {
            self.find_by_ip(id, r.src)
        } else {
            self.find_by_rid(id, rid)
        };
        if ty != P_HELLO {
            let name = i.name.clone();
            let Some(st) = n.and_then(|n| self.neighs.get(&n)).map(|n| n.state) else {
                let src = r.src;
                self.trace_pkt(|| {
                    format!(
                        "Non-HELLO packet received from unknown nbr {} on {name}, src {src}",
                        RouterId(rid)
                    )
                });
                return Ok(());
            };
            if ty > P_DBDES && st < NState::Exchange {
                self.trace_pkt(|| {
                    format!(
                        "{} packet ignored - lesser state than Exchange",
                        NAMES[ty as usize]
                    )
                });
                return Ok(());
            }
        }
        if !self.check_auth(id, n, rid, r.src, b, plen, now) {
            return Ok(());
        }
        let b = &b[..plen];
        let name = self
            .ifaces
            .get(&id)
            .map_or(String::new(), |i| i.name.clone());
        self.trace_pkt(|| {
            format!(
                "{} packet received from nbr {} on {name}",
                NAMES[ty as usize],
                RouterId(rid)
            )
        });
        match (ty, n) {
            (P_HELLO, _) => self.rx_hello(id, n, rid, r.src, b, now),
            (P_DBDES, Some(n)) => self.rx_dbdes(n, b, now),
            (P_LSREQ, Some(n)) => self.rx_lsreq(n, b, now),
            (P_LSUPD, Some(n)) => self.rx_lsupd(n, b, now),
            (_, Some(n)) => self.rx_lsack(n, b, now),
            _ => {}
        }
        Ok(())
    }

    /// 日志在里面记。
    #[allow(clippy::too_many_arguments)]
    fn check_auth(
        &mut self,
        id: IfaceId,
        n: Option<NeighId>,
        rid: u32,
        src: IpAddr,
        b: &mut [u8],
        plen: usize,
        now: BTime,
    ) -> bool {
        let wall = self.wall_base + now.0;
        let Some(i) = self.ifaces.get(&id) else {
            return false;
        };
        let ne = n.and_then(|n| self.neighs.get_mut(&n));
        let r = if self.cf.version == Version::V2 {
            auth2(i, ne, b, plen, wall)
        } else {
            auth3(i, ne, src, b, plen, wall)
        };
        let Err(m) = r else { return true };
        let name = i.name.clone();
        self.warn_pkt(now, Level::Auth, || {
            format!(
                "Authentication failed for nbr {} on {name} - {m}",
                RouterId(rid)
            )
        });
        false
    }

    // ---- 数据库描述 ----

    fn dd_len(&self) -> usize {
        self.hdr_len() + if self.v2() { 8 } else { 12 }
    }

    pub(crate) fn send_dbdes(&mut self, id: NeighId, now: BTime) {
        let v2 = self.v2();
        let Some(n) = self.neighs.get(&id) else {
            return;
        };
        let iface = n.iface;
        let Some(i) = self.ifaces.get(&iface) else {
            return;
        };
        let Some(a) = self
            .area(i.area)
            .filter(|a| a.rt.is_some() || self.gr_recovery)
        else {
            return;
        };
        let at = if i.cf.auth == AuthType::Cryptographic {
            OPT_AT
        } else {
            0
        };
        let (opts, mtu, dds) = (a.options | at, i.mtu as u16, n.dds);
        let old = self.neighs.get_mut(&id).and_then(|n| n.last_dd.take());
        if let Some(b) = old {
            self.recycle(b);
        }
        let mut b = self.packet(iface, P_DBDES);
        if v2 {
            p16(&mut b, mtu);
            b.push((opts & DBDES2_OPTS) as u8);
        } else {
            p32(&mut b, opts & DBDES3_OPTS);
            p16(&mut b, mtu);
            b.push(0);
        }
        let imms_at = b.len();
        b.push(0);
        p32(&mut b, dds);
        let max = self.max_packet(iface);
        let (Some(n), Some(i)) = (self.neighs.get(&id), self.ifaces.get(&iface)) else {
            return;
        };
        let (mut imms, mut pos) = (n.myimms, n.db_pos);
        if imms & DD_I == 0 && imms & DD_M != 0 {
            while b.len() + HDR <= max {
                let Some(l) = self.db.next_from(pos) else {
                    imms &= !DD_M;
                    break;
                };
                let e = self.db.get(l);
                pos = e.seq + 1;
                if !e.maxage()
                    && e.body.is_some()
                    && self.flooding_allowed(&e.key, i)
                    && self.acceptable(e.key.ty, n)
                {
                    b.extend_from_slice(&e.hdr.bytes());
                }
            }
        }
        b[imms_at] = imms;
        if let Some(n) = self.neighs.get_mut(&id) {
            n.myimms = imms;
            n.db_pos = pos;
            n.last_dd = Some(b);
        }
        self.do_send_dbdes(id, now);
    }

    fn do_send_dbdes(&mut self, id: NeighId, now: BTime) {
        let Some(b) = self.neighs.get_mut(&id).and_then(|n| n.last_dd.take()) else {
            return;
        };
        let name = self.neigh_name(id);
        self.trace_pkt(|| format!("DBDES packet sent to nbr {name}"));
        self.send_to_neigh(id, &b, now);
        if let Some(n) = self.neighs.get_mut(&id) {
            n.last_dd = Some(b);
        }
    }

    pub(crate) fn resend_dbdes(&mut self, id: NeighId, now: BTime) {
        if self.neighs.get(&id).is_some_and(|n| n.last_dd.is_none()) {
            self.log(Level::Warn, "No DBDES packet for retransmit".into());
            return self.neigh_sm(id, Ev::Restart, now);
        }
        self.do_send_dbdes(id, now);
    }

    fn rx_dbdes(&mut self, id: NeighId, b: &[u8], now: BTime) {
        if let Err((d, v)) = self.dbdes(id, b, now) {
            let name = self.neigh_name(id);
            self.warn_pkt(now, Level::Remote, || {
                format!("Bad DBDES packet from nbr {name} - {d} ({v})")
            });
            if d != "too short" {
                self.neigh_sm(id, Ev::Restart, now);
            }
        }
    }

    fn dbdes(&mut self, id: NeighId, b: &[u8], now: BTime) -> Result<(), Drop> {
        let o = self.hdr_len();
        let dl = self.dd_len();
        if b.len() < dl {
            return Err(("too short", b.len() as u32));
        }
        self.neigh_sm(id, Ev::Hello, now);
        let (mtu, opts, imms, seq) = if self.v2() {
            (be16(b, o), b[o + 2] as u32, b[o + 3], be32(b, o + 4))
        } else {
            (be16(b, o + 4), be32(b, o), b[o + 7], be32(b, o + 8))
        };
        let me = self.router_id();
        let name = self.neigh_name(id);
        let Some(n) = self.neighs.get(&id) else {
            return Ok(());
        };
        let Some(i) = self.ifaces.get(&n.iface) else {
            return Ok(());
        };
        let (rxmt, dead) = (i.cf.retransmit, i.cf.dead);
        let local = i.mtu;
        if mtu as u32 != local && mtu != 0 && local != 0 {
            self.warn_pkt(now, Level::Remote, || {
                format!("MTU mismatch with nbr {name} (remote {mtu}, local {local})")
            });
            return Ok(());
        }
        if n.state == NState::Init {
            self.neigh_sm(id, Ev::TwoWay, now);
        }
        let Some(n) = self.neighs.get_mut(&id) else {
            return Ok(());
        };
        if n.state < NState::ExStart {
            self.trace_pkt(|| "DBDES packet ignored - lesser state than ExStart".into());
            return Ok(());
        }
        let all = DD_I | DD_M | DD_MS;
        if n.state == NState::ExStart {
            if imms & all == all && n.rid > me && b.len() == dl {
                // 我是从
                n.dds = seq;
                n.ddr = seq;
                n.options = opts;
                n.myimms &= !DD_MS;
                n.imms = imms;
                n.dbdes_at = None;
                self.neigh_sm(id, Ev::NegDone, now);
                self.send_dbdes(id, now);
                return Ok(());
            }
            if imms & (DD_I | DD_MS) != 0 || n.rid >= me || n.dds != seq {
                return Ok(());
            }
            // 我是主;接着按 Exchange 处理这个报文
            n.options = opts;
            n.ddr = seq.wrapping_sub(1);
            n.imms = imms;
            self.neigh_sm(id, Ev::NegDone, now);
        }
        let Some(n) = self.neighs.get_mut(&id) else {
            return Ok(());
        };
        let master = n.myimms & DD_MS != 0;
        if imms == n.imms && opts == n.options && seq == n.ddr {
            self.trace_pkt(|| "DBDES packet is duplicate".into());
            // 从方要重发上一个
            if !master {
                self.resend_dbdes(id, now);
            }
            return Ok(());
        }
        if n.state > NState::Exchange {
            return Err(("too late for DD exchange", n.state as u32));
        }
        if (imms ^ n.imms) & DD_MS != 0 {
            return Err(("MS-bit mismatch", imms as u32));
        }
        if imms & DD_I != 0 {
            return Err(("I-bit mismatch", imms as u32));
        }
        if opts != n.options {
            return Err(("options mismatch", opts));
        }
        n.ddr = seq;
        n.imms = imms;
        let want = if master { n.dds } else { n.dds.wrapping_add(1) };
        if seq != want {
            return Err(("DD sequence number mismatch", seq));
        }
        n.dds = if master { n.dds.wrapping_add(1) } else { seq };
        if !self.process_dbdes(id, &b[dl..], now) {
            return Ok(());
        }
        let finished = |p: &Self| {
            p.neighs
                .get(&id)
                .is_some_and(|n| (n.myimms | n.imms) & DD_M == 0)
        };
        if master {
            if finished(self) {
                if let Some(n) = self.neighs.get_mut(&id) {
                    n.dbdes_at = None;
                    n.last_dd = None;
                }
                self.neigh_sm(id, Ev::ExDone, now);
            } else {
                self.send_dbdes(id, now);
                if let Some(n) = self.neighs.get_mut(&id) {
                    n.dbdes_at = Some(after(now, rxmt));
                }
            }
        } else {
            self.send_dbdes(id, now);
            if finished(self) {
                // 最后一个报文留一阵,主方没收到时还要重发
                if let Some(n) = self.neighs.get_mut(&id) {
                    n.dbdes_at = Some(after(now, dead));
                }
                self.neigh_sm(id, Ev::ExDone, now);
            }
        }
        Ok(())
    }

    /// 类型是否可以出现在这个区里(RFC 2328 10.6、13)。
    fn bad_type(&self, area: u32, ty: u16) -> Option<&'static str> {
        let ext = self.area_kind(area) == AreaKind::Normal;
        match lsa_scope(ty) {
            _ if ty == 0 => Some("unknown type"),
            S_AS if !ext => Some("AS scope in stub area"),
            _ if !ext && ty == T_SUM_RT => Some("rt-summary-LSA in stub area"),
            S_RES => Some("invalid scope"),
            _ => None,
        }
    }

    fn log_bad_lsa(&mut self, id: NeighId, ty: u16, h: &LsaHdr, what: &str, why: &str, now: BTime) {
        let name = self.neigh_name(id);
        let h = *h;
        let p = &self.cf.name;
        let m = self.log_lsa.limit(now, || {
            format!(
                "{p}: Bad LSA (Type: {ty:04x}, Id: {}, Rt: {}) in {what}",
                RouterId(h.id),
                RouterId(h.rt)
            )
        });
        self.log_raw(Level::Remote, m);
        if !self.log_lsa.dropping() {
            self.log(Level::Remote, format!("  received from nbr {name} - {why}"));
        }
    }

    fn process_dbdes(&mut self, id: NeighId, b: &[u8], now: BTime) -> bool {
        let v2 = self.v2();
        let Some(n) = self.neighs.get(&id) else {
            return false;
        };
        let Some(i) = self.ifaces.get(&n.iface) else {
            return false;
        };
        let (iface_id, area, me) = (i.iface_id, i.area, self.router_id());
        for c in b.as_chunks::<HDR>().0 {
            let Some(h) = LsaHdr::parse(c) else { break };
            let (ty, domain) = type_domain(v2, h.type_raw as u32, h.id, iface_id, area);
            if let Some(why) = self.bad_type(area, ty) {
                self.log_bad_lsa(id, ty, &h, "DBDES", &format!("LSA: {why}"), now);
                self.neigh_sm(id, Ev::Restart, now);
                return false;
            }
            let k = Key {
                domain,
                ty,
                rt: h.rt,
                id: h.id,
            };
            if ty == T_RT && h.rt == me {
                if let Some(n) = self.neighs.get_mut(&id) {
                    n.got_my_rt = true;
                }
            }
            let need = match self.db.find(&k) {
                None => true,
                Some(l) => compare(&h, &self.db.get(l).hdr) == Cmp::Newer,
            };
            let limit = self.limits.lsas;
            let Some(n) = self.neighs.get_mut(&id) else {
                return false;
            };
            // 对方的库比我们的上限还大时,多出的不去要;先舍弃外部的,拓扑的尽量都要
            let cap = if is_external(ty) { limit } else { 2 * limit };
            if !need || (n.lsrq.len() >= cap && n.lsrq.get(&k).is_none()) {
                continue;
            }
            let (pos, new) = n.lsrq.put(k, h);
            if new && n.lsrq_next.is_none() {
                n.lsrq_next = Some(pos);
            }
            if n.lsrq_at.is_none() {
                n.lsrq_at = Some(now);
            }
        }
        true
    }

    // ---- 请求 ----

    pub(crate) fn send_lsreq(&mut self, id: NeighId, now: BTime) {
        let v2 = self.v2();
        let Some(iface) = self.neighs.get(&id).map(|n| n.iface) else {
            return;
        };
        let max = self.max_packet(iface);
        let mut b = self.packet(iface, P_LSREQ);
        let Some(n) = self.neighs.get_mut(&id) else {
            return;
        };
        let mut next = None;
        for (pos, _, h) in n.lsrq.iter() {
            if b.len() + 12 > max {
                next = Some(pos);
                break;
            }
            p32(&mut b, etype(v2, h));
            p32(&mut b, h.id);
            p32(&mut b, h.rt);
        }
        // 记住发到哪了:前面的都收到后立即要下一批
        n.lsrq_next = next;
        let name = self.neigh_name(id);
        self.trace_pkt(|| format!("LSREQ packet sent to nbr {name}"));
        self.send_to_neigh(id, &b, now);
        self.done(b);
    }

    fn rx_lsreq(&mut self, id: NeighId, b: &[u8], now: BTime) {
        let v2 = self.v2();
        self.neigh_sm(id, Ev::Hello, now);
        let Some(n) = self.neighs.get(&id) else {
            return;
        };
        let Some(i) = self.ifaces.get(&n.iface) else {
            return;
        };
        let (iface_id, area) = (i.iface_id, i.area);
        let mut l = Vec::new();
        for c in b[self.hdr_len()..].as_chunks::<12>().0 {
            let (raw, lsid, rt) = (be32(c, 0), be32(c, 4), be32(c, 8));
            let (ty, domain) = type_domain(v2, raw, lsid, iface_id, area);
            let k = Key {
                domain,
                ty,
                rt,
                id: lsid,
            };
            let Some(e) = self.db.find(&k) else {
                let name = self.neigh_name(id);
                let p = &self.cf.name;
                let m = self.log_lsa.limit(now, || {
                    format!(
                        "{p}: Bad LSR (Type: {ty:04x}, Id: {}, Rt: {}) in LSREQ",
                        RouterId(lsid),
                        RouterId(rt)
                    )
                });
                self.log_raw(Level::Remote, m);
                if !self.log_lsa.dropping() {
                    let m = format!("  received from nbr {name} - LSA is missing");
                    self.log(Level::Remote, m);
                }
                return self.neigh_sm(id, Ev::Restart, now);
            };
            l.push(e);
        }
        self.send_reply(id, &l, now);
    }

    fn lsrq_down(&mut self, id: NeighId, k: &Key, now: BTime) {
        let Some(n) = self.neighs.get_mut(&id) else {
            return;
        };
        let Some(pos) = n.lsrq.remove(k) else { return };
        if n.lsrq_next == Some(pos) {
            n.lsrq_next = n.lsrq.after(pos);
        }
        if n.lsrq.is_empty() {
            n.lsrq_at = None;
            if n.state == NState::Loading {
                self.neigh_sm(id, Ev::LoadDone, now);
            }
        }
    }

    // ---- 重传表 ----

    fn lsrt_up(&mut self, l: LsaId, id: NeighId, now: BTime) {
        let e = self.db.get_mut(l);
        let Some(n) = self.neighs.get_mut(&id) else {
            return;
        };
        if n.lsrt.put(e.key, e.hdr).1 {
            e.ret_count += 1;
        }
        if n.lsrt_at.is_none() {
            let r = self.ifaces.get(&n.iface).map_or(5, |i| i.cf.retransmit);
            n.lsrt_at = Some(after(now, r));
        }
    }

    fn lsrt_down(&mut self, k: &Key, id: NeighId) -> bool {
        let Some(n) = self.neighs.get_mut(&id) else {
            return false;
        };
        if n.lsrt.remove(k).is_none() {
            return false;
        }
        if n.lsrt.is_empty() {
            n.lsrt_at = None;
        }
        if let Some(l) = self.db.find_any(k) {
            self.db.get_mut(l).ret_count -= 1;
        }
        true
    }

    /// 开始交换时把正在撤销的 LSA 也交给对方,数据库描述里不含它们。
    pub(crate) fn add_flushed(&mut self, id: NeighId, now: BTime) {
        self.walk(|p, l| {
            let e = p.db.get(l);
            let Some(n) = p.neighs.get(&id) else { return };
            let Some(i) = p.ifaces.get(&n.iface) else {
                return;
            };
            if e.maxage()
                && e.body.is_some()
                && p.flooding_allowed(&e.key, i)
                && p.acceptable(e.key.ty, n)
            {
                p.lsrt_up(l, id, now);
            }
        });
        if let Some(n) = self.neighs.get_mut(&id).filter(|n| n.lsrt_at.is_some()) {
            n.lsrt_at = Some(now);
        }
    }

    pub(crate) fn retransmit(&mut self, id: NeighId, now: BTime) {
        let Some(n) = self.neighs.get(&id) else {
            return;
        };
        let max = self
            .ifaces
            .get(&n.iface)
            .map_or(100, |i| 2 * i.queue_size());
        let l: Vec<LsaId> = n
            .lsrt
            .iter()
            .take(max)
            .filter_map(|(_, k, _)| self.db.find(k))
            .collect();
        self.send_lsupd(id, &l, now);
    }

    // ---- 泛洪 ----

    pub(crate) fn flooding_allowed(&self, k: &Key, i: &OIface) -> bool {
        if i.state == IState::Down {
            return false;
        }
        match lsa_scope(k.ty) {
            S_LINK => i.iface_id == k.domain,
            S_AREA => i.area == k.domain,
            S_AS => self.area_kind(i.area) == AreaKind::Normal,
            _ => false,
        }
    }

    /// 对方不认识的不发:v2 的 Opaque LSA 要对方带 O 位。
    fn acceptable(&self, ty: u16, n: &Neigh) -> bool {
        !self.v2() || !is_opaque(ty) || n.options & OPT_O != 0
    }

    /// RFC 2328 13.3。返回是否从收到它的接口又发了回去。
    pub(crate) fn flood_lsa(&mut self, l: LsaId, from: Option<NeighId>, now: BTime) -> bool {
        let e = self.db.get(l);
        let (k, h) = (e.key, e.hdr);
        let mut back = false;
        let ids: Vec<IfaceId> = self
            .ifaces
            .values()
            .filter(|i| !i.stub && !i.neighs.is_empty() && self.flooding_allowed(&k, i))
            .map(|i| i.id)
            .collect();
        for id in ids {
            let neighs = self.ifaces.get(&id).map_or(vec![], |i| i.neighs.clone());
            let mut used = false;
            for x in neighs {
                let Some(n) = self.neighs.get(&x) else {
                    continue;
                };
                if n.state < NState::Exchange {
                    continue;
                }
                if n.state < NState::Full {
                    if let Some(req) = n.lsrq.get(&k) {
                        let c = compare(&h, req);
                        if c != Cmp::Older {
                            self.lsrq_down(x, &k, now);
                        }
                        if c != Cmp::Newer {
                            continue;
                        }
                    }
                }
                if Some(x) == from {
                    continue;
                }
                if self
                    .neighs
                    .get(&x)
                    .is_none_or(|n| !self.acceptable(k.ty, n))
                {
                    continue;
                }
                self.lsrt_up(l, x, now);
                used = true;
            }
            if !used {
                continue;
            }
            if let Some(f) = from
                .and_then(|f| self.neighs.get(&f))
                .filter(|f| f.iface == id)
            {
                let Some(i) = self.ifaces.get(&id) else {
                    continue;
                };
                // DR、BDR 发来的由它们自己泛洪;我是 BDR 时等 DR 发
                if f.rid == i.drid || f.rid == i.bdrid || i.state == IState::Backup {
                    continue;
                }
                back = true;
            }
            self.enqueue(l, id, now);
        }
        back
    }

    fn enqueue(&mut self, l: LsaId, id: IfaceId, now: BTime) {
        let Some(i) = self.ifaces.get(&id) else {
            return;
        };
        let cap = i.queue_size();
        if i.flood_queue.len() >= cap {
            self.flush_queue(id, cap / 2, now);
        }
        if let Some(i) = self.ifaces.get_mut(&id) {
            i.flood_queue.push(l);
            self.db.get_mut(l).ret_count += 1;
            self.flood_pending = true;
        }
    }

    /// 发出队列里至少前 `min` 条。
    fn flush_queue(&mut self, id: IfaceId, min: usize, now: BTime) {
        let Some(i) = self.ifaces.get_mut(&id) else {
            return;
        };
        let name = i.name.clone();
        let mut q = std::mem::take(&mut i.flood_queue);
        let mut s = 0;
        while s < min.min(q.len()) {
            let (b, c) = self.lsupd(id, &q[s..], now);
            if c > 0 {
                self.trace_pkt(|| format!("LSUPD packet flooded via {name}"));
                self.send_flood(id, &b, now);
            }
            self.done(b);
            s += c.max(1);
        }
        for l in q.drain(..s) {
            self.db.get_mut(l).ret_count -= 1;
        }
        if let Some(i) = self.ifaces.get_mut(&id) {
            i.flood_queue = q;
        }
    }

    pub(crate) fn flood_event(&mut self, now: BTime) {
        if !std::mem::take(&mut self.flood_pending) {
            return;
        }
        let ids: Vec<IfaceId> = self
            .ifaces
            .values()
            .filter(|i| !i.flood_queue.is_empty())
            .map(|i| i.id)
            .collect();
        for i in ids {
            self.flush_queue(i, usize::MAX, now);
        }
    }

    /// 把尽量多的 LSA 装进一个报文,返回报文和条数。0 条:第一条就太大,发不了。
    fn lsupd(&mut self, id: IfaceId, l: &[LsaId], now: BTime) -> (Vec<u8>, usize) {
        let mut b = self.packet(id, P_LSUPD);
        let max = self.max_packet(id);
        let v2 = self.v2();
        let at = b.len();
        p32(&mut b, 0);
        let Some(i) = self.ifaces.get(&id) else {
            return (b, 0);
        };
        // n:处理掉的条数;c:实际装进报文的条数
        let (mut n, mut c) = (0, 0u32);
        let mut too_big = None;
        for x in l {
            let e = self.db.get(*x);
            let Some(body) = &e.body else {
                // 已清空的不会在表里;万一出现就跳过,不让整批卡住
                n += 1;
                continue;
            };
            let len = HDR + body.len();
            if b.len() + len > max {
                if c > 0 {
                    break;
                }
                if !i.fits(v2, b.len() + len) {
                    too_big = Some((i.name.clone(), e.key));
                    break;
                }
            }
            let mut h = e.hdr;
            h.age = h.age.saturating_add(i.cf.transmit_delay).min(MAXAGE);
            b.extend_from_slice(&h.bytes());
            b.extend_from_slice(body);
            n += 1;
            c += 1;
        }
        b[at..at + 4].copy_from_slice(&c.to_be_bytes());
        if let Some((name, k)) = too_big {
            self.warn_pkt(now, Level::Error, || {
                format!(
                    "LSA too large to send on {name} (Type: {:04x}, Id: {}, Rt: {})",
                    k.ty,
                    RouterId(k.id),
                    RouterId(k.rt)
                )
            });
        }
        (b, n)
    }

    /// 对方来要、或者拿着旧版本时,把库里的给它。这里只记下要哪几条,轮到它时才做报文,见 [`next_reply`](Self::next_reply)。
    ///
    /// 一个 64 KB 的报文能要五千多条、每条都可以是同一条 64 KB 的 LSA,做好了再排就先攒出三百多兆。
    /// 排着的同一条只记一次;总数也有上限,见 [`Limits::reply_total`],到了剩下的不答:对方没收到,过一个重传间隔会再要。
    pub(crate) fn send_reply(&mut self, id: NeighId, l: &[LsaId], now: BTime) {
        let at = self.turns.iter().position(|t| t.0 == id);
        let mut have = at.map_or(0, |i| self.turns[i].1.len());
        let mut add = VecDeque::new();
        let mut refused = 0u64;
        for x in l {
            let k = self.db.get(*x).key;
            if self.owed.contains(&(id, k)) {
                self.out_stats.repeated += 1;
                continue;
            }
            // 合计快满时,自己占的不得多于还空着的:几个邻居占满也总剩一截,正常邻居照样能同步
            let free = self
                .limits
                .reply_total
                .saturating_sub(self.owed.len() * REPLY_COST);
            if (have + 1) * REPLY_COST > free {
                refused += 1;
                continue;
            }
            self.owed.insert((id, k));
            add.push_back(k);
            have += 1;
        }
        if refused > 0 {
            self.out_stats.dropped += refused;
            let name = self.neigh_name(id);
            self.warn_pkt(now, Level::Warn, || {
                format!("Too much data pending, {refused} LSAs not sent to nbr {name}")
            });
        }
        let o = &mut self.out_stats;
        o.neigh_peak = o.neigh_peak.max(have * REPLY_COST);
        o.reply_peak = o.reply_peak.max(self.owed.len() * REPLY_COST);
        match at.and_then(|i| self.turns.get_mut(i)) {
            Some(t) => t.1.extend(add),
            None if add.is_empty() => {}
            None => self.turns.push_back((id, add)),
        }
    }

    /// 几个邻居轮着来,一家一个报文,放进 `out`。一个也没有了返回假。
    ///
    /// 发的是此刻库里的版本;已经不在库里的跳过,对方还要的话会再来问,那时照规范当坏请求处理。认证的序号、密钥也用此刻的:
    /// 早做好的报文,序号会被中间插进来的泛洪超过,对方当成重放丢掉。
    ///
    /// `paced`:同一个邻居 [`REPLY_GAP`] 里只发 [`REPLY_BURST`] 左右,到了先跳过它;全都到了的,记下何时接着发。
    /// 大报文一口气发几十个,对方来不及取,收包缓冲只装得下两三个,其余全丢,每个重传间隔才多收到三条。
    pub(crate) fn next_reply(&mut self, now: BTime, paced: bool) -> bool {
        let (mut skipped, mut wait) = (0, None);
        self.reply_at = None;
        while skipped < self.turns.len() {
            let Some((id, mut q)) = self.turns.pop_front() else {
                break;
            };
            let here = |n: &&Neigh| n.state >= NState::Exchange;
            let Some(iface) = self.neighs.get(&id).filter(here).map(|n| n.iface) else {
                // 邻接已经从头来过,那时要的不作数
                for k in q {
                    self.owed.remove(&(id, k));
                }
                continue;
            };
            let burst = self.neighs.get(&id).map_or((now, 0), |n| n.reply_burst);
            let next = BTime(burst.0 .0 + REPLY_GAP);
            let mut burst = if next <= now { (now, 0) } else { burst };
            if paced && burst.1 >= REPLY_BURST {
                wait = Some(wait.map_or(next, |w: BTime| w.min(next)));
                self.turns.push_back((id, q));
                skipped += 1;
                continue;
            }
            let max = self.max_packet(iface);
            let (mut l, mut len) = (Vec::new(), 0);
            while let Some(k) = q.pop_front() {
                let Some(x) = self.db.find(&k) else {
                    self.owed.remove(&(id, k));
                    continue;
                };
                let n = HDR + self.db.get(x).body.as_ref().map_or(0, |b| b.len());
                if !l.is_empty() && len + n > max {
                    q.push_front(k);
                    break;
                }
                len += n;
                l.push((k, x));
            }
            let ids: Vec<LsaId> = l.iter().map(|x| x.1).collect();
            let (b, c) = self.lsupd(iface, &ids, now);
            // 一条都装不下的是头一条太大,已经报过,跳过它
            for (n, (k, _)) in l.into_iter().enumerate().rev() {
                if n < c.max(1) {
                    self.owed.remove(&(id, k));
                } else {
                    q.push_front(k);
                }
            }
            if !q.is_empty() {
                self.turns.push_back((id, q));
            }
            let had = self.out.len();
            if c > 0 {
                let name = self.neigh_name(id);
                self.trace_pkt(|| format!("LSUPD packet sent to nbr {name}"));
                self.send_to_neigh(id, &b, now);
            }
            burst.1 += b.len();
            self.done(b);
            if self.out.len() > had {
                if let Some(n) = self.neighs.get_mut(&id) {
                    n.reply_burst = burst;
                }
                return true;
            }
        }
        self.reply_at = wait;
        false
    }

    fn send_lsupd(&mut self, id: NeighId, l: &[LsaId], now: BTime) {
        let Some(iface) = self.neighs.get(&id).map(|n| n.iface) else {
            return;
        };
        let name = self.neigh_name(id);
        let mut s = 0;
        while s < l.len() {
            let (b, c) = self.lsupd(iface, &l[s..], now);
            if c > 0 {
                self.trace_pkt(|| format!("LSUPD packet sent to nbr {name}"));
                self.send_to_neigh(id, &b, now);
            }
            self.done(b);
            s += c.max(1);
        }
    }

    // ---- 收到更新 ----

    fn rx_lsupd(&mut self, id: NeighId, b: &[u8], now: BTime) {
        let r = self.lsupd_in(id, b, now);
        if let Err((d, v)) = r {
            let name = self.neigh_name(id);
            self.warn_pkt(now, Level::Remote, || {
                format!("Bad LSUPD packet from nbr {name} - {d} ({v})")
            });
            // 没有对应的事件,借用 BadLSReq
            self.neigh_sm(id, Ev::Restart, now);
            return;
        }
        self.send_acks(id, true, now);
        self.flood_event(now);
        // 上一批要的都到了,马上要下一批
        let Some(n) = self.neighs.get_mut(&id) else {
            return;
        };
        if !n.lsrq.is_empty() && n.lsrq_next == n.lsrq.first() {
            let r = self.ifaces.get(&n.iface).map_or(5, |i| i.cf.retransmit);
            n.lsrq_at = Some(after(now, r));
            self.send_lsreq(id, now);
        }
    }

    fn lsupd_in(&mut self, id: NeighId, b: &[u8], now: BTime) -> Result<(), Drop> {
        let mut o = self.hdr_len() + 4;
        if b.len() < o {
            return Err(("too short", b.len() as u32));
        }
        self.neigh_sm(id, Ev::Hello, now);
        for _ in 0..be32(b, o - 4) {
            let Some(h) = b.get(o..).and_then(LsaHdr::parse) else {
                return Err(("too short", b.len() as u32));
            };
            let len = h.length as usize;
            let Some(raw) = b.get(o..o + len) else {
                return Err(("too short", b.len() as u32));
            };
            if !len.is_multiple_of(4) || len <= HDR {
                return Err(("invalid LSA length", len as u32));
            }
            o += len;
            self.lsa_in(id, h, raw, now)?;
        }
        Ok(())
    }

    /// RFC 2328 13
    fn lsa_in(&mut self, id: NeighId, h: LsaHdr, raw: &[u8], now: BTime) -> Result<(), Drop> {
        let v2 = self.v2();
        let Some(n) = self.neighs.get(&id) else {
            return Ok(());
        };
        let Some(i) = self.ifaces.get(&n.iface) else {
            return Ok(());
        };
        let (iface, iface_id, area) = (i.id, i.iface_id, i.area);
        let from_dr = n.rid == i.drid;
        let backup = i.state == IState::Backup;
        let (ty, domain) = type_domain(v2, h.type_raw as u32, h.id, iface_id, area);
        let k = Key {
            domain,
            ty,
            rt: h.rt,
            id: h.id,
        };
        let bad = if !verify_checksum(raw) {
            Some("invalid checksum")
        } else {
            self.bad_type(area, ty)
        };
        if let Some(why) = bad {
            self.log_bad_lsa(id, ty, &h, "LSUPD", why, now);
            return Ok(());
        }
        let en = self.db.find(&k);
        // 没有这条,又没有正在交换数据库的邻居:撤销报文不用存
        if h.age == MAXAGE && en.is_none() && self.padj == 0 {
            self.enqueue_ack(id, h, true, now);
            return Ok(());
        }
        let cmp = en.map_or(Cmp::Newer, |l| compare(&h, &self.db.get(l).hdr));
        if cmp == Cmp::Newer {
            if let Some(l) = en {
                let t = self.db.get(l).inst_time;
                if t.is_some_and(|t| now.0 - t.0 < MIN_LS_ARRIVAL) {
                    self.trace(|| "Skipping LSA received in less that MinLSArrival".into());
                    return Ok(());
                }
            }
            let body = &raw[HDR..];
            if !validate(v2, ty, body) {
                self.log_bad_lsa(id, ty, &h, "LSUPD", "invalid body", now);
                return Ok(());
            }
            let mine = h.rt == self.router_id()
                || (v2
                    && ty == T_NET
                    && self
                        .ifaces
                        .values()
                        .any(|i| i.area == area && i.addr.ip == IpAddr::V4(h.id.into())));
            let full = match en {
                None => !self.db.has_room(&self.limits, ty, body.len()),
                // 只把自己那份的序号提上去,收到的正文不存
                Some(l) if mine && !self.gr_recovery && self.only_renews(l, &h) => false,
                Some(l) => {
                    let old = self.db.get(l).body.as_ref().map_or(0, |b| b.len());
                    !(self.db).can_grow(&self.limits, ty, body.len().saturating_sub(old))
                }
            };
            if full {
                // 装不下:确认掉,免得对方一直重传;也不再等它,邻居关系照常建立。
                // 对方每 30 分钟刷新一次,有空位时自然补上
                self.refuse(now, &k);
                self.lsrq_down(id, &k, now);
                self.enqueue_ack(id, h, false, now);
                return Ok(());
            }
            let body: Arc<[u8]> = body.into();
            // 平滑重启的恢复期里收回重启前自己的那份,照平常装
            if mine && !self.gr_recovery {
                self.trace(|| "Received unexpected self-originated LSA".into());
                self.advance_lsa(en, &k, &h, body, now);
                return Ok(());
            }
            if en.is_some() {
                self.lsrt_down(&k, id);
            }
            let l = self.install_lsa(&k, &h, body, now);
            if ty == T_LINK {
                if let Some(i) = self.ifaces.get_mut(&iface) {
                    i.update_net_lsa = true;
                    self.kick();
                }
            }
            if ty == T_GR {
                self.grace_lsa(id, l, now);
            }
            if self.gr_recovery && ty == T_RT && h.rt == self.router_id() {
                if let Some(a) = self.area_mut(area) {
                    a.rt = Some(k);
                }
            }
            let back = self.flood_lsa(l, Some(id), now);
            if !back && (!backup || from_dr) {
                self.enqueue_ack(id, h, false, now);
            }
            return Ok(());
        }
        let Some(l) = en else { return Ok(()) };
        if self
            .neighs
            .get(&id)
            .is_some_and(|n| n.lsrq.get(&k).is_some())
        {
            return Err(("error in LSA database exchange", 0));
        }
        if cmp == Cmp::Same {
            // 对方也发来同一份,算作确认
            if self.lsrt_down(&k, id) {
                if backup && from_dr {
                    self.enqueue_ack(id, h, false, now);
                }
            } else {
                self.enqueue_ack(id, h, true, now);
            }
            return Ok(());
        }
        let e = self.db.get(l);
        // 序号正在回绕,等撤完
        if !(e.maxage() && e.hdr.sn == MAXSEQ) {
            self.send_reply(id, &[l], now);
        }
        Ok(())
    }

    // ---- 确认 ----

    fn enqueue_ack(&mut self, id: NeighId, h: LsaHdr, direct: bool, now: BTime) {
        let Some(n) = self.neighs.get_mut(&id) else {
            return;
        };
        if let (false, true, Some(t)) = (direct, n.ack_delay.is_empty(), n.ackd_at) {
            let rxmt = self.ifaces.get(&n.iface).map_or(5, |i| i.cf.retransmit);
            let every = rxmt as i64 * SEC / 2;
            if t <= now && every > 0 {
                n.ackd_at = Some(BTime(t.0 + ((now.0 - t.0) / every + 1) * every));
            }
        }
        let q = if direct {
            &mut n.ack_direct
        } else {
            &mut n.ack_delay
        };
        q.push_back(h);
        if q.len() >= MAX_ACKS {
            self.send_acks(id, direct, now);
        }
    }

    pub(crate) fn send_acks(&mut self, id: NeighId, direct: bool, now: BTime) {
        loop {
            let Some(n) = self.neighs.get(&id) else {
                return;
            };
            let q = if direct { &n.ack_direct } else { &n.ack_delay };
            if q.is_empty() {
                return;
            }
            let iface = n.iface;
            let max = self.max_packet(iface);
            let mut b = self.packet(iface, P_LSACK);
            let Some(n) = self.neighs.get_mut(&id) else {
                return;
            };
            let q = if direct {
                &mut n.ack_direct
            } else {
                &mut n.ack_delay
            };
            while b.len() + HDR <= max {
                let Some(h) = q.pop_front() else { break };
                b.extend_from_slice(&h.bytes());
            }
            if direct {
                self.send_to_neigh(id, &b, now);
            } else {
                self.send_flood(iface, &b, now);
            }
            self.done(b);
        }
    }

    fn rx_lsack(&mut self, id: NeighId, b: &[u8], now: BTime) {
        let v2 = self.v2();
        self.neigh_sm(id, Ev::Hello, now);
        let Some(n) = self.neighs.get(&id) else {
            return;
        };
        let Some(i) = self.ifaces.get(&n.iface) else {
            return;
        };
        let (iface_id, area) = (i.iface_id, i.area);
        for c in b[self.hdr_len()..].as_chunks::<HDR>().0 {
            let Some(h) = LsaHdr::parse(c) else { return };
            let (ty, domain) = type_domain(v2, h.type_raw as u32, h.id, iface_id, area);
            let k = Key {
                domain,
                ty,
                rt: h.rt,
                id: h.id,
            };
            let Some(have) = self.neighs.get(&id).and_then(|n| n.lsrt.get(&k)).copied() else {
                continue;
            };
            if compare(&h, &have) == Cmp::Same {
                self.lsrt_down(&k, id);
            } else {
                let name = self.neigh_name(id);
                self.trace_pkt(|| format!("Strange LSACK from nbr {name}"));
            }
        }
    }
}

type AuthErr = String;

fn why(d: &str, v: u32) -> AuthErr {
    format!("{d} ({v})")
}

fn auth2(
    i: &OIface,
    ne: Option<&mut Neigh>,
    b: &mut [u8],
    plen: usize,
    wall: i64,
) -> Result<(), AuthErr> {
    let ty = b[15];
    if ty != i.cf.auth as u8 {
        return Err(why("authentication method mismatch", ty as u32));
    }
    let pw = &i.cf.passwords;
    match i.cf.auth {
        AuthType::None => Ok(()),
        AuthType::Simple => {
            let p = auth::find(pw, wall, true).ok_or_else(|| why("no password found", 0))?;
            let mut x = [0; 8];
            p.strncpy(&mut x);
            if !mac_eq(&x, &b[16..24]) {
                return Err(why("wrong password", p.id as u32));
            }
            Ok(())
        }
        AuthType::Cryptographic => {
            let id = b[18] as u32;
            let (p, alg) = auth::find_by_id(pw, wall, id)
                .and_then(|p| Some((p, p.alg?)))
                .ok_or_else(|| why("no suitable password found", id))?;
            let n = b[19] as usize;
            if plen + n > b.len() {
                return Err(why("packet length mismatch", b.len() as u32));
            }
            if n != alg.mac_len() {
                return Err(why("wrong authentication length", n as u32));
            }
            let csn = be32(b, 20);
            if let Some(old) = ne.as_ref().map(|n| n.csn).filter(|o| csn < *o) {
                return Err(format!("lower sequence number (rcv {csn}, old {old})"));
            }
            let mut got = [0; MAX_MAC];
            got[..n].copy_from_slice(&b[plen..plen + n]);
            fill_auth2(p, alg, &mut b[plen..plen + n]);
            let mut m = [0; MAX_MAC];
            alg.compute(p.password.expose(), &b[..plen + n], &mut m);
            if !mac_eq(&m[..n], &got[..n]) {
                return Err(why("wrong authentication code", id));
            }
            if let Some(n) = ne {
                n.csn = csn;
            }
            Ok(())
        }
    }
}

fn auth3(
    i: &OIface,
    ne: Option<&mut Neigh>,
    src: IpAddr,
    b: &mut [u8],
    plen: usize,
    wall: i64,
) -> Result<(), AuthErr> {
    // 没启用时忽略尾部,便于逐台切换
    if i.cf.auth != AuthType::Cryptographic {
        return Ok(());
    }
    let len = b.len();
    let mismatch = || why("packet length mismatch", len as u32);
    let ty = b[1];
    let (lls, at) = match ty {
        P_HELLO | P_DBDES => {
            if plen < 24 {
                return Err(why("too short", plen as u32));
            }
            let o = be32(b, if ty == P_HELLO { 20 } else { 16 });
            (o & OPT_L_V3 != 0, o & OPT_AT != 0)
        }
        _ => (false, ne.as_ref().is_some_and(|n| n.options & OPT_AT != 0)),
    };
    if !at {
        return Err(why("missing authentication trailer", 0));
    }
    let mut o = plen;
    if lls {
        if o + 4 > len {
            return Err(mismatch());
        }
        // 长度以 4 字节为单位
        let l = be16(b, o + 2) as usize * 4;
        if l < 4 {
            return Err(why("LLS data too short", l as u32));
        }
        o += l;
    }
    if o + 16 > len {
        return Err(mismatch());
    }
    if be16(b, o) != 1 {
        return Err(why("authentication method mismatch", be16(b, o) as u32));
    }
    let alen = be16(b, o + 2) as usize;
    if o + alen > len {
        return Err(mismatch());
    }
    let id = be16(b, o + 6) as u32;
    let (p, alg) = auth::find_by_id(&i.cf.passwords, wall, id)
        .and_then(|p| Some((p, p.alg?)))
        .ok_or_else(|| why("no suitable password found", id))?;
    let n = alg.mac_len();
    if alen != 16 + n {
        return Err(why("wrong authentication length", alen as u32));
    }
    let csn = (be32(b, o + 8) as u64) << 32 | be32(b, o + 12) as u64;
    let slot = (ty - 1) as usize;
    if let Some(old) = ne.as_ref().map(|n| n.csn64[slot]).filter(|x| csn <= *x) {
        return Err(format!(
            "lower sequence number (rcv {}, old {})",
            csn as u32, old as u32
        ));
    }
    let mut got = [0; MAX_MAC];
    got[..n].copy_from_slice(&b[o + 16..o + alen]);
    let m = mac3(p, alg, src, &mut b[..o + alen], o + 16);
    if !mac_eq(&m[..n], &got[..n]) {
        return Err(why("wrong authentication code", id));
    }
    if let Some(n) = ne {
        n.csn64[slot] = csn;
    }
    Ok(())
}
