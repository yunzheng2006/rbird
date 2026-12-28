//! LSA 的生成、刷新、撤销,以及各类 LSA 正文。对照 `proto/ospf/topology.c`。

use crate::api::*;
use crate::config::*;
use crate::iface::{IState, OIface};
use crate::lsa::*;
use crate::lsdb::*;
use crate::neigh::NState;
use crate::proto::*;
use crate::spf::Orig;
use rbird_bfd::ifs::*;
use rbird_bfd::util::Level;
use rbird_core::time::BTime;
use rbird_core::{IfaceAddr, Net, RouterId};
use std::net::IpAddr;
use std::sync::Arc;

/// 要生成的 LSA。
pub(crate) struct NewLsa {
    pub ty: u16,
    pub mode: Mode,
    pub domain: u32,
    pub id: u32,
    pub opts: u32,
    pub nf: Option<Net>,
}

struct W(Vec<u8>);

impl W {
    fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    fn u16(&mut self, v: u16) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }
}

fn describe(e: &Entry) -> String {
    format!(
        "Type: {:04x}, Id: {}, Rt: {}",
        e.key.ty,
        RouterId(e.key.id),
        RouterId(e.key.rt)
    )
}

impl Ospf {
    pub(crate) fn trace_lsa(&mut self, what: &str, i: LsaId) {
        if self.cf.debug.events {
            let e = self.db.get(i);
            let m = format!("{what}: {}, Seq: {:08x}", describe(e), e.hdr.sn);
            self.trace(|| m);
        }
    }

    // ---- 生命周期 ----

    /// 收到的 LSA 装进库里。调用方已确认有空间。
    pub(crate) fn install_lsa(
        &mut self,
        k: &Key,
        h: &LsaHdr,
        body: Arc<[u8]>,
        now: BTime,
    ) -> LsaId {
        let i = self.db.get_or_insert(k);
        let e = self.db.get(i);
        let both_max = e.maxage() && h.age == MAXAGE;
        let change = !both_max
            && (e.body.as_ref() != Some(&body)
                || e.hdr.type_raw != h.type_raw
                || e.maxage()
                || h.age == MAXAGE);
        self.db.set_body(i, Some(body));
        let dirty = self.gr_recovery && h.rt == self.router_id();
        let e = self.db.get_mut(i);
        e.hdr = *h;
        e.init_age = h.age;
        e.inst_time = Some(now);
        e.gr_dirty = dirty;
        self.trace_lsa("Installing LSA", i);
        if change {
            self.lsadb_changed(k, now);
            self.schedule_rtcalc();
        }
        i
    }

    /// 收到自己名下的 `h` 时,只要把手里这份的序号提上去,不用存收到的。
    pub(crate) fn only_renews(&self, i: LsaId, h: &LsaHdr) -> bool {
        !self.db.get(i).maxage() && h.sn != MAXSEQ
    }

    /// 收到自己名下、但不是现在这份的 LSA(RFC 2328 13.4)。
    pub(crate) fn advance_lsa(
        &mut self,
        en: Option<LsaId>,
        k: &Key,
        h: &LsaHdr,
        body: Arc<[u8]>,
        now: BTime,
    ) {
        let i = match en.filter(|i| !self.db.get(*i).maxage()) {
            Some(i) if self.only_renews(i, h) => {
                // 把自己的序号提到比它高,再发出去
                self.renew(i, h.sn, now);
                self.trace_lsa("Advancing LSA", i);
                i
            }
            Some(i) => {
                // 对方的序号已到顶:先装上并撤掉它,自己的等撤完再发
                let v2 = self.v2();
                let e = self.db.get_mut(i);
                if e.next.is_none() {
                    e.next = e.body.clone().map(|body| NextLsa {
                        body,
                        opts: if v2 { e.hdr.options() } else { 0 },
                    });
                }
                e.hdr = *h;
                e.hdr.age = MAXAGE;
                e.init_age = h.age;
                e.inst_time = Some(now);
                self.db.set_body(i, Some(body));
                self.trace_lsa("Resetting LSA", i);
                i
            }
            None => {
                let mut h = *h;
                h.age = MAXAGE;
                self.install_lsa(k, &h, body, now)
            }
        };
        self.flood_lsa(i, None, now);
    }

    /// 换成序号 `after + 1` 的新版本,正文不变。
    fn renew(&mut self, i: LsaId, after: i32, now: BTime) {
        let e = self.db.get_mut(i);
        e.hdr.sn = after.wrapping_add(1);
        e.hdr.age = 0;
        e.init_age = 0;
        e.inst_time = Some(now);
        if let Some(b) = &e.body {
            e.hdr.checksum = checksum(&e.hdr, b);
        }
    }

    /// 返回 `false`:现在不能发,要推迟。
    fn do_originate(&mut self, i: LsaId, n: &NextLsa, now: BTime) -> bool {
        let padj = self.padj;
        let v2 = self.v2();
        let e = self.db.get_mut(i);
        let recent = e.inst_time.is_some_and(|t| now.0 - t.0 < MIN_LS_INTERVAL);
        if e.init_age == 0 && recent {
            return false;
        }
        if e.hdr.sn == MAXSEQ {
            // 序号到顶:先撤掉旧的,等大家都确认了再从头编号
            if !e.maxage() {
                e.hdr.age = MAXAGE;
                self.trace_lsa("Resetting LSA", i);
                self.flood_lsa(i, None, now);
                return false;
            }
            if padj != 0 || e.ret_count != 0 {
                return false;
            }
            e.hdr.sn = ZEROSEQ;
        }
        if v2 {
            if is_opaque(e.key.ty) {
                e.hdr.type_raw = 9 + (lsa_scope(e.key.ty) >> 13);
            }
            e.hdr.set_options(n.opts);
        }
        e.hdr.length = (HDR + n.body.len()) as u16;
        e.gr_dirty = false;
        self.db.set_body(i, Some(n.body.clone()));
        let sn = self.db.get(i).hdr.sn;
        self.renew(i, sn, now);
        self.trace_lsa("Originating LSA", i);
        self.flood_lsa(i, None, now);
        if self.db.get(i).mode == Mode::Basic {
            let k = self.db.get(i).key;
            self.lsadb_changed(&k, now);
            self.schedule_rtcalc();
        }
        true
    }

    /// 生成 LSA:与现有的相同就不动,太频繁就推迟到以后的调度。
    /// 返回 `None`:编号被别的网段占着,或正文太长。
    pub(crate) fn originate(&mut self, l: NewLsa, body: Vec<u8>, now: BTime) -> Option<LsaId> {
        if body.len() > 65535 - HDR - 64 {
            self.log(
                Level::Error,
                format!("LSA too large to originate (Type: {:04x})", l.ty),
            );
            return None;
        }
        // RFC 3623 2 (1):恢复期里不生成拓扑 LSA
        if self.gr_recovery && is_topology(l.ty) {
            return None;
        }
        let k = Key {
            domain: l.domain,
            ty: l.ty,
            rt: self.router_id(),
            id: l.id,
        };
        let v2 = self.v2();
        let i = self.db.get_or_insert(&k);
        let e = self.db.get_mut(i);
        if e.nf.is_none() || e.body.is_none() {
            e.nf = l.nf;
        }
        if e.nf != l.nf {
            if let Some(n) = l.nf {
                self.log(Level::Error, format!("LSA ID collision for {n}"));
            }
            return None;
        }
        e.mode = l.mode;
        let opts = l.opts as u16;
        if let Some(n) = &e.next {
            if n.body[..] == body[..] && (!v2 || n.opts == opts) {
                return Some(i);
            }
            e.next = None;
        }
        if !e.maxage()
            && !e.gr_dirty
            && e.body.as_ref().is_some_and(|b| b[..] == body[..])
            && (!v2 || e.hdr.options() == opts & 0xff)
        {
            return Some(i);
        }
        let n = NextLsa {
            body: body.into(),
            opts,
        };
        if !self.do_originate(i, &n, now) {
            self.trace_lsa("Postponing LSA", i);
            self.db.get_mut(i).next = Some(n);
        }
        Some(i)
    }

    pub(crate) fn originate_next(&mut self, i: LsaId, now: BTime) {
        let Some(n) = self.db.get(i).next.clone() else {
            return;
        };
        if self.do_originate(i, &n, now) {
            self.db.get_mut(i).next = None;
        }
    }

    pub(crate) fn refresh_lsa(&mut self, i: LsaId, now: BTime) {
        self.trace_lsa("Refreshing LSA", i);
        let v2 = self.v2();
        let e = self.db.get_mut(i);
        let sn = e.hdr.sn;
        if sn == MAXSEQ {
            e.next = e.body.clone().map(|body| NextLsa {
                body,
                opts: if v2 { e.hdr.options() } else { 0 },
            });
            e.hdr.age = MAXAGE;
        } else {
            self.renew(i, sn, now);
        }
        self.flood_lsa(i, None, now);
    }

    pub(crate) fn flush_lsa(&mut self, i: LsaId, now: BTime) {
        let e = self.db.get_mut(i);
        e.nf = None;
        e.next = None;
        e.gr_dirty = false;
        if e.maxage() {
            return;
        }
        let (k, mode) = (e.key, e.mode);
        // 建了条目却从没生成过的(序号仍是初值),没有东西可撤
        if e.body.is_none() {
            e.hdr.age = MAXAGE;
            e.mode = Mode::Basic;
            return;
        }
        self.trace_lsa("Flushing LSA", i);
        self.db.get_mut(i).hdr.age = MAXAGE;
        self.flood_lsa(i, None, now);
        self.db.get_mut(i).mode = Mode::Basic;
        if mode == Mode::Basic {
            self.lsadb_changed(&k, now);
            self.schedule_rtcalc();
        }
    }

    pub(crate) fn flush_key(&mut self, k: &Key, now: BTime) {
        if let Some(i) = self.db.find_any(k) {
            self.flush_lsa(i, now);
        }
    }

    pub(crate) fn clear_lsa(&mut self, i: LsaId) {
        self.trace_lsa("Removing LSA", i);
        let e = self.db.get_mut(i);
        if e.hdr.sn == MAXSEQ {
            e.hdr.sn = ZEROSEQ;
        }
        self.db.set_body(i, None);
    }

    // ---- 调度:本机拓扑 ----

    /// `ospf_update_topology()`
    pub(crate) fn update_topology(&mut self, now: BTime) {
        if self.gr_recovery {
            return;
        }
        let ids: Vec<u32> = self
            .areas
            .iter()
            .filter(|a| a.update_rt_lsa)
            .map(|a| a.id)
            .collect();
        for id in ids {
            // 间隔不够就整个推后:生成正文会改接口在 LSA 里的位置,
            // 位置必须始终与库里的那份对应
            let recent = self
                .area(id)
                .and_then(|a| a.rt)
                .and_then(|k| self.db.find_any(&k))
                .map(|i| self.db.get(i))
                .is_some_and(|e| {
                    !e.maxage() && e.inst_time.is_some_and(|t| now.0 - t.0 < MIN_LS_INTERVAL)
                });
            if recent {
                continue;
            }
            self.originate_rt(id, now);
            if let Some(a) = self.area_mut(id) {
                a.update_rt_lsa = false;
            }
        }
        if !self.v2() && self.cf.af == Af::Ip4 {
            self.update_loopback_addr();
        }
        let ids: Vec<IfaceId> = self
            .ifaces
            .values()
            .filter(|i| i.update_link_lsa || i.update_net_lsa)
            .map(|i| i.id)
            .collect();
        for id in ids {
            let Some(i) = self.ifaces.get_mut(&id) else {
                continue;
            };
            if std::mem::take(&mut i.update_link_lsa) {
                i.loopback_addr_used = false;
                let suppress =
                    i.cf.link_lsa_suppression && matches!(i.kind, IfaceKind::Ptp | IfaceKind::Ptmp);
                if i.state > IState::Loop && !suppress {
                    self.originate_link(id, now);
                } else if let Some(k) = i.link_lsa.take() {
                    self.flush_key(&k, now);
                }
            }
            let Some(i) = self.ifaces.get_mut(&id) else {
                continue;
            };
            if std::mem::take(&mut i.update_net_lsa) {
                if i.state == IState::Dr && i.fadj > 0 {
                    self.originate_net(id, now);
                } else {
                    let l = [i.net_lsa.take(), i.pxn_lsa.take()];
                    for k in l.into_iter().flatten() {
                        self.flush_key(&k, now);
                    }
                }
            }
        }
    }

    fn update_loopback_addr(&mut self) {
        let old = self.loopback_addr;
        let mut best: Option<(u8, IpAddr)> = None;
        for i in self.ifaces.values() {
            for a in self.ifs.get(i.ifindex).map_or(&[][..], |x| &x.addrs) {
                if !self.usable_addr(a) {
                    continue;
                }
                let p = Self::addr_pref(a, i.stub);
                if best.is_none_or(|b| p > b.0 || (p == b.0 && Some(a.ip) == old)) {
                    best = Some((p, a.ip));
                }
            }
        }
        let new = best.map(|b| b.1);
        if new != old {
            self.loopback_addr = new;
            for i in self.ifaces.values_mut().filter(|i| i.loopback_addr_used) {
                i.update_link_lsa = true;
            }
        }
    }

    // ---- Router-LSA 与它的 Prefix-LSA ----

    fn full_neighs(&self, i: &OIface) -> Vec<(u32, u32)> {
        i.neighs
            .iter()
            .filter_map(|n| self.neighs.get(n))
            .filter(|n| n.state == NState::Full)
            .map(|n| (n.rid, n.iface_id))
            .collect()
    }

    fn originate_rt(&mut self, id: u32, now: BTime) {
        self.trace(|| format!("Updating router state for area {}", RouterId(id)));
        let v2 = self.v2();
        let Some(a) = self.area(id) else { return };
        let (options, stub) = (a.options, a.cf.kind == AreaKind::Stub);
        let stubnets = a.cf.stubnets.clone();
        let nssa_tr = a.cf.kind == AreaKind::Nssa && a.cf.translator;
        let abr = self.areas.len() > 1;
        let mut flags = if abr { RT_B } else { 0 };
        if abr && nssa_tr {
            flags |= RT_NT;
        }
        if self.cf.asbr && !stub {
            flags |= RT_E;
        }
        let mut w = W(Vec::new());
        w.u32(0);
        let mut n = 0u32;
        let ids: Vec<IfaceId> = self
            .ifaces
            .values()
            .filter(|i| i.area == id && i.state != IState::Down)
            .map(|i| i.id)
            .collect();
        for iid in &ids {
            let i = &self.ifaces[iid];
            let begin = n;
            let active = self.net_active(i);
            let full = self.full_neighs(i);
            if v2 {
                // 只作末端时把传输开销写到最大(RFC 6987)
                let cost = if self.cf.stub_router {
                    0xffff
                } else {
                    i.cost as u16
                };
                let mut link = |id: u32, data: u32, kind: u8, metric: u16| {
                    w.u32(id).u32(data).u8(kind).u8(0).u16(metric);
                    n += 1;
                };
                let ip = match i.addr.ip {
                    IpAddr::V4(a) => u32::from(a),
                    _ => 0,
                };
                if i.is_dr_kind() {
                    if let (true, IpAddr::V4(dr)) = (active, i.drip) {
                        link(dr.into(), ip, L_NET, cost);
                    }
                } else {
                    for (rid, _) in full {
                        link(rid, i.link_data(), L_PTP, cost);
                    }
                }
                let px = i.addr.prefix();
                let skip = active
                    || (i.addr.is_peer() && !i.cf.stub)
                    || stubnets.iter().any(|s| s.covers(&px));
                if !skip {
                    if i.addr.is_host() || i.state == IState::Loop || i.kind == IfaceKind::Ptmp {
                        link(ip, u32::MAX, L_STUB, 0);
                    } else if let Net::Ip4(p) = px {
                        link(p.bits(), mask4(p.plen()), L_STUB, i.cost as u16);
                    }
                }
            } else {
                let mut link = |kind: u8, nif: u32, rid: u32| {
                    w.u8(kind).u8(0).u16(i.cost as u16);
                    w.u32(i.iface_id).u32(nif).u32(rid);
                    n += 1;
                };
                if i.is_dr_kind() {
                    if active {
                        link(L_NET, i.dr_iface_id, i.drid);
                    }
                } else {
                    for (rid, nif) in full {
                        link(L_PTP, nif, rid);
                    }
                }
            }
            if let Some(i) = self.ifaces.get_mut(iid) {
                i.rt_pos = (begin, n);
            }
        }
        if v2 {
            for s in stubnets.iter().filter(|s| !s.hidden) {
                if let Net::Ip4(p) = s.prefix {
                    w.u32(p.bits()).u32(mask4(p.plen())).u8(L_STUB).u8(0);
                    w.u16(s.cost as u16);
                    n += 1;
                }
            }
        }
        let head = flags
            | if v2 {
                n & 0xffff
            } else {
                options & OPTIONS_MASK
            };
        w.0[..4].copy_from_slice(&head.to_be_bytes());
        let l = NewLsa {
            ty: T_RT,
            mode: Mode::Basic,
            domain: id,
            id: if v2 { self.router_id() } else { 0 },
            opts: options,
            nf: None,
        };
        let r = self.originate(l, w.0, now).map(|i| self.db.get(i).key);
        if let Some(a) = self.area_mut(id) {
            a.rt = r;
        }
        if !v2 {
            self.originate_prefix_rt(id, &ids, &stubnets, now);
        }
    }

    fn addrs(&self, i: &OIface) -> Vec<IfaceAddr> {
        let l = self.ifs.get(i.ifindex).map_or(&[][..], |x| &x.addrs);
        l.iter().filter(|a| self.usable_addr(a)).cloned().collect()
    }

    fn put_prefix(&self, w: &mut Vec<u8>, n: &Net, cost: u32) {
        // 主机前缀带 LA 位
        let la = if n.plen() < self.cf.max_plen() {
            0
        } else {
            PX_LA
        };
        put_prefix(w, n, la, cost as u16);
    }

    fn originate_prefix_rt(&mut self, id: u32, ids: &[IfaceId], sn: &[Stubnet], now: BTime) {
        let mut w = W(Vec::new());
        w.u16(0).u16(T_RT).u32(0).u32(self.router_id());
        let mut n = 0u32;
        for iid in ids {
            let i = &self.ifaces[iid];
            let begin = n;
            let net = self.net_active(i);
            for a in self.addrs(i) {
                let px = a.prefix();
                if a.is_peer()
                    || (px.plen() < self.cf.max_plen() && net)
                    || sn.iter().any(|s| s.covers(&px))
                {
                    continue;
                }
                if a.is_host() || i.state == IState::Loop || i.kind == IfaceKind::Ptmp {
                    self.put_prefix(&mut w.0, &Net::host(a.ip), 0);
                } else {
                    self.put_prefix(&mut w.0, &px, i.cost);
                }
                n += 1;
            }
            if let Some(i) = self.ifaces.get_mut(iid) {
                i.px_pos = (begin, n);
            }
        }
        for s in sn.iter().filter(|s| !s.hidden) {
            self.put_prefix(&mut w.0, &s.prefix, s.cost);
            n += 1;
        }
        w.0[..2].copy_from_slice(&(n as u16).to_be_bytes());
        let l = NewLsa {
            ty: T_PREFIX,
            mode: Mode::Basic,
            domain: id,
            id: 0,
            opts: 0,
            nf: None,
        };
        self.originate(l, w.0, now);
    }

    // ---- Network-LSA 与它的 Prefix-LSA ----

    fn link_lsa_of(&self, iface_id: u32, rid: u32, nif: u32) -> Option<Arc<[u8]>> {
        let k = Key {
            domain: iface_id,
            ty: T_LINK,
            rt: rid,
            id: nif,
        };
        self.db.get(self.db.find(&k)?).body.clone()
    }

    fn originate_net(&mut self, id: IfaceId, now: BTime) {
        let Some(i) = self.ifaces.get(&id) else {
            return;
        };
        let v2 = self.v2();
        let (area, iface_id) = (i.area, i.iface_id);
        let full = self.full_neighs(i);
        let head = if v2 {
            mask4(i.addr.prefix().plen())
        } else {
            // 合并各邻居 Link-LSA 里的选项
            full.iter()
                .filter_map(|(r, n)| self.link_lsa_of(iface_id, *r, *n))
                .fold(0, |o, b| o | be32(&b, 0))
                & OPTIONS_MASK
        };
        let mut w = W(Vec::new());
        w.u32(head).u32(self.router_id());
        for (r, _) in &full {
            w.u32(*r);
        }
        let lsid = match i.addr.ip {
            IpAddr::V4(a) if v2 => a.into(),
            _ => iface_id,
        };
        let name = i.name.clone();
        let own_link = i.link_lsa;
        let opts = self.area(area).map_or(0, |a| a.options);
        self.trace(|| format!("Updating network state for {name} (Id: {})", RouterId(lsid)));
        let l = NewLsa {
            ty: T_NET,
            mode: Mode::Basic,
            domain: area,
            id: lsid,
            opts,
            nf: None,
        };
        let k = self.originate(l, w.0, now).map(|i| self.db.get(i).key);
        if let Some(i) = self.ifaces.get_mut(&id) {
            i.net_lsa = k;
        }
        if v2 {
            return;
        }
        // 网段由 DR 统一宣告:合并各方 Link-LSA 里的前缀
        let mut bodies: Vec<Arc<[u8]>> = Vec::new();
        if let Some(l) = own_link.and_then(|k| self.db.find_any(&k)) {
            let e = self.db.get(l);
            let next = e.next.as_ref().map(|n| n.body.clone());
            bodies.extend(next.or(e.body.clone()));
        }
        for (r, n) in &full {
            bodies.extend(self.link_lsa_of(iface_id, *r, *n));
        }
        let mut px: Vec<Vec<u8>> = Vec::new();
        for b in &bodies {
            for p in link_prefixes(b) {
                let ll = self.cf.af == Af::Ip6 && p[0] >= 10 && be32(p, 4) >> 22 == 0xfe80 >> 6;
                if p[1] & (PX_NU | PX_LA) != 0 || ll {
                    continue;
                }
                match px.iter_mut().find(|x| x[0] == p[0] && x[4..] == p[4..]) {
                    Some(x) => x[1] |= p[1],
                    None => {
                        let mut x = p.to_vec();
                        x[2] = 0;
                        x[3] = 0;
                        px.push(x);
                    }
                }
            }
        }
        let mut w = W(Vec::new());
        w.u16(px.len() as u16).u16(T_NET).u32(iface_id);
        w.u32(self.router_id());
        w.0.extend(px.iter().flatten());
        let l = NewLsa {
            ty: T_PREFIX,
            mode: Mode::Basic,
            domain: area,
            id: iface_id,
            opts: 0,
            nf: None,
        };
        let k = self.originate(l, w.0, now).map(|i| self.db.get(i).key);
        if let Some(i) = self.ifaces.get_mut(&id) {
            i.pxn_lsa = k;
        }
    }

    // ---- Link-LSA ----

    fn originate_link(&mut self, id: IfaceId, now: BTime) {
        if self.v2() {
            return;
        }
        let Some(i) = self.ifaces.get(&id) else {
            return;
        };
        let (name, iface_id) = (i.name.clone(), i.iface_id);
        let addrs = self.addrs(i);
        let ip4 = self.cf.af == Af::Ip4;
        let mut used = false;
        let nh = if ip4 {
            addrs.first().map(|a| a.ip).or_else(|| {
                used = true;
                self.loopback_addr
            })
        } else {
            Some(i.addr.ip)
        };
        let opts = self.area(i.area).map_or(0, |a| a.options);
        let mut w = W(Vec::new());
        w.u32(opts & OPTIONS_MASK | (i.priority as u32) << 24);
        put_addr(&mut w.0, nh.unwrap_or(IpAddr::from([0u8; 16])));
        w.u32(addrs.len() as u32);
        for a in &addrs {
            self.put_prefix(&mut w.0, &a.prefix(), 0);
        }
        self.trace(|| {
            format!(
                "Updating link state for {name} (Id: {})",
                RouterId(iface_id)
            )
        });
        if nh.is_none() {
            self.log(
                Level::Error,
                format!("Cannot find next hop address for {name}"),
            );
        }
        let l = NewLsa {
            ty: T_LINK,
            mode: Mode::Basic,
            domain: iface_id,
            id: iface_id,
            opts: 0,
            nf: None,
        };
        let k = self.originate(l, w.0, now).map(|i| self.db.get(i).key);
        if let Some(i) = self.ifaces.get_mut(&id) {
            i.link_lsa = k;
            i.loopback_addr_used = used;
            // RFC 5340 4.4.3 事件 6、7
            i.update_net_lsa = true;
        }
    }

    // ---- 汇总与外部 ----

    pub(crate) fn ext_key(&mut self, area: Option<u32>, net: &Net) -> Key {
        Key {
            domain: area.unwrap_or(0),
            ty: if area.is_some() { T_NSSA } else { T_EXT },
            rt: self.router_id(),
            id: self.lsa_id(net),
        }
    }

    /// 返回 `false`:没有生成(到上限,或编号冲突)。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn originate_ext(
        &mut self,
        area: Option<u32>,
        net: Net,
        mode: Mode,
        metric: u32,
        ebit: bool,
        fwd: Option<IpAddr>,
        tag: u32,
        pbit: bool,
        dn: bool,
        now: BTime,
    ) -> bool {
        let k = self.ext_key(area, &net);
        if self.db.find_any(&k).is_none() && !self.db.has_room(&self.limits, k.ty, 64) {
            self.refuse(now, &k);
            return false;
        }
        let mut w = W(Vec::new());
        let metric = metric & METRIC_MASK;
        if self.v2() {
            w.u32(mask4(net.plen()));
            w.u32(metric | if ebit { EXT2_EBIT } else { 0 });
            w.u32(match fwd {
                Some(IpAddr::V4(a)) => a.into(),
                _ => 0,
            });
            w.u32(tag);
        } else {
            let mut m = metric | if ebit { EXT3_EBIT } else { 0 };
            m |= if fwd.is_some() { EXT3_FBIT } else { 0 };
            m |= if tag != 0 { EXT3_TBIT } else { 0 };
            w.u32(m);
            let p = if area.is_some() && pbit { PX_P } else { 0 };
            put_prefix(&mut w.0, &net, p | if dn { PX_DN } else { 0 }, 0);
            if let Some(a) = fwd {
                put_addr(&mut w.0, a);
            }
            if tag != 0 {
                w.u32(tag);
            }
        }
        let opts = match area {
            None => OPT_E,
            Some(_) if pbit => OPT_P,
            _ => 0,
        };
        let l = NewLsa {
            ty: k.ty,
            mode,
            domain: k.domain,
            id: k.id,
            opts: opts | if dn { OPT_DN } else { 0 },
            nf: Some(net),
        };
        self.originate(l, w.0, now).is_some()
    }

    /// 路由计算要求生成的 LSA。
    pub(crate) fn originate_calc(&mut self, o: Orig, now: BTime) {
        let v2 = self.v2();
        let opts = |p: &Self, a: u32| p.area(a).map_or(0, |a| a.options);
        let mut w = W(Vec::new());
        let l = match o {
            Orig::Ext {
                area,
                net,
                metric,
                ebit,
                fwaddr,
                tag,
            } => {
                let m = Mode::RtCalc;
                self.originate_ext(area, net, m, metric, ebit, fwaddr, tag, false, false, now);
                return;
            }
            Orig::SumNet { area, net, metric } => {
                if v2 {
                    w.u32(mask4(net.plen())).u32(metric);
                } else {
                    w.u32(metric);
                    put_prefix(&mut w.0, &net, 0, 0);
                }
                NewLsa {
                    ty: T_SUM_NET,
                    mode: Mode::RtCalc,
                    domain: area,
                    id: self.lsa_id(&net),
                    opts: opts(self, area),
                    nf: Some(net),
                }
            }
            Orig::SumRt {
                area,
                rid,
                metric,
                options,
            } => {
                if v2 {
                    w.u32(0).u32(metric);
                } else {
                    w.u32(options & OPTIONS_MASK).u32(metric).u32(rid);
                }
                NewLsa {
                    ty: T_SUM_RT,
                    mode: Mode::RtCalc,
                    domain: area,
                    id: rid,
                    opts: opts(self, area),
                    nf: None,
                }
            }
        };
        let k = Key {
            domain: l.domain,
            ty: l.ty,
            rt: self.router_id(),
            id: l.id,
        };
        if self.db.find_any(&k).is_none() && !self.db.has_room(&self.limits, k.ty, 64) {
            self.refuse(now, &k);
            return;
        }
        self.originate(l, w.0, now);
    }

    /// 库满了,记一次。
    pub(crate) fn refuse(&mut self, now: BTime, k: &Key) {
        self.stats.lsa_refused += 1;
        let (n, b) = (self.db.len(), self.db.bytes);
        let k = *k;
        let p = &self.cf.name;
        let m = self.log_lsa.limit(now, || {
            format!(
                "{p}: LSA database full ({n} LSAs, {b} bytes), refusing Type: {:04x}, Id: {}, Rt: {}",
                k.ty,
                RouterId(k.id),
                RouterId(k.rt)
            )
        });
        self.log_raw(Level::Error, m);
    }
}
