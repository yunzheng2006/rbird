//! `protocol l3vpn`(RFC 4364):在 VRF 的 IP 表和全局的 VPN 表之间搬路由。全部实例共用一个线程,
//! 头一个协议起来时才建。
//!
//! 和 pipe 不同,两边的前缀不一样(差一个 RD),归不同的分片管,所以不能在分片里直接过,要经导出、导入两头。
//! 送进 VPN 表的带上 RD、送出目标和本机标签;收进 IP 表的去掉 RD。标签由 `mpls` 通道分,见 [`crate::mpls`]。

use crate::msg::Msg;
use rbird_conf::TargetRange;
use rbird_core::*;
use rbird_rib::{Channel, ExportPolicy, Exporter, Importer, PreExport};
use rbird_sys::iface::Snapshot;
use rbird_sys::thread::{spawn as spawn_thread, Class, SchedPolicy};
use rbird_sys::{log, Event, Lane, Mailbox, Reactor, ReactorSize};
use std::collections::HashMap;
use std::io;
use std::sync::Arc;

/// 同时最多多少条通道,每条占一个唤醒标志。
const SLOTS: usize = 1024;
/// 一次从导出队列取多少条;取完一批先看有没有别的事。
const BATCH: usize = 256;

/// 搬的时候要改什么。
#[derive(Clone, PartialEq, Debug)]
pub struct Rules {
    pub rd: Rd,
    /// 送进 VPN 表时打上的路由目标。
    pub export: Vec<u64>,
    /// `mpls` 通道的 `label policy`。
    pub policy: u32,
    pub vrf: Option<IfIndex>,
    /// 往 IPv4、IPv6、VPNv4、VPNv6 表里放时的优先级。
    pub preference: [u16; 4],
}

pub struct Start {
    pub proto: ProtoId,
    /// 次序同 [`Rules::preference`]。
    pub channels: [Option<Channel>; 4],
    pub rules: Rules,
}

pub enum VpnMsg {
    Start(Box<Start>),
    /// 停止导出、清空导入,之后报 `State(Down)`。
    Stop(ProtoId),
    /// 换规则。通道的参数由主线程换。
    Rules(ProtoId, Rules),
    /// 哪几条通道的导出要重来一遍,次序同上。
    Refeed(ProtoId, [bool; 4]),
    /// 又有标签可分了。
    Labels(ProtoId),
    Ifaces(Snapshot),
}

/// 扩展团体是不是路由目标(`ec_type_is_rt`)。
fn is_target(ec: u64) -> bool {
    matches!(ec >> 48, 0x0002 | 0x0102 | 0x0202)
}

/// 出方向规则(`l3vpn_preexport`):自己送来的不送回去;从 VPN 表收的至少要带一个收进目标。
pub struct VpnPolicy {
    pub proto: ProtoId,
    /// 只有 VPN 通道才有。
    pub import: Option<Vec<TargetRange>>,
}
impl ExportPolicy for VpnPolicy {
    fn never(&self, src: ProtoId, _: Option<&PeerRef>) -> bool {
        src == self.proto
    }
    fn preexport(&self, r: &Route) -> PreExport {
        let ok = r.src.proto != self.proto
            && self.import.as_ref().is_none_or(|t| {
                let l = match r.attrs.ext.get(AttrCode::BGP_EXT_COMMUNITY) {
                    Some(AttrRef::Eclist(l)) => l,
                    _ => return false,
                };
                l.iter()
                    .any(|e| t.iter().any(|t| (t.from..=t.to).contains(&e)))
            });
        match ok {
            true => PreExport::Process,
            false => PreExport::Reject,
        }
    }
}

/// 选路(`l3vpn_rte_better`):只比开销。
pub struct VpnOps;
/// 显示和比较用的开销。
pub fn metric(a: &RouteAttrs, igp: u32) -> u32 {
    let m = a.get_u32(AttrCode::IGP_METRIC).unwrap_or(igp);
    m.min(IGP_METRIC_UNKNOWN)
}
impl RouteOps for VpnOps {
    fn better(&self, new: &RouteView<'_>, old: &RouteView<'_>) -> bool {
        metric(new.attrs, new.igp_metric) < metric(old.attrs, old.igp_metric)
    }
}

/// 换了一边的前缀;类型不对的(不会有)返回 `None`。
fn cross(n: &Net, rd: Rd) -> Option<Net> {
    Some(match *n {
        Net::Ip4(p) => Net::Vpn4(rd, p),
        Net::Ip6(p) => Net::Vpn6(rd, p),
        Net::Vpn4(_, p) => Net::Ip4(p),
        Net::Vpn6(_, p) => Net::Ip6(p),
        _ => return None,
    })
}

/// 带标签的报文能不能直接往这里送:特殊去向不行,多路访问的链路上没有网关也不行(MPLS 没有邻居发现)。
fn labelable(d: &Dest, multi: &impl Fn(IfIndex) -> bool) -> bool {
    match d {
        Dest::Unicast(n) => n.iter().all(|h| h.gw.is_some() || !multi(h.iface)),
        _ => false,
    }
}

/// 过到另一张表里的属性(`l3vpn_rt_notify`)。
fn carry(
    a0: &RouteAttrs,
    export: bool,
    pref: u16,
    r: &Rules,
    multi: &impl Fn(IfIndex) -> bool,
) -> RouteAttrs {
    let mut a = RouteAttrs::new(RtsSource::L3vpn, a0.dest.clone(), pref);
    a.ext = a0.ext.clone();
    // 出了这个 VRF,原来的标签、策略、下一跳都不算数
    a.ext.unset(AttrCode::MPLS_POLICY);
    a.ext.unset(AttrCode::BGP_NEXT_HOP);
    if !export {
        a.igp_metric = a0.igp_metric;
        return a;
    }
    a.put(AttrCode::MPLS_POLICY, AttrFlags(0), AttrRef::U32(r.policy));
    let old = match a0.ext.get(AttrCode::BGP_EXT_COMMUNITY) {
        Some(AttrRef::Eclist(l)) => l.iter().filter(|e| !is_target(*e)).collect(),
        _ => Vec::new(),
    };
    let all: Vec<u64> = old.into_iter().chain(r.export.iter().copied()).collect();
    let flags = AttrFlags(0xc0);
    a.ext.put(
        AttrCode::BGP_EXT_COMMUNITY,
        flags,
        AttrRef::Eclist(EcSlice::Plain(&all)),
    );
    if let (false, Some(i)) = (labelable(&a.dest, multi), r.vrf.filter(|i| i.0 != 0)) {
        // 到了本机再查一次 VRF 的表
        a.dest = Dest::device(i);
    }
    a
}

struct Side {
    id: ChannelId,
    exporter: Exporter,
    importer: Importer,
    slot: usize,
}

/// VPN 表里的 RD,每个一个来源:同一前缀从几个 RD 来的是几条不同的路由。
///
/// RD 由对端写,换来换去没有尽头,所以一条路由都不剩的要去掉,编号留给下一个用。
#[derive(Default)]
struct Rds {
    /// 编号,还有几条路由。
    of: HashMap<Rd, (u32, u32)>,
    free: Vec<u32>,
    last: u32,
}

impl Rds {
    /// 这个 RD 的一条路由变了:原来有没有(`had`)、现在有没有(`has`)。返回来源编号。
    ///
    /// 编号马上可以再给别的 RD:撤销已经排在前面,同一条通道里次序不乱。
    fn note(&mut self, rd: Rd, had: bool, has: bool) -> u32 {
        let (free, last) = (&mut self.free, &mut self.last);
        let (id, live) = self.of.entry(rd).or_insert_with(|| {
            let id = free.pop().unwrap_or_else(|| {
                *last += 1;
                *last
            });
            (id, 0)
        });
        let id = *id;
        *live = (*live + u32::from(has)).saturating_sub(u32::from(had));
        if *live == 0 {
            self.of.remove(&rd);
            self.free.push(id);
        }
        id
    }
}

struct Inst {
    proto: ProtoId,
    sides: [Option<Side>; 4],
    rules: Rules,
    rds: Rds,
    /// 上一条改过的属性:一批前缀常常共用一份。
    last: [Option<(Arc<RouteAttrs>, Arc<RouteAttrs>)>; 4],
}

struct Worker {
    r: Reactor<VpnMsg>,
    main: Mailbox<Msg>,
    insts: Vec<Inst>,
    slots: Vec<Option<(ProtoId, usize)>>,
    ifaces: Snapshot,
}

pub fn spawn(
    main: Mailbox<Msg>,
    ifaces: Snapshot,
    policy: SchedPolicy,
) -> io::Result<Mailbox<VpnMsg>> {
    let (r, mb) = Reactor::new(ReactorSize {
        queue: 256,
        flags: SLOTS,
        preallocate: false,
    })?;
    let mut w = Worker {
        r,
        main,
        insts: Vec::new(),
        slots: Vec::new(),
        ifaces,
    };
    let warn = |w: &str| log!(Warn, "{w}");
    spawn_thread("l3vpn", Class::Worker, policy, warn, move || w.run())?;
    Ok(mb)
}

impl Worker {
    fn run(&mut self) {
        let mut ev = Vec::new();
        loop {
            if let Err(e) = self.r.poll(&mut ev) {
                log!(Err, "L3VPN: {e}");
                return;
            }
            for e in ev.drain(..) {
                match e {
                    Event::Msg(m) => self.msg(m),
                    Event::Flag(f) => {
                        if let Some(Some((p, _))) = self.slots.get(f as usize) {
                            let p = *p;
                            self.pump(p);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    fn inst(&mut self, p: ProtoId) -> Option<&mut Inst> {
        self.insts.iter_mut().find(|i| i.proto == p)
    }

    fn msg(&mut self, m: VpnMsg) {
        match m {
            VpnMsg::Start(s) => self.start(*s),
            VpnMsg::Stop(p) => {
                if let Some(at) = self.insts.iter().position(|i| i.proto == p) {
                    let mut i = self.insts.swap_remove(at);
                    for s in i.sides.iter_mut().flatten() {
                        s.exporter.stop();
                    }
                    for s in i.sides.into_iter().flatten() {
                        let Side {
                            exporter,
                            mut importer,
                            slot,
                            ..
                        } = s;
                        // 先放开导出端,主线程随后才能关通道
                        drop(exporter);
                        if let Some(x) = self.slots.get_mut(slot) {
                            *x = None;
                        }
                        importer.op(ChannelOp::Flush);
                        importer.flush_wait();
                    }
                }
                let n = crate::bfdd::IgpNotice::State(ProtoState::Down);
                let _ = self.main.send_wait(Lane::Control, Msg::Igp(p, n));
            }
            VpnMsg::Rules(p, r) => {
                if let Some(i) = self.inst(p) {
                    i.rules = r;
                    i.last = Default::default();
                }
            }
            VpnMsg::Refeed(p, what) => {
                if let Some(i) = self.inst(p) {
                    let on = i.sides.iter_mut().zip(what).filter(|x| x.1);
                    on.filter_map(|x| x.0.as_mut())
                        .for_each(|s| s.exporter.refeed());
                }
                self.pump(p);
            }
            VpnMsg::Labels(p) => {
                for s in self
                    .inst(p)
                    .into_iter()
                    .flat_map(|i| &mut i.sides)
                    .flatten()
                {
                    if s.importer.retry_labels() > 0 {
                        s.importer.flush();
                    }
                }
            }
            VpnMsg::Ifaces(s) => self.ifaces = s,
        }
    }

    fn start(&mut self, s: Start) {
        let mut sides = [None, None, None, None];
        for (k, c) in s.channels.into_iter().enumerate() {
            let Some(c) = c else { continue };
            let slot = match self.slots.iter().position(Option::is_none) {
                Some(i) => i,
                None => {
                    self.slots.push(None);
                    self.slots.len() - 1
                }
            };
            if slot >= SLOTS {
                log!(Err, "Too many L3VPN channels");
                continue;
            }
            self.slots[slot] = Some((s.proto, k));
            let mb = self.r.mailbox();
            let wake: rbird_rib::Waker = Arc::new(move || mb.set_flag(slot as u32));
            let mut importer = c.importer();
            importer.set_waker(wake.clone());
            let mut exporter = c.exporter(wake);
            exporter.start();
            sides[k] = Some(Side {
                id: c.id(),
                exporter,
                importer,
                slot,
            });
        }
        self.insts.push(Inst {
            proto: s.proto,
            sides,
            rules: s.rules,
            rds: Rds::default(),
            last: Default::default(),
        });
        self.pump(s.proto);
    }

    /// 把等着的都搬过去。对面的分片忙就停下,由它的唤醒标志接着来。
    fn pump(&mut self, p: ProtoId) {
        let (ifaces, main) = (self.ifaces.clone(), self.main.clone());
        let mb = self.r.mailbox();
        let Some(i) = self.inst(p) else { return };
        // 有编号而查不到的当作多路访问:宁可绕 VRF 查一次,不往发不出去的地方送
        let multi = |x: IfIndex| {
            let f = ifaces.iter().find(|i| i.index == x);
            f.is_none_or(|i| i.flags.multiaccess)
        };
        let mut ev = Vec::new();
        for from in 0..4 {
            let to = from ^ 2;
            let Inst {
                sides,
                rules,
                rds,
                last,
                ..
            } = &mut *i;
            let Ok([a, b]) = sides.get_disjoint_mut([from, to]) else {
                continue;
            };
            let (Some(a), Some(b)) = (a, b) else { continue };
            if !b.importer.flush() {
                continue;
            }
            let more = a.exporter.poll(BATCH, &mut ev);
            for e in ev.drain(..) {
                let c = match e {
                    ExportEvent::Route(c) => c,
                    ExportEvent::FeedEnd { .. } => {
                        let _ = main.send_wait(Lane::Control, Msg::Fed(a.id));
                        continue;
                    }
                    ExportEvent::FeedBegin { .. } => continue,
                };
                let Some(net) = cross(&c.net, rules.rd) else {
                    continue;
                };
                let private = match c.net {
                    Net::Vpn4(rd, _) | Net::Vpn6(rd, _) => {
                        rds.note(rd, c.replaces, c.new.is_some())
                    }
                    _ => 0,
                };
                let src = b.importer.source(private);
                let attrs = c.new.map(|r| {
                    let l = &mut last[from];
                    match l {
                        Some((x, y)) if Arc::ptr_eq(x, &r.attrs) => y.clone(),
                        _ => {
                            let pref = rules.preference[to];
                            let y = Arc::new(carry(&r.attrs, from < 2, pref, rules, &multi));
                            *l = Some((r.attrs, y.clone()));
                            y
                        }
                    }
                });
                b.importer.update(RouteUpdate { net, src, attrs });
            }
            b.importer.flush();
            if more {
                // 还有:让别的协议、控制消息先来
                mb.set_flag(a.slot as u32);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RD: Rd = Rd(0x0000_fbf4_0000_0001);

    /// 对端一直换 RD:没有路由的不留;还有路由的编号不变,也不会给别人。
    #[test]
    fn route_distinguishers_without_routes_are_forgotten() {
        let mut r = Rds::default();
        let keep = r.note(RD, false, true);
        assert_eq!(r.note(RD, false, true), keep);
        for n in 0..10_000 {
            let rd = Rd(RD.0 + 1 + n);
            let id = r.note(rd, false, true);
            assert_ne!(id, keep);
            // 换属性不改条数
            assert_eq!(r.note(rd, true, true), id);
            assert_eq!(r.note(rd, true, false), id);
        }
        assert_eq!((r.of.len(), r.free.len(), r.last), (1, 1, 2));
        // 同时在的编号各不相同
        let ids: Vec<u32> = (0..100).map(|n| r.note(Rd(n), false, true)).collect();
        let all: std::collections::HashSet<_> = ids.iter().chain([&keep]).collect();
        assert_eq!(all.len(), 101);
        // 两条里撤一条还在,撤完才没
        assert_eq!(r.note(RD, true, false), keep);
        assert!(r.of.contains_key(&RD));
        r.note(RD, true, false);
        assert!(!r.of.contains_key(&RD));
    }

    /// 条数靠导出端说的"原来有没有":重发、换属性、换过滤结果都不能多数少数。
    #[test]
    fn route_distinguishers_are_counted_right_across_refeeds() {
        use rbird_rib::*;
        let (_r, main) = Reactor::<Msg>::new(ReactorSize::default()).unwrap();
        let mut c = RibConfig::new(Arc::new(crate::msg::Hooks(main)));
        c.shards = 2;
        let rib = Rib::new(c);
        let t = TableId(1);
        rib.create_table(t, TableConfig::new("vpntab4", NetType::Vpn4))
            .unwrap();
        rib.add_proto(ProtoId(1), "bgp1", ProtoClass::Bgp);
        rib.add_proto(ProtoId(2), "l3vpn1", ProtoClass::L3vpn);
        let c = ChannelConfig::new(ChannelId(1), ProtoId(1), "vpn4", t);
        let mut i = rib.open_channel(c).unwrap().importer();
        let mut c = ChannelConfig::new(ChannelId(2), ProtoId(2), "vpn4", t);
        c.out_filter = FilterSpec::Accept;
        c.policy = Arc::new(VpnPolicy {
            proto: ProtoId(2),
            import: Some(vec![TargetRange { from: RT, to: RT }]),
        });
        let mut e = rib.open_channel(c).unwrap().exporter(Arc::new(|| ()));
        e.start();
        let src = i.source(0);
        // `rt`:带哪个收进目标;0 是撤销
        let mut give = |rd: u64, n: u8, rt: u64, pref: u16| {
            let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::Blackhole, pref);
            let l = [rt];
            let l = AttrRef::Eclist(EcSlice::Plain(&l));
            a.put(AttrCode::BGP_EXT_COMMUNITY, AttrFlags(0xc0), l);
            i.update(RouteUpdate {
                net: Net::Vpn4(Rd(rd), Prefix4::new([198, 51, 100, n].into(), 32).unwrap()),
                src,
                attrs: (rt != 0).then(|| Arc::new(a)),
            });
            i.flush_wait();
        };
        let mut rds = Rds::default();
        let mut take = |e: &mut Exporter| {
            rib.settle();
            let mut ev = vec![];
            while e.poll(256, &mut ev) || !ev.is_empty() {
                for x in ev.drain(..) {
                    if let ExportEvent::Route(c) = x {
                        let Net::Vpn4(rd, _) = c.net else { panic!() };
                        rds.note(rd, c.replaces, c.new.is_some());
                    }
                }
                rib.settle();
            }
            let mut v: Vec<_> = rds.of.iter().map(|(rd, x)| (rd.0, x.1)).collect();
            v.sort_unstable();
            v
        };
        for n in 0..3 {
            give(7, n, RT, 100);
        }
        give(8, 0, RT, 100);
        assert_eq!(take(&mut e), [(7, 3), (8, 1)]);
        for _ in 0..2 {
            e.refeed();
            assert_eq!(take(&mut e), [(7, 3), (8, 1)], "重发多数了");
        }
        // 换属性;换成不收的目标算没了;再换回来
        give(7, 0, RT, 101);
        give(7, 1, RT + 1, 100);
        assert_eq!(take(&mut e), [(7, 2), (8, 1)]);
        e.refeed();
        give(7, 1, RT, 100);
        assert_eq!(take(&mut e), [(7, 3), (8, 1)]);
        for n in 0..3 {
            give(7, n, 0, 0);
        }
        give(8, 0, 0, 0);
        assert_eq!(take(&mut e), []);
    }
    const RT: u64 = 0x0002_fbf4_0000_0007;

    fn rules(vrf: Option<u32>) -> Rules {
        Rules {
            rd: RD,
            export: vec![RT, RT + 1],
            policy: 3,
            vrf: vrf.map(IfIndex),
            preference: [80, 80, 120, 120],
        }
    }
    fn route(dest: Dest) -> RouteAttrs {
        let mut a = RouteAttrs::new(RtsSource::Bgp, dest, 100);
        a.igp_metric = 7;
        a.set_label(Some(500));
        a.set_stack(&[1, 2]);
        a.ext.put(
            AttrCode::BGP_NEXT_HOP,
            AttrFlags(0x40),
            AttrRef::NextHop([192, 0, 2, 1].into(), None),
        );
        a.ext.put(
            AttrCode::BGP_EXT_COMMUNITY,
            AttrFlags(0xc0),
            AttrRef::Eclist(EcSlice::Plain(&[RT + 9, 0x0003_0000_0000_0001])),
        );
        a.ext
            .put(AttrCode::BGP_MED, AttrFlags(0x80), AttrRef::U32(5));
        a
    }
    fn ecs(a: &RouteAttrs) -> Vec<u64> {
        match a.ext.get(AttrCode::BGP_EXT_COMMUNITY) {
            Some(AttrRef::Eclist(l)) => l.iter().collect(),
            _ => vec![],
        }
    }

    #[test]
    fn what_changes_on_the_way() {
        let via = Dest::via([192, 0, 2, 1].into(), IfIndex(2));
        let multi = |_| true;
        let out = carry(&route(via.clone()), true, 120, &rules(Some(9)), &multi);
        // 换掉原来的路由目标,别的扩展团体留着
        assert_eq!(ecs(&out), [0x0003_0000_0000_0001, RT, RT + 1]);
        assert_eq!(out.get_u32(AttrCode::MPLS_POLICY), Some(3));
        assert_eq!((out.preference, out.igp_metric, &out.dest), (120, 0, &via));
        assert_eq!((out.label(), out.stack().len()), (None, 0));
        assert!(out.ext.get(AttrCode::BGP_NEXT_HOP).is_none());
        assert_eq!(out.get_u32(AttrCode::BGP_MED), Some(5));
        let back = carry(&route(via), false, 80, &rules(None), &multi);
        assert_eq!(ecs(&back).len(), 2);
        assert_eq!((back.preference, back.igp_metric), (80, 7));
        assert_eq!(back.get_u32(AttrCode::MPLS_POLICY), None);
        assert_eq!((back.label(), back.stack().len()), (None, 0));
    }

    #[test]
    fn routes_mpls_cannot_reach_go_through_the_vrf() {
        for (dest, multi, want) in [
            (Dest::Blackhole, false, true),
            (Dest::device(IfIndex(2)), true, true),
            (Dest::device(IfIndex(2)), false, false),
            (Dest::via([192, 0, 2, 1].into(), IfIndex(2)), true, false),
        ] {
            let a = carry(&route(dest.clone()), true, 1, &rules(Some(9)), &|_| multi);
            let vrf = Dest::device(IfIndex(9));
            assert_eq!(a.dest, if want { vrf } else { dest.clone() });
            let a = carry(&route(dest.clone()), true, 1, &rules(None), &|_| multi);
            assert_eq!(a.dest, dest);
        }
    }

    #[test]
    fn only_wanted_targets_come_in() {
        let me = ProtoId(4);
        let r = |proto, dest| Route {
            net: Net::Mpls(0),
            src: RouteSrc {
                proto,
                private: 0,
                global: 1,
            },
            sender: ChannelId(1),
            attrs: Arc::new(route(dest)),
            lastmod: BTime(0),
            filtered: false,
        };
        let range = |from, to| VpnPolicy {
            proto: me,
            import: Some(vec![TargetRange { from, to }]),
        };
        let got = |p: &VpnPolicy, src| {
            matches!(
                p.preexport(&r(ProtoId(src), Dest::Blackhole)),
                PreExport::Process
            )
        };
        assert!(got(&range(RT, RT + 9), 1));
        assert!(!got(&range(RT, RT + 8), 1));
        assert!(!got(&range(RT, RT + 9), 4), "自己送来的");
        let any = VpnPolicy {
            proto: me,
            import: None,
        };
        assert!(got(&any, 1) && !got(&any, 4));
    }

    #[test]
    fn prefixes_cross_and_come_back() {
        for n in ["198.51.100.0/24", "2001:db8::/32"] {
            let (a, l) = n.split_once('/').unwrap();
            let l = l.parse().unwrap();
            let n = match a.parse().unwrap() {
                std::net::IpAddr::V4(a) => Net::Ip4(Prefix4::new(a, l).unwrap()),
                std::net::IpAddr::V6(a) => Net::Ip6(Prefix6::new(a, l).unwrap()),
            };
            let v = cross(&n, RD).unwrap();
            assert!(matches!(v, Net::Vpn4(RD, _) | Net::Vpn6(RD, _)));
            assert_eq!(cross(&v, Rd(0)), Some(n));
        }
        assert_eq!(cross(&Net::Mpls(3), RD), None);
    }
}
