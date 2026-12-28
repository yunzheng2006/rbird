//! 路由计算。对照 `proto/ospf/rt.c`。
//!
//! 整个计算只读一份快照([`SpfJob`] 的输入),结果也写在任务里,所以可以放到别的线程执行:
//! 算得再久也不耽误 hello 和确认。bird 在计算途中直接生成汇总 LSA、同步路由;这里先记成
//! [`Orig`] 与 `routes`,由协议线程在 `SpfDone` 时照原来的次序执行。

use crate::api::LSINFINITY;
use crate::config::{Af, AreaKind, AreaNet};
use crate::lsa::*;
use rbird_bfd::ifs::{in_net, net_addr};
use rbird_bfd::util::Level;
use rbird_core::{IfIndex, Net};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

/// 路由类型,数值同 bird 的 `RTS_OSPF*`,越小越优先。
pub(crate) const R_INTRA: u8 = 7;
pub(crate) const R_IA: u8 = 8;
pub(crate) const R_EXT1: u8 = 9;
pub(crate) const R_EXT2: u8 = 10;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Nh {
    pub gw: Option<IpAddr>,
    pub ifindex: IfIndex,
    pub weight: u8,
    pub onlink: bool,
}

/// 排好序的下一跳。
pub(crate) type Nhs = Arc<[Nh]>;

fn nh_cmp(a: &Nh, b: &Nh) -> Ordering {
    let k = |x: &Nh| match x.gw {
        None => 0,
        Some(IpAddr::V4(a)) => u128::from(a.to_ipv6_mapped()),
        Some(IpAddr::V6(a)) => u128::from(a),
    };
    b.weight
        .cmp(&a.weight)
        .then_with(|| k(a).cmp(&k(b)))
        .then_with(|| a.ifindex.cmp(&b.ifindex))
}

/// `nexthop_merge()`:两边都有序,去重,最多 `max` 个。
fn nh_merge(a: &Nhs, b: &Nhs, max: usize) -> Nhs {
    if Arc::ptr_eq(a, b) || a == b {
        return a.clone();
    }
    let mut v = Vec::with_capacity((a.len() + b.len()).min(max));
    let (mut i, mut j) = (0, 0);
    while v.len() < max {
        let o = match (a.get(i), b.get(j)) {
            (None, None) => break,
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (Some(x), Some(y)) => nh_cmp(x, y),
        };
        v.push(if o.is_gt() { b[j] } else { a[i] });
        i += o.is_le() as usize;
        j += o.is_ge() as usize;
    }
    v.into()
}

#[derive(Clone, Debug)]
pub(crate) struct JobLsa {
    pub key: Key,
    pub hdr: LsaHdr,
    pub body: Arc<[u8]>,
    /// 库里的插入序号,结果按它写回。
    pub seq: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct JobArea {
    pub id: u32,
    pub kind: AreaKind,
    pub options: u32,
    pub rt: Option<Key>,
    pub summary: bool,
    pub default_cost: u32,
    pub default_type2: bool,
    pub default_nssa: bool,
    pub translator: bool,
    /// 当前是否在做 NSSA 转换(含退出前的等待期)。
    pub translating: bool,
    pub networks: Vec<AreaNet>,
    pub external: Vec<AreaNet>,
}

#[derive(Clone, Debug)]
pub(crate) struct JobIface {
    pub area: u32,
    pub iface_id: u32,
    pub ifindex: IfIndex,
    pub weight: u8,
    pub rt_pos: (u32, u32),
    pub px_pos: (u32, u32),
    /// v2 写在 Router-LSA 里的 link data。
    pub data: u32,
    /// 接口地址是主机地址(无编号链路):下一跳要带 onlink。
    pub host_addr: bool,
    /// 已 Full 的邻居:(路由器号, 地址)。
    pub neigh: Vec<(u32, IpAddr)>,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct JobConf {
    pub v2: bool,
    pub ip4: bool,
    pub router_id: u32,
    pub rfc1583: bool,
    pub merge_external: bool,
    pub vpn_pe: bool,
    /// 按写在 LSA 里的地址 / 接口号认自己的接口,不看位置:平滑重启时库里的那份是重启前的。
    pub by_data: bool,
    pub ecmp: u8,
}

/// 要生成的 LSA(都是 `LSA_M_RTCALC`)。
#[derive(Clone, Debug)]
pub(crate) enum Orig {
    SumNet {
        area: u32,
        net: Net,
        metric: u32,
    },
    SumRt {
        area: u32,
        rid: u32,
        metric: u32,
        options: u32,
    },
    /// `area` 为 `Some` 是 NSSA-LSA,否则是 AS-external-LSA。
    Ext {
        area: Option<u32>,
        net: Net,
        metric: u32,
        ebit: bool,
        fwaddr: Option<IpAddr>,
        tag: u32,
    },
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Route {
    pub ty: u8,
    pub metric1: u32,
    pub metric2: u32,
    pub tag: u32,
    pub rid: u32,
    pub nhs: Nhs,
}

/// 一次路由计算的输入与结果。可以送到别的线程执行;对象来回复用,缓冲不重新分配。
#[derive(Debug, Default)]
pub struct SpfJob {
    // 输入
    pub(crate) conf: JobConf,
    pub(crate) lsas: Vec<JobLsa>,
    pub(crate) areas: Vec<JobArea>,
    pub(crate) ifaces: Vec<JobIface>,
    /// 本机引入了外部路由的网段(只有要做 NSSA 转换时才填)。
    pub(crate) exported: BTreeSet<Net>,
    pub(crate) generation: u64,
    // 结果
    pub(crate) routes: Vec<(Net, Route)>,
    pub(crate) origs: Vec<Orig>,
    /// 到达了的 LSA:(库序号, 距离)。
    pub(crate) reached: Vec<(u64, u32)>,
    /// 各区:有没有虚链路经过、想不想做 NSSA 转换。
    pub(crate) transit: Vec<bool>,
    pub(crate) want_translate: Vec<bool>,
    /// 各区 `networks` / `external` 里实际有路由的。
    pub(crate) active: Vec<(u32, bool, Net)>,
    /// 没有路由也要留着编号的网段。
    pub(crate) keep: BTreeSet<Net>,
    pub(crate) logs: Vec<(Level, String)>,
    pub(crate) took_us: u64,
    // 工作区
    index: BTreeMap<Key, u32>,
    nodes: Vec<Node>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum Color {
    #[default]
    Out,
    Candidate,
    In,
}

#[derive(Clone, Debug)]
struct Node {
    color: Color,
    dist: u32,
    nhs: Option<Nhs>,
    /// v2:反向连接的地址。
    lb: u32,
    /// v3:反向连接的接口号。
    lb_id: u32,
}

const NEW_NODE: Node = Node {
    color: Color::Out,
    dist: LSINFINITY,
    nhs: None,
    lb: 0,
    lb_id: 0,
};

const PREF: u32 = 0x8000_0000;
const NSSA: u32 = 0x4000_0000;
const PROP: u32 = 0x2000_0000;

/// 路由表项(`orta`)。
#[derive(Clone, Debug)]
struct Orta {
    ty: u8,
    options: u32,
    metric1: u32,
    metric2: u32,
    tag: u32,
    rid: u32,
    /// 区在 `areas` 里的下标。
    oa: usize,
    voa: Option<usize>,
    nhs: Option<Nhs>,
    en: Option<usize>,
}

/// 按下标取 LSA 的只读视图,计算途中不变。
struct Db<'a> {
    c: JobConf,
    lsas: &'a [JobLsa],
    index: &'a BTreeMap<Key, u32>,
}

impl Db<'_> {
    fn find(&self, domain: u32, ty: u16, rt: u32, id: u32) -> Option<usize> {
        let k = Key { domain, ty, rt, id };
        self.index.get(&k).map(|i| *i as usize)
    }
    /// v3 有多个 Router-LSA 时取编号最小的。
    fn find_rt(&self, domain: u32, rt: u32) -> Option<usize> {
        let ty = T_RT;
        let lo = Key {
            domain,
            ty,
            rt,
            id: 0,
        };
        let hi = Key {
            domain,
            ty,
            rt,
            id: u32::MAX,
        };
        self.index.range(lo..=hi).next().map(|(_, i)| *i as usize)
    }
    /// v2 的键里 `rt`、`id` 对调存放,见 [`SpfJob::prepare`]。
    fn find_net(&self, domain: u32, id: u32, nif: u32) -> Option<usize> {
        if !self.c.v2 {
            return self.find(domain, T_NET, id, nif);
        }
        let ty = T_NET;
        let lo = Key {
            domain,
            ty,
            rt: id,
            id: 0,
        };
        let hi = Key {
            domain,
            ty,
            rt: id,
            id: u32::MAX,
        };
        self.index
            .range(lo..=hi)
            .map(|(_, i)| *i as usize)
            .max_by_key(|i| self.lsas[*i].seq)
    }
    /// 一个路由器的全部连接;v3 可能分在几个 LSA 里。
    fn links(&self, i: usize) -> impl Iterator<Item = RtLink> + '_ {
        let k = self.lsas[i].key;
        let hi = Key { id: u32::MAX, ..k };
        let lo = if self.c.v2 { k } else { Key { id: 0, ..k } };
        let hi = if self.c.v2 { k } else { hi };
        self.index
            .range(lo..=hi)
            .flat_map(|(_, i)| rt_links(self.c.v2, &self.lsas[*i as usize].body))
    }
}

impl SpfJob {
    /// 清空,保留已分配的缓冲。
    pub(crate) fn reset(&mut self) {
        self.lsas.clear();
        self.areas.clear();
        self.ifaces.clear();
        self.exported.clear();
        self.routes.clear();
        self.origs.clear();
        self.reached.clear();
        self.transit.clear();
        self.want_translate.clear();
        self.active.clear();
        self.keep.clear();
        self.logs.clear();
        self.index.clear();
        self.nodes.clear();
    }

    /// 输入里有多少条 LSA。
    pub fn len(&self) -> usize {
        self.lsas.len()
    }
    pub fn is_empty(&self) -> bool {
        self.lsas.is_empty()
    }

    /// 执行计算。不碰任何共享状态,可以在任意线程调用。
    pub fn run(&mut self) {
        let t = std::time::Instant::now();
        self.prepare();
        let mut index = std::mem::take(&mut self.index);
        let mut nodes = std::mem::take(&mut self.nodes);
        let lsas = std::mem::take(&mut self.lsas);
        let mut calc = Calc {
            db: Db {
                c: self.conf,
                lsas: &lsas,
                index: &index,
            },
            j: self,
            nodes: &mut nodes,
            rtf: BTreeMap::new(),
            rtr: Vec::new(),
            area_nets: BTreeSet::new(),
            nets: Vec::new(),
        };
        calc.all();
        for (l, n) in lsas.iter().zip(&nodes) {
            if n.color == Color::In {
                self.reached.push((l.seq, n.dist));
            }
        }
        // 正文引用尽早放掉,清库时才能真正释放
        index.clear();
        nodes.clear();
        self.index = index;
        self.nodes = nodes;
        self.lsas = lsas;
        self.lsas.clear();
        self.took_us = t.elapsed().as_micros() as u64;
    }

    fn prepare(&mut self) {
        self.nodes.clear();
        self.nodes.resize(self.lsas.len(), NEW_NODE);
        self.index.clear();
        for (i, l) in self.lsas.iter().enumerate() {
            let mut k = l.key;
            if matches!(k.ty, T_RT | T_NET | T_LINK) {
                // v2 的 Router-LSA 编号必须等于路由器号,不符的 bird 查不到
                if self.conf.v2 && k.ty == T_RT && k.id != k.rt {
                    continue;
                }
                if self.conf.v2 && k.ty == T_NET {
                    std::mem::swap(&mut k.id, &mut k.rt);
                }
                self.index.insert(k, i as u32);
            }
        }
    }

    fn log(&mut self, l: Level, m: String) {
        if self.logs.len() < 32 {
            self.logs.push((l, m));
        }
    }
}

/// 一条区内汇总网段在本次计算里的状态。
struct Range {
    cf: AreaNet,
    active: bool,
    metric: u32,
}

struct Calc<'a> {
    db: Db<'a>,
    j: &'a mut SpfJob,
    nodes: &'a mut Vec<Node>,
    rtf: BTreeMap<Net, Orta>,
    /// 各区到路由器的路由。
    rtr: Vec<BTreeMap<u32, Orta>>,
    area_nets: BTreeSet<Net>,
    /// 各区的 (`networks`, `external`)。
    nets: Vec<(Vec<Range>, Vec<Range>)>,
}

/// 最长匹配(`fib_route`)。
fn covering<'r>(l: &'r mut [Range], n: &Net) -> Option<&'r mut Range> {
    l.iter_mut()
        .filter(|r| r.cf.prefix.plen() <= n.plen() && in_net(net_addr(n), &r.cf.prefix))
        .max_by_key(|r| r.cf.prefix.plen())
}

impl Calc<'_> {
    fn v2(&self) -> bool {
        self.db.c.v2
    }
    fn af(&self) -> Af {
        if self.db.c.ip4 {
            Af::Ip4
        } else {
            Af::Ip6
        }
    }
    fn ecmp(&self) -> usize {
        self.db.c.ecmp as usize
    }
    fn main_area(&self) -> usize {
        if self.j.areas.len() == 1 {
            0
        } else {
            self.backbone().unwrap_or(0)
        }
    }
    fn backbone(&self) -> Option<usize> {
        self.j.areas.iter().position(|a| a.id == 0)
    }

    fn bad_prefix(&mut self, i: usize) {
        let l = &self.db.lsas[i];
        let m = format!(
            "Invalid prefix in LSA (Type: {:04x}, Id: {}, Rt: {})",
            l.key.ty,
            rid(l.key.id),
            rid(l.key.rt)
        );
        self.j.log(Level::Warn, m);
    }

    fn all(&mut self) {
        let dedup = |v: &[AreaNet]| {
            let m: BTreeMap<Net, &AreaNet> = v.iter().map(|n| (n.prefix, n)).collect();
            m.into_values()
                .map(|n| Range {
                    cf: n.clone(),
                    active: false,
                    metric: 0,
                })
                .collect::<Vec<_>>()
        };
        for a in &self.j.areas {
            self.nets.push((dedup(&a.networks), dedup(&a.external)));
            self.rtr.push(BTreeMap::new());
            self.j.transit.push(false);
            self.j.want_translate.push(false);
        }
        let n = self.j.areas.len();
        if n == 0 {
            return;
        }
        for a in 0..n {
            self.spfa(a);
        }
        self.summaries(self.main_area());
        for a in 0..n {
            if self.j.transit[a] && self.j.areas[a].id != 0 {
                self.transit_summaries(a);
            }
        }
        if n > 1 {
            self.abr1();
        }
        self.externals();
        if n > 1 {
            self.abr2();
        }
        self.finish();
    }

    // ---- 16.1 区内 ----

    fn spfa(&mut self, oa: usize) {
        let area = self.j.areas[oa].id;
        let Some(root) = self.j.areas[oa]
            .rt
            .and_then(|k| self.db.find(k.domain, k.ty, k.rt, k.id))
        else {
            return;
        };
        // 候选表:先按距离;同距离网络在路由器之前,网络先进先出、路由器后进先出。
        // 与 add_cand() 在链表里插入的位置一致
        let mut cand: BTreeSet<(u32, bool, i64, usize)> = BTreeSet::new();
        let mut pos: BTreeMap<usize, (u32, bool, i64, usize)> = BTreeMap::new();
        let mut seq = 0;
        self.nodes[root].dist = 0;
        self.nodes[root].color = Color::Candidate;
        cand.insert((0, true, 0, root));
        while let Some((_, _, _, act)) = cand.pop_first() {
            pos.remove(&act);
            self.nodes[act].color = Color::In;
            for (en, dist, i, l) in self.expand(oa, area, act, root) {
                if !self.add_cand(oa, root, en, act, dist, i, &l) {
                    continue;
                }
                if let Some(old) = pos.remove(&en) {
                    cand.remove(&old);
                }
                seq += 1;
                let is_rt = self.db.lsas[en].key.ty == T_RT;
                let e = (dist, is_rt, if is_rt { -seq } else { seq }, en);
                cand.insert(e);
                pos.insert(en, e);
            }
        }
        if !self.v2() {
            self.prefixes(oa, area, root);
        }
    }

    /// 处理一个已定的节点,返回它连着的节点。
    fn expand(
        &mut self,
        oa: usize,
        area: u32,
        act: usize,
        root: usize,
    ) -> Vec<(usize, u32, i64, RtLink)> {
        let mut out = Vec::new();
        let l = &self.db.lsas[act];
        let dist = self.nodes[act].dist;
        if l.key.ty == T_NET {
            if self.v2() {
                let net = net_from_mask(l.hdr.id, be32(&l.body, 0));
                self.add_network(oa, net, dist, act, root, -1);
            }
            for r in net_routers(&l.body) {
                if let Some(en) = self.db.find_rt(area, r) {
                    out.push((en, dist, -1, RtLink::default()));
                }
            }
            return out;
        }
        let opts = be32(&l.body, 0);
        if opts & RT_V != 0 {
            self.j.transit[oa] = true;
        }
        if opts & (RT_E | RT_B) != 0 && l.key.rt != self.db.c.router_id {
            let o = Orta {
                ty: R_INTRA,
                options: opts,
                metric1: dist,
                metric2: 0,
                tag: 0,
                rid: l.key.rt,
                oa,
                voa: None,
                nhs: self.nodes[act].nhs.clone(),
                en: None,
            };
            self.install_rt(oa, l.key.rt, o);
        }
        // RFC 5340 勘误 2078:不转发的路由器后面的连接不走
        if !self.v2() && act != root && opts & OPT_R == 0 {
            return out;
        }
        let links: Vec<RtLink> = self.db.links(act).collect();
        for (i, rl) in links.into_iter().enumerate() {
            let d = dist + rl.metric as u32;
            let en = match rl.kind {
                L_STUB if self.v2() => {
                    let net = net_from_mask(rl.id, rl.data);
                    self.add_network(oa, net, d, act, root, i as i64);
                    None
                }
                L_NET => self.db.find_net(area, rl.id, rl.nif),
                L_PTP | L_VLNK => self.db.find_rt(area, rl.id),
                _ => None,
            };
            if let Some(en) = en {
                out.push((en, d, i as i64, rl));
            }
        }
        out
    }

    fn pos_iface(&self, oa: usize, pos: i64, px: bool) -> Option<&JobIface> {
        let a = self.j.areas[oa].id;
        self.j.ifaces.iter().find(|i| {
            let (b, e) = if px { i.px_pos } else { i.rt_pos };
            i.area == a && pos >= b as i64 && pos < e as i64
        })
    }

    fn data_iface(&self, oa: usize, l: &RtLink) -> Option<&JobIface> {
        let (a, v2) = (self.j.areas[oa].id, self.v2());
        let same = |i: &&JobIface| {
            if v2 {
                i.data == l.data
            } else {
                i.iface_id == l.lif
            }
        };
        self.j.ifaces.iter().filter(|i| i.area == a).find(same)
    }

    fn add_network(
        &mut self,
        oa: usize,
        net: Option<Net>,
        metric: u32,
        en: usize,
        root: usize,
        pos: i64,
    ) {
        let Some(net) = net else {
            return self.bad_prefix(en);
        };
        let nhs = if en == root {
            // 本机自己的 stub 网段:找出对应的接口;配置的 stubnet 没有接口
            self.pos_iface(oa, pos, !self.v2()).map(|i| {
                Nhs::from([Nh {
                    gw: None,
                    ifindex: i.ifindex,
                    weight: i.weight,
                    onlink: false,
                }])
            })
        } else {
            self.nodes[en].nhs.clone()
        };
        let o = Orta {
            ty: R_INTRA,
            options: 0,
            metric1: metric,
            metric2: 0,
            tag: 0,
            rid: self.db.lsas[en].key.rt,
            oa,
            voa: None,
            nhs,
            en: None,
        };
        self.install_net(net, o);
    }

    fn prefixes(&mut self, oa: usize, area: u32, root: usize) {
        let af = self.af();
        for i in 0..self.db.lsas.len() {
            let l = &self.db.lsas[i];
            if l.key.ty != T_PREFIX || l.key.domain != area {
                continue;
            }
            let (ty, id, rt) = prefix_ref(&l.body);
            let src = match ty {
                T_RT => self.db.find_rt(area, rt),
                T_NET => self.db.find(area, T_NET, rt, id),
                _ => None,
            };
            let Some(src) = src.filter(|s| self.nodes[*s].color == Color::In) else {
                continue;
            };
            let d = self.nodes[src].dist;
            for (n, p) in prefix_list(&l.body, af).enumerate() {
                if p.opts & PX_NU == 0 {
                    self.add_network(oa, p.net, d + p.rest as u32, src, root, n as i64);
                }
            }
        }
    }

    /// 从 `en` 到 `par` 有没有连接;顺便记下 `en` 在这条连接上的地址 / 接口号。
    fn link_back(&mut self, area: u32, en: usize, par: usize, l: &RtLink) -> bool {
        let v2 = self.v2();
        self.nodes[en].lb = 0;
        self.nodes[en].lb_id = 0;
        let e = &self.db.lsas[en];
        if e.key.ty == T_NET {
            return net_routers(&e.body).any(|r| self.db.find_rt(area, r) == Some(par));
        }
        let mut found = None;
        for r in self.db.links(en) {
            match r.kind {
                L_NET if self.db.find_net(area, r.id, r.nif) == Some(par) => {
                    found = Some(r);
                    break;
                }
                L_PTP | L_VLNK => {
                    // v3 能核对两端接口号,必须是同一条
                    if !v2 && (r.lif != l.nif || r.nif != l.lif) {
                        continue;
                    }
                    if self.db.find_rt(area, r.id) == Some(par) {
                        return true;
                    }
                }
                _ => {}
            }
        }
        if let Some(r) = found {
            self.nodes[en].lb = r.data;
            self.nodes[en].lb_id = r.lif;
        }
        found.is_some()
    }

    fn lladdr(&self, i: usize) -> Option<IpAddr> {
        Some(get_addr(&self.db.lsas[i].body, 4, self.af())).filter(|a| !a.is_unspecified())
    }

    /// 16.1.1 下一跳。
    fn next_hop(
        &mut self,
        oa: usize,
        root: usize,
        en: usize,
        par: usize,
        pos: i64,
        l: &RtLink,
    ) -> Option<Nhs> {
        let pn = self.nodes[par].nhs.clone();
        if let Some(p) = pn
            .as_ref()
            .filter(|p| p.first().is_some_and(|n| n.gw.is_some()))
        {
            return Some(p.clone());
        }
        let e = self.db.lsas[en].key;
        let one = |gw, ifindex, weight, onlink| {
            Some(Nhs::from([Nh {
                gw,
                ifindex,
                weight,
                onlink,
            }]))
        };
        if par == root {
            let i = match self.db.c.by_data {
                true => self.data_iface(oa, l)?,
                false => self.pos_iface(oa, pos, false)?,
            };
            let (ifindex, weight) = (i.ifindex, i.weight);
            let bad = !self.v2() && i.iface_id != l.lif;
            let id = i.iface_id;
            let r = if e.ty == T_NET {
                one(None, ifindex, weight, false)
            } else if self.v2() || !self.db.c.ip4 {
                // 邻居报文的源地址
                let gw = i.neigh.iter().find(|n| n.0 == e.rt)?.1;
                one(Some(gw), ifindex, weight, i.host_addr)
            } else {
                let onlink = i.host_addr;
                let link = self.db.find(id, T_LINK, e.rt, l.nif)?;
                one(Some(self.lladdr(link)?), ifindex, weight, onlink)
            };
            if bad {
                let m = format!("Inconsistent interface ID {id}/{}", l.lif);
                self.j.log(Level::Warn, m);
            }
            return r;
        }
        if e.ty == T_RT && self.db.lsas[par].key.ty == T_NET {
            if let Some(p) = pn.as_ref().and_then(|p| p.first()) {
                if !self.v2() {
                    let link = self
                        .db
                        .find(p.ifindex.0, T_LINK, e.rt, self.nodes[en].lb_id)?;
                    return one(Some(self.lladdr(link)?), p.ifindex, p.weight, false);
                }
                if self.nodes[en].lb != 0 {
                    let gw = IpAddr::V4(self.nodes[en].lb.into());
                    return one(Some(gw), p.ifindex, p.weight, false);
                }
            }
        }
        let m = "Unexpected case in next hop calculation".into();
        self.j.log(Level::Error, m);
        None
    }

    /// 返回真:`en` 要(重新)放进候选表。
    #[allow(clippy::too_many_arguments)]
    fn add_cand(
        &mut self,
        oa: usize,
        root: usize,
        en: usize,
        par: usize,
        dist: u32,
        pos: i64,
        l: &RtLink,
    ) -> bool {
        let e = &self.db.lsas[en];
        let a = &self.j.areas[oa];
        if !self.db.c.v2
            && a.options & OPT_V6 != 0
            && e.key.ty == T_RT
            && be32(&e.body, 0) & OPT_V6 == 0
        {
            return false;
        }
        if self.nodes[en].color == Color::In || dist > self.nodes[en].dist || dist >= LSINFINITY {
            return false;
        }
        if !self.link_back(a.id, en, par, l) {
            return false;
        }
        let Some(nhs) = self.next_hop(oa, root, en, par, pos, l) else {
            let k = self.db.lsas[en].key;
            let m = format!(
                "Cannot find next hop for LSA (Type: {:04x}, Id: {}, Rt: {})",
                k.ty,
                rid(k.id),
                rid(k.rt)
            );
            self.j.log(Level::Warn, m);
            return false;
        };
        let max = self.ecmp();
        let n = &mut self.nodes[en];
        if dist == n.dist {
            if let Some(old) = &n.nhs {
                if max > 0 {
                    n.nhs = Some(nh_merge(old, &nhs, max));
                }
                return false;
            }
        }
        n.nhs = Some(nhs);
        n.dist = dist;
        n.color = Color::Candidate;
        true
    }

    // ---- 路由表项的比较与合并 ----

    fn install(ecmp: usize, areas: &[JobArea], old: &mut Orta, new: Orta) {
        let c = (old.ty.cmp(&new.ty))
            .then(old.metric1.cmp(&new.metric1))
            .then_with(|| areas[new.oa].id.cmp(&areas[old.oa].id))
            .then_with(|| match (&old.nhs, &new.nhs) {
                // 配置的 stubnet 优先
                (None, _) => Ordering::Less,
                (_, None) => Ordering::Greater,
                _ if ecmp > 0 => Ordering::Equal,
                _ if new.rid > old.rid => Ordering::Greater,
                _ => Ordering::Less,
            });
        match c {
            Ordering::Greater => *old = new,
            Ordering::Equal => {
                if let (Some(a), Some(b)) = (&old.nhs, &new.nhs) {
                    old.nhs = Some(nh_merge(a, b, ecmp));
                }
                old.rid = old.rid.max(new.rid);
            }
            Ordering::Less => {}
        }
    }

    fn install_net(&mut self, net: Net, new: Orta) {
        let ecmp = self.ecmp();
        match self.rtf.get_mut(&net) {
            None => {
                self.rtf.insert(net, new);
            }
            Some(old) => Self::install(ecmp, &self.j.areas, old, new),
        }
    }

    fn install_rt(&mut self, oa: usize, rid: u32, new: Orta) {
        let ecmp = self.ecmp();
        match self.rtr[oa].get_mut(&rid) {
            None => {
                self.rtr[oa].insert(rid, new);
            }
            Some(old) => Self::install(ecmp, &self.j.areas, old, new),
        }
    }

    // ---- 16.2 区间 ----

    /// 16.2 / 16.3 共同的筛选:解析出目标、开销,以及宣告它的 ABR 的路由。
    fn summary(&mut self, oa: usize, i: usize) -> Option<(Result<Net, u32>, u32, u32, Orta)> {
        let l = &self.db.lsas[i];
        let area = self.j.areas[oa].id;
        if !matches!(l.key.ty, T_SUM_NET | T_SUM_RT)
            || l.key.domain != area
            || l.key.rt == self.db.c.router_id
        {
            return None;
        }
        let (dst, metric, options) = if l.key.ty == T_SUM_NET {
            let (p, m) = parse_sum_net(self.v2(), self.af(), &l.hdr, &l.body);
            let Some(net) = p.net else {
                self.bad_prefix(i);
                return None;
            };
            if p.opts & PX_NU != 0 || (self.db.c.vpn_pe && p.opts & PX_DN != 0) {
                return None;
            }
            (Ok(net), m, 0)
        } else {
            let (r, m, o) = parse_sum_rt(self.v2(), &l.hdr, &l.body);
            (Err(r), m, o)
        };
        if metric == LSINFINITY {
            return None;
        }
        let abr = self.rtr[oa].get(&l.key.rt)?.clone();
        Some((dst, metric, options, abr))
    }

    fn summaries(&mut self, oa: usize) {
        for i in 0..self.db.lsas.len() {
            let Some((dst, metric, options, abr)) = self.summary(oa, i) else {
                continue;
            };
            if abr.options & RT_B == 0 || abr.ty != R_INTRA {
                continue;
            }
            let new = Orta {
                ty: R_IA,
                options: if dst.is_err() { options | RT_E } else { 0 },
                metric1: abr.metric1 + metric,
                rid: self.db.lsas[i].key.rt,
                ..abr
            };
            match dst {
                Ok(net) => self.install_net(net, new),
                Err(r) if r != self.db.c.router_id => self.install_rt(oa, r, new),
                _ => {}
            }
        }
    }

    /// 16.3 有虚链路经过的区。
    fn transit_summaries(&mut self, oa: usize) {
        let Some(bb) = self.backbone() else { return };
        for i in 0..self.db.lsas.len() {
            let Some((dst, metric, _, abr)) = self.summary(oa, i) else {
                continue;
            };
            let re = match dst {
                Ok(n) => self.rtf.get_mut(&n),
                Err(r) => self.rtr[bb].get_mut(&r),
            };
            let Some(re) = re else { continue };
            let metric = abr.metric1 + metric;
            if re.oa == bb && re.ty <= R_IA && metric < re.metric1 {
                re.metric1 = metric;
                re.voa = Some(oa);
                re.nhs = abr.nhs;
            }
        }
    }

    // ---- 16.7 汇总 LSA ----

    fn decide_sum(&mut self, a: usize, n: &Orta, net: Option<&Net>) -> bool {
        let oa = &self.j.areas[a];
        let normal = oa.kind == AreaKind::Normal;
        if (!normal && !oa.summary)
            || n.ty > R_IA
            || n.oa == a
            || n.voa == Some(a)
            || n.metric1 >= LSINFINITY
        {
            return false;
        }
        let Some(net) = net else {
            return normal && n.options & RT_E != 0;
        };
        if n.ty == R_IA {
            // 区间路由不送回骨干
            return oa.id != 0;
        }
        if self.j.areas[n.oa].id == 0 && self.j.transit[a] {
            return true;
        }
        covering(&mut self.nets[n.oa].0, net).is_none()
    }

    /// 按非 RFC 1583 规则,ASBR(或转发地址)走非骨干区的区内路由更优先。
    fn epath_preferred(&self, o: &Orta) -> bool {
        o.ty == R_INTRA && self.j.areas[o.oa].id != 0
    }

    fn abr1(&mut self) {
        let Some(bb) = self.backbone() else { return };
        // 汇总网段
        let nets: Vec<(Net, u8, usize, u32)> = self
            .rtf
            .iter()
            .map(|(n, o)| (*n, o.ty, o.oa, o.metric1))
            .collect();
        for (net, ty, oa, metric) in nets {
            if ty != R_INTRA {
                continue;
            }
            let Some(r) = covering(&mut self.nets[oa].0, &net) else {
                continue;
            };
            let px = r.cf.prefix;
            r.metric = r.metric.max(metric);
            if !r.active {
                r.active = true;
                self.area_nets.insert(px);
                // 16.2 (3)
                if self.rtf.get(&px).is_some_and(|o| o.ty == R_IA) {
                    self.rtf.remove(&px);
                }
            }
        }
        let default = rbird_bfd::ifs::net_of(self.any_addr(), 0).unwrap_or(Net::Mpls(0));
        self.area_nets.insert(default);
        for a in 0..self.j.areas.len() {
            let oa = &self.j.areas[a];
            let (id, cost) = (oa.id, oa.default_cost);
            if oa.kind == AreaKind::Stub || (oa.kind == AreaKind::Nssa && !oa.summary) {
                self.j.origs.push(Orig::SumNet {
                    area: id,
                    net: default,
                    metric: cost,
                });
            }
            if oa.kind == AreaKind::Nssa && oa.default_nssa {
                self.j.origs.push(Orig::Ext {
                    area: Some(id),
                    net: default,
                    metric: cost,
                    ebit: oa.default_type2,
                    fwaddr: None,
                    tag: 0,
                });
            }
            // 16.4 (3):预先为每个 ASBR 选好走哪个区,放进骨干的表
            if oa.kind == AreaKind::Normal {
                let asbrs: Vec<(u32, Orta)> = self.rtr[a]
                    .iter()
                    .filter(|(_, o)| o.options & RT_E != 0)
                    .map(|(r, o)| (*r, o.clone()))
                    .collect();
                for (r, new) in asbrs {
                    let better = match self.rtr[bb].get(&r) {
                        None => true,
                        Some(old) => {
                            let p = if self.db.c.rfc1583 {
                                Ordering::Equal
                            } else {
                                self.epath_preferred(&new).cmp(&self.epath_preferred(old))
                            };
                            let area = |o: &Orta| self.j.areas[o.oa].id;
                            p.then(old.metric1.cmp(&new.metric1))
                                .then(area(&new).cmp(&area(old)))
                                .is_gt()
                        }
                    };
                    if better {
                        self.rtr[bb].insert(r, new);
                    }
                }
            }
        }
        let rts: Vec<(u32, Orta)> = self.rtr[bb].iter().map(|(r, o)| (*r, o.clone())).collect();
        for (r, o) in rts {
            for a in 0..self.j.areas.len() {
                if self.decide_sum(a, &o, None) {
                    self.j.origs.push(Orig::SumRt {
                        area: self.j.areas[a].id,
                        rid: r,
                        metric: o.metric1,
                        options: o.options,
                    });
                }
            }
        }
    }

    fn any_addr(&self) -> IpAddr {
        if self.db.c.ip4 {
            IpAddr::from([0u8; 4])
        } else {
            IpAddr::from([0u8; 16])
        }
    }

    // ---- 16.4 外部路由 ----

    /// RFC 3101 2.5 (6e):带 P 位的 7 类、5 类、不带 P 位的 7 类,再看路由器号。
    fn ext_prefer(&self, a: &Orta, b: &Orta) -> bool {
        let prio = |o: &Orta| match o.options & (NSSA | PROP) {
            x if x == NSSA | PROP => 2,
            0 => 1,
            _ => 0,
        };
        let rt = |o: &Orta| o.en.map_or(0, |e| self.db.lsas[e].key.rt);
        (prio(a), rt(a)) > (prio(b), rt(b))
    }

    fn install_ext(&mut self, net: Net, new: Orta) {
        let Some(old) = self.rtf.get(&net) else {
            self.rtf.insert(net, new);
            return;
        };
        let pref = |o: &Orta| o.options & PREF != 0 && !self.db.c.rfc1583;
        let m2 = |o: &Orta| if o.ty == R_EXT2 { o.metric2 } else { 0 };
        let c = (old.ty.cmp(&new.ty))
            .then_with(|| m2(old).cmp(&m2(&new)))
            .then_with(|| pref(&new).cmp(&pref(old)))
            .then_with(|| old.metric1.cmp(&new.metric1));
        let newer = self.ext_prefer(&new, old);
        let merge = self.ecmp() > 0 && self.db.c.merge_external;
        let ecmp = self.ecmp();
        match c {
            Ordering::Greater => {
                self.rtf.insert(net, new);
            }
            Ordering::Equal if merge => {
                let Some(old) = self.rtf.get_mut(&net) else {
                    return;
                };
                if let (Some(a), Some(b)) = (&old.nhs, &new.nhs) {
                    old.nhs = Some(nh_merge(a, b, ecmp));
                }
                if old.tag != new.tag {
                    old.tag = 0;
                }
                if newer {
                    old.options = new.options;
                    old.rid = new.rid;
                    old.oa = new.oa;
                    old.en = new.en;
                }
            }
            Ordering::Equal if newer => {
                self.rtf.insert(net, new);
            }
            _ => {}
        }
    }

    /// 最长匹配,只看有路由的项。
    fn lookup(&self, a: IpAddr) -> Option<&Orta> {
        let max = if a.is_ipv4() { 32 } else { 128 };
        (0..=max)
            .rev()
            .find_map(|l| self.rtf.get(&rbird_bfd::ifs::net_of(a, l)?))
    }

    fn externals(&mut self) {
        let main = self.main_area();
        for i in 0..self.db.lsas.len() {
            let l = &self.db.lsas[i];
            if !is_external(l.key.ty) || l.key.rt == self.db.c.router_id {
                continue;
            }
            let x = parse_ext(self.v2(), self.af(), &l.hdr, &l.body);
            let Some(net) = x.net else {
                self.bad_prefix(i);
                continue;
            };
            if x.metric == LSINFINITY || x.opts & PX_NU != 0 || (self.db.c.vpn_pe && x.down) {
                continue;
            }
            let nssa = l.key.ty == T_NSSA;
            let oa = if nssa {
                match self.j.areas.iter().position(|a| a.id == l.key.domain) {
                    Some(a) => a,
                    None => continue,
                }
            } else {
                main
            };
            let Some(asbr) = self.rtr[oa]
                .get(&l.key.rt)
                .filter(|o| o.options & RT_E != 0)
            else {
                continue;
            };
            // 边界路由器只在带 P 位且区里有汇总时才用 NSSA 的默认路由
            if nssa
                && net.plen() == 0
                && self.j.areas.len() > 1
                && !(x.propagate && self.j.areas[oa].summary)
            {
                continue;
            }
            let (via, nhs) = match x.fwaddr {
                None => (asbr, asbr.nhs.clone()),
                Some(fw) => {
                    let Some(r) = self.lookup(fw) else { continue };
                    let ok = if nssa {
                        r.ty == R_INTRA && r.oa == oa
                    } else {
                        r.ty <= R_IA
                    };
                    // 落在配置的 stubnet 上的没有下一跳
                    let (true, Some(n)) = (ok, &r.nhs) else {
                        continue;
                    };
                    (r, Some(self.fix_device(n, fw)))
                }
            };
            let mut options = if self.epath_preferred(via) { PREF } else { 0 };
            if nssa {
                options |= NSSA | if x.propagate { PROP } else { 0 };
            }
            let new = Orta {
                ty: if x.ebit { R_EXT2 } else { R_EXT1 },
                options,
                metric1: via.metric1 + if x.ebit { 0 } else { x.metric },
                metric2: if x.ebit { x.metric } else { 0 },
                tag: x.tag,
                rid: l.key.rt,
                oa,
                voa: None,
                nhs,
                en: Some(i),
            };
            self.nodes[i].color = Color::In;
            self.install_ext(net, new);
        }
    }

    /// 把直连的下一跳换成经转发地址。
    fn fix_device(&self, n: &Nhs, gw: IpAddr) -> Nhs {
        if n.iter().all(|x| x.gw.is_some()) {
            return n.clone();
        }
        let conv = |x: &Nh| Nh {
            gw: x.gw.or(Some(gw)),
            onlink: false,
            ..*x
        };
        if self.ecmp() == 0 {
            return Nhs::from([Nh {
                gw: Some(gw),
                ..conv(&n[0])
            }]);
        }
        let pick = |dev: bool| -> Nhs {
            n.iter()
                .filter(|x| x.gw.is_none() == dev)
                .map(conv)
                .collect()
        };
        nh_merge(&pick(true), &pick(false), self.ecmp())
    }

    // ---- NSSA 转换与汇总 LSA ----

    fn wants_translate(&self, a: usize, bb: usize) -> bool {
        let oa = &self.j.areas[a];
        if oa.translator {
            return true;
        }
        !self.rtr[a].iter().any(|(r, o)| {
            if o.options & RT_B == 0 || self.rtr[bb].get(r).is_none_or(|b| b.options & RT_B == 0) {
                return false;
            }
            let Some(en) = self
                .db
                .find_rt(oa.id, o.rid)
                .filter(|e| self.nodes[*e].color == Color::In)
            else {
                return false;
            };
            be32(&self.db.lsas[en].body, 0) & RT_NT != 0 || self.db.c.router_id < o.rid
        })
    }

    fn abr2(&mut self) {
        let Some(bb) = self.backbone() else { return };
        let mut translate = vec![false; self.j.areas.len()];
        for (a, t) in translate.iter_mut().enumerate() {
            if self.j.areas[a].kind == AreaKind::Nssa {
                let w = self.wants_translate(a, bb);
                self.j.want_translate[a] = w;
                *t = w || self.j.areas[a].translating;
            }
        }
        for (net, o) in &self.rtf {
            if o.options & (NSSA | PROP) != NSSA | PROP {
                continue;
            }
            if let Some(r) = covering(&mut self.nets[o.oa].1, net) {
                if !r.active {
                    r.active = true;
                    self.area_nets.insert(r.cf.prefix);
                }
                let m = if o.ty == R_EXT1 {
                    o.metric1
                } else {
                    (o.metric2 + 1) | EXT3_EBIT
                };
                r.metric = r.metric.max(m);
            }
        }
        let all: BTreeSet<Net> = self.rtf.keys().chain(&self.area_nets).copied().collect();
        for net in all {
            self.check_sum_net(net);
            self.check_nssa(net, &translate);
        }
    }

    fn check_sum_net(&mut self, net: Net) {
        let mut anet = None;
        if self.area_nets.contains(&net) {
            // 默认路由已在 abr1() 处理
            if net.plen() == 0 {
                return;
            }
            anet = self.nets.iter().enumerate().find_map(|(a, n)| {
                let r = n.0.iter().find(|r| r.cf.prefix == net)?;
                Some((a, r.active && !r.cf.hidden, r.metric))
            });
        }
        let o = self.rtf.get(&net).cloned();
        for a in 0..self.j.areas.len() {
            let oa = &self.j.areas[a];
            let id = oa.id;
            let by_range = anet.filter(|(owner, usable, _)| {
                *usable
                    && *owner != a
                    && (oa.kind == AreaKind::Normal || oa.summary)
                    && !(self.j.areas[*owner].id == 0 && self.j.transit[a])
            });
            let metric = match (by_range, &o) {
                (Some((_, _, m)), _) => m,
                (None, Some(o)) if self.decide_sum(a, o, Some(&net)) => o.metric1,
                _ => continue,
            };
            self.j.origs.push(Orig::SumNet {
                area: id,
                net,
                metric,
            });
        }
    }

    /// RFC 3101 3.2:7 类转 5 类。
    fn check_nssa(&mut self, net: Net, translate: &[bool]) {
        // 本机引入了同一网段的外部路由时不转换
        if self.j.exported.contains(&net) {
            return;
        }
        if self.area_nets.contains(&net) {
            let r = self
                .nets
                .iter()
                .enumerate()
                .find_map(|(a, n)| Some((a, n.1.iter().find(|r| r.cf.prefix == net)?)));
            if let Some((a, r)) = r {
                if r.active && !r.cf.hidden && translate[a] {
                    self.j.origs.push(Orig::Ext {
                        area: None,
                        net,
                        metric: r.metric & METRIC_MASK,
                        ebit: r.metric & EXT3_EBIT != 0,
                        fwaddr: None,
                        tag: r.cf.tag,
                    });
                    return;
                }
            }
        }
        let Some(o) = self.rtf.get(&net) else { return };
        let Some(en) = o.en else { return };
        if o.options & NSSA == 0 || !translate[o.oa] {
            return;
        }
        let oa = o.oa;
        if covering(&mut self.nets[oa].1, &net).is_some() {
            return;
        }
        let l = &self.db.lsas[en];
        if l.key.ty != T_NSSA {
            return;
        }
        let x = parse_ext(self.v2(), self.af(), &l.hdr, &l.body);
        if x.opts & PX_NU != 0 || !x.propagate || x.fwaddr.is_none() {
            return;
        }
        self.j.origs.push(Orig::Ext {
            area: None,
            net,
            metric: x.metric,
            ebit: x.ebit,
            fwaddr: x.fwaddr,
            tag: x.tag,
        });
    }

    fn finish(&mut self) {
        for (a, n) in self.nets.iter().enumerate() {
            let id = self.j.areas[a].id;
            for (ext, l) in [(false, &n.0), (true, &n.1)] {
                let act = l.iter().filter(|r| r.active);
                self.j.active.extend(act.map(|r| (id, ext, r.cf.prefix)));
            }
        }
        self.j.keep = std::mem::take(&mut self.area_nets);
        for (net, o) in std::mem::take(&mut self.rtf) {
            match o.nhs {
                // 配置的 stubnet:不产生路由
                None => {
                    self.j.keep.insert(net);
                }
                Some(nhs) => {
                    let r = Route {
                        ty: o.ty,
                        metric1: o.metric1,
                        metric2: o.metric2,
                        tag: o.tag,
                        rid: o.rid,
                        nhs,
                    };
                    self.j.routes.push((net, r));
                }
            }
        }
    }
}

pub(crate) fn rid(v: u32) -> std::net::Ipv4Addr {
    v.into()
}
