//! 随机对照:同样的输入喂给路由表和一个简单的单线程实现,逐前缀比较结果。
//!
//! 参考实现逐行照 `nest/rt-table.c` 写,用 `Vec` 当链表,不做任何优化;比较的是整条路由链
//! (次序也要一样)、各通道对端看到的路由、统计数字。
mod common;
use common::*;
use rbird_bgp_types::select::BgpOps;
use rbird_core::*;
use rbird_rib::*;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[derive(Clone)]
struct R {
    src: RouteSrc,
    sender: ChannelId,
    proto: ProtoId,
    class: ProtoClass,
    attrs: RouteAttrs,
    filtered: bool,
    pflags: u8,
    stale: bool,
}

#[derive(Default, Clone, Debug, PartialEq)]
struct S {
    imp: u32,
    filt: u32,
    pref: u32,
    upd_ign: u32,
    upd_acc: u32,
    wd_ign: u32,
    wd_acc: u32,
}

struct Model {
    sorted: bool,
    /// 两张表。
    t: [BTreeMap<Net, Vec<R>>; 2],
    s: BTreeMap<ChannelId, S>,
    /// pipe:表 0 → 表 1 过滤,表 1 → 表 0 全收。
    pipe: bool,
    /// 开了 `import table` 的通道:过滤前的路由,(属性, 陈旧)。
    raw: BTreeMap<ChannelId, RawMap>,
    /// 停收新路由的通道。
    known_only: BTreeSet<ChannelId>,
}
type RawMap = BTreeMap<Net, Vec<(RouteSrc, RouteAttrs, bool)>>;

const PIPE: ProtoId = ProtoId(9);
const PRI: ChannelId = ChannelId(10);
const SEC: ChannelId = ChannelId(11);

fn view(r: &R) -> RouteView<'_> {
    RouteView {
        src: r.src,
        attrs: &r.attrs,
        dest: &r.attrs.dest,
        igp_metric: r.attrs.igp_metric,
        pflags: r.pflags,
    }
}
fn ops(c: ProtoClass) -> Box<dyn RouteOps> {
    match c {
        ProtoClass::Bgp => Box::new(BgpOps),
        ProtoClass::Ospf => Box::new(OspfOps),
        _ => Box::new(StaticOps),
    }
}
fn better(n: &R, o: Option<&R>) -> bool {
    let Some(o) = o.filter(|o| !o.filtered) else {
        return true;
    };
    if n.filtered {
        return false;
    }
    if n.attrs.preference != o.attrs.preference {
        return n.attrs.preference > o.attrs.preference;
    }
    if n.class != o.class {
        return n.class.rank() > o.class.rank();
    }
    ops(n.class).better(&view(n), &view(o))
}

fn pipe_export(a: &mut RouteAttrs) -> bool {
    if a.preference.is_multiple_of(5) {
        return false;
    }
    a.preference += 1;
    true
}

impl Model {
    fn st(&mut self, c: ChannelId) -> &mut S {
        self.s.entry(c).or_default()
    }

    fn recalc(
        &mut self,
        t: usize,
        net: Net,
        ch: ChannelId,
        proto: ProtoId,
        src: RouteSrc,
        new: Option<R>,
    ) {
        let list = self.t[t].entry(net).or_default().clone();
        let mut l = list.clone();
        let old_best = l.first().map(|r| r.src);
        let old_best_r = l.first().cloned();
        let i = l.iter().position(|r| r.src == src);
        let mut old = None;
        let mut pos = l.len();
        if let Some(i) = i {
            if l[i].proto != proto {
                return;
            }
            if let Some(n) = &new {
                if l[i].attrs == n.attrs && l[i].filtered == n.filtered {
                    self.t[t].get_mut(&net).unwrap()[i].stale = false;
                    if !n.filtered {
                        self.st(ch).upd_ign += 1;
                    }
                    return;
                }
            }
            old = Some(l.remove(i));
            pos = i;
        }
        if old.is_none() && new.is_none() {
            self.st(ch).wd_ign += 1;
            return;
        }
        let ok = |r: &Option<R>| r.as_ref().is_some_and(|r| !r.filtered);
        let (new_ok, old_ok) = (ok(&new), ok(&old));
        let s = self.st(ch);
        if new_ok {
            s.upd_acc += 1
        } else if old_ok {
            s.wd_acc += 1
        } else {
            s.wd_ign += 1
        }
        if new.is_some() {
            *(if new_ok { &mut s.imp } else { &mut s.filt }) += 1;
        }
        if old.is_some() {
            *(if old_ok { &mut s.imp } else { &mut s.filt }) -= 1;
        }
        let mut new = new;
        if self.sorted {
            if let Some(n) = new.clone() {
                let from = match (&old, pos) {
                    (Some(_), p) if p > 0 && !better(&n, Some(&l[p - 1])) => p,
                    _ => 0,
                };
                let at = (from..l.len())
                    .find(|&k| better(&n, Some(&l[k])))
                    .unwrap_or(l.len());
                l.insert(at, n);
            }
        } else {
            let mut force = false;
            let key = new.as_ref().or(old.as_ref()).unwrap();
            let f = ops(key.class);
            if [&new, &old]
                .iter()
                .any(|r| r.as_ref().is_some_and(|r| f.needs_recalculate(&r.attrs)))
            {
                let valid = l.iter().take_while(|r| !r.filtered).count();
                let copy = (l.clone(), new.clone(), old.clone());
                let mut vs: Vec<_> = copy.0[..valid].iter().map(view).collect();
                let (mut n, mut o) = (copy.1.as_ref().map(view), copy.2.as_ref().map(view));
                let b = old_best_r.as_ref().map(view);
                force = f.recalculate(&mut vs, n.as_mut(), o.as_mut(), b.as_ref());
                for (r, v) in l.iter_mut().zip(&vs) {
                    r.pflags = v.pflags;
                }
                if let (Some(r), Some(v)) = (&mut new, &n) {
                    r.pflags = v.pflags;
                }
                if let (Some(r), Some(v)) = (&mut old, &o) {
                    r.pflags = v.pflags;
                }
            }
            // 旧的最优还在不在、现在什么样
            let removed_best = old.is_some() && old.as_ref().map(|o| o.src) == old_best;
            let best_now = if removed_best {
                old.clone()
            } else {
                l.first().cloned()
            };
            if !force && new.as_ref().is_some_and(|n| better(n, best_now.as_ref())) {
                l.insert(0, new.clone().unwrap());
            } else if force || removed_best {
                if let Some(n) = new.clone() {
                    l.insert(pos.min(l.len()), n);
                }
                if !l.is_empty() {
                    let mut b = 0;
                    for k in 1..l.len() {
                        if better(&l[k], Some(&l[b])) {
                            b = k;
                        }
                    }
                    let r = l.remove(b);
                    l.insert(0, r);
                }
            } else if let Some(n) = new.clone() {
                l.insert(pos.min(l.len()), n);
            }
        }
        let best = l.first().filter(|r| !r.filtered).map(|r| (r.src, r.sender));
        let before = old_best_r
            .filter(|r| !r.filtered)
            .map(|r| (r.src, r.sender));
        let same = best == before && old.as_ref().map(|o| o.src) != best.map(|b| b.0);
        if !same {
            if let Some(b) = best {
                self.st(b.1).pref += 1;
            }
            if let Some(b) = before {
                self.st(b.1).pref -= 1;
            }
        }
        self.t[t].insert(net, l);
        if self.pipe && (new_ok || old_ok) {
            self.pipe(t, net, new.filter(|_| new_ok), old.filter(|_| old_ok));
        }
    }

    /// `rte_update_in()`;返回假就不进主表。
    fn raw_update(&mut self, ch: ChannelId, n: Net, src: RouteSrc, a: Option<&RouteAttrs>) -> bool {
        let known_only = self.known_only.contains(&ch);
        let Some(raw) = self.raw.get_mut(&ch) else {
            return true; // 没开的,停收在 `apply` 里判
        };
        let l = raw.entry(n).or_default();
        let i = l.iter().position(|r| r.0 == src);
        match (a, i) {
            (None, None) => {
                self.st(ch).wd_ign += 1;
                return false;
            }
            (None, Some(i)) => {
                l.remove(i);
            }
            (Some(_), None) if known_only => return false,
            (Some(a), None) => l.push((src, a.clone(), false)),
            (Some(a), Some(i)) if l[i].1 == *a => {
                let stale = std::mem::take(&mut l[i].2);
                if !stale {
                    self.st(ch).upd_ign += 1;
                }
                return stale;
            }
            (Some(a), Some(i)) => l[i] = (src, a.clone(), false),
        }
        true
    }

    /// `rte_update2()`:过滤,然后进主表。
    #[allow(clippy::too_many_arguments)]
    fn apply(
        &mut self,
        t: usize,
        n: Net,
        ch: ChannelId,
        class: ProtoClass,
        src: RouteSrc,
        a: Option<RouteAttrs>,
        variant: u32,
    ) {
        let proto = ProtoId(ch.0);
        let mut r = None;
        if let Some(mut a) = a {
            let ok = import_rule(&mut a, variant);
            a.ext.normalize();
            // 编号为偶数的通道保留被过滤的
            if ok || ch.0.is_multiple_of(2) {
                r = Some(R {
                    src,
                    sender: ch,
                    proto,
                    class,
                    attrs: a,
                    filtered: !ok,
                    pflags: 0,
                    stale: false,
                });
            } else if self.t[t].get(&n).is_none_or(|l| l.is_empty()) {
                return;
            }
        }
        if r.is_some() && self.known_only.contains(&ch) && !self.raw.contains_key(&ch) {
            let l = self.t[t].get(&n);
            if !l.is_some_and(|l| l.iter().any(|x| x.src == src)) {
                return;
            }
        }
        self.recalc(t, n, ch, proto, src, r);
    }

    /// 过载丢弃:有别的可达路由的、以及被过滤的,两张表一起丢。
    fn shed(&mut self, t: usize, ch: ChannelId) {
        self.known_only.insert(ch);
        for n in self.t[t].keys().copied().collect::<Vec<_>>() {
            let l = self.t[t][&n].clone();
            let other = l.iter().any(|r| !r.filtered && r.sender != ch);
            for r in l.iter().filter(|r| r.sender == ch && (other || r.filtered)) {
                self.recalc(t, n, ch, r.proto, r.src, None);
            }
        }
        let main = &self.t[t];
        for (n, l) in self.raw.get_mut(&ch).into_iter().flatten() {
            l.retain(|r| {
                main.get(n)
                    .is_some_and(|m| m.iter().any(|x| x.src == r.0 && x.sender == ch))
            });
        }
    }

    fn pipe(&mut self, t: usize, net: Net, new: Option<R>, old: Option<R>) {
        let to = if t == 0 { SEC } else { PRI };
        let src = new.as_ref().or(old.as_ref()).unwrap().src;
        let mut pass = new.filter(|r| r.proto != PIPE);
        if let (0, Some(r)) = (t, &mut pass) {
            if !pipe_export(&mut r.attrs) {
                pass = None;
            }
        }
        let had = self.t[1 - t]
            .get(&net)
            .is_some_and(|l| l.iter().any(|r| r.src == src && r.sender == to));
        if pass.is_none() && !had {
            return;
        }
        let r = pass.map(|r| R {
            sender: to,
            proto: PIPE,
            pflags: 0,
            stale: false,
            ..r
        });
        let was = std::mem::replace(&mut self.pipe, false);
        self.recalc(1 - t, net, to, PIPE, src, r);
        self.pipe = was;
    }
}

fn bgp_peer(id: u32, det: bool, internal: bool) -> PeerRef {
    PeerRef(Arc::new(BgpPeer {
        proto: ProtoId(id),
        remote_ip: std::net::Ipv4Addr::from(0xc000_0200 + id).into(),
        iface: IfIndex(0),
        local_as: 64496,
        remote_as: 64500 + id,
        confederation: 0,
        remote_id: RouterId(id % 3), // 故意有相同的
        rr_cluster_id: 0,
        is_internal: internal,
        is_interior: internal,
        rr_client: false,
        rs_client: false,
        default_local_pref: 100,
        default_med: 0,
        compare_path_lengths: true,
        med_metric: false,
        igp_metric: true,
        prefer_older: false,
        deterministic_med: det,
    }))
}

fn rand_attrs(g: &mut Rng, class: ProtoClass, peer: Option<&PeerRef>) -> RouteAttrs {
    let pref = 100 + g.below(3) as u16;
    let gw = std::net::Ipv4Addr::from(0xc633_6400 + g.below(4) as u32).into();
    let mut a = RouteAttrs::new(RtsSource::Static, Dest::via(gw, IfIndex(1)), pref);
    match class {
        ProtoClass::Bgp => {
            a.source = RtsSource::Bgp;
            a.bgp = peer.cloned();
            a.igp_metric = g.below(2) as u32;
            let n = 1 + g.below(2) as u8;
            let mut p = vec![2, n];
            for _ in 0..n {
                p.extend((64500 + g.below(2) as u32).to_be_bytes());
            }
            a.put(
                AttrCode::BGP_ORIGIN,
                AttrFlags(0x40),
                AttrRef::U32(g.below(2) as u32),
            );
            a.put(AttrCode::BGP_AS_PATH, AttrFlags(0x40), AttrRef::AsPath(&p));
            a.put(
                AttrCode::BGP_MED,
                AttrFlags(0x80),
                AttrRef::U32(g.below(3) as u32),
            );
        }
        ProtoClass::Ospf => {
            a.source =
                [RtsSource::Ospf, RtsSource::OspfExt1, RtsSource::OspfExt2][g.below(3) as usize];
            a.put(
                AttrCode::OSPF_METRIC1,
                AttrFlags::NONE,
                AttrRef::U32(g.below(3) as u32),
            );
            a.put(
                AttrCode::OSPF_METRIC2,
                AttrFlags::NONE,
                AttrRef::U32(g.below(3) as u32),
            );
        }
        _ => a.put(
            AttrCode::IGP_METRIC,
            AttrFlags::NONE,
            AttrRef::U32(g.below(3) as u32),
        ),
    }
    a
}

/// 入方向过滤器:按属性拒绝一部分,改一部分。
fn import_rule(a: &mut RouteAttrs, variant: u32) -> bool {
    if !variant.is_multiple_of(2) {
        a.preference = 200 - a.preference % 7;
        return a.igp_metric == 0;
    }
    if a.preference == 102 && a.igp_metric == 1 {
        // 先改再拒绝:留下来的是改过的
        a.preference = 103;
        return false;
    }
    if a.preference == 101 {
        a.set(AttrCode::custom(1), AttrFlags::NONE, &AttrValue::U32(7));
    }
    true
}

fn in_filter(variant: u32) -> FilterSpec {
    let name = ["import0", "import1"][variant as usize % 2];
    filter(name, move |_, r| {
        let mut a = (*r.attrs).clone();
        let ok = import_rule(&mut a, variant);
        if a != *r.attrs {
            r.attrs = Arc::new(a);
        }
        ok
    })
}

/// 送出攒着的;一半时候走当场处理的路,其中有时忘了处理。
fn send(im: &mut Importer, owed: &mut Owed, g: &mut Rng) {
    if g.chance(50) {
        im.flush_direct(owed);
        if g.chance(80) {
            owed.settle();
        }
    }
    im.flush_wait();
}

fn run(seed: u64, shards: usize, sorted: bool, pipe: bool, det: bool, steps: usize) {
    let g = &mut Rng(seed * 2_654_435_761 + 1);
    let tuning = Tuning {
        inbox_limit: 64,
        import_batch: 1 + g.below(8) as usize,
        export_window: 1 + g.below(3) as u32,
        export_batch: 1 + g.below(16) as usize,
        quantum: 1 + g.below(16) as usize,
        direct: [0, 2, 64][g.below(3) as usize],
        // 一到就压,或者从头到尾都不压
        pack_after: [0, 0, 1000][g.below(3) as usize],
        max_missing: 5,
    };
    let (rib, _) = rib(shards, tuning);
    for (t, n) in [(T0, "a"), (T1, "b")] {
        let mut c = TableConfig::new(n, NetType::Ip4);
        c.sorted = sorted;
        rib.create_table(t, c).unwrap();
    }
    let mut m = Model {
        sorted,
        t: Default::default(),
        s: BTreeMap::new(),
        pipe,
        raw: BTreeMap::new(),
        known_only: BTreeSet::new(),
    };
    // 各通道的对端眼下宣告着什么:恢复接收后由它重发
    let mut truth: [BTreeMap<(Net, u32), RouteAttrs>; 5] = Default::default();
    // 刷新开始时宣告着、之后还没重新出现的
    let mut unsent: [BTreeSet<(Net, u32)>; 5] = Default::default();
    let mut variant = [0u32; 5];
    if pipe {
        rib.add_proto(PIPE, "pipe", ProtoClass::Pipe);
        rib.open_pipe(PipeConfig {
            proto: PIPE,
            router_id: RouterId(0),
            primary: PRI,
            primary_table: T0,
            peer: SEC,
            peer_table: T1,
            import: FilterSpec::Accept,
            export: filter("pipe", |_, r| pipe_export(Arc::make_mut(&mut r.attrs))),
            import_limit: None,
            export_limit: None,
            trace_routes: false,
            trace_filters: false,
        })
        .unwrap();
    }
    // 通道 1..=5:三个 BGP、一个 OSPF、一个静态;5 号接在表 1
    let classes = [
        ProtoClass::Bgp,
        ProtoClass::Bgp,
        ProtoClass::Bgp,
        ProtoClass::Ospf,
        ProtoClass::Static,
    ];
    let mut owed = rib.owed();
    let mut im = Vec::new();
    let mut peers = Vec::new();
    for (k, c) in classes.iter().enumerate() {
        let id = k as u32 + 1;
        rib.add_proto(ProtoId(id), &format!("p{id}"), *c);
        let t = if id == 5 { T1 } else { T0 };
        let mut cfg = ChannelConfig::new(ChannelId(id), ProtoId(id), "ipv4", t);
        cfg.keep_filtered = id.is_multiple_of(2);
        cfg.in_filter = in_filter(0);
        // 1、2 号开 `import table`
        cfg.import_table = seed.is_multiple_of(2) && id <= 2;
        if cfg.import_table {
            m.raw.insert(ChannelId(id), RawMap::new());
        }
        im.push(rib.open_channel(cfg).unwrap().importer());
        peers.push((*c == ProtoClass::Bgp).then(|| bgp_peer(id, det && id != 3, id == 2)));
    }
    let out = |a: &RouteAttrs| a.preference != 100 || a.igp_metric == 0;
    let mut ex = Vec::new();
    for (k, mode) in [ExportMode::Optimal, ExportMode::Any, ExportMode::Accepted]
        .into_iter()
        .enumerate()
    {
        if mode == ExportMode::Accepted && !sorted {
            continue;
        }
        let id = 20 + k as u32;
        rib.add_proto(ProtoId(id), "out", ProtoClass::Static);
        let mut cfg = ChannelConfig::new(ChannelId(id), ProtoId(id), "ipv4", T0);
        cfg.mode = mode;
        cfg.out_filter = filter("out", move |_, r| out(&r.attrs));
        let mut e = rib.open_channel(cfg).unwrap().exporter(no_waker());
        e.start();
        ex.push((mode, e, Peer::default()));
    }

    let nets: Vec<Net> = (0..12).map(|k| net(&format!("10.0.{k}.0/24"))).collect();
    rib.settle(); // pipe 的首次下发先做完,统计才对得上
    for step in 0..steps {
        let k = g.below(5) as usize;
        let (ch, proto) = (ChannelId(k as u32 + 1), ProtoId(k as u32 + 1));
        let t = (k == 4) as usize;
        match g.below(100) {
            0 => {
                // 刷新:开始之后只重发一部分,结束时其余的删掉
                im[k].op(ChannelOp::RefreshBegin);
                unsent[k] = truth[k].keys().copied().collect();
                send(&mut im[k], &mut owed, g);
                for l in m.raw.get_mut(&ch).into_iter().flat_map(|x| x.values_mut()) {
                    l.iter_mut().for_each(|r| r.2 = true);
                }
                for l in m.t[t].values_mut() {
                    l.iter_mut()
                        .filter(|r| r.sender == ch)
                        .for_each(|r| r.stale = true);
                }
            }
            1 | 2 => {
                let flush = g.chance(30);
                im[k].op(if flush {
                    ChannelOp::Flush
                } else {
                    ChannelOp::RefreshEnd
                });
                im[k].flush_wait(); // 收件箱满时 `op` 会留在句柄里
                rib.settle();
                for l in m.raw.get_mut(&ch).into_iter().flat_map(|x| x.values_mut()) {
                    l.retain(|r| !flush && !r.2);
                }
                // 没在这一轮重发的、会话断开的,对端不再宣告
                truth[k].retain(|(n, p), _| !flush && !unsent[k].contains(&(*n, *p)));
                unsent[k].clear();
                for n in &nets {
                    let gone: Vec<RouteSrc> = m.t[t]
                        .get(n)
                        .into_iter()
                        .flatten()
                        .filter(|r| r.sender == ch && (flush || r.stale))
                        .map(|r| r.src)
                        .collect();
                    for s in gone {
                        m.recalc(t, *n, ch, proto, s, None);
                    }
                }
            }
            3 | 4 if m.raw.contains_key(&ch) => {
                // 换过滤器,从 `import table` 重放
                variant[k] += 1;
                let mut c = (*rib.channel_config(ch).unwrap()).clone();
                c.in_filter = in_filter(variant[k]);
                assert!(rib.reconfigure_channel(c).unwrap().import);
                assert!(im[k].start_reload());
                while im[k].step_reload() {}
                send(&mut im[k], &mut owed, g);
                for (n, l) in m.raw[&ch].clone() {
                    for (src, a, stale) in l {
                        if !stale {
                            m.apply(t, n, ch, classes[k], src, Some(a), variant[k]);
                        }
                    }
                }
            }
            5 => {
                if m.known_only.remove(&ch) {
                    // 恢复:对端把现在宣告着的原样重发一遍
                    // 开关是立即生效的,先让还排着的按"停收"处理完,才和模型同步
                    rib.settle();
                    rib.set_intake(ch, Intake::Open);
                    unsent[k].clear();
                    for ((n, p), a) in truth[k].clone() {
                        let src = im[k].source(p);
                        im[k].update(RouteUpdate {
                            net: n,
                            src,
                            attrs: Some(Arc::new(a.clone())),
                        });
                        if m.raw_update(ch, n, src, Some(&a)) {
                            m.apply(t, n, ch, classes[k], src, Some(a), variant[k]);
                        }
                    }
                    send(&mut im[k], &mut owed, g);
                    rib.settle();
                    // 一条不少:开了 `import table` 的直接看那边
                    if let Some(raw) = m.raw.get(&ch) {
                        assert_eq!(raw.values().map(Vec::len).sum::<usize>(), truth[k].len());
                    }
                } else {
                    rib.settle();
                    rib.shed(ch);
                    rib.settle();
                    m.shed(t, ch);
                }
            }
            x => {
                let n = nets[g.below(12) as usize];
                let p = g.below(3) as u32;
                let src = im[k].source(p);
                let a = (x < 75).then(|| rand_attrs(g, classes[k], peers[k].as_ref()));
                unsent[k].remove(&(n, p));
                match &a {
                    Some(a) => truth[k].insert((n, p), a.clone()),
                    None => truth[k].remove(&(n, p)),
                };
                im[k].update(RouteUpdate {
                    net: n,
                    src,
                    attrs: a.clone().map(Arc::new),
                });
                send(&mut im[k], &mut owed, g);
                if m.raw_update(ch, n, src, a.as_ref()) {
                    m.apply(t, n, ch, classes[k], src, a, variant[k]);
                }
            }
        }
        if g.chance(10) {
            for (_, e, p) in &mut ex {
                let mut v = Vec::new();
                e.poll(1 + g.below(20) as usize, &mut v);
                p.apply(v);
            }
        }
        if g.chance(1) {
            ex[0].1.refeed();
        }
        if step % 97 == 0 || step + 1 == steps {
            check(&rib, &m, seed, step, &mut ex, &out);
        }
    }
}

fn check(
    rib: &Rib,
    m: &Model,
    seed: u64,
    step: usize,
    ex: &mut [(ExportMode, Exporter, Peer)],
    out: &dyn Fn(&RouteAttrs) -> bool,
) {
    rib.settle();
    let at = format!("种子 {seed} 第 {step} 步");
    for (t, id) in [(0, T0), (1, T1)] {
        let mut have: BTreeMap<Net, Vec<Route>> = dump(rib, id);
        let q = Query {
            filtered: true,
            ..Query::all(id)
        };
        for n in rib.query(q).unwrap() {
            have.entry(n.net)
                .or_default()
                .extend(n.routes.into_iter().map(|r| r.route));
        }
        for (n, l) in &m.t[t] {
            let h = have.remove(n).unwrap_or_default();
            // 有效的在前、按次序;被过滤的另外比
            let order = |f: bool| {
                l.iter()
                    .filter(move |r| r.filtered == f)
                    .map(|r| (r.src, r.sender, &r.attrs))
            };
            let want: Vec<_> = order(false).chain(order(true)).collect();
            let got: Vec<_> = h.iter().map(|r| (r.src, r.sender, &*r.attrs)).collect();
            let short = |v: &[(RouteSrc, ChannelId, &RouteAttrs)]| -> Vec<(u32, u16)> {
                v.iter().map(|x| (x.0.global, x.2.preference)).collect()
            };
            assert_eq!(short(&got), short(&want), "{at} 表 {t} {n}");
            assert_eq!(got, want, "{at} 表 {t} {n}");
        }
        assert!(have.is_empty(), "{at} 多出 {have:?}");
        // 显示用的标志位(组内落选)
        for n in rib.query(Query::all(id)).unwrap() {
            let got: Vec<_> = n.routes.iter().map(|r| r.pflags).collect();
            let l = m.t[t][&n.net].iter().filter(|r| !r.filtered);
            assert_eq!(
                got,
                l.map(|r| r.pflags).collect::<Vec<_>>(),
                "{at} 表 {t} {}",
                n.net
            );
        }
    }
    for (ch, raw) in &m.raw {
        let q = Query {
            store: Store::Import(*ch),
            ..Query::all(T0)
        };
        assert_eq!(
            rib.query_count(q.clone()).shown as usize,
            raw.values().map(Vec::len).sum::<usize>()
        );
        for n in rib.query(q).unwrap() {
            let got: Vec<_> = n
                .routes
                .iter()
                .map(|r| (r.route.src, &*r.route.attrs))
                .collect();
            let want: Vec<_> = raw[&n.net].iter().map(|r| (r.0, &r.1)).collect();
            assert_eq!(got, want, "{at} import table {}", n.net);
        }
    }
    for (ch, s) in &m.s {
        let g = rib.channel_stats(*ch).unwrap();
        let g = S {
            imp: g.imp_routes,
            filt: g.filt_routes,
            pref: g.pref_routes,
            upd_ign: g.imp_updates_ignored,
            upd_acc: g.imp_updates_accepted,
            wd_ign: g.imp_withdraws_ignored,
            wd_acc: g.imp_withdraws_accepted,
        };
        assert_eq!(&g, s, "{at} 通道 {ch:?}");
    }
    for (mode, e, p) in ex {
        p.apply(collect(rib, e));
        let mut want: Vec<((Net, u32), RouteAttrs)> = Vec::new();
        for (n, l) in &m.t[0] {
            let v = l.iter().filter(|r| !r.filtered);
            match mode {
                ExportMode::Optimal => want.extend(
                    v.take(1)
                        .filter(|r| out(&r.attrs))
                        .map(|r| ((*n, 0), r.attrs.clone())),
                ),
                ExportMode::Accepted => want.extend(
                    v.filter(|r| out(&r.attrs))
                        .take(1)
                        .map(|r| ((*n, 0), r.attrs.clone())),
                ),
                _ => want.extend(
                    v.filter(|r| out(&r.attrs))
                        .map(|r| ((*n, r.src.global), r.attrs.clone())),
                ),
            }
        }
        want.sort_by_key(|x| x.0);
        let got: Vec<_> = p
            .have
            .iter()
            .map(|(k, r)| (*k, (*r.attrs).clone()))
            .collect();
        for (g, w) in got.iter().zip(&want) {
            assert_eq!(g, w, "{at} 导出 {mode:?}");
        }
        assert_eq!(got.len(), want.len(), "{at} 导出 {mode:?}");
        assert_eq!(
            rib.channel_stats(e.channel()).unwrap().exp_routes as usize,
            p.have.len()
        );
    }
}

fn many(sorted: bool, pipe: bool, det: bool) {
    let n: u64 = std::env::var("MODEL_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(24);
    let from: u64 = std::env::var("MODEL_FROM")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    for seed in from..=n {
        run(seed, 1 + (seed % 5) as usize, sorted, pipe, det, 600);
    }
}

#[test]
fn plain() {
    many(false, false, false);
}
#[test]
fn deterministic_med() {
    many(false, false, true);
}
#[test]
fn sorted_table() {
    many(true, false, false);
}
#[test]
fn with_pipe() {
    many(false, true, false);
}
#[test]
fn with_pipe_and_med() {
    many(false, true, true);
}
