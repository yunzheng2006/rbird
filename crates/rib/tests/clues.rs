//! 分片凭线索就地挡下,与每条都送过去、由收方跑过滤器拒绝,结果必须一模一样:各订阅手里的路由、
//! 每次取到的变化(含撤销)、各项计数、pipe 对端表里的内容。
//!
//! 同一串随机操作跑两遍,过滤器的行为完全相同,只是一遍说得出线索、一遍说不出。

mod common;
use common::*;
use rbird_core::*;
use rbird_rib::*;
use std::any::Any;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};
use std::sync::Arc;

const SUBS: usize = 6;
const NETS: u64 = 40;

struct Own(Vec<(u32, u8)>);
impl ClueSet for Own {
    fn has(&self, n: &Net) -> bool {
        matches!(n, Net::Ip4(p) if self.0.iter().any(|x| p.bits() >> 8 & 0xff == x.0 && p.plen() >= x.1))
    }
}

/// 沾了线索的才往下看;往下看的结果还随别的变(相当于 ROA、度量)。
struct Few {
    clues: Vec<Clue>,
    salt: u32,
    mood: Arc<AtomicBool>,
    tell: bool,
    ran: Arc<AtomicU32>,
}
impl RouteFilter for Few {
    fn run(&self, _: &FilterCtx<'_>, r: &mut Route) -> Verdict {
        self.ran.fetch_add(1, Relaxed);
        if !self.clues.iter().any(|c| c.hits(&r.net, &r.attrs.ext)) {
            return Verdict::Reject;
        }
        if (r.attrs.preference as u32 + self.salt).is_multiple_of(3) && !self.mood.load(Relaxed) {
            return Verdict::Reject;
        }
        let a = Arc::make_mut(&mut r.attrs);
        a.put(AttrCode::BGP_MED, AttrFlags(0x80), AttrRef::U32(self.salt));
        Verdict::Accept
    }
    fn same(&self, _: &dyn RouteFilter) -> bool {
        false
    }
    fn as_any(&self) -> &dyn Any {
        self
    }
    fn name(&self) -> &str {
        "few"
    }
    fn clues(&self, v6: bool) -> Option<Vec<Clue>> {
        (self.tell && !v6).then(|| self.clues.clone())
    }
}

/// 带 (0,99) 的由协议拒绝,与过滤器拒绝分开计数。
struct Proto(ProtoId);
fn banned(a: &RouteAttrs) -> bool {
    matches!(a.get(AttrCode::BGP_COMMUNITY), Some(AttrRef::Clist(l)) if l.contains(&99))
}
impl ExportPolicy for Proto {
    fn preexport(&self, r: &Route) -> PreExport {
        match r.src.proto == self.0 || banned(&r.attrs) {
            true => PreExport::Reject,
            false => PreExport::Process,
        }
    }
    fn never(&self, src: ProtoId, _: Option<&PeerRef>) -> bool {
        src == self.0
    }
    fn passes(&self, _: ProtoId, a: &RouteAttrs) -> bool {
        !banned(a)
    }
}

fn run(seed: u64, shards: usize, tell: bool, steps: u32) -> (Vec<String>, u32) {
    let t = Tuning {
        // 收方久不来取也不会被挡住,两遍的合并才一样
        export_window: 1 << 20,
        ..Tuning::default()
    };
    let (rib, _) = rib(shards, t);
    let table = |id, n: &str| {
        rib.create_table(id, TableConfig::new(n, NetType::Ip4))
            .unwrap();
    };
    table(T0, "main");
    table(T1, "other");
    table(TableId(2), "igp");
    let mut r = Rng(seed);
    let (mood, ran) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicU32::new(0)),
    );
    let sets: Vec<Arc<dyn ClueSet>> =
        [vec![(1, 24), (2, 24)], vec![(3, 25)], vec![(5, 0), (1, 26)]]
            .into_iter()
            .map(|v| Arc::new(Own(v)) as Arc<dyn ClueSet>)
            .collect();
    let few = |r: &mut Rng| {
        let clues = (0..r.below(4))
            .map(|_| match r.below(3) {
                0 => Clue::Set(sets[r.below(3) as usize].clone()),
                1 => Clue::Community(AttrCode::BGP_COMMUNITY, r.below(4) as u32),
                _ => Clue::Net(nth(r.below(NETS))),
            })
            .collect();
        FilterSpec::Filter(Arc::new(Few {
            clues,
            salt: r.below(5) as u32,
            mood: mood.clone(),
            tell,
            ran: ran.clone(),
        }))
    };
    let open = |id: u32, t: TableId, class, f: &dyn Fn(&mut ChannelConfig)| {
        rib.add_proto(ProtoId(id), &format!("p{id}"), class);
        let mut c = ChannelConfig::new(ChannelId(id), ProtoId(id), "ipv4", t);
        f(&mut c);
        (rib.open_channel(c.clone()).unwrap(), c)
    };
    let mut igp = open(50, TableId(2), ProtoClass::Static, &|_| {})
        .0
        .importer();
    // 前几个既收又发:自己发来的不送回去
    let mut subs = Vec::new();
    for k in 0..SUBS as u32 {
        let f = few(&mut r);
        let (ch, cfg) = open(k + 1, T0, ProtoClass::Bgp, &|c| {
            c.policy = Arc::new(Proto(ProtoId(k + 1)));
            c.out_filter = f.clone();
        });
        let e = ch.exporter(Arc::new(|| {}));
        subs.push((ch.importer(), e, cfg, Peer::default(), false));
    }
    rib.add_proto(ProtoId(60), "pipe", ProtoClass::Pipe);
    let mut pipe = PipeConfig {
        proto: ProtoId(60),
        router_id: RouterId(1),
        primary: ChannelId(60),
        primary_table: T0,
        peer: ChannelId(61),
        peer_table: T1,
        import: FilterSpec::Reject,
        export: few(&mut r),
        import_limit: None,
        export_limit: None,
        trace_routes: false,
        trace_filters: false,
    };
    rib.open_pipe(pipe.clone()).unwrap();
    rib.settle();
    let mut log = Vec::new();
    for step in 0..steps {
        let what = r.below(40);
        // 送过去的那一遍要等收方来取才过滤、计数,所以换规矩、停下、核对计数之前先取干净。
        // 就地挡下的当场就按当时的规矩定了,官方也是
        let all = matches!(what, 29..=32 | 35) || step % 16 == 0;
        if all {
            rib.settle();
            for (k, s) in subs.iter_mut().enumerate() {
                take(&mut log, step, k, &mut s.1, &mut s.3);
            }
        }
        if step % 16 == 0 {
            for id in (1..=SUBS as u32).chain([60, 61]) {
                let st = rib.channel_stats(ChannelId(id)).unwrap();
                log.push(format!("{step} 通道 {id} {st:?}"));
            }
            let t1 = dump(&rib, T1);
            let attrs = |v: &Vec<Route>| v.iter().map(|r| r.attrs.clone()).collect::<Vec<_>>();
            let t1: Vec<_> = t1.iter().map(|(n, v)| (n, attrs(v))).collect();
            log.push(format!("{step} 对端表 {t1:?}"));
        }
        match what {
            0..=19 => {
                let k = r.below(SUBS as u64) as usize;
                let mut a = attrs(
                    100 + r.below(4) as u16,
                    &format!("198.51.100.{}", 1 + r.below(3)),
                );
                a.source = RtsSource::Bgp;
                let l: Vec<u32> = (0..4).chain([99]).filter(|_| r.below(5) == 0).collect();
                if !l.is_empty() {
                    a.put(AttrCode::BGP_COMMUNITY, AttrFlags(0xc0), AttrRef::Clist(&l));
                }
                if r.below(3) == 0 {
                    a.dest = Dest::None;
                    a.recursive = Some(Arc::new(Recursive {
                        table: TableId(2),
                        via: format!("203.0.113.{}", r.below(3)).parse().unwrap(),
                        ll: None,
                        labels: Default::default(),
                        flow: None,
                    }));
                }
                let n = nth(r.below(NETS));
                put(&mut subs[k].0, n, Some(a));
            }
            20..=28 => {
                let (k, n) = (r.below(SUBS as u64) as usize, nth(r.below(NETS)));
                put(&mut subs[k].0, n, None);
            }
            29 | 30 => {
                // 换过滤器;有时像 `configure soft`,不重新下发
                let f = few(&mut r);
                let again = r.below(3) > 0;
                let s = &mut subs[r.below(SUBS as u64) as usize];
                s.2.out_filter = f;
                rib.reconfigure_channel(s.2.clone(), true).unwrap();
                rib.settle();
                if again {
                    s.1.refeed();
                }
            }
            31 => {
                pipe.export = few(&mut r);
                // 有时像 `configure soft`,不重灌
                let c = rib.reconfigure_pipe(pipe.clone()).unwrap();
                if r.below(3) > 0 {
                    rib.reload_pipe(pipe.proto, c.import, c.export);
                }
            }
            32 => {
                // 相当于 ROA 变了:用得着的都重新过一遍
                mood.fetch_xor(true, Relaxed);
                subs.iter_mut().for_each(|s| s.1.refeed());
                rib.reload_pipe(pipe.proto, false, true);
            }
            33 | 34 => {
                let n = format!("203.0.113.{}/32", r.below(3));
                let a = (r.below(4) > 0)
                    .then(|| attrs(100, &format!("198.51.100.{}", 10 + r.below(3))));
                put(&mut igp, net(&n), a);
            }
            35 => {
                let s = &mut subs[r.below(SUBS as u64) as usize];
                match s.4 {
                    true => {
                        s.1.stop();
                        s.3 = Peer::default();
                    }
                    false => s.1.start(),
                }
                s.4 = !s.4;
            }
            _ => {}
        }
        rib.settle();
        // 有的久不来取:排着的批里可能有后来不要了的
        for (k, s) in subs.iter_mut().enumerate() {
            if r.below(3) == 0 {
                take(&mut log, step, k, &mut s.1, &mut s.3);
            }
        }
    }
    (log, ran.load(Relaxed))
}

/// 取干净,记下取到了什么。
fn take(log: &mut Vec<String>, step: u32, k: usize, e: &mut Exporter, p: &mut Peer) {
    let mut v = Vec::new();
    while e.poll(1 << 20, &mut v) {}
    let show = |e: &ExportEvent| match e {
        ExportEvent::Route(c) => {
            let a = c.new.as_ref().map(|r| (r.src.global, r.attrs.clone()));
            format!("{} {a:?}", c.net)
        }
        e => format!("{e:?}"),
    };
    let mut l: Vec<String> = v.iter().map(show).collect();
    // 各分片的先后不一定
    l.sort();
    if !l.is_empty() {
        log.push(format!("{step} 订阅 {k} {l:?}"));
    }
    p.apply(v);
}

fn nth(k: u64) -> Net {
    let (len, last) = match k % 3 {
        0 => (24, 0),
        1 => (25, k / 7 % 2 * 128),
        _ => (26, k / 7 % 4 * 64),
    };
    net(&format!("10.0.{}.{last}/{len}", k % 7))
}
fn put(i: &mut Importer, net: Net, a: Option<RouteAttrs>) {
    let src = i.source(0);
    i.update(RouteUpdate {
        net,
        src,
        attrs: a.map(Arc::new),
    });
    assert!(i.flush());
}
fn attrs(pref: u16, gw: &str) -> RouteAttrs {
    let hop = NextHop::new(Some(gw.parse().unwrap()), IfIndex(1));
    RouteAttrs::new(
        RtsSource::Static,
        Dest::Unicast([hop].into_iter().collect()),
        pref,
    )
}

#[test]
fn skipping_early_changes_nothing() {
    let count = std::env::var("RBIRD_CLUES")
        .ok()
        .and_then(|v| v.parse().ok());
    for seed in 1..=count.unwrap_or(12) {
        for shards in [1, 3] {
            let ((slow, all), (fast, few)) = (
                run(seed, shards, false, 1200),
                run(seed, shards, true, 1200),
            );
            for (a, b) in slow.iter().zip(&fast) {
                assert_eq!(a, b, "种子 {seed},{shards} 个分片");
            }
            assert_eq!(slow.len(), fast.len());
            // 少跑很多遍过滤器才算真的挡下了
            assert!(few * 3 < all * 2, "{few} {all}");
        }
    }
}

/// 过滤器会收的一条已经装进批、收方还没来取,这时换成一条线索全不沾的:不能就地挡掉,否则收方随后
/// 取到前一条、宣告出去,就再没有人撤了。
#[test]
fn a_change_after_the_batch_left_is_still_withdrawn() {
    for (shards, gone) in [(1, false), (1, true), (3, false), (3, true)] {
        let (rib, _) = rib(shards, Tuning::default());
        rib.create_table(T0, TableConfig::new("main", NetType::Ip4))
            .unwrap();
        let tag = Clue::Community(AttrCode::BGP_COMMUNITY, 1);
        let ran = Arc::new(AtomicU32::new(0));
        let only = FilterSpec::Filter(Arc::new(Few {
            clues: vec![tag],
            salt: 1,
            mood: Arc::new(AtomicBool::new(true)),
            tell: true,
            ran: ran.clone(),
        }));
        let open = |id: u32, f: FilterSpec| {
            rib.add_proto(ProtoId(id), &format!("p{id}"), ProtoClass::Bgp);
            let mut c = ChannelConfig::new(ChannelId(id), ProtoId(id), "ipv4", T0);
            (c.out_filter, c.policy) = (f, Arc::new(Proto(ProtoId(id))));
            rib.open_channel(c).unwrap()
        };
        let mut i = open(1, FilterSpec::Accept).importer();
        let mut e = open(2, only).exporter(Arc::new(|| {}));
        let mut p = Peer::default();
        let mut drain = |e: &mut Exporter| {
            let mut v = Vec::new();
            while e.poll(100, &mut v) {}
            p.apply(v);
            p.have.len()
        };
        e.start();
        rib.settle();
        drain(&mut e);
        let mut a = attrs(100, "198.51.100.1");
        a.put(
            AttrCode::BGP_COMMUNITY,
            AttrFlags(0xc0),
            AttrRef::Clist(&[1]),
        );
        put(&mut i, nth(0), Some(a));
        // 到这里批已经装好,还没人取
        rib.settle();
        put(&mut i, nth(0), (!gone).then(|| attrs(100, "198.51.100.2")));
        rib.settle();
        assert_eq!(drain(&mut e), 0, "{shards} 个分片:宣告出去的没有撤");
        // 之后再来不沾的,才真的就地挡下
        let before = ran.load(Relaxed);
        put(&mut i, nth(0), Some(attrs(100, "198.51.100.3")));
        rib.settle();
        assert_eq!((drain(&mut e), ran.load(Relaxed)), (0, before));
    }
}
