//! 首次 ROA 收齐后在本机重判(`src/recheck.rs`):最后的表和"先收齐 ROA、再收路由"完全一样,
//! 谁先到都无关。
mod common;
use common::*;
use rbird_core::*;
use rbird_rib::*;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;

const T2: TableId = TableId(2);
const KEYS: u32 = 24;
const PEERS: usize = 2;

fn prefix(k: u32) -> Prefix4 {
    Prefix4::masked((0xc633_6400 + (k << 3)).into(), 29).unwrap()
}
/// 一条路由的来源 AS 写在下一跳里,省得造整套属性。
fn origin(a: &RouteAttrs) -> u32 {
    match &a.dest {
        Dest::Unicast(n) => match n[0].gw {
            Some(std::net::IpAddr::V4(g)) => g.octets()[3].into(),
            _ => 0,
        },
        _ => 0,
    }
}
fn given(asn: u32, pref: u16) -> RouteAttrs {
    attrs(pref, &format!("192.0.2.{asn}"))
}

/// 收 BGP 路由的通道。过滤器拒掉无效的,放行的改一处:拿改过的再判一遍,就会改两次,比得出来。
fn open(rib: &Rib, id: u32) -> Channel {
    rib.add_proto(ProtoId(id), &format!("peer{id}"), ProtoClass::Bgp);
    let mut c = ChannelConfig::new(ChannelId(id), ProtoId(id), "ipv4", T0);
    c.recheck = true;
    c.in_filter = filter("rov", |c, r| {
        let x = c.env.roa_check(T1, &r.net, origin(&r.attrs));
        let a = Arc::make_mut(&mut r.attrs);
        a.preference += if x == RoaResult::Valid { 20 } else { 10 };
        x != RoaResult::Invalid
    });
    rib.open_channel(c).unwrap()
}

/// 表里、对端眼里、pipe 那一头各有什么:(前缀, 来源通道) → (来源 AS, 优先级)。
type Seen = BTreeMap<(Net, u32), (u32, u16)>;

fn seen(rib: &Rib, t: TableId) -> Seen {
    let all = dump(rib, t).into_iter();
    let one = |(n, v): (Net, Vec<Route>)| {
        let of = move |r: Route| {
            let v = (origin(&r.attrs), r.attrs.preference);
            ((n, r.src.proto.0), v)
        };
        v.into_iter().map(of).collect::<Vec<_>>()
    };
    all.flat_map(one).collect()
}

/// 跑一个种子,返回最后对不对。`again` 为假就不重判,看不重判会差多少。
fn run(seed: u64, steps: u32, again: bool) -> Result<(), String> {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let (rib, _) = rib(1 + (seed % 3) as usize, Tuning::default());
    rib.create_table(T0, TableConfig::new("master4", NetType::Ip4))
        .unwrap();
    rib.create_table(T2, TableConfig::new("other", NetType::Ip4))
        .unwrap();
    let mut c = TableConfig::new("r4", NetType::Roa4);
    // 重判由测试自己起,不靠 ROA 变了的通知
    (c.min_settle, c.max_settle) = (BTime::from_secs(60), BTime::from_secs(60));
    rib.create_table(T1, c).unwrap();
    rib.set_roa_filling(T1, true);
    rib.add_proto(ProtoId(1), "rtr", ProtoClass::Rpki);
    let c = ChannelConfig::new(ChannelId(1), ProtoId(1), "roa4", T1);
    let mut roas = rib.open_channel(c).unwrap().importer();
    rib.add_proto(ProtoId(9), "pipe1", ProtoClass::Pipe);
    rib.open_pipe(PipeConfig {
        proto: ProtoId(9),
        router_id: RouterId(1),
        primary: ChannelId(10),
        primary_table: T0,
        peer: ChannelId(11),
        peer_table: T2,
        import: FilterSpec::Reject,
        export: FilterSpec::Accept,
        import_limit: None,
        export_limit: None,
        trace_routes: false,
        trace_filters: false,
    })
    .unwrap();
    let mut im: Vec<_> = (0..PEERS)
        .map(|p| open(&rib, 2 + p as u32).importer())
        .collect();

    // 一部分前缀没有 ROA 盖着,一部分有一两条,次序随机
    let mut left: Vec<(u32, u32)> = (0..KEYS)
        .flat_map(|k| (1..4).map(move |asn| (k, asn)))
        .filter(|_| rng.chance(40))
        .collect();
    for i in (1..left.len()).rev() {
        left.swap(i, rng.below(i as u64 + 1) as usize);
    }
    let all = left.clone();
    let ra = Arc::new(RouteAttrs::new(RtsSource::Rpki, Dest::None, 100));

    // 对端此刻报着什么,以及这一轮刷新里报过没有
    let mut want: Vec<BTreeMap<u32, (u32, u16, bool)>> = vec![BTreeMap::new(); PEERS];
    let mut fresh = [false; PEERS];
    let mut replay = [false; PEERS];
    // 收齐得晚:之后只剩几十步,多数路由不会再被对端更新一遍,判错了的才留得到最后
    let load_by = steps - 5 - rng.below(60) as u32;
    let mut loaded = false;
    for step in 0..steps {
        // ROA 一点点来,到点收齐
        // 收齐前一百来步才开始来:之前的路由都是没见到 ROA 就判了的
        let due = all.len() * load_by.saturating_sub(step).min(100) as usize / 100;
        while !loaded && left.len() > due {
            let (k, asn) = left.pop().unwrap();
            let net = Net::Roa4 {
                prefix: prefix(k),
                max_len: 29,
                asn,
            };
            let (src, attrs) = (roas.source(0), Some(ra.clone()));
            roas.put_off(RouteUpdate { net, src, attrs });
        }
        if !loaded && rng.chance(50) {
            roas.take_effect();
        }
        if !loaded && step >= load_by {
            loaded = true;
            roas.flush_wait();
            rib.settle();
            if again {
                rib.set_roa_filling(T1, false);
                assert!(rib.recheck_now(|_| true));
            }
            for (i, r) in im.iter_mut().zip(&mut replay) {
                *r = i.recheck_due();
            }
        }
        let p = rng.below(PEERS as u64) as usize;
        if replay[p] && rng.chance(30) {
            replay[p] = im[p].step_reload();
        }
        let k = rng.below(KEYS.into()) as u32;
        let src = im[p].source(0);
        let net = Net::Ip4(prefix(k));
        match rng.below(100) {
            0 => {
                im[p].op(ChannelOp::Flush);
                want[p].clear();
            }
            1..3 if !fresh[p] => {
                fresh[p] = true;
                want[p].values_mut().for_each(|v| v.2 = false);
                im[p].op(ChannelOp::RefreshBegin);
            }
            3..7 if fresh[p] => {
                fresh[p] = false;
                want[p].retain(|_, v| v.2);
                im[p].op(ChannelOp::RefreshEnd);
            }
            7..27 => {
                want[p].remove(&k);
                let attrs = None;
                im[p].update(RouteUpdate { net, src, attrs });
            }
            // 原样再报一次的:重放和它撞上时不能丢
            27..40 if want[p].contains_key(&k) => {
                let v = want[p].get_mut(&k).unwrap();
                v.2 = true;
                let attrs = Some(Arc::new(given(v.0, v.1)));
                im[p].update(RouteUpdate { net, src, attrs });
            }
            40..45 => im[p].flush_wait(),
            _ => {
                let v = (
                    1 + rng.below(3) as u32,
                    100 * (1 + rng.below(3) as u16),
                    true,
                );
                want[p].insert(k, v);
                let attrs = Some(Arc::new(given(v.0, v.1)));
                im[p].update(RouteUpdate { net, src, attrs });
            }
        }
    }
    for p in 0..PEERS {
        if fresh[p] {
            want[p].retain(|_, v| v.2);
            im[p].op(ChannelOp::RefreshEnd);
        }
        while replay[p] {
            replay[p] = im[p].step_reload();
        }
        im[p].flush_wait();
    }
    rib.settle();
    if again {
        // 用完就都放掉了
        assert_eq!(rib.recheck_bytes(), 0);
        for p in 0..PEERS as u32 {
            let r = rib.recheck_report(ChannelId(2 + p)).unwrap();
            let left = (r.waiting, r.kept, r.lost, r.dropped);
            assert_eq!(left, (false, [0; 2], [0; 2], 0), "种子 {seed}");
        }
    }

    // 照整份 ROA 直接算
    let mut table = Seen::new();
    for (p, w) in want.iter().enumerate() {
        for (k, (asn, pref, _)) in w {
            let cover = all.iter().any(|r| r.0 == *k);
            let pref = match all.contains(&(*k, *asn)) {
                true => pref + 20,
                false if cover => continue,
                false => pref + 10,
            };
            let id = (Net::Ip4(prefix(*k)), 2 + p as u32);
            table.insert(id, (*asn, pref));
        }
    }
    let less = |a: &Seen, b: &Seen| -> Seen {
        let v = a.iter().filter(|(k, v)| b.get(k) != Some(v));
        v.map(|(k, v)| (*k, *v)).collect()
    };
    let got = seen(&rib, T0);
    if got != table {
        return Err(format!(
            "种子 {seed} 主表:多 {:?},少 {:?};ROA {:?}",
            less(&got, &table),
            less(&table, &got),
            all
        ));
    }
    // pipe 每条都送(不只最优的),所以那头应当一模一样
    let far = seen(&rib, T2);
    if far != table {
        return Err(format!(
            "种子 {seed} pipe 那头:多 {:?},少 {:?}",
            less(&far, &table),
            less(&table, &far)
        ));
    }
    Ok(())
}

/// 种子和步数写死。几个线程分着跑,出错的报最小的那个种子。
fn sweep(again: bool) -> Vec<(u64, String)> {
    const SEEDS: u64 = 2000;
    let next = std::sync::atomic::AtomicU64::new(1);
    let bad = std::sync::Mutex::new(Vec::new());
    let stop = AtomicBool::new(false);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| loop {
                let seed = next.fetch_add(1, Relaxed);
                if seed > SEEDS || stop.load(Relaxed) {
                    return;
                }
                if let Err(e) = run(seed, 400, again) {
                    let mut b = bad.lock().unwrap();
                    b.push((seed, e));
                    // 反证要数有多少个种子红,正着跑有几个就够看了
                    stop.store(again && b.len() >= 5, Relaxed);
                }
            });
        }
    });
    let mut bad = bad.into_inner().unwrap();
    bad.sort();
    bad
}

#[test]
fn the_final_table_does_not_depend_on_who_came_first() {
    let bad = sweep(true);
    let first: Vec<_> = bad.iter().take(3).map(|b| &b.1).collect();
    assert!(bad.is_empty(), "{} 个种子不对\n{first:#?}", bad.len());
}

/// 反证:不重判的话,多数种子对不上。都对得上就是这份测试测不出东西。
#[test]
fn without_judging_again_it_does() {
    let n = sweep(false).len();
    println!("不重判:2000 个种子里 {n} 个不对");
    assert!(n > 1000, "{n}");
}

// ---- 单独的几条 ----

struct Few {
    rib: Rib,
    log: Arc<Log>,
    pressure: Arc<Pressure>,
    roas: Importer,
    ch: Channel,
    up: Importer,
}
const N: u32 = 1000;
const UP: ChannelId = ChannelId(2);

fn wide(k: u32) -> Net {
    Net::Ip4(Prefix4::masked((0xc612_0000 + (k << 4)).into(), 28).unwrap())
}

/// 1000 条路由,每个前缀都有 AS 1 的 ROA;路由收下时 ROA 只到了前 `have` 条。编号是 10 的倍数的来自 AS 2,
/// 是无效的。
fn few(have: u32, max: usize) -> Few {
    let tuning = Tuning {
        max_recheck: max,
        ..Default::default()
    };
    let (log, pressure) = (Arc::new(Log::default()), Arc::new(Pressure::default()));
    let rib = Rib::new(RibConfig {
        shards: 2,
        tuning,
        pressure: pressure.clone(),
        ..RibConfig::new(log.clone())
    });
    rib.register_ops(ProtoClass::Bgp, Arc::new(rbird_bgp_types::select::BgpOps));
    rib.create_table(T0, TableConfig::new("master4", NetType::Ip4))
        .unwrap();
    rib.create_table(T1, TableConfig::new("r4", NetType::Roa4))
        .unwrap();
    rib.set_roa_filling(T1, true);
    rib.add_proto(ProtoId(1), "rtr", ProtoClass::Rpki);
    let c = ChannelConfig::new(ChannelId(1), ProtoId(1), "roa4", T1);
    let roas = rib.open_channel(c).unwrap().importer();
    let ch = open(&rib, UP.0);
    let up = ch.importer();
    let mut f = Few {
        rib,
        log,
        pressure,
        roas,
        ch,
        up,
    };
    f.roas(0..have);
    for k in 0..N {
        f.send(k, 100);
        // 占了多少要分片收下才知道,别攒着一口气送
        if k % 50 == 49 {
            f.up.flush_wait();
            f.rib.settle();
        }
    }
    f.up.flush_wait();
    f.rib.settle();
    f
}

impl Few {
    fn roas(&mut self, r: std::ops::Range<u32>) {
        for k in r {
            let Net::Ip4(prefix) = wide(k) else {
                unreachable!()
            };
            let net = Net::Roa4 {
                prefix,
                max_len: 28,
                asn: 1,
            };
            let ra = Arc::new(RouteAttrs::new(RtsSource::Rpki, Dest::None, 100));
            let (src, attrs) = (self.roas.source(0), Some(ra));
            self.roas.update(RouteUpdate { net, src, attrs });
        }
        self.roas.flush_wait();
        self.rib.settle();
    }
    fn send(&mut self, k: u32, pref: u16) {
        let asn = 1 + u32::from(k.is_multiple_of(10));
        let src = self.up.source(0);
        let attrs = Some(Arc::new(given(asn, pref)));
        let net = wide(k);
        self.up.update(RouteUpdate { net, src, attrs });
    }
    /// 收齐了。
    fn full(&mut self) {
        self.rib.set_roa_filling(T1, false);
        self.rib.recheck_now(|_| true);
    }
    fn judge(&mut self) {
        assert!(self.up.recheck_due());
        while self.up.step_reload() {}
        self.up.flush_wait();
        self.rib.settle();
    }
    fn report(&self) -> RecheckReport {
        self.rib.recheck_report(UP).unwrap()
    }
    /// 主表里 (有效的按"有效"装着, 有效的按"没收齐"装着, 无效的)。
    fn table(&self) -> (u32, u32, u32) {
        let mut n = (0, 0, 0);
        for (_, v) in dump(&self.rib, T0) {
            match (origin(&v[0].attrs), v[0].attrs.preference % 100) {
                (1, 20) => n.0 += 1,
                (1, _) => n.1 += 1,
                _ => n.2 += 1,
            }
        }
        n
    }
}

/// 只留答案可能会变的;重判不算又收到一次;做完释放,报一声;之后 ROA 再变,已收的不动。
#[test]
fn it_happens_once_and_only_for_what_may_change() {
    let mut f = few(500, 1 << 30);
    assert_eq!(f.table(), (450, 450, 50));
    let r = f.report();
    // 前 500 条里只有被拒的 50 条,后 500 条全不知道
    assert_eq!((r.waiting, r.kept), (true, [500, 50]));
    let was = f.rib.channel_stats(UP).unwrap();
    // 还没收齐,不用动
    assert!(!f.up.recheck_due());
    assert!(!f.up.step_reload());
    f.roas(500..N);
    f.full();
    f.judge();
    assert_eq!(f.table(), (900, 0, 0));
    let want = RecheckReport {
        done: 550,
        changed: [50, 0],
        ..Default::default()
    };
    assert_eq!(f.report(), want);
    assert_eq!(f.rib.recheck_bytes(), 0);
    assert_eq!(*f.log.rechecked.lock().unwrap(), [UP]);
    let now = f.rib.channel_stats(UP).unwrap();
    assert_eq!(now.imp_updates_received, was.imp_updates_received);
    assert_eq!(now.imp_updates_ignored, was.imp_updates_ignored);
    assert_eq!(now.imp_updates_filtered, was.imp_updates_filtered + 50);
    assert_eq!(now.imp_withdraws_accepted, was.imp_withdraws_accepted + 50);
    assert_eq!((now.imp_routes, now.raw_routes), (900, 0));
    // 只这一次
    f.roas.op(ChannelOp::Flush);
    f.roas.flush_wait();
    f.rib.settle();
    assert!(!f.up.recheck_due());
    assert_eq!(f.table(), (900, 0, 0));
}

/// 到了上限:放行的先按现在的 ROA 判掉,被拒的接着留,都能改对;没留下的条数报得出来。
#[test]
fn at_the_limit_the_rejected_are_still_kept() {
    let f = few(0, 1 << 30);
    let each = f.rib.recheck_bytes() / N as usize;
    let mut f = few(500, 300 * each);
    let r = f.report();
    assert!((200..=350).contains(&r.kept[0]) && r.kept[1] == 50, "{r:?}");
    assert_eq!(r.kept[0] + r.lost[0], 500, "{r:?}");
    f.judge();
    let r = f.report();
    let left = (r.waiting, r.kept, r.lost);
    assert_eq!(left, (true, [0, 50], [500, 0]), "{r:?}");
    assert!(!f.up.recheck_due());
    // 之后收到的,放行的不留,被拒的留
    f.send(600, 200);
    f.send(10, 200);
    f.up.flush_wait();
    f.rib.settle();
    let r = f.report();
    assert_eq!((r.kept, r.lost), ([0, 50], [501, 0]), "{r:?}");
    f.roas(500..N);
    f.full();
    f.judge();
    // 没留到收齐的 500 条还是老样子
    assert_eq!(f.table(), (450, 450, 50));
    let r = f.report();
    assert_eq!((r.waiting, r.kept), (false, [0; 2]), "{r:?}");
}

/// 收齐之前被拒的,收齐后会放行;期间会话断了、换了过滤器,各按各的来。
#[test]
fn the_wrongly_rejected_come_back() {
    // 先有一条别的 AS 的 ROA,有效的也被当成无效
    let mut f = few(0, 1 << 30);
    for k in 0..N {
        let Net::Ip4(prefix) = wide(k) else {
            unreachable!()
        };
        let net = Net::Roa4 {
            prefix,
            max_len: 28,
            asn: 7,
        };
        let ra = Arc::new(RouteAttrs::new(RtsSource::Rpki, Dest::None, 100));
        let (src, attrs) = (f.roas.source(0), Some(ra));
        f.roas.update(RouteUpdate { net, src, attrs });
    }
    f.roas.flush_wait();
    f.rib.settle();
    (0..N).for_each(|k| f.send(k, 200));
    f.up.flush_wait();
    f.rib.settle();
    assert_eq!(f.table(), (0, 0, 0));
    assert_eq!(f.report().kept, [0, N]);
    f.roas(0..N);
    f.full();
    f.judge();
    assert_eq!(f.table(), (900, 0, 0));
    assert_eq!(f.report().changed, [0, 900]);
}

#[test]
fn a_lost_session_takes_its_share_along() {
    let mut f = few(500, 1 << 30);
    f.up.op(ChannelOp::Flush);
    f.up.flush_wait();
    f.rib.settle();
    assert_eq!((f.report().kept, f.rib.recheck_bytes()), ([0; 2], 0));
    // 重判到一半断了,下一个会话接着做完
    (0..N).for_each(|k| f.send(k, 100));
    f.up.flush_wait();
    f.roas(500..N);
    f.full();
    assert!(f.up.recheck_due() && f.up.step_reload());
    f.up = f.ch.importer();
    f.judge();
    assert_eq!(f.table(), (900, 0, 0));
    assert!(!f.report().waiting);
    assert_eq!(f.rib.recheck_bytes(), 0);
}

#[test]
fn a_new_filter_drops_what_the_old_one_judged() {
    for late in [false, true] {
        let mut f = few(500, 1 << 30);
        if late {
            f.roas(500..N);
            f.full();
            assert!(f.up.step_reload());
        }
        f.rib.settle();
        let before = f.table();
        let mut c = (*f.rib.channel_config(UP).unwrap()).clone();
        c.in_filter = filter("none", |_, _| false);
        f.rib.reconfigure_channel(c).unwrap();
        f.up.flush_wait();
        while f.up.step_reload() {}
        f.up.flush_wait();
        f.rib.settle();
        let r = f.report();
        assert_eq!((r.kept, r.waiting), ([0; 2], !late), "{r:?}");
        assert_eq!(r.done + r.dropped, 550, "{r:?}");
        assert_eq!(f.rib.recheck_bytes(), 0);
        // 没有拿新的过滤器去判旧的
        let now = f.table();
        assert_eq!(now.0 + now.1, before.0 + before.1);
    }
}

/// 提前重判到一半,ROA 收齐了:接着从头做最后一次,一条都不漏。
#[test]
fn the_last_one_may_come_in_the_middle_of_an_early_one() {
    let mut f = few(500, 1 << 30);
    f.pressure.set(PressureLevel::High, PressureLevel::Normal);
    assert!(f.up.recheck_due() && f.up.step_reload());
    f.pressure.set(PressureLevel::Normal, PressureLevel::Normal);
    f.roas(500..N);
    f.full();
    // 正在放着,不算又该做
    assert!(!f.up.recheck_due());
    while f.up.step_reload() {}
    f.judge();
    let r = f.report();
    assert_eq!((r.waiting, r.kept, r.lost[1]), (false, [0; 2], 0), "{r:?}");
    // 提前那次里,ROA 收齐以前判的几条算没赶上;之后判的都对
    let (good, unknown, invalid) = f.table();
    assert_eq!(good + unknown, 900);
    assert_eq!(unknown + invalid, r.lost[0], "{r:?}");
}

/// 内存危急:不等了,按现在的 ROA 判一次就全部释放。
#[test]
fn when_memory_is_critical_nothing_is_kept() {
    let mut f = few(500, 1 << 30);
    let p = f.pressure.clone();
    p.set(PressureLevel::Elevated, PressureLevel::Normal);
    assert!(!f.up.recheck_due());
    p.set(PressureLevel::High, PressureLevel::Normal);
    f.judge();
    assert_eq!(f.report().kept, [0, 50]);
    p.set(PressureLevel::Critical, PressureLevel::Normal);
    f.judge();
    let r = f.report();
    assert_eq!((r.waiting, r.kept), (false, [0; 2]));
    assert_eq!(f.table(), (450, 450, 50));
}
