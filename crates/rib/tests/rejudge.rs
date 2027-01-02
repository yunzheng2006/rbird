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
    // 重判途中对端在刷新的:收齐时就在刷新,或者还没重判完又开始刷新
    let mut during = [false; PEERS];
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
            during = fresh;
            roas.flush_wait();
            rib.settle();
            if again {
                rib.set_roa_filling(T1, false);
                assert!(rib.recheck_now(|_| true).any);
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
                during[p] |= replay[p];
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
            let left = (r.waiting, r.kept, r.lost[0], r.dropped);
            assert_eq!(left, (false, [0; 2], 0, 0), "种子 {seed}");
            // 原来被拒、现在该放行的,对端正在刷新时不放回去,等它重发
            let quiet = !during[p as usize];
            assert!(r.lost[1] == 0 || !quiet, "种子 {seed} {r:?}");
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

/// 两边都接好了,什么都还没收。
fn start(max: usize) -> Few {
    let tuning = Tuning {
        // 后台清理一次只走几个前缀,才夹得进别的
        quantum: 4,
        inbox_limit: 32,
        import_batch: 16,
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
    Few {
        rib,
        log,
        pressure,
        roas,
        ch,
        up,
    }
}

/// 1000 条路由,每个前缀都有 AS 1 的 ROA;路由收下时 ROA 只到了前 `have` 条。编号是 10 的倍数的来自 AS 2,
/// 是无效的。
fn few(have: u32, max: usize) -> Few {
    let mut f = start(max);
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
            self.roa(prefix, 28, 1);
        }
        self.roas.flush_wait();
        self.rib.settle();
    }
    fn roa(&mut self, prefix: Prefix4, max_len: u8, asn: u32) {
        let net = Net::Roa4 {
            prefix,
            max_len,
            asn,
        };
        let ra = Arc::new(RouteAttrs::new(RtsSource::Rpki, Dest::None, 100));
        let (src, attrs) = (self.roas.source(0), Some(ra));
        self.roas.update(RouteUpdate { net, src, attrs });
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
        f.rib.reconfigure_channel(c, true).unwrap();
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

/// 没重判的什么时候才算还清:收齐、重判完以后才开头的,有头有尾,中途没丢过。别的都还欠着。
#[test]
fn only_a_whole_resend_after_the_roas_pays_what_is_owed() {
    use ChannelOp::{Flush, RefreshBegin, RefreshEnd};
    // 对端怎么发、之后该不该还欠着
    for (how, owes) in [
        ("whole", false),
        ("flushed", false),
        // 不标头尾的对端,只发来一部分
        ("unmarked", true),
        // 有头没有尾
        ("unfinished", true),
        // 中途过载丢过;放开以后才到结尾
        ("shed", true),
        ("shed before", true),
        // 收齐之前就开头了
        ("early", true),
        // 上一遍没见到结尾又来一个开头
        ("repeated", true),
        // 收齐之前连发两百多个开头,轮次不再往前;收齐后只有头尾,一条没重发
        ("storm", true),
    ] {
        // 内存几乎不给:最多留住头一条
        let mut f = few(500, 1);
        let mark = |f: &mut Few, op| {
            f.up.op(op);
            f.up.flush_wait();
            f.rib.settle();
        };
        if how == "early" {
            mark(&mut f, RefreshBegin);
        }
        if how == "storm" {
            (0..250).for_each(|_| mark(&mut f, RefreshBegin));
            (0..N).for_each(|k| f.send(k, 100));
            f.up.flush_wait();
            f.rib.settle();
        }
        f.roas(500..N);
        f.full();
        if f.up.recheck_due() {
            f.judge();
        }
        let was = f.report();
        assert!(!was.waiting && was.missed() > 0, "{how}: {was:?}");
        assert!(f.table().2 > 0, "{how}:该有漏放的");
        match how {
            "flushed" => mark(&mut f, Flush),
            "early" | "unmarked" => {}
            _ => {
                if how == "shed before" {
                    f.rib.set_intake(UP, Intake::KnownOnly);
                }
                mark(&mut f, RefreshBegin);
            }
        }
        let n = match how {
            "unmarked" => N / 2,
            "storm" => 0,
            _ => N,
        };
        for k in 0..n {
            if how == "repeated" && k == N / 2 {
                mark(&mut f, RefreshBegin);
            }
            f.send(k, 100);
        }
        if how == "shed" {
            f.rib.set_intake(UP, Intake::KnownOnly);
        }
        f.rib.set_intake(UP, Intake::Open);
        if !["flushed", "unmarked", "unfinished"].contains(&how) {
            mark(&mut f, RefreshEnd);
        }
        f.up.flush_wait();
        f.rib.settle();
        let r = f.report();
        assert_eq!(r.missed(), if owes { was.missed() } else { 0 }, "{how}");
        if owes {
            // 不会永远还不清:再好好发,最多两遍(头一遍的开头可能还和没收尾的那遍混着)
            for _ in 0..2 {
                mark(&mut f, RefreshBegin);
                (0..N).for_each(|k| f.send(k, 100));
                mark(&mut f, RefreshEnd);
            }
            assert_eq!(f.report().missed(), 0, "{how}");
        }
        assert_eq!(f.table(), (900, 0, 0), "{how}");
    }
}

/// 对端正在刷新、一直不说结束时换过滤器(`configure soft` 不请它重发):旧的那些没重判,要报出来。
#[test]
fn a_new_filter_during_a_refresh_reports_the_old_ones() {
    let mut f = few(500, 1 << 30);
    f.up.op(ChannelOp::RefreshBegin);
    f.up.flush_wait();
    let mut c = (*f.rib.channel_config(UP).unwrap()).clone();
    c.in_filter = filter("none", |_, _| false);
    f.rib.reconfigure_channel(c, true).unwrap();
    f.up.flush_wait();
    f.rib.settle();
    let r = f.report();
    assert_eq!((r.kept, r.dropped, r.missed()), ([0; 2], 550, 550), "{r:?}");
}

/// 对端断着(平滑重启,留下的都是陈旧的)时没判完就收:一条不少地报出来。
#[test]
fn giving_up_during_a_graceful_restart_reports_the_old_ones() {
    for no_handle in [false, true] {
        let mut f = few(500, 1 << 30);
        f.up.op(ChannelOp::RefreshBegin);
        f.up.flush_wait();
        if no_handle {
            // 没有句柄来判:换成别的通道的
            f.up = open(&f.rib, 9).importer();
        }
        f.roas(500..N);
        f.full();
        if !no_handle {
            // 判到一半换了过滤器
            assert!(f.up.step_reload());
            let mut c = (*f.rib.channel_config(UP).unwrap()).clone();
            c.in_filter = filter("none", |_, _| false);
            f.rib.reconfigure_channel(c, true).unwrap();
            f.up.flush_wait();
            while f.up.step_reload() {}
            f.up.flush_wait();
        }
        f.rib.settle();
        let r = f.report();
        assert_eq!((r.kept, r.waiting), ([0; 2], false), "{r:?}");
        assert_eq!(r.done + r.dropped, 550, "{r:?}");
        assert!(r.missed() >= r.dropped && r.dropped > 0, "{r:?}");
    }
}

/// 长期保留期间 ROA 才收齐:漏放的撤掉;错拒的等对端重发(刷新可能已经结束,不许又放回去),但要报数。
#[test]
fn judging_during_a_graceful_restart_only_takes_away() {
    let mut f = few(500, 1 << 30);
    // 有效的五十条让别的 AS 的 ROA 错拒掉
    let bad: Vec<u32> = (0..50)
        .map(|k| 501 + 2 * k)
        .filter(|k| k % 10 != 0)
        .collect();
    for k in &bad {
        let Net::Ip4(p) = wide(*k) else {
            unreachable!()
        };
        f.roa(p, 28, 9);
    }
    f.roas.flush_wait();
    f.rib.settle();
    bad.iter().for_each(|k| f.send(*k, 100));
    f.up.flush_wait();
    f.rib.settle();
    let was = f.table();
    f.up.op(ChannelOp::RefreshBegin);
    f.up.flush_wait();
    f.roas(500..N);
    f.full();
    f.judge();
    let (r, now) = (f.report(), f.table());
    assert_eq!(was.0 + was.1 + bad.len() as u32, 900, "{was:?}");
    assert_eq!(
        (now.0 + now.1, now.2),
        (was.0 + was.1, 0),
        "{was:?} {now:?}"
    );
    assert_eq!(r.missed(), bad.len() as u32, "{r:?}");
}

/// ROA 还没收齐时内存紧了:一条也不撤。照现在的表该拒的接着留,收齐了再判;危急时放掉的只计数。
#[test]
fn nothing_is_withdrawn_before_the_roas_are_complete() {
    for critical in [false, true] {
        let mut f = few(0, 1 << 30);
        // 先到的只有别的 AS 的:照它判,后五百条全该拒。其中有效的九成要等后到的 ROA 才放行
        for k in 500..N {
            let Net::Ip4(p) = wide(k) else { unreachable!() };
            f.roa(p, 28, 9);
        }
        f.roas.flush_wait();
        f.rib.settle();
        assert_eq!(dump(&f.rib, T0).len(), N as usize);
        let level = match critical {
            true => PressureLevel::Critical,
            false => PressureLevel::High,
        };
        f.pressure.set(level, PressureLevel::Normal);
        f.judge();
        assert_eq!(dump(&f.rib, T0).len(), N as usize, "{critical}");
        let r = f.report();
        let want = match critical {
            true => (false, [0, 0], [N, 0]),
            false => (true, [500, 0], [500, 0]),
        };
        assert_eq!(
            (r.waiting, r.kept, r.lost, r.changed),
            (want.0, want.1, want.2, [0, 0])
        );
        f.pressure.set(PressureLevel::Normal, PressureLevel::Normal);
        f.roas(0..N);
        f.full();
        if critical {
            assert_eq!(dump(&f.rib, T0).len(), N as usize);
            continue;
        }
        // 留着的五百条判对;放掉的五百条里漏放的五十条还在,报了数
        f.judge();
        assert_eq!(f.table(), (450, 450, 50));
        assert_eq!(f.report().missed(), 500);
    }
}

/// 拿 v4 前缀去查 roa6 的表,永远是"未知":那张表没收齐也不用留、不用等。查同一族的另一张表照留。
#[test]
fn a_table_of_the_other_family_is_not_waited_for() {
    const T2: TableId = TableId(2);
    for (ty, kept) in [(NetType::Roa6, 0), (NetType::Roa4, N)] {
        let mut f = start(1 << 30);
        f.rib
            .create_table(T2, TableConfig::new("second", ty))
            .unwrap();
        f.rib.set_roa_filling(T2, true);
        f.rib.set_roa_filling(T1, false);
        let mut c = (*f.rib.channel_config(UP).unwrap()).clone();
        c.in_filter = filter("two", |c, r| {
            c.env.roa_check(T2, &r.net, 1) != RoaResult::Invalid
        });
        f.rib.reconfigure_channel(c, true).unwrap();
        (0..N).for_each(|k| f.send(k, 100));
        f.up.flush_wait();
        f.rib.settle();
        assert_eq!(f.report().kept, [kept, 0], "{ty:?}");
        assert_eq!(dump(&f.rib, T0).len(), N as usize);
    }
}

/// 一台服务器给了半份就断,换一台才收齐:先前独有的 ROA 在收齐时清掉,重判用的是清过的表。被它们错拒的回来;
/// 靠它们放行的没有留,现在会留着,对端重发才拒掉(已知限制,主线程按清掉的条数写警告)。
#[test]
fn roas_from_a_broken_load_are_gone_before_judging() {
    let p = |k: u32| match wide(k) {
        Net::Ip4(p) => p,
        _ => unreachable!(),
    };
    let mut f = start(1 << 30);
    // 头一台:前 500 条之外,放行第 10 条(它来自 AS 2,本该无效),错拒第 701 条
    f.roas(0..500);
    f.roa(p(10), 28, 2);
    f.roa(p(701), 28, 9);
    f.roas.flush_wait();
    f.rib.settle();
    (0..N).for_each(|k| f.send(k, 100));
    f.up.flush_wait();
    f.rib.settle();
    let has = |f: &Few, k: u32| dump(&f.rib, T0).contains_key(&wide(k));
    assert_eq!((has(&f, 10), has(&f, 701)), (true, false));
    // 光是标旧,不算收齐
    f.roas.op(ChannelOp::RefreshBegin);
    f.roas(0..300);
    assert!(!f.up.recheck_due());
    // 又断一次,再从头来
    f.roas.op(ChannelOp::RefreshBegin);
    f.roas(0..N);
    assert_eq!(f.rib.swept(ChannelId(1)), 0);
    f.roas.op(ChannelOp::RefreshEnd);
    f.roas.flush_wait();
    f.rib.settle();
    assert_eq!(f.rib.swept(ChannelId(1)), 2);
    f.full();
    f.judge();
    assert!(!f.up.recheck_due());
    assert_eq!(f.log.rechecked.lock().unwrap().len(), 1);
    assert_eq!((has(&f, 10), has(&f, 701)), (true, true));
    assert_eq!(dump(&f.rib, T0).len(), 901);
    f.send(10, 100);
    f.up.flush_wait();
    f.rib.settle();
    assert!(!has(&f, 10));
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

/// 危急时提前收了场,ROA 还没收齐:之后收下的留不住,但一条不差地数出来,收齐时补报。
#[test]
fn what_comes_after_an_early_end_is_counted() {
    let mut f = few(500, 1 << 30);
    f.pressure
        .set(PressureLevel::Critical, PressureLevel::Normal);
    f.judge();
    let r = f.report();
    // 重判时答案还不定的 500 条放行的、50 条被拒的,现在都没人管了
    assert_eq!((r.waiting, r.lost), (false, [500, 50]), "{r:?}");
    f.pressure.set(PressureLevel::Normal, PressureLevel::Normal);
    // 内存松了也不再留。前 500 条里:有效的有定论,无效的 10 条没有;后面的 100 条都没有
    (400..600).for_each(|k| f.send(k, 200));
    f.up.flush_wait();
    f.rib.settle();
    let r = f.report();
    assert_eq!((r.kept, r.lost), ([0; 2], [600, 60]), "{r:?}");
    assert_eq!(r.missed(), 660);
    assert_eq!(f.log.rechecked.lock().unwrap().len(), 1);
    f.roas(500..N);
    f.rib.set_roa_filling(T1, false);
    let now = f.rib.recheck_now(|_| true);
    assert_eq!((now.any, now.early), (false, vec![UP]));
    // 只补报一次;收齐以后收下的不算
    assert_eq!(f.rib.recheck_now(|_| true), RecheckNow::default());
    (0..N).for_each(|k| f.send(k, 300));
    f.up.flush_wait();
    f.rib.settle();
    assert_eq!(f.report().missed(), 660);
    assert_eq!(f.table(), (900, 0, 0));
}

/// 最后一步还堵在句柄里没送出去,会话就断了:照样收得了尾,留的都放掉。
#[test]
fn a_session_lost_at_the_very_end_still_finishes() {
    let mut stuck = 0;
    for left in 0..60 {
        let mut f = few(500, 1 << 30);
        f.roas(500..N);
        f.full();
        let mut n = 0;
        // 停在每一步试一遍,包括刚做完那一刻
        while f.up.step_reload() && n < left {
            n += 1;
        }
        stuck += f.up.is_blocked() as u32;
        let Few { rib, up, .. } = f;
        drop(up);
        rib.settle();
        let r = rib.recheck_report(UP).unwrap();
        assert_eq!((r.waiting, r.kept), (false, [0; 2]), "第 {left} 步 {r:?}");
        assert_eq!((rib.recheck_bytes(), rib.rechecking()), (0, false));
    }
    assert!(stuck > 0, "一次都没堵住,没试到要测的情形");
}

/// 该重判时没有会话在跑:没人来做,直接收掉,不能一直等着。
#[test]
fn without_a_session_nothing_waits() {
    let f = few(500, 1 << 30);
    let Few { rib, up, ch, .. } = f;
    drop(up);
    rib.settle();
    // 还没收齐,不收:会话可能马上回来
    assert_eq!(rib.recheck_report(UP).unwrap().kept, [500, 50]);
    rib.set_roa_filling(T1, false);
    assert!(rib.recheck_now(|_| true).any);
    rib.settle();
    let r = rib.recheck_report(UP).unwrap();
    assert_eq!((r.waiting, r.kept, r.done), (false, [0; 2], 0), "{r:?}");
    assert!(!rib.rechecking());
    // 之后来的会话没有要做的
    assert!(!ch.importer().recheck_due());
}

/// 一个对端拿各不相同的大属性占满额度,挤不掉别的会话那份:它照样都留、都重判。
#[test]
fn a_greedy_peer_cannot_take_what_others_need() {
    const MAX: usize = 4 << 20;
    const BIG: usize = 16 << 10;
    let mut f = start(MAX);
    let mut evil = open(&f.rib, 3).importer();
    for k in 0..400u32 {
        let mut a = given(2, 100);
        let mut fat = vec![0xa5; BIG];
        fat[..4].copy_from_slice(&k.to_le_bytes());
        let flags = AttrFlags::OPTIONAL.with(AttrFlags::TRANSITIVE);
        a.ext.set(AttrCode(0x04f0), flags, AttrRef::Opaque(&fat));
        let (src, attrs) = (evil.source(0), Some(Arc::new(a)));
        let net = net(&format!("10.{}.{}.0/24", k / 256, k % 256));
        evil.update(RouteUpdate { net, src, attrs });
        evil.flush_wait();
        f.rib.settle();
    }
    // 记的是实际大小:只看条数的话,这 400 条才几万字节
    let used = f.rib.recheck_bytes();
    assert!((MAX / 2..MAX + 2 * BIG).contains(&used), "{used}");
    let e = f.rib.recheck_report(ChannelId(3)).unwrap();
    assert_eq!(e.kept[0] + e.lost[0], 400, "{e:?}");
    assert!(e.lost[0] > 100, "{e:?}");
    f.roas(0..500);
    for k in 0..N {
        f.send(k, 100);
        if k % 50 == 49 {
            f.up.flush_wait();
            f.rib.settle();
        }
    }
    let r = f.report();
    assert_eq!((r.kept, r.lost), ([500, 50], [0; 2]), "{r:?}");
    f.roas(500..N);
    // 它那些也全是无效的
    let all = Prefix4::masked(0x0a00_0000.into(), 8).unwrap();
    f.roa(all, 24, 1);
    f.roas.flush_wait();
    f.rib.settle();
    f.full();
    f.judge();
    while evil.step_reload() {}
    evil.flush_wait();
    f.rib.settle();
    // 塞满以后放进来的没人重判,还留在主表里;报出来的条数正好是这些
    let e = f.rib.recheck_report(ChannelId(3)).unwrap();
    let left: Vec<_> = (dump(&f.rib, T0).into_iter())
        .filter(|(_, v)| origin(&v[0].attrs) == 2)
        .map(|(_, v)| v[0].sender)
        .collect();
    assert!(left.iter().all(|c| *c == ChannelId(3)), "别的会话有漏的");
    assert_eq!(left.len() as u32, e.missed(), "{e:?}");
    assert_eq!(e.changed[0] + e.missed(), 400, "{e:?}");
    let r = f.report();
    assert_eq!((r.done, r.missed()), (550, 0), "{r:?}");
    assert_eq!(f.rib.recheck_bytes(), 0);
}

/// 对端开始刷新、一直不说结束:漏放的照样撤掉;判成放行的不算又收到一次,刷新结束时该清的照样清。
#[test]
fn a_refresh_in_progress_does_not_shield_anything() {
    let mut f = few(500, 1 << 30);
    // 装内核的那一头
    f.rib.add_proto(ProtoId(4), "kernel1", ProtoClass::Kernel);
    let mut c = ChannelConfig::new(ChannelId(4), ProtoId(4), "ipv4", T0);
    c.out_filter = FilterSpec::Accept;
    let mut out = f.rib.open_channel(c).unwrap().exporter(no_waker());
    out.start();
    let mut kernel = Peer::default();
    let mut look = |f: &Few| {
        kernel.apply(collect(&f.rib, &mut out));
        let bad = |r: &&Route| origin(&r.attrs) == 2;
        let bad = kernel.have.values().filter(bad).count();
        let st = f.rib.channel_stats(UP).unwrap();
        assert_eq!(kernel.have.len(), st.imp_routes as usize);
        (kernel.have.len(), bad)
    };
    assert_eq!(look(&f), (950, 50));
    f.up.op(ChannelOp::RefreshBegin);
    f.up.flush_wait();
    f.roas(500..N);
    f.full();
    f.judge();
    assert_eq!(f.table(), (900, 0, 0));
    assert_eq!(look(&f), (900, 0));
    let r = f.report();
    assert_eq!((r.done, r.missed()), (550, 0), "{r:?}");
    // 撤掉的那些对端又发来同样的:按收齐后的 ROA 判,还是没有
    (0..100).for_each(|k| f.send(k, 100));
    (500..600).for_each(|k| f.send(k, 100));
    f.up.flush_wait();
    f.rib.settle();
    assert_eq!((f.table(), look(&f)), ((900, 0, 0), (900, 0)));
    f.up.op(ChannelOp::RefreshEnd);
    f.up.flush_wait();
    f.rib.settle();
    // 这一轮没说起的都清掉,只剩重发的 200 条里有效的
    assert_eq!((f.table(), look(&f)), ((180, 0, 0), (180, 0)));
}

/// 被拒而留的不算进接收上限(和官方一样),但留也不多留过它;多出来的算没重判。
#[test]
fn the_receive_limit_caps_what_is_kept_but_is_not_used_up() {
    const MAX: u32 = 20;
    let mut f = start(1 << 30);
    let mut c = (*f.rib.channel_config(UP).unwrap()).clone();
    let action = LimitAction::Disable;
    c.limits.receive = Some(Limit { max: MAX, action });
    f.rib.reconfigure_channel(c, true).unwrap();
    // 只有别的 AS 的 ROA:全被拒
    for k in 1..100 {
        let Net::Ip4(p) = wide(k) else { unreachable!() };
        f.roa(p, 28, 7);
    }
    f.roas.flush_wait();
    f.rib.settle();
    for k in (1..100).filter(|k| k % 10 != 0) {
        f.send(k, 100);
        f.up.flush_wait();
        f.rib.settle();
    }
    let r = f.report();
    assert_eq!((r.kept, r.lost), ([0, MAX], [0, 90 - MAX]), "{r:?}");
    assert!(f.log.limits.lock().unwrap().is_empty());
    assert_eq!(f.rib.limit_state(UP), Some((false, false, false)));
}

/// 长期平滑重启:陈旧的已经标上 LLGR_STALE、排到最后选,重判判成放行的不能把标记弄丢;判拒绝的照样撤,
/// 因为不许长期保留而删掉的不放回去。
#[test]
fn judging_again_keeps_the_long_lived_stale_mark() {
    const NO_LLGR: u32 = 0xffff_0007;
    const LLGR_STALE: u32 = 0xffff_0006;
    let marks = |a: &RouteAttrs| match a.ext.get(AttrCode::BGP_COMMUNITY) {
        Some(AttrRef::Clist(l)) => l.to_vec(),
        _ => Vec::new(),
    };
    let mut f = start(1 << 30);
    f.rib.add_proto(ProtoId(4), "out", ProtoClass::Bgp);
    let mut c = ChannelConfig::new(ChannelId(4), ProtoId(4), "ipv4", T0);
    c.out_filter = FilterSpec::Accept;
    let mut out = f.rib.open_channel(c).unwrap().exporter(no_waker());
    out.start();
    let mut peer = Peer::default();
    f.roas(0..500);
    for k in 0..N {
        let mut a = given(1 + u32::from(k % 10 == 0), 100);
        let l = [if k % 10 == 1 { NO_LLGR } else { 0xfde8_0001 }];
        let flags = AttrFlags::OPTIONAL.with(AttrFlags::TRANSITIVE);
        a.ext
            .set(AttrCode::BGP_COMMUNITY, flags, AttrRef::Clist(&l));
        let (src, attrs) = (f.up.source(0), Some(Arc::new(a)));
        f.up.update(RouteUpdate {
            net: wide(k),
            src,
            attrs,
        });
    }
    f.up.flush_wait();
    f.rib.settle();
    f.up.op(ChannelOp::RefreshBegin);
    f.up.op(ChannelOp::ModifyStale);
    f.up.flush_wait();
    // 前 500 条里无效的已拒;NO_LLGR 的 100 条删了
    f.rib.settle();
    assert_eq!(f.table(), (400, 400, 50));
    f.roas(500..N);
    f.full();
    f.judge();
    assert_eq!(f.table(), (800, 0, 0));
    peer.apply(collect(&f.rib, &mut out));
    assert_eq!(peer.have.len(), 800);
    let table = dump(&f.rib, T0);
    let here = table.values().map(|v| &v[0]);
    for r in here.chain(peer.have.values()) {
        assert_eq!(marks(&r.attrs), [0xfde8_0001, LLGR_STALE], "{r:?}");
    }
    // 还是陈旧的:结束时都清掉
    f.up.op(ChannelOp::RefreshEnd);
    f.up.flush_wait();
    f.rib.settle();
    assert_eq!(f.table(), (0, 0, 0));
}

/// 刷新刚结束、主表和留的那份各清各的:重判不许把清掉的又放回去。
#[test]
fn what_a_refresh_removed_does_not_come_back() {
    for _ in 0..50 {
        let mut f = start(1 << 30);
        // 九成先被拒,只在留的那份里;主表里只有剩下的一成,清得快得多,留的那份还没清到
        for k in 0..N / 10 * 9 {
            let Net::Ip4(p) = wide(k) else { unreachable!() };
            f.roa(p, 28, 7);
        }
        f.roas.flush_wait();
        f.rib.settle();
        for k in 0..N {
            f.send(k, 100);
        }
        f.up.flush_wait();
        f.rib.settle();
        assert_eq!(f.table(), (0, 90, 10));
        f.roas(0..N);
        f.up.op(ChannelOp::RefreshBegin);
        f.up.op(ChannelOp::RefreshEnd);
        f.full();
        f.judge();
        assert_eq!(f.table(), (0, 0, 0));
        assert_eq!((f.report().waiting, f.rib.recheck_bytes()), (false, 0));
    }
}

/// 等着重判的时候换上接收上限:留的那份只是一部分,现有几条要照主表数,不能当 `import table` 数。
#[test]
fn a_receive_limit_set_while_waiting_counts_the_whole_table() {
    let mut f = few(500, 1 << 30);
    // 放行 950 条,留着的只有 550 条
    let now = f.rib.channel_stats(UP).unwrap().imp_routes;
    assert_eq!((now, f.report().kept), (950, [500, 50]));
    let mut c = (*f.rib.channel_config(UP).unwrap()).clone();
    c.limits.receive = Some(Limit {
        max: 960,
        action: LimitAction::Block,
    });
    f.rib.reconfigure_channel(c, true).unwrap();
    f.rib.settle();
    assert!(!f.rib.limit_state(UP).unwrap().0);
    for k in N..N + 30 {
        f.send(k, 100);
    }
    f.up.flush_wait();
    f.rib.settle();
    assert_eq!(f.rib.channel_stats(UP).unwrap().imp_routes, 960);
    assert!(f.rib.limit_state(UP).unwrap().0);
}
