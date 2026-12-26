//! 换配置时改导出上限:拿换之前排着的都发完那一刻的条数来核,之后的变化不算。
mod common;
use common::*;
use rbird_core::*;
use rbird_rib::*;
use std::sync::Arc;

const T0: TableId = TableId(0);
const OUT: ChannelId = ChannelId(2);
const N: u32 = 3000;

struct Net3 {
    rib: Rib,
    log: Arc<Log>,
    i: Importer,
    e: Exporter,
}

fn limit(max: u32, action: LimitAction) -> Option<Limit> {
    Some(Limit { max, action })
}

fn start(was: Option<Limit>) -> Net3 {
    start_in(was, ExportMode::Optimal)
}

fn start_in(was: Option<Limit>, mode: ExportMode) -> Net3 {
    let (rib, log) = rib(4, Tuning::default());
    let mut tab = TableConfig::new("master4", NetType::Ip4);
    // `secondary` 要按优劣排好的表
    tab.sorted = mode == ExportMode::Accepted;
    rib.create_table(T0, tab).unwrap();
    let open = |id: ChannelId| {
        let mut c = ChannelConfig::new(id, ProtoId(id.0), "ipv4", T0);
        rib.add_proto(c.proto, &format!("p{}", id.0), ProtoClass::Static);
        c.out_filter = FilterSpec::Accept;
        if id == OUT {
            c.limits.export = was;
            c.mode = mode;
        }
        rib.open_channel(c).unwrap()
    };
    let i = open(ChannelId(1)).importer();
    let e = open(OUT).exporter(no_waker());
    Net3 { rib, log, i, e }
}

impl Net3 {
    fn give(&mut self, r: std::ops::Range<u32>, on: bool) {
        self.give_path(0, r, on);
    }
    /// 第 `path` 条路径。
    fn give_path(&mut self, path: u32, r: std::ops::Range<u32>, on: bool) {
        let src = self.i.source(path);
        for k in r {
            self.i.update(RouteUpdate {
                net: net(&format!("10.{}.{}.0/24", k >> 8, k & 255)),
                src,
                attrs: on.then(|| Arc::new(attrs(100, "198.51.100.1"))),
            });
        }
        while !self.i.flush() {
            std::thread::yield_now();
        }
    }
    fn set(&self, l: Option<Limit>) {
        let mut c = (*self.rib.channel_config(OUT).unwrap()).clone();
        c.limits.export = l;
        self.rib.reconfigure_channel(c, true).unwrap();
    }
    /// 都发完。返回(发着几条, 顶到了没有, 报过几次)。
    fn done(&mut self) -> (u32, bool, usize) {
        collect(&self.rib, &mut self.e);
        assert!(!self.rib.export_unchecked(OUT));
        self.now()
    }
    fn now(&self) -> (u32, bool, usize) {
        let n = self.rib.channel_stats(OUT).unwrap().exp_routes;
        let hit = self.rib.limit_state(OUT).unwrap().2;
        (n, hit, self.log.limits.lock().unwrap().len())
    }
}

#[test]
fn withdrawals_before_it_count() {
    for action in [LimitAction::Warn, LimitAction::Block, LimitAction::Disable] {
        let mut x = start(None);
        x.e.start();
        x.give(0..N, true);
        assert_eq!(x.done(), (N, false, 0));
        x.give(5..N, false);
        x.set(limit(50, action));
        // 对端一直不收:没核过要看得出来,也不能先报
        x.rib.settle();
        assert_eq!(x.now(), (N, false, 0));
        assert!(x.rib.export_unchecked(OUT));
        assert_eq!(x.done(), (5, false, 0));
        // 核过之后照新的上限挡
        x.give(5..100, true);
        let (n, hit, times) = x.done();
        assert!(hit && times == 1);
        assert_eq!(n, if action == LimitAction::Warn { 100 } else { 50 });
    }
}

#[test]
fn withdrawals_after_it_do_not() {
    for _ in 0..50 {
        let mut x = start(None);
        x.e.start();
        x.give(0..N, true);
        x.done();
        // 先排着一些,免得一上来就知道一定超
        x.give(0..N, true);
        x.give(100..N, false);
        x.set(limit(50, LimitAction::Block));
        x.give(5..100, false);
        assert_eq!(x.done(), (5, true, 1));
    }
}

/// 换之前就排着的新路由归旧上限管,之后来的归新的管。
#[test]
fn additions_are_judged_by_the_limit_of_their_time() {
    let mut x = start(limit(50, LimitAction::Block));
    x.e.start();
    x.give(0..10, true);
    x.done();
    x.give(10..N, true);
    x.set(None);
    assert_eq!(x.done(), (50, false, 1));
    x.give(N..N + 100, true);
    assert_eq!(x.done(), (150, false, 1));
}

/// 排着的就算全是撤销也还超着:不用等对端收。
#[test]
fn what_is_surely_too_many_is_reported_at_once() {
    let mut x = start(None);
    x.e.start();
    x.give(0..N, true);
    x.done();
    x.give(0..10, false);
    x.set(limit(50, LimitAction::Block));
    x.rib.settle();
    assert_eq!(x.now(), (N, true, 1));
    assert!(!x.rib.export_unchecked(OUT));
    // 发完了不再报第二次,也不放开
    assert_eq!(x.done(), (N - 10, true, 1));
}

/// 换上限以后没有再删的,超了一定报,只报一次:等着核的时候重新下发、停掉再开,都一样。
#[test]
fn too_many_is_always_reported_once() {
    for how in ["等着", "重新下发", "停掉再开"] {
        let mut x = start(None);
        x.e.start();
        x.give(0..N, true);
        x.done();
        // 撤了又加:都排着,一时说不准撤几条
        x.give(0..N - 10, false);
        x.give(0..N - 10, true);
        x.set(limit(50, LimitAction::Block));
        x.rib.settle();
        assert_eq!(x.now(), (N, false, 0), "{how}");
        assert!(x.rib.export_unchecked(OUT), "{how}");
        match how {
            "重新下发" => x.e.refeed(),
            "停掉再开" => {
                x.e.stop();
                x.e.start();
            }
            _ => {}
        }
        // 从头发的到 50 条就挡住;没停过的,已经发出去的不收回
        let left = if how == "停掉再开" { 50 } else { N };
        assert_eq!(x.done(), (left, true, 1), "{how}");
    }
}

/// 正好等于新上限的不报,多一条就报;排没排着都一样。
#[test]
fn exactly_at_the_limit_is_not_too_many() {
    for (n, over) in [(50, false), (51, true)] {
        for waiting in [false, true] {
            let mut x = start(None);
            x.e.start();
            x.give(0..n, true);
            x.done();
            if waiting {
                x.give(n..n + 20, true);
                x.give(n..n + 20, false);
                x.give(0..5, false);
                x.give(0..5, true);
            }
            x.set(limit(50, LimitAction::Block));
            assert_eq!(x.done(), (n, over, over as usize), "{n} {waiting}");
        }
    }
}

/// 没核完又换、停掉再开:以最后一次为准,不会卡住。
#[test]
fn overtaken_or_interrupted() {
    let mut x = start(None);
    x.e.start();
    x.give(0..N, true);
    x.done();
    x.give(5..N, false);
    x.set(limit(3, LimitAction::Block));
    x.set(limit(50, LimitAction::Block));
    x.give(0..2, false);
    // 换成 3 的那一刻发着 5 条,报一次;马上又换成 50,不挡
    assert_eq!(x.done(), (3, false, 1));
    x.give(0..40, true);
    x.done();
    x.give(0..30, false);
    x.set(limit(20, LimitAction::Block));
    x.rib.settle();
    // 没到隔断就重新下发:仍照旧的那份挡,到了才核
    assert!(x.rib.export_unchecked(OUT));
    x.e.refeed();
    x.rib.settle();
    assert!(x.rib.export_unchecked(OUT));
    x.e.stop();
    assert_eq!(x.now().0, 0);
    assert!(!x.rib.export_unchecked(OUT));
    x.e.start();
    assert_eq!(x.done(), (10, false, 1));
    x.give(0..30, true);
    assert_eq!(x.done(), (20, true, 2));
}

/// 一边收发一边换,谁先谁后都行:最后全到,不丢变化,不留"没核过"。
#[test]
fn nothing_is_lost_while_changing_it() {
    for round in 0..200u32 {
        let mut x = start(limit(10 * N, LimitAction::Block));
        x.e.start();
        let mut out = Vec::new();
        for k in 0..20 {
            x.give(k * 100..k * 100 + 150, k % 3 != 2);
            if (round + k) % 4 == 0 {
                x.set(limit(10 * N + k, LimitAction::Block));
            }
            if (round + k) % 7 == 0 {
                x.e.refeed();
            }
            x.e.poll(64, &mut out);
        }
        let (n, hit, times) = x.done();
        let have = x.rib.channel_stats(ChannelId(1)).unwrap().imp_routes;
        assert_eq!((n, hit, times), (have, false, 0), "第 {round} 遍");
    }
}

/// 一个前缀有好几条路径:排着的一项,add-path 时可能撤掉好几条,别的方式最多一条。对端不收时全撤掉(或只剩几条)
/// 再设上限,不许误报;add-path 真超了的,发完再报。
#[test]
fn one_queued_net_may_withdraw_many_paths() {
    const PATHS: u32 = 4;
    let modes = [
        (ExportMode::Any, PATHS),
        (ExportMode::Optimal, 1),
        (ExportMode::Merged(4), 1),
        (ExportMode::Accepted, 1),
    ];
    for (mode, each) in modes {
        // 剩几个前缀;上限 50 时超不超
        for (left, over) in [(0, false), (5, false), (100, true)] {
            let what = format!("{mode:?} 剩 {left}");
            let mut x = start_in(None, mode);
            x.e.start();
            (0..PATHS).for_each(|p| x.give_path(p, 0..N, true));
            assert_eq!(x.done(), (N * each, false, 0), "{what}");
            (0..PATHS).for_each(|p| x.give_path(p, left..N, false));
            x.set(limit(50, LimitAction::Disable));
            x.rib.settle();
            // 一个前缀先后变几次,会在几条队里各排一次,多数了,提前判就更保守:超了的可以等,没超的一定不许先报
            let early = x.now();
            if mode == ExportMode::Any || !over {
                assert_eq!(early, (N * each, false, 0), "{what}");
                assert!(x.rib.export_unchecked(OUT), "{what}");
            }
            assert_eq!(x.done(), (left * each, over, over as usize), "{what}");
        }
    }
}
