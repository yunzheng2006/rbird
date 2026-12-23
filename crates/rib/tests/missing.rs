//! 内存压力下一条都不能悄悄少:缺省照收;打开了拒收或丢弃的,缺几条要数得准。

mod common;
use common::*;
use rbird_core::*;
use rbird_rib::*;
use std::collections::BTreeMap;
use std::sync::Arc;

const CH: ChannelId = ChannelId(1);

fn table(rib: &Rib) {
    let c = TableConfig::new("master4", NetType::Ip4);
    rib.create_table(T0, c).unwrap();
}
fn chan(rib: &Rib, id: u32, f: impl FnOnce(&mut ChannelConfig)) -> Importer {
    rib.add_proto(ProtoId(id), &format!("p{id}"), ProtoClass::Static);
    let mut c = ChannelConfig::new(ChannelId(id), ProtoId(id), "ipv4", T0);
    f(&mut c);
    rib.open_channel(c).unwrap().importer()
}
fn put(i: &mut Importer, n: Net, path: u32, a: Option<RouteAttrs>) {
    let src = i.source(path);
    let attrs = a.map(Arc::new);
    i.update(RouteUpdate { net: n, src, attrs });
    i.flush_wait();
}
fn at(p: u16) -> Option<RouteAttrs> {
    Some(attrs(p, "198.51.100.1"))
}
fn missing(rib: &Rib) -> u32 {
    rib.channel_stats(CH).unwrap().missing_routes
}

/// 对端紧挨着撤销、重发同一前缀:缺省在危急时也要收下。拒收着就会少,而且看得见(反证)。
#[test]
fn withdrawn_and_sent_again_while_critical() {
    for refuse in [false, true] {
        let pressure = Arc::new(Pressure::default());
        pressure.set(PressureLevel::Critical, PressureLevel::Normal);
        pressure.set_now(PressureLevel::Critical, PressureLevel::Normal);
        let rib = Rib::new(RibConfig {
            shards: 3,
            pressure,
            ..RibConfig::new(Arc::new(Log::default()))
        });
        table(&rib);
        let mut a = chan(&rib, 1, |_| {});
        let nets: Vec<_> = (0..200).map(|k| net(&format!("10.0.{k}.0/24"))).collect();
        for n in &nets {
            put(&mut a, *n, 0, at(100));
        }
        rib.settle();
        if refuse {
            rib.set_intake(CH, Intake::KnownOnly);
        }
        for n in &nets {
            put(&mut a, *n, 0, None);
            put(&mut a, *n, 0, at(120));
        }
        rib.settle();
        let have = dump(&rib, T0).len();
        let want = if refuse { (0, 200) } else { (200, 0) };
        assert_eq!((have, missing(&rib)), want);
    }
}

/// 随机宣告、撤销、拒收、丢弃、刷新、断开:任何时候"缺着的 + 表里的"正好是对端宣告着的。
#[test]
fn missing_routes_are_counted_exactly() {
    for (seed, import_table) in (0..12).map(|s| (s, s % 2 == 1)) {
        let mut g = Rng(seed + 1);
        let (rib, _) = rib(1 + seed as usize % 4, Tuning::default());
        table(&rib);
        let mut a = chan(&rib, 1, |c| c.import_table = import_table);
        // 另一家什么都有,丢弃才有得可丢
        let mut b = chan(&rib, 2, |_| {});
        put(&mut b, net("0.0.0.0/0"), 0, at(50));
        let nets: Vec<_> = (0..40).map(|k| net(&format!("10.0.{k}.0/24"))).collect();
        let mut truth: BTreeMap<(Net, u32), u16> = BTreeMap::new();
        let mut seen = 0;
        for step in 0..1500 {
            match g.below(100) {
                0..=2 => {
                    rib.settle();
                    rib.set_intake(CH, Intake::KnownOnly);
                }
                3 => {
                    rib.settle();
                    rib.shed(CH);
                }
                4..=6 => {
                    rib.settle();
                    rib.set_intake(CH, Intake::Open);
                }
                // 增强刷新:从头发一遍;有些对端早就没有了却没说过
                7..=8 => {
                    a.op(ChannelOp::RefreshBegin);
                    truth.retain(|_, _| g.below(20) > 0);
                    for ((n, p), v) in &truth {
                        put(&mut a, *n, *p, at(*v));
                    }
                    a.op(ChannelOp::RefreshEnd);
                    a.flush_wait();
                }
                9 if g.below(4) == 0 => {
                    truth.clear();
                    a.op(ChannelOp::Flush);
                    a.flush_wait();
                }
                x => {
                    let n = nets[g.below(40) as usize];
                    let p = g.below(2) as u32;
                    if x < 70 {
                        let v = 60 + g.below(100) as u16;
                        truth.insert((n, p), v);
                        put(&mut a, n, p, at(v));
                    } else {
                        truth.remove(&(n, p));
                        put(&mut a, n, p, None);
                    }
                }
            }
            if g.below(3) == 0 {
                rib.settle();
                let s = rib.channel_stats(CH).unwrap();
                seen = seen.max(s.missing_routes);
                let have = if import_table {
                    s.raw_routes
                } else {
                    s.imp_routes
                };
                assert_eq!(
                    (have + s.missing_routes) as usize,
                    truth.len(),
                    "种子 {seed} 第 {step} 步:{s:?}"
                );
            }
        }
        assert!(seen > 5, "没怎么缺过,等于没测");
        // 放开后从头发一遍:一条不缺,逐条相同
        rib.set_intake(CH, Intake::Open);
        for ((n, p), v) in &truth {
            put(&mut a, *n, *p, at(*v));
        }
        rib.settle();
        assert_eq!(missing(&rib), 0);
        let have: usize = dump(&rib, T0)
            .values()
            .map(|l| l.iter().filter(|r| r.src.proto == ProtoId(1)).count())
            .sum();
        assert_eq!(have, truth.len());
    }
}

fn limited(max: u32, action: LimitAction) -> Limits {
    Limits {
        receive: Some(Limit { max, action }),
        ..Default::default()
    }
}
fn nth(k: u32) -> Net {
    Net::Ip4(Prefix4::masked((0x0a00_0000 + k).into(), 32).unwrap())
}
/// 一个分片、明细只记 `cap` 条的表,已经在拒收。
fn refusing(cap: usize, f: impl FnOnce(&mut ChannelConfig)) -> (Rib, Arc<Log>, Importer) {
    let t = Tuning {
        max_missing: cap,
        ..Default::default()
    };
    let (rib, log) = rib(1, t);
    table(&rib);
    let i = chan(&rib, 1, f);
    rib.settle();
    rib.set_intake(CH, Intake::KnownOnly);
    (rib, log, i)
}
fn state(rib: &Rib) -> (u32, bool) {
    rib.settle();
    let s = rib.channel_stats(CH).unwrap();
    (s.missing_routes, s.missing_partial > 0)
}

/// 刚好到上限仍是准的;多一条就是"明细不全",撤回了也不恢复,完整重发一遍才清掉。
#[test]
fn list_is_capped_and_only_a_full_resend_clears_it() {
    for (begin, end) in [
        (ChannelOp::RefreshBegin, ChannelOp::RefreshEnd),
        (ChannelOp::ResendBegin, ChannelOp::ResendEnd),
    ] {
        let (rib, _, mut a) = refusing(100, |_| {});
        for k in 0..100 {
            put(&mut a, nth(k), 0, at(100));
        }
        assert_eq!(state(&rib), (100, false));
        put(&mut a, nth(7), 0, at(120));
        assert_eq!(state(&rib), (100, false), "更新已记着的不占新名额");
        put(&mut a, nth(100), 0, at(100));
        assert_eq!(state(&rib), (100, true));
        // 全撤回:真的一条不缺,但我们不能肯定
        for k in 0..101 {
            put(&mut a, nth(k), 0, None);
        }
        assert_eq!(state(&rib), (1, true));
        // 拒收着重发一遍:又漏了,不能清
        a.op(begin);
        for k in 0..150 {
            put(&mut a, nth(k), 0, at(100));
        }
        a.op(end);
        a.flush_wait();
        assert!(state(&rib).1);
        // 放开重发,但没有起止:条数对了,标志还在
        rib.set_intake(CH, Intake::Open);
        for k in 0..150 {
            put(&mut a, nth(k), 0, at(100));
        }
        assert!(state(&rib).1);
        a.op(begin);
        for k in 0..150 {
            put(&mut a, nth(k), 0, at(100));
        }
        assert!(state(&rib).1, "没重发完就不能清");
        a.op(end);
        a.flush_wait();
        assert_eq!(state(&rib), (0, false));
        assert_eq!(dump(&rib, T0).len(), 150);
        // 对端不标明起止的,只算未确认,会话重建才清掉
        let unsure = || rib.channel_stats(CH).unwrap().missing_unsure > 0;
        assert_eq!(unsure(), end == ChannelOp::ResendEnd);
        a.op(ChannelOp::Flush);
        a.flush_wait();
        rib.settle();
        assert!(!unsure());
    }
}

/// 拒收着的也算进接收上限:和全收下时一样,第 `max` 条之后触发;补齐途中不误触发。
#[test]
fn refused_routes_count_towards_the_receive_limit() {
    for (import_table, refuse) in [(false, false), (false, true), (true, false), (true, true)] {
        let (rib, log, mut a) = refusing(1000, |c| {
            c.limits = limited(50, LimitAction::Block);
            c.import_table = import_table;
        });
        if !refuse {
            rib.set_intake(CH, Intake::Open);
        }
        let hits = || log.limits.lock().unwrap().len();
        for _ in 0..3 {
            for k in 0..50 {
                put(&mut a, nth(k), 0, at(100));
            }
        }
        rib.settle();
        assert_eq!(hits(), 0, "刚好到上限不触发");
        put(&mut a, nth(50), 0, at(100));
        rib.settle();
        assert_eq!(hits(), 1);
        assert_eq!(missing(&rib), if refuse { 50 } else { 0 });
        // 放开、补齐:原来缺着的 50 条照收,哪怕先来的是那条超出的
        rib.set_intake(CH, Intake::Open);
        a.op(ChannelOp::RefreshBegin);
        for k in (0..51).rev() {
            put(&mut a, nth(k), 0, at(100));
        }
        a.op(ChannelOp::RefreshEnd);
        a.flush_wait();
        rib.settle();
        assert_eq!((missing(&rib), dump(&rib, T0).len()), (0, 50));
        assert!(!dump(&rib, T0).contains_key(&nth(50)));
    }
}

/// 明细记不下以后:反复更新同一批不会误触发,一直来新的一定触发;补齐途中也不误触发。
#[test]
fn receive_limit_beyond_the_list() {
    let (rib, log, mut a) = refusing(100, |c| c.limits = limited(20_000, LimitAction::Block));
    let hits = || log.limits.lock().unwrap().len();
    let send = |a: &mut Importer, n: u32, med: u16| {
        for k in 0..n {
            let src = a.source(0);
            let attrs = at(med).map(Arc::new);
            a.update(RouteUpdate {
                net: nth(k),
                src,
                attrs,
            });
            if !a.flush() {
                a.flush_wait();
            }
        }
        a.flush_wait();
    };
    for m in 0..5 {
        send(&mut a, 20_000, 100 + m);
    }
    rib.settle();
    assert_eq!(hits(), 0, "真正只有这么多,没有超");
    rib.set_intake(CH, Intake::Open);
    a.op(ChannelOp::RefreshBegin);
    send(&mut a, 20_000, 100);
    a.op(ChannelOp::RefreshEnd);
    a.flush_wait();
    assert_eq!(state(&rib), (0, false));
    assert_eq!((hits(), dump(&rib, T0).len()), (0, 20_000));
    // 全撤,再拒收着灌
    a.op(ChannelOp::Flush);
    a.flush_wait();
    rib.settle();
    rib.set_intake(CH, Intake::KnownOnly);
    send(&mut a, 25_000, 100);
    rib.settle();
    assert_eq!(hits(), 1);
}

/// 拒收着,明细只记 100 条,接收上限 5000;先收下 0..3000,再开始拒收。
fn nearly_full() -> (Rib, Arc<Log>, Importer) {
    let (rib, log, mut a) = refusing(100, |c| c.limits = limited(5000, LimitAction::Block));
    rib.set_intake(CH, Intake::Open);
    announce(&mut a, 0..3000, 100);
    rib.settle();
    rib.set_intake(CH, Intake::KnownOnly);
    (rib, log, a)
}
fn announce(a: &mut Importer, r: std::ops::Range<u32>, v: u16) {
    r.for_each(|k| put(a, nth(k), 0, at(v)));
}
fn hits(log: &Log) -> usize {
    log.limits.lock().unwrap().len()
}
fn about(rib: &Rib) -> u32 {
    rib.settle();
    let s = rib.channel_stats(CH).unwrap();
    s.missing_routes + s.missing_partial
}

/// 不相干的更新、撤销不能把估数压下去,否则夹带着它们就能绕过接收上限。
#[test]
fn unrelated_changes_do_not_lower_the_estimate() {
    // 更新已在表里的
    let (rib, log, mut a) = nearly_full();
    announce(&mut a, 3000..4500, 100);
    let n = about(&rib);
    assert!((1200..=1500).contains(&n), "{n}");
    announce(&mut a, 0..3000, 120);
    assert_eq!(about(&rib), n);
    announce(&mut a, 4500..7000, 100);
    rib.settle();
    assert_eq!(hits(&log), 1);
    // 被上限挡下的不算补上,反复来也不变
    let n = about(&rib);
    for v in 0..3 {
        announce(&mut a, 6500..7000, 130 + v);
        assert!(about(&rib) >= n);
    }
    // 夹带等量的、从没宣告过的撤销
    let (rib, log, mut a) = nearly_full();
    for k in 3000..7000 {
        put(&mut a, nth(k), 0, at(100));
        put(&mut a, nth(1_000_000 + k), 0, None);
    }
    rib.settle();
    assert_eq!(hits(&log), 1);
    // 同一批宣告、撤销、再宣告
    let (rib, log, mut a) = nearly_full();
    for k in 3000..7000 {
        put(&mut a, nth(k), 0, at(100));
        put(&mut a, nth(k), 0, None);
        put(&mut a, nth(k), 0, at(100));
    }
    rib.settle();
    assert_eq!(hits(&log), 1);
}

/// 平常的宣告、撤销交替,还有压力来回、只补了一半又停收,都不误触发。
#[test]
fn ordinary_churn_does_not_hit_the_limit() {
    let (rib, log, mut a) = nearly_full();
    announce(&mut a, 3000..4900, 100);
    for v in 0..5 {
        for k in 4000..4900 {
            put(&mut a, nth(k), 0, None);
        }
        announce(&mut a, 4000..4900, 110 + v);
    }
    rib.settle();
    assert_eq!(hits(&log), 0);
    for (begin, half) in [
        (ChannelOp::RefreshBegin, 4000),
        (ChannelOp::ResendBegin, 4500),
    ] {
        rib.set_intake(CH, Intake::Open);
        a.op(begin);
        announce(&mut a, 0..half, 100);
        rib.settle();
        rib.set_intake(CH, Intake::KnownOnly);
        announce(&mut a, half..4900, 100);
        rib.settle();
        assert_eq!(hits(&log), 0);
        assert!(state(&rib).1);
    }
    rib.set_intake(CH, Intake::Open);
    a.op(ChannelOp::RefreshBegin);
    announce(&mut a, 0..4900, 100);
    a.op(ChannelOp::RefreshEnd);
    a.flush_wait();
    assert_eq!(state(&rib), (0, false));
    assert_eq!((hits(&log), dump(&rib, T0).len()), (0, 4900));
}
