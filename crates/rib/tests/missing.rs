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
