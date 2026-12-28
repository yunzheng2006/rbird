//! 对端不断换 path id,来源编号转了好几圈:还在用的来源,路由一条不少、不被顶掉。

mod common;
use common::*;
use rbird_core::*;
use rbird_rib::*;
use std::sync::Arc;
use std::time::Duration;

const CH: ChannelId = ChannelId(1);
const KEPT: u32 = 8;

#[test]
fn path_ids_go_round_without_replacing_routes_in_use() {
    let (rib, _) = rib(2, Tuning::default());
    rib.set_source_bounds(SourceBounds {
        max: 200,
        idle: 16,
        ttl: Duration::from_millis(2),
        gap: Duration::ZERO,
    });
    rib.create_table(T0, TableConfig::new("master4", NetType::Ip4))
        .unwrap();
    rib.add_proto(ProtoId(1), "p1", ProtoClass::Static);
    let c = ChannelConfig::new(CH, ProtoId(1), "ipv4", T0);
    let mut i = rib.open_channel(c).unwrap().importer();
    let at = |k: u32| net(&format!("10.0.{}.0/24", k % KEPT));
    let a = |k: u32| Some(Arc::new(attrs(100, &format!("192.0.2.{}", k % 250 + 1))));
    let kept: Vec<RouteSrc> = (0..KEPT).map(|k| i.source(k)).collect();
    for (k, src) in (0..).zip(&kept) {
        i.update(RouteUpdate {
            net: at(k),
            src: *src,
            attrs: a(k),
        });
    }
    i.flush_wait();
    rib.settle();
    let (mut laps, mut last) = (0, 0);
    // 每轮 20 个新 path id,落在同样的前缀上:撞了编号就会顶掉原来那条
    for round in 0..100u32 {
        let ids = 1000 + round * 20..1020 + round * 20;
        for on in [true, false] {
            for k in ids.clone() {
                let src = i.source(k);
                assert!(!kept.contains(&src), "{src:?}");
                if on {
                    laps += u32::from(src.global < last);
                    last = src.global;
                }
                i.update(RouteUpdate {
                    net: at(k),
                    src,
                    attrs: a(k).filter(|_| on),
                });
            }
            i.flush_wait();
            rib.settle();
            let n: usize = dump(&rib, T0).values().map(Vec::len).sum();
            assert_eq!(n, KEPT as usize + if on { 20 } else { 0 }, "第 {round} 轮");
        }
        std::thread::sleep(Duration::from_millis(3));
    }
    assert!(laps >= 5, "没转够圈:{laps}");
    let have = dump(&rib, T0);
    for (k, src) in (0..).zip(&kept) {
        let r = &have[&at(k)][0];
        assert_eq!((r.src.private, r.src.global), (k, src.global));
        assert_eq!(*r.attrs, *a(k).unwrap());
        // 编号没变,撤得掉
        let again = i.source(k);
        assert_eq!(again, *src);
        i.update(RouteUpdate {
            net: at(k),
            src: again,
            attrs: None,
        });
    }
    i.flush_wait();
    rib.settle();
    assert!(dump(&rib, T0).is_empty());
}
