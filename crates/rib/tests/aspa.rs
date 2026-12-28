//! ASPA 表经路由表到过滤器:几个来源合起来算,改、撤都看得见;收下的当场生效,不等进表。

mod common;
use common::*;
use rbird_core::*;
use rbird_rib::*;
use std::sync::Arc;
use std::time::{Duration, Instant};

const T: TableId = TableId(7);

fn chan(rib: &Rib, id: u32, name: &str) -> Importer {
    rib.add_proto(ProtoId(id), name, ProtoClass::Static);
    let c = ChannelConfig::new(ChannelId(id), ProtoId(id), "aspa", T);
    rib.open_channel(c).unwrap().importer()
}
fn put(i: &mut Importer, asn: u32, p: Option<&[u32]>) {
    let src = i.source(0);
    let attrs = p.map(|p| {
        let mut a = RouteAttrs::new(RtsSource::Static, Dest::None, 100);
        a.ext
            .set(AttrCode::ASPA_PROVIDERS, AttrFlags(0), AttrRef::Clist(p));
        Arc::new(a)
    });
    let net = Net::Aspa(asn);
    i.update(RouteUpdate { net, src, attrs });
}
fn list(rib: &Rib, asn: u32) -> Option<Vec<u32>> {
    let mut v = None;
    rib.filter_env().with_aspa(T, &mut |t| {
        let mut l = vec![];
        if t.providers(asn, &mut |p| l.extend_from_slice(p)) {
            l.sort();
            v = Some(l);
        }
        RoaResult::Unknown
    });
    v
}
fn soon(rib: &Rib, asn: u32, want: Option<&[u32]>) {
    let end = Instant::now() + Duration::from_secs(5);
    while list(rib, asn).as_deref() != want {
        assert!(Instant::now() < end, "{:?} ≠ {want:?}", list(rib, asn));
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn providers_from_several_sources() {
    let (rib, _) = rib(3, Tuning::default());
    rib.create_table(T, TableConfig::new("at", NetType::Aspa))
        .unwrap();
    let (mut a, mut b) = (chan(&rib, 1, "a"), chan(&rib, 2, "b"));
    put(&mut a, 64500, Some(&[1, 2]));
    a.take_effect();
    assert_eq!(list(&rib, 64500), Some(vec![1, 2]), "收下就该看得见");
    a.flush_wait();
    put(&mut b, 64500, Some(&[3]));
    b.flush_wait();
    soon(&rib, 64500, Some(&[1, 2, 3]));
    // 换掉的当场不再算,别的来源的还在
    put(&mut a, 64500, Some(&[]));
    a.take_effect();
    assert_eq!(list(&rib, 64500), Some(vec![3]));
    a.flush_wait();
    soon(&rib, 64500, Some(&[3]));
    put(&mut b, 64500, None);
    b.flush_wait();
    soon(&rib, 64500, Some(&[]));
    put(&mut a, 64500, None);
    a.flush_wait();
    soon(&rib, 64500, None);
    // 表里、过滤器看到的一直一致:过几轮标记之后也不变样
    for k in 1..=3000 {
        put(&mut a, k, Some(&[k + 1]));
    }
    a.flush_wait();
    soon(&rib, 3000, Some(&[3001]));
    std::thread::sleep(Duration::from_millis(100));
    for k in 1..=3000 {
        assert_eq!(list(&rib, k), Some(vec![k + 1]));
    }
}
