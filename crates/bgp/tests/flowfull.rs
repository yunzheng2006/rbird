//! flowspec 规则的编号用完了。编号是全进程共用的,单独一个文件,不碍别的测试。

mod common;
use common::*;
use rbird_bgp::af::Af;
use rbird_core::flow::*;

fn rule(k: u32) -> Flow {
    let mut b = Builder::default();
    b.prefix(ty::DST, ip("198.51.100.0"), 24, 0);
    b.ops(ty::DPORT, &[(OP_EQ, k)]);
    b.finish(false).unwrap()
}
/// 一条报文:收几条规则。
fn update(rules: &[u32]) -> Vec<u8> {
    let mut d = vec![0, 1, 133, 0, 0];
    rules
        .iter()
        .for_each(|k| d.extend_from_slice(rule(*k).wire()));
    let mut a = vec![0x40, 1, 1, 0, 0x40, 2, 6, 2, 1];
    a.extend_from_slice(&64496u32.to_be_bytes());
    a.extend_from_slice(&[0x90, 14]);
    a.extend_from_slice(&(d.len() as u16).to_be_bytes());
    a.extend_from_slice(&d);
    let mut m = vec![0, 0];
    m.extend_from_slice(&(a.len() as u16).to_be_bytes());
    m.extend_from_slice(&a);
    m
}

/// 会话不断;新的规则丢掉、限频记日志,已有的规则照样能更新。
#[test]
fn out_of_numbers_loses_only_the_new_rules() {
    let (mut a, mut b) = (config(A, [64496, 65551]), config(B, [64496, 65551]));
    a.channels = vec![channel(Af::FLOW4)];
    b.channels = vec![channel(Af::FLOW4)];
    let mut p = Pair::establish(a, b);
    // 真的路由表会替自己的规则占着,这里的假表不会
    let _held = [1, 2].map(|k| rule(k).into_net().unwrap());
    p.inject(B, 2, &update(&[1, 2]));
    p.run(1);
    assert_eq!(p.n[B].rib.len(), 2);

    flows().use_up();
    let said = |p: &Pair| {
        let all = p.n[B].log.iter();
        all.filter(|l| l.contains("Too many flowspec rules"))
            .count()
    };
    // 夹在中间的两条是新的
    p.inject(B, 2, &update(&[1, 3, 4, 2]));
    p.run(1);
    assert!(p.is_up(), "{:?}", p.n[B].log);
    let mut got: Vec<_> = p.n[B].rib.keys().map(|k| k.0.clone()).collect();
    got.sort();
    let want = [1, 2].map(|k| rule(k).to_string());
    assert_eq!(got, want);
    assert_eq!(said(&p), 2, "在用的两条照收");

    for k in 0..2_000u32 {
        p.inject(B, 2, &update(&[1000 + k]));
    }
    p.run(1);
    assert!(p.is_up() && p.n[B].rib.len() == 2);
    let n = said(&p);
    assert!(n < 300, "记日志没有限频:{n}");
    println!("丢了 2002 条,记了 {n} 条");
}
