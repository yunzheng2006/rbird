//! `protocol l3vpn` 解析出来的值。接受与否、报错文字由 `cases.rs` 与官方逐例对比。

use rbird_conf::diff::{proto_diff, ProtoDiff};
use rbird_conf::{MplsPolicy, ProtoKind, TargetRange, FILTER_ACCEPT, FILTER_REJECT};
use rbird_core::{NetType, Rd};

const HEAD: &str = "router id 192.0.2.1; protocol device {}
mpls domain md { label range vr { start 5000; length 100; }; }; mpls table mt;
ipv4 table i4; vpn4 table v4;
";

fn parse(text: &str) -> rbird_conf::Config {
    rbird_conf::parse_text("t.conf", format!("{HEAD}{text}"), None)
        .unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn values_and_defaults() {
    let c = parse(
        "protocol l3vpn red {
  ipv4 { table i4; }; vpn4 { table v4; preference 7; import none; };
  mpls { label range vr; label policy vrf; };
  rd 64500:1; import target [(rt, 64500, 5..9), (rt, 64500, 1)]; export target (rt, 4200000000, 3);
}",
    );
    let p = c.protos.iter().find(|p| &*p.name == "red").unwrap();
    let ProtoKind::L3vpn(v) = &p.kind else {
        panic!("{:?}", p.kind);
    };
    assert_eq!(v.rd, Rd(64500 << 32 | 1));
    let rt = |n: u64| 0x0002_0000_0000_0000 | 64500 << 32 | n;
    let range = |from, to| TargetRange { from, to };
    // 与写的次序无关
    assert_eq!(v.import_target, [range(rt(1), rt(1)), range(rt(5), rt(9))]);
    let four = 0x0202 << 48 | 4_200_000_000 << 16 | 3;
    assert_eq!(v.export_target, [range(four, four)]);

    let ch = |t| p.channels.iter().find(|c| c.net_type == t).unwrap();
    let (ip, vpn, mpls) = (ch(NetType::Ip4), ch(NetType::Vpn4), ch(NetType::Mpls));
    // 默认两个方向都放行,进 IP 表的优先级低于 BGP
    assert_eq!(
        (ip.in_filter, ip.out_filter),
        (FILTER_ACCEPT, FILTER_ACCEPT)
    );
    assert_eq!((ip.preference, vpn.preference), (80, 7));
    assert_eq!(
        (vpn.in_filter, vpn.out_filter),
        (FILTER_REJECT, FILTER_ACCEPT)
    );
    let m = mpls.mpls.as_ref().unwrap();
    assert_eq!((m.domain, m.range, m.policy), (0, 2, MplsPolicy::Vrf));
    assert_eq!(c.mpls_domains[0].ranges[m.range].start, 5000);
}

#[test]
fn only_the_distinguisher_needs_a_restart() {
    let text = |rd: &str, rt: &str| {
        format!("protocol l3vpn red {{ ipv4 {{ table i4; }}; vpn4 {{ table v4; }}; mpls; rd {rd}; route target (rt, 64500, {rt}); }}")
    };
    let old = parse(&text("64500:1", "1"));
    let diff = |t: String| {
        let new = rbird_conf::parse_text("t.conf", format!("{HEAD}{t}"), Some(&old)).unwrap();
        let find = |c: &rbird_conf::Config| {
            let p = c.protos.iter().find(|p| &*p.name == "red");
            p.unwrap().clone()
        };
        proto_diff(&old, &find(&old), &new, &find(&new))
    };
    assert_eq!(diff(text("64500:1", "1")), ProtoDiff::Same);
    assert!(matches!(
        diff(text("64500:1", "2")),
        ProtoDiff::Reconfigure { .. }
    ));
    assert_eq!(diff(text("64500:2", "1")), ProtoDiff::Restart);
}
