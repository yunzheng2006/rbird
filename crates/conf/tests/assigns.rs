//! 属性在哪里被赋值。

use rbird_conf::{parse_text, Config, ProtoKind};
use rbird_core::{AttrCode, FilterId};

fn parse(text: &str) -> Config {
    match parse_text("t.conf", format!("protocol device {{}}\n{text}"), None) {
        Ok(c) => c,
        Err(e) => panic!("{e}"),
    }
}
fn at(c: &Config, id: FilterId, code: AttrCode) -> Vec<String> {
    c.program
        .assigns(id, code)
        .iter()
        .map(|s| {
            let unit = s.unit.as_deref().unwrap_or("-");
            format!("{unit} {}:{}:{}", s.file, s.line, s.col)
        })
        .collect()
}

#[test]
fn follows_calls_and_reports_once() {
    let c = parse(
        "function deep()\n{\n  if net.len > 8 then\n    bgp_med = 7;\n}\n\
         function both() { deep(); deep(); bgp_next_hop = 192.0.2.1; }\n\
         filter f { both(); both(); bgp_med = 1; bgp_community.add((1,2)); accept; }\n\
         filter other { unset(bgp_med); if bgp_med = 5 then reject; accept; }\n\
         protocol static { ipv4 { import filter f; export filter other; }; }",
    );
    let ch = &c.protos[1].channels[0];
    assert_eq!(
        at(&c, ch.in_filter, AttrCode::BGP_MED),
        ["deep t.conf:5:5", "f t.conf:8:28"]
    );
    assert_eq!(
        at(&c, ch.in_filter, AttrCode::BGP_NEXT_HOP),
        ["both t.conf:7:35"]
    );
    assert_eq!(
        at(&c, ch.in_filter, AttrCode::BGP_COMMUNITY),
        ["f t.conf:8:41"]
    );
    assert!(at(&c, ch.in_filter, AttrCode::BGP_LOCAL_PREF).is_empty());
    // unset 和读取都不算
    assert!(at(&c, ch.out_filter, AttrCode::BGP_MED).is_empty());
    assert!(at(&c, rbird_conf::FILTER_ACCEPT, AttrCode::BGP_MED).is_empty());
}

#[test]
fn covers_anonymous_filters_and_route_statements() {
    let c = parse(
        "function m() { bgp_med = 9; }\n\
         protocol static { ipv4 { import filter { bgp_med = 2; accept; }; };\n\
         route 192.0.2.0/24 blackhole { bgp_med = 5; };\n\
         route 198.51.100.0/24 blackhole { m(); }; }",
    );
    let p = &c.protos[1];
    let ProtoKind::Static(s) = &p.kind else {
        panic!()
    };
    assert_eq!(
        at(&c, p.channels[0].in_filter, AttrCode::BGP_MED),
        ["- t.conf:3:42"]
    );
    assert_eq!(
        at(&c, s.routes[0].cmds.unwrap(), AttrCode::BGP_MED),
        ["- t.conf:4:32"]
    );
    assert_eq!(
        at(&c, s.routes[1].cmds.unwrap(), AttrCode::BGP_MED),
        ["m t.conf:2:16"]
    );
}
