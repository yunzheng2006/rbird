//! 只凭来源就能断定必拒:判得出该判的,拿不准的一律答假。

use rbird_core::RtsSource;

fn ask(filter: &str) -> bool {
    let text = format!(
        "define L = [ 10.0.0.0/8+ ];\nfunction dev() -> bool {{ return source = RTS_DEVICE; }}\nprotocol device {{ }}\nprotocol static {{ ipv4 {{ export {filter}; }}; }}"
    );
    let c = rbird_conf::parse_text("t.conf", text.as_str(), None)
        .unwrap_or_else(|e| panic!("{e:?}\n{text}"));
    rbird_filter::compile(&c, c.protos[1].channels[0].out_filter).rejects_source(RtsSource::Bgp)
}

#[test]
fn rejects_by_source_alone() {
    for f in [
        "none",
        "where source = RTS_DEVICE",
        "where source = RTS_DEVICE && net ~ L",
        "where dev() && net ~ L",
        "filter { reject; }",
        "filter { if source = RTS_DEVICE && net ~ L then { ospf_metric1 = 10; accept; } if source = RTS_DEVICE && ifname ~ \"svc\" then { ospf_metric1 = 10; accept; } reject; }",
        "filter { if source != RTS_BGP then accept; reject; }",
        "filter { case source { RTS_BGP: reject; else: accept; } }",
    ] {
        assert!(ask(f), "{f}");
    }
    for f in [
        "all",
        // 集合匹配不提前算,当作说不准
        "where source ~ [ RTS_DEVICE, RTS_STATIC ]",
        "where source = RTS_BGP",
        "where net ~ L",
        // 结果是必拒,但要先看别的才走得到,不值得去证
        "where net ~ L && source = RTS_DEVICE",
        "filter { if source = RTS_DEVICE then accept; if net ~ L then accept; reject; }",
        "filter { print \"x\"; reject; }",
        "filter { if source = RTS_DEVICE then accept; print net; reject; }",
        "filter { if source = RTS_DEVICE then accept; bgp_med = 1; reject; }",
        // 两头都不说的会记一条错误日志
        "filter { if source = RTS_DEVICE then accept; }",
    ] {
        assert!(!ask(f), "{f}");
    }
}
