//! 不起作用的选项必须点名提示或报错,不得默默接受。

fn parse(text: &str) -> Result<Vec<(u32, u32, String)>, String> {
    match rbird_conf::parse_text("t.conf", format!("protocol device {{}}\n{text}\n"), None) {
        Ok(c) => Ok(c
            .warnings
            .into_iter()
            .map(|w| (w.line, w.col, w.msg))
            .collect()),
        Err(e) => Err(e.to_string()),
    }
}
const BGP: &str = "protocol bgp { local as 64500; neighbor 192.0.2.1 as 64501; ";

#[test]
fn ineffective_options_are_reported() {
    for (text, name) in [
        ("ipv4 table t { gc threshold 5; };".into(), "gc threshold"),
        ("ipv4 table t { gc period 5 s; };".into(), "gc period"),
        ("debug latency on;".into(), "debug latency"),
        ("debug latency limit 5 ms;".into(), "debug latency limit"),
        ("watchdog warning 5 s;".into(), "watchdog warning"),
        (
            "protocol kernel { ipv4; netlink rx buffer 100000; }".into(),
            "netlink rx buffer",
        ),
        (format!("{BGP} setkey no; }}"), "setkey"),
    ] {
        let w = parse(&text).unwrap();
        assert!(
            w.iter().any(|w| w.0 == 2 && w.2.contains(name)),
            "{text}: {w:?}"
        );
    }
    assert!(parse("debug latency off;").unwrap().is_empty());
}

#[test]
fn unsupported_options_are_rejected() {
    for (text, name) in [
        ("mrtdump \"/tmp/a\";".into(), "mrtdump"),
        ("watchdog timeout 5 s;".into(), "watchdog timeout"),
        (format!("{BGP} disable rx; }}"), "disable rx"),
    ] {
        let e = parse(&text).unwrap_err();
        assert!(e.starts_with("t.conf:2:") && e.contains(name), "{e}");
    }
    parse("watchdog timeout 0 s;").unwrap();
    parse(&format!("{BGP} disable rx no; }}")).unwrap();
}

/// 官方把弃用提示的位置报在值后面的分号上。
#[test]
fn deprecated_option_position() {
    let line = format!("{BGP} start delay time 3; }}");
    let w = parse(&line).unwrap();
    let semi = line.find("3;").unwrap() as u32 + 2;
    assert_eq!((w[0].0, w[0].1), (2, semi), "{w:?}");
}
