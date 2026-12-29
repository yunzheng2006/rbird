//! 重配置的比较:哪些改动要重启、哪些只重载、哪些什么都不用做。

use rbird_conf::diff::{proto_diff, ProtoDiff};
use rbird_conf::{parse_text, Config};

const BASE: &str = r#"
define NETS = [192.0.2.0/24+, 198.51.100.0/24];
define LIMIT = 24;
function inner(int x) -> bool { return x <= LIMIT; }
function outer() -> bool { return inner(net.len) && net ~ NETS; }
filter fin { if outer() then accept; reject; }
ipv4 table t2;
template bgp tb { local as 64500; hold time 90; ipv4 { import filter fin; export none; }; }
protocol device {}
protocol kernel k1 { ipv4 { export all; }; }
protocol static s1 { ipv4; route 192.0.2.0/24 blackhole { bgp_med = 5; }; }
protocol pipe pp { table master4; peer table t2; import none; export where net.len < 20; }
protocol bgp b1 from tb { neighbor 192.0.2.1 as 64501; password "x"; }
protocol bgp b2 from tb { neighbor 192.0.2.2 as 64501; ipv4 { export where outer(); }; }
protocol ospf v2 o1 { ipv4; area 0 { interface "eth0" { cost 5; }; }; }
"#;

fn parse(text: &str, prev: Option<&Config>) -> Config {
    match parse_text("t.conf", text, prev) {
        Ok(c) => c,
        Err(e) => panic!("{e}"),
    }
}

/// 每个协议一个字:`=` 不变,`r` 重启,`.` 原地换,`i`/`o` 重载入/出方向。
fn diff(from: &str, to: &str) -> String {
    let old = parse(BASE, None);
    assert!(BASE.contains(from), "{from}");
    let new = parse(&BASE.replace(from, to), Some(&old));
    let mut s = Vec::new();
    for n in &new.protos {
        let Some(o) = old.protos.iter().find(|o| o.name == n.name) else {
            s.push(format!("{}:new", n.name));
            continue;
        };
        assert_eq!((o.id, o.channels.len()), (n.id, n.channels.len()));
        let d = match proto_diff(&old, o, &new, n) {
            ProtoDiff::Same => continue,
            ProtoDiff::Restart => "restart".to_string(),
            ProtoDiff::Reconfigure { channels } => {
                let f = |b: bool, c: &'static str| if b { c } else { "" };
                let c: String = channels
                    .iter()
                    .map(|c| [f(c.reload_in, "i"), f(c.reload_out, "o")].concat())
                    .collect();
                format!("reconf{c}")
            }
        };
        s.push(format!("{}:{d}", n.name));
    }
    s.join(" ")
}

/// 版本范围、`ignore max length`、周期交给协议自己定要不要重启;服务器换了一定重启。
#[test]
fn rpki_decisions() {
    let cf = |s: &str| {
        format!("roa4 table r4; protocol rpki r {{ roa4 {{ table r4; }}; remote 192.0.2.1 port 8282; {s} }}")
    };
    let old = parse(&cf(""), None);
    let d = |text: &str| {
        let new = parse(text, Some(&old));
        proto_diff(&old, &old.protos[0], &new, &new.protos[0])
    };
    assert!(matches!(d(&cf("")), ProtoDiff::Same));
    for s in [
        "max version 1;",
        "min version 1;",
        "ignore max length;",
        "retry 90;",
        "refresh keep 900;",
    ] {
        assert!(matches!(d(&cf(s)), ProtoDiff::Reconfigure { .. }), "{s}");
    }
    let port = cf("").replace("8282", "8283");
    assert!(matches!(d(&port), ProtoDiff::Restart));
}

#[test]
fn reconfigure_decisions() {
    for (from, to, want) in [
        ("\ndefine", "\n# 只多了注释和空行\n\ndefine", ""),
        ("LIMIT = 24", "LIMIT = 25", "b1:reconfi b2:reconfio"),
        // 写法不同、内容相同
        (
            "[192.0.2.0/24+, 198.51.100.0/24]",
            "[198.51.100.0/24, 192.0.2.0/24+]",
            "",
        ),
        // 只改被间接调用的函数,用到它的过滤器都算变了
        ("x <= LIMIT", "x < LIMIT", "b1:reconfi b2:reconfio"),
        (
            "198.51.100.0/24]",
            "198.51.100.0/25]",
            "b1:reconfi b2:reconfio",
        ),
        ("net.len < 20", "net.len < 21", "pp:reconfo"),
        // 过滤器改名不算变化
        ("filter fin {", "filter other { accept; }\nfilter fin {", ""),
        ("hold time 90", "hold time 91", "b1:restart b2:restart"),
        ("password \"x\"", "password \"y\"", "b1:restart"),
        ("192.0.2.2 as 64501", "192.0.2.2 as 64502", "b2:restart"),
        ("bgp_med = 5", "bgp_med = 6", "s1:reconf"),
        (
            "192.0.2.0/24 blackhole",
            "192.0.2.0/25 blackhole",
            "s1:reconf",
        ),
        ("cost 5", "cost 6", "o1:reconf"),
        (
            "ospf v2 o1 { ",
            "ospf v2 o1 { rfc1583compat; ",
            "o1:restart",
        ),
        ("export all; }", "export all; preference 5; }", "k1:reconfi"),
        (
            "protocol device {}",
            "protocol device {}\nprotocol static s0 { ipv4; }",
            "s0:new",
        ),
    ] {
        assert_eq!(diff(from, to), want, "{from} -> {to}");
    }
}

/// 具名过滤器逐个比较:引用的常量、集合、间接调用的函数变了都算变。
#[test]
fn named_filters_follow_references() {
    use rbird_conf::{diff::filter_same, Symbol};
    let old = parse(BASE, None);
    let id = |c: &Config| match c.symbols.get("fin") {
        Some(Symbol::Filter(f)) => *f,
        _ => panic!("没有过滤器 fin"),
    };
    for (from, to, same) in [
        ("cost 5", "cost 6", true),
        ("LIMIT = 24", "LIMIT = 25", false),
        ("198.51.100.0/24]", "198.51.100.0/25]", false),
        ("x <= LIMIT", "x < LIMIT", false),
        // 没被引用的定义不算
        ("\ndefine NETS", "\ndefine OTHER = 1;\ndefine NETS", true),
    ] {
        let new = parse(&BASE.replacen(from, to, 1), Some(&old));
        assert_eq!(filter_same(&new, id(&new), &old, id(&old)), same, "{to}");
    }
}

/// 换配置时按名字沿用编号;没变的大集合和代码共用同一份内存。
#[test]
fn ids_follow_names() {
    let old = parse(BASE, None);
    let text = BASE.replace(
        "ipv4 table t2;",
        "ipv4 table t0;\nipv4 table t2;\nprotocol static s0 { ipv4; }",
    );
    let new = parse(&text, Some(&old));
    for t in &old.tables {
        assert!(new.tables.iter().any(|n| n.name == t.name && n.id == t.id));
    }
    for p in &old.protos {
        let n = new.protos.iter().find(|n| n.name == p.name).unwrap();
        assert_eq!(p.id, n.id);
        for (a, b) in p.channels.iter().zip(&n.channels) {
            assert_eq!((a.id, a.table), (b.id, b.table));
        }
    }
    let s0 = new.protos.iter().find(|p| &*p.name == "s0").unwrap();
    assert!(old.protos.iter().all(|p| p.id != s0.id));
}

/// 标签域和标签段按名字认:前面多出一个只会让下标变,要换上新配置,但不重启、不重载。
#[test]
fn mpls_channels_follow_names() {
    let conf = |domains: &str, chan: &str| {
        format!(
            "{domains} mpls table mt; protocol static s {{ ipv4; mpls {{ domain d1; table mt; {chan} }}; }}"
        )
    };
    let r = "label range r1 { start 5000; length 9; };";
    let base = conf(&format!("mpls domain d1 {{ {r} }};"), "label range r1;");
    let old = parse(&base, None);
    for (domains, chan, want) in [
        (
            format!("mpls domain d1 {{ {r} }};"),
            "label range r1;",
            None,
        ),
        (
            format!("mpls domain d0; mpls domain d1 {{ {r} }};"),
            "label range r1;",
            Some((false, false)),
        ),
        (
            format!("mpls domain d1 {{ label range r0 {{ start 6000; length 9; }}; {r} }};"),
            "label range r1;",
            Some((false, false)),
        ),
        (
            format!("mpls domain d1 {{ {r} }};"),
            "",
            Some((false, true)),
        ),
        (
            format!("mpls domain d1 {{ {r} }};"),
            "label range r1; label policy aggregate;",
            Some((false, true)),
        ),
    ] {
        let new = parse(&conf(&domains, chan), Some(&old));
        let got = match proto_diff(&old, &old.protos[0], &new, &new.protos[0]) {
            ProtoDiff::Same => None,
            ProtoDiff::Restart => Some((true, false)),
            ProtoDiff::Reconfigure { channels } => {
                Some((false, channels.iter().any(|c| c.reload_in)))
            }
        };
        assert_eq!(got, want, "{domains} {chan}");
    }
    // 换到别的域
    let two = "mpls domain d1; mpls domain d2;";
    let a = parse(&conf(two, ""), None);
    let b = parse(
        &conf(two, "").replace("domain d1; table", "domain d2; table"),
        Some(&a),
    );
    let d = proto_diff(&a, &a.protos[0], &b, &b.protos[0]);
    assert!(matches!(d, ProtoDiff::Restart));
}
