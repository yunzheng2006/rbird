//! 打平的静态路由。

use rbird_conf::{parse_text, static_ties};

fn ties(text: &str) -> Vec<String> {
    let cfg = match parse_text("t.conf", format!("protocol device {{}}\n{text}"), None) {
        Ok(c) => c,
        Err(e) => panic!("{e}"),
    };
    static_ties(&cfg)
        .iter()
        .map(|t| {
            let sure = if t.certain { "" } else { "?" };
            format!(
                "{} {} {} {}{sure}",
                t.table,
                t.net,
                t.preference,
                t.protos.join(",")
            )
        })
        .collect()
}

const R: &str = "route 192.0.2.0/24 blackhole;";

#[test]
fn finds_ties_in_order() {
    let got = ties(&format!(
        "ipv4 table t2;\n\
         protocol static c {{ ipv4; {R} route 198.51.100.0/24 blackhole; }}\n\
         protocol static a {{ ipv4; route 198.51.100.0/24 unreachable; {R} {R} }}\n\
         protocol static b {{ ipv4; {R} route 203.0.113.0/24 blackhole; }}\n\
         protocol static other {{ ipv4 {{ table t2; }}; {R} }}\n\
         protocol static high {{ ipv4 {{ preference 201; }}; {R} }}\n\
         protocol static stopped {{ disabled; ipv4; {R} }}\n\
         protocol static rej {{ ipv4 {{ import none; }}; {R} }}"
    ));
    assert_eq!(
        got,
        [
            "master4 198.51.100.0/24 200 c,a",
            "master4 192.0.2.0/24 200 c,a,b"
        ]
    );
}

#[test]
fn same_protocol_twice_is_not_a_tie() {
    assert!(ties(&format!("protocol static a {{ ipv4; {R} {R} }}")).is_empty());
}

#[test]
fn marks_uncertain_ones() {
    let with = |route: &str, chan: &str| {
        ties(&format!(
            "function up() {{ preference = 250; }}\n\
             protocol static a {{ ipv4; {R} }}\n\
             protocol static b {{ ipv4 {{ {chan} }}; route 192.0.2.0/24 blackhole {route}; }}"
        ))
        .remove(0)
    };
    let sure = "master4 192.0.2.0/24 200 a,b";
    // 附加语句不碰优先级的照样能断定
    assert_eq!(with("{ bgp_med = 5; }", ""), sure);
    assert_eq!(with("{ preference = 250; }", ""), format!("{sure}?"));
    assert_eq!(with("{ up(); }", ""), format!("{sure}?"));
    assert_eq!(with("", "import where net.len > 5;"), format!("{sure}?"));
}

/// 二十万条也只扫一遍。
#[test]
fn many_routes() {
    let routes = |n: u32| -> String {
        (0..n)
            .map(|i| {
                format!(
                    "route {}/32 blackhole;\n",
                    std::net::Ipv4Addr::from(0x0a00_0000 + i)
                )
            })
            .collect()
    };
    let got = ties(&format!(
        "protocol static a {{ ipv4; {} }}\nprotocol static b {{ ipv4; {} }}",
        routes(100_000),
        routes(100_000)
    ));
    assert_eq!(got.len(), 100_000);
}
