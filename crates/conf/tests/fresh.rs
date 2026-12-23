//! 进表之前设 `bgp_med` / `bgp_next_hop` 的提醒:该报的一处不漏,不该报的不吵。

use rbird_conf::parse_text;

const HEAD: &str = "router id 192.0.2.1;\nprotocol device {}\n";

fn warnings(text: &str) -> Vec<String> {
    let cfg = parse_text("t.conf", format!("{HEAD}{text}"), None).unwrap_or_else(|e| panic!("{e}"));
    let w = cfg.warnings.iter();
    w.filter(|w| w.msg.contains("is not sent to external"))
        .map(|w| format!("{}:{}:{} {}", w.file, w.line, w.col, w.msg))
        .collect()
}

/// 一个外部会话,通道里加 `opts`,协议里加 `more`。
fn ebgp(name: &str, table: &str, opts: &str, more: &str) -> String {
    format!(
        "protocol bgp {name} {{ local 192.0.2.1 as 64496; neighbor 192.0.2.2 as 64497; {more} \
         ipv4 {{ table {table}; import none; export all; {opts} }}; }}\n"
    )
}
fn up(opts: &str) -> String {
    ebgp("up", "master4", opts, "")
}

const NH: &str = "bgp_next_hop = 192.0.2.9;";
const MED: &str = "bgp_med = 5;";

fn in_static(set: &str) -> String {
    format!("protocol static s1 {{ ipv4; route 198.51.100.0/24 blackhole {{ {set} }}; }}\n")
}
fn in_import(set: &str) -> String {
    format!("protocol direct d1 {{ ipv4 {{ import filter {{ {set} accept; }}; }}; }}\n")
}

#[test]
fn every_source_is_reported() {
    for (set, name, instead) in [
        (NH, "bgp_next_hop", "'next hop keep'"),
        (MED, "bgp_med", "'allow bgp_med'"),
    ] {
        let named = format!("filter f1 {{ {set} accept; }}\n");
        let func = format!("function g1() {{ {set} }}\nfilter f2 {{ g1(); accept; }}\n");
        let pipe = |f: &str| {
            format!(
                "ipv4 table t2;\n\
                 protocol static s1 {{ ipv4 {{ table t2; }}; route 198.51.100.0/24 blackhole; }}\n\
                 protocol pipe p1 {{ table t2; peer table master4; {f} }}\n"
            )
        };
        let set1 = format!("filter {{ {set} accept; }}");
        for (what, conf, by) in [
            ("静态路由", in_static(set), "protocol s1"),
            ("direct 的导入过滤器", in_import(set), "protocol d1"),
            (
                "命名过滤器",
                format!("{named}protocol static s1 {{ ipv4 {{ import filter f1; }}; route 198.51.100.0/24 blackhole; }}\n"),
                "filter 'f1'",
            ),
            (
                "过滤器调用的函数",
                format!("{func}protocol static s1 {{ ipv4 {{ import filter f2; }}; route 198.51.100.0/24 blackhole; }}\n"),
                "'g1' used by filter 'f2'",
            ),
            (
                "pipe 导出方向",
                pipe(&format!("import none; export {set1};")),
                "protocol p1",
            ),
            (
                "pipe 导入方向",
                format!(
                    "ipv4 table t2;\n\
                     protocol pipe p1 {{ table master4; peer table t2; import {set1}; export none; }}\n"
                ),
                "protocol p1",
            ),
            (
                "先进别的表,再经 pipe 过来",
                format!(
                    "ipv4 table t2;\n\
                     protocol static s1 {{ ipv4 {{ table t2; }}; route 198.51.100.0/24 blackhole {{ {set} }}; }}\n\
                     protocol pipe p1 {{ table t2; peer table master4; import none; export all; }}\n"
                ),
                "protocol s1",
            ),
        ] {
            let w = warnings(&(conf + &up("")));
            assert_eq!(w.len(), 1, "{what}:{w:?}");
            let has = |s: &str| assert!(w[0].contains(s), "{what}:{s} 不在 {}", w[0]);
            has(&format!(" {name} set in {by} "));
            has("neighbors in up,");
            has(instead);
        }
    }
}

#[test]
fn position_is_the_assignment() {
    let conf = format!(
        "{}protocol static s1 {{ ipv4; route 198.51.100.0/24 blackhole {{\n  bgp_origin = ORIGIN_IGP;\n  {NH}\n}}; }}\n",
        up("")
    );
    let w = warnings(&conf);
    // 头两行,会话一行,静态协议从第 4 行起,赋值在第 6 行
    assert!(w[0].starts_with("t.conf:6:3 "), "{w:?}");
}

#[test]
fn same_code_is_reported_once() {
    // 两条路由、两个会话,再加一个用同名过滤器的协议
    let conf = format!(
        "filter f1 {{ {MED} accept; }}\n\
         protocol static s1 {{ ipv4 {{ import filter f1; }};\n\
           route 198.51.100.0/24 blackhole {{ {NH} }};\n\
           route 203.0.113.0/24 blackhole {{ {NH} }}; }}\n\
         protocol direct d1 {{ ipv4 {{ import filter f1; }}; }}\n{}{}",
        up(""),
        ebgp("up2", "master4", "", "")
    );
    let w = warnings(&conf);
    assert_eq!(w.len(), 2, "{w:?}");
    assert!(
        w[0].contains("bgp_next_hop set in protocol s1 (and 1 more places)"),
        "{w:?}"
    );
    assert!(w[0].contains("neighbors in up, up2,"), "{w:?}");
    assert!(w[1].contains("bgp_med set in filter 'f1' is"), "{w:?}");
}

#[test]
fn harmless_cases_are_silent() {
    let both = format!("{NH} {MED}");
    let quiet = |what: &str, conf: String| {
        let w = warnings(&conf);
        assert!(w.is_empty(), "{what}:{w:?}");
    };
    let src = in_static(&both);
    quiet("没有外部会话", src.clone());
    let ibgp = "protocol bgp i1 { local 192.0.2.1 as 64496; neighbor 192.0.2.2 as 64496; ipv4 { import none; export all; }; }\n";
    quiet("只有内部会话", format!("{src}{ibgp}"));
    let int = "protocol bgp i1 { local 192.0.2.1 as 64496; neighbor 192.0.2.2 internal; ipv4 { import none; export all; }; }\n";
    quiet("只写了 internal", format!("{src}{int}"));
    let member = ebgp(
        "c1",
        "master4",
        "",
        "confederation 64510; confederation member yes;",
    );
    quiet("联盟内的会话", format!("{src}{member}"));
    quiet("不导出", src.clone() + &up("export none;"));
    quiet(
        "别的表",
        format!("ipv4 table t2;\n{src}{}", ebgp("up", "t2", "", "")),
    );
    quiet(
        "只在导出过滤器里设",
        format!(
            "protocol static s1 {{ ipv4; route 198.51.100.0/24 blackhole; }}\n{}",
            up(&format!("export filter {{ {both} accept; }};"))
        ),
    );
    quiet(
        "导出过滤器里又设了一遍",
        src.clone()
            + &up("export filter { bgp_med = bgp_med; bgp_next_hop = bgp_next_hop; accept; };"),
    );
    quiet(
        "拒绝导入",
        format!("protocol static s1 {{ ipv4 {{ import none; }}; route 198.51.100.0/24 blackhole {{ {both} }}; }}\n{}", up("")),
    );
    quiet(
        "来源是 BGP",
        format!(
            "protocol bgp in1 {{ local 192.0.2.1 as 64496; neighbor 192.0.2.3 as 64498; \
             ipv4 {{ import filter {{ {both} accept; }}; export none; }}; }}\n{}",
            up("")
        ),
    );
    quiet("只删不设", in_static("unset(bgp_med);") + &up(""));
}

/// 两条规则各看各的开关。
#[test]
fn options_silence_only_their_own_rule() {
    let src = in_static(&format!("{NH} {MED}"));
    let names = |opts: &str, more: &str| -> Vec<bool> {
        let w = warnings(&(src.clone() + &ebgp("up", "master4", opts, more)));
        [" bgp_next_hop set", " bgp_med set"]
            .map(|s| w.iter().any(|w| w.contains(s)))
            .to_vec()
    };
    assert_eq!(names("", ""), [true, true]);
    assert_eq!(names("next hop self;", ""), [false, true]);
    assert_eq!(names("next hop keep;", ""), [false, true]);
    // 只对来自 BGP 的路由起作用,静态路由照样受影响
    assert_eq!(names("next hop self ebgp;", ""), [true, true]);
    assert_eq!(names("next hop keep ibgp;", ""), [true, true]);
    assert_eq!(names("", "allow bgp_med on;"), [true, false]);
    // rs client 的 MED 本来就不去掉,下一跳默认就是 keep
    assert_eq!(names("", "rs client;"), [false, false]);
    assert_eq!(names("next hop keep off;", "rs client;"), [true, false]);
}
