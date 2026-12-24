//! 出方向过滤器的线索:找得出、只留必要的;拿不准的答说不准。

use rbird_core::Clue;

fn ask(filter: &str, v6: bool) -> Option<Vec<Clue>> {
    let text = format!(
        "define OWN4 = [ 192.0.2.0/24+ ];\ndefine OWN6 = [ 2001:db8::/32+ ];\ndefine BAD4 = [ 10.0.0.0/8+ ];\n\
         function own() -> bool {{ case net.type {{ NET_IP4: return net ~ OWN4; NET_IP6: return net ~ OWN6; }} return false; }}\n\
         function bad() -> bool {{ return net ~ BAD4 || net.len > 24; }}\n\
         function tag(int n) -> bool {{ return (64496, 1, n) ~ bgp_large_community; }}\n\
         function late() {{ if tag(9) then bgp_path.prepend(64496); }}\n\
         roa4 table r4; roa6 table r6;\n\
         protocol device {{ }}\nprotocol static {{ ipv4 {{ export {filter}; }}; }}"
    );
    let c = rbird_conf::parse_text("t.conf", text.as_str(), None)
        .unwrap_or_else(|e| panic!("{e:?}\n{text}"));
    rbird_filter::compile(&c, c.protos[1].channels[0].out_filter).clues(v6)
}
fn count(filter: &str) -> Option<usize> {
    ask(filter, false).map(|v| v.len())
}

#[test]
fn finds_what_a_route_must_have() {
    for (f, n) in [
        ("none", 0),
        ("filter { reject; }", 0),
        ("where net ~ OWN4", 1),
        ("where own()", 1),
        ("where tag(1)", 1),
        ("where (64496, 5) ~ bgp_community", 1),
        ("where (rt, 64496, 5) ~ bgp_ext_community", 1),
        // 只用来排除的不算
        ("filter { if bad() || tag(4) then reject; if own() then accept; reject; }", 1),
        // 两条都要的,留一条就够
        ("where tag(1) && own()", 1),
        ("where tag(1) || own()", 2),
        ("filter { if own() then { late(); accept; } if tag(1) then { if !tag(2) then reject; accept; } reject; }", 2),
        // 中了之后做什么都无所谓:改属性、打印、查 ROA
        ("filter { if tag(1) then { print net; bgp_med = 1; if roa_check(r4) = ROA_VALID then accept; } reject; }", 1),
        ("filter { if source = RTS_DEVICE && !own() then reject; if own() then accept; reject; }", 1),
        ("filter { if bgp_path ~ [= * 64511 * =] then reject; if tag(1) then accept; reject; }", 1),
    ] {
        assert_eq!(count(f), Some(n), "{f}");
    }
    // 两个地址族各用各的集合
    let [a, b] = [false, true].map(|v6| ask("where own()", v6).unwrap());
    assert!(a.len() == 1 && b.len() == 1 && !a[0].same(&b[0]));
    // 同一个集合,两个过滤器里认得出是同一条
    let text = "define OWN = [ 192.0.2.0/24+ ];\nprotocol device { }\n\
        protocol static a { ipv4 { export where net ~ OWN; }; }\n\
        protocol static b { ipv4 { export where net ~ OWN && net.len < 28; }; }";
    let c = rbird_conf::parse_text("t.conf", text, None).unwrap();
    let get = |i: usize| rbird_filter::compile(&c, c.protos[i].channels[0].out_filter).clues(false);
    let (x, y) = (get(1).unwrap(), get(2).unwrap());
    assert!(x.len() == 1 && y.len() == 1 && x[0].same(&y[0]));
}

#[test]
fn gives_up_when_unsure() {
    for f in [
        "all",
        "where source = RTS_BGP",
        "where bgp_med > 5",
        "where !own()",
        "filter { if tag(1) then reject; accept; }",
        // 一条都不中也有动静
        "filter { print net; if own() then accept; reject; }",
        "filter { if own() then accept; print \"no\"; reject; }",
        "filter { bgp_med = 1; if own() then accept; reject; }",
        // 结果可能随 ROA 变
        "filter { if roa_check(r4) = ROA_VALID then accept; if own() then accept; reject; }",
        // 自己加上的团体
        "filter { bgp_large_community.add((64496, 1, 1)); if tag(1) then accept; reject; }",
        // 两头都不说的会记一条错误日志
        "filter { if own() then accept; }",
    ] {
        assert_eq!(count(f), None, "{f}");
    }
}

/// 写得再长也很快有答案:线索太多、路太多都直接说不准,不会反复走图。
#[test]
fn long_filters_do_not_take_long() {
    let list = |n: usize, f: &dyn Fn(usize) -> String| (0..n).map(f).collect::<String>();
    // 几百条各不相同的线索
    let many = list(800, &|k| format!("if tag({}) then accept; ", 100 + k));
    // 线索数没超,但每条带着很长的条件:走一遍还行,去掉每条都重走一遍就太久了
    let mixed = |n: usize, long: usize| {
        let more = list(long, &|k| format!("net.len != {} && ", k % 30));
        let v = list(n, &|k| {
            format!("if {more}(64496, {k}) ~ bgp_community then accept; ")
        });
        format!("filter {{ {v} reject; }}")
    };
    // 不多不少,正好还答得出
    let some = list(20, &|k| format!("if tag({k}) then accept; "));
    let t = std::time::Instant::now();
    assert_eq!(count(&format!("filter {{ {many} reject; }}")), None);
    assert_eq!(count(&mixed(2, 200)), Some(2));
    assert_eq!(count(&mixed(20, 200)), None);
    assert_eq!(count(&format!("filter {{ {some} reject; }}")), Some(20));
    println!("三个过滤器连编译共 {:?}", t.elapsed());
    assert!(t.elapsed().as_millis() < 1500);
}
