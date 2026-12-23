//! 口令不得出现在错误信息、警告和 `Debug` 输出里。

const PW: &str = "Sup3rS3cretW0rd";

fn bgp(items: &str) -> String {
    format!(
        "protocol device {{}}\nprotocol bgp a {{ local as 64500; neighbor 192.0.2.1 as 64501; {items} }}"
    )
}

/// 出错位置在口令上、口令后面、口令里面,各种写法都试。
#[test]
fn errors_do_not_quote_secrets() {
    let long = PW.repeat(8);
    let cases = [
        bgp(&format!("password \"{PW}\" foo;")),
        bgp(&format!("password \"{PW}\"")),
        bgp(&format!("password \"{PW}")),
        bgp(&format!("password \"{PW}\n\";")),
        bgp(&format!("password {PW};")),
        bgp(&format!("password '{PW}';")),
        bgp(&format!("password '{PW} x';")),
        bgp(&format!("foo \"{PW}\";")),
        bgp(&format!("hold time \"{PW}\";")),
        bgp(&format!("password \"{PW}\"; ipv4 {{ import \"{PW}\"; }};")),
        bgp(&format!("password \"{PW}\" + 1;")),
        // 长度、重复等语义检查
        bgp(&format!("authentication ao; keys {{ key {{ id 1; secret \"{long}\"; }}; }};")),
        bgp(&format!("authentication ao; keys {{ key {{ id 1; secret \"{PW}\"; }}; key {{ id 1; secret \"{PW}\"; }}; }};")),
        bgp(&format!("authentication ao; password \"{PW}\";")),
        format!("protocol ospf {{ area 0 {{ interface \"a\" {{ authentication cryptographic; password \"{long}\" {{ algorithm blake2s256; }}; }}; }}; }}"),
        format!("protocol ospf {{ area 0 {{ interface \"a\" {{ password \"{PW}\" {{ id 999; }}; }}; }}; }}"),
        format!("protocol ospf {{ area 0 {{ interface \"a\" {{ password \"{PW}\" {{ generate from \"{PW}\"; }}; }}; }}; }}"),
        format!("roa4 table r;\nprotocol rpki {{ roa4; remote \"h\"; transport tcp {{ password \"{PW}\"; }}; }}"),
        format!("define pw = \"{PW}\";\ndefine x = pw + 1;"),
        format!("define pw = \"{PW}\";\ndefine x = 1 ~ pw;"),
        format!("define pw = \"{PW}\";\ndefine x = from_hex(pw);"),
        format!("define pw = \"{PW}\";\nprotocol static {{ ipv4 {{ table pw; }}; }}"),
        format!("include \"/nonexistent\"; # \"{PW}\""),
    ];
    for c in &cases {
        let e = match rbird_conf::parse_text("t.conf", c.as_str(), None) {
            Ok(_) => panic!("应当被拒绝:\n{c}"),
            Err(e) => e,
        };
        let s = format!("{e} {e:?}");
        assert!(!s.contains(PW), "{s}\n--- 来自\n{c}");
    }
}

#[test]
fn debug_output_hides_secrets() {
    let text = format!(
        "define pw = \"{PW}\";\nroa4 table r;\n{}\n\
         protocol bgp b {{ local as 64500; neighbor 192.0.2.2 as 64501; password pw; }}\n\
         protocol bgp c {{ local as 64500; neighbor 192.0.2.3 as 64501; authentication ao; keys {{ key {{ id 1; secret \"{PW}\"; }}; }}; }}\n\
         protocol ospf {{ area 0 {{ interface \"a\" {{ authentication simple; password \"{PW}\"; }}; interface \"b\" {{ password pw; }}; }}; }}\n\
         protocol bfd {{ interface \"a\" {{ authentication simple; password \"{PW}\"; }}; }}\n\
         protocol rpki {{ roa4; remote \"h\"; transport tcp {{ authentication md5; password \"{PW}\"; }}; }}",
        bgp(&format!("password \"{PW}\";"))
    );
    let cfg = match rbird_conf::parse_text("t.conf", text.as_str(), None) {
        Ok(c) => c,
        Err(e) => panic!("{e}"),
    };
    // 口令确实存进去了,不是因为没解析到才搜不到
    let stored = cfg.protos.iter().any(|p| {
        matches!(&p.kind, rbird_conf::ProtoKind::Bgp(b) if b.password.as_ref().is_some_and(|s| s.0 == PW.as_bytes()))
    });
    assert!(stored);
    // 字节数组的写法也要查
    let bytes = format!("{:?}", PW.as_bytes());
    let bytes = bytes.trim_matches(|c| c == '[' || c == ']');
    for s in [
        format!("{cfg:?}"),
        format!("{:?}", cfg.protos),
        format!("{:?}", cfg.symbols),
        format!("{:?} {:?}", cfg.warnings, cfg.messages),
    ] {
        assert!(!s.contains(PW) && !s.contains(bytes));
    }
}
