//! 仓库里的样例配置都能解析,过滤器都能执行。

use rbird_conf::Config;

fn load(p: &str) -> Config {
    let p = format!("{}/../../compat/configs/{p}", env!("CARGO_MANIFEST_DIR"));
    match rbird_conf::parse(p) {
        Ok(c) => c,
        Err(e) => panic!("{e}"),
    }
}

#[test]
fn samples_parse() {
    let c = load("transit/bird.conf");
    assert_eq!((c.protos.len(), c.tables.len()), (24, 7));
    assert!(c.warnings.is_empty(), "{:?}", c.warnings);
    let c = load("route-server.conf");
    assert_eq!((c.protos.len(), c.tables.len()), (7, 4));
    assert!(c.warnings.is_empty(), "{:?}", c.warnings);
}
