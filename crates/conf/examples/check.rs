//! `check 配置文件…`:解析并报告结果,相当于 `bird -p -c`。

fn main() {
    let mut bad = false;
    for f in std::env::args().skip(1) {
        let t = std::time::Instant::now();
        match rbird_conf::parse(&f) {
            Ok(c) => println!(
                "{f}: 可以,{} 个协议,{} 张表,{} 个过滤器,{} 条警告,{:?}",
                c.protos.len(),
                c.tables.len(),
                c.program.filters.len(),
                c.warnings.len(),
                t.elapsed()
            ),
            Err(e) => {
                bad = true;
                println!("{e}");
            }
        }
    }
    std::process::exit(bad as i32);
}
