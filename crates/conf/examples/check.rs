//! `check 配置文件…`:解析并报告结果,相当于 `bird -p -c`。

/// 过滤器的工作量上界:普通报文 4 KB,扩展报文 64 KB。
fn worst(c: &rbird_conf::Config) {
    let ids = || (2..c.program.filters.len() as u32 + 2).map(rbird_core::FilterId);
    let loops = ids()
        .filter(|i| c.program.worst_steps(*i, 1).is_none())
        .count();
    let max = |n| ids().filter_map(|i| c.program.worst_steps(i, n)).max();
    println!(
        "工作量上界:普通报文 {:?},扩展报文 {:?};含循环的过滤器 {loops} 个",
        max(4096),
        max(65_535)
    );
}

/// 进程用过的内存峰值(KiB)。
fn peak() -> String {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let l = s.lines().find(|l| l.starts_with("VmHWM:"));
    l.map_or("?".into(), |l| l[6..].trim().to_string())
}

fn main() {
    let mut bad = false;
    for f in std::env::args().skip(1) {
        let t = std::time::Instant::now();
        match rbird_conf::parse(&f) {
            Ok(c) => {
                let t = t.elapsed();
                if let Ok(name) = std::env::var("LIST") {
                    println!("{}", c.program.listing(&name));
                }
                worst(&c);
                println!(
                    "{f}: 可以,{} 个协议,{} 张表,{} 个过滤器,{} 条警告,{:?}",
                    c.protos.len(),
                    c.tables.len(),
                    c.program.filters.len(),
                    c.warnings.len(),
                    t
                );
                print!("内存峰值:解析一份后 {}", peak());
                let second = rbird_conf::parse_with(&f, Some(&c));
                println!(
                    ",新旧两份同在 {}(第二份{})",
                    peak(),
                    if second.is_ok() { "可以" } else { "出错" }
                );
            }
            Err(e) => {
                bad = true;
                println!("{e}");
            }
        }
    }
    std::process::exit(bad as i32);
}
