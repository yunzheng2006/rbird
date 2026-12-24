//! `clues <配置文件>`:每个通道的出方向过滤器找得出几条线索(IPv4、IPv6 各几条,`-` 是说不准)。
fn main() {
    let path = std::env::args().nth(1).expect("用法:clues <配置文件>");
    let c = match rbird_conf::parse(&path) {
        Ok(c) => c,
        Err(e) => return eprintln!("{e:?}"),
    };
    for p in &c.protos {
        for ch in &p.channels {
            let f = rbird_filter::compile(&c, ch.out_filter);
            let n = [false, true].map(|v6| f.clues(v6).map_or("-".into(), |v| v.len().to_string()));
            println!("{:<28} {:<6} {} {}", p.name, ch.name, n[0], n[1]);
        }
    }
}
