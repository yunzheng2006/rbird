//! 改动执行引擎前后逐条对照用:`dump 输出文件 每个过滤器几条 [配置…]`
//!
//! 种子固定。对每个过滤器和每条路由写出 8 字节:判定、改过的属性、日志三者的哈希。
//! 两个版本各跑一遍,输出文件应当完全相同。除了给出的配置,另有一批随机拼出来的过滤器。

use rbird_bgp_types::util::Rng;
use rbird_conf::lang::env::LogClass;
use rbird_conf::Config;
use rbird_core::*;
use std::fmt::Write as _;
use std::io::Write as _;
use std::sync::{Arc, Mutex};

#[path = "../tests/gen/mod.rs"]
mod gen;
use gen::*;

static LOG: Mutex<String> = Mutex::new(String::new());

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let per: u32 = a[2].parse().unwrap();
    let mut out = std::io::BufWriter::new(std::fs::File::create(&a[1]).unwrap());
    rbird_filter::set_logger(|c, m| {
        let mut l = LOG.lock().unwrap();
        let _ = writeln!(l, "{} {m}", c == LogClass::Err);
    });
    let mut r = Rng::new(7);
    let fail = |e| -> Config { panic!("{e}") };
    // 每个单独成一份配置,拼出来不合语法的跳过
    let mut cfgs: Vec<Config> = Vec::new();
    let mut bad = 0;
    while cfgs.len() < 600 {
        let f = random_filter(&mut r);
        let text = format!("{HEAD}protocol static {{ ipv4 {{ import {f}; }}; }}");
        match rbird_conf::parse_text("random.conf", text, None) {
            Ok(c) => cfgs.push(c),
            Err(e) if bad > 600 => panic!("{e}"),
            Err(_) => bad += 1,
        }
    }
    cfgs.extend(
        a[3..]
            .iter()
            .map(|f| rbird_conf::parse(f).unwrap_or_else(fail)),
    );
    let (mut n, mut accepted, mut changed) = (0u64, 0u64, 0u64);
    for cfg in &cfgs {
        let all: Vec<u8> = cfg
            .sources
            .files
            .iter()
            .flat_map(|f| f.1.to_vec())
            .collect();
        let p = pool(&String::from_utf8_lossy(&all));
        for id in 2..cfg.program.filters.len() as u32 + 2 {
            let f = rbird_filter::compile(cfg, FilterId(id));
            let mut done = 0;
            // 几种属性交错着来,每种连着给几条:沿用结果的各种情况都会碰到
            let mut hot: Vec<_> = (0..3).map(|_| attrs(&mut r, &p, true)).collect();
            while done < per {
                if r.below(3) == 0 {
                    let bgp = r.below(5) > 0;
                    hot[r.below(3) as usize] = attrs(&mut r, &p, bgp);
                }
                let env = Env {
                    salt: (r.below(40) == 0) as u64,
                };
                let v6 = r.below(4) == 0;
                let at = one(&mut r, &hot.iter().collect::<Vec<_>>()).clone();
                let proto = ProtoId(r.below(8) as u32 / 3);
                for _ in 0..1 + r.below(8) {
                    let mut rt = Route {
                        net: net(&mut r, &p, v6),
                        src: RouteSrc {
                            proto,
                            private: 0,
                            global: 1,
                        },
                        sender: ChannelId(1),
                        attrs: at.clone(),
                        lastmod: BTime::default(),
                        filtered: false,
                    };
                    let ctx = FilterCtx {
                        proto: ProtoId(1),
                        router_id: RouterId(1),
                        silent: false,
                        env: &env,
                    };
                    let v = f.run(&ctx, &mut rt);
                    let log = std::mem::take(&mut *LOG.lock().unwrap());
                    if std::env::var("AT").is_ok_and(|x| x == n.to_string()) {
                        println!("{n}: {v:?}\n{:?}\n{:?}\n{:?}\n{log}", rt.net, at, rt.attrs);
                        if let Some(t) = cfg.sources.get("random.conf".as_ref()) {
                            println!("{}", String::from_utf8_lossy(t));
                        }
                    }
                    let h = mix((format!("{v:?} {:?} {log}", rt.attrs), &rt.attrs));
                    out.write_all(&h.to_le_bytes()).unwrap();
                    n += 1;
                    done += 1;
                    accepted += (v == Verdict::Accept) as u64;
                    changed += !Arc::ptr_eq(&rt.attrs, &at) as u64;
                }
            }
        }
    }
    println!("{n} 条,接受 {accepted},属性改过 {changed};随机过滤器丢掉 {bad} 个");
}
