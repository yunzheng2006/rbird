//! 随机改坏的配置只能得到错误,不得 panic、不得卡住。
//!
//! 种子固定,结果可重现;`RBIRD_FUZZ=次数` 多跑一些。

use rbird_bgp_types::util::Rng;

const SEEDS: &[&str] = &[
    include_str!("data/cases.txt"),
    include_str!("../../../compat/filter/lang.conf"),
    include_str!("../../../compat/filter/route.conf"),
];

/// 从用例里拆出的记号,拿来拼接。
fn tokens() -> Vec<&'static str> {
    let mut t: Vec<&str> = SEEDS
        .iter()
        .flat_map(|s| s.split_inclusive([' ', '\n', ';', '(', ')', '[', ']', '{', '}', ',']))
        .collect();
    t.sort_unstable();
    t.dedup();
    t
}

fn chunks() -> Vec<String> {
    let mut v: Vec<String> = SEEDS[0]
        .split("### ")
        .filter_map(|c| c.split_once('\n'))
        .map(|c| c.1.to_string())
        .collect();
    v.extend(SEEDS[1..].iter().map(|s| s.to_string()));
    v
}

fn mutate(r: &mut Rng, base: &str, tok: &[&str]) -> Vec<u8> {
    let mut b = base.as_bytes().to_vec();
    // 改动越多越容易在开头就出错,所以多数只改一处
    for _ in 0..=r.below(4).min(r.below(4)) {
        let at = r.below(b.len() as u64 + 1) as usize;
        let end = (at + r.below(12) as usize).min(b.len());
        match r.below(6) {
            0 => drop(b.drain(at..end)),
            1 => drop(b.splice(at..end, [r.next() as u8])),
            2 | 3 => {
                let t = tok[r.below(tok.len() as u64) as usize];
                b.splice(at..at, t.bytes());
            }
            4 => {
                let part = b[at..end].to_vec();
                b.splice(at..at, part);
            }
            _ => b.truncate(at),
        }
    }
    // 用例本身没有这行;没有任何协议的配置走不到最后的检查
    b.extend_from_slice(b"\nprotocol device {}\n");
    b
}

#[test]
fn never_panics() {
    let n: u32 = std::env::var("RBIRD_FUZZ")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(6000);
    let (tok, base) = (tokens(), chunks());
    let mut r = Rng::new(0x5eed);
    let (mut ok, mut slow) = (0, std::time::Duration::ZERO);
    for i in 0..n {
        let b = &base[r.below(base.len() as u64) as usize];
        let text = mutate(&mut r, b, &tok);
        let t = std::time::Instant::now();
        let shown = String::from_utf8_lossy(&text).into_owned();
        // panic 时能看到是哪一份
        let res = std::panic::catch_unwind(|| {
            rbird_conf::parse_text("t.conf", text, None).map(|c| {
                let _ = format!("{c:?}");
            })
        });
        match res {
            Ok(r) => ok += r.is_ok() as u32,
            Err(_) => panic!("第 {i} 份 panic:\n{shown}"),
        }
        slow = slow.max(t.elapsed());
    }
    println!("{n} 份,{ok} 份仍然合法,最慢 {slow:?}");
    assert!(slow.as_secs() < 5);
    // 太少说明大多卡在开头,后面的代码没测到
    assert!(ok > n / 50, "{ok}");
}
