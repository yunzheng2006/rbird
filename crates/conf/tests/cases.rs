//! 与官方 bird 2.17.5 逐例对比:接受与否、行号、说明文字。
//!
//! 不比列号(BIRD 报的是向前看的那个记号,语义错误时常比我们靠后几列)和
//! 语法错误后面的 `, expecting …`。
//!
//! `data/cases.txt` 由 `data/gen.py` 生成,`data/cases.golden` 是官方 bird 的结果(`data/golden.sh`)。
//! 有意不同的用例列在 `data/differs.txt`,每条写明原因;多列或漏列都算失败。

use std::collections::{BTreeMap, BTreeSet};

const CASES: &str = include_str!("data/cases.txt");
const GOLDEN: &str = include_str!("data/cases.golden");
const DIFFERS: &str = include_str!("data/differs.txt");

fn cases() -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in CASES.lines() {
        if let Some(name) = line.strip_prefix("### ") {
            out.push((name.to_string(), String::new()));
        } else if let Some((_, text)) = out.last_mut() {
            text.push_str(line);
            text.push('\n');
        }
    }
    for (name, text) in &mut out {
        if !name.ends_with('!') {
            text.push_str("protocol device {}\n");
        }
    }
    out
}

fn ours(text: &str) -> String {
    match rbird_conf::parse_text("t.conf", text, None) {
        Ok(_) => "ok".into(),
        Err(e) => format!("{}:{} {}", e.line, e.col, e.msg),
    }
}

/// 去掉列号、`, expecting …` 和我们多给的运行时错误细节。
fn norm(s: &str) -> String {
    let Some((pos, msg)) = s.split_once(' ') else {
        return s.into();
    };
    let line = pos.split(':').next().unwrap_or(pos);
    let msg = msg.split(", expecting ").next().unwrap_or(msg);
    let msg = msg.split(" (line ").next().unwrap_or(msg);
    format!("{line} {msg}")
}

#[test]
fn same_as_official() {
    let golden: Vec<(&str, &str)> = GOLDEN.lines().filter_map(|l| l.split_once('\t')).collect();
    let differs: BTreeMap<&str, &str> = DIFFERS
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('\t'))
        .collect();
    let cases = cases();
    assert_eq!(
        golden.len(),
        cases.len(),
        "cases.golden 与 cases.txt 不同步"
    );
    let (mut verdict, mut text) = (Vec::new(), Vec::new());
    let mut seen = BTreeSet::new();
    for ((name, conf), (gname, want)) in cases.iter().zip(&golden) {
        assert_eq!(name, gname, "cases.golden 与 cases.txt 不同步");
        let got = ours(conf);
        if norm(&got) == norm(want) {
            continue;
        }
        if differs.contains_key(name.as_str()) {
            seen.insert(name.as_str());
            continue;
        }
        let line = format!("{name}\n    bird: {want}\n    我们: {got}");
        if (got == "ok") != (*want == "ok") {
            verdict.push(line);
        } else {
            text.push(line);
        }
    }
    let stale: Vec<_> = differs.keys().filter(|k| !seen.contains(*k)).collect();
    assert!(
        verdict.is_empty() && text.is_empty() && stale.is_empty(),
        "接受与否不同 {} 例:\n{}\n\n只有位置或文字不同 {} 例:\n{}\n\ndiffers.txt 里已无差别的:{stale:?}",
        verdict.len(),
        verdict.join("\n"),
        text.len(),
        text.join("\n"),
    );
}
