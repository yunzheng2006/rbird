//! `include` 用的通配,行为同 `glob(GLOB_ERR | GLOB_NOESCAPE)`:
//! 结果按字节序;`*` 不匹配开头的 `.`;读不了目录算错误,没有匹配不算。

use std::io;
use std::path::{Component, Path, PathBuf};

pub fn glob(patt: &Path) -> io::Result<Vec<PathBuf>> {
    let mut found = vec![PathBuf::new()];
    for c in patt.components() {
        let name = match c {
            Component::Normal(n) => n.to_string_lossy().into_owned(),
            c => {
                found.iter_mut().for_each(|p| p.push(c.as_os_str()));
                continue;
            }
        };
        if !name.contains(['*', '?', '[']) {
            found.iter_mut().for_each(|p| p.push(&name));
            continue;
        }
        let mut next = Vec::new();
        for dir in &found {
            let at = if dir.as_os_str().is_empty() {
                Path::new(".")
            } else {
                dir
            };
            // 中间一级是普通文件:没有匹配
            if at.metadata().is_ok_and(|m| !m.is_dir()) {
                continue;
            }
            for e in std::fs::read_dir(at)? {
                let n = e?.file_name();
                if matches(name.as_bytes(), n.to_string_lossy().as_bytes()) {
                    next.push(dir.join(n));
                }
            }
        }
        found = next;
    }
    found.sort();
    // 目录跳过,与 cf_include() 相同
    found.retain(|p| p.metadata().is_ok_and(|m| !m.is_dir()));
    Ok(found)
}

fn matches(p: &[u8], s: &[u8]) -> bool {
    if s.first() == Some(&b'.') && p.first() != Some(&b'.') {
        return false;
    }
    rec(p, s)
}

fn rec(p: &[u8], s: &[u8]) -> bool {
    match (p.first(), s.first()) {
        (None, None) => true,
        (Some(b'*'), _) => rec(&p[1..], s) || !s.is_empty() && rec(p, &s[1..]),
        (Some(b'?'), Some(_)) => rec(&p[1..], &s[1..]),
        (Some(b'['), Some(c)) => match class(&p[1..], *c) {
            Some((hit, n)) => hit && rec(&p[1 + n..], &s[1..]),
            None => *c == b'[' && rec(&p[1..], &s[1..]),
        },
        (Some(a), Some(b)) => a == b && rec(&p[1..], &s[1..]),
        _ => false,
    }
}

/// `[…]`。返回是否命中与用掉的字节数(含 `]`)。
fn class(p: &[u8], c: u8) -> Option<(bool, usize)> {
    let neg = matches!(p.first(), Some(b'!' | b'^'));
    let mut i = neg as usize;
    let first = i;
    let mut hit = false;
    loop {
        let a = *p.get(i)?;
        if a == b']' && i > first {
            return Some((hit != neg, i + 1));
        }
        match (p.get(i + 1), p.get(i + 2)) {
            (Some(b'-'), Some(b)) if *b != b']' => {
                hit |= (a..=*b).contains(&c);
                i += 3;
            }
            _ => {
                hit |= a == c;
                i += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::matches;
    #[test]
    fn patterns() {
        let m = |p: &str, s: &str| matches(p.as_bytes(), s.as_bytes());
        assert!(m("*.conf", "a.conf") && !m("*.conf", ".a.conf") && !m("*.conf", "a.conf~"));
        assert!(m("[a-c]?", "bx") && !m("[!a-c]?", "bx") && m("[]x]", "]"));
        assert!(m("a[b", "a[b"));
    }
}
