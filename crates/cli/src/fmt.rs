//! 各命令共用的输出格式。

/// `patmatch()`:`*` 任意串,`?` 任意一个字符,`\` 转义。
pub fn pattern_match(p: &str, s: &str) -> bool {
    let (p, s): (Vec<char>, Vec<char>) = (p.chars().collect(), s.chars().collect());
    let (mut i, mut j) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while j < s.len() {
        let step = match p.get(i) {
            Some('*') => {
                star = Some((i + 1, j));
                i += 1;
                continue;
            }
            Some('?') => Some(1),
            Some('\\') if p.get(i + 1) == s.get(j) => Some(2),
            Some(c) if *c != '\\' && Some(c) == s.get(j) => Some(1),
            _ => None,
        };
        match (step, star) {
            (Some(n), _) => {
                i += n;
                j += 1;
            }
            (None, Some((a, b))) => {
                (i, j) = (a, b + 1);
                star = Some((a, b + 1));
            }
            (None, None) => return false,
        }
    }
    p.get(i..).is_none_or(|r| r.iter().all(|c| *c == '*'))
}

/// `show memory` 的数值(`get_size_args`):`  51.1 kB`、`1368.0  B`。
pub fn size(bytes: u64) -> String {
    let mut v = bytes.saturating_mul(10);
    let mut i = 0;
    while v >= 100_000 && i < 4 {
        v = v.saturating_add(512) / 1024;
        i += 1;
    }
    let unit = [' ', 'k', 'M', 'G', 'T'].get(i).copied().unwrap_or('T');
    format!("{:>4}.{} {unit}B", v / 10, v % 10)
}

/// `%t`:带三位小数的秒数。
pub fn secs(us: i64) -> String {
    let ms = us / 1000;
    format!(
        "{}{}.{:03}",
        if ms < 0 { "-" } else { "" },
        ms.abs() / 1000,
        ms.abs() % 1000
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        for (p, s, r) in [
            ("*", "", true),
            ("peer*", "peer1", true),
            ("peer?", "peer", false),
            ("*_v4", "ibgp_n1_v4", true),
            ("a*b*c", "aXbYbZc", true),
            ("a*b", "abc", false),
            ("", "", true),
            ("", "x", false),
            ("a\\*", "a*", true),
            ("a\\*", "ab", false),
            ("**", "zz", true),
        ] {
            assert_eq!(pattern_match(p, s), r, "{p} {s}");
        }
        // 大量星号也不能指数爆炸
        assert!(!pattern_match(&"*a".repeat(200), &"a".repeat(199)));
    }

    #[test]
    fn sizes() {
        assert_eq!(size(0), "   0.0  B");
        assert_eq!(size(1368), "1368.0  B");
        assert_eq!(size(9999), "9999.0  B");
        assert_eq!(size(52_326), "  51.1 kB");
        assert_eq!(size(60 * 1024), "  60.0 kB");
        assert!(size(u64::MAX).ends_with("TB"));
        assert_eq!(secs(4_999_400), "4.999");
        assert_eq!(secs(50_000), "0.050");
    }
}
