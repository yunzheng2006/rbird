//! AS 路径。数据是线路格式、4 字节 ASN(参照 BIRD `nest/a-path.c`)。
//!
//! 所有函数都接受任意字节:遇到坏段就当作路径到此为止,不会 panic。
//! 从对端收来的路径先过 [`validate`]。

use std::fmt::Write;
use std::sync::Arc;

pub const SET: u8 = 1;
pub const SEQUENCE: u8 = 2;
pub const CONFED_SEQUENCE: u8 = 3;
pub const CONFED_SET: u8 = 4;

/// 没有 AS 路径属性时选路用的长度。
pub const MAXLEN: u32 = 10000;
/// 2 字节会话里代替 4 字节 ASN。
pub const AS_TRANS: u32 = 23456;

/// 一个段:类型和其中的 ASN(4 字节一个)。
#[derive(Clone, Copy, Debug)]
pub struct Segment<'a> {
    pub kind: u8,
    raw: &'a [u8],
}

impl<'a> Segment<'a> {
    /// 段里 ASN 的个数。
    pub fn count(&self) -> usize {
        self.raw.len() / 4
    }
    pub fn asns(&self) -> impl DoubleEndedIterator<Item = u32> + ExactSizeIterator + 'a {
        self.raw
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_be_bytes(*c))
    }
    /// 是否是集合(无序)段。
    pub fn is_set(&self) -> bool {
        matches!(self.kind, SET | CONFED_SET)
    }
    pub fn is_confed(&self) -> bool {
        matches!(self.kind, CONFED_SEQUENCE | CONFED_SET)
    }
    /// 选路时算多长。
    fn metric(&self) -> u32 {
        match self.kind {
            SET => 1,
            SEQUENCE => self.count() as u32,
            _ => 0,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Segments<'a>(&'a [u8]);

impl<'a> Iterator for Segments<'a> {
    type Item = Segment<'a>;
    fn next(&mut self) -> Option<Segment<'a>> {
        let (&[kind, n], rest) = self.0.split_first_chunk::<2>()?;
        let len = n as usize * 4;
        if !(SET..=CONFED_SET).contains(&kind) || rest.len() < len {
            self.0 = &[];
            return None;
        }
        let (raw, rest) = rest.split_at(len);
        self.0 = rest;
        Some(Segment { kind, raw })
    }
}

pub fn segments(path: &[u8]) -> Segments<'_> {
    Segments(path)
}

/// 依次给出所有 ASN,不管在哪种段里(过滤器的 `for int x in path`)。
pub fn asns(path: &[u8]) -> impl Iterator<Item = u32> + '_ {
    segments(path).flat_map(|s| s.asns())
}

fn push_segment(out: &mut Vec<u8>, kind: u8, asns: impl ExactSizeIterator<Item = u32>) {
    out.push(kind);
    out.push(asns.len() as u8);
    for a in asns {
        out.extend_from_slice(&a.to_be_bytes());
    }
}

/// 检查收到的路径。`as_size` 是每个 ASN 的字节数(2 或 4)。
/// 出错时返回与 BIRD 相同的说明文字。
pub fn validate(data: &[u8], as_size: usize, sets: bool, confed: bool) -> Result<(), String> {
    let mut pos = 0;
    let bad = |what: &str, val: usize, at: usize| Err(format!("{what} ({val}) at {at}"));
    while pos < data.len() {
        let d = &data[pos..];
        let &[kind, n, ..] = d else {
            return bad("segment framing error", 0, pos);
        };
        let slen = 2 + as_size * n as usize;
        if d.len() < slen {
            return bad("segment framing error", d.len(), pos);
        }
        let t = kind as usize;
        match kind {
            SET if !sets => return bad("AS_SET segment", t, pos),
            CONFED_SEQUENCE if !confed => return bad("AS_CONFED_SEQUENCE segment", t, pos),
            CONFED_SET if !sets || !confed => return bad("AS_CONFED_SET segment", t, pos),
            SET | SEQUENCE | CONFED_SEQUENCE | CONFED_SET => {}
            _ => return bad("unknown segment", t, pos),
        }
        if n == 0 {
            return bad("zero-length segment", t, pos);
        }
        pos += slen;
    }
    Ok(())
}

/// 2 字节 ASN 的路径展开成 4 字节。坏段之后的部分丢掉。
pub fn from_16bit(mut d: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(d.len() * 2);
    while let Some((&[kind, n], rest)) = d.split_first_chunk::<2>() {
        let len = n as usize * 2;
        if rest.len() < len {
            break;
        }
        let (body, rest) = rest.split_at(len);
        out.extend_from_slice(&[kind, n]);
        for c in body.as_chunks::<2>().0 {
            out.extend_from_slice(&[0, 0, c[0], c[1]]);
        }
        d = rest;
    }
    out
}

/// 4 字节 ASN 的路径压成 2 字节(大 ASN 应当先用 [`to_old`] 换掉)。
pub fn to_16bit(path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.len() / 2 + 2);
    for s in segments(path) {
        out.extend_from_slice(&[s.kind, s.count() as u8]);
        for a in s.asns() {
            out.extend_from_slice(&(a as u16).to_be_bytes());
        }
    }
    out
}

/// 有没有 2 字节装不下的 ASN。
pub fn contains_as4(path: &[u8]) -> bool {
    asns(path).any(|a| a > 0xffff)
}
pub fn contains_confed(path: &[u8]) -> bool {
    segments(path).any(|s| s.is_confed())
}
/// 有没有集合段。
pub fn contains_set(path: &[u8]) -> bool {
    segments(path).any(|s| s.is_set())
}

/// 去掉联盟段。
pub fn strip_confed(path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.len());
    for s in segments(path).filter(|s| !s.is_confed()) {
        push_segment(&mut out, s.kind, s.asns());
    }
    out
}

/// 大 ASN 换成 AS_TRANS。
pub fn to_old(path: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.len());
    for s in segments(path) {
        let map = |a| if a > 0xffff { AS_TRANS } else { a };
        push_segment(&mut out, s.kind, s.asns().map(map));
    }
    out
}

/// 在最前面加一个 ASN。`kind` 是 [`SEQUENCE`] 或 [`CONFED_SEQUENCE`]。
pub fn prepend_kind(path: &[u8], kind: u8, asn: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.len() + 6);
    let rest = match path {
        [k, n, rest @ ..] if *k == kind && *n < 255 => {
            out.extend_from_slice(&[kind, n + 1]);
            rest
        }
        _ => {
            out.extend_from_slice(&[kind, 1]);
            path
        }
    };
    out.extend_from_slice(&asn.to_be_bytes());
    out.extend_from_slice(rest);
    out
}

/// 过滤器的 `bgp_path.prepend(asn)`。
pub fn prepend(path: &[u8], asn: u32) -> Arc<[u8]> {
    prepend_kind(path, SEQUENCE, asn).into()
}

/// 截到长度 `num`(按选路的算法计长)。
pub fn cut(path: &[u8], mut num: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.len());
    for s in segments(path) {
        let n = s.metric();
        if num < n {
            // 只有序列段的 n 可能大于 1,所以截一部分总是截序列段
            if num > 0 {
                out.extend_from_slice(&[s.kind, num as u8]);
                out.extend_from_slice(&s.raw[..num as usize * 4]);
            }
            break;
        }
        num -= n;
        push_segment(&mut out, s.kind, s.asns());
    }
    out
}

/// 按 RFC 6793 用 AS4_PATH 还原 2 字节会话收到的路径。
pub fn merge_as4(p2: &[u8], p4: &[u8]) -> Option<Vec<u8>> {
    let (l2, l4) = (length(p2), length(p4));
    if l2 < l4 {
        return None;
    }
    let mut out = cut(p2, l2 - l4);
    out.extend_from_slice(p4);
    Some(out)
}

/// 选路用的长度(过滤器的 `bgp_path.len`):集合算 1,联盟段算 0。
pub fn length(path: &[u8]) -> u32 {
    segments(path).map(|s| s.metric()).sum()
}

/// 起源 AS。最后一段是集合时没有(BIRD 的 `as_path_get_last`)。
pub fn last(path: &[u8]) -> Option<u32> {
    let mut found = None;
    for s in segments(path).filter(|s| s.count() > 0) {
        found = if s.is_set() { None } else { s.asns().last() };
    }
    found
}

/// 聚合之前的最后一个 AS;没有为 0(过滤器的 `last_nonaggregated`)。
pub fn last_nonaggregated(path: &[u8]) -> u32 {
    segments(path)
        .filter(|s| s.count() > 0)
        .take_while(|s| !s.is_set())
        .last()
        .and_then(|s| s.asns().last())
        .unwrap_or(0)
}

/// 第一个 AS,第一段必须是普通序列(过滤器的 `first`)。
pub fn first(path: &[u8]) -> Option<u32> {
    let s = segments(path).next()?;
    if s.kind == SEQUENCE {
        s.asns().next()
    } else {
        None
    }
}

/// 邻居 AS:跳过联盟段后的第一个(比较 MED 用)。
pub fn first_regular(path: &[u8]) -> Option<u32> {
    let s = segments(path).find(|s| !s.is_confed())?;
    if s.kind == SEQUENCE {
        s.asns().next()
    } else {
        None
    }
}

/// `asn` 是否至少出现 `min` 次。
pub fn contains(path: &[u8], asn: u32, min: usize) -> bool {
    min > 0 && asns(path).filter(|a| *a == asn).nth(min - 1).is_some()
}

/// 路径里有没有属于集合的 ASN(`bgp_path ~ [ 1, 2..5 ]`)。
pub fn match_set(path: &[u8], in_set: impl FnMut(u32) -> bool) -> bool {
    asns(path).any(in_set)
}

/// 只留 `keep` 为真的 ASN(过滤器的 `filter` / `delete`)。空段会去掉。
pub fn retain(path: &[u8], mut keep: impl FnMut(u32) -> bool) -> Arc<[u8]> {
    let mut out = Vec::with_capacity(path.len());
    for s in segments(path) {
        let v: Vec<u32> = s.asns().filter(|a| keep(*a)).collect();
        if !v.is_empty() {
            push_segment(&mut out, s.kind, v.into_iter());
        }
    }
    out.into()
}

/// 过滤器里两条路径比大小(逐个 ASN 比,先结束的一方沿用它最后一个值)。
pub fn compare(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    let (mut a, mut b) = (asns(a), asns(b));
    let (mut va, mut vb) = (0, 0);
    loop {
        let (x, y) = (a.next(), b.next());
        if x.is_none() && y.is_none() {
            return std::cmp::Ordering::Equal;
        }
        va = x.unwrap_or(va);
        vb = y.unwrap_or(vb);
        if va != vb {
            return va.cmp(&vb);
        }
    }
}

/// 完整文本:序列空格分隔,集合 `{1 2}`,联盟序列 `(1 2)`,联盟集合 `({1 2})`。
pub fn format(path: &[u8]) -> String {
    let mut o = String::new();
    for (i, s) in segments(path).enumerate() {
        if i > 0 {
            o.push(' ');
        }
        let (open, close) = match s.kind {
            SET => ("{", "}"),
            CONFED_SEQUENCE => ("(", ")"),
            CONFED_SET => ("({", "})"),
            _ => ("", ""),
        };
        o.push_str(open);
        for (j, a) in s.asns().enumerate() {
            let _ = write!(o, "{}{a}", if j > 0 { " " } else { "" });
        }
        o.push_str(close);
    }
    o
}

/// 路径掩码里的一项(`[= * 1 2..3 ? [1,2] + =]`)。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MaskItem<S> {
    /// 一个 ASN;表达式先求值再放进来。
    Asn(u32),
    /// 闭区间。
    Range(u32, u32),
    /// ASN 集合,由调用方判断是否属于。
    Set(S),
    /// `?`
    Question,
    /// `*`
    Asterisk,
    /// `+`:后面那一项可以重复。
    Loop,
}

/// 路径掩码匹配(`bgp_path ~ [= ... =]`)。
///
/// 路径里的集合段看作"该集合内 ASN 的任意长度序列",所以不是普通通配;
/// 算法与 `as_path_match()` 相同,是在路径位置上走的非确定有限状态机。
pub fn match_mask<S>(
    path: &[u8],
    mask: &[MaskItem<S>],
    mut in_set: impl FnMut(&S, u32) -> bool,
) -> bool {
    enum Pos<'a> {
        One(u32),
        Set(Segment<'a>),
    }
    let mut pos = Vec::with_capacity(path.len() / 4 + 1);
    for s in segments(path) {
        if s.is_set() {
            pos.push(Pos::Set(s));
        } else {
            pos.extend(s.asns().map(Pos::One));
        }
    }
    let plen = pos.len();
    // 多一个位置表示"路径已走完"
    let mut mark = vec![false; plen + 1];
    mark[0] = true;
    let mut looping = false;

    for item in mask {
        mark[plen] &= matches!(item, MaskItem::Loop | MaskItem::Asterisk);
        let mut test = |a: u32| match item {
            MaskItem::Asn(x) => a == *x,
            MaskItem::Range(lo, hi) => (*lo..=*hi).contains(&a),
            MaskItem::Set(s) => in_set(s, a),
            _ => true,
        };
        match item {
            MaskItem::Asterisk => {
                if let Some(first) = mark.iter().position(|m| *m) {
                    mark[first..].fill(true);
                }
                continue;
            }
            MaskItem::Loop => {
                looping = true;
                continue;
            }
            _ => {}
        }
        let mut next = vec![false; plen + 1];
        let mut any = false;
        let mut last = plen;
        for i in (0..plen).rev() {
            if !mark[i] {
                continue;
            }
            let mut j = i;
            while j < plen {
                let hit = match &pos[j] {
                    Pos::One(a) => test(*a),
                    Pos::Set(s) => matches!(item, MaskItem::Question) || s.asns().any(&mut test),
                };
                if !hit {
                    break;
                }
                any = true;
                if matches!(pos[j], Pos::Set(_)) {
                    while j < plen && matches!(pos[j], Pos::Set(_)) {
                        next[j] = true;
                        j += 1;
                    }
                } else {
                    j += 1;
                }
                next[j] = true;
                if !looping || j >= last {
                    break;
                }
            }
            last = i;
        }
        if !any {
            return false;
        }
        mark = next;
        looping = false;
    }
    mark[plen]
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn path(parts: &[(u8, &[u32])]) -> Vec<u8> {
        let mut v = vec![];
        for (k, a) in parts {
            push_segment(&mut v, *k, a.iter().copied());
        }
        v
    }

    #[test]
    fn basic() {
        let p = path(&[
            (SEQUENCE, &[64496, 64497]),
            (SET, &[1, 2]),
            (SEQUENCE, &[65551]),
        ]);
        assert_eq!(format(&p), "64496 64497 {1 2} 65551");
        assert_eq!(length(&p), 4);
        assert_eq!(last(&p), Some(65551));
        assert_eq!(last_nonaggregated(&p), 64497);
        assert_eq!(first(&p), Some(64496));
        assert!(contains_as4(&p) && contains_set(&p) && !contains_confed(&p));
        assert_eq!(format(&to_old(&p)), "64496 64497 {1 2} 23456");
        assert_eq!(format(&prepend(&p, 7)), "7 64496 64497 {1 2} 65551");
        assert_eq!(format(&retain(&p, |a| a > 2)), "64496 64497 65551");
        assert_eq!(from_16bit(&to_16bit(&to_old(&p))), to_old(&p));
        assert_eq!(format(&cut(&p, 1)), "64496");
        assert_eq!(format(&cut(&p, 3)), "64496 64497 {1 2}");
        assert_eq!(last(&path(&[(SEQUENCE, &[1]), (SET, &[2])])), None);
    }

    #[test]
    fn full_segment_starts_new_one() {
        let p = path(&[(SEQUENCE, &[5; 255])]);
        let q = prepend(&p, 6);
        assert_eq!(segments(&q).count(), 2);
        assert_eq!(length(&q), 256);
    }

    #[test]
    fn validation_messages() {
        assert_eq!(
            validate(&[2], 4, true, false).unwrap_err(),
            "segment framing error (0) at 0"
        );
        assert_eq!(
            validate(&[2, 0], 4, true, false).unwrap_err(),
            "zero-length segment (2) at 0"
        );
        assert_eq!(
            validate(&[9, 0], 4, true, false).unwrap_err(),
            "unknown segment (9) at 0"
        );
        assert_eq!(
            validate(&path(&[(SEQUENCE, &[1]), (SET, &[1])]), 4, false, false).unwrap_err(),
            "AS_SET segment (1) at 6"
        );
    }

    #[test]
    fn as4_reconstruction() {
        let p2 = path(&[(SEQUENCE, &[100, 23456, 23456])]);
        let p4 = path(&[(SEQUENCE, &[70000, 70001])]);
        assert_eq!(format(&merge_as4(&p2, &p4).unwrap()), "100 70000 70001");
        assert!(merge_as4(&p4, &path(&[(SEQUENCE, &[1, 2, 3])])).is_none());
    }

    #[test]
    fn mask() {
        use MaskItem::*;
        type M = MaskItem<()>;
        let m = |p: &[u8], mask: &[M]| match_mask(p, mask, |_, _| false);
        let p = path(&[(SEQUENCE, &[1, 2, 3, 4])]);
        assert!(m(&p, &[Asn(1), Asn(2), Asn(3), Asn(4)]));
        assert!(!m(&p, &[Asn(1), Asn(2), Asn(3)]));
        assert!(m(&p, &[Asterisk, Asn(3), Asterisk]));
        assert!(m(&p, &[Asterisk, Asn(4), Asterisk]));
        assert!(m(&p, &[Question, Range(1, 2), Question, Question]));
        assert!(m(&p, &[Loop, Range(1, 4)]));
        assert!(m(&p, &[Asn(1), Loop, Question]));
        assert!(!m(&p, &[Loop, Range(1, 3)]));
        assert!(!m(&p, &[]));
        assert!(m(&[], &[]));
        assert!(m(&[], &[Asterisk]));
        assert!(!m(&[], &[Loop, Question]));
        // 集合能代表其中 ASN 的任意序列
        let s = path(&[(SEQUENCE, &[1]), (SET, &[2, 3]), (SEQUENCE, &[4])]);
        assert!(m(&s, &[Asn(1), Asn(2), Asn(3), Asn(3), Asn(4)]));
        assert!(!m(&s, &[Asn(1), Asn(4)]));
        assert!(match_mask(&s, &[Asn(1), Set(3u32), Question], |s, a| *s == a));
    }

    #[test]
    fn ordering() {
        use std::cmp::Ordering::*;
        let p = |a: &[u32]| path(&[(SEQUENCE, a)]);
        assert_eq!(compare(&p(&[1, 2]), &p(&[1, 2])), Equal);
        assert_eq!(compare(&p(&[1, 2]), &p(&[1, 3])), Less);
        assert_eq!(compare(&[], &p(&[1])), Less);
    }

    #[test]
    fn garbage_never_panics() {
        let mut r = crate::util::Rng::new(1);
        for _ in 0..20000 {
            let d: Vec<u8> = (0..r.below(40)).map(|_| r.next() as u8 % 6).collect();
            let _ = (
                format(&d),
                length(&d),
                last(&d),
                first(&d),
                first_regular(&d),
            );
            let _ = (
                cut(&d, 3),
                to_old(&d),
                to_16bit(&d),
                from_16bit(&d),
                strip_confed(&d),
            );
            let _ = (
                validate(&d, 2, true, true),
                prepend(&d, 1),
                merge_as4(&d, &d),
            );
            let _ = match_mask::<()>(&d, &[MaskItem::Loop, MaskItem::Question], |_, _| false);
        }
    }
}
