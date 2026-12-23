//! 团体:普通(`u32`)、扩展(`u64`)、大(`[u32; 3]`),以及 cluster list。
//! 参照 BIRD `nest/a-set.c`。集合保持到达顺序,只在发出前排序。

use std::fmt::Write;
use std::sync::Arc;

pub type Large = [u32; 3];

pub const NO_EXPORT: u32 = 0xffff_ff01;
pub const NO_ADVERTISE: u32 = 0xffff_ff02;
pub const NO_EXPORT_SUBCONFED: u32 = 0xffff_ff03;
pub const LLGR_STALE: u32 = 0xffff_0006;
pub const NO_LLGR: u32 = 0xffff_0007;

/// 扩展团体的"不可传递"位。
pub const EC_NONTRANSITIVE: u64 = 0x4000_0000_0000_0000;
pub const EC_RT: u16 = 0x0002;
pub const EC_RO: u16 = 0x0003;

/// 追加;已经有就原样返回(过滤器的 `add`)。
pub fn add<T: Copy + PartialEq>(l: &Arc<[T]>, v: T) -> Arc<[T]> {
    if l.contains(&v) {
        l.clone()
    } else {
        l.iter().copied().chain([v]).collect()
    }
}
/// 放到最前;已经有就原样返回(反射时加 cluster id)。
pub fn prepend<T: Copy + PartialEq>(l: &[T], v: T) -> Arc<[T]> {
    if l.contains(&v) {
        l.into()
    } else {
        [v].into_iter().chain(l.iter().copied()).collect()
    }
}
/// 只留 `keep` 为真的(过滤器的 `delete` / `filter`)。没变就不重新分配。
pub fn retain<T: Copy>(l: &Arc<[T]>, mut keep: impl FnMut(&T) -> bool) -> Arc<[T]> {
    let v: Vec<T> = l.iter().filter(|x| keep(x)).copied().collect();
    if v.len() == l.len() {
        l.clone()
    } else {
        v.into()
    }
}
/// 并集:`a` 在前,后面接 `b` 里 `a` 没有的(过滤器的 `add(clist)`)。
pub fn union<T: Copy + PartialEq>(a: &Arc<[T]>, b: &[T]) -> Arc<[T]> {
    let extra: Vec<T> = b.iter().filter(|x| !a.contains(x)).copied().collect();
    if extra.is_empty() {
        a.clone()
    } else {
        a.iter().copied().chain(extra).collect()
    }
}
/// 排好序的一份(发出前用,已有序就不重新分配)。
pub fn sorted<T: Copy + Ord>(l: &Arc<[T]>) -> Arc<[T]> {
    if l.is_sorted() {
        return l.clone();
    }
    let mut v = l.to_vec();
    v.sort_unstable();
    v.into()
}

/// 按类型、键、值拼一个扩展团体(过滤器的 `(rt, key, val)`)。
/// `key` 大于 65535 时用 4 字节 AS 格式,此时 `val` 只取低 16 位。
pub fn ec_as(subtype: u16, key: u32, val: u32) -> u64 {
    let t = (subtype as u64) << 48;
    if key < 0x10000 {
        t | (key as u64) << 32 | val as u64
    } else {
        t | 0x0200 << 48 | (key as u64) << 16 | (val & 0xffff) as u64
    }
}
/// IPv4 地址格式的扩展团体。
pub fn ec_ip4(subtype: u16, key: u32, val: u32) -> u64 {
    (subtype as u64 | 0x0100) << 48 | (key as u64) << 16 | (val & 0xffff) as u64
}
/// 原样拼(过滤器的 `(generic, hi, lo)`)。
pub fn ec_generic(hi: u32, lo: u32) -> u64 {
    (hi as u64) << 32 | lo as u64
}

fn w(o: &mut String, a: std::fmt::Arguments<'_>) {
    let _ = o.write_fmt(a);
}

/// `(64496,100)`
pub fn format_community(o: &mut String, c: &u32) {
    w(o, format_args!("({},{})", c >> 16, c & 0xffff));
}
/// cluster list 的一项,按路由器号显示。
pub fn format_cluster(o: &mut String, c: &u32) {
    w(o, format_args!("{}", std::net::Ipv4Addr::from(*c)));
}
/// `(64496, 1, 2)`
pub fn format_large(o: &mut String, c: &Large) {
    w(o, format_args!("({}, {}, {})", c[0], c[1], c[2]));
}
/// `(rt, 64496, 100)`
pub fn format_ext(o: &mut String, c: &u64) {
    let c = *c;
    let ty = (c >> 48) as u16;
    let kind = match ty & 0xf0ff {
        EC_RT => "rt".to_string(),
        EC_RO => "ro".to_string(),
        _ => format!("unknown 0x{ty:x}"),
    };
    let (mid, low) = ((c >> 16) as u32, c & 0xffff);
    match (c >> 56) as u8 {
        0x00 | 0x40 => w(
            o,
            format_args!("({kind}, {}, {})", (c >> 32) & 0xffff, c as u32),
        ),
        0x01 | 0x41 => w(
            o,
            format_args!("({kind}, {}, {low})", std::net::Ipv4Addr::from(mid)),
        ),
        0x02 | 0x42 => w(o, format_args!("({kind}, {mid}, {low})")),
        _ => w(
            o,
            format_args!("(generic, 0x{:x}, 0x{:x})", (c >> 32) as u32, c as u32),
        ),
    }
}

/// 整个集合,空格分隔。
pub fn format_all<T>(l: &[T], f: fn(&mut String, &T)) -> String {
    let mut o = String::new();
    for (i, c) in l.iter().enumerate() {
        if i > 0 {
            o.push(' ');
        }
        f(&mut o, c);
    }
    o
}

/// 三种集合在 BIRD 里换行时留的余量不同。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Margin {
    /// 普通团体。
    Community = 24,
    /// 扩展团体和大团体。
    Wide = 64,
}

/// `show route all` 里分行显示:从 `from` 开始,填到 `size` 字节的缓冲区放不下为止。
/// 返回文本和下一项的位置(`None` 表示完了)。与 `int_set_format()` 等的截断点一致。
///
/// 调用方式照 `ea_show_int_set()`:第一行 `size = 500 - 已写的 "BGP.community: "`,
/// 之后每行 `size = 499`。
pub fn format_part<T>(
    l: &[T],
    f: fn(&mut String, &T),
    margin: Margin,
    from: usize,
    size: usize,
) -> (String, Option<usize>) {
    let end = size as isize - margin as isize;
    let mut o = String::new();
    for (i, c) in l.iter().enumerate().skip(from) {
        // BIRD 的大团体把空格写在每项后面,其余写在前面:判断时差一个字节
        let used = o.len() + usize::from(margin == Margin::Wide && i > from && is_large::<T>());
        if used as isize > end && i > from {
            return (o, Some(i));
        }
        if i > from {
            o.push(' ');
        }
        f(&mut o, c);
    }
    (o, None)
}
fn is_large<T>() -> bool {
    std::mem::size_of::<T>() == 12
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        assert_eq!(
            format_all(&[64496 << 16 | 100, NO_EXPORT], format_community),
            "(64496,100) (65535,65281)"
        );
        let ec = [
            ec_as(EC_RT, 64496, 100000),
            ec_as(EC_RO, 65551, 7),
            ec_ip4(EC_RT, 0xc0000201, 9),
            ec_generic(0x43000000, 1),
            0x0005_fbf0_0000_0001,
        ];
        assert_eq!(
            format_all(&ec, format_ext),
            "(rt, 64496, 100000) (ro, 65551, 7) (rt, 192.0.2.1, 9) (generic, 0x43000000, 0x1) (unknown 0x5, 64496, 1)"
        );
        assert_eq!(format_all(&[[64496, 1, 2]], format_large), "(64496, 1, 2)");
        assert_eq!(format_all(&[0x0a000001], format_cluster), "10.0.0.1");
    }

    #[test]
    fn set_ops() {
        let l: Arc<[u32]> = [3, 1].into();
        assert_eq!(&*add(&l, 2), &[3, 1, 2]);
        assert!(Arc::ptr_eq(&add(&l, 1), &l));
        assert_eq!(&*prepend(&l, 9), &[9, 3, 1]);
        assert_eq!(&*union(&l, &[1, 5]), &[3, 1, 5]);
        assert_eq!(&*sorted(&l), &[1, 3]);
        assert_eq!(&*retain(&l, |x| *x != 3), &[1]);
    }

    #[test]
    fn paging_covers_everything() {
        let l: Vec<u32> = (0..200).collect();
        let (mut at, mut n, mut out) = (Some(0), 0, String::new());
        while let Some(i) = at {
            let (s, next) = format_part(&l, format_community, Margin::Community, i, 499);
            assert!(s.len() < 499);
            out += &s;
            out.push(' ');
            at = next;
            n += 1;
        }
        assert!(n > 1);
        assert_eq!(out.trim_end(), format_all(&l, format_community));
    }
}
