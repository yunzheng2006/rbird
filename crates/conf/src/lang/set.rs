//! 普通集合(整数、团体、地址……)。对应 `filter/tree.c`:按下界排好序,二分查找。
//!
//! 区间重叠时 BIRD 可能漏匹配(平衡树只走一边)。二分的取中点方式与 `build_tree` 相同,
//! 所以漏的也一样,不做"修正"。

use super::value::{FType, Value, CMP_ERR};
use std::net::Ipv6Addr;

type Range<T> = Box<[(T, T)]>;

#[derive(Clone, PartialEq)]
enum Data {
    U32(FType, Range<u32>),
    U64(FType, Range<u64>),
    Lc(Range<[u32; 3]>),
    Ip(Range<Ipv6Addr>),
    /// 元素类型不一致,只求行为与 BIRD 相同,不求快。
    Mixed(Range<Value<'static>>),
}

#[derive(Clone, PartialEq)]
pub struct Set(Data);

impl Default for Set {
    fn default() -> Self {
        Set(Data::U32(FType::Void, Box::new([])))
    }
}

impl std::fmt::Debug for Set {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.format())
    }
}

/// 在排好序的 `len` 项里找。`cmp(i)` 给出(下界比值,上界比值)。
#[inline]
fn search(len: usize, cmp: impl Fn(usize) -> (i32, i32)) -> Option<usize> {
    let (mut l, mut h) = (0, len);
    while l < h {
        let pos = (l + h) / 2;
        let (f, t) = cmp(pos);
        if f != 1 && t != -1 {
            return Some(pos);
        }
        if f == -1 {
            l = pos + 1;
        } else {
            h = pos;
        }
    }
    None
}
#[inline]
fn find<T: Ord>(v: &[(T, T)], x: &T) -> Option<usize> {
    let (mut l, mut h) = (0, v.len());
    while l < h {
        let pos = (l + h) / 2;
        let (f, t) = &v[pos];
        if f > x {
            h = pos;
        } else if t >= x {
            return Some(pos);
        } else if f < x {
            l = pos + 1;
        } else {
            h = pos;
        }
    }
    None
}

/// 稳定归并排序。`compare` 在类型不一致时不是全序,标准库的排序可能因此 panic,所以自己写。
fn merge_sort<T: Clone>(v: &mut Vec<T>, le: &impl Fn(&T, &T) -> bool) {
    if v.len() < 2 {
        return;
    }
    let mut b = v.split_off(v.len() / 2);
    merge_sort(v, le);
    merge_sort(&mut b, le);
    let mut out = Vec::with_capacity(v.len() + b.len());
    let mut a = std::mem::take(v).into_iter().peekable();
    let mut b = b.into_iter().peekable();
    while let (Some(x), Some(y)) = (a.peek(), b.peek()) {
        let left = le(x, y);
        out.extend(if left { a.next() } else { b.next() });
    }
    out.extend(a);
    out.extend(b);
    *v = out;
}

impl Set {
    /// 由写法次序的各项建集合。同时返回排序后每项原来的序号(`case` 要用)。
    pub fn build(items: Vec<(Value<'static>, Value<'static>)>) -> (Set, Vec<u32>) {
        let mut v: Vec<_> = items
            .into_iter()
            .enumerate()
            .map(|(i, (f, t))| (f, t, i as u32))
            .collect();
        merge_sort(&mut v, &|a, b| a.0.compare(&b.0) <= 0);
        let order = v.iter().map(|x| x.2).collect();
        let ty = v.first().map_or(FType::Void, |x| x.0.ty());
        let uniform = v.iter().all(|x| x.0.ty() == ty && x.1.ty() == ty);
        fn pick<T>(
            v: Vec<(Value<'static>, Value<'static>, u32)>,
            f: impl Fn(&Value<'static>) -> Option<T>,
        ) -> Range<T> {
            v.iter()
                .filter_map(|x| Some((f(&x.0)?, f(&x.1)?)))
                .collect()
        }
        let data = match ty {
            _ if !uniform => Data::Mixed(v.into_iter().map(|x| (x.0, x.1)).collect()),
            FType::Ec | FType::Rd => Data::U64(
                ty,
                pick(v, |x| match x {
                    Value::Ec(a) | Value::Rd(a) => Some(*a),
                    _ => None,
                }),
            ),
            FType::Lc => Data::Lc(pick(v, |x| match x {
                Value::Lc(a) => Some(*a),
                _ => None,
            })),
            FType::Ip => Data::Ip(pick(v, |x| match x {
                Value::Ip(a) => Some(*a),
                _ => None,
            })),
            _ => Data::U32(
                ty,
                pick(v, |x| match x {
                    Value::Int(a) | Value::Pair(a) | Value::Quad(a) | Value::Enum(_, a) => Some(*a),
                    _ => None,
                }),
            ),
        };
        (Set(data), order)
    }

    pub fn len(&self) -> usize {
        match &self.0 {
            Data::U32(_, v) => v.len(),
            Data::U64(_, v) => v.len(),
            Data::Lc(v) => v.len(),
            Data::Ip(v) => v.len(),
            Data::Mixed(v) => v.len(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 树根(中间那项)的下界类型。
    fn root_ty(&self) -> FType {
        match &self.0 {
            Data::U32(t, _) | Data::U64(t, _) => *t,
            Data::Lc(_) => FType::Lc,
            Data::Ip(_) => FType::Ip,
            Data::Mixed(v) => v.get(v.len() / 2).map_or(FType::Void, |x| x.0.ty()),
        }
    }
    /// 树根是不是 IPv4 地址(可与 quad 互换)。
    fn root_is_ip4(&self) -> bool {
        match &self.0 {
            Data::Ip(v) => v
                .get(v.len() / 2)
                .is_some_and(|x| x.0.to_ipv4_mapped().is_some() && x.1.to_ipv4_mapped().is_some()),
            Data::Mixed(v) => v
                .get(v.len() / 2)
                .is_some_and(|x| x.0.as_ip4().is_some() && x.1.as_ip4().is_some()),
            _ => false,
        }
    }

    /// 单个值能不能直接在集合里查。
    #[inline]
    pub fn accepts(&self, v: &Value<'_>) -> bool {
        v.ty() == self.root_ty() || matches!(v, Value::Quad(_)) && self.root_is_ip4()
    }
    /// 普通团体查这个集合时按什么类型查:`Some(true)` 是 quad,`None` 不能查。
    pub fn clist_element(&self) -> Option<bool> {
        match self.root_ty() {
            FType::Pair => Some(false),
            FType::Quad => Some(true),
            FType::Ip if self.root_is_ip4() => Some(true),
            _ => None,
        }
    }
    pub fn is_ec(&self) -> bool {
        self.root_ty() == FType::Ec
    }
    pub fn is_lc(&self) -> bool {
        self.root_ty() == FType::Lc
    }
    /// 能不能用于 AS 路径的 `filter` / `delete` 和路径掩码。
    pub fn is_int(&self) -> bool {
        self.is_empty() || self.root_ty() == FType::Int
    }

    /// 通用查找(`find_tree`),返回排序后的下标。类型对不上时 BIRD 会命中第一个看到的项,照做。
    pub fn find(&self, x: &Value<'_>) -> Option<usize> {
        match (&self.0, x) {
            (Data::U32(FType::Int, v), Value::Int(a))
            | (Data::U32(FType::Pair, v), Value::Pair(a))
            | (Data::U32(FType::Quad, v), Value::Quad(a)) => find(v, a),
            (Data::U32(t, v), Value::Enum(s, a)) if t == s => find(v, a),
            (Data::U64(FType::Ec, v), Value::Ec(a)) | (Data::U64(FType::Rd, v), Value::Rd(a)) => {
                find(v, a)
            }
            (Data::Lc(v), Value::Lc(a)) => find(v, a),
            (Data::Ip(v), Value::Ip(a)) => find(v, a),
            _ => search(self.len(), |i| {
                let (f, t) = self.item(i);
                (f.compare(x), t.compare(x))
            }),
        }
    }
    #[inline]
    pub fn find_int(&self, a: u32) -> bool {
        match &self.0 {
            Data::U32(FType::Int, v) => find(v, &a).is_some(),
            _ => self.find(&Value::Int(a)).is_some(),
        }
    }
    #[inline]
    pub fn find_community(&self, quad: bool, a: u32) -> bool {
        match &self.0 {
            Data::U32(FType::Pair, v) if !quad => find(v, &a).is_some(),
            _ if quad => self.find(&Value::Quad(a)).is_some(),
            _ => self.find(&Value::Pair(a)).is_some(),
        }
    }
    #[inline]
    pub fn find_ec(&self, a: u64) -> bool {
        self.find(&Value::Ec(a)).is_some()
    }
    #[inline]
    pub fn find_lc(&self, a: &[u32; 3]) -> bool {
        match &self.0 {
            Data::Lc(v) => find(v, a).is_some(),
            _ => self.find(&Value::Lc(*a)).is_some(),
        }
    }

    fn item(&self, i: usize) -> (Value<'static>, Value<'static>) {
        fn w(t: FType, a: u32) -> Value<'static> {
            match t {
                FType::Int => Value::Int(a),
                FType::Pair => Value::Pair(a),
                FType::Quad => Value::Quad(a),
                t => Value::Enum(t, a),
            }
        }
        fn d(t: FType, a: u64) -> Value<'static> {
            if t == FType::Ec {
                Value::Ec(a)
            } else {
                Value::Rd(a)
            }
        }
        match &self.0 {
            Data::U32(t, v) => (w(*t, v[i].0), w(*t, v[i].1)),
            Data::U64(t, v) => (d(*t, v[i].0), d(*t, v[i].1)),
            Data::Lc(v) => (Value::Lc(v[i].0), Value::Lc(v[i].1)),
            Data::Ip(v) => (Value::Ip(v[i].0), Value::Ip(v[i].1)),
            Data::Mixed(v) => v[i].clone(),
        }
    }

    /// `tree_format()`。
    pub fn format(&self) -> String {
        let v: Vec<String> = (0..self.len())
            .map(|i| match self.item(i) {
                (f, t) if f.compare(&t) != 0 => format!("{}..{}", f.format(), t.format()),
                (f, _) => f.format(),
            })
            .collect();
        format!("[{}]", v.join(", "))
    }
}

/// 解析期常量折叠用的线性查找(`find_tree_linear`):按写法次序第一个命中的。
pub fn find_linear(items: &[(Value<'static>, Value<'static>)], x: &Value<'_>) -> Option<usize> {
    let hit = |f: i32, t: i32| f != 1 && t != -1;
    items
        .iter()
        .position(|(f, t)| hit(f.compare(x), t.compare(x)))
}

const _: () = assert!(CMP_ERR != 1 && CMP_ERR != -1);
