//! 过滤器语言的类型与值,以及比较、`~`、显示。逐条对应 `filter/data.c`。

use super::net::{fmt_ip, fmt_rd, FNet};
use super::set::Set;
use super::trie::Trie;
use rbird_bgp_types::aspath::{self, MaskItem};
use rbird_bgp_types::community as comm;
use std::cmp::Ordering;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::Deref;
use std::sync::{Arc, LazyLock};

/// 类型号同 BIRD 的 `enum f_type`(`format()` 会把枚举的类型号打印出来)。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
#[repr(u8)]
pub enum FType {
    /// 未知(静态类型推不出来)或未定义。
    #[default]
    Void = 0,
    Int = 0x10,
    Bool = 0x11,
    Pair = 0x12,
    Quad = 0x13,
    Ip = 0x20,
    Net = 0x21,
    String = 0x22,
    PathMask = 0x23,
    Path = 0x24,
    Clist = 0x25,
    Ec = 0x26,
    Eclist = 0x27,
    Lc = 0x28,
    Lclist = 0x29,
    Rd = 0x2a,
    PathMaskItem = 0x2b,
    Bytes = 0x2c,
    EnumRts = 0x30,
    EnumBgpOrigin = 0x31,
    EnumScope = 0x32,
    EnumRtd = 0x33,
    EnumRoa = 0x34,
    EnumAspa = 0x35,
    EnumNetType = 0x36,
    EnumRaPreference = 0x37,
    EnumAf = 0x38,
    EnumMplsPolicy = 0x39,
    /// 只能判断有没有的属性(atomic_aggr 等)。
    EnumEmpty = 0x3f,
    Route = 0x78,
    Set = 0x80,
    PrefixSet = 0x81,
}

impl FType {
    /// `f_type_name()`。
    pub fn name(self) -> &'static str {
        match self {
            FType::Void => "void",
            FType::Int => "int",
            FType::Bool => "bool",
            FType::Pair => "pair",
            FType::Quad => "quad",
            FType::Ip => "ip",
            FType::Net => "prefix",
            FType::String => "string",
            FType::PathMask => "bgpmask",
            FType::Path => "bgppath",
            FType::Clist => "clist",
            FType::Ec => "ec",
            FType::Eclist => "eclist",
            FType::Lc => "lc",
            FType::Lclist => "lclist",
            FType::Rd => "rd",
            FType::PathMaskItem => "?",
            FType::Bytes => "bytestring",
            FType::EnumRts => "enum rts",
            FType::EnumBgpOrigin => "enum bgp_origin",
            FType::EnumScope => "enum scope",
            FType::EnumRtd => "enum rtd",
            FType::EnumRoa => "enum roa",
            FType::EnumAspa => "enum aspa",
            FType::EnumNetType => "enum net_type",
            FType::EnumRaPreference => "enum ra_preference",
            FType::EnumAf => "enum af",
            FType::EnumMplsPolicy => "enum mpls_policy",
            FType::EnumEmpty => "?",
            FType::Route => "route",
            FType::Set | FType::PrefixSet => "set",
        }
    }
    pub fn is_enum(self) -> bool {
        (0x30..=0x3f).contains(&(self as u8))
    }
    /// 能不能作普通集合的元素(`f_valid_set_type`)。
    pub fn is_set_element(self) -> bool {
        self.is_enum()
            || matches!(
                self,
                FType::Int
                    | FType::Pair
                    | FType::Quad
                    | FType::Ip
                    | FType::Ec
                    | FType::Lc
                    | FType::Rd
            )
    }
    /// `for` 循环里元素的类型。
    pub fn element(self) -> Option<FType> {
        Some(match self {
            FType::Path => FType::Int,
            FType::Clist => FType::Pair,
            FType::Eclist => FType::Ec,
            FType::Lclist => FType::Lc,
            _ => return None,
        })
    }
}

/// 大块数据:借自配置(`B`)、借自路由属性(`S`),或者自己持有(`O`)。
/// 能借就借,免得多线程同时改同一个引用计数。
pub enum R<'a, T: ?Sized> {
    B(&'a Arc<T>),
    S(&'a T),
    O(Arc<T>),
}
impl<T: ?Sized> Deref for R<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        match self {
            R::B(a) => a,
            R::S(a) => a,
            R::O(a) => a,
        }
    }
}
impl<T: ?Sized> Clone for R<'_, T> {
    fn clone(&self) -> Self {
        match self {
            R::B(a) => R::B(a),
            R::S(a) => R::S(a),
            R::O(a) => R::O(a.clone()),
        }
    }
}
impl<T: ?Sized> R<'_, T> {
    #[inline]
    fn borrow(&self) -> R<'_, T> {
        match self {
            R::B(a) => R::B(a),
            R::S(a) => R::S(a),
            R::O(a) => R::B(a),
        }
    }
    fn is_ptr(&self, o: &Arc<T>) -> bool {
        match self {
            R::B(a) => Arc::ptr_eq(a, o),
            R::O(a) => Arc::ptr_eq(a, o),
            R::S(_) => false,
        }
    }
}
impl<T: ?Sized> R<'_, T>
where
    for<'x> &'x T: Into<Arc<T>>,
{
    pub fn into_arc(self) -> Arc<T> {
        match self {
            R::B(a) => a.clone(),
            R::S(a) => a.into(),
            R::O(a) => a,
        }
    }
    pub fn to_arc(&self) -> Arc<T> {
        self.clone().into_arc()
    }
}
/// 集合、前缀等定长对象只会借自配置,不会是 `S`。
fn own<T>(r: R<'_, T>) -> R<'static, T>
where
    T: Clone,
{
    R::O(match r {
        R::B(a) => a.clone(),
        R::S(a) => Arc::new(a.clone()),
        R::O(a) => a,
    })
}
impl<T: ?Sized> From<Arc<T>> for R<'_, T> {
    fn from(a: Arc<T>) -> Self {
        R::O(a)
    }
}

/// 路径掩码。
pub type PathMask = Vec<MaskItem<Arc<Set>>>;

#[derive(Clone)]
pub enum Value<'a> {
    Void,
    Int(u32),
    Bool(bool),
    Pair(u32),
    Quad(u32),
    Enum(FType, u32),
    Ec(u64),
    Lc([u32; 3]),
    Rd(u64),
    /// IPv4 存成 `::ffff:a.b.c.d`。
    Ip(Ipv6Addr),
    Net(R<'a, FNet>),
    Str(R<'a, str>),
    Bytes(R<'a, [u8]>),
    Path(R<'a, [u8]>),
    Clist(R<'a, [u32]>),
    Eclist(R<'a, [u64]>),
    Lclist(R<'a, [[u32; 3]]>),
    PathMask(R<'a, PathMask>),
    Set(R<'a, Set>),
    PrefixSet(R<'a, Trie>),
}

type Nulls = (Arc<[u8]>, Arc<[u32]>, Arc<[u64]>, Arc<[[u32; 3]]>);
static NULL: LazyLock<Nulls> =
    LazyLock::new(|| (Arc::from([]), Arc::from([]), Arc::from([]), Arc::from([])));

/// 类型不能比较(`F_CMP_ERROR`)。
pub const CMP_ERR: i32 = 999;

#[inline]
fn ord(o: Ordering) -> i32 {
    o as i32
}

impl<'a> Value<'a> {
    #[inline]
    pub fn ty(&self) -> FType {
        match self {
            Value::Void => FType::Void,
            Value::Int(_) => FType::Int,
            Value::Bool(_) => FType::Bool,
            Value::Pair(_) => FType::Pair,
            Value::Quad(_) => FType::Quad,
            Value::Enum(t, _) => *t,
            Value::Ec(_) => FType::Ec,
            Value::Lc(_) => FType::Lc,
            Value::Rd(_) => FType::Rd,
            Value::Ip(_) => FType::Ip,
            Value::Net(_) => FType::Net,
            Value::Str(_) => FType::String,
            Value::Bytes(_) => FType::Bytes,
            Value::Path(_) => FType::Path,
            Value::Clist(_) => FType::Clist,
            Value::Eclist(_) => FType::Eclist,
            Value::Lclist(_) => FType::Lclist,
            Value::PathMask(_) => FType::PathMask,
            Value::Set(_) => FType::Set,
            Value::PrefixSet(_) => FType::PrefixSet,
        }
    }
    /// 借出一份,不动引用计数。
    #[inline]
    pub fn borrow(&self) -> Value<'_> {
        match self {
            Value::Void => Value::Void,
            Value::Int(x) => Value::Int(*x),
            Value::Bool(x) => Value::Bool(*x),
            Value::Pair(x) => Value::Pair(*x),
            Value::Quad(x) => Value::Quad(*x),
            Value::Enum(t, x) => Value::Enum(*t, *x),
            Value::Ec(x) => Value::Ec(*x),
            Value::Lc(x) => Value::Lc(*x),
            Value::Rd(x) => Value::Rd(*x),
            Value::Ip(x) => Value::Ip(*x),
            Value::Net(x) => Value::Net(x.borrow()),
            Value::Str(x) => Value::Str(x.borrow()),
            Value::Bytes(x) => Value::Bytes(x.borrow()),
            Value::Path(x) => Value::Path(x.borrow()),
            Value::Clist(x) => Value::Clist(x.borrow()),
            Value::Eclist(x) => Value::Eclist(x.borrow()),
            Value::Lclist(x) => Value::Lclist(x.borrow()),
            Value::PathMask(x) => Value::PathMask(x.borrow()),
            Value::Set(x) => Value::Set(x.borrow()),
            Value::PrefixSet(x) => Value::PrefixSet(x.borrow()),
        }
    }
    /// 变成不借用任何东西的值。
    pub fn into_owned(self) -> Value<'static> {
        match self {
            Value::Void => Value::Void,
            Value::Int(x) => Value::Int(x),
            Value::Bool(x) => Value::Bool(x),
            Value::Pair(x) => Value::Pair(x),
            Value::Quad(x) => Value::Quad(x),
            Value::Enum(t, x) => Value::Enum(t, x),
            Value::Ec(x) => Value::Ec(x),
            Value::Lc(x) => Value::Lc(x),
            Value::Rd(x) => Value::Rd(x),
            Value::Ip(x) => Value::Ip(x),
            Value::Net(x) => Value::Net(own(x)),
            Value::Str(x) => Value::Str(R::O(x.into_arc())),
            Value::Bytes(x) => Value::Bytes(R::O(x.into_arc())),
            Value::Path(x) => Value::Path(R::O(x.into_arc())),
            Value::Clist(x) => Value::Clist(R::O(x.into_arc())),
            Value::Eclist(x) => Value::Eclist(R::O(x.into_arc())),
            Value::Lclist(x) => Value::Lclist(R::O(x.into_arc())),
            Value::PathMask(x) => Value::PathMask(own(x)),
            Value::Set(x) => Value::Set(own(x)),
            Value::PrefixSet(x) => Value::PrefixSet(own(x)),
        }
    }

    pub fn str(s: &str) -> Value<'static> {
        Value::Str(R::O(s.into()))
    }
    pub fn net(n: FNet) -> Value<'static> {
        Value::Net(R::O(Arc::new(n)))
    }
    pub fn ip4(a: u32) -> Value<'static> {
        Value::Ip(Ipv4Addr::from(a).to_ipv6_mapped())
    }

    /// 某类型的空值(`val_empty`):列表为空表,其他为未定义。
    ///
    /// 列表一律借用全局那一份:BIRD 的 `defined()` 就是看是不是它
    /// (`null_adata`),自己删空的列表算已定义。
    pub fn empty(t: FType) -> Value<'static> {
        match t {
            FType::Path => Value::Path(R::B(&NULL.0)),
            FType::Clist => Value::Clist(R::B(&NULL.1)),
            FType::Eclist => Value::Eclist(R::B(&NULL.2)),
            FType::Lclist => Value::Lclist(R::B(&NULL.3)),
            _ => Value::Void,
        }
    }
    /// 未定义:没有值,或是 [`Value::empty`] 给出的空列表。
    pub fn is_undefined(&self) -> bool {
        match self {
            Value::Void => true,
            Value::Path(l) => l.is_ptr(&NULL.0),
            Value::Clist(l) => l.is_ptr(&NULL.1),
            Value::Eclist(l) => l.is_ptr(&NULL.2),
            Value::Lclist(l) => l.is_ptr(&NULL.3),
            _ => false,
        }
    }

    /// 是 IPv4 地址就给出 32 位值。
    #[inline]
    pub fn as_ip4(&self) -> Option<u32> {
        match self {
            Value::Ip(a) => a.to_ipv4_mapped().map(u32::from),
            _ => None,
        }
    }

    /// `val_compare()`:-1 / 0 / 1,不能比时为 [`CMP_ERR`]。
    pub fn compare(&self, o: &Value<'_>) -> i32 {
        use Value::*;
        match (self, o) {
            (Void, Void) => 0,
            (Void, _) => -1,
            (_, Void) => 1,
            (Int(a), Int(b)) | (Pair(a), Pair(b)) | (Quad(a), Quad(b)) => ord(a.cmp(b)),
            (Bool(a), Bool(b)) => ord(a.cmp(b)),
            (Enum(s, a), Enum(t, b)) if s == t => ord(a.cmp(b)),
            (Ec(a), Ec(b)) | (Rd(a), Rd(b)) => ord(a.cmp(b)),
            (Lc(a), Lc(b)) => ord(a.cmp(b)),
            (Ip(a), Ip(b)) => ord(a.cmp(b)),
            (Net(a), Net(b)) => ord(a.compare(b)),
            (Str(a), Str(b)) => ord(a.as_bytes().cmp(b.as_bytes())),
            (Path(a), Path(b)) => ord(aspath::compare(a, b)),
            (Quad(a), b) => match b.as_ip4() {
                Some(b) => ord(a.cmp(&b)),
                None => CMP_ERR,
            },
            (a, Quad(b)) => match a.as_ip4() {
                Some(a) => ord(a.cmp(b)),
                None => CMP_ERR,
            },
            _ => CMP_ERR,
        }
    }

    /// 语言里的 `=`(`val_same()`)。
    pub fn same(&self, o: &Value<'_>) -> bool {
        use Value::*;
        match self.compare(o) {
            CMP_ERR => match (self, o) {
                (Bytes(a), Bytes(b)) => **a == **b,
                (Clist(a), Clist(b)) => **a == **b,
                (Eclist(a), Eclist(b)) => **a == **b,
                (Lclist(a), Lclist(b)) => **a == **b,
                (PathMask(a), PathMask(b)) => **a == **b,
                (Set(a), Set(b)) => **a == **b,
                (PrefixSet(a), PrefixSet(b)) => a.lang_eq(b),
                _ => false,
            },
            c => c == 0,
        }
    }

    /// 完全相同:重配置判断是否变化时用,比 [`Value::same`] 严。
    pub fn identical(&self, o: &Value<'_>) -> bool {
        use Value::*;
        match (self, o) {
            (Path(a), Path(b)) => **a == **b,
            (PrefixSet(a), PrefixSet(b)) => std::ptr::eq(&**a, &**b) || **a == **b,
            (Set(a), Set(b)) => std::ptr::eq(&**a, &**b) || **a == **b,
            _ => self.ty() == o.ty() && self.same(o),
        }
    }

    /// `~`(`val_in_range()`)。`None` 表示这两种类型不能用。
    pub fn in_range(&self, set: &Value<'_>) -> Option<bool> {
        use Value::*;
        Some(match (self, set) {
            (Path(p), PathMask(m)) => match_mask(p, m),
            (Int(a), Path(p)) => aspath::contains(p, *a, 1),
            (Pair(a) | Quad(a), Clist(l)) => l.contains(a),
            (Ip(_), Clist(l)) => l.contains(&self.as_ip4()?),
            (Ec(a), Eclist(l)) => l.contains(a),
            (Lc(a), Lclist(l)) => l.contains(a),
            (Str(s), Str(p)) => patmatch(p.as_bytes(), s.as_bytes()),
            (Ip(a), Net(n)) => n.px().is_some_and(|p| p.contains_ip(*a)),
            (Net(a), Net(n)) => {
                a.kind() == n.kind()
                    && match (n.px(), a.px()) {
                        (Some(n), Some(a)) => n.contains(a),
                        _ => false,
                    }
            }
            (Net(a), PrefixSet(s)) => s.matches(a),
            (_, Set(s)) => {
                if s.is_empty() {
                    return Some(false);
                }
                if s.accepts(self) {
                    return Some(s.find(self).is_some());
                }
                match self {
                    Clist(l) => {
                        let quad = s.clist_element()?;
                        l.iter().any(|x| s.find_community(quad, *x))
                    }
                    Eclist(l) => {
                        s.is_ec().then_some(())?;
                        l.iter().any(|x| s.find_ec(*x))
                    }
                    Lclist(l) => {
                        s.is_lc().then_some(())?;
                        l.iter().any(|x| s.find_lc(x))
                    }
                    Path(p) => aspath::match_set(p, |a| s.find_int(a)),
                    _ => return None,
                }
            }
            _ => return None,
        })
    }

    /// `val_format()`:`print` 和 `format()` 的输出。
    pub fn format(&self) -> String {
        match self {
            Value::Void => "(void)".into(),
            Value::Bool(b) => if *b { "TRUE" } else { "FALSE" }.into(),
            Value::Int(x) => x.to_string(),
            Value::Str(s) => s.to_string(),
            Value::Bytes(b) => fmt_bytes(b),
            Value::Ip(a) => fmt_ip(*a),
            Value::Net(n) => n.to_string(),
            Value::Pair(x) => format!("({},{})", x >> 16, x & 0xffff),
            Value::Quad(x) => Ipv4Addr::from(*x).to_string(),
            Value::Ec(x) => {
                let mut s = String::new();
                comm::format_ext(&mut s, x);
                s
            }
            Value::Lc(x) => {
                let mut s = String::new();
                comm::format_large(&mut s, x);
                s
            }
            Value::Rd(x) => fmt_rd(*x),
            Value::Enum(t, x) => format!("(enum {:x}){x}", *t as u8),
            Value::Path(p) => {
                let mut s = aspath::format(p);
                if s.len() >= 1000 {
                    s.truncate(988);
                    s.push_str("...");
                }
                format!("(path {s})")
            }
            Value::Clist(l) => fmt_list("clist", l, 976, comm::format_community),
            Value::Eclist(l) => fmt_list("eclist", l, 936, comm::format_ext),
            Value::Lclist(l) => fmt_list("lclist", l, 936, comm::format_large),
            Value::PathMask(m) => fmt_mask(m),
            Value::Set(s) => s.format(),
            Value::PrefixSet(t) => t.format(),
        }
    }
}

impl std::fmt::Debug for Value<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}:{}", self.ty(), self.format())
    }
}
/// 按 [`Value::identical`]。
impl PartialEq for Value<'_> {
    fn eq(&self, o: &Self) -> bool {
        self.identical(o)
    }
}

/// `[= … =]`。`[= * X * =]` 这种最常见的写法不走通用算法。
pub fn match_mask(p: &[u8], m: &PathMask) -> bool {
    if let [MaskItem::Asterisk, MaskItem::Asn(a), MaskItem::Asterisk] = m[..] {
        return aspath::contains(p, a, 1);
    }
    aspath::match_mask(p, m, |s, a| s.find_int(a))
}

/// 与 BIRD 相同的长度上限:超出时以 `...` 结尾。
fn fmt_list<T>(name: &str, l: &[T], max: usize, f: fn(&mut String, &T)) -> String {
    let mut s = String::new();
    for (i, x) in l.iter().enumerate() {
        if s.len() > max {
            s.push_str(" ...");
            break;
        }
        if i > 0 {
            s.push(' ');
        }
        f(&mut s, x);
    }
    format!("({name} {s})")
}

fn fmt_bytes(b: &[u8]) -> String {
    let v: Vec<String> = b.iter().take(333).map(|x| format!("{x:02x}")).collect();
    v.join(":") + if b.len() > 333 { "..." } else { "" }
}

fn fmt_mask(m: &PathMask) -> String {
    let mut s = String::from("[= ");
    let mut looping = false;
    for it in m {
        s.push_str(&match it {
            MaskItem::Asn(a) => format!("{a} "),
            MaskItem::Question => "? ".into(),
            MaskItem::Asterisk => "* ".into(),
            MaskItem::Range(a, b) => format!("{a}..{b} "),
            MaskItem::Set(t) => format!("{} ", t.format()),
            MaskItem::Loop => {
                looping = true;
                continue;
            }
        });
        if std::mem::take(&mut looping) {
            s.push_str("+ ");
        }
    }
    s + "=]"
}

/// Shell 式通配(`lib/patmatch.c`):`?` 一个字符,`*` 任意串,`\` 转义。
/// `*` 后面那个字符 BIRD 总是按字面找(`*?` 要求串里真有问号),照做。
/// 用回溯点代替递归,最坏情况是两串长度之积。
pub fn patmatch(p: &[u8], s: &[u8]) -> bool {
    let next = |z: u8, from: usize| {
        let rest = s.get(from..)?;
        rest.iter().position(|c| *c == z).map(|k| from + k)
    };
    let (mut i, mut j) = (0, 0);
    // (星号之后的模式位置, 当前尝试的位置, 要找的字符)
    let mut star: Option<(usize, usize, u8)> = None;
    loop {
        let ok = match p.get(i) {
            None if j == s.len() => return true,
            None => false,
            Some(b'*') => {
                let z = match (p.get(i + 1), p.get(i + 2)) {
                    (None, _) => return true,
                    (Some(b'\\'), Some(e)) => *e,
                    (Some(z), _) => *z,
                };
                let Some(k) = next(z, j) else { return false };
                i += 1;
                j = k;
                star = Some((i, k, z));
                continue;
            }
            Some(b'?') if j < s.len() => {
                i += 1;
                true
            }
            Some(&c) => {
                let (c, n) = match p.get(i + 1) {
                    Some(&e) if c == b'\\' => (e, 2),
                    _ => (c, 1),
                };
                i += n;
                s.get(j) == Some(&c)
            }
        };
        if ok {
            j += 1;
            continue;
        }
        let Some((pi, sj, z)) = star else {
            return false;
        };
        let Some(k) = next(z, sj + 1) else {
            return false;
        };
        (i, j) = (pi, k);
        star = Some((pi, k, z));
    }
}
