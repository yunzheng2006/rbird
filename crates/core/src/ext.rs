//! 扩展属性表:所有属性连续存放在一块内存里。
//!
//! 一条 BGP 路由有六七个扩展属性,每个各占一次分配的话,一份属性的开销会比 BIRD 大一倍以上。
//! 这里排成一整块 `u32`:每项两个字的头(编号与标志、类型与字节数),后面是数据,补齐到 4 字节。
//! 读是借用,不分配;改是整块重建。

use crate::attrs::AttrCode;
use crate::ids::RouterId;
use smallvec::SmallVec;
use std::cell::Cell;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

/// 属性标志。低 8 位是 BGP 线路上的标志。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct AttrFlags(pub u16);

impl AttrFlags {
    pub const NONE: Self = Self(0);
    pub const OPTIONAL: Self = Self(0x80);
    pub const TRANSITIVE: Self = Self(0x40);
    pub const PARTIAL: Self = Self(0x20);
    /// 本机加的属性(BIRD 的 `originated`),进表后保留。由 [`ExtAttrs::set`] 维护。
    pub const ORIGINATED: Self = Self(0x100);
    /// 刚被过滤器设过、还没进表(BIRD 的 `fresh`)。进表去重时由 [`ExtAttrs::normalize`] 清掉。
    pub const FRESH: Self = Self(0x200);

    pub const fn contains(self, o: Self) -> bool {
        self.0 & o.0 == o.0
    }
    pub const fn with(self, o: Self) -> Self {
        Self(self.0 | o.0)
    }
    pub const fn without(self, o: Self) -> Self {
        Self(self.0 & !o.0)
    }
    /// BGP 线路上的标志字节。
    pub const fn wire(self) -> u8 {
        self.0 as u8
    }
}
impl std::ops::BitOr for AttrFlags {
    type Output = Self;
    fn bitor(self, o: Self) -> Self {
        self.with(o)
    }
}
impl fmt::Debug for AttrFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}", self.0)
    }
}

/// 属性值(自有)。过滤器运算、`set` 时用;列表是 `Arc`,复制便宜。
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum AttrValue {
    U32(u32),
    /// 按位访问的整数(`krt_lock` 一类)。
    Bitfield(u32),
    Ip(IpAddr),
    RouterId(RouterId),
    /// AS 路径,线路格式(4 字节 ASN)。
    AsPath(Arc<[u8]>),
    Clist(Arc<[u32]>),
    Eclist(Arc<[u64]>),
    Lclist(Arc<[[u32; 3]]>),
    /// BGP 下一跳:全局地址,以及可能有的本地链路地址。
    NextHop(IpAddr, Option<Ipv6Addr>),
    Str(Arc<str>),
    Opaque(Arc<[u8]>),
}

/// 属性值(借用)。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AttrRef<'a> {
    U32(u32),
    Bitfield(u32),
    Ip(IpAddr),
    RouterId(RouterId),
    AsPath(&'a [u8]),
    Clist(&'a [u32]),
    Eclist(EcSlice<'a>),
    Lclist(&'a [[u32; 3]]),
    NextHop(IpAddr, Option<Ipv6Addr>),
    Str(&'a str),
    Opaque(&'a [u8]),
}

/// 扩展团体列表。块内只有 4 字节对齐,所以不能直接借出 `&[u64]`。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EcSlice<'a> {
    #[doc(hidden)]
    Packed(&'a [[u32; 2]]),
    #[doc(hidden)]
    Plain(&'a [u64]),
}

impl<'a> EcSlice<'a> {
    pub fn len(&self) -> usize {
        match self {
            Self::Packed(s) => s.len(),
            Self::Plain(s) => s.len(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn iter(&self) -> impl Iterator<Item = u64> + 'a {
        let (a, b): (&'a [[u32; 2]], &'a [u64]) = match *self {
            Self::Packed(s) => (s, &[]),
            Self::Plain(s) => (&[], s),
        };
        a.iter()
            .map(|w| (w[0] as u64) << 32 | w[1] as u64)
            .chain(b.iter().copied())
    }
    pub fn contains(&self, v: u64) -> bool {
        self.iter().any(|x| x == v)
    }
}

impl AttrRef<'_> {
    pub fn as_u32(&self) -> Option<u32> {
        match *self {
            AttrRef::U32(v) | AttrRef::Bitfield(v) => Some(v),
            AttrRef::RouterId(r) => Some(r.0),
            _ => None,
        }
    }
    pub fn to_value(&self) -> AttrValue {
        match *self {
            AttrRef::U32(v) => AttrValue::U32(v),
            AttrRef::Bitfield(v) => AttrValue::Bitfield(v),
            AttrRef::Ip(a) => AttrValue::Ip(a),
            AttrRef::RouterId(r) => AttrValue::RouterId(r),
            AttrRef::AsPath(b) => AttrValue::AsPath(b.into()),
            AttrRef::Clist(l) => AttrValue::Clist(l.into()),
            AttrRef::Eclist(l) => AttrValue::Eclist(l.iter().collect()),
            AttrRef::Lclist(l) => AttrValue::Lclist(l.into()),
            AttrRef::NextHop(a, l) => AttrValue::NextHop(a, l),
            AttrRef::Str(s) => AttrValue::Str(s.into()),
            AttrRef::Opaque(b) => AttrValue::Opaque(b.into()),
        }
    }
}

impl AttrValue {
    // 与 `AsRef` 无关:返回的是带生命周期的枚举,不是引用。
    #[allow(clippy::should_implement_trait)]
    pub fn as_ref(&self) -> AttrRef<'_> {
        match self {
            AttrValue::U32(v) => AttrRef::U32(*v),
            AttrValue::Bitfield(v) => AttrRef::Bitfield(*v),
            AttrValue::Ip(a) => AttrRef::Ip(*a),
            AttrValue::RouterId(r) => AttrRef::RouterId(*r),
            AttrValue::AsPath(b) => AttrRef::AsPath(b),
            AttrValue::Clist(l) => AttrRef::Clist(l),
            AttrValue::Eclist(l) => AttrRef::Eclist(EcSlice::Plain(l)),
            AttrValue::Lclist(l) => AttrRef::Lclist(l),
            AttrValue::NextHop(a, l) => AttrRef::NextHop(*a, *l),
            AttrValue::Str(s) => AttrRef::Str(s),
            AttrValue::Opaque(b) => AttrRef::Opaque(b),
        }
    }
}

/// 表里的一项。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ExtAttr<'a> {
    pub code: AttrCode,
    pub flags: AttrFlags,
    pub value: AttrRef<'a>,
}

const K_UNSET: u8 = 0;
const K_U32: u8 = 1;
const K_BITFIELD: u8 = 2;
const K_IP: u8 = 3;
const K_ROUTER_ID: u8 = 4;
const K_AS_PATH: u8 = 5;
const K_CLIST: u8 = 6;
const K_ECLIST: u8 = 7;
const K_LCLIST: u8 = 8;
const K_NEXT_HOP: u8 = 9;
const K_STR: u8 = 10;
const K_OPAQUE: u8 = 11;

/// 单个属性的字节数上限(头里只有 24 位)。BGP 报文最长 65535 字节,远够不到。
pub const MAX_ATTR_LEN: usize = 0xff_ffff;
/// 拼装缓冲最多留这么多个字(64 KB)。
const KEEP_WORDS: usize = 16 << 10;

/// 见 [`ExtAttrs::bare`]。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Bare<'a> {
    Int(u32),
    Path(&'a [u8]),
    List(&'a [u32]),
    Other,
}

/// 按编号升序、不重复的扩展属性表。空表不占堆内存。
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct ExtAttrs(Option<Arc<[u32]>>);

/// 一项在块里的位置:`words[start]` 是头。
#[derive(Clone, Copy)]
struct Raw<'a> {
    start: usize,
    end: usize,
    code: u16,
    flags: AttrFlags,
    kind: u8,
    data: &'a [u8],
    words: &'a [u32],
}

struct RawIter<'a> {
    words: &'a [u32],
    pos: usize,
}

impl<'a> Iterator for RawIter<'a> {
    type Item = Raw<'a>;
    fn next(&mut self) -> Option<Raw<'a>> {
        let h0 = *self.words.get(self.pos)?;
        let h1 = *self.words.get(self.pos + 1)?;
        let len = (h1 & 0xff_ffff) as usize;
        let start = self.pos;
        let end = start + 2 + len.div_ceil(4);
        let words = self.words.get(start + 2..end)?;
        self.pos = end;
        Some(Raw {
            start,
            end,
            code: (h0 >> 16) as u16,
            flags: AttrFlags(h0 as u16),
            kind: (h1 >> 24) as u8,
            data: bytemuck::cast_slice::<u32, u8>(words).get(..len)?,
            words,
        })
    }
}

fn ip_from(b: &[u8]) -> Option<IpAddr> {
    if let Ok(a) = <[u8; 4]>::try_from(b) {
        Some(Ipv4Addr::from(a).into())
    } else {
        Some(Ipv6Addr::from(<[u8; 16]>::try_from(b).ok()?).into())
    }
}

impl<'a> Raw<'a> {
    fn decode(&self) -> Option<ExtAttr<'a>> {
        let w0 = || self.words.first().copied();
        let value = match self.kind {
            K_U32 => AttrRef::U32(w0()?),
            K_BITFIELD => AttrRef::Bitfield(w0()?),
            K_IP => AttrRef::Ip(ip_from(self.data)?),
            K_ROUTER_ID => AttrRef::RouterId(RouterId(w0()?)),
            K_AS_PATH => AttrRef::AsPath(self.data),
            K_CLIST => AttrRef::Clist(self.words),
            K_ECLIST => {
                AttrRef::Eclist(EcSlice::Packed(bytemuck::try_cast_slice(self.words).ok()?))
            }
            K_LCLIST => AttrRef::Lclist(bytemuck::try_cast_slice(self.words).ok()?),
            K_NEXT_HOP if self.data.len() == 32 => {
                let (a, b) = self.data.split_at(16);
                match (ip_from(a)?, ip_from(b)?) {
                    (a, IpAddr::V6(l)) => AttrRef::NextHop(a, Some(l)),
                    _ => return None,
                }
            }
            K_NEXT_HOP => AttrRef::NextHop(ip_from(self.data)?, None),
            K_STR => AttrRef::Str(std::str::from_utf8(self.data).ok()?),
            K_OPAQUE => AttrRef::Opaque(self.data),
            _ => return None,
        };
        Some(ExtAttr {
            code: AttrCode(self.code),
            flags: self.flags,
            value,
        })
    }
}

fn push_header(out: &mut Vec<u32>, code: AttrCode, flags: AttrFlags, kind: u8, len: usize) {
    out.push((code.0 as u32) << 16 | flags.0 as u32);
    out.push((kind as u32) << 24 | len as u32);
}

fn push_item(out: &mut Vec<u32>, code: AttrCode, flags: AttrFlags, v: AttrRef<'_>) {
    fn bytes(out: &mut Vec<u32>, code: AttrCode, flags: AttrFlags, kind: u8, b: &[u8]) {
        // 超长的截断而不是 panic;正常输入到不了这个长度。
        let b = &b[..b.len().min(MAX_ATTR_LEN)];
        push_header(out, code, flags, kind, b.len());
        let (words, r) = b.as_chunks::<4>();
        out.extend(words.iter().map(|w| u32::from_ne_bytes(*w)));
        if !r.is_empty() {
            let mut w = [0u8; 4];
            w[..r.len()].copy_from_slice(r);
            out.push(u32::from_ne_bytes(w));
        }
    }
    let one = |out: &mut Vec<u32>, kind, v| {
        push_header(out, code, flags, kind, 4);
        out.push(v);
    };
    match v {
        AttrRef::U32(v) => one(out, K_U32, v),
        AttrRef::Bitfield(v) => one(out, K_BITFIELD, v),
        AttrRef::RouterId(r) => one(out, K_ROUTER_ID, r.0),
        AttrRef::Ip(IpAddr::V4(a)) => bytes(out, code, flags, K_IP, &a.octets()),
        AttrRef::Ip(IpAddr::V6(a)) => bytes(out, code, flags, K_IP, &a.octets()),
        AttrRef::AsPath(b) => bytes(out, code, flags, K_AS_PATH, b),
        AttrRef::Clist(l) => {
            let l = &l[..l.len().min(MAX_ATTR_LEN / 4)];
            push_header(out, code, flags, K_CLIST, l.len() * 4);
            out.extend_from_slice(l);
        }
        AttrRef::Eclist(l) => {
            let n = l.len().min(MAX_ATTR_LEN / 8);
            push_header(out, code, flags, K_ECLIST, n * 8);
            for v in l.iter().take(n) {
                out.push((v >> 32) as u32);
                out.push(v as u32);
            }
        }
        AttrRef::Lclist(l) => {
            let l = &l[..l.len().min(MAX_ATTR_LEN / 12)];
            push_header(out, code, flags, K_LCLIST, l.len() * 12);
            out.extend_from_slice(l.as_flattened());
        }
        AttrRef::NextHop(a, None) => match a {
            IpAddr::V4(a) => bytes(out, code, flags, K_NEXT_HOP, &a.octets()),
            IpAddr::V6(a) => bytes(out, code, flags, K_NEXT_HOP, &a.octets()),
        },
        AttrRef::NextHop(a, Some(l)) => {
            let a = match a {
                IpAddr::V4(a) => a.to_ipv6_mapped(),
                IpAddr::V6(a) => a,
            };
            let mut b = [0u8; 32];
            b[..16].copy_from_slice(&a.octets());
            b[16..].copy_from_slice(&l.octets());
            bytes(out, code, flags, K_NEXT_HOP, &b)
        }
        AttrRef::Str(s) => bytes(out, code, flags, K_STR, s.as_bytes()),
        AttrRef::Opaque(b) => bytes(out, code, flags, K_OPAQUE, b),
    }
}

/// 过滤器赋值后的标志,规则见 [`ExtAttrs::set`]。`prev` 是原来那一项的,含已删除的记号。
fn set_flags(flags: AttrFlags, prev: Option<AttrFlags>) -> AttrFlags {
    let f = flags.without(AttrFlags::ORIGINATED).with(AttrFlags::FRESH);
    match prev {
        Some(p) if !p.contains(AttrFlags::ORIGINATED) => f,
        _ => f.with(AttrFlags::ORIGINATED),
    }
}

impl ExtAttrs {
    fn words(&self) -> &[u32] {
        self.0.as_deref().unwrap_or(&[])
    }
    fn raw(&self) -> RawIter<'_> {
        RawIter {
            words: self.words(),
            pos: 0,
        }
    }
    fn from_words(w: &[u32]) -> Self {
        Self((!w.is_empty()).then(|| w.into()))
    }
    /// 在本线程反复用的缓冲里拼好,再一次分配成块。直接拼在新数组里的话,转成 `Arc` 还要再分配一次。
    fn build(cap: usize, f: impl FnOnce(&mut Vec<u32>)) -> Self {
        thread_local!(static BUF: Cell<Vec<u32>> = const { Cell::new(Vec::new()) });
        let mut b = BUF.take();
        b.clear();
        b.reserve(cap);
        f(&mut b);
        let r = Self::from_words(&b);
        // 偶尔遇到极大的属性,别一直占着
        if b.capacity() <= KEEP_WORDS {
            BUF.set(b);
        }
        r
    }
    /// 选路每比一次要查十来个属性,所以只看各项的头,找到了才解。
    fn find(&self, code: AttrCode) -> Option<Raw<'_>> {
        let words = self.words();
        let mut pos = 0;
        while let Some([h0, h1]) = words.get(pos..).and_then(|w| w.first_chunk()) {
            if h0 >> 16 >= code.0 as u32 {
                return RawIter { words, pos }.next().filter(|r| r.code == code.0);
            }
            pos += 2 + ((h1 & 0xff_ffff) as usize).div_ceil(4);
        }
        None
    }
    /// 整数类的值;类型不是整数也为 `None`。
    pub fn get_u32(&self, code: AttrCode) -> Option<u32> {
        let r = self.find(code)?;
        if r.kind == K_U32 {
            return r.words.first().copied();
        }
        r.decode()?.value.as_u32()
    }

    pub fn is_empty(&self) -> bool {
        self.iter().next().is_none()
    }
    #[inline]
    pub fn get(&self, code: AttrCode) -> Option<AttrRef<'_>> {
        self.entry(code).map(|e| e.value)
    }
    /// 一次走完取好几项,比逐个 [`get`](Self::get) 省得多。`codes` 按编号升序,不重复。
    pub fn get_many<const N: usize>(&self, codes: [AttrCode; N]) -> [Option<AttrRef<'_>>; N] {
        debug_assert!(codes.windows(2).all(|w| w[0].0 < w[1].0));
        let words = self.words();
        let mut out = [None; N];
        let (mut pos, mut k) = (0, 0);
        while let Some([h0, h1]) = words.get(pos..).and_then(|w| w.first_chunk()) {
            let code = h0 >> 16;
            while k < N && (codes[k].0 as u32) < code {
                k += 1;
            }
            if k == N {
                break;
            }
            if codes[k].0 as u32 == code {
                let r = RawIter { words, pos }.next().and_then(|r| r.decode());
                out[k] = r.map(|e| e.value);
            }
            pos += 2 + ((h1 & 0xff_ffff) as usize).div_ceil(4);
        }
        out
    }
    #[inline]
    pub fn entry(&self, code: AttrCode) -> Option<ExtAttr<'_>> {
        self.find(code).and_then(|r| r.decode())
    }
    /// 按编号升序;已删除的不出现。
    pub fn iter(&self) -> impl Iterator<Item = ExtAttr<'_>> + '_ {
        self.raw().filter_map(|r| r.decode())
    }
    /// 按编号升序走一遍,只分出选路要的几种。每份属性都要做一次的地方用,比逐项解开省几倍。
    pub fn bare(&self) -> impl Iterator<Item = (AttrCode, Bare<'_>)> + '_ {
        let live = self.raw().filter(|r| r.kind != K_UNSET);
        live.map(|r| {
            let v = match (r.kind, r.words) {
                (K_U32 | K_BITFIELD | K_ROUTER_ID, [v]) => Bare::Int(*v),
                (K_AS_PATH, _) => Bare::Path(r.data),
                (K_CLIST, l) => Bare::List(l),
                _ => Bare::Other,
            };
            (AttrCode(r.code), v)
        })
    }
    /// 按编号升序走到 `last` 为止,每项给编号、数据的首字、字数。只看项头,数据一概不解:
    /// 选路打平之后每比一次都要走,走一项只有十来条指令。首字只对整数类的有意义,别的类型为 `None`。
    #[inline(always)]
    pub fn heads(&self, last: AttrCode, mut f: impl FnMut(AttrCode, Option<u32>, usize)) {
        let words = self.words();
        let mut pos = 0;
        while let Some([h0, h1]) = words.get(pos..).and_then(|w| w.first_chunk()) {
            let code = (h0 >> 16) as u16;
            if code > last.0 {
                return;
            }
            let n = ((h1 & 0xff_ffff) as usize).div_ceil(4);
            let kind = (h1 >> 24) as u8;
            let int = matches!(kind, K_U32 | K_BITFIELD | K_ROUTER_ID);
            let v = if int {
                words.get(pos + 2).copied()
            } else {
                None
            };
            if kind != K_UNSET {
                f(AttrCode(code), v, n);
            }
            pos += 2 + n;
        }
    }
    /// 是不是同一块内存(快速判等用)。
    pub fn ptr_eq(&self, o: &Self) -> bool {
        match (&self.0, &o.0) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        }
    }
    /// 占用的堆内存字节数,记账用。
    pub fn heap_bytes(&self) -> usize {
        self.0.as_ref().map_or(0, |a| a.len() * 4 + 16)
    }

    fn replace(&mut self, code: AttrCode, write: impl FnOnce(&mut Vec<u32>, Option<AttrFlags>)) {
        let w = self.words();
        let (mut from, mut to, mut prev) = (w.len(), w.len(), None);
        for r in self.raw() {
            if r.code >= code.0 {
                from = r.start;
                to = r.start;
                if r.code == code.0 {
                    to = r.end;
                    prev = Some(r.flags);
                }
                break;
            }
        }
        let new = Self::build(w.len() + 16, |out| {
            out.extend_from_slice(&w[..from]);
            write(out, prev);
            out.extend_from_slice(&w[to..]);
        });
        *self = new;
    }

    /// **过滤器**给属性赋值。`flags` 是该属性的线路标志,`ORIGINATED` / `FRESH` 不用管。
    ///
    /// 标志语义以 BIRD `nest/rt-attr.c` 的 `ea_do_prune()` 和 `filter/f-inst.c` 的
    /// `FI_EA_SET` 为准:
    /// - 原来就有这个属性(包括先 `unset` 再赋值)→ 沿用原来的 `ORIGINATED`;原来没有 → 置位。
    ///   否则改一下收到的团体,发出去就会多一个 PARTIAL 位。
    /// - 总是置 `FRESH`,赋相同的值也算。
    ///
    /// 标签的两个编号不收,写了也不留([`RouteAttrs`](crate::RouteAttrs) 上另有位置);下面几个同样。
    pub fn set(&mut self, code: AttrCode, flags: AttrFlags, v: AttrRef<'_>) {
        if code.is_mpls() {
            return;
        }
        self.replace(code, |out, prev| {
            push_item(out, code, set_flags(flags, prev), v)
        })
    }

    /// 一次应用一组改动,只分配一次:`Some` 同 [`set`](Self::set),`None` 同
    /// [`unset`](Self::unset)(标志不看)。编号要互不相同,次序随意;结果与逐个调用按位相同。
    pub fn edit(&self, edits: &[(AttrCode, AttrFlags, Option<AttrRef<'_>>)]) -> Self {
        let mut ord: SmallVec<[&(AttrCode, AttrFlags, Option<AttrRef<'_>>); 12]> =
            edits.iter().filter(|e| !e.0.is_mpls()).collect();
        ord.sort_unstable_by_key(|e| e.0);
        debug_assert!(ord.is_sorted_by(|a, b| a.0 < b.0), "编号重复");
        let w = self.words();
        let mut raw = self.raw().peekable();
        Self::build(w.len() + 16 * edits.len(), |out| {
            // 原块里抄到哪了;没改的整段抄
            let (mut done, mut at) = (0, 0);
            for (code, flags, v) in ord {
                while let Some(r) = raw.next_if(|r| r.code < code.0) {
                    at = r.end;
                }
                let prev = raw.next_if(|r| r.code == code.0);
                let end = prev.map_or(at, |r| r.end);
                match (v, prev) {
                    (None, None) => continue,
                    (None, Some(r)) if r.kind == K_UNSET => {
                        at = end;
                        continue;
                    }
                    _ => out.extend_from_slice(&w[done..at]),
                }
                let old = prev.map(|r| r.flags);
                match v {
                    Some(v) => push_item(out, *code, set_flags(*flags, old), *v),
                    None => push_header(out, *code, old.unwrap_or_default(), K_UNSET, 0),
                }
                (done, at) = (end, end);
            }
            out.extend_from_slice(&w[done..]);
        })
    }

    /// **协议**放属性:解码收到的报文、协议内部改写。标志照 `flags` 写;
    /// 已经有的属性沿用原来的 `ORIGINATED`(同样出自 `ea_do_prune()`)。
    pub fn put(&mut self, code: AttrCode, flags: AttrFlags, v: AttrRef<'_>) {
        if code.is_mpls() {
            return;
        }
        self.replace(code, |out, prev| {
            let f = match prev {
                Some(p) if p.contains(AttrFlags::ORIGINATED) => flags.with(AttrFlags::ORIGINATED),
                Some(_) => flags.without(AttrFlags::ORIGINATED),
                None => flags,
            };
            push_item(out, code, f, v);
        })
    }

    /// 删除。原来有的留一个看不见的记号,后面再 `set` 时才知道"原来有";
    /// 记号在 [`normalize`](Self::normalize) 时去掉。
    pub fn unset(&mut self, code: AttrCode) {
        match self.find(code) {
            None => {}
            Some(r) if r.kind == K_UNSET => {}
            Some(_) => self.replace(code, |out, prev| {
                push_header(out, code, prev.unwrap_or_default(), K_UNSET, 0)
            }),
        }
    }

    /// 进表前的整理:去掉删除记号,清 `FRESH`。由路由表在去重前调用,协议和过滤器不用调。
    /// 所以入方向过滤器设的属性,到出方向时不算 `FRESH`。
    pub fn normalize(&mut self) {
        if !self
            .raw()
            .any(|r| r.kind == K_UNSET || r.flags.contains(AttrFlags::FRESH))
        {
            return;
        }
        let new = Self::build(self.words().len(), |out| {
            for r in self.raw().filter(|r| r.kind != K_UNSET) {
                out.push((r.code as u32) << 16 | r.flags.without(AttrFlags::FRESH).0 as u32);
                out.extend_from_slice(&self.words()[r.start + 1..r.end]);
            }
        });
        *self = new;
    }
}

impl fmt::Debug for ExtAttrs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// 一次放很多属性时用:只分配一次。解码 BGP 报文用它,不要逐个 `put`。
#[derive(Default, Debug)]
pub struct ExtBuilder {
    buf: Vec<u32>,
    /// (编号, 起点, 终点)
    idx: Vec<(u16, u32, u32)>,
}

impl ExtBuilder {
    pub fn new() -> Self {
        Self::default()
    }
    /// 顺序随意;同一编号放多次时以最后一次为准。
    pub fn push(&mut self, code: AttrCode, flags: AttrFlags, v: AttrRef<'_>) {
        if code.is_mpls() {
            return;
        }
        let start = self.buf.len() as u32;
        push_item(&mut self.buf, code, flags, v);
        self.idx.push((code.0, start, self.buf.len() as u32));
    }
    /// 取出结果并清空,缓冲区留着下次用。
    pub fn finish(&mut self) -> ExtAttrs {
        // 本来就按编号放的整块抄走
        if self.idx.is_sorted_by(|a, b| a.0 < b.0) {
            let r = ExtAttrs::from_words(&self.buf);
            self.buf.clear();
            self.idx.clear();
            return r;
        }
        // 起点倒序:同编号里最后放的排在最前,去重时留下它
        self.idx
            .sort_unstable_by_key(|&(c, s, _)| (c, std::cmp::Reverse(s)));
        self.idx.dedup_by_key(|e| e.0);
        let n = self.idx.iter().map(|&(_, s, e)| (e - s) as usize).sum();
        let r = ExtAttrs::build(n, |out| {
            for &(_, s, e) in &self.idx {
                out.extend_from_slice(&self.buf[s as usize..e as usize]);
            }
        });
        self.buf.clear();
        self.idx.clear();
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const C: AttrCode = AttrCode::BGP_COMMUNITY;
    const OT: AttrFlags = AttrFlags(0xc0);

    fn received() -> ExtAttrs {
        let mut b = ExtBuilder::new();
        b.push(C, OT, AttrRef::Clist(&[1, 2]));
        b.push(
            AttrCode::BGP_AS_PATH,
            AttrFlags::TRANSITIVE,
            AttrRef::AsPath(&[2, 1, 0, 0, 0xfb, 0xf0]),
        );
        b.finish()
    }

    /// 标签的编号从哪个口子都放不进来,同一次里别的照放。
    #[test]
    fn label_codes_never_get_in() {
        for c in [AttrCode::MPLS_LABEL, AttrCode::BGP_MPLS_LABEL_STACK] {
            let v = AttrRef::U32(7);
            let mut e = ExtAttrs::default();
            e.set(c, OT, v);
            e.put(c, OT, v);
            e.unset(c);
            assert_eq!(e, ExtAttrs::default());
            let e = e.edit(&[(c, OT, Some(v)), (C, OT, Some(v)), (c, OT, None)]);
            assert_eq!(e.iter().map(|x| x.code).collect::<Vec<_>>(), [C]);
            let mut b = ExtBuilder::new();
            b.push(c, OT, v);
            b.push(C, OT, v);
            assert_eq!(b.finish().iter().map(|x| x.code).collect::<Vec<_>>(), [C]);
        }
        // 线路上能收到的 256 种都撞不到
        for t in 0..=255u16 {
            assert!(!AttrCode(4 << 8 | t).is_mpls());
        }
    }

    /// 几种取法结果一致:逐个取、一次取好几项、只取整数、整个走一遍。
    #[test]
    fn lookups_agree() {
        let codes = [0u16, 2, 3, 4, 5, 8, 16, 32, 0x100, 0x203].map(AttrCode);
        for mask in 0u32..1 << codes.len() {
            let mut e = ExtAttrs::default();
            for (i, c) in codes.iter().enumerate().filter(|x| mask >> x.0 & 1 == 1) {
                let long = [7u8; 13];
                let v = match i % 4 {
                    0 => AttrRef::U32(i as u32),
                    1 => AttrRef::Opaque(&long[..i]),
                    2 => AttrRef::RouterId(RouterId(i as u32)),
                    _ => AttrRef::Bitfield(9),
                };
                e.put(*c, AttrFlags::NONE, v);
            }
            if mask % 3 == 0 {
                e.unset(codes[(mask % 10) as usize]);
            }
            let slow = |c: AttrCode| e.iter().find(|x| x.code == c).map(|x| x.value);
            let many = e.get_many(codes);
            for (i, c) in codes.iter().enumerate() {
                assert_eq!(many[i], slow(*c));
                assert_eq!(e.get(*c), slow(*c));
                assert_eq!(e.get_u32(*c), slow(*c).and_then(|v| v.as_u32()));
            }
            for last in [codes[4], codes[9]] {
                let mut heads = Vec::new();
                e.heads(last, |c, v, n| heads.push((c, v, n)));
                let want: Vec<_> = e.iter().take_while(|x| x.code <= last).collect();
                assert_eq!(heads.len(), want.len());
                for ((c, v, n), w) in heads.iter().zip(want) {
                    assert_eq!((*c, *v), (w.code, w.value.as_u32()));
                    let len = match w.value {
                        AttrRef::Opaque(b) => b.len().div_ceil(4),
                        _ => 1,
                    };
                    assert_eq!(*n, len);
                }
            }
            let some = e.get_many([codes[2], codes[7]]);
            assert_eq!(some, [slow(codes[2]), slow(codes[7])]);
        }
    }

    #[test]
    fn values_round_trip() {
        let ll: Ipv6Addr = "fe80::1".parse().unwrap();
        let vals = [
            AttrValue::U32(7),
            AttrValue::Bitfield(5),
            AttrValue::Ip("192.0.2.1".parse().unwrap()),
            AttrValue::Ip("2001:db8::1".parse().unwrap()),
            AttrValue::RouterId(RouterId(9)),
            AttrValue::AsPath(vec![1, 2, 3, 4, 5].into()),
            AttrValue::AsPath(vec![].into()),
            AttrValue::Clist(vec![1, 2, 3].into()),
            AttrValue::Eclist(vec![0x0002_0001_0000_0007, 9].into()),
            AttrValue::Lclist(vec![[1, 2, 3], [4, 5, 6]].into()),
            AttrValue::NextHop("192.0.2.1".parse().unwrap(), None),
            AttrValue::NextHop("2001:db8::1".parse().unwrap(), Some(ll)),
            AttrValue::Str("abc".into()),
            AttrValue::Opaque(vec![0; 9].into()),
        ];
        let mut one_by_one = ExtAttrs::default();
        let mut b = ExtBuilder::new();
        for (i, v) in vals.iter().enumerate().rev() {
            let code = AttrCode(0x300 + i as u16);
            one_by_one.put(code, OT, v.as_ref());
            b.push(code, OT, AttrRef::U32(0));
            b.push(code, OT, v.as_ref());
        }
        assert_eq!(b.finish(), one_by_one);
        // 按编号顺着放走的是另一条路,结果一样;空的也一样
        for (i, v) in vals.iter().enumerate() {
            b.push(AttrCode(0x300 + i as u16), OT, v.as_ref());
        }
        assert_eq!(b.finish(), one_by_one);
        assert_eq!(b.finish(), ExtAttrs::default());
        for (i, v) in vals.iter().enumerate() {
            let e = one_by_one.entry(AttrCode(0x300 + i as u16)).unwrap();
            assert_eq!(&e.value.to_value(), v);
            assert_eq!(e.flags, OT);
        }
        assert!(one_by_one
            .iter()
            .map(|e| e.code.0 as usize - 0x300)
            .eq(0..vals.len()));
    }

    #[test]
    fn set_keeps_originated_of_existing() {
        let v = AttrValue::Clist(vec![3].into());
        // 收到的属性被改:不算本机加的
        let mut e = received();
        e.set(C, OT, v.as_ref());
        assert_eq!(e.entry(C).unwrap().flags, OT | AttrFlags::FRESH);
        // 先删再设,也不算
        let mut e = received();
        e.unset(C);
        assert!(e.get(C).is_none());
        e.set(C, OT, v.as_ref());
        assert_eq!(e.entry(C).unwrap().flags, OT | AttrFlags::FRESH);
        // 原来没有:算
        let mut e = received();
        e.set(AttrCode::BGP_MED, AttrFlags::OPTIONAL, AttrRef::U32(1));
        let want = AttrFlags::OPTIONAL | AttrFlags::FRESH | AttrFlags::ORIGINATED;
        assert_eq!(e.entry(AttrCode::BGP_MED).unwrap().flags, want);
        // 设了、删了、再设,仍算
        e.unset(AttrCode::BGP_MED);
        e.set(AttrCode::BGP_MED, AttrFlags::OPTIONAL, AttrRef::U32(1));
        assert_eq!(e.entry(AttrCode::BGP_MED).unwrap().flags, want);
        // 进表后只清 FRESH
        e.normalize();
        assert_eq!(
            e.entry(AttrCode::BGP_MED).unwrap().flags,
            AttrFlags::OPTIONAL | AttrFlags::ORIGINATED
        );
        // 进表时删除记号消失,之后再设就算本机加的
        let mut e = received();
        e.unset(C);
        e.normalize();
        e.set(C, OT, v.as_ref());
        assert!(e.entry(C).unwrap().flags.contains(AttrFlags::ORIGINATED));
    }

    /// 随机的底子(含删除记号)和随机的一组改动,与逐个 `set` / `unset` 按位相同。
    #[test]
    fn edit_equals_one_by_one() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut rnd = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 11) % n
        };
        let words: Vec<u32> = (0..40).collect();
        let (mut changed, mut markers) = (0, 0);
        for _ in 0..50_000 {
            let value = |k: u64, n: usize| match k {
                0 => AttrRef::U32(n as u32),
                1 => AttrRef::Clist(&words[..n]),
                2 => AttrRef::AsPath(&bytemuck::cast_slice(&words)[..n * 3]),
                _ => AttrRef::Lclist(words[..n * 3].as_chunks::<3>().0),
            };
            let mut base = ExtAttrs::default();
            for _ in 0..rnd(10) {
                let c = AttrCode(rnd(8) as u16 + 2);
                let f = AttrFlags((rnd(4) << 8 | rnd(4) << 6) as u16);
                let v = value(rnd(4), rnd(9) as usize);
                match rnd(4) {
                    0 => base.unset(c),
                    1 => base.set(c, f, v),
                    _ => base.put(c, f, v),
                }
            }
            markers += base.raw().any(|r| r.kind == K_UNSET) as u32;
            let mut edits: Vec<(AttrCode, AttrFlags, Option<AttrRef<'_>>)> = vec![];
            for _ in 0..rnd(7) {
                let c = AttrCode(rnd(8) as u16 + 2);
                if edits.iter().all(|e| e.0 != c) {
                    let v = value(rnd(4), rnd(9) as usize);
                    let f = AttrFlags((rnd(4) << 8 | rnd(4) << 6) as u16);
                    edits.push((c, f, (rnd(3) > 0).then_some(v)));
                }
            }
            let mut want = base.clone();
            for (c, f, v) in &edits {
                match v {
                    Some(v) => want.set(*c, *f, *v),
                    None => want.unset(*c),
                }
            }
            changed += (want != base) as u32;
            assert_eq!(
                base.edit(&edits).words(),
                want.words(),
                "{base:?} {edits:?}"
            );
        }
        assert!(changed > 5_000 && markers > 5_000, "{changed} {markers}");
    }

    #[test]
    fn normalize_makes_equal() {
        let mut a = received();
        a.set(C, OT, AttrRef::Clist(&[1, 2]));
        assert_ne!(a, received());
        a.normalize();
        assert_eq!(a, received());
        a.unset(C);
        a.unset(AttrCode::BGP_AS_PATH);
        assert!(a.is_empty());
        a.normalize();
        assert_eq!(a, ExtAttrs::default());
        assert_eq!(a.heap_bytes(), 0);
    }
}
