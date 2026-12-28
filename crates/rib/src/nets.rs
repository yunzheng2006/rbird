//! 一张表在一个分片里的前缀集合:开放寻址哈希(存 4 字节编号)+ 分块数组(存前缀和路由链头)。

use crate::hash::Seeds;
use crate::index::Index;
use crate::slab::{Slab, Slot, NONE};
use rbird_core::flow::{self, FlowId};
use rbird_core::*;
use std::net::{Ipv4Addr, Ipv6Addr};

/// 紧凑的前缀。`Net` 要 40 字节,常用的几种各有自己的存法。
pub(crate) trait Key: Copy + Eq + Default {
    fn of(n: &Net) -> Option<Self>;
    fn net(&self) -> Net;
    fn hash(&self, s: &Seeds) -> u64;
    /// 前缀以外借放的计数,在键的空位里;不参与比较和哈希。
    fn tag(&self) -> u32;
    fn set_tag(&mut self, v: u32);
    /// 键进了表、离开了表。
    #[inline(always)]
    fn hold(&self, _on: bool) {}
    /// [`hold`](Self::hold) 有没有事做。
    const HOLDS: bool = false;
}

/// 一个字节的长度,和借放在另外三个字节里的计数。
#[derive(Clone, Copy, Default)]
struct Len(u32);
impl Len {
    fn new(l: u8) -> Self {
        Self(l as u32)
    }
    #[inline(always)]
    fn get(self) -> u8 {
        self.0 as u8
    }
}
/// ROA 的前缀长度和最大长度各一个字节,借放的计数只剩两个字节:订阅没有六万多个,够用。
#[derive(Clone, Copy, Default)]
struct Span(u32);
impl Span {
    fn new(l: u8, max: u8) -> Self {
        Self((max as u32) << 8 | l as u32)
    }
    fn len(self) -> u8 {
        self.0 as u8
    }
    fn max(self) -> u8 {
        (self.0 >> 8) as u8
    }
}
impl PartialEq for Span {
    fn eq(&self, o: &Self) -> bool {
        self.0 as u16 == o.0 as u16
    }
}
impl Eq for Span {}
macro_rules! tagged_span {
    () => {
        fn tag(&self) -> u32 {
            match self.l.0 >> 16 {
                0xffff => DEAD,
                n => n,
            }
        }
        fn set_tag(&mut self, v: u32) {
            debug_assert!(v == DEAD || v < 0xffff);
            self.l.0 = v << 16 | self.l.0 & 0xffff
        }
    };
}
impl PartialEq for Len {
    #[inline(always)]
    fn eq(&self, o: &Self) -> bool {
        self.get() == o.get()
    }
}
impl Eq for Len {}
macro_rules! tagged {
    ($t:tt) => {
        #[inline(always)]
        fn tag(&self) -> u32 {
            self.$t.0 >> 8
        }
        #[inline(always)]
        fn set_tag(&mut self, v: u32) {
            self.$t.0 = v << 8 | self.$t.0 & 0xff
        }
    };
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct K4 {
    a: u32,
    l: Len,
}
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct K6 {
    a: [u32; 4],
    l: Len,
}
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct KRoa4 {
    a: u32,
    asn: u32,
    l: Span,
}
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct KRoa6 {
    a: [u32; 4],
    asn: u32,
    l: Span,
}
/// RD 拆成两个字,免得为 8 字节对齐多占。
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct KVpn4 {
    rd: [u32; 2],
    p: K4,
}
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct KVpn6 {
    rd: [u32; 2],
    p: K6,
}
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct KMpls {
    label: u32,
    l: Len,
}
/// flowspec 的编号已经代表内容,前缀只是带着;编号同 RD 一样拆成两个字,0 是没有。占着共用表里那条:插进来时占,删掉时放,见 [`Key::hold`]。
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct KFlow4 {
    p: K4,
    id: [u32; 2],
}
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct KFlow6 {
    p: K6,
    id: [u32; 2],
}
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct KAspa {
    asn: u32,
    l: Len,
}
fn split6(p: &Prefix6) -> [u32; 4] {
    let v = p.bits();
    [
        (v >> 96) as u32,
        (v >> 64) as u32,
        (v >> 32) as u32,
        v as u32,
    ]
}
fn join6(a: &[u32; 4]) -> u128 {
    a.iter().fold(0, |v, w| v << 32 | *w as u128)
}
// 存进来的都是合法前缀,`masked` 不会失败;给个默认值免得有 panic 路径。
fn p4(a: u32, l: u8) -> Prefix4 {
    Prefix4::masked(Ipv4Addr::from(a), l).unwrap_or(Prefix4::DEFAULT)
}
fn p6(a: &[u32; 4], l: u8) -> Prefix6 {
    Prefix6::masked(Ipv6Addr::from(join6(a)), l).unwrap_or(Prefix6::DEFAULT)
}
fn h6(s: &Seeds, a: &[u32; 4], x: u64) -> u64 {
    s.h3(
        (a[0] as u64) << 32 | a[1] as u64,
        (a[2] as u64) << 32 | a[3] as u64,
        x,
    )
}

impl Key for K4 {
    tagged!(l);
    fn of(n: &Net) -> Option<Self> {
        match n {
            Net::Ip4(p) => Some(Self {
                a: p.bits(),
                l: Len::new(p.plen()),
            }),
            _ => None,
        }
    }
    fn net(&self) -> Net {
        Net::Ip4(p4(self.a, self.l.get()))
    }
    #[inline]
    fn hash(&self, s: &Seeds) -> u64 {
        s.h1((self.a as u64) << 8 | self.l.get() as u64)
    }
}
impl Key for K6 {
    tagged!(l);
    fn of(n: &Net) -> Option<Self> {
        match n {
            Net::Ip6(p) => Some(Self {
                a: split6(p),
                l: Len::new(p.plen()),
            }),
            _ => None,
        }
    }
    fn net(&self) -> Net {
        Net::Ip6(p6(&self.a, self.l.get()))
    }
    #[inline]
    fn hash(&self, s: &Seeds) -> u64 {
        h6(s, &self.a, self.l.get() as u64)
    }
}
impl Key for KRoa4 {
    tagged_span!();
    fn of(n: &Net) -> Option<Self> {
        match n {
            Net::Roa4 {
                prefix,
                max_len,
                asn,
            } => Some(Self {
                a: prefix.bits(),
                asn: *asn,
                l: Span::new(prefix.plen(), *max_len),
            }),
            _ => None,
        }
    }
    fn net(&self) -> Net {
        Net::Roa4 {
            prefix: p4(self.a, self.l.len()),
            max_len: self.l.max(),
            asn: self.asn,
        }
    }
    fn hash(&self, s: &Seeds) -> u64 {
        s.h2(
            (self.a as u64) << 16 | (self.l.len() as u64) << 8 | self.l.max() as u64,
            self.asn as u64,
        )
    }
}
impl Key for KRoa6 {
    tagged_span!();
    fn of(n: &Net) -> Option<Self> {
        match n {
            Net::Roa6 {
                prefix,
                max_len,
                asn,
            } => Some(Self {
                a: split6(prefix),
                asn: *asn,
                l: Span::new(prefix.plen(), *max_len),
            }),
            _ => None,
        }
    }
    fn net(&self) -> Net {
        Net::Roa6 {
            prefix: p6(&self.a, self.l.len()),
            max_len: self.l.max(),
            asn: self.asn,
        }
    }
    fn hash(&self, s: &Seeds) -> u64 {
        h6(
            s,
            &self.a,
            (self.asn as u64) << 16 | (self.l.len() as u64) << 8 | self.l.max() as u64,
        )
    }
}
fn split(n: u64) -> [u32; 2] {
    [(n >> 32) as u32, n as u32]
}
fn join(n: &[u32; 2]) -> u64 {
    (n[0] as u64) << 32 | n[1] as u64
}
macro_rules! vpn {
    ($k:ident, $p:ident, $vpn:ident, $ip:ident) => {
        impl Key for $k {
            fn tag(&self) -> u32 {
                self.p.tag()
            }
            fn set_tag(&mut self, v: u32) {
                self.p.set_tag(v)
            }
            fn of(n: &Net) -> Option<Self> {
                match n {
                    Net::$vpn(rd, p) => Some(Self {
                        rd: split(rd.0),
                        p: $p::of(&Net::$ip(*p))?,
                    }),
                    _ => None,
                }
            }
            fn net(&self) -> Net {
                match self.p.net() {
                    Net::$ip(p) => Net::$vpn(Rd(join(&self.rd)), p),
                    n => n,
                }
            }
            fn hash(&self, s: &Seeds) -> u64 {
                s.h2(join(&self.rd), self.p.hash(s))
            }
        }
    };
}
vpn!(KVpn4, K4, Vpn4, Ip4);
vpn!(KVpn6, K6, Vpn6, Ip6);
impl Key for KMpls {
    tagged!(l);
    fn of(n: &Net) -> Option<Self> {
        match n {
            Net::Mpls(label) => Some(Self {
                label: *label,
                l: Len(0),
            }),
            _ => None,
        }
    }
    fn net(&self) -> Net {
        Net::Mpls(self.label)
    }
    fn hash(&self, s: &Seeds) -> u64 {
        s.h1(self.label as u64)
    }
}
macro_rules! flow {
    ($k:ident, $p:ident, $flow:ident, $ip:ident) => {
        impl Key for $k {
            fn tag(&self) -> u32 {
                self.p.tag()
            }
            fn set_tag(&mut self, v: u32) {
                self.p.set_tag(v)
            }
            fn of(n: &Net) -> Option<Self> {
                match n {
                    Net::$flow(p, id) => Some(Self {
                        p: $p::of(&Net::$ip(*p))?,
                        id: split(id.raw()),
                    }),
                    _ => None,
                }
            }
            fn net(&self) -> Net {
                match (self.p.net(), FlowId::from_raw(join(&self.id))) {
                    (Net::$ip(p), Some(id)) => Net::$flow(p, id),
                    (n, _) => n,
                }
            }
            fn hash(&self, s: &Seeds) -> u64 {
                s.h1(join(&self.id))
            }
            const HOLDS: bool = true;
            fn hold(&self, on: bool) {
                match (FlowId::from_raw(join(&self.id)), on) {
                    (Some(id), true) => drop(flow::flows().pin(id)),
                    (Some(id), false) => flow::flows().unpin(id),
                    _ => {}
                }
            }
        }
    };
}
flow!(KFlow4, K4, Flow4, Ip4);
flow!(KFlow6, K6, Flow6, Ip6);
impl Key for KAspa {
    tagged!(l);
    fn of(n: &Net) -> Option<Self> {
        match n {
            Net::Aspa(asn) => Some(Self {
                asn: *asn,
                l: Len(0),
            }),
            _ => None,
        }
    }
    fn net(&self) -> Net {
        Net::Aspa(self.asn)
    }
    fn hash(&self, s: &Seeds) -> u64 {
        s.h1(self.asn as u64)
    }
}
pub(crate) fn hash_net(s: &Seeds, n: &Net) -> u64 {
    fn go<K: Key>(s: &Seeds, n: &Net) -> u64 {
        K::of(n).unwrap_or_default().hash(s)
    }
    match n {
        Net::Ip4(_) => go::<K4>(s, n),
        Net::Ip6(_) => go::<K6>(s, n),
        Net::Roa4 { .. } => go::<KRoa4>(s, n),
        Net::Roa6 { .. } => go::<KRoa6>(s, n),
        Net::Vpn4(..) => go::<KVpn4>(s, n),
        Net::Vpn6(..) => go::<KVpn6>(s, n),
        Net::Flow4(..) => go::<KFlow4>(s, n),
        Net::Flow6(..) => go::<KFlow6>(s, n),
        Net::Mpls(_) => go::<KMpls>(s, n),
        Net::Aspa(_) => go::<KAspa>(s, n),
    }
}

/// 三个字节放得下的最大值。
const DEAD: u32 = 0xff_ffff;

#[derive(Clone, Copy)]
struct Ent<K> {
    /// 键里借放着:有几个导出通道的待发集合里有它。不为 0 时编号不能回收,空闲时为 `DEAD`。
    /// 订阅远没有一千六百万个,放得下。
    key: K,
    /// 最优路由;空前缀为 `NONE`。空闲时是空闲链。
    head: u32,
}
impl<K: Key> Default for Ent<K> {
    fn default() -> Self {
        let mut key = K::default();
        key.set_tag(DEAD);
        Self { key, head: NONE }
    }
}
impl<K: Key> Slot for Ent<K> {
    fn link(&self) -> u32 {
        self.head
    }
    fn set_link(&mut self, v: u32) {
        self.head = v
    }
    fn dead(&self) -> bool {
        self.key.tag() == DEAD
    }
}

pub(crate) struct Nets<K: Key> {
    idx: Index,
    ents: Slab<Ent<K>>,
    seeds: Seeds,
}

impl<K: Key> Nets<K> {
    fn new(seeds: Seeds) -> Self {
        Self {
            idx: Index::default(),
            ents: Slab::default(),
            seeds,
        }
    }
    /// `h` 是 [`hash_net`] 的值,提交的线程选分片时已经算过。
    fn find(&self, n: &Net, h: u64) -> Option<u32> {
        let k = K::of(n)?;
        self.idx.find(h, |&i| self.ents.get(i).key == k)
    }
    fn is(&self, i: u32, n: &Net) -> bool {
        self.ents.present(i) && !self.ents.get(i).dead() && K::of(n) == Some(self.ents.get(i).key)
    }
    fn get_or_insert(&mut self, n: &Net, h: u64) -> Option<u32> {
        let k = K::of(n)?;
        if let Some(i) = self.idx.find(h, |&i| self.ents.get(i).key == k) {
            return Some(i);
        }
        k.hold(true);
        let i = self.ents.insert(Ent { key: k, head: NONE });
        let (ents, seeds) = (&self.ents, &self.seeds);
        self.idx.insert(h, i, |j| ents.get(j).key.hash(seeds));
        Some(i)
    }
    fn remove(&mut self, i: u32) {
        let h = self.ents.get(i).key.hash(&self.seeds);
        let (ents, seeds) = (&self.ents, &self.seeds);
        self.idx.remove(h, i, |j| ents.get(j).key.hash(seeds));
        self.ents.get(i).key.hold(false);
        self.ents.remove(i);
    }
}
/// 整张表删掉时。
impl<K: Key> Drop for Nets<K> {
    fn drop(&mut self) {
        if K::HOLDS {
            self.idx.each(|i| self.ents.get(i).key.hold(false));
        }
    }
}

pub(crate) enum NetTab {
    V4(Nets<K4>),
    V6(Nets<K6>),
    Roa4(Nets<KRoa4>),
    Roa6(Nets<KRoa6>),
    Vpn4(Nets<KVpn4>),
    Vpn6(Nets<KVpn6>),
    Flow4(Nets<KFlow4>),
    Flow6(Nets<KFlow6>),
    Mpls(Nets<KMpls>),
    Aspa(Nets<KAspa>),
}

macro_rules! each {
    ($s:expr, $n:ident => $e:expr) => {
        match $s {
            NetTab::V4($n) => $e,
            NetTab::V6($n) => $e,
            NetTab::Roa4($n) => $e,
            NetTab::Roa6($n) => $e,
            NetTab::Vpn4($n) => $e,
            NetTab::Vpn6($n) => $e,
            NetTab::Flow4($n) => $e,
            NetTab::Flow6($n) => $e,
            NetTab::Mpls($n) => $e,
            NetTab::Aspa($n) => $e,
        }
    };
}

impl NetTab {
    pub fn is_flow(&self) -> bool {
        matches!(self, Self::Flow4(_) | Self::Flow6(_))
    }
    pub fn new(t: NetType, s: Seeds) -> Self {
        match t {
            NetType::Ip4 => Self::V4(Nets::new(s)),
            NetType::Ip6 => Self::V6(Nets::new(s)),
            NetType::Roa4 => Self::Roa4(Nets::new(s)),
            NetType::Roa6 => Self::Roa6(Nets::new(s)),
            NetType::Vpn4 => Self::Vpn4(Nets::new(s)),
            NetType::Vpn6 => Self::Vpn6(Nets::new(s)),
            NetType::Flow4 => Self::Flow4(Nets::new(s)),
            NetType::Flow6 => Self::Flow6(Nets::new(s)),
            NetType::Mpls => Self::Mpls(Nets::new(s)),
            NetType::Aspa => Self::Aspa(Nets::new(s)),
        }
    }
    #[inline]
    pub fn find(&self, n: &Net) -> Option<u32> {
        each!(self, t => t.find(n, hash_net(&t.seeds, n)))
    }
    /// 知道哈希时用它。
    pub fn find_hashed(&self, n: &Net, h: u64) -> Option<u32> {
        each!(self, t => t.find(n, h))
    }
    /// 编号 `i` 现在正是前缀 `n`。编号可以是过时的。
    pub fn is(&self, i: u32, n: &Net) -> bool {
        each!(self, t => t.is(i, n))
    }
    /// 类型不符时返回 `None`。
    #[inline]
    pub fn get_or_insert(&mut self, n: &Net) -> Option<u32> {
        each!(self, t => t.get_or_insert(n, hash_net(&t.seeds, n)))
    }
    pub fn get_or_insert_hashed(&mut self, n: &Net, h: u64) -> Option<u32> {
        each!(self, t => t.get_or_insert(n, h))
    }
    pub fn remove(&mut self, i: u32) {
        each!(self, t => t.remove(i))
    }
    pub fn net(&self, i: u32) -> Net {
        each!(self, t => t.ents.get(i).key.net())
    }
    #[inline(always)]
    pub fn head(&self, i: u32) -> u32 {
        each!(self, t => t.ents.get(i).head)
    }
    #[inline]
    pub fn set_head(&mut self, i: u32, h: u32) {
        each!(self, t => t.ents.get_mut(i).head = h)
    }
    #[inline]
    pub fn live(&self, i: u32) -> bool {
        each!(self, t => t.ents.present(i) && !t.ents.get(i).dead())
    }
    pub fn refs(&self, i: u32) -> u32 {
        each!(self, t => t.ents.get(i).key.tag())
    }
    #[inline]
    pub fn add_ref(&mut self, i: u32) {
        each!(self, t => {
            let k = &mut t.ents.get_mut(i).key;
            k.set_tag(k.tag() + 1)
        })
    }
    #[inline]
    pub fn drop_ref(&mut self, i: u32) {
        each!(self, t => {
            let k = &mut t.ents.get_mut(i).key;
            k.set_tag(k.tag() - 1)
        })
    }
    pub fn top(&self) -> u32 {
        each!(self, t => t.ents.top())
    }
    pub fn compact(&mut self) {
        each!(self, t => t.ents.compact())
    }
    pub fn len(&self) -> usize {
        each!(self, t => t.ents.len())
    }
    pub fn bytes(&self) -> usize {
        each!(self, t => t.ents.bytes() + t.idx.bytes())
    }
}

/// 覆盖一个地址的所有前缀,从长到短(最长匹配用)。
pub(crate) fn covering(ip: std::net::IpAddr) -> impl Iterator<Item = Net> {
    let max = if ip.is_ipv4() { 32u8 } else { 128 };
    (0..=max).rev().filter_map(move |l| match ip {
        std::net::IpAddr::V4(a) => Prefix4::masked(a, l).map(Net::Ip4),
        std::net::IpAddr::V6(a) => Prefix6::masked(a, l).map(Net::Ip6),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_sizes() {
        use std::mem::size_of;
        assert_eq!(size_of::<Ent<K4>>(), 12);
        assert_eq!(size_of::<Ent<K6>>(), 24);
        assert_eq!(size_of::<Ent<KRoa4>>(), 16);
        assert_eq!(size_of::<Ent<KRoa6>>(), 28);
        assert_eq!(size_of::<Ent<KVpn4>>(), 20);
        assert_eq!(size_of::<Ent<KVpn6>>(), 32);
        assert_eq!(size_of::<Ent<KMpls>>(), 12);
        assert_eq!(size_of::<Ent<KFlow4>>(), 20);
        assert_eq!(size_of::<Ent<KFlow6>>(), 32);
    }

    #[test]
    fn insert_find_remove() {
        let s = Seeds::random();
        let nets: Vec<Net> = (0..5000u32)
            .map(|i| Net::Ip4(Prefix4::masked((0x0a00_0000 | i << 8).into(), 24).unwrap()))
            .collect();
        let mut t = NetTab::new(NetType::Ip4, s.clone());
        let ids: Vec<u32> = nets.iter().map(|n| t.get_or_insert(n).unwrap()).collect();
        for (n, i) in nets.iter().zip(&ids) {
            assert_eq!(t.find(n), Some(*i));
            assert_eq!(t.net(*i), *n);
        }
        assert!(t.get_or_insert(&Net::Mpls(1)).is_none());
        for i in &ids[..4999] {
            t.remove(*i);
        }
        assert_eq!((t.len(), t.find(&nets[0])), (1, None));
        assert_eq!(t.find(&nets[4999]), Some(ids[4999]));
        assert!(!t.live(ids[0]) && t.live(ids[4999]));
        // 每个分片分到的前缀差不多
        let mut n = [0; 7];
        for x in &nets {
            n[Seeds::shard(s.net(x), 7)] += 1;
        }
        assert!(n.iter().all(|&c| (500..950).contains(&c)), "{n:?}");
    }

    #[test]
    fn covering_order() {
        let v: Vec<Net> = covering("192.0.2.1".parse().unwrap()).collect();
        assert_eq!((v.len(), v[0].to_string()), (33, "192.0.2.1/32".into()));
        assert_eq!(v[32].to_string(), "0.0.0.0/0");
    }
}
