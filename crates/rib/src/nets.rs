//! 一张表在一个分片里的前缀集合:开放寻址哈希(存 4 字节编号)+ 分块数组(存前缀和路由链头)。

use crate::hash::Seeds;
use crate::slab::{Slab, Slot, NONE};
use hashbrown::HashTable;
use rbird_core::*;
use std::net::{Ipv4Addr, Ipv6Addr};

/// 紧凑的前缀。`Net` 要 40 字节,常用的几种各有自己的存法。
pub(crate) trait Key: Copy + Eq + Default {
    fn of(n: &Net) -> Option<Self>;
    fn net(&self) -> Net;
    fn hash(&self, s: &Seeds) -> u64;
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct K4 {
    a: u32,
    l: u8,
}
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct K6 {
    a: [u32; 4],
    l: u8,
}
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct KRoa4 {
    a: u32,
    asn: u32,
    l: u8,
    max: u8,
}
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct KRoa6 {
    a: [u32; 4],
    asn: u32,
    l: u8,
    max: u8,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct KAny(Net);
impl Default for KAny {
    fn default() -> Self {
        Self(Net::Mpls(0))
    }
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
    fn of(n: &Net) -> Option<Self> {
        match n {
            Net::Ip4(p) => Some(Self {
                a: p.bits(),
                l: p.plen(),
            }),
            _ => None,
        }
    }
    fn net(&self) -> Net {
        Net::Ip4(p4(self.a, self.l))
    }
    #[inline]
    fn hash(&self, s: &Seeds) -> u64 {
        s.h1((self.a as u64) << 8 | self.l as u64)
    }
}
impl Key for K6 {
    fn of(n: &Net) -> Option<Self> {
        match n {
            Net::Ip6(p) => Some(Self {
                a: split6(p),
                l: p.plen(),
            }),
            _ => None,
        }
    }
    fn net(&self) -> Net {
        Net::Ip6(p6(&self.a, self.l))
    }
    #[inline]
    fn hash(&self, s: &Seeds) -> u64 {
        h6(s, &self.a, self.l as u64)
    }
}
impl Key for KRoa4 {
    fn of(n: &Net) -> Option<Self> {
        match n {
            Net::Roa4 {
                prefix,
                max_len,
                asn,
            } => Some(Self {
                a: prefix.bits(),
                asn: *asn,
                l: prefix.plen(),
                max: *max_len,
            }),
            _ => None,
        }
    }
    fn net(&self) -> Net {
        Net::Roa4 {
            prefix: p4(self.a, self.l),
            max_len: self.max,
            asn: self.asn,
        }
    }
    fn hash(&self, s: &Seeds) -> u64 {
        s.h2(
            (self.a as u64) << 16 | (self.l as u64) << 8 | self.max as u64,
            self.asn as u64,
        )
    }
}
impl Key for KRoa6 {
    fn of(n: &Net) -> Option<Self> {
        match n {
            Net::Roa6 {
                prefix,
                max_len,
                asn,
            } => Some(Self {
                a: split6(prefix),
                asn: *asn,
                l: prefix.plen(),
                max: *max_len,
            }),
            _ => None,
        }
    }
    fn net(&self) -> Net {
        Net::Roa6 {
            prefix: p6(&self.a, self.l),
            max_len: self.max,
            asn: self.asn,
        }
    }
    fn hash(&self, s: &Seeds) -> u64 {
        h6(
            s,
            &self.a,
            (self.asn as u64) << 16 | (self.l as u64) << 8 | self.max as u64,
        )
    }
}
impl Key for KAny {
    fn of(n: &Net) -> Option<Self> {
        Some(Self(*n))
    }
    fn net(&self) -> Net {
        self.0
    }
    fn hash(&self, s: &Seeds) -> u64 {
        match &self.0 {
            Net::Vpn4(rd, p) => s.h2(rd.0, (p.bits() as u64) << 8 | p.plen() as u64),
            Net::Vpn6(rd, p) => h6(s, &split6(p), rd.0.rotate_left(8) ^ p.plen() as u64),
            Net::Mpls(l) => s.h1(*l as u64),
            n => hash_net(s, n),
        }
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
        _ => go::<KAny>(s, n),
    }
}

const DEAD: u32 = u32::MAX;

#[derive(Clone, Copy)]
struct Ent<K> {
    key: K,
    /// 最优路由;空前缀为 `NONE`。空闲时是空闲链。
    head: u32,
    /// 有几个导出通道的待发集合里有它:不为 0 时编号不能回收。空闲时为 `DEAD`。
    refs: u32,
}
impl<K: Key> Default for Ent<K> {
    fn default() -> Self {
        Self {
            key: K::default(),
            head: NONE,
            refs: DEAD,
        }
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
        self.refs == DEAD
    }
}

pub(crate) struct Nets<K: Key> {
    idx: HashTable<u32>,
    ents: Slab<Ent<K>>,
    seeds: Seeds,
}

impl<K: Key> Nets<K> {
    fn new(seeds: Seeds) -> Self {
        Self {
            idx: HashTable::new(),
            ents: Slab::default(),
            seeds,
        }
    }
    /// `h` 是 [`hash_net`] 的值,提交的线程选分片时已经算过。
    fn find(&self, n: &Net, h: u64) -> Option<u32> {
        let k = K::of(n)?;
        self.idx.find(h, |&i| self.ents.get(i).key == k).copied()
    }
    fn is(&self, i: u32, n: &Net) -> bool {
        self.ents.present(i)
            && self.ents.get(i).refs != DEAD
            && K::of(n) == Some(self.ents.get(i).key)
    }
    fn get_or_insert(&mut self, n: &Net, h: u64) -> Option<u32> {
        let k = K::of(n)?;
        if let Some(&i) = self.idx.find(h, |&i| self.ents.get(i).key == k) {
            return Some(i);
        }
        let i = self.ents.insert(Ent {
            key: k,
            head: NONE,
            refs: 0,
        });
        let (ents, seeds) = (&self.ents, &self.seeds);
        self.idx
            .insert_unique(h, i, |&j| ents.get(j).key.hash(seeds));
        Some(i)
    }
    fn remove(&mut self, i: u32) {
        let h = self.ents.get(i).key.hash(&self.seeds);
        if let Ok(e) = self.idx.find_entry(h, |&j| j == i) {
            e.remove();
        }
        self.ents.remove(i);
        // 大量撤销之后把哈希表也缩回去
        if self.idx.capacity() > 1024 && self.idx.len() < self.idx.capacity() / 8 {
            let (ents, seeds) = (&self.ents, &self.seeds);
            self.idx
                .shrink_to(self.idx.len() * 2, |&j| ents.get(j).key.hash(seeds));
        }
    }
}

pub(crate) enum NetTab {
    V4(Nets<K4>),
    V6(Nets<K6>),
    Roa4(Nets<KRoa4>),
    Roa6(Nets<KRoa6>),
    Any(Nets<KAny>),
}

macro_rules! each {
    ($s:expr, $n:ident => $e:expr) => {
        match $s {
            NetTab::V4($n) => $e,
            NetTab::V6($n) => $e,
            NetTab::Roa4($n) => $e,
            NetTab::Roa6($n) => $e,
            NetTab::Any($n) => $e,
        }
    };
}

impl NetTab {
    pub fn new(t: NetType, s: Seeds) -> Self {
        match t {
            NetType::Ip4 => Self::V4(Nets::new(s)),
            NetType::Ip6 => Self::V6(Nets::new(s)),
            NetType::Roa4 => Self::Roa4(Nets::new(s)),
            NetType::Roa6 => Self::Roa6(Nets::new(s)),
            _ => Self::Any(Nets::new(s)),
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
        each!(self, t => t.ents.present(i) && t.ents.get(i).refs != DEAD)
    }
    pub fn refs(&self, i: u32) -> u32 {
        each!(self, t => t.ents.get(i).refs)
    }
    #[inline]
    pub fn add_ref(&mut self, i: u32) {
        each!(self, t => t.ents.get_mut(i).refs += 1)
    }
    #[inline]
    pub fn drop_ref(&mut self, i: u32) {
        each!(self, t => t.ents.get_mut(i).refs -= 1)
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
        each!(self, t => t.ents.bytes() + t.idx.allocation_size())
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
        assert_eq!(size_of::<Ent<K4>>(), 16);
        assert_eq!(size_of::<Ent<K6>>(), 28);
        assert_eq!(size_of::<Ent<KRoa4>>(), 20);
        assert_eq!(size_of::<Ent<KRoa6>>(), 32);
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
