//! 前缀集合。移植 `filter/trie.c`:每层 4 位的压缩树,节点结构与 BIRD 完全相同,
//! 因为 `format()` 的输出和 `=` 的结果都由节点结构决定。
//!
//! 地址左对齐放在 `u128` 里,IPv4 也一样。建好之后压成紧凑的数组再用于查找。

use super::net::{FNet, Px};
use std::fmt::Write;
use std::net::{Ipv4Addr, Ipv6Addr};

const STEP: u32 = 4;

#[inline]
fn mask(len: u32) -> u128 {
    if len == 0 {
        0
    } else {
        u128::MAX << (128 - len)
    }
}
#[inline]
fn bits(a: u128, pos: u32, n: u32) -> u32 {
    if n == 0 {
        0
    } else {
        ((a << pos) >> (128 - n)) as u32
    }
}
#[inline]
fn bit(a: u128, pos: u32) -> bool {
    (a >> (127 - pos)) & 1 != 0
}
/// 把 `val` 或到以第 `pos` 位结尾的位置(`ip6_setbits`)。
fn setbits(a: u128, pos: u32, val: u32) -> u128 {
    a | ((val as u128) << (127 - pos))
}
fn level_mask(pos: u32, level: u32) -> u32 {
    ((1u32 << (1 << level)) - 1) << (pos << level)
}
fn local_mask(px: u128, plen: u32, nlen: u32) -> u32 {
    let step = plen - nlen;
    1 << ((1 << step) + bits(px, nlen, step))
}
fn amask_to_local(px: u128, amask: u128, nlen: u32) -> u32 {
    // 下面要看的几位多半全空:往下走的每一层都要问一次
    if (amask << nlen.saturating_sub(1).min(127)) >> 124 == 0 {
        return 0;
    }
    let mut local = 0;
    for plen in nlen.max(1)..nlen + STEP {
        if plen <= 128 && bit(amask, plen - 1) {
            local |= local_mask(px, plen, nlen);
        }
    }
    local
}

#[derive(Clone, Default)]
struct BNode {
    addr: u128,
    accept: u128,
    local: u32,
    plen: u32,
    /// 孩子表在 `Builder::kids` 里的下标,0 为没有。绝大多数是叶子,不各带一张空表。
    kids: u32,
}

/// 建树时用;`finish` 之后变成 [`Trie`]。
pub struct Builder {
    v4: Option<bool>,
    zero: bool,
    nodes: Vec<BNode>,
    /// 第 0 张永远是空的。
    kids: Vec<[u32; 16]>,
    /// 上一次从根走到的各层节点。大集合多半有序,下一条常常只要退一两层。
    path: Vec<u32>,
}

impl Default for Builder {
    fn default() -> Self {
        Builder {
            v4: None,
            zero: false,
            nodes: vec![BNode::default()],
            kids: vec![[0; 16]],
            path: vec![0],
        }
    }
}

impl Builder {
    /// 加一条前缀模式,接受长度在 `l..=h` 之间的。IPv4 与 IPv6 混用时返回 `false`。
    pub fn add(&mut self, p: Px, l: u32, h: u32) -> bool {
        let (px, plen, v4) = match p {
            Px::V4(p) => ((p.bits() as u128) << 96, p.plen() as u32, true),
            Px::V6(p) => (p.bits(), p.plen() as u32, false),
        };
        if *self.v4.get_or_insert(v4) != v4 {
            return false;
        }
        if l == 0 {
            self.zero = true;
        }
        let plen = plen.min(h);
        let nlen = plen & !(STEP - 1);
        if plen == nlen {
            self.add_node(nlen, px, 0, l, h);
            return true;
        }
        let slen = nlen + STEP;
        if l < slen {
            let mut local = 0;
            for i in 0..STEP {
                if l <= nlen + i && nlen + i <= h {
                    let pos = (1 << i) + bits(px, nlen, i);
                    let len = if nlen + i <= plen {
                        1
                    } else {
                        1 << (nlen + i - plen)
                    };
                    local |= ((1u32 << len) - 1) << pos;
                }
            }
            self.add_node(nlen, px, local, l, nlen);
        }
        if slen <= h {
            for i in 0..1 << (slen - plen) {
                self.add_node(slen, setbits(px, slen - 1, i), 0, l.max(slen), h);
            }
        }
        true
    }

    fn attach(&mut self, parent: usize, child: usize) {
        let i = bits(self.nodes[child].addr, self.nodes[parent].plen, STEP);
        let k = &mut self.nodes[parent].kids;
        if *k == 0 {
            *k = self.kids.len() as u32;
            self.kids.push([0; 16]);
        }
        self.kids[*k as usize][i as usize] = child as u32;
    }

    fn push(&mut self, plen: u32, local: u32, addr: u128, accept: u128) -> usize {
        self.nodes.push(BNode {
            addr,
            accept,
            local,
            plen,
            kids: 0,
        });
        self.nodes.len() - 1
    }

    fn add_node(&mut self, plen: u32, px: u128, mut local: u32, l: u32, h: u32) {
        let l_ = l.saturating_sub(1);
        let mut amask = if l_ < h { mask(l_) ^ mask(h) } else { 0 };
        let pmask = mask(plen);
        let paddr = px & pmask;
        for i in 0..STEP {
            if l <= plen + i && plen + i <= h {
                local |= level_mask(1, i);
            }
        }
        // 从还罩得住这一条的最深一层开始。跳过的各层都比它短 4 位以上,而 `l` 不短于它,
        // 所以它们的 `local`、`accept` 本来就不会变。根总是罩得住
        while let [.., _, last] = self.path[..] {
            let nd = &self.nodes[last as usize];
            if nd.plen <= plen.min(l) && paddr & mask(nd.plen) == nd.addr {
                break;
            }
            self.path.pop();
        }
        let mut n = self.path.pop().unwrap_or(0) as usize;
        let mut o = n;
        loop {
            let nd = &self.nodes[n];
            let (naddr, nlen, accept) = (nd.addr, nd.plen, nd.accept);
            let cmask = mask(nlen) & pmask;
            if paddr & cmask != naddr & cmask {
                // 岔开了:在 o 与 n 之间加分叉节点
                let blen = (paddr ^ naddr).leading_zeros() & !(STEP - 1);
                let bmask = mask(blen);
                let bloc = amask_to_local(naddr, accept, blen) | amask_to_local(paddr, amask, blen);
                let a = self.push(plen, local, paddr, amask);
                let b = self.push(blen, bloc, px & bmask, (amask | accept) & bmask);
                self.attach(o, b);
                self.attach(b, n);
                self.attach(b, a);
                self.path.push(b as u32);
                return;
            }
            if plen < nlen {
                amask |= accept & pmask;
                local |= amask_to_local(naddr, accept, plen);
                let a = self.push(plen, local, paddr, amask);
                self.attach(o, a);
                self.attach(a, n);
                self.path.push(a as u32);
                return;
            }
            let extra = if plen == nlen {
                local
            } else {
                amask_to_local(paddr, amask, nlen)
            };
            self.path.push(n as u32);
            let nd = &mut self.nodes[n];
            nd.local |= extra;
            if plen == nlen {
                nd.accept |= amask;
                return;
            }
            nd.accept |= amask & mask(nlen);
            o = n;
            n = self.kids[nd.kids as usize][bits(paddr, nlen, STEP) as usize] as usize;
            if n == 0 {
                let a = self.push(plen, local, paddr, amask);
                self.attach(o, a);
                return;
            }
        }
    }

    /// 压成紧凑数组:同一个节点的孩子连续存放。
    pub fn finish(self) -> Trie {
        let mut order = Vec::with_capacity(self.nodes.len());
        order.push(0u32);
        let mut base = Vec::with_capacity(self.nodes.len());
        let mut i = 0;
        while i < order.len() {
            base.push(order.len() as u32);
            let n = &self.nodes[order[i] as usize];
            order.extend(self.kids[n.kids as usize].iter().filter(|c| **c != 0));
            i += 1;
        }
        let map = |n: &BNode| {
            let it = self.kids[n.kids as usize].iter().enumerate();
            it.fold(0u16, |m, (i, c)| m | ((*c != 0) as u16) << i)
        };
        let nodes = order.iter().zip(base).map(|(o, base)| {
            let n = &self.nodes[*o as usize];
            (n, map(n), base)
        });
        let nodes = if self.v4 == Some(false) {
            Nodes::V6(
                nodes
                    .map(|(n, map, base)| Node {
                        addr: n.addr,
                        accept: n.accept,
                        base,
                        map,
                        local: n.local as u16,
                        plen: n.plen as u8,
                    })
                    .collect(),
            )
        } else {
            Nodes::V4(
                nodes
                    .map(|(n, map, base)| Node {
                        addr: (n.addr >> 96) as u32,
                        accept: (n.accept >> 96) as u32,
                        base,
                        map,
                        local: n.local as u16,
                        plen: n.plen as u8,
                    })
                    .collect(),
            )
        };
        let sum = match &nodes {
            Nodes::V4(n) => n.iter().fold(0, |h, n| {
                n.mix(h, u64::from(n.addr) << 32 | u64::from(n.accept))
            }),
            Nodes::V6(n) => n.iter().fold(0, |h, n| {
                let x = n.addr ^ n.accept.rotate_left(64);
                n.mix(n.mix(h, x as u64), (x >> 64) as u64)
            }),
        };
        Trie {
            sum,
            v4: self.v4,
            zero: self.zero,
            nodes,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Node<A> {
    addr: A,
    /// 第 i 位(从高位数)为 1:长度 i+1 的上级或下级前缀都接受。
    accept: A,
    /// 第一个孩子的下标。
    base: u32,
    /// 有哪些孩子。
    map: u16,
    /// 本节点范围内 15 个前缀各一位。
    local: u16,
    plen: u8,
}

impl<A> Node<A> {
    /// 不求防碰撞:撞上了只是退回逐节点比较。
    fn mix(&self, h: u64, addr: u64) -> u64 {
        let rest = u64::from(self.base) << 32 | u64::from(self.map) << 16 | u64::from(self.local);
        let h = (h ^ addr)
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .rotate_left(29);
        (h ^ rest ^ u64::from(self.plen) << 56)
            .wrapping_mul(0xd6e8_feb8_6659_fd93)
            .rotate_left(31)
    }
}

#[derive(Clone, PartialEq, Eq)]
enum Nodes {
    V4(Box<[Node<u32>]>),
    V6(Box<[Node<u128>]>),
}

/// 前缀集合。
#[derive(Clone, PartialEq, Eq)]
pub struct Trie {
    /// 内容的校验值,放在最前,比较时先看它(相同时仍会比全部内容):重配置换了大集合里的一条,用到它的几百个过滤器
    /// 各要比一次,逐节点比要读几百遍整个集合。
    sum: u64,
    /// 空集合为 `None`。
    v4: Option<bool>,
    zero: bool,
    nodes: Nodes,
}

impl Default for Trie {
    fn default() -> Self {
        Builder::default().finish()
    }
}

impl std::fmt::Debug for Trie {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.format())
    }
}

macro_rules! matcher {
    ($name:ident, $t:ty, $w:expr) => {
        #[inline]
        fn $name(nodes: &[Node<$t>], px: $t, plen: u32) -> bool {
            let nlen = plen & !(STEP - 1);
            let step = plen - nlen;
            let sub = if step == 0 {
                0
            } else {
                ((px << nlen) >> ($w - step)) as u32
            };
            let local = 1u32 << ((1 << step) + sub);
            let mut i = 0usize;
            while let Some(n) = nodes.get(i) {
                let np = n.plen as u32;
                let common = (px ^ n.addr).leading_zeros();
                if common < plen.min(np) {
                    return false;
                }
                if np == nlen && n.local as u32 & local != 0 {
                    return true;
                }
                if (n.accept >> ($w - plen)) & 1 != 0 {
                    return true;
                }
                if nlen <= np {
                    return false;
                }
                let c = ((px << np) >> ($w - STEP)) as u32;
                if n.map >> c & 1 == 0 {
                    return false;
                }
                let below = (n.map as u32 & ((1 << c) - 1)).count_ones();
                i = (n.base + below) as usize;
            }
            false
        }
    };
}
matcher!(match4, u32, 32);
matcher!(match6, u128, 128);

impl Trie {
    /// `net ~ [ … ]`。
    #[inline]
    pub fn matches(&self, n: &FNet) -> bool {
        // flowspec 与 SADR 一律不匹配(trie_match_net 的 default)
        let FNet::Core(_) = n else { return false };
        match (n.px(), &self.nodes) {
            (Some(Px::V4(p)), Nodes::V4(t)) if self.v4 == Some(true) => {
                if p.plen() == 0 {
                    self.zero
                } else {
                    match4(t, p.bits(), p.plen() as u32)
                }
            }
            (Some(Px::V6(p)), Nodes::V6(t)) => {
                if p.plen() == 0 {
                    self.zero
                } else {
                    match6(t, p.bits(), p.plen() as u32)
                }
            }
            _ => false,
        }
    }

    /// 语言里的 `=`。BIRD 的 `trie_same` 不比较节点内的 `local`,这里照做;
    /// 重配置时判断是否变化用 `==`,比较全部内容。
    pub fn lang_eq(&self, o: &Trie) -> bool {
        fn eq<A: PartialEq>(a: &[Node<A>], b: &[Node<A>]) -> bool {
            a.len() == b.len()
                && a.iter().zip(b).all(|(x, y)| {
                    (&x.addr, &x.accept, x.plen, x.map) == (&y.addr, &y.accept, y.plen, y.map)
                })
        }
        (self.v4, self.zero) == (o.v4, o.zero)
            && match (&self.nodes, &o.nodes) {
                (Nodes::V4(a), Nodes::V4(b)) => eq(a, b),
                (Nodes::V6(a), Nodes::V6(b)) => eq(a, b),
                _ => false,
            }
    }

    pub fn len(&self) -> usize {
        match &self.nodes {
            Nodes::V4(n) => n.len(),
            Nodes::V6(n) => n.len(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.v4.is_none()
    }

    /// `trie_format()`。
    pub fn format(&self) -> String {
        let mut items = Vec::new();
        if self.zero {
            items.push(if self.v4 == Some(false) {
                "::/0".into()
            } else {
                "0.0.0.0/0".to_string()
            });
        }
        match &self.nodes {
            Nodes::V4(n) => {
                let wide = |x: u32| (x as u128) << 96;
                let show = |x: u128| Ipv4Addr::from((x >> 96) as u32).to_string();
                Self::fmt_node(n, 0, &wide, &show, &mut items)
            }
            Nodes::V6(n) => {
                let show = |x: u128| super::net::fmt_ip6(Ipv6Addr::from(x));
                Self::fmt_node(n, 0, &|x| x, &show, &mut items)
            }
        }
        let mut s = String::from("[");
        for (i, it) in items.iter().enumerate() {
            let _ = write!(s, "{}{it}", if i > 0 { ", " } else { "" });
        }
        s.push(']');
        s
    }

    fn fmt_node<A: Copy>(
        nodes: &[Node<A>],
        i: usize,
        wide: &dyn Fn(A) -> u128,
        show: &dyn Fn(u128) -> String,
        out: &mut Vec<String>,
    ) {
        let n = &nodes[i];
        let (addr, accept, nlen) = (wide(n.addr), wide(n.accept), n.plen as u32);
        if accept != 0 {
            out.push(format!("{}/{nlen}{{{}}}", show(addr), show(accept)));
        }
        let mut local = n.local as u32;
        for k in (if nlen == 0 { 1 } else { 0 })..STEP {
            if nlen + k <= 128 && bit(accept, nlen + k - 1) {
                local &= !level_mask(1, k);
            }
        }
        for pos in 2u32..16 {
            if local & (1 << pos) == 0 {
                continue;
            }
            let lvl = pos.ilog2();
            let plen = nlen + lvl;
            let mut k = 0;
            while lvl + k < STEP {
                let m = level_mask(pos, k);
                if local & m != m {
                    break;
                }
                local &= !m;
                k += 1;
            }
            let a = setbits(addr, plen - 1, pos & ((1 << lvl) - 1));
            let m = setbits(0, plen + k - 2, (1 << k) - 1);
            out.push(format!("{}/{plen}{{{}}}", show(a), show(m)));
        }
        for c in 0..n.map.count_ones() {
            Self::fmt_node(nodes, (n.base + c) as usize, wide, show, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbird_core::Prefix4;

    /// 校验值只能用来判"不同":撞上了还要看内容,否则改过的集合会被当成没改,新过滤器悄悄不生效。
    #[test]
    fn a_checksum_collision_does_not_make_sets_equal() {
        let build = |hi| {
            let mut b = Builder::default();
            let p = Prefix4::new("192.0.2.0".parse().unwrap(), 24).unwrap();
            assert!(b.add(Px::V4(p), 24, hi));
            b.finish()
        };
        let (a, mut b) = (build(28), build(27));
        assert_ne!(a.sum, b.sum);
        b.sum = a.sum;
        assert!(a != b);
        assert!(a == build(28));
    }

    /// 从上一条停下的地方接着走,建出来的和每条都从根走的完全一样(节点结构也一样)。
    #[test]
    fn resuming_the_walk_builds_the_same_tree() {
        let mut seed = 3u64;
        let mut rnd = |n: u32| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as u32 % n
        };
        for round in 0..20_000 {
            let v6 = round % 4 == 0;
            let max = if v6 { 128 } else { 32 };
            let mut items: Vec<_> = (0..1 + rnd(12))
                .map(|_| {
                    let n = rnd(max + 1);
                    // 只用很少几种高位和低位,让它们常常互相包含、岔开
                    let a = [0, 0x0a00_0000, 0x0a01_0000, 0x0a01_0200, 0x8000_0000]
                        [rnd(5) as usize]
                        | rnd(4) << rnd(28);
                    let lo = rnd(max + 1);
                    let (lo, hi) = match rnd(4) {
                        0 => (n, max),
                        1 => (0, n),
                        2 => (n, n),
                        _ => (lo, lo + rnd(max + 1 - lo)),
                    };
                    let p = if v6 {
                        let a = u128::from(a) << 96 | u128::from(rnd(9)) << rnd(120);
                        Px::V6(rbird_core::Prefix6::masked(a.into(), n as u8).unwrap())
                    } else {
                        Px::V4(Prefix4::masked(a.into(), n as u8).unwrap())
                    };
                    (p, lo, hi)
                })
                .collect();
            if round % 2 == 0 {
                items.sort();
            }
            let build = |root: bool| {
                let mut b = Builder::default();
                for (p, lo, hi) in &items {
                    if root {
                        b.path = vec![0];
                    }
                    assert!(b.add(*p, *lo, *hi));
                }
                b.finish()
            };
            assert!(build(false) == build(true), "{items:?}");
        }
    }
}
