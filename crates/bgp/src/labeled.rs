//! 带标签单播(RFC 8277)和 VPN(RFC 4364、4659)的前缀与下一跳编解码。
//!
//! 与普通单播分开放:那边是热路径,一条前缀只有长度和地址。这里的长度字节还包括
//! 标签(每个 24 位)和 RD(64 位)。接受什么、用哪个错误子码,照 `proto/bgp/packets.c`。

use crate::af::Af;
use crate::attrs::{BgpExt, Nh};
use crate::config::LlnhFormat;
use crate::update;
use rbird_bgp_types::attr::MPLS_LABEL_STACK;
use rbird_core::{ExtAttrs, Label, Net, NetType, Prefix4, Prefix6, Rd};
use smallvec::SmallVec;
use std::net::{Ipv4Addr, Ipv6Addr};

/// 栈底标记。
const BOTTOM: u32 = 1;
/// 隐式空标签:只有它一个时等于没有标签。
pub const IMPLICIT_NULL: Label = Label(3);

/// 长度字节最多 255 位,所以最多 10 个。
pub type Labels = SmallVec<[Label; 2]>;

/// 一个地址族的前缀长什么样。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Shape {
    pub v4: bool,
    pub mpls: bool,
    pub vpn: bool,
}

impl Shape {
    /// 普通单播、不认识的地址族返回 `None`。
    pub fn of(af: Af) -> Option<Self> {
        // 单播和组播每条报文都会问到这里,先挡掉
        if matches!(af.safi(), 1 | 2) {
            return None;
        }
        let d = af.desc()?;
        let vpn = matches!(d.net, NetType::Vpn4 | NetType::Vpn6);
        (d.mpls || vpn).then_some(Self {
            v4: matches!(d.net, NetType::Ip4 | NetType::Vpn4),
            mpls: d.mpls,
            vpn,
        })
    }

    /// 带 `labels` 个标签的一条最多占多少字节,含 add-path 编号。
    /// 官方留的余量没算标签和 RD,标签多时会写过报文上限。
    pub fn max_len(self, labels: usize) -> usize {
        let addr = if self.v4 { 4 } else { 16 };
        4 + 1 + 3 * labels.max(1) * self.mpls as usize + 8 * self.vpn as usize + addr
    }

    /// 这么多标签放不放得进长度字节(`bgp_export_mpls_label_stack`)。
    pub fn fits(self, labels: usize, net: &Net) -> bool {
        24 * labels + 64 * self.vpn as usize + net.plen() as usize <= 255
    }

    /// 取一条前缀,标签放进 `labels`(先清空)。`Err` 是 UPDATE 错误子码。
    /// `reach` 为假是撤销:标签栏固定 3 字节,内容不看(RFC 8277 2.4),`labels` 留空。
    pub fn next(
        self,
        d: &mut &[u8],
        add_path: bool,
        reach: bool,
        labels: &mut Labels,
    ) -> Result<(u32, Net), u8> {
        labels.clear();
        let mut id = 0;
        if add_path {
            if d.len() < 5 {
                return Err(1);
            }
            let (p, rest) = d.split_first_chunk::<4>().ok_or(1u8)?;
            (id, *d) = (u32::from_be_bytes(*p), rest);
        }
        let (&len, rest) = d.split_first().ok_or(1u8)?;
        let mut len = len as usize;
        let (mut b, rest) = rest.split_at_checked(len.div_ceil(8)).ok_or(1u8)?;
        let mut more = self.mpls;
        while more {
            if len < 24 {
                return Err(1);
            }
            let (l, tail) = b.split_first_chunk::<3>().ok_or(1u8)?;
            let l = u32::from_be_bytes([0, l[0], l[1], l[2]]);
            (b, len) = (tail, len - 24);
            if reach {
                labels.push(Label(l >> 4));
            }
            more = reach && l & BOTTOM == 0;
        }
        let mut rd = Rd(0);
        if self.vpn {
            if len < 64 {
                return Err(1);
            }
            let (r, tail) = b.split_first_chunk::<8>().ok_or(1u8)?;
            (rd, b, len) = (Rd(u64::from_be_bytes(*r)), tail, len - 64);
        }
        let mut a = [0u8; 16];
        let max = if self.v4 { 32 } else { 128 };
        if len > max {
            return Err(10);
        }
        a.get_mut(..b.len()).ok_or(10u8)?.copy_from_slice(b);
        let net = if self.v4 {
            let p = Prefix4::masked(Ipv4Addr::new(a[0], a[1], a[2], a[3]), len as u8);
            p.map(|p| {
                if self.vpn {
                    Net::Vpn4(rd, p)
                } else {
                    Net::Ip4(p)
                }
            })
        } else {
            let p = Prefix6::masked(Ipv6Addr::from(a), len as u8);
            p.map(|p| {
                if self.vpn {
                    Net::Vpn6(rd, p)
                } else {
                    Net::Ip6(p)
                }
            })
        };
        *d = rest;
        Ok((id, net.ok_or(10u8)?))
    }

    /// 写一条前缀。没有标签时(撤销)标签栏写 0 加栈底标记,与官方相同。
    /// 类型不符、或者标签多到放不下([`fits`](Self::fits) 为假)时什么也不写,返回假。
    #[must_use]
    pub fn put(self, o: &mut Vec<u8>, id: Option<u32>, labels: &[Label], net: &Net) -> bool {
        let (rd, a4, a6);
        let addr: &[u8] = match net {
            Net::Ip4(p) if self.v4 && !self.vpn => {
                (rd, a4) = (None, p.bits().to_be_bytes());
                &a4
            }
            Net::Vpn4(r, p) if self.v4 && self.vpn => {
                (rd, a4) = (Some(r.0), p.bits().to_be_bytes());
                &a4
            }
            Net::Ip6(p) if !self.v4 && !self.vpn => {
                (rd, a6) = (None, p.bits().to_be_bytes());
                &a6
            }
            Net::Vpn6(r, p) if !self.v4 && self.vpn => {
                (rd, a6) = (Some(r.0), p.bits().to_be_bytes());
                &a6
            }
            _ => return false,
        };
        let none = [Label(0)];
        let labels = match (self.mpls, labels) {
            (false, _) => &[],
            (true, []) => &none[..],
            (true, l) => l,
        };
        if !self.fits(labels.len(), net) {
            return false;
        }
        if let Some(id) = id {
            o.extend_from_slice(&id.to_be_bytes());
        }
        o.push((24 * labels.len() + 64 * self.vpn as usize) as u8 + net.plen());
        for (i, l) in labels.iter().enumerate() {
            let end = if i + 1 == labels.len() { BOTTOM } else { 0 };
            o.extend_from_slice(&((l.0 & 0xf_ffff) << 4 | end).to_be_bytes()[1..]);
        }
        if let Some(r) = rd {
            o.extend_from_slice(&r.to_be_bytes());
        }
        o.extend_from_slice(&addr[..(net.plen() as usize).div_ceil(8)]);
        true
    }
}

/// 属性里的标签栈(`BA_MPLS_LABEL_STACK`)。
pub fn labels_of(a: &ExtAttrs) -> Labels {
    let l = a.clist(MPLS_LABEL_STACK).unwrap_or(&[]);
    l.iter().map(|l| Label(*l)).collect()
}

/// 按地址族解析 `MP_REACH` 里的下一跳。
pub fn decode_next_hop(af: Af, d: &[u8]) -> Option<Nh> {
    match Shape::of(af) {
        Some(s) if s.vpn => decode_vpn_next_hop(d),
        _ => update::decode_next_hop(d),
    }
}

/// VPN 的下一跳:每个地址前面有 8 字节的 RD,必须是 0。`None` 要断会话(子码 9)。
pub fn decode_vpn_next_hop(d: &[u8]) -> Option<Nh> {
    let part = |d: &[u8], n: usize| {
        let (rd, a) = d.split_at_checked(8)?;
        (rd == [0; 8] && a.len() == n).then(|| a.to_vec())
    };
    let plain = match d.len() {
        12 => part(d, 4)?,
        24 => part(d, 16)?,
        48 => {
            let (a, b) = d.split_at(24);
            [part(a, 16)?, part(b, 16)?].concat()
        }
        _ => return None,
    };
    update::decode_next_hop(&plain)
}

/// 写 VPN 的下一跳。IPv4 下一跳在 VPNv4 里直接写,在 VPNv6 里写成映射地址(RFC 8950、4659)。
pub fn put_vpn_next_hop(o: &mut Vec<u8>, v4: bool, nh: Nh, fmt: LlnhFormat) {
    let mut plain = vec![];
    update::put_next_hop(&mut plain, v4, nh, fmt);
    let n = if plain.len() == 4 { 4 } else { 16 };
    for a in plain.chunks(n) {
        o.extend_from_slice(&[0; 8]);
        o.extend_from_slice(a);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attrs::ZERO6;
    use crate::util::Rng;

    const L4: Shape = shape(true, true, false);
    const L6: Shape = shape(false, true, false);
    const V4: Shape = shape(true, true, true);
    const V6: Shape = shape(false, true, true);
    /// 不带标签的 VPN(组播 VPN 用它)。
    const M4: Shape = shape(true, false, true);
    const fn shape(v4: bool, mpls: bool, vpn: bool) -> Shape {
        Shape { v4, mpls, vpn }
    }
    fn p4(a: [u8; 4], n: u8) -> Prefix4 {
        Prefix4::new(a.into(), n).unwrap()
    }
    fn p6(a: &str, n: u8) -> Prefix6 {
        Prefix6::new(a.parse().unwrap(), n).unwrap()
    }
    fn wire(s: Shape, id: Option<u32>, l: &[u32], n: &Net) -> Vec<u8> {
        let l: Vec<_> = l.iter().map(|x| Label(*x)).collect();
        let mut o = vec![];
        assert!(s.put(&mut o, id, &l, n));
        assert!(o.len() <= s.max_len(l.len()));
        o
    }
    type Got = Result<(u32, Net, Vec<u32>), u8>;
    fn read(s: Shape, mut d: &[u8], path: bool, reach: bool) -> Got {
        let mut l = Labels::new();
        let (id, n) = s.next(&mut d, path, reach, &mut l)?;
        assert!(d.is_empty());
        Ok((id, n, l.iter().map(|x| x.0).collect()))
    }

    #[test]
    fn shapes() {
        assert_eq!(Shape::of(Af::IPV4), None);
        assert_eq!(Shape::of(Af::IPV6), None);
        assert_eq!(Shape::of(Af::IPV4_MPLS), Some(L4));
        assert_eq!(Shape::of(Af::IPV6_MPLS), Some(L6));
        assert_eq!(Shape::of(Af::VPN4_MPLS), Some(V4));
        assert_eq!(Shape::of(Af::VPN6_MPLS), Some(V6));
    }

    /// 字节是照 RFC 手算的,不是编码器自己的输出。
    #[test]
    fn known_bytes() {
        let n = Net::Ip4(p4([198, 51, 100, 0], 24));
        // 24 + 24 位;标签 100 左移 4 位再加栈底
        let w = [48, 0, 0x06, 0x41, 198, 51, 100];
        assert_eq!(wire(L4, None, &[100], &n), w);
        // 两个标签,只有最后一个带栈底
        let w = [
            0, 0, 0, 7, 72, 0, 0x06, 0x40, 0xff, 0xff, 0xf1, 198, 51, 100,
        ];
        assert_eq!(wire(L4, Some(7), &[100, 0xf_ffff], &n), w);
        assert_eq!(read(L4, &w, true, true), Ok((7, n, vec![100, 0xf_ffff])));
        // RD 类型 0:64496:5
        let n = Net::Vpn4(Rd(0x0000_fbf0_0000_0005), p4([203, 0, 113, 128], 25));
        let w = [
            113, 0, 0x01, 0x01, 0, 0, 0xfb, 0xf0, 0, 0, 0, 5, 203, 0, 113, 128,
        ];
        assert_eq!(wire(V4, None, &[16], &n), w);
        assert_eq!(read(V4, &w, false, true), Ok((0, n, vec![16])));
        assert_eq!(n.to_string(), "64496:5 203.0.113.128/25");
        let n = Net::Vpn6(Rd(1), p6("2001:db8::", 32));
        let w = [120, 0, 0, 0x31, 0, 0, 0, 0, 0, 0, 0, 1, 0x20, 1, 0x0d, 0xb8];
        assert_eq!(wire(V6, None, &[3], &n), w);
        // 默认路由只剩标签和 RD
        let n = Net::Vpn4(Rd(0), Prefix4::DEFAULT);
        assert_eq!(wire(M4, None, &[], &n), [64, 0, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn withdraw_ignores_the_label_field() {
        let n = Net::Ip4(p4([198, 51, 100, 0], 24));
        assert_eq!(wire(L4, None, &[], &n), [48, 0, 0, 1, 198, 51, 100]);
        // RFC 3107 的 0x800000 没有栈底标记,也只算一格
        for l in [[0, 0, 1], [0x80, 0, 0], [0, 6, 0x40]] {
            let w = [&[48u8][..], &l, &[198, 51, 100]].concat();
            assert_eq!(read(L4, &w, false, false), Ok((0, n, vec![])));
        }
        // 宣告里没有栈底标记就一直往下读,读到不够为止
        assert_eq!(
            read(L4, &[48, 0x80, 0, 0, 198, 51, 100], false, true),
            Err(1)
        );
    }

    /// 错误子码:1 属性表格式,10 前缀不对。
    #[test]
    fn bad_input() {
        let bad = |s, d: &[u8], path, code| assert_eq!(read(s, d, path, true), Err(code));
        bad(L4, &[], false, 1);
        bad(L4, &[0, 0, 0, 1], true, 1);
        bad(L4, &[23, 0, 0, 1], false, 1); // 装不下一个标签
        bad(L4, &[48, 0, 0, 1, 198, 51], false, 1); // 报文短了
        bad(L4, &[57, 0, 0, 1, 1, 2, 3, 4, 5], false, 10); // /33
        bad(V4, &[24, 0, 0, 1], false, 1); // 没有 RD
        bad(V4, &[87, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0], false, 1);
        let mut d = vec![121, 0, 0, 1];
        d.resize(4 + 8 + 5, 0);
        bad(V4, &d, false, 10);
        let mut d = vec![255];
        d.resize(33, 0);
        bad(M4, &d, false, 10);
        // 255 位全是标签、没有栈底:10 个之后不够了
        bad(L6, &d, false, 1);
    }

    /// 主机位清零,和单播一样。
    #[test]
    fn host_bits_are_cleared() {
        let want = Net::Ip4(p4([198, 51, 96, 0], 20));
        let d = [44, 0, 0, 0x11, 198, 51, 0x6f];
        assert_eq!(read(L4, &d, false, true), Ok((0, want, vec![1])));
    }

    #[test]
    fn too_many_labels() {
        let n = Net::Vpn6(Rd(1), p6("2001:db8::1", 128));
        assert!(V6.fits(2, &n) && !V6.fits(3, &n));
        let mut o = vec![9];
        assert!(!V6.put(&mut o, Some(1), &[Label(1); 3], &n));
        // 类型不符也一样
        assert!(!L4.put(&mut o, None, &[], &n));
        assert_eq!(o, [9]);
    }

    #[test]
    fn random_round_trip() {
        let mut r = Rng::new(3);
        for _ in 0..50_000 {
            let s = shape(r.below(2) == 0, r.below(4) > 0, r.below(2) == 0);
            if !s.mpls && !s.vpn {
                continue;
            }
            let rd = Rd(r.below(u64::MAX));
            let net = if s.v4 {
                let p = Prefix4::masked((r.below(1 << 32) as u32).into(), r.below(33) as u8);
                match s.vpn {
                    true => Net::Vpn4(rd, p.unwrap()),
                    false => Net::Ip4(p.unwrap()),
                }
            } else {
                let a = (r.below(u64::MAX) as u128) << 64 | r.below(u64::MAX) as u128;
                let p = Prefix6::masked(a.into(), r.below(129) as u8).unwrap();
                match s.vpn {
                    true => Net::Vpn6(rd, p),
                    false => Net::Ip6(p),
                }
            };
            let n = if s.mpls { 1 + r.below(10) } else { 0 };
            let l: Vec<u32> = (0..n).map(|_| r.below(1 << 20) as u32).collect();
            if !s.fits(l.len(), &net) {
                continue;
            }
            let id = (r.below(2) == 0).then(|| r.below(1 << 32) as u32);
            let w = wire(s, id, &l, &net);
            let got = read(s, &w, id.is_some(), true);
            assert_eq!(got, Ok((id.unwrap_or(0), net, l)));
            // 少一个字节就不行
            assert!(read(s, &w[..w.len() - 1], id.is_some(), true).is_err());
        }
    }

    /// 乱字节不会越界,也总往前走。
    #[test]
    fn garbage_never_panics() {
        let mut r = Rng::new(4);
        for _ in 0..100_000 {
            let d: Vec<u8> = (0..r.below(80)).map(|_| r.below(256) as u8).collect();
            let s = shape(r.below(2) == 0, r.below(2) == 0, r.below(2) == 0);
            let (path, reach) = (r.below(2) == 0, r.below(2) == 0);
            let (mut d, mut l) = (&d[..], Labels::new());
            while !d.is_empty() {
                let was = d.len();
                if s.next(&mut d, path, reach, &mut l).is_err() {
                    break;
                }
                assert!(d.len() < was && l.len() <= 10);
            }
            decode_vpn_next_hop(d);
        }
    }

    #[test]
    fn vpn_next_hops() {
        let nh = |a: &str, ll: Option<&str>| Nh {
            addr: a.parse().unwrap(),
            ll: ll.map(|l| l.parse().unwrap()),
        };
        let put = |v4, n, f| {
            let mut o = vec![];
            put_vpn_next_hop(&mut o, v4, n, f);
            o
        };
        use LlnhFormat::*;
        let a = nh("192.0.2.1", None);
        let w = put(true, a, Native);
        assert_eq!(w, [0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 1]);
        assert_eq!(decode_vpn_next_hop(&w), Some(a));
        // VPNv6 里是映射地址,读回来仍是 IPv4
        let w = put(false, a, Native);
        assert_eq!((w.len(), &w[18..]), (24, &[255, 255, 192, 0, 2, 1][..]));
        assert_eq!(decode_vpn_next_hop(&w), Some(a));
        let g = nh("2001:db8::1", Some("fe80::1"));
        let w = put(false, g, Native);
        assert_eq!((w.len(), &w[24..32]), (48, &[0u8; 8][..]));
        assert_eq!(decode_vpn_next_hop(&w), Some(g));
        // 只有本地链路地址:三种写法读回来相同
        let l = Nh {
            addr: ZERO6,
            ll: Some("fe80::1".parse().unwrap()),
        };
        assert_eq!(put(false, l, Single).len(), 24);
        for f in [Native, Single, Double] {
            assert_eq!(decode_vpn_next_hop(&put(false, l, f)), Some(l));
        }
        // RD 不为 0、长度不对
        for at in [0, 24] {
            let mut w = put(false, g, Native);
            w[at] = 1;
            assert_eq!(decode_vpn_next_hop(&w), None);
        }
        for n in [0, 4, 8, 16, 32, 36] {
            assert_eq!(decode_vpn_next_hop(&vec![0; n]), None);
        }
    }
}
