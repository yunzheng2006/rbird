//! LSA 的头、正文解析、检查与校验和。对照 `proto/ospf/lsalib.c`、`ospf.h`。
//!
//! 正文一律按线路格式(网络字节序)保存。读字段都带边界检查,越界读到 0;
//! 收到的 LSA 先过 [`validate`],之后各解析函数不会越界。

use crate::config::Af;
use rbird_core::{Net, Prefix4, Prefix6};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const T_RT: u16 = 0x2001;
pub const T_NET: u16 = 0x2002;
pub const T_SUM_NET: u16 = 0x2003;
pub const T_SUM_RT: u16 = 0x2004;
pub const T_EXT: u16 = 0x4005;
pub const T_NSSA: u16 = 0x2007;
pub const T_LINK: u16 = 0x0008;
pub const T_PREFIX: u16 = 0x2009;
pub const T_GR: u16 = 0x000b;
const T_RI: u16 = 0x000c;
const T_RI_LINK: u16 = 0x800c;
const T_RI_AREA: u16 = 0xa00c;
const T_RI_AS: u16 = 0xc00c;
const T_OPAQUE: u16 = 0x1fff;
const T_OPAQUE_LINK: u16 = 0x9fff;
const T_OPAQUE_AREA: u16 = 0xbfff;
const T_OPAQUE_AS: u16 = 0xdfff;
const FUNCTION_MASK: u16 = 0x1fff;
const UBIT: u16 = 0x8000;

pub const S_LINK: u16 = 0x0000;
pub const S_AREA: u16 = 0x2000;
pub const S_AS: u16 = 0x4000;
pub const S_RES: u16 = 0x6000;

pub const MAXAGE: u16 = 3600;
const MAXAGEDIFF: u16 = 900;
pub const ZEROSEQ: i32 = i32::MIN;
pub const MAXSEQ: i32 = i32::MAX;
pub const HDR: usize = 20;

pub const METRIC_MASK: u32 = 0xff_ffff;
pub const OPTIONS_MASK: u32 = 0xff_ffff;

// 选项位
pub const OPT_V6: u32 = 0x0001;
pub const OPT_E: u32 = 0x0002;
pub const OPT_N: u32 = 0x0008;
pub const OPT_P: u32 = 0x0008;
pub const OPT_L_V2: u32 = 0x0010;
pub const OPT_R: u32 = 0x0010;
pub const OPT_O: u32 = 0x0040;
pub const OPT_DN: u32 = 0x0080;
pub const OPT_AF: u32 = 0x0100;
pub const OPT_L_V3: u32 = 0x0200;
pub const OPT_AT: u32 = 0x0400;
pub const RT_B: u32 = 0x01 << 24;
pub const RT_E: u32 = 0x02 << 24;
pub const RT_V: u32 = 0x04 << 24;
pub const RT_NT: u32 = 0x10 << 24;
pub const PX_NU: u8 = 0x01;
pub const PX_LA: u8 = 0x02;
pub const PX_P: u8 = 0x08;
pub const PX_DN: u8 = 0x10;

pub const L_PTP: u8 = 1;
pub const L_NET: u8 = 2;
pub const L_STUB: u8 = 3;
pub const L_VLNK: u8 = 4;

pub const EXT2_EBIT: u32 = 0x8000_0000;
pub const EXT3_EBIT: u32 = 0x0400_0000;
pub const EXT3_FBIT: u32 = 0x0200_0000;
pub const EXT3_TBIT: u32 = 0x0100_0000;

pub const GR_PERIOD: u16 = 1;
pub const GR_ADDRESS: u16 = 3;

pub fn lsa_scope(t: u16) -> u16 {
    t & 0x6000
}
/// 功能码不大于 NSSA:影响路由计算的那几类。
pub fn is_topology(t: u16) -> bool {
    t & FUNCTION_MASK <= T_NSSA & FUNCTION_MASK
}
pub fn is_external(t: u16) -> bool {
    t == T_EXT || t == T_NSSA
}

pub fn be16(b: &[u8], o: usize) -> u16 {
    match b.get(o..o + 2) {
        Some(&[a, b]) => u16::from_be_bytes([a, b]),
        _ => 0,
    }
}
pub fn be32(b: &[u8], o: usize) -> u32 {
    match b.get(o..o + 4) {
        Some(&[a, b, c, d]) => u32::from_be_bytes([a, b, c, d]),
        _ => 0,
    }
}
fn u8at(b: &[u8], o: usize) -> u8 {
    b.get(o).copied().unwrap_or(0)
}

pub fn mask4(len: u8) -> u32 {
    u32::MAX.checked_shl(32 - len.min(32) as u32).unwrap_or(0)
}
/// 不是合法掩码时为 `None`。
pub fn masklen(m: u32) -> Option<u8> {
    let n = m.leading_ones() as u8;
    (mask4(n) == m).then_some(n)
}

/// LSA 头,主机字节序。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LsaHdr {
    pub age: u16,
    /// v2 里高 8 位是选项。
    pub type_raw: u16,
    pub id: u32,
    pub rt: u32,
    pub sn: i32,
    pub checksum: u16,
    pub length: u16,
}

impl LsaHdr {
    pub fn parse(b: &[u8]) -> Option<Self> {
        let b = b.get(..HDR)?;
        Some(LsaHdr {
            age: be16(b, 0),
            type_raw: be16(b, 2),
            id: be32(b, 4),
            rt: be32(b, 8),
            sn: be32(b, 12) as i32,
            checksum: be16(b, 16),
            length: be16(b, 18),
        })
    }
    pub fn bytes(&self) -> [u8; HDR] {
        let mut b = [0; HDR];
        b[0..2].copy_from_slice(&self.age.to_be_bytes());
        b[2..4].copy_from_slice(&self.type_raw.to_be_bytes());
        b[4..8].copy_from_slice(&self.id.to_be_bytes());
        b[8..12].copy_from_slice(&self.rt.to_be_bytes());
        b[12..16].copy_from_slice(&self.sn.to_be_bytes());
        b[16..18].copy_from_slice(&self.checksum.to_be_bytes());
        b[18..20].copy_from_slice(&self.length.to_be_bytes());
        b
    }
    /// v2 的选项。
    pub fn options(&self) -> u16 {
        self.type_raw >> 8
    }
    pub fn set_options(&mut self, o: u16) {
        self.type_raw = self.type_raw & 0xff | o << 8;
    }
    pub fn body_len(&self) -> usize {
        (self.length as usize).saturating_sub(HDR)
    }
}

/// LSA 在库里的身份。`ty` 是换算成 v3 编号后的类型。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Key {
    /// 区域范围为区号,链路范围为接口号,AS 范围为 0。
    pub domain: u32,
    pub ty: u16,
    pub rt: u32,
    pub id: u32,
}

fn unknown(t: u16) -> bool {
    !matches!(
        t,
        T_RT | T_NET
            | T_SUM_NET
            | T_SUM_RT
            | T_EXT
            | T_NSSA
            | T_LINK
            | T_PREFIX
            | T_RI_LINK
            | T_RI_AREA
            | T_RI_AS
    )
}

/// `lsa_get_type_domain_()`:得到统一的类型(0 为不认识)和归属。
pub fn type_domain(v2: bool, raw: u32, id: u32, iface_id: u32, area: u32) -> (u16, u32) {
    let t = if v2 {
        let t = match raw & 0xff {
            1 => T_RT,
            2 => T_NET,
            3 => T_SUM_NET,
            4 => T_SUM_RT,
            5 => T_EXT,
            7 => T_NSSA,
            9 => T_OPAQUE_LINK,
            10 => T_OPAQUE_AREA,
            11 => T_OPAQUE_AS,
            _ => 0,
        };
        let code = match id >> 24 {
            3 => T_GR,
            4 => T_RI,
            _ => 0,
        };
        if t & FUNCTION_MASK == T_OPAQUE && code != 0 {
            // Grace-LSA 在链路范围内不带 U 位
            match code | UBIT | lsa_scope(t) {
                x if x == T_GR | UBIT => T_GR,
                x => x,
            }
        } else {
            t
        }
    } else {
        let t = raw as u16;
        if unknown(t) && t & UBIT == 0 {
            t & !S_RES
        } else {
            t
        }
    };
    let d = match lsa_scope(t) {
        S_LINK => iface_id,
        S_AREA => area,
        _ => 0,
    };
    (t, d)
}

/// 写进 LSREQ 的类型。
pub fn etype(v2: bool, h: &LsaHdr) -> u32 {
    if v2 {
        h.type_raw as u32 & 0xff
    } else {
        h.type_raw as u32
    }
}

pub fn is_opaque(t: u16) -> bool {
    matches!(t & FUNCTION_MASK, T_GR | T_RI | T_OPAQUE)
}

/// 校验和不含最前面的 age。两段连续数据,便于头和正文分开存。
fn fletcher(parts: [&[u8]; 2]) -> (i64, i64) {
    let (mut c0, mut c1) = (0i64, 0i64);
    for p in parts {
        for c in p.chunks(4096) {
            for b in c {
                c0 += *b as i64;
                c1 += c0;
            }
            c0 %= 255;
            c1 %= 255;
        }
    }
    (c0, c1)
}

pub fn checksum(h: &LsaHdr, body: &[u8]) -> u16 {
    let mut b = h.bytes();
    b[16] = 0;
    b[17] = 0;
    let (c0, c1) = fletcher([&b[2..], body]);
    let mut x = ((h.length as i64 - 16 - 1) * c0 - c1) % 255;
    if x <= 0 {
        x += 255;
    }
    let mut y = 510 - c0 - x;
    if y > 255 {
        y -= 255;
    }
    (x << 8 | y) as u16
}

/// `lsa`:整个 LSA 的线路字节。
pub fn verify_checksum(lsa: &[u8]) -> bool {
    be16(lsa, 16) != 0 && fletcher([lsa.get(2..).unwrap_or(&[]), &[]]) == (0, 0)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cmp {
    Newer,
    Same,
    Older,
}

/// 从 `a` 的角度比较新旧。
pub fn compare(a: &LsaHdr, b: &LsaHdr) -> Cmp {
    let pick = |newer| if newer { Cmp::Newer } else { Cmp::Older };
    // 序号空间从 INITSEQ 起算,ZEROSEQ 最小
    if a.sn != b.sn {
        return pick(a.sn > b.sn);
    }
    if a.checksum != b.checksum {
        return pick(a.checksum > b.checksum);
    }
    if (a.age == MAXAGE) != (b.age == MAXAGE) {
        return pick(a.age == MAXAGE);
    }
    if a.age.abs_diff(b.age) > MAXAGEDIFF {
        return pick(a.age < b.age);
    }
    Cmp::Same
}

/// Router-LSA 里的一条连接。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct RtLink {
    pub kind: u8,
    pub metric: u16,
    pub id: u32,
    /// v2 的 link data。
    pub data: u32,
    /// v3 的本端 / 对端接口号。
    pub lif: u32,
    pub nif: u32,
}

/// 遍历一个 Router-LSA 正文里的连接。
pub struct RtLinks<'a> {
    b: &'a [u8],
    o: usize,
    v2: bool,
}

pub fn rt_links(v2: bool, body: &[u8]) -> RtLinks<'_> {
    RtLinks { b: body, o: 4, v2 }
}

impl Iterator for RtLinks<'_> {
    type Item = RtLink;
    fn next(&mut self) -> Option<RtLink> {
        let (b, o) = (self.b, self.o);
        if self.v2 {
            if o + 12 > b.len() {
                return None;
            }
            self.o += 12 + 4 * b[o + 9] as usize;
            Some(RtLink {
                kind: b[o + 8],
                metric: be16(b, o + 10),
                id: be32(b, o),
                data: be32(b, o + 4),
                ..RtLink::default()
            })
        } else {
            if o + 16 > b.len() {
                return None;
            }
            self.o += 16;
            Some(RtLink {
                kind: b[o],
                metric: be16(b, o + 2),
                lif: be32(b, o + 4),
                nif: be32(b, o + 8),
                id: be32(b, o + 12),
                data: 0,
            })
        }
    }
}

/// Network-LSA 里的路由器号。
pub fn net_routers(body: &[u8]) -> impl Iterator<Item = u32> + '_ {
    body.get(4..)
        .unwrap_or(&[])
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| be32(c, 0))
}

/// 前缀占的字节数,含 4 字节的头。
pub fn prefix_space(plen: u8) -> usize {
    (plen as usize).div_ceil(32) * 4 + 4
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Prefix {
    /// 长度与地址族不符时为 `None`(RFC 5838 的 IPv4 前缀可能写了大于 32 的长度)。
    pub net: Option<Net>,
    pub opts: u8,
    pub rest: u16,
}

/// 在 `o` 处读一个 v3 前缀,返回它和下一个的位置。
pub fn get_prefix(b: &[u8], o: usize, af: Af) -> (Prefix, usize) {
    let plen = u8at(b, o);
    let mut a = [0u8; 16];
    let n = (prefix_space(plen) - 4).min(16);
    for (i, x) in a[..n].iter_mut().enumerate() {
        *x = u8at(b, o + 4 + i);
    }
    let net = match af {
        Af::Ip4 => Prefix4::masked(Ipv4Addr::new(a[0], a[1], a[2], a[3]), plen).map(Net::Ip4),
        Af::Ip6 => Prefix6::masked(Ipv6Addr::from(a), plen).map(Net::Ip6),
    };
    let p = Prefix {
        net,
        opts: u8at(b, o + 1),
        rest: be16(b, o + 2),
    };
    (p, o + prefix_space(plen))
}

pub fn put_prefix(out: &mut Vec<u8>, n: &Net, opts: u8, rest: u16) {
    let mut a = [0u8; 16];
    match n {
        Net::Ip4(p) => a[..4].copy_from_slice(&p.addr().octets()),
        Net::Ip6(p) => a.copy_from_slice(&p.addr().octets()),
        _ => {}
    }
    let l = n.plen();
    out.extend_from_slice(&[l, opts]);
    out.extend_from_slice(&rest.to_be_bytes());
    out.extend_from_slice(&a[..prefix_space(l) - 4]);
}

/// v3 里 16 字节的地址;RFC 5838 的 IPv4 地址放在最前 4 字节。
pub fn get_addr(b: &[u8], o: usize, af: Af) -> IpAddr {
    let w: Vec<u32> = (0..4).map(|i| be32(b, o + 4 * i)).collect();
    match af {
        Af::Ip4 => IpAddr::V4(w[0].into()),
        Af::Ip6 => {
            let v = w.iter().fold(0u128, |a, x| a << 32 | *x as u128);
            IpAddr::V6(v.into())
        }
    }
}

pub fn put_addr(out: &mut Vec<u8>, a: IpAddr) {
    match a {
        IpAddr::V4(a) => {
            out.extend_from_slice(&a.octets());
            out.extend_from_slice(&[0; 12]);
        }
        IpAddr::V6(a) => out.extend_from_slice(&a.octets()),
    }
}

fn net4(a: u32, mask: u32) -> Option<Net> {
    Prefix4::masked(Ipv4Addr::from(a & mask), masklen(mask)?).map(Net::Ip4)
}

/// Network-LSA(v2)与各种带掩码的 LSA 的网段。
pub fn net_from_mask(id: u32, mask: u32) -> Option<Net> {
    net4(id, mask)
}

/// 网络汇总 LSA:网段、前缀选项、开销。
pub fn parse_sum_net(v2: bool, af: Af, h: &LsaHdr, b: &[u8]) -> (Prefix, u32) {
    if v2 {
        let p = Prefix {
            net: net4(h.id, be32(b, 0)),
            opts: if h.options() as u32 & OPT_DN != 0 {
                PX_DN
            } else {
                0
            },
            rest: 0,
        };
        (p, be32(b, 4) & METRIC_MASK)
    } else {
        (get_prefix(b, 4, af).0, be32(b, 0) & METRIC_MASK)
    }
}

/// 路由器汇总 LSA:目标路由器、开销、选项。
pub fn parse_sum_rt(v2: bool, h: &LsaHdr, b: &[u8]) -> (u32, u32, u32) {
    if v2 {
        (h.id, be32(b, 4) & METRIC_MASK, 0)
    } else {
        (
            be32(b, 8),
            be32(b, 4) & METRIC_MASK,
            be32(b, 0) & OPTIONS_MASK,
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ext {
    pub net: Option<Net>,
    pub opts: u8,
    pub metric: u32,
    pub ebit: bool,
    /// 转发地址;没有为 `None`。
    pub fwaddr: Option<IpAddr>,
    pub tag: u32,
    pub propagate: bool,
    pub down: bool,
}

pub fn parse_ext(v2: bool, af: Af, h: &LsaHdr, b: &[u8]) -> Ext {
    if v2 {
        let m = be32(b, 4);
        let fw = be32(b, 8);
        let o = h.options() as u32;
        Ext {
            net: net4(h.id, be32(b, 0)),
            opts: 0,
            metric: m & METRIC_MASK,
            ebit: m & EXT2_EBIT != 0,
            fwaddr: (fw != 0).then(|| IpAddr::V4(fw.into())),
            tag: be32(b, 12),
            propagate: o & OPT_P != 0,
            down: o & OPT_DN != 0,
        }
    } else {
        let m = be32(b, 0);
        let (p, mut o) = get_prefix(b, 4, af);
        let mut fwaddr = None;
        if m & EXT3_FBIT != 0 {
            fwaddr = Some(get_addr(b, o, af));
            o += 16;
        }
        Ext {
            net: p.net,
            opts: p.opts,
            metric: m & METRIC_MASK,
            ebit: m & EXT3_EBIT != 0,
            fwaddr,
            tag: if m & EXT3_TBIT != 0 { be32(b, o) } else { 0 },
            propagate: p.opts & PX_P != 0,
            down: p.opts & PX_DN != 0,
        }
    }
}

/// Prefix-LSA 的头:引用的类型、编号、路由器。
pub fn prefix_ref(b: &[u8]) -> (u16, u32, u32) {
    (be16(b, 2), be32(b, 4), be32(b, 8))
}

/// Prefix-LSA 里的前缀。
pub fn prefix_list(b: &[u8], af: Af) -> impl Iterator<Item = Prefix> + '_ {
    let mut o = 12;
    (0..be16(b, 0)).map(move |_| {
        let (p, n) = get_prefix(b, o, af);
        o = n;
        p
    })
}

/// Link-LSA 里的前缀,连同原始字节。
pub fn link_prefixes(b: &[u8]) -> impl Iterator<Item = &[u8]> + '_ {
    let mut o = 24;
    let mut left = be32(b, 20);
    std::iter::from_fn(move || {
        if left == 0 {
            return None;
        }
        left -= 1;
        let n = o + prefix_space(u8at(b, o));
        let r = b.get(o..n)?;
        o = n;
        Some(r)
    })
}

/// 在 TLV 列表里找一项,返回 (长度, 第一个字)。
pub fn tlv(b: &[u8], t: u16) -> Option<(u16, u32)> {
    let mut o = 0;
    while o + 4 <= b.len() {
        let l = be16(b, o + 2);
        if be16(b, o) == t {
            return Some((l, be32(b, o + 4)));
        }
        o += 4 + (l as usize).div_ceil(4) * 4;
    }
    None
}

fn valid_tlvs(b: &[u8]) -> bool {
    let mut o = 0;
    while o < b.len() {
        if o + 4 > b.len() {
            return false;
        }
        o += 4 + (be16(b, o + 2) as usize).div_ceil(4) * 4;
    }
    o == b.len()
}

fn valid_pxlist(b: &[u8], count: u32, mut o: usize) -> bool {
    for _ in 0..count {
        if o + 4 > b.len() || b[o] > 128 {
            return false;
        }
        o += prefix_space(b[o]);
    }
    o == b.len()
}

/// 正文结构是否合法(`lsa_validate()`)。长度已知是 4 的倍数。
pub fn validate(v2: bool, ty: u16, b: &[u8]) -> bool {
    match (v2, ty) {
        (_, T_NET) => b.len() >= 4,
        (_, T_GR) => valid_tlvs(b),
        (_, T_RI_LINK | T_RI_AREA | T_RI_AS) => true,
        (true, T_OPAQUE_LINK | T_OPAQUE_AREA | T_OPAQUE_AS) => true,
        (true, T_RT) => {
            if b.len() < 4 {
                return false;
            }
            let (mut o, mut n) = (4, 0);
            while o < b.len() {
                if o + 12 > b.len() || !(L_PTP..=L_VLNK).contains(&b[o + 8]) {
                    return false;
                }
                o += 12 + 4 * b[o + 9] as usize;
                n += 1;
            }
            o == b.len() && be32(b, 0) & 0xffff == n
        }
        // 只认第一个 TOS 0 的项,其余忽略
        (true, T_SUM_NET | T_SUM_RT) => b.len() >= 8 && b[4] == 0,
        (true, T_EXT | T_NSSA) => b.len() >= 16 && b[4] & 0x7f == 0,
        (true, _) => false,
        (false, T_RT) => {
            b.len() >= 4
                && (b.len() - 4).is_multiple_of(16)
                && b[4..]
                    .as_chunks::<16>()
                    .0
                    .iter()
                    .all(|l| matches!(l[0], L_PTP | L_NET | L_VLNK))
        }
        (false, T_SUM_NET) => b.len() >= 8 && b[4] <= 128 && b.len() == 4 + prefix_space(b[4]),
        (false, T_SUM_RT) => b.len() == 12,
        (false, T_EXT | T_NSSA) => {
            if b.len() < 8 || b[4] > 128 {
                return false;
            }
            let m = be32(b, 0);
            let mut l = 4 + prefix_space(b[4]);
            l += if m & EXT3_FBIT != 0 { 16 } else { 0 };
            l += if m & EXT3_TBIT != 0 { 4 } else { 0 };
            l += if be16(b, 6) != 0 { 4 } else { 0 };
            b.len() == l
        }
        (false, T_LINK) => b.len() >= 24 && valid_pxlist(b, be32(b, 20), 24),
        (false, T_PREFIX) => b.len() >= 12 && valid_pxlist(b, be16(b, 0) as u32, 12),
        (false, _) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbird_bfd::util::Rng;

    fn hdr(len: usize) -> LsaHdr {
        LsaHdr {
            age: 1,
            type_raw: 0x0201,
            id: 0xc000_0201,
            rt: 0xc000_0201,
            sn: ZEROSEQ + 1,
            checksum: 0,
            length: (HDR + len) as u16,
        }
    }

    #[test]
    fn checksum_round_trip() {
        let mut r = Rng(1);
        for n in 0..300 {
            let body: Vec<u8> = (0..n * 4).map(|_| r.next_u32() as u8).collect();
            let mut h = hdr(body.len());
            h.checksum = checksum(&h, &body);
            assert_ne!(h.checksum, 0);
            let mut b = h.bytes().to_vec();
            b.extend(&body);
            assert!(verify_checksum(&b));
            b[0] = 77; // age 不参与
            assert!(verify_checksum(&b));
            let i = 2 + r.below(b.len() as u32 - 2) as usize;
            b[i] ^= 1 + r.below(253) as u8;
            assert!(!verify_checksum(&b));
        }
    }

    #[test]
    fn ordering() {
        let a = hdr(0);
        let mut b = a;
        assert_eq!(compare(&a, &b), Cmp::Same);
        b.sn += 1;
        assert_eq!(compare(&b, &a), Cmp::Newer);
        b = a;
        b.age = MAXAGE;
        assert_eq!(compare(&b, &a), Cmp::Newer);
        b.age = 1000;
        assert_eq!(compare(&b, &a), Cmp::Older);
        b.sn = MAXSEQ;
        assert_eq!(compare(&b, &a), Cmp::Newer);
    }

    #[test]
    fn v2_type_mapping() {
        let f = |t, id| type_domain(true, t, id, 7, 9);
        assert_eq!(f(1, 0), (T_RT, 9));
        assert_eq!(f(5, 0), (T_EXT, 0));
        assert_eq!(f(9, 3 << 24), (T_GR, 7));
        assert_eq!(f(10, 4 << 24), (T_RI_AREA, 9));
        assert_eq!(f(10, 1 << 24), (T_OPAQUE_AREA, 9));
        assert_eq!(f(6, 0).0, 0);
        assert_eq!(type_domain(false, 0x2345, 0, 7, 9), (0x0345, 7));
        assert_eq!(type_domain(false, 0xa345, 0, 7, 9), (0xa345, 9));
    }

    #[test]
    fn prefixes_round_trip() {
        for s in [
            "2001:db8::/32",
            "::/0",
            "2001:db8:1:2::/64",
            "2001:db8::1/128",
        ] {
            let (a, l) = s.split_once('/').unwrap();
            let n = Net::Ip6(Prefix6::new(a.parse().unwrap(), l.parse().unwrap()).unwrap());
            let mut v = vec![];
            put_prefix(&mut v, &n, 2, 10);
            assert_eq!(v.len(), prefix_space(n.plen()));
            let (p, o) = get_prefix(&v, 0, Af::Ip6);
            assert_eq!((p.net, p.opts, p.rest, o), (Some(n), 2, 10, v.len()));
        }
    }

    /// 任意正文:先检查再解析,都不得 panic;通过检查的不得读越界(越界会读成 0,这里只看不崩)。
    #[test]
    fn random_bodies() {
        let types = [
            T_RT, T_NET, T_SUM_NET, T_SUM_RT, T_EXT, T_NSSA, T_LINK, T_PREFIX, T_GR, T_RI_AREA,
            0x1234,
        ];
        let mut r = Rng(5);
        let mut valid = [0; 11];
        for _ in 0..if cfg!(debug_assertions) {
            40_000
        } else {
            400_000
        } {
            let n = r.below(16) as usize * 4;
            let mut b: Vec<u8> = (0..n).map(|_| r.next_u32() as u8).collect();
            // 让小数值多一些,更容易通过检查
            for x in b.iter_mut() {
                match r.below(8) {
                    0..=4 => *x = 0,
                    5 | 6 => *x %= 5,
                    _ => {}
                }
            }
            for (i, t) in types.iter().enumerate() {
                let v2 = r.below(2) == 0;
                valid[i] += validate(v2, *t, &b) as u32;
                let h = hdr(n);
                rt_links(v2, &b).for_each(drop);
                net_routers(&b).for_each(drop);
                link_prefixes(&b).for_each(drop);
                tlv(&b, GR_PERIOD);
                for af in [Af::Ip4, Af::Ip6] {
                    prefix_list(&b, af).take(70000).for_each(drop);
                    parse_ext(v2, af, &h, &b);
                    parse_sum_net(v2, af, &h, &b);
                }
                parse_sum_rt(v2, &h, &b);
                if i > 0 {
                    break;
                }
            }
        }
        assert!(valid[0] > 0);
    }
}
