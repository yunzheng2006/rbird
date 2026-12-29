//! UPDATE 的解析与生成(参照 `packets.c`、`attrs.c`)。
//!
//! 容错按 RFC 7606 和 BIRD 的做法:单个属性坏了丢属性或把路由当撤销处理,
//! 只有边界本身不可信时才断会话。

use crate::af::Af;
use crate::aspath;
use crate::attrs::*;
use crate::config::BgpConfig;
use rbird_bgp_types::attr::*;
use rbird_core::flow::{flows, Flow, FlowPin};
use rbird_core::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub fn be16(d: &[u8], at: usize) -> Option<u16> {
    d.get(at..at + 2)?.try_into().ok().map(u16::from_be_bytes)
}
pub fn be32(d: &[u8], at: usize) -> Option<u32> {
    d.get(at..at + 4)?.try_into().ok().map(u32::from_be_bytes)
}

/// 会话里影响解析的部分。
#[derive(Clone, Debug)]
pub struct Ctx {
    pub as4: bool,
    pub local_as: u32,
    pub public_as: u32,
    pub remote_as: u32,
    pub local_id: u32,
    /// 只在邻居是反射客户端时非 0。
    pub rr_cluster_id: u32,
}

/// 一条 UPDATE(连报文头)是哪个地址族的,只粗看一眼,不查对错;看不出来返回 `None`。
pub fn family(m: &[u8]) -> Option<Af> {
    let b = m.get(19..)?;
    let (gone, len) = (be16(b, 0)?, be16(b, 2)? as usize);
    let mut a = b.get(4..)?;
    // 有 IPv4 的撤销或发布,或者是 IPv4 的 End-of-RIB
    if gone != 0 || len < a.len() || len == 0 {
        return Some(Af::IPV4);
    }
    while let [flags, code, rest @ ..] = a {
        let (n, body) = match flags & EXT_LEN {
            0 => (*rest.first()? as usize, rest.get(1..)?),
            _ => (be16(rest, 0)? as usize, rest.get(2..)?),
        };
        if matches!(*code, MP_REACH | MP_UNREACH) {
            return body
                .get(..n)
                .and_then(|b| Some(Af::new(be16(b, 0)?, *b.get(2)?)));
        }
        a = body.get(n..)?;
    }
    None
}

/// 解析一条 UPDATE 的结果。切片都指向原报文。
#[derive(Default, Debug)]
pub struct Update<'a> {
    /// `None`:没有要发布的路由,或者整条按撤销处理。
    pub attrs: Option<ExtAttrs>,
    /// 因为错误而转成撤销(要记日志);因环路而撤销时为假。
    pub err_withdraw: bool,
    /// 出现过 AIGP,哪怕因为格式不对已经丢掉。
    pub aigp_seen: bool,
    pub ip_unreach: &'a [u8],
    pub ip_reach: &'a [u8],
    pub ip_next_hop: &'a [u8],
    pub mp_unreach: Option<(Af, &'a [u8])>,
    /// 地址族、下一跳、前缀。
    pub mp_reach: Option<(Af, &'a [u8], &'a [u8])>,
    /// End-of-RIB。
    pub eor: Option<Af>,
}

/// 解析用的缓冲,由会话留着反复用。
#[derive(Default, Debug)]
pub struct Scratch {
    to: ExtBuilder,
    words: Vec<u32>,
}

struct Decoder<'c, 'a, 'l> {
    c: &'c Ctx,
    cf: &'c BgpConfig,
    log: &'l mut Vec<String>,
    seen: [u64; 4],
    u: Update<'a>,
    s: &'l mut Scratch,
}

/// 解析报文体(不含 19 字节头)。`Err` 是 UPDATE 错误子码,会话要发 NOTIFICATION 断开。
/// 丢弃属性、转撤销的原因写进 `log`。
pub fn decode<'a>(
    c: &Ctx,
    cf: &BgpConfig,
    body: &'a [u8],
    log: &mut Vec<String>,
    s: &mut Scratch,
) -> Result<Update<'a>, u8> {
    let mut u = Update::default();
    let wl = be16(body, 0).ok_or(1u8)? as usize;
    u.ip_unreach = body.get(2..2 + wl).ok_or(1u8)?;
    let al = be16(body, 2 + wl).ok_or(1u8)? as usize;
    let attrs = body.get(4 + wl..4 + wl + al).ok_or(1u8)?;
    u.ip_reach = &body[4 + wl + al..];

    let mut d = Decoder {
        c,
        cf,
        log,
        seen: [0; 4],
        u,
        s,
    };
    if al > 0 {
        // 上一条中途出错可能留了东西
        let _ = d.s.to.finish();
        d.attributes(attrs)?;
    }
    let mut u = d.u;
    if u.ip_unreach.is_empty() && u.ip_reach.is_empty() {
        if al == 0 {
            u.eor = Some(Af::IPV4);
        } else if al < 8 && u.mp_reach.is_none_or(|r| r.2.is_empty()) {
            u.eor = u.mp_unreach.filter(|x| x.1.is_empty()).map(|x| x.0);
        }
    }
    Ok(u)
}

/// 单个属性的处理结果。
enum Bad {
    Discard(String),
    Withdraw(String),
    Fatal(u8),
}
use Bad::*;

fn bad_len(name: &str, len: usize) -> String {
    format!("Malformed {name} attribute - invalid length ({len})")
}
fn u32_attr(name: &str, d: &[u8]) -> Result<u32, Bad> {
    match d.try_into() {
        Ok(b) => Ok(u32::from_be_bytes(b)),
        Err(_) => Err(Withdraw(bad_len(name, d.len()))),
    }
}

impl<'a> Decoder<'_, 'a, '_> {
    fn has_reach(&self) -> bool {
        !self.u.ip_reach.is_empty() || self.u.mp_reach.is_some_and(|r| !r.2.is_empty())
    }

    fn attributes(&mut self, data: &'a [u8]) -> Result<(), u8> {
        let mut d = data;
        while !d.is_empty() {
            let at = data.len() - d.len();
            let split = (|| {
                let flags = *d.first()?;
                let ty = *d.get(1)?;
                let (len, h) = if flags & EXT_LEN != 0 {
                    (be16(d, 2)? as usize, 4)
                } else {
                    (*d.get(2)? as usize, 3)
                };
                Some((flags, ty, len, h))
            })();
            let Some((flags, ty, len, h)) = split else {
                // BIRD 报的是读到哪里为止的位置
                let used = d.len().min(2) & !1;
                return self.framing(0, d.len() - used, at + used);
            };
            let Some(body) = d.get(h..h + len) else {
                return self.framing(len, d.len() - h, at + h);
            };
            match self.attribute(ty, flags, body) {
                Ok(()) => {}
                Err(Discard(m)) => self.log.push(m),
                Err(Withdraw(m)) => {
                    self.log.push(m);
                    self.u.err_withdraw = true;
                }
                Err(Fatal(c)) => return Err(c),
            }
            d = &d[h + len..];
        }
        self.u.aigp_seen = self.seen(AIGP);
        if self.u.err_withdraw {
            return self.withdraw();
        }
        if !self.has_reach() {
            return Ok(());
        }
        for (t, name) in [
            (ORIGIN, "ORIGIN"),
            (AS_PATH, "AS_PATH"),
            (NEXT_HOP, "NEXT_HOP"),
        ] {
            if !self.seen(t) && (t != NEXT_HOP || !self.u.ip_reach.is_empty()) {
                self.log.push(format!("Missing mandatory {name} attribute"));
                return self.withdraw();
            }
        }
        // 看的是"出现过",不是"收下了":外部邻居给的 LOCAL_PREF 被丢弃时也不补默认值,同 BIRD
        if !self.seen(LOCAL_PREF) {
            let v = AttrRef::U32(self.cf.default_local_pref);
            self.s.to.push(code(LOCAL_PREF), flags(LOCAL_PREF, 0), v);
        }
        // 下一跳一起放进去,免得之后为它整块重建。两处都带前缀时(几乎没有)由会话分别改
        let nh = match self.u.mp_reach {
            // RFC 8955 4:flowspec 带来的下一跳不看
            Some((af, _, d)) if !d.is_empty() && self.u.ip_reach.is_empty() && af.is_flow() => None,
            Some((af, nh, d)) if !d.is_empty() && self.u.ip_reach.is_empty() => {
                crate::labeled::decode_next_hop(af, nh)
            }
            _ => decode_next_hop(self.u.ip_next_hop),
        };
        if let Some(nh) = nh {
            let to = &mut self.s.to;
            to.push(code(NEXT_HOP), flags(NEXT_HOP, 0), nh.into());
        }
        let mut to = self.s.to.finish();
        if !self.c.as4 {
            as4_reconstruct(&mut to);
        }
        if !self.looped(&to) {
            self.u.attrs = Some(to);
        }
        Ok(())
    }
    fn seen(&self, t: u8) -> bool {
        self.seen[t as usize / 64] >> (t % 64) & 1 != 0
    }

    fn framing(&mut self, alen: usize, left: usize, at: usize) -> Result<(), u8> {
        self.log.push(format!(
            "Malformed attribute list - framing error ({alen}/{left}) at {at}"
        ));
        self.withdraw()
    }
    /// RFC 7606 5.2:连前缀都没看到的错误没法转撤销,只能断会话。
    fn withdraw(&mut self) -> Result<(), u8> {
        if !self.has_reach() {
            return Err(1);
        }
        self.u.err_withdraw = true;
        Ok(())
    }

    /// 环路的路由按撤销处理,不记日志。
    fn looped(&self, t: &ExtAttrs) -> bool {
        let c = self.c;
        if let (Some(p), Some(n)) = (t.path(), self.cf.allow_local_as) {
            let n = n as usize + 1;
            if aspath::contains(p, c.local_as, n)
                || (c.public_as != c.local_as && aspath::contains(p, c.public_as, n))
            {
                return true;
            }
        }
        (self.cf.is_internal() && t.u32(ORIGINATOR_ID) == Some(c.local_id))
            || (self.cf.rr_client
                && t.clist(CLUSTER_LIST)
                    .is_some_and(|l| l.contains(&c.rr_cluster_id)))
    }

    fn attribute(&mut self, ty: u8, wire: u8, d: &'a [u8]) -> Result<(), Bad> {
        let (w, b) = (ty as usize / 64, 1u64 << (ty % 64));
        if self.seen[w] & b != 0 {
            return Err(match ty {
                MP_REACH | MP_UNREACH => Fatal(1),
                _ => Discard(format!("Discarding duplicate attribute (code {ty})")),
            });
        }
        self.seen[w] |= b;

        let conflict = |f: u8| (wire ^ f) & (OPTIONAL | TRANSITIVE) != 0;
        let Some((name, std)) = known(ty) else {
            if wire & OPTIONAL == 0 {
                return Err(Withdraw(format!(
                    "Unknown attribute (code {ty}) - conflicting flags ({wire:02x})"
                )));
            }
            let f = wire & (OPTIONAL | TRANSITIVE | PARTIAL);
            self.s
                .to
                .push(code(ty), AttrFlags(f as u16), AttrRef::Opaque(d));
            return Ok(());
        };
        if conflict(std) && ty != AIGP {
            return Err(Withdraw(format!(
                "Malformed {name} attribute - conflicting flags ({wire:02x})"
            )));
        }

        let cf = self.cf;
        let internal = cf.is_internal();
        let interior = cf.is_interior();
        let ebgp = |n: &str| {
            Discard(format!(
                "Discarding {n} attribute received from EBGP neighbor"
            ))
        };
        let as4_only = |n: &str| {
            Discard(format!(
                "Discarding {n} attribute received from AS4-aware neighbor"
            ))
        };
        let list = |n: &str, unit: usize| {
            if d.is_empty() || !d.len().is_multiple_of(unit) {
                Err(Withdraw(bad_len(n, d.len())))
            } else {
                Ok(())
            }
        };
        let mut push = |v: AttrRef<'_>| {
            self.s.to.push(code(ty), flags(ty, wire), v);
            Ok(())
        };
        let words = &mut self.s.words;
        let read = |v: &mut Vec<u32>| {
            v.clear();
            v.extend(d.as_chunks::<4>().0.iter().map(|x| u32::from_be_bytes(*x)));
        };

        match ty {
            ORIGIN => match d {
                [v @ 0..=2] => push(AttrRef::U32(*v as u32)),
                [v] => Err(Withdraw(format!(
                    "Malformed ORIGIN attribute - invalid value ({v})"
                ))),
                _ => Err(Withdraw(bad_len("ORIGIN", d.len()))),
            },
            AS_PATH => {
                let bad = |e: &str| Withdraw(format!("Malformed AS_PATH attribute - {e}"));
                let size = if self.c.as4 { 4 } else { 2 };
                let confed = cf.confederation != 0 && interior;
                aspath::validate(d, size, cf.allow_as_sets, confed).map_err(|e| bad(&e))?;
                let wide;
                let p = if self.c.as4 {
                    d
                } else {
                    wide = aspath::from_16bit(d);
                    &wide
                };
                if interior && !internal && p.first() != Some(&aspath::CONFED_SEQUENCE) {
                    return Err(bad("missing initial AS_CONFED_SEQUENCE"));
                }
                let first = aspath::segments(p)
                    .next()
                    .filter(|s| !s.is_set())
                    .and_then(|s| s.asns().next());
                if !internal && cf.enforce_first_as && first != Some(self.c.remote_as) {
                    // 拼写与 BIRD 一致
                    return Err(bad("First AS differs from neigbor AS"));
                }
                push(AttrRef::AsPath(p))
            }
            NEXT_HOP => {
                if d.len() != 4 {
                    return Err(Withdraw(bad_len("NEXT_HOP", d.len())));
                }
                self.u.ip_next_hop = d;
                Ok(())
            }
            MED => push(AttrRef::U32(u32_attr("MULTI_EXIT_DISC", d)?)),
            LOCAL_PREF => {
                if !interior && !cf.allow_local_pref {
                    return Err(ebgp("LOCAL_PREF"));
                }
                push(AttrRef::U32(u32_attr("LOCAL_PREF", d)?))
            }
            ATOMIC_AGGR => {
                if !d.is_empty() {
                    return Err(Discard(bad_len("ATOMIC_AGGR", d.len())));
                }
                push(AttrRef::Opaque(&[]))
            }
            AGGREGATOR => match (self.c.as4, d) {
                (true, d) if d.len() == 8 => push(AttrRef::Opaque(d)),
                (false, &[a, b, i, j, k, l]) => push(AttrRef::Opaque(&[0, 0, a, b, i, j, k, l])),
                _ => Err(Discard(bad_len("AGGREGATOR", d.len()))),
            },
            COMMUNITY => {
                list("COMMUNITY", 4)?;
                read(words);
                push(AttrRef::Clist(words))
            }
            ORIGINATOR_ID => {
                if !internal {
                    return Err(ebgp("ORIGINATOR_ID"));
                }
                push(AttrRef::RouterId(RouterId(u32_attr("ORIGINATOR_ID", d)?)))
            }
            CLUSTER_LIST => {
                if !internal {
                    return Err(ebgp("CLUSTER_LIST"));
                }
                list("CLUSTER_LIST", 4)?;
                read(words);
                push(AttrRef::Clist(words))
            }
            MP_REACH => {
                let &[a, b, safi, nl, ref rest @ ..] = d else {
                    return Err(Fatal(9));
                };
                let nl = nl as usize;
                if rest.len() < nl + 1 {
                    return Err(Fatal(9));
                }
                let af = Af::new(u16::from_be_bytes([a, b]), safi);
                self.u.mp_reach = Some((af, &rest[..nl], &rest[nl + 1..]));
                Ok(())
            }
            MP_UNREACH => {
                let &[a, b, safi, ref nlri @ ..] = d else {
                    return Err(Fatal(9));
                };
                self.u.mp_unreach = Some((Af::new(u16::from_be_bytes([a, b]), safi), nlri));
                Ok(())
            }
            EXT_COMMUNITY => {
                list("EXT_COMMUNITY", 8)?;
                read(words);
                push(AttrRef::Eclist(EcSlice::Packed(words.as_chunks::<2>().0)))
            }
            AS4_PATH => {
                if self.c.as4 {
                    return Err(as4_only("AS4_PATH"));
                }
                if d.len() < 6 {
                    return Err(Discard(bad_len("AS4_PATH", d.len())));
                }
                aspath::validate(d, 4, cf.allow_as_sets, true)
                    .map_err(|e| Discard(format!("Malformed AS4_PATH attribute - {e}")))?;
                if aspath::contains_confed(d) {
                    self.log
                        .push("Discarding AS_CONFED* segment from AS4_PATH attribute".into());
                    push(AttrRef::AsPath(&aspath::strip_confed(d)))
                } else {
                    push(AttrRef::AsPath(d))
                }
            }
            AS4_AGGREGATOR => {
                if self.c.as4 {
                    return Err(as4_only("AS4_AGGREGATOR"));
                }
                if d.len() != 8 {
                    return Err(Discard(bad_len("AS4_AGGREGATOR", d.len())));
                }
                push(AttrRef::Opaque(d))
            }
            AIGP => {
                if conflict(std) {
                    return Err(Discard(format!(
                        "Malformed AIGP attribute - conflicting flags ({wire:02x})"
                    )));
                }
                aigp_check(d).map_err(|e| Discard(format!("Malformed AIGP attribute - {e}")))?;
                push(AttrRef::Opaque(d))
            }
            LARGE_COMMUNITY => {
                list("LARGE_COMMUNITY", 12)?;
                read(words);
                push(AttrRef::Lclist(words.as_chunks::<3>().0))
            }
            OTC => push(AttrRef::U32(u32_attr("OTC", d)?)),
            // 文字与 BIRD 相同
            MPLS_LABEL_STACK => Err(Discard("Discarding received attribute #0".into())),
            _ => Ok(()),
        }
    }
}

fn aigp_check(data: &[u8]) -> Result<(), String> {
    let mut d = data;
    while !d.is_empty() {
        let at = data.len() - d.len();
        let bad = |s: &str, v: usize| Err(format!("{s} ({v}) at {at}"));
        let Some(plen) = be16(d, 1).map(usize::from) else {
            return bad("TLV framing error", d.len());
        };
        if d.len() < plen {
            return bad("TLV framing error", plen);
        }
        if plen < 3 {
            return bad("Bad TLV length", plen);
        }
        if d[0] == 1 && plen != 11 {
            return bad("Bad AIGP TLV length", plen);
        }
        d = &d[plen..];
    }
    Ok(())
}

/// 从 2 字节会话收到的属性里还原 4 字节 ASN(RFC 6793 4.2.3)。
fn as4_reconstruct(a: &mut ExtAttrs) {
    let p4 = a.find(AS4_PATH).map(|e| e.value.to_value());
    let a4 = a.find(AS4_AGGREGATOR).map(|e| e.value.to_value());
    if p4.is_none() && a4.is_none() {
        return;
    }
    a.unset(code(AS4_PATH));
    a.unset(code(AS4_AGGREGATOR));
    if let (Some(e), Some(a4)) = (a.find(AGGREGATOR), a4) {
        // 被老设备重新聚合过,AS4_* 已经失效
        let old = matches!(e.value, AttrRef::Opaque(b) if be32(b, 0) == Some(aspath::AS_TRANS));
        if !old {
            return;
        }
        let f = e.flags;
        a.put(code(AGGREGATOR), f, a4.as_ref());
    }
    let (Some(e), Some(AttrValue::AsPath(p4))) = (a.find(AS_PATH), p4) else {
        return;
    };
    let AttrRef::AsPath(p2) = e.value else { return };
    if let Some(p) = aspath::merge_as4(p2, &p4) {
        let f = e.flags;
        a.put(code(AS_PATH), f, AttrRef::AsPath(&p));
    }
}

/// 取一条前缀。返回 add-path 编号和前缀;`Err` 是 UPDATE 错误子码。
pub fn next_nlri(d: &mut &[u8], v4: bool, add_path: bool) -> Result<(u32, Net), u8> {
    let mut id = 0;
    if add_path {
        if d.len() < 5 {
            return Err(1);
        }
        id = be32(d, 0).ok_or(1u8)?;
        *d = &d[4..];
    }
    let (&len, rest) = d.split_first().ok_or(1u8)?;
    let n = (len as usize).div_ceil(8);
    let body = rest.get(..n).ok_or(1u8)?;
    let net = if v4 {
        let mut b = [0u8; 4];
        b.get_mut(..n).ok_or(10u8)?.copy_from_slice(body);
        Prefix4::masked(Ipv4Addr::from(b), len).map(Net::Ip4)
    } else {
        let mut b = [0u8; 16];
        b.get_mut(..n).ok_or(10u8)?.copy_from_slice(body);
        Prefix6::masked(Ipv6Addr::from(b), len).map(Net::Ip6)
    };
    *d = &rest[n..];
    Ok((id, net.ok_or(10u8)?))
}

/// 取一条 flowspec 规则:(add-path 编号, 键, 替它占着的一份)。规则本身不对时带上原因。
///
/// `keep` 为假(撤销)时只认正在用着的,没见过的给 `Ok(None)`:不然对端光靠撤销就能把共用表灌满。
/// `keep` 为真时 `Ok(None)` 是编号用完了,报文本身没错。
#[allow(clippy::type_complexity)]
pub fn next_flow(
    d: &mut &[u8],
    v4: bool,
    add_path: bool,
    keep: bool,
) -> Result<Option<(u32, Net, FlowPin)>, Option<&'static str>> {
    let mut id = 0;
    if add_path {
        id = be32(d, 0).ok_or(None)?;
        *d = &d[4..];
    }
    let (f, n) = Flow::decode(d, !v4).map_err(|e| e.map(|b| b.0))?;
    *d = &d[n..];
    let net = match keep {
        true => f.into_net(),
        false => f.known(),
    };
    Ok(net.map(|(net, pin)| (id, net, pin)))
}

/// 一条前缀连同 add-path 编号最多占多少。flowspec 的规则另算,见 [`nlri_len`]。
pub const NLRI_MAX: usize = 4 + 1 + 32;

/// 这一条要占多少,最多。
pub fn nlri_len(net: &Net) -> usize {
    match net {
        Net::Flow4(_, id) | Net::Flow6(_, id) => 4 + flows().get(*id).map_or(0, |f| f.wire().len()),
        _ => NLRI_MAX,
    }
}

pub fn put_nlri(o: &mut Vec<u8>, id: Option<u32>, net: &Net) {
    if let Some(id) = id {
        o.extend_from_slice(&id.to_be_bytes());
    }
    let mut put = |len: u8, b: &[u8]| {
        o.push(len);
        o.extend_from_slice(&b[..(len as usize).div_ceil(8)]);
    };
    match net {
        Net::Ip4(p) => put(p.plen(), &p.bits().to_be_bytes()),
        Net::Ip6(p) => put(p.plen(), &p.bits().to_be_bytes()),
        Net::Flow4(_, id) | Net::Flow6(_, id) => {
            if let Some(f) = flows().get(*id) {
                o.extend_from_slice(f.wire());
            }
        }
        // 其余类型的通道在配置阶段就被拒绝了
        _ => {}
    }
}

/// 收到的地址统一成一种写法:IPv4 映射地址就是 IPv4。
fn canon(b: [u8; 16]) -> IpAddr {
    let a = Ipv6Addr::from(b);
    a.to_ipv4_mapped().map_or(IpAddr::V6(a), IpAddr::V4)
}
/// 解析下一跳字段。长度不对返回 `None`。
pub fn decode_next_hop(d: &[u8]) -> Option<Nh> {
    if let Ok(b) = <[u8; 4]>::try_from(d) {
        return Some(Nh {
            addr: IpAddr::V4(b.into()),
            ll: None,
        });
    }
    let (chunks, rest) = d.as_chunks::<16>();
    if !rest.is_empty() || !(1..=2).contains(&chunks.len()) {
        return None;
    }
    let addr = canon(chunks[0]);
    let ll = chunks.get(1).map(|c| Ipv6Addr::from(*c)).filter(is_ll);
    Some(match addr {
        // 两个都是本地链路时 BIRD 取第一个
        IpAddr::V6(a) if is_ll(&a) => Nh {
            addr: ZERO6,
            ll: Some(a),
        },
        IpAddr::V4(_) => Nh { addr, ll: None },
        _ => Nh { addr, ll },
    })
}
fn is_ll(a: &Ipv6Addr) -> bool {
    a.segments()[0] & 0xffc0 == 0xfe80
}

fn oct6(a: IpAddr) -> [u8; 16] {
    match a {
        IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
        IpAddr::V6(a) => a.octets(),
    }
}

/// MP_REACH 里的下一跳。
pub fn put_next_hop(o: &mut Vec<u8>, v4: bool, nh: Nh, fmt: crate::config::LlnhFormat) {
    use crate::config::LlnhFormat::*;
    if let (true, IpAddr::V4(a)) = (v4, nh.addr) {
        o.extend_from_slice(&a.octets());
        return;
    }
    let (mut first, mut second) = (nh.addr, nh.ll);
    if let (true, Some(l)) = (first.is_unspecified(), nh.ll) {
        match fmt {
            Native => {}
            Single => (first, second) = (IpAddr::V6(l), None),
            Double => first = IpAddr::V6(l),
        }
    }
    o.extend_from_slice(&oct6(first));
    if let Some(l) = second {
        o.extend_from_slice(&l.octets());
    }
}

/// 写属性(不含 MP_REACH)。`mp` 为真时不写 NEXT_HOP。返回下一跳留给 MP_REACH。
/// 超过 `max` 字节返回 `None`。
#[allow(clippy::option_option)]
pub fn put_attrs(
    o: &mut Vec<u8>,
    a: &ExtAttrs,
    as4: bool,
    mp: bool,
    max: usize,
) -> Option<Option<Nh>> {
    let start = o.len();
    let mut nh = None;
    for e in a.iter() {
        let Some(id) = id(e.code) else { continue };
        let f = e.flags.wire();
        // 先按 1 字节长度留头,少见的长属性写完再挪出一格
        let head = o.len();
        o.extend_from_slice(&[0; 3]);
        match (e.value, id) {
            (v, NEXT_HOP) => {
                nh = nh_get(v);
                match nh {
                    Some(Nh {
                        addr: IpAddr::V4(a),
                        ll: None,
                    }) if !mp => o.extend_from_slice(&a.octets()),
                    _ => {
                        o.truncate(head);
                        continue;
                    }
                }
            }
            (AttrRef::U32(v), ORIGIN) => o.push(v as u8),
            (AttrRef::U32(v) | AttrRef::Bitfield(v) | AttrRef::RouterId(RouterId(v)), _) => {
                o.extend_from_slice(&v.to_be_bytes())
            }
            (AttrRef::AsPath(p), AS_PATH) if !as4 => o.extend_from_slice(&aspath::to_16bit(p)),
            (AttrRef::AsPath(p), _) => o.extend_from_slice(p),
            (AttrRef::Opaque(b), AGGREGATOR) if !as4 && b.len() == 8 => {
                o.extend_from_slice(&b[2..])
            }
            (AttrRef::Opaque(b), _) => o.extend_from_slice(b),
            (AttrRef::Str(b), _) => o.extend_from_slice(b.as_bytes()),
            (AttrRef::Clist(l), _) => o.extend(l.iter().flat_map(|x| x.to_be_bytes())),
            (AttrRef::Eclist(l), _) => o.extend(l.iter().flat_map(|x| x.to_be_bytes())),
            (AttrRef::Lclist(l), _) => o.extend(l.iter().flatten().flat_map(|x| x.to_be_bytes())),
            (AttrRef::Ip(a) | AttrRef::NextHop(a, _), _) => o.extend_from_slice(&oct6(a)),
        }
        let n = o.len() - head - 3;
        let long = n >= 256;
        if o.len() - start + long as usize > max {
            o.truncate(start);
            return None;
        }
        if !long {
            o[head..head + 3].copy_from_slice(&[f & !EXT_LEN, id, n as u8]);
        } else {
            let [h, l] = (n as u16).to_be_bytes();
            o.insert(head, 0);
            o[head..head + 4].copy_from_slice(&[f | EXT_LEN, id, h, l]);
        }
    }
    Some(nh)
}
