//! 过滤器语言的语法(`filter/config.Y`)。

use super::lex::Tok;
use super::{CurFn, PResult, Parser, Scope, Symbol};
use crate::config::{FILTER_ACCEPT, FILTER_REJECT};
use crate::lang::flow::{self, ty, Flow};
use crate::lang::inst::{self, BinOp, Block, Case, Ea, EaKind, Inst, PmElem, Sa, K};
use crate::lang::net::{FNet, NetKind, Px};
use crate::lang::ops::EC_GENERIC;
use crate::lang::program::Site;
use crate::lang::program::Unit;
use crate::lang::set::Set;
use crate::lang::trie::Builder;
use crate::lang::value::{FType, Value, R};
use rbird_bgp_types::aspath::MaskItem;
use rbird_bgp_types::community as comm;
use rbird_core::net::Rd;
use rbird_core::{AttrCode, FilterId, Net, Prefix4, Prefix6, ProtoClass, TableId, Verdict};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::rc::Rc;
use std::sync::Arc;

type Item = (Value<'static>, Value<'static>);

/// 枚举常量。
pub fn enum_token(w: &str) -> Option<(FType, u32)> {
    let find = |t: FType, px: &str, first: u32, names: &[&str]| {
        let n = w.strip_prefix(px)?;
        let i = names.iter().position(|x| *x == n)?;
        Some((t, i as u32 + first))
    };
    if !w.starts_with(|c: char| c.is_ascii_uppercase()) {
        return None;
    }
    find(
        FType::EnumNetType,
        "NET_",
        1,
        &[
            "IP4", "IP6", "VPN4", "VPN6", "ROA4", "ROA6", "FLOW4", "FLOW6", "IP6_SADR", "MPLS",
            "ASPA",
        ],
    )
    .or_else(|| {
        let names = [
            "STATIC",
            "INHERIT",
            "DEVICE",
            "STATIC_DEVICE",
            "REDIRECT",
            "RIP",
            "OSPF",
            "OSPF_IA",
            "OSPF_EXT1",
            "OSPF_EXT2",
            "BGP",
            "PIPE",
            "BABEL",
            "RPKI",
            "PERF?",
            "L3VPN",
            "AGGREGATED",
        ];
        find(FType::EnumRts, "RTS_", 1, &names)
    })
    .or_else(|| {
        let names = [
            "HOST",
            "LINK",
            "SITE",
            "ORGANIZATION",
            "UNIVERSE",
            "UNDEFINED",
        ];
        find(FType::EnumScope, "SCOPE_", 0, &names)
    })
    .or_else(|| {
        let names = ["UNICAST", "BLACKHOLE", "UNREACHABLE", "PROHIBIT"];
        find(FType::EnumRtd, "RTD_", 1, &names)
    })
    .or_else(|| find(FType::EnumRoa, "ROA_", 0, &["UNKNOWN", "VALID", "INVALID"]))
    .or_else(|| {
        find(
            FType::EnumAspa,
            "ASPA_",
            0,
            &["UNKNOWN", "VALID", "INVALID"],
        )
    })
    .or_else(|| find(FType::EnumAf, "AF_", 1, &["IPV4", "IPV6"]))
    .or_else(|| {
        let names = ["NONE", "STATIC", "PREFIX", "AGGREGATE", "VRF"];
        find(FType::EnumMplsPolicy, "MPLS_POLICY_", 0, &names)
    })
    .or_else(|| {
        find(
            FType::EnumBgpOrigin,
            "ORIGIN_",
            0,
            &["IGP", "EGP", "INCOMPLETE"],
        )
    })
    .or_else(|| {
        find(
            FType::EnumRaPreference,
            "RA_PREF_",
            0,
            &["LOW", "MEDIUM", "HIGH"],
        )
    })
    // RA_PREF_* 的数值不是连续的
    .map(|(t, v)| {
        if t == FType::EnumRaPreference {
            (t, [0x18, 0x00, 0x08][v as usize])
        } else {
            (t, v)
        }
    })
}

/// 路由自身的字段。
fn static_attr(w: &str) -> Option<Sa> {
    Some(match w {
        "from" => Sa::From,
        "gw" => Sa::Gw,
        "net" => Sa::Net,
        "proto" => Sa::Proto,
        "source" => Sa::Source,
        "scope" => Sa::Scope,
        "dest" => Sa::Dest,
        "ifname" => Sa::Ifname,
        "ifindex" => Sa::Ifindex,
        "weight" => Sa::Weight,
        "preference" => Sa::Preference,
        "gw_mpls" => Sa::GwMpls,
        "gw_mpls_stack" => Sa::GwMplsStack,
        "onlink" => Sa::Onlink,
        _ => return None,
    })
}

/// 内核路由度量的编号(`RTAX_*`)。
fn rtax(w: &str) -> Option<u8> {
    Some(match w {
        "mtu" => 2,
        "window" => 3,
        "rtt" => 4,
        "rttvar" => 5,
        "ssthresh" | "sstresh" => 6,
        "cwnd" => 7,
        "advmss" => 8,
        "reordering" => 9,
        "hoplimit" => 10,
        "initcwnd" => 11,
        "rto_min" => 13,
        "initrwnd" => 14,
        "quickack" => 15,
        "congctl" => 16,
        "fastopen_no_cookie" => 17,
        _ => return None,
    })
}

/// 扩展属性(各协议的 `dynamic_attr`)。
fn dynamic_attr(w: &str) -> Option<Ea> {
    use EaKind as E;
    use FType as T;
    let ea = |c: AttrCode, kind, ty| {
        Some(Ea {
            code: c.0,
            kind,
            ty,
        })
    };
    let raw = |class: u16, id: u16| AttrCode(class << 8 | id);
    let int = |c| ea(c, E::Int, T::Int);
    match w {
        "igp_metric" => int(AttrCode::IGP_METRIC),
        "aspa_providers" => ea(raw(0, 4), E::Clist, T::Clist),
        "mpls_label" => int(AttrCode::MPLS_LABEL),
        "mpls_policy" => ea(AttrCode::MPLS_POLICY, E::Int, T::EnumMplsPolicy),
        "mpls_class" => int(AttrCode::MPLS_CLASS),
        "bgp_origin" => ea(AttrCode::BGP_ORIGIN, E::Int, T::EnumBgpOrigin),
        "bgp_path" => ea(AttrCode::BGP_AS_PATH, E::Path, T::Path),
        "bgp_next_hop" => ea(AttrCode::BGP_NEXT_HOP, E::Ip, T::Ip),
        "bgp_med" => int(AttrCode::BGP_MED),
        "bgp_local_pref" => int(AttrCode::BGP_LOCAL_PREF),
        "bgp_atomic_aggr" => ea(AttrCode::BGP_ATOMIC_AGGR, E::Opaque, T::EnumEmpty),
        "bgp_aggregator" => ea(AttrCode::BGP_AGGREGATOR, E::Opaque, T::EnumEmpty),
        "bgp_community" => ea(AttrCode::BGP_COMMUNITY, E::Clist, T::Clist),
        "bgp_originator_id" => ea(AttrCode::BGP_ORIGINATOR_ID, E::RouterId, T::Quad),
        "bgp_cluster_list" => ea(AttrCode::BGP_CLUSTER_LIST, E::Clist, T::Clist),
        "bgp_ext_community" => ea(AttrCode::BGP_EXT_COMMUNITY, E::Eclist, T::Eclist),
        "bgp_aigp" => ea(AttrCode::BGP_AIGP, E::Opaque, T::EnumEmpty),
        "bgp_large_community" => ea(AttrCode::BGP_LARGE_COMMUNITY, E::Lclist, T::Lclist),
        "bgp_otc" => int(AttrCode::BGP_OTC),
        "ospf_metric1" => int(AttrCode::OSPF_METRIC1),
        "ospf_metric2" => int(AttrCode::OSPF_METRIC2),
        "ospf_tag" => int(AttrCode::OSPF_TAG),
        "ospf_router_id" => ea(AttrCode::OSPF_ROUTER_ID, E::RouterId, T::Quad),
        "krt_source" => int(AttrCode::KRT_SOURCE),
        "krt_metric" => int(AttrCode::KRT_METRIC),
        "krt_prefsrc" => ea(AttrCode::KRT_PREFSRC, E::Ip, T::Ip),
        "krt_realm" => int(AttrCode::KRT_REALM),
        "krt_scope" => int(AttrCode::KRT_SCOPE),
        // RIP、Babel、RAdv 不支持,但它们的属性在别的协议的过滤器里也可以写
        "rip_metric" => int(raw(15, 0)),
        "rip_tag" => int(raw(15, 1)),
        "babel_metric" => int(raw(2, 0)),
        "ra_preference" => ea(raw(14, 0), E::Int, T::EnumRaPreference),
        "ra_lifetime" => int(raw(14, 1)),
        _ => {
            let k = w.strip_prefix("krt_")?;
            let base = AttrCode::KRT_METRICS.0;
            if let Some(f) = k.strip_prefix("feature_") {
                let bit = match f {
                    "ecn" => 0,
                    "allfrag" => 3,
                    _ => return None,
                };
                return ea(AttrCode(base + 12), E::Bit(bit), T::Bool);
            }
            if let Some(l) = k.strip_prefix("lock_") {
                return ea(AttrCode(base + 1), E::Bit(rtax(l)?), T::Bool);
            }
            let id = rtax(k)?;
            let c = AttrCode(base + id as u16);
            if k == "congctl" {
                ea(c, E::String, T::String)
            } else {
                int(c)
            }
        }
    }
}
const _: () = assert!(ProtoClass::Bgp as u8 == 4);

/// 能写在 `x.` 前面、也能赋值的东西。
#[derive(Clone)]
enum LVal {
    Var(FType, u8),
    Sa(Sa),
    Ea(Ea),
}

/// 集合元素括号里的一格。
enum Comp {
    Star,
    One(Inst),
    Range(u32, u32),
}

impl Parser<'_> {
    // ---- 作用域与槽 ----

    pub(super) fn push_scope(&mut self, block: bool) {
        self.scopes.push(Scope {
            block,
            ..Scope::default()
        });
    }
    /// 新变量的槽号(`f_new_var`):本层已用的加上同一栈帧里外层已用的。
    fn new_slot(&mut self) -> PResult<u8> {
        let mut i = self.scopes.len() - 1;
        let mut off = self.scopes[i].slots;
        self.scopes[i].slots += 1;
        while self.scopes[i].block && i > 0 {
            i -= 1;
            off += self.scopes[i].slots;
        }
        if off >= 0xff {
            return self.err("Too many variables, at most 255 allowed");
        }
        self.max_slots = self.max_slots.max(off + 1);
        Ok(off as u8)
    }

    // ---- 类型 ----

    /// 下一个记号若开始一个类型名就解析它。
    fn try_type(&mut self) -> PResult<Option<FType>> {
        let Some(w) = self.peek_kw()? else {
            return Ok(None);
        };
        let mut t = match &*w {
            "int" => FType::Int,
            "bool" => FType::Bool,
            "ip" => FType::Ip,
            "rd" => FType::Rd,
            "prefix" => FType::Net,
            "pair" => FType::Pair,
            "quad" => FType::Quad,
            "ec" => FType::Ec,
            "lc" => FType::Lc,
            "string" => FType::String,
            "bytestring" => FType::Bytes,
            "bgpmask" => FType::PathMask,
            "bgppath" => FType::Path,
            "clist" => FType::Clist,
            "eclist" => FType::Eclist,
            "lclist" => FType::Lclist,
            "route" => FType::Route,
            "enum" => {
                self.tok = None;
                let Some(n) = self.peek_kw()? else {
                    return self.syntax();
                };
                let t = match &*n {
                    "rts" => FType::EnumRts,
                    "bgp_origin" => FType::EnumBgpOrigin,
                    "scope" => FType::EnumScope,
                    "rtd" => FType::EnumRtd,
                    "roa" => FType::EnumRoa,
                    "aspa" => FType::EnumAspa,
                    "net_type" => FType::EnumNetType,
                    "ra_preference" => FType::EnumRaPreference,
                    "af" => FType::EnumAf,
                    "mpls_policy" => FType::EnumMplsPolicy,
                    _ => return self.syntax(),
                };
                self.tok = None;
                return self.type_sets(t).map(Some);
            }
            _ => return Ok(None),
        };
        self.tok = None;
        t = self.type_sets(t)?;
        Ok(Some(t))
    }
    fn type_sets(&mut self, mut t: FType) -> PResult<FType> {
        while self.kw("set")? {
            t = match t {
                FType::Net => FType::PrefixSet,
                t if t.is_set_element() => FType::Set,
                _ => return self.err("You can't create sets of this type."),
            };
        }
        Ok(t)
    }
    pub(super) fn type_name(&mut self) -> PResult<FType> {
        match self.try_type()? {
            Some(t) => Ok(t),
            None => self.syntax(),
        }
    }

    // ---- 表达式 ----

    pub(super) fn term(&mut self) -> PResult<Inst> {
        self.nest(|p| p.term_logic())
    }

    /// `&&` 与 `||` 优先级相同,左结合。
    fn term_logic(&mut self) -> PResult<Inst> {
        let mut a = self.term_cmp()?;
        loop {
            let and = match self.peek()? {
                Tok::And => true,
                Tok::Or => false,
                _ => return Ok(a),
            };
            self.tok = None;
            let b = self.term_cmp()?;
            let l = self.after()?;
            a = self.at(inst::logic(l, and, a, b))?;
        }
    }
    /// 二元运算归约之前 BIRD 已经读了下一个记号,行号以它为准。
    fn after(&mut self) -> PResult<u32> {
        self.peek()?;
        Ok(self.line())
    }

    fn cmp_op(&mut self) -> PResult<Option<Tok>> {
        let t = self.peek()?;
        Ok(match t {
            Tok::Ch(b'=' | b'<' | b'>' | b'~') | Tok::Neq | Tok::Nma | Tok::Leq | Tok::Geq => {
                Some(t.clone())
            }
            _ => None,
        })
    }
    /// 比较类运算不能连写。
    fn term_cmp(&mut self) -> PResult<Inst> {
        let a = self.term_add()?;
        let Some(op) = self.cmp_op()? else {
            return Ok(a);
        };
        self.tok = None;
        let b = self.term_add()?;
        if self.cmp_op()?.is_some() {
            return self.syntax();
        }
        let l = self.after()?;
        self.at(match op {
            Tok::Ch(b'=') => inst::equal(l, BinOp::Eq, a, b),
            Tok::Neq => inst::equal(l, BinOp::Neq, a, b),
            Tok::Ch(b'<') => inst::order(l, BinOp::Lt, a, b),
            Tok::Leq => inst::order(l, BinOp::Lte, a, b),
            Tok::Ch(b'>') => inst::order(l, BinOp::Lt, b, a),
            Tok::Geq => inst::order(l, BinOp::Lte, b, a),
            Tok::Nma => inst::matches(l, BinOp::NotMatch, a, b),
            _ => inst::matches(l, BinOp::Match, a, b),
        })
    }
    fn term_add(&mut self) -> PResult<Inst> {
        let mut a = self.term_mul()?;
        let mut n = 0;
        loop {
            let op = match self.peek()? {
                Tok::Ch(b'+') => BinOp::Add,
                Tok::Ch(b'-') => BinOp::Sub,
                _ => return Ok(a),
            };
            self.tok = None;
            let b = self.term_mul()?;
            let l = self.after()?;
            self.chain(&mut n)?;
            a = self.at(inst::arith(l, op, a, b))?;
        }
    }
    fn term_mul(&mut self) -> PResult<Inst> {
        let mut a = self.term_not()?;
        let mut n = 0;
        loop {
            let op = match self.peek()? {
                Tok::Ch(b'*') => BinOp::Mul,
                Tok::Ch(b'/') => BinOp::Div,
                _ => return Ok(a),
            };
            self.tok = None;
            let b = self.term_not()?;
            let l = self.after()?;
            self.chain(&mut n)?;
            a = self.at(inst::arith(l, op, a, b))?;
        }
    }
    /// 左结合的长串会长成一棵左深的树,后面的处理是递归的,也要限深。
    fn chain(&self, n: &mut u32) -> PResult<()> {
        *n += 1;
        if *n > 10_000 {
            return self.err("Expression is too long");
        }
        Ok(())
    }
    fn term_not(&mut self) -> PResult<Inst> {
        if self.accept_ch(b'!')? {
            let a = self.nest(|p| p.term_not())?;
            let l = self.after()?;
            return self.at(inst::not(l, a));
        }
        let mut a = self.primary()?;
        while self.accept_ch(b'.')? {
            a = self.method(a)?;
        }
        Ok(a)
    }

    /// `x.` 之后的部分。单词先在该类型的方法里查,再看是不是路由属性。
    fn method(&mut self, obj: Inst) -> PResult<Inst> {
        if obj.ty == FType::Void {
            return self.err(
                "Can't infer type to properly call a method, please assign the value to a variable",
            );
        }
        if obj.ty as u8 > FType::Lclist as u8 {
            return self.err(format!("No methods defined for type {}", obj.ty.name()));
        }
        let Some(w) = self.peek_word()? else {
            return self.syntax();
        };
        let ms = inst::methods(obj.ty, &w);
        if ms.is_empty() {
            if static_attr(&w).is_some() || dynamic_attr(&w).is_some() {
                return self.err(format!(
                    "Getting a route attribute from {}, need a route",
                    obj.ty.name()
                ));
            }
            if super::keywords::KEYWORDS.binary_search(&&*w).is_ok() {
                return self.err(format!("syntax error, unexpected {}", w.to_uppercase()));
            }
            return self.err(format!("Unknown symbol {w}"));
        }
        self.tok = None;
        let args = if ms.iter().any(|m| matches!(m, inst::Method::Bin(..))) {
            self.expect_ch(b'(')?;
            self.args()?
        } else {
            Vec::new()
        };
        let l = self.line();
        self.at(inst::dispatch(l, &w, &ms, obj, args, 1))
    }

    /// 参数表,从 `(` 之后到 `)`。
    fn args(&mut self) -> PResult<Vec<Inst>> {
        let mut v = Vec::new();
        if self.accept_ch(b')')? {
            return Ok(v);
        }
        loop {
            v.push(self.term()?);
            if self.accept_ch(b')')? {
                return Ok(v);
            }
            self.expect_ch(b',')?;
        }
    }

    fn konst(&self, v: Value<'static>) -> Inst {
        Inst::constant(self.line(), v)
    }

    pub(super) fn plen(&mut self, max: u32) -> PResult<u8> {
        let Tok::Num(n) = *self.peek()? else {
            return self.syntax();
        };
        self.tok = None;
        if n > max {
            return self.err(format!("Invalid prefix length {n}"));
        }
        Ok(n as u8)
    }
    fn num(&mut self) -> PResult<u32> {
        let Tok::Num(n) = *self.peek()? else {
            return self.syntax();
        };
        self.tok = None;
        Ok(n)
    }
    /// 地址已经读过,接着读 `/长度`。
    pub(super) fn px4(&mut self, a: Ipv4Addr) -> PResult<Prefix4> {
        self.expect_ch(b'/')?;
        let n = self.plen(32)?;
        match (Prefix4::new(a, n), Prefix4::masked(a, n)) {
            (Some(p), _) => Ok(p),
            (_, m) => self.err(format!(
                "Invalid IPv4 prefix {a}/{n}, maybe you wanted {}",
                m.map_or(String::new(), |m| m.to_string())
            )),
        }
    }
    pub(super) fn px6(&mut self, a: Ipv6Addr) -> PResult<Prefix6> {
        self.expect_ch(b'/')?;
        let n = self.plen(128)?;
        match (Prefix6::new(a, n), Prefix6::masked(a, n)) {
            (Some(p), _) => Ok(p),
            (_, m) => self.err(format!(
                "Invalid IPv6 prefix {}/{n}, maybe you wanted {}",
                crate::lang::net::fmt_ip6(a),
                m.map_or(String::new(), |m| Px::V6(m).to_string())
            )),
        }
    }
    /// 前缀后面可能跟着 `max N as N`(ROA)或 `from 前缀`(SADR)。
    fn net_tail(&mut self, p: Px) -> PResult<FNet> {
        if self.kw("max")? {
            let m = self.num()?;
            self.expect_kw("as")?;
            let asn = self.num()?;
            let (len, top) = match p {
                Px::V4(p) => (p.plen() as u32, 32),
                Px::V6(p) => (p.plen() as u32, 128),
            };
            if m < len || m > top {
                return self.err(format!("Invalid max prefix length {m}"));
            }
            let max_len = m as u8;
            return Ok(FNet::Core(match p {
                Px::V4(prefix) => Net::Roa4 {
                    prefix,
                    max_len,
                    asn,
                },
                Px::V6(prefix) => Net::Roa6 {
                    prefix,
                    max_len,
                    asn,
                },
            }));
        }
        if let Px::V6(dst) = p {
            if self.kw("from")? {
                let Tok::Ip6(a) = *self.peek()? else {
                    return self.syntax();
                };
                self.tok = None;
                let src = self.px6(a)?;
                return Ok(FNet::Sadr { dst, src });
            }
        }
        Ok(p.into())
    }
    /// `net_` 里不以地址开头的几种。
    fn try_net_kw(&mut self) -> PResult<Option<FNet>> {
        if self.kw("mpls")? {
            return Ok(Some(FNet::Core(Net::Mpls(self.num()?))));
        }
        if self.kw("aspa")? {
            return Ok(Some(FNet::Core(Net::Aspa(self.num()?))));
        }
        for (k, v6) in [("flow4", false), ("flow6", true)] {
            if self.kw(k)? {
                return Ok(Some(FNet::Flow(Arc::new(self.flow(v6)?))));
            }
        }
        Ok(None)
    }
    /// `net_any`:任意一种前缀,或前缀常量。
    pub(super) fn net_any(&mut self) -> PResult<FNet> {
        match *self.peek()? {
            Tok::Ip4(a) => {
                self.tok = None;
                let p = self.px4(a)?;
                self.net_tail(Px::V4(p))
            }
            Tok::Ip6(a) => {
                self.tok = None;
                let p = self.px6(a)?;
                self.net_tail(Px::V6(p))
            }
            Tok::Rd(rd) => {
                self.tok = None;
                match self.vpn(rd)? {
                    Some(n) => Ok(n),
                    None => self.syntax(),
                }
            }
            _ => {
                if let Some(n) = self.try_net_kw()? {
                    return Ok(n);
                }
                match self.known()?.1 {
                    Symbol::Const(Value::Net(n)) => Ok((*n).clone()),
                    _ => self.err("Network constant expected"),
                }
            }
        }
    }
    /// RD 后面若是前缀,就是 VPN 前缀。
    fn vpn(&mut self, rd: u64) -> PResult<Option<FNet>> {
        Ok(Some(FNet::Core(match *self.peek()? {
            Tok::Ip4(a) => {
                self.tok = None;
                Net::Vpn4(Rd(rd), self.px4(a)?)
            }
            Tok::Ip6(a) => {
                self.tok = None;
                Net::Vpn6(Rd(rd), self.px6(a)?)
            }
            _ => return Ok(None),
        })))
    }

    fn empty_mark(&mut self, c: u8, n: usize, t: FType) -> PResult<Inst> {
        self.expect_kw("empty")?;
        for _ in 0..n {
            self.expect_ch(c)?;
        }
        Ok(self.konst(Value::empty(t)))
    }

    fn primary(&mut self) -> PResult<Inst> {
        let l;
        match self.peek()?.clone() {
            Tok::Num(n) => {
                self.tok = None;
                return Ok(self.konst(Value::Int(n)));
            }
            Tok::Text(t) => {
                self.tok = None;
                return Ok(self.konst(Value::Str(R::O(t))));
            }
            Tok::Bytes(b) => {
                self.tok = None;
                return Ok(self.konst(Value::Bytes(R::O(b))));
            }
            Tok::Ip4(a) => {
                self.tok = None;
                if self.is_ch(b'/')? {
                    let p = self.px4(a)?;
                    let n = self.net_tail(Px::V4(p))?;
                    return Ok(self.konst(Value::net(n)));
                }
                return Ok(self.konst(Value::Ip(a.to_ipv6_mapped())));
            }
            Tok::Ip6(a) => {
                self.tok = None;
                if self.is_ch(b'/')? {
                    let p = self.px6(a)?;
                    let n = self.net_tail(Px::V6(p))?;
                    return Ok(self.konst(Value::net(n)));
                }
                return Ok(self.konst(Value::Ip(a)));
            }
            Tok::Rd(rd) => {
                self.tok = None;
                let v = self.vpn(rd)?.map_or(Value::Rd(rd), Value::net);
                return Ok(self.konst(v));
            }
            Tok::Ch(b'(') => {
                self.tok = None;
                return self.paren();
            }
            Tok::Ch(b'[') => {
                self.tok = None;
                return self.set();
            }
            Tok::Po => {
                self.tok = None;
                return self.path_mask();
            }
            Tok::Ch(b'+') => {
                self.tok = None;
                return self.empty_mark(b'+', 1, FType::Path);
            }
            Tok::Ch(b'-') => {
                self.tok = None;
                let mut n = 1;
                while n < 3 && self.accept_ch(b'-')? {
                    n += 1;
                }
                let t = [FType::Clist, FType::Eclist, FType::Lclist][n - 1];
                return self.empty_mark(b'-', n, t);
            }
            Tok::Word(_) => {}
            _ => return self.syntax(),
        }
        if let Some((name, sym)) = self.peek_known()? {
            self.tok = None;
            if self.is_ch(b'(')? {
                return self.call(&name, &sym);
            }
            return self.symbol_value(&name, sym);
        }
        let Some(w) = self.peek_word()? else {
            return self.syntax();
        };
        if let Some((t, v)) = enum_token(&w) {
            self.tok = None;
            return Ok(self.konst(Value::Enum(t, v)));
        }
        if let Some(n) = self.try_net_kw()? {
            return Ok(self.konst(Value::net(n)));
        }
        if let Some(sa) = static_attr(&w) {
            self.tok = None;
            return Ok(inst::sa_get(self.line(), sa));
        }
        if let Some(ea) = dynamic_attr(&w) {
            self.tok = None;
            self.deprecated(&w);
            return Ok(inst::ea_get(self.line(), ea));
        }
        match &*w {
            "true" | "false" => {
                self.tok = None;
                Ok(self.konst(Value::Bool(&*w == "true")))
            }
            "defined" | "format" | "from_hex" => {
                self.tok = None;
                self.expect_ch(b'(')?;
                let a = self.term()?;
                self.expect_ch(b')')?;
                l = self.line();
                self.at(match &*w {
                    "defined" => inst::defined(l, a),
                    "format" => inst::format(l, a),
                    _ => inst::from_hex(l, a),
                })
            }
            "prepend" | "add" | "delete" | "filter" => {
                self.tok = None;
                self.expect_ch(b'(')?;
                let a = self.term()?;
                self.expect_ch(b',')?;
                let b = self.term()?;
                self.expect_ch(b')')?;
                let ms = inst::methods(a.ty, &w);
                if ms.is_empty() {
                    return self.err(format!("Cannot dispatch method '{w}'"));
                }
                l = self.line();
                self.at(inst::dispatch(l, &w, &ms, a, vec![b], 0))
            }
            "roa_check" | "aspa_check" => {
                self.tok = None;
                self.expect_ch(b'(')?;
                let t = self.rtable()?;
                if &*w == "roa_check" && self.accept_ch(b')')? {
                    let k = K::RoaImplicit(t);
                    return Ok(Inst::new(self.line(), FType::EnumRoa, k));
                }
                self.expect_ch(b',')?;
                let a = self.term()?;
                self.expect_ch(b',')?;
                let b = self.term()?;
                self.expect_ch(b')')?;
                l = self.line();
                self.at(if &*w == "roa_check" {
                    inst::roa(l, t, a, b)
                } else {
                    inst::aspa(l, t, a, b)
                })
            }
            "aspa_check_upstream" | "aspa_check_downstream" => {
                self.tok = None;
                self.expect_ch(b'(')?;
                let t = self.rtable()?;
                self.expect_ch(b')')?;
                l = self.line();
                let path = Ea {
                    code: AttrCode::BGP_AS_PATH.0,
                    kind: EaKind::Path,
                    ty: FType::Path,
                };
                let up = self.konst(Value::Bool(w.ends_with("upstream")));
                self.at(inst::aspa(l, t, inst::ea_get(l, path), up))
            }
            _ => self.syntax(),
        }
    }

    fn deprecated(&self, w: &str) {
        if w.ends_with("sstresh") {
            self.warn(format!(
                "Attribute {w} is deprecated (typo), use {}",
                w.replace("sstresh", "ssthresh")
            ));
        }
    }

    /// `rtable`
    pub(super) fn rtable(&mut self) -> PResult<TableId> {
        match self.known()?.1 {
            Symbol::Table(t) => Ok(t),
            _ => self.err("Table name required"),
        }
    }

    fn call(&mut self, name: &str, sym: &Symbol) -> PResult<Inst> {
        self.expect_ch(b'(')?;
        let args = self.args()?;
        let Symbol::Function(id) = sym else {
            return self.err("You can't call something which is not a function. Really.");
        };
        let unit = self.prog.units[*id as usize].clone();
        let p = inst::Proto {
            id: *id,
            name,
            args: &unit.args,
            ret: unit.ret,
        };
        self.at(inst::call(self.line(), &p, args))
    }

    fn symbol_value(&self, name: &str, s: Symbol) -> PResult<Inst> {
        let l = self.line();
        match s {
            Symbol::Const(v) => Ok(Inst::constant(l, v)),
            Symbol::Var(t, i) => Ok(Inst::new(l, t, K::VarGet(i))),
            Symbol::Attr(ea) => Ok(inst::ea_get(l, ea)),
            _ => self.err(format!("Can't get value of symbol {name}")),
        }
    }

    /// `rt` / `ro` / `unknown N` / `generic`
    fn ec_kind(&mut self) -> PResult<Option<u16>> {
        for (k, v) in [
            ("rt", comm::EC_RT),
            ("ro", comm::EC_RO),
            ("generic", EC_GENERIC),
        ] {
            if self.kw(k)? {
                return Ok(Some(v));
            }
        }
        if self.kw("unknown")? {
            return Ok(Some(self.num()? as u16));
        }
        Ok(None)
    }

    /// 表达式里 `(` 之后:括号、pair、ec、lc。
    fn paren(&mut self) -> PResult<Inst> {
        if let Some(k) = self.ec_kind()? {
            self.expect_ch(b',')?;
            let a = self.term()?;
            self.expect_ch(b',')?;
            let b = self.term()?;
            self.expect_ch(b')')?;
            return self.at(inst::ec(self.line(), k, a, b));
        }
        let a = self.term()?;
        if self.accept_ch(b')')? {
            return Ok(a);
        }
        self.expect_ch(b',')?;
        let b = self.term()?;
        if self.accept_ch(b')')? {
            return self.at(inst::pair(self.line(), a, b));
        }
        self.expect_ch(b',')?;
        let c = self.term()?;
        self.expect_ch(b')')?;
        self.at(inst::lc(self.line(), a, b, c))
    }

    // ---- 集合 ----

    fn set(&mut self) -> PResult<Inst> {
        if self.accept_ch(b']')? {
            return Ok(self.konst(Value::Set(R::O(Arc::default()))));
        }
        let mut items = Vec::new();
        match *self.peek()? {
            Tok::Ip4(a) => {
                self.tok = None;
                if self.is_ch(b'/')? {
                    let p = Px::V4(self.px4(a)?);
                    return self.prefix_set(p);
                }
                self.atom_tail(Value::Ip(a.to_ipv6_mapped()), false, &mut items)?;
            }
            Tok::Ip6(a) => {
                self.tok = None;
                if self.is_ch(b'/')? {
                    let p = Px::V6(self.px6(a)?);
                    return self.prefix_set(p);
                }
                self.atom_tail(Value::Ip(a), false, &mut items)?;
            }
            _ => self.set_item(false, &mut items)?,
        }
        while self.accept_ch(b',')? {
            self.set_item(false, &mut items)?;
        }
        self.expect_ch(b']')?;
        Ok(self.konst(Value::Set(R::O(Arc::new(Set::build(items).0)))))
    }

    /// 第一个前缀已经读过。
    fn prefix_set(&mut self, first: Px) -> PResult<Inst> {
        let mut b = Builder::default();
        let mut p = first;
        loop {
            let (len, max) = match p {
                Px::V4(p) => (p.plen() as u32, 32),
                Px::V6(p) => (p.plen() as u32, 128),
            };
            let (lo, hi) = match self.peek()? {
                Tok::Ch(b'+') => {
                    self.tok = None;
                    (len, max)
                }
                Tok::Ch(b'-') => {
                    self.tok = None;
                    (0, len)
                }
                Tok::Ch(b'{') => {
                    self.tok = None;
                    let lo = self.num()?;
                    self.expect_ch(b',')?;
                    let hi = self.num()?;
                    self.expect_ch(b'}')?;
                    if lo > hi || hi > max {
                        return self.err(format!("Invalid prefix pattern range: {{{lo}, {hi}}}"));
                    }
                    (lo, hi)
                }
                _ => (len, len),
            };
            if !b.add(p, lo, hi) {
                return self.err("Mixed IPv4/IPv6 prefixes in prefix set");
            }
            if self.accept_ch(b']')? {
                break;
            }
            self.expect_ch(b',')?;
            p = match *self.peek()? {
                Tok::Ip4(a) => {
                    self.tok = None;
                    Px::V4(self.px4(a)?)
                }
                Tok::Ip6(a) => {
                    self.tok = None;
                    Px::V6(self.px6(a)?)
                }
                _ => return self.syntax(),
            };
        }
        Ok(self.konst(Value::PrefixSet(R::O(Arc::new(b.finish())))))
    }

    fn cnum(&self, i: Inst) -> PResult<u32> {
        self.eval_int(i)
    }
    fn u16(&self, v: u32) -> PResult<u32> {
        if v > 0xffff {
            return self.err(format!("Value {v} out of range (0-65535)"));
        }
        Ok(v)
    }

    /// 单个值,或 `a..b`。
    fn atom_tail(
        &mut self,
        from: Value<'static>,
        switch: bool,
        out: &mut Vec<Item>,
    ) -> PResult<()> {
        let to = if self.accept(&Tok::DotDot)? {
            self.set_atom(switch)?
        } else {
            from.clone()
        };
        out.push((from, to));
        Ok(())
    }
    fn check_atom(&self, v: Value<'static>) -> PResult<Value<'static>> {
        if !v.ty().is_set_element() {
            return self.err(format!("Set-incompatible type ({})", v.ty().name()));
        }
        Ok(v)
    }
    /// `case` 的标签里不能直接写常量名,要加括号(否则和函数调用分不清)。
    fn set_atom(&mut self, switch: bool) -> PResult<Value<'static>> {
        match self.peek()?.clone() {
            Tok::Num(n) => {
                self.tok = None;
                Ok(Value::Int(n))
            }
            Tok::Ip4(a) => {
                self.tok = None;
                Ok(Value::Ip(a.to_ipv6_mapped()))
            }
            Tok::Ip6(a) => {
                self.tok = None;
                Ok(Value::Ip(a))
            }
            Tok::Rd(r) => {
                self.tok = None;
                Ok(Value::Rd(r))
            }
            Tok::Ch(b'(') => {
                self.tok = None;
                let t = self.term()?;
                self.expect_ch(b')')?;
                let v = self.eval(t)?;
                self.check_atom(v)
            }
            Tok::Word(w) => {
                if self.lookup(&w).is_none() {
                    if let Some((t, v)) = enum_token(&w) {
                        self.tok = None;
                        return Ok(Value::Enum(t, v));
                    }
                }
                if switch {
                    return self.syntax();
                }
                match self.known()?.1 {
                    Symbol::Const(v) if v.ty().is_set_element() => Ok(v),
                    Symbol::Const(v) => {
                        self.err(format!("{w}: Set-incompatible type ({})", v.ty().name()))
                    }
                    _ => self.err("Constant name required"),
                }
            }
            _ => self.syntax(),
        }
    }

    fn comp(&mut self) -> PResult<Comp> {
        if self.accept_ch(b'*')? {
            return Ok(Comp::Star);
        }
        let a = self.term()?;
        if self.accept(&Tok::DotDot)? {
            let a = self.cnum(a)?;
            let b = self.term()?;
            return Ok(Comp::Range(a, self.cnum(b)?));
        }
        Ok(Comp::One(a))
    }

    fn set_item(&mut self, switch: bool, out: &mut Vec<Item>) -> PResult<()> {
        if !self.accept_ch(b'(')? {
            let v = self.set_atom(switch)?;
            return self.atom_tail(v, switch, out);
        }
        if let Some(kind) = self.ec_kind()? {
            self.expect_ch(b',')?;
            let k = self.term()?;
            let key = self.cnum(k)?;
            self.expect_ch(b',')?;
            let c = self.comp()?;
            self.expect_ch(b')')?;
            return self.ec_item(kind, key, c, out);
        }
        let mut c = vec![self.comp()?];
        while c.len() < 3 && self.accept_ch(b',')? {
            c.push(self.comp()?);
        }
        self.expect_ch(b')')?;
        if c.len() == 1 {
            return match c.remove(0) {
                Comp::One(t) => {
                    let v = self.eval(t)?;
                    let v = self.check_atom(v)?;
                    self.atom_tail(v, switch, out)
                }
                _ => self.syntax(),
            };
        }
        // 各格求值:(下界, 上界, 是不是单个数)
        let all = if c.len() == 2 { 0xffff } else { u32::MAX };
        let mut v = Vec::with_capacity(c.len());
        for x in c {
            v.push(match x {
                Comp::Star => (0, all, 'a'),
                Comp::One(t) => {
                    let n = self.cnum(t)?;
                    (n, n, 'n')
                }
                Comp::Range(a, b) => (a, b, 'r'),
            });
        }
        let shape: String = v.iter().map(|x| x.2).collect();
        if (shape == "nn" || shape == "nnn") && self.accept(&Tok::DotDot)? {
            self.expect_ch(b'(')?;
            for (i, x) in v.iter_mut().enumerate() {
                if i > 0 {
                    self.expect_ch(b',')?;
                }
                let t = self.term()?;
                x.1 = self.cnum(t)?;
            }
            self.expect_ch(b')')?;
        } else if !matches!(
            &*shape,
            "nn" | "nr" | "na" | "rn" | "rr" | "ra" | "an" | "ar" | "aa"
        ) && !matches!(
            &*shape,
            "nnn" | "nnr" | "nna" | "nra" | "naa" | "raa" | "aaa"
        ) {
            return self.syntax();
        }
        if v.len() == 3 {
            out.push((
                Value::Lc([v[0].0, v[1].0, v[2].0]),
                Value::Lc([v[0].1, v[1].1, v[2].1]),
            ));
            return Ok(());
        }
        let ((fa, ta, _), (fb, tb, _)) = (v[0], v[1]);
        for x in [fa, ta, fb, tb] {
            self.u16(x)?;
        }
        if ta < fa || tb < fb {
            return self.err("From value cannot be higher that To value in pair sets");
        }
        let mk = |a: u32, b: u32| Value::Pair(a << 16 | b);
        // 两格都是范围时拆成每个高位一项;低位是 `*` 时一项就够
        if matches!(&*shape, "rn" | "rr" | "an" | "ar") {
            out.extend((fa..=ta).map(|a| (mk(a, fb), mk(a, tb))));
        } else {
            out.push((mk(fa, fb), mk(ta, tb)));
        }
        Ok(())
    }

    fn ec_item(&mut self, kind: u16, key: u32, c: Comp, out: &mut Vec<Item>) -> PResult<()> {
        let (lo, mut hi) = match c {
            Comp::Star => (0, u32::MAX),
            Comp::One(t) => {
                let n = self.cnum(t)?;
                (n, n)
            }
            Comp::Range(a, b) => (a, b),
        };
        if kind != EC_GENERIC && key >= 0x10000 {
            self.u16(lo)?;
            if hi == u32::MAX {
                hi = 0xffff;
            }
            self.u16(hi)?;
        }
        let mk = |v| {
            Value::Ec(if kind == EC_GENERIC {
                comm::ec_generic(key, v)
            } else {
                comm::ec_as(kind, key, v)
            })
        };
        out.push((mk(lo), mk(hi)));
        Ok(())
    }

    /// 路由目标:一个,或方括号里的一串。排好序,重配置时才好比较。
    pub(super) fn targets(&mut self) -> PResult<Vec<crate::TargetRange>> {
        let mut v = Vec::new();
        let many = self.accept_ch(b'[')?;
        loop {
            self.expect_ch(b'(')?;
            let Some(kind) = self.ec_kind()? else {
                return self.syntax();
            };
            self.expect_ch(b',')?;
            let k = self.term()?;
            let key = self.cnum(k)?;
            self.expect_ch(b',')?;
            let c = self.comp()?;
            self.expect_ch(b')')?;
            self.ec_item(kind, key, c, &mut v)?;
            if !many || !self.accept_ch(b',')? {
                break;
            }
        }
        if many {
            self.expect_ch(b']')?;
        }
        let mut out = Vec::with_capacity(v.len());
        for (a, b) in v {
            let (Value::Ec(from), Value::Ec(to)) = (a, b) else {
                return self.syntax();
            };
            // 高 16 位是类型:0x?002 是路由目标,`?` 为 AS、IP、四字节 AS
            if !matches!((from >> 48) as u16, 0x0002 | 0x0102 | 0x0202) {
                return self.err("Extended community is not route target");
            }
            out.push(crate::TargetRange { from, to });
        }
        out.sort_by_key(|t| (t.from, t.to));
        Ok(out)
    }

    /// `[=` 之后。
    fn path_mask(&mut self) -> PResult<Inst> {
        let mut v = Vec::new();
        loop {
            let e = match self.peek()?.clone() {
                Tok::Pc => {
                    self.tok = None;
                    let l = self.line();
                    return self.at(inst::path_mask(l, v));
                }
                Tok::Num(a) => {
                    self.tok = None;
                    if self.accept(&Tok::DotDot)? {
                        PmElem::Item(MaskItem::Range(a, self.num()?))
                    } else {
                        PmElem::Item(MaskItem::Asn(a))
                    }
                }
                Tok::Ch(c @ (b'*' | b'?' | b'+')) => {
                    self.tok = None;
                    PmElem::Item(match c {
                        b'*' => MaskItem::Asterisk,
                        b'?' => MaskItem::Question,
                        _ => MaskItem::Loop,
                    })
                }
                Tok::Ch(b'[') => {
                    self.tok = None;
                    let mut items = Vec::new();
                    if !self.accept_ch(b']')? {
                        loop {
                            self.set_item(false, &mut items)?;
                            if self.accept_ch(b']')? {
                                break;
                            }
                            self.expect_ch(b',')?;
                        }
                        if items.first().is_some_and(|i| i.0.ty() != FType::Int) {
                            return self.err("Only integer sets allowed in path mask");
                        }
                    }
                    PmElem::Item(MaskItem::Set(Arc::new(Set::build(items).0)))
                }
                Tok::Ch(b'(') => {
                    self.tok = None;
                    let t = self.term()?;
                    self.expect_ch(b')')?;
                    PmElem::Expr(t)
                }
                _ => {
                    let (n, s) = self.known()?;
                    PmElem::Expr(self.symbol_value(&n, s)?)
                }
            };
            v.push(e);
        }
    }

    // ---- flowspec 常量 ----

    pub(super) fn flow(&mut self, ipv6: bool) -> PResult<Flow> {
        let mut f = flow::Builder::default();
        self.expect_ch(b'{')?;
        while !self.accept_ch(b'}')? {
            let Some(w) = self.peek_kw()? else {
                return self.syntax();
            };
            self.tok = None;
            let t = match &*w {
                "dst" => ty::DST,
                "src" => ty::SRC,
                "proto" => ty::PROTO,
                "next" => {
                    self.expect_kw("header")?;
                    ty::PROTO
                }
                "port" => ty::PORT,
                "dport" => ty::DPORT,
                "sport" => ty::SPORT,
                "icmp" if self.kw("type")? => ty::ICMP_TYPE,
                "icmp" => {
                    self.expect_kw("code")?;
                    ty::ICMP_CODE
                }
                "tcp" => {
                    self.expect_kw("flags")?;
                    ty::TCP_FLAGS
                }
                "length" => ty::LENGTH,
                "dscp" => ty::DSCP,
                "fragment" => ty::FRAGMENT,
                "label" => ty::LABEL,
                _ => return self.err(format!("syntax error, unexpected {}", w.to_uppercase())),
            };
            match t {
                ty::DST | ty::SRC => {
                    let (px, offset) = self.flow_prefix(ipv6)?;
                    match px {
                        Px::V4(p) => f.prefix(t, p.addr().into(), p.plen(), 0),
                        Px::V6(p) => f.prefix(t, p.addr().into(), p.plen(), offset),
                    }
                }
                ty::TCP_FLAGS | ty::FRAGMENT => f.ops(t, &self.flow_bits(t, ipv6)?),
                _ => f.ops(t, &self.flow_nums(t, ipv6)?),
            }
            self.expect_ch(b';')?;
        }
        let Some(f) = f.finish(ipv6) else {
            return self.err("Flowspec too long");
        };
        let bad = match Flow::decode(f.wire(), ipv6) {
            Err(e) => e.map(|e| e.0),
            // 收报文时该忽略的位清掉就行,配置里写了要报错。写得出来的只有 v6 的 dont_fragment
            Ok((g, _)) => (g != f).then_some("Invalid fragment bitmask operand"),
        };
        match bad {
            Some(e) => self.err(format!("Invalid flow route: {e}")),
            None => Ok(f),
        }
    }
    fn flow_prefix(&mut self, ipv6: bool) -> PResult<(Px, u8)> {
        if matches!(
            (self.peek()?, ipv6),
            (Tok::Ip6(_), false) | (Tok::Ip4(_), true)
        ) {
            return self.syntax();
        }
        let n = self.net_any()?;
        let px = match (n.kind(), n.px()) {
            (NetKind::Ip4, Some(p)) if !ipv6 => p,
            (NetKind::Ip6, Some(p)) if ipv6 => p,
            _ => {
                let v = if ipv6 { 6 } else { 4 };
                return self.err(format!("IPv{v} network constant expected"));
            }
        };
        let mut offset = 0;
        if ipv6 && self.kw("offset")? {
            let o = self.num()?;
            if o > n.plen() {
                return self.err("Prefix offset is higher than prefix length");
            }
            offset = o as u8;
        }
        // 报文里不带偏移之前的位,拼的时候就去掉了
        Ok((px, offset))
    }
    fn flow_val(&mut self, t: u8, v6: bool) -> PResult<u32> {
        let v = self.expr()?;
        // 官方看到下一个记号才查,报错的位置跟着它
        self.peek()?;
        self.at(flow::check_value(t, v6, v))?;
        Ok(v)
    }
    fn flow_nums(&mut self, t: u8, v6: bool) -> PResult<Vec<(u8, u32)>> {
        let mut v = Vec::new();
        let mut logic = 0;
        loop {
            let op = match self.peek()?.clone() {
                Tok::Ch(b'=') => Some(1),
                Tok::Neq => Some(6),
                Tok::Ch(b'<') => Some(4),
                Tok::Leq => Some(5),
                Tok::Ch(b'>') => Some(2),
                Tok::Geq => Some(3),
                _ if self.is_kw("true")? => Some(7),
                _ if self.is_kw("false")? => Some(0),
                _ => None,
            };
            match op {
                Some(op) => {
                    self.tok = None;
                    let x = self.flow_val(t, v6)?;
                    v.push((logic | op, x));
                }
                None if logic != 0 => return self.syntax(),
                None => loop {
                    let a = self.expr()?;
                    if self.accept(&Tok::DotDot)? {
                        let b = self.expr()?;
                        self.peek()?;
                        self.at(flow::check_value(t, v6, a))?;
                        self.at(flow::check_value(t, v6, b))?;
                        v.push((flow::OP_GEQ, a));
                        v.push((flow::OP_AND | flow::OP_LEQ, b));
                    } else {
                        self.at(flow::check_value(t, v6, a))?;
                        v.push((flow::OP_EQ, a));
                    }
                    if !self.accept_ch(b',')? {
                        break;
                    }
                },
            }
            logic = match self.peek()? {
                Tok::And => flow::OP_AND,
                Tok::Or => 0,
                _ => return Ok(v),
            };
            self.tok = None;
        }
    }
    fn flow_bits(&mut self, t: u8, v6: bool) -> PResult<Vec<(u8, u32)>> {
        let mut v = Vec::new();
        let mut logic = 0;
        loop {
            let neg = self.accept_ch(b'!')?;
            let frag = [
                ("dont_fragment", 1),
                ("is_fragment", 2),
                ("first_fragment", 4),
                ("last_fragment", 8),
            ];
            let mut bit = None;
            if t == ty::FRAGMENT {
                for (k, b) in frag {
                    if self.kw(k)? {
                        bit = Some(b);
                        break;
                    }
                }
                if bit.is_none() {
                    return self.syntax();
                }
            }
            match bit {
                Some(b) => flow::push_mask(&mut v, logic, if neg { 0 } else { b }, b),
                None => {
                    let val = self.expr()?;
                    self.expect_ch(b'/')?;
                    let mask = self.expr()?;
                    self.at(flow::check_mask(t, v6, neg, val, mask))?;
                    flow::push_mask(&mut v, logic | (neg as u8) << 1, val, mask);
                }
            }
            logic = match self.peek()? {
                Tok::And | Tok::Ch(b',') => flow::OP_AND,
                Tok::Or => 0,
                _ => return Ok(v),
            };
            self.tok = None;
        }
    }

    // ---- 语句 ----

    /// 一串语句,到 `}` 或(在 `case` 里)下一个标签为止。
    fn cmds(&mut self) -> PResult<Block> {
        let mut v = Vec::new();
        loop {
            match self.peek()? {
                Tok::Ch(b'{') | Tok::Word(_) => {}
                _ => return Ok(v),
            }
            // `case` 标签可以以枚举常量开头
            if let Some(w) = self.peek_word()? {
                if self.lookup(&w).is_none() && enum_token(&w).is_some() {
                    return Ok(v);
                }
            }
            if let Some(t) = self.try_type()? {
                v.push(self.var_decl(t)?);
            } else {
                v.push(self.cmd()?);
            }
        }
    }
    fn cmds_scoped(&mut self) -> PResult<Block> {
        self.push_scope(true);
        let b = self.cmds()?;
        self.scopes.pop();
        Ok(b)
    }
    fn var_decl(&mut self, t: FType) -> PResult<Inst> {
        let name = self.symbol()?;
        if self.accept_ch(b'=')? {
            let v = self.term()?;
            self.expect_ch(b';')?;
            let l = self.line();
            let slot = self.new_slot()?;
            self.define(&name, Symbol::Var(t, slot))?;
            return self.at(inst::var_set(l, "VAR_INIT", slot, t, v));
        }
        self.expect_ch(b';')?;
        let slot = self.new_slot()?;
        self.define(&name, Symbol::Var(t, slot))?;
        Ok(Inst::new(self.line(), FType::Void, K::VarInit0(slot, t)))
    }

    pub(super) fn cmd(&mut self) -> PResult<Inst> {
        self.peek()?;
        self.stmt = Some(self.lex.pos.clone());
        self.nest(|p| p.cmd_())
    }
    /// 单条语句,摊平成块。
    fn cmd_block(&mut self) -> PResult<Block> {
        let i = self.cmd()?;
        Ok(match i.k {
            K::Block(b) => b,
            _ => vec![i],
        })
    }

    fn cmd_(&mut self) -> PResult<Inst> {
        let stmt = |l, k| Inst::new(l, FType::Void, k);
        if self.accept_ch(b'{')? {
            let b = self.cmds_scoped()?;
            self.expect_ch(b'}')?;
            return Ok(stmt(self.line(), K::Block(b)));
        }
        if let Some((name, sym)) = self.peek_known()? {
            self.tok = None;
            if self.is_ch(b'(')? {
                let c = self.call(&name, &sym)?;
                self.expect_ch(b';')?;
                return Ok(stmt(self.line(), K::Drop(Box::new(c))));
            }
            let assign = self.accept_ch(b'=')?;
            let lv = match sym {
                Symbol::Var(t, s) => LVal::Var(t, s),
                Symbol::Attr(ea) => LVal::Ea(ea),
                _ if assign => {
                    let _ = self.term()?;
                    self.expect_ch(b';')?;
                    return self.err(format!("Can't assign to symbol {name}"));
                }
                _ if self.is_ch(b'.')? => {
                    return self.err("Variable name or custom attribute name required")
                }
                _ => return self.syntax(),
            };
            return self.lvalue_cmd(lv, assign);
        }
        let Some(w) = self.peek_word()? else {
            return self.syntax();
        };
        if let Some(sa) = static_attr(&w) {
            self.tok = None;
            let assign = self.accept_ch(b'=')?;
            return self.lvalue_cmd(LVal::Sa(sa), assign);
        }
        if let Some(ea) = dynamic_attr(&w) {
            self.tok = None;
            self.deprecated(&w);
            let assign = self.accept_ch(b'=')?;
            return self.lvalue_cmd(LVal::Ea(ea), assign);
        }
        self.tok = None;
        match &*w {
            "if" => {
                let c = self.term()?;
                self.expect_kw("then")?;
                let a = self.cmd_block()?;
                let b = if self.kw("else")? {
                    self.cmd_block()?
                } else {
                    Vec::new()
                };
                let l = self.line();
                self.at(inst::cond(l, c, a, b))
            }
            "for" => self.for_cmd(),
            "case" => self.case_cmd(),
            "return" => self.return_cmd(),
            "accept" | "reject" | "error" => {
                let v = match &*w {
                    "accept" => Verdict::Accept,
                    "reject" => Verdict::Reject,
                    _ => Verdict::Error,
                };
                let mut b = self.print_args()?;
                let l = self.line();
                if !b.is_empty() {
                    b.push(stmt(l, K::Flush));
                }
                b.push(stmt(l, K::Die(v)));
                Ok(stmt(l, K::Block(b)))
            }
            "print" | "printn" => {
                let mut b = self.print_args()?;
                let l = self.line();
                if &*w == "print" {
                    b.push(stmt(l, K::Flush));
                }
                Ok(stmt(l, K::Block(b)))
            }
            "unset" => {
                self.expect_ch(b'(')?;
                let ea = match self.peek_known()? {
                    Some((_, Symbol::Attr(ea))) => ea,
                    Some((n, _)) => return self.err(format!("Can't unset symbol {n}")),
                    None => match self.peek_word()?.and_then(|w| dynamic_attr(&w)) {
                        Some(ea) => ea,
                        None => return self.syntax(),
                    },
                };
                self.tok = None;
                self.expect_ch(b')')?;
                self.expect_ch(b';')?;
                Ok(stmt(self.line(), K::EaUnset(ea)))
            }
            "bt_assert" => {
                self.expect_ch(b'(')?;
                self.peek()?;
                let from = self.lex.span.0;
                let t = self.term()?;
                self.expect_ch(b')')?;
                let text = self.lex.text(from, self.lex.span.0);
                self.expect_ch(b';')?;
                let l = self.line();
                self.at(inst::assert(l, t, &text))
            }
            "bt_check_assign" => {
                self.expect_ch(b'(')?;
                let lv = match self.peek_known()? {
                    Some((_, Symbol::Var(t, s))) => LVal::Var(t, s),
                    Some((_, Symbol::Attr(ea))) => LVal::Ea(ea),
                    Some(_) => {
                        return self.err("Variable name or custom attribute name required");
                    }
                    None => {
                        let w = self.peek_word()?.unwrap_or_else(|| "".into());
                        match (static_attr(&w), dynamic_attr(&w)) {
                            (Some(s), _) => LVal::Sa(s),
                            (_, Some(e)) => LVal::Ea(e),
                            _ => return self.syntax(),
                        }
                    }
                };
                self.tok = None;
                self.expect_ch(b',')?;
                let t = self.term()?;
                self.expect_ch(b')')?;
                self.expect_ch(b';')?;
                let l = self.line();
                let set = self.setter(&lv, t.clone())?;
                let get = self.getter(&lv);
                let eq = self.at(inst::equal(l, BinOp::Eq, t, get))?;
                let check = self.at(inst::assert(l, eq, "assignment"))?;
                Ok(stmt(l, K::Block(vec![set, check])))
            }
            _ => {
                // 把单词放回去,报它自己的名字
                self.tok = Some(Tok::Word(w));
                self.syntax()
            }
        }
    }

    fn print_args(&mut self) -> PResult<Block> {
        let mut v = Vec::new();
        if !self.is_ch(b';')? {
            loop {
                let t = self.term()?;
                v.push(Inst::new(t.line, FType::Void, K::Print(Box::new(t))));
                if !self.accept_ch(b',')? {
                    break;
                }
            }
        }
        self.expect_ch(b';')?;
        Ok(v)
    }

    fn getter(&self, lv: &LVal) -> Inst {
        let l = self.line();
        match lv {
            LVal::Var(t, s) => Inst::new(l, *t, K::VarGet(*s)),
            LVal::Sa(s) => inst::sa_get(l, *s),
            LVal::Ea(e) => inst::ea_get(l, *e),
        }
    }
    fn setter(&self, lv: &LVal, v: Inst) -> PResult<Inst> {
        let l = self.line();
        self.at(match lv {
            LVal::Var(t, s) => inst::var_set(l, "VAR_SET", *s, *t, v),
            LVal::Sa(s) => inst::sa_set(l, *s, v),
            LVal::Ea(e) => inst::ea_set(l, *e, v),
        })
    }
    /// `x = …;` 或 `x.method(…);`
    fn lvalue_cmd(&mut self, lv: LVal, assign: bool) -> PResult<Inst> {
        if let (LVal::Ea(e), Some(at)) = (&lv, &self.stmt) {
            self.assigned.push((AttrCode(e.code), at.clone()));
        }
        let v = if assign {
            self.term()?
        } else {
            self.expect_ch(b'.')?;
            let obj = self.getter(&lv);
            self.method(obj)?
        };
        self.expect_ch(b';')?;
        if matches!(lv, LVal::Sa(s) if s.readonly()) {
            return self.err("This static attribute is read-only.");
        }
        self.setter(&lv, v)
    }

    fn for_cmd(&mut self) -> PResult<Inst> {
        self.push_scope(true);
        // 两个隐藏的槽:列表和游标
        self.new_slot()?;
        self.new_slot()?;
        let Some(t) = self.try_type()? else {
            if self.peek_known()?.is_some() {
                return self.err("Use of a pre-defined variable in for loop is not allowed");
            }
            return self.syntax();
        };
        let name = self.symbol()?;
        let slot = self.new_slot()?;
        self.define(&name, Symbol::Var(t, slot))?;
        self.expect_kw("in")?;
        // 被遍历的表达式在外层作用域里解析:`for int p in p do`
        let inner = self.scopes.pop().unwrap_or_default();
        let list = self.term()?;
        self.scopes.push(inner);
        self.expect_kw("do")?;
        let body = self.cmd_block()?;
        self.scopes.pop();
        self.at(inst::for_check(&list, &name, t))?;
        let k = K::For {
            slot: slot - 2,
            list: Box::new(list),
            body,
        };
        Ok(Inst::new(self.line(), FType::Void, k))
    }

    fn case_cmd(&mut self) -> PResult<Inst> {
        let val = self.term()?;
        self.expect_ch(b'{')?;
        let mut c = Case {
            val,
            items: Vec::new(),
            branch: Vec::new(),
            blocks: Vec::new(),
            other: None,
        };
        while !self.accept_ch(b'}')? {
            let n = c.blocks.len() as u32;
            if self.accept(&Tok::ElseCol)? {
                c.other.get_or_insert(n);
            } else {
                loop {
                    self.set_item(true, &mut c.items)?;
                    if !self.accept_ch(b',')? {
                        break;
                    }
                }
                self.expect_ch(b':')?;
                c.branch.resize(c.items.len(), n);
            }
            let b = self.cmds_scoped()?;
            c.blocks.push(b);
        }
        Ok(inst::case(self.line(), c))
    }

    fn return_cmd(&mut self) -> PResult<Inst> {
        let v = self.term()?;
        self.expect_ch(b';')?;
        let Some(f) = &self.cur_fn else {
            return self.err("Can't return from a non-function, use accept or reject instead.");
        };
        let (unit, name) = (f.unit as usize, f.name.clone());
        let ret = self.prog.units[unit].ret;
        if ret == FType::Void {
            if v.ty != FType::Void {
                self.warn(format!(
                    "Inferring function {name} return type from its return value: {}",
                    v.ty.name()
                ));
                let args = self.prog.units[unit].args.clone();
                self.prog.units[unit] = Arc::new(Unit::stub(name, args, v.ty));
            }
        } else if ret != v.ty {
            return self.err(format!(
                "Can't return type {} from function {name}, expected {}",
                v.ty.name(),
                ret.name()
            ));
        }
        Ok(Inst::new(self.line(), FType::Void, K::Return(Box::new(v))))
    }

    // ---- 函数与过滤器 ----

    /// `function_body`:旧式变量声明 + `{ … }`。
    fn body(&mut self) -> PResult<Block> {
        while let Some(t) = self.try_type()? {
            let name = self.symbol()?;
            self.expect_ch(b';')?;
            let slot = self.new_slot()?;
            self.define(&name, Symbol::Var(t, slot))?;
        }
        self.expect_ch(b'{')?;
        let b = self.cmds()?;
        self.expect_ch(b'}')?;
        Ok(b)
    }

    pub(super) fn function_def(&mut self) -> PResult<()> {
        let name = self.symbol()?;
        // BIRD 2.17.5 把这种函数的内容记到了关键字的符号上,调用时什么也不做、也不报错
        // (`function_def` 用了 `$2` 而不是 `this_function`)。这里照常执行,提醒一声。
        if super::keywords::KEYWORDS.binary_search(&&*name).is_ok() {
            self.warn(format!(
                "Function name {name} is a keyword, BIRD 2.17.5 silently ignores its body"
            ));
        }
        let unit = self.reserve_unit(&name, Vec::new(), FType::Void);
        self.define(&name, Symbol::Function(unit))?;
        self.push_scope(false);
        self.max_slots = 0;
        let mut args = Vec::new();
        self.expect_ch(b'(')?;
        if !self.accept_ch(b')')? {
            loop {
                let t = self.type_name()?;
                let n = self.symbol()?;
                let last = !self.accept_ch(b';')?;
                if last {
                    self.expect_ch(b')')?;
                }
                if args.len() >= 0xfe {
                    return self.err("Too many declarations, at most 255 allowed");
                }
                let slot = self.new_slot()?;
                self.define(&n, Symbol::Var(t, slot))?;
                args.push(t);
                if last {
                    break;
                }
            }
        }
        let ret = if self.accept(&Tok::Imp)? {
            self.type_name()?
        } else {
            FType::Void
        };
        let name: Arc<str> = (&*name).into();
        self.prog.units[unit as usize] = Arc::new(Unit::stub(name.clone(), args.clone(), ret));
        self.cur_fn = Some(CurFn {
            unit,
            name: name.clone(),
        });
        let b = self.body()?;
        self.cur_fn = None;
        self.scopes.pop();
        let ret = self.prog.units[unit as usize].ret;
        let u = Unit::compile(Some(name), args, ret, self.max_slots, false, b);
        self.prog.units[unit as usize] = Arc::new(u);
        self.keep_sites(unit);
        Ok(())
    }

    fn add_filter(&mut self, name: Option<Rc<str>>, slots: u32, b: Block, cmds: bool) -> FilterId {
        let name = name.map(|n| (&*n).into());
        let u = Unit::compile(name, Vec::new(), FType::Void, slots, true, b);
        let id = self.prog.add_filter(u, cmds);
        self.keep_sites(self.prog.units.len() as u32 - 1);
        id
    }
    /// 把刚解析完的这段代码里记下的位置归到它名下。
    fn keep_sites(&mut self, unit: u32) {
        debug_assert!(self.prog.sites.last().is_none_or(|s| s.0 <= unit));
        let name = self.prog.units[unit as usize].name.clone();
        for (code, p) in self.assigned.drain(..) {
            // 同一个文件的共用一份文件名
            let last = self.prog.sites.last().map(|s| &s.2.file);
            let file = match last {
                Some(f) if **f == *p.file => f.clone(),
                _ => (&*p.file).into(),
            };
            let site = Site {
                unit: name.clone(),
                file,
                line: p.line,
                col: p.col,
            };
            self.prog.sites.push((unit, code, site));
        }
    }
    fn filter_body(&mut self, name: Option<Rc<str>>) -> PResult<FilterId> {
        self.push_scope(false);
        self.max_slots = 0;
        let f = self.cur_fn.take();
        let b = self.body()?;
        self.cur_fn = f;
        self.scopes.pop();
        Ok(self.add_filter(name, self.max_slots, b, false))
    }

    pub(super) fn filter_def(&mut self) -> PResult<()> {
        let name = self.symbol()?;
        // 过滤器体里还不能引用自己,先占住名字
        self.define(&name, Symbol::Filter(FILTER_REJECT))?;
        let id = self.filter_body(Some(name.clone()))?;
        self.set_symbol(&name, Symbol::Filter(id));
        Ok(())
    }

    /// `filter` 关键字之后:名字或匿名过滤器。
    pub(super) fn filter_ref(&mut self) -> PResult<FilterId> {
        if let Some((_, s)) = self.peek_known()? {
            self.tok = None;
            return match s {
                Symbol::Filter(id) => Ok(id),
                _ => self.err("Filter name required"),
            };
        }
        self.filter_body(None)
    }

    pub(super) fn where_filter(&mut self) -> PResult<FilterId> {
        self.expect_kw("where")?;
        let t = self.term()?;
        let l = self.line();
        let die = |v| vec![Inst::new(l, FType::Void, K::Die(v))];
        let c = self.at(inst::cond(l, t, die(Verdict::Accept), die(Verdict::Reject)))?;
        Ok(self.add_filter(None, 0, vec![c], false))
    }

    /// `import` / `export` 后面的部分。
    pub(super) fn imexport(&mut self) -> PResult<FilterId> {
        if self.kw("filter")? {
            self.filter_ref()
        } else if self.is_kw("where")? {
            self.where_filter()
        } else if self.kw("all")? {
            Ok(FILTER_ACCEPT)
        } else if self.kw("none")? {
            Ok(FILTER_REJECT)
        } else {
            self.syntax()
        }
    }

    /// 静态路由后面 `{ … }` 里的语句,`{` 已读过。
    pub(super) fn route_cmds(&mut self) -> PResult<Option<FilterId>> {
        self.push_scope(false);
        self.max_slots = 0;
        let mut b = Vec::new();
        while !self.accept_ch(b'}')? {
            b.push(self.cmd()?);
        }
        self.scopes.pop();
        Ok((!b.is_empty()).then(|| self.add_filter(None, self.max_slots, b, true)))
    }
}
