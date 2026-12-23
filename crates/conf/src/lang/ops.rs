//! 单条运算的实现,常量折叠和运行时共用。

use super::inst::{BinOp, UnOp};
use super::net::FNet;
use super::value::{FType, Value, CMP_ERR, R};
use rbird_bgp_types::{aspath, community as comm};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

/// 单个列表最多占多少字节。BGP 报文最长 64 KB,正常配置碰不到;防止写错的循环把内存吃光。
pub const MAX_LIST: usize = 1 << 20;

fn type_err<T>(op: &str, n: u32, want: FType, got: &Value<'_>) -> Result<T, String> {
    Err(format!(
        "Argument {n} of {op} must be of type {}, got type {}",
        want.name(),
        got.ty().name()
    ))
}

macro_rules! arg {
    ($v:expr, $variant:ident, $n:expr, $op:expr, $t:ident) => {
        match $v {
            Value::$variant(x) => x,
            v => return type_err($op, $n, FType::$t, v),
        }
    };
}

fn cap<T>(l: Arc<[T]>) -> Result<Arc<[T]>, String> {
    if std::mem::size_of_val(&*l) > MAX_LIST {
        return Err("List too long".into());
    }
    Ok(l)
}

fn hex(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut hi = None;
    for c in s.chars() {
        match (c.to_digit(16), hi) {
            (Some(d), None) => hi = Some(d),
            (Some(d), Some(h)) => {
                out.push((h << 4 | d) as u8);
                hi = None;
            }
            (None, None) if " -.:".contains(c) => {}
            _ => return None,
        }
    }
    hi.is_none().then_some(out)
}
/// `hex:` 常量与 `from_hex()` 共用的解码。
pub fn parse_hex(s: &str) -> Option<Vec<u8>> {
    hex(s)
}

#[inline]
pub fn bin<'a>(op: BinOp, a: &Value<'a>, b: &Value<'_>) -> Result<Value<'a>, String> {
    let int = |n: &'static str| -> Result<(u32, u32), String> {
        Ok((*arg!(a, Int, 1, n, Int), *arg!(b, Int, 2, n, Int)))
    };
    Ok(match op {
        BinOp::Add => {
            let (x, y) = int("ADD")?;
            Value::Int(x.wrapping_add(y))
        }
        BinOp::Sub => {
            let (x, y) = int("SUBTRACT")?;
            Value::Int(x.wrapping_sub(y))
        }
        BinOp::Mul => {
            let (x, y) = int("MULTIPLY")?;
            Value::Int(x.wrapping_mul(y))
        }
        BinOp::Div => {
            let (x, y) = int("DIVIDE")?;
            let Some(q) = x.checked_div(y) else {
                return Err("Mother told me not to divide by 0".into());
            };
            Value::Int(q)
        }
        BinOp::Eq => Value::Bool(a.same(b)),
        BinOp::Neq => Value::Bool(!a.same(b)),
        BinOp::Lt | BinOp::Lte => match a.compare(b) {
            CMP_ERR => return Err("Can't compare values of incompatible types".into()),
            c => Value::Bool(if op == BinOp::Lt { c == -1 } else { c != 1 }),
        },
        BinOp::Match => match a.in_range(b) {
            Some(x) => Value::Bool(x),
            None => return Err("~ applied on unknown type pair".into()),
        },
        BinOp::NotMatch => match a.in_range(b) {
            Some(x) => Value::Bool(!x),
            None => return Err("!~ applied on unknown type pair".into()),
        },
        BinOp::Pair => {
            let (x, y) = int("PAIR_CONSTRUCT")?;
            if x > 0xffff || y > 0xffff {
                return Err("Can't operate with value out of bounds in pair constructor".into());
            }
            Value::Pair(x << 16 | y)
        }
        BinOp::Ec(kind) => Value::Ec(make_ec(kind, a, *arg!(b, Int, 2, "EC_CONSTRUCT", Int))?),
        BinOp::IpMask => {
            let ip = arg!(a, Ip, 1, "IP_MASK", Ip);
            let n = *arg!(b, Int, 2, "IP_MASK", Int);
            Value::Ip(match ip.to_ipv4_mapped() {
                Some(v4) => {
                    let m = (!0u32).checked_shl(32 - n.min(32)).unwrap_or(0);
                    Ipv4Addr::from(u32::from(v4) & m).to_ipv6_mapped()
                }
                None => {
                    let m = (!0u128).checked_shl(128 - n.min(128)).unwrap_or(0);
                    Ipv6Addr::from(u128::from(*ip) & m)
                }
            })
        }
        BinOp::PathPrepend => {
            let p = arg!(a, Path, 1, "PATH_PREPEND", Path);
            let x = *arg!(b, Int, 2, "PATH_PREPEND", Int);
            Value::Path(R::O(cap(aspath::prepend(p, x))?))
        }
        BinOp::PathDelete | BinOp::PathFilter => {
            let keep = op == BinOp::PathFilter;
            let p = arg!(a, Path, 1, "PATH_FILTER", Path);
            Value::Path(R::O(match b {
                Value::Int(x) => aspath::retain(p, |a| (a == *x) == keep),
                Value::Set(s) if s.is_int() => aspath::retain(p, |a| s.find_int(a) == keep),
                Value::Set(_) => return Err("Mismatched set type".into()),
                v => return type_err("PATH_FILTER", 2, FType::Set, v),
            }))
        }
        BinOp::ListAdd => list_add(a, b)?,
        BinOp::ListDelete => list_filter(a, b, false)?,
        BinOp::ListFilter => list_filter(a, b, true)?,
    })
}

fn make_ec(kind: u16, a: &Value<'_>, val: u32) -> Result<u64, String> {
    let (v4, key) = match a {
        Value::Int(x) => (false, *x),
        Value::Quad(x) => (true, *x),
        v => match v.as_ip4() {
            Some(x) => (true, x),
            None => {
                return Err(format!(
                    "Argument 1 of EC constructor must be integer or IPv4 address, got 0x{:02x}",
                    v.ty() as u8
                ))
            }
        },
    };
    if kind == EC_GENERIC {
        Ok(comm::ec_generic(key, val))
    } else if v4 {
        if val > 0xffff {
            return Err(format!(
                "4-byte value {val} can't be used with IP-address key in extended community"
            ));
        }
        Ok(comm::ec_ip4(kind, key, val))
    } else if key >= 0x10000 && val > 0xffff {
        Err(format!(
            "4-byte value {val} can't be used with 4-byte ASN in extended community"
        ))
    } else {
        Ok(comm::ec_as(kind, key, val))
    }
}
pub const EC_GENERIC: u16 = 0xffff;

fn community(v: &Value<'_>) -> Result<u32, String> {
    match v {
        Value::Pair(x) | Value::Int(x) | Value::Quad(x) => Ok(*x),
        v => v.as_ip4().ok_or_else(|| "Mismatched IP type".into()),
    }
}

/// 加一个。已经有就不动,省掉一次复制。
fn add_one<'a, T: Copy + PartialEq>(l: &R<'a, [T]>, x: T) -> Result<R<'a, [T]>, String>
where
    for<'x> &'x [T]: Into<Arc<[T]>>,
{
    if l.contains(&x) {
        return Ok(l.clone());
    }
    Ok(R::O(cap(comm::add(&l.to_arc(), x))?))
}
fn add_all<'a, T: Copy + PartialEq>(l: &R<'a, [T]>, m: &[T]) -> Result<R<'a, [T]>, String>
where
    for<'x> &'x [T]: Into<Arc<[T]>>,
{
    if m.iter().all(|x| l.contains(x)) {
        return Ok(l.clone());
    }
    Ok(R::O(cap(comm::union(&l.to_arc(), m))?))
}
/// 只留 `keep` 为真的。全都留下时不复制。
fn keep_some<'a, T: Copy>(l: &R<'a, [T]>, keep: impl Fn(&T) -> bool) -> R<'a, [T]>
where
    for<'x> &'x [T]: Into<Arc<[T]>>,
{
    if l.iter().all(&keep) {
        return l.clone();
    }
    R::O(comm::retain(&l.to_arc(), keep))
}

fn list_add<'a>(a: &Value<'a>, b: &Value<'_>) -> Result<Value<'a>, String> {
    Ok(match (a, b) {
        (Value::Clist(l), Value::Clist(m)) => Value::Clist(add_all(l, m)?),
        (Value::Clist(l), v) => Value::Clist(add_one(l, community(v)?)?),
        (Value::Eclist(l), Value::Eclist(m)) => Value::Eclist(add_all(l, m)?),
        (Value::Eclist(l), Value::Ec(x)) => Value::Eclist(add_one(l, *x)?),
        (Value::Lclist(l), Value::Lclist(m)) => Value::Lclist(add_all(l, m)?),
        (Value::Lclist(l), Value::Lc(x)) => Value::Lclist(add_one(l, *x)?),
        (a, b) => return Err(format!("Can't add {} to {}", b.ty().name(), a.ty().name())),
    })
}

fn list_filter<'a>(a: &Value<'a>, b: &Value<'_>, keep: bool) -> Result<Value<'a>, String> {
    let bad = || Err("Mismatched set type".to_string());
    Ok(match (a, b) {
        (Value::Clist(l), Value::Set(s)) => {
            let quad = match s.clist_element() {
                Some(q) => q,
                None if s.is_empty() => false,
                None => return bad(),
            };
            Value::Clist(keep_some(l, |x| s.find_community(quad, *x) == keep))
        }
        (Value::Clist(l), Value::Clist(m)) => Value::Clist(keep_some(l, |x| m.contains(x) == keep)),
        (Value::Clist(l), v) if !keep => {
            let x = community(v)?;
            Value::Clist(keep_some(l, |y| *y != x))
        }
        (Value::Eclist(l), Value::Set(s)) => {
            if !s.is_empty() && !s.is_ec() {
                return bad();
            }
            Value::Eclist(keep_some(l, |x| s.find_ec(*x) == keep))
        }
        (Value::Eclist(l), Value::Eclist(m)) => {
            Value::Eclist(keep_some(l, |x| m.contains(x) == keep))
        }
        (Value::Eclist(l), Value::Ec(x)) if !keep => Value::Eclist(keep_some(l, |y| y != x)),
        (Value::Lclist(l), Value::Set(s)) => {
            if !s.is_empty() && !s.is_lc() {
                return bad();
            }
            Value::Lclist(keep_some(l, |x| s.find_lc(x) == keep))
        }
        (Value::Lclist(l), Value::Lclist(m)) => {
            Value::Lclist(keep_some(l, |x| m.contains(x) == keep))
        }
        (Value::Lclist(l), Value::Lc(x)) if !keep => Value::Lclist(keep_some(l, |y| y != x)),
        (a, b) => {
            return Err(format!(
                "Can't filter {} by {}",
                a.ty().name(),
                b.ty().name()
            ))
        }
    })
}

#[inline]
pub fn un<'a>(op: UnOp, a: &Value<'_>) -> Result<Value<'a>, String> {
    macro_rules! net {
        () => {
            arg!(a, Net, 1, "NET method", Net)
        };
    }
    macro_rules! path {
        () => {
            arg!(a, Path, 1, "PATH method", Path)
        };
    }
    Ok(match op {
        UnOp::Not => Value::Bool(!*arg!(a, Bool, 1, "NOT", Bool)),
        UnOp::Defined => Value::Bool(!a.is_undefined()),
        UnOp::FromHex => match hex(arg!(a, Str, 1, "FROM_HEX", String)) {
            Some(v) => Value::Bytes(R::O(v.into())),
            None => return Err("Invalid hex string".into()),
        },
        UnOp::Format => Value::Str(R::O(a.format().into())),
        UnOp::NetType => Value::Enum(FType::EnumNetType, net!().kind() as u32),
        UnOp::IsV4 => {
            arg!(a, Ip, 1, "is_v4", Ip);
            Value::Bool(a.as_ip4().is_some())
        }
        UnOp::Len => Value::Int(match a {
            Value::Net(n) => n.plen(),
            Value::Path(p) => aspath::length(p),
            Value::Clist(l) => l.len() as u32,
            Value::Eclist(l) => l.len() as u32,
            Value::Lclist(l) => l.len() as u32,
            v => return type_err("len", 1, FType::Net, v),
        }),
        UnOp::Src | UnOp::Dst => match net!().src_dst() {
            Some((s, d)) => {
                let px = if op == UnOp::Src { s } else { d };
                Value::Net(R::O(Arc::new(FNet::from(px))))
            }
            None => return Err("Flow or SADR expected".into()),
        },
        UnOp::MaxLen | UnOp::NetAsn => match net!().roa() {
            Some((m, asn)) => Value::Int(if op == UnOp::MaxLen { m } else { asn }),
            None => return Err("ROA expected".into()),
        },
        UnOp::NetIp => Value::Ip(net!().ip()),
        UnOp::NetRd => match net!().rd() {
            Some(rd) => Value::Rd(rd.0),
            None => return Err("VPN address expected".into()),
        },
        UnOp::First => Value::Int(aspath::first(path!()).unwrap_or(0)),
        UnOp::Last => Value::Int(aspath::last(path!()).unwrap_or(0)),
        UnOp::LastNonaggregated => Value::Int(aspath::last_nonaggregated(path!())),
        UnOp::PairAsn => Value::Int(arg!(a, Pair, 1, "asn", Pair) >> 16),
        UnOp::PairData => Value::Int(arg!(a, Pair, 1, "data", Pair) & 0xffff),
        UnOp::LcAsn => Value::Int(arg!(a, Lc, 1, "asn", Lc)[0]),
        UnOp::LcData1 => Value::Int(arg!(a, Lc, 1, "data1", Lc)[1]),
        UnOp::LcData2 => Value::Int(arg!(a, Lc, 1, "data2", Lc)[2]),
        UnOp::Min | UnOp::Max => {
            fn pick<T: Copy + Ord + Default>(l: &[T], op: UnOp) -> T {
                let it = l.iter().copied();
                if op == UnOp::Min { it.min() } else { it.max() }.unwrap_or_default()
            }
            match a {
                Value::Clist(l) => Value::Pair(pick(l, op)),
                Value::Eclist(l) => Value::Ec(pick(l, op)),
                Value::Lclist(l) => Value::Lc(pick(l, op)),
                v => return type_err("min/max", 1, FType::Clist, v),
            }
        }
        UnOp::Empty => Value::empty(a.ty()),
    })
}
