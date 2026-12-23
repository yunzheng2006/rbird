//! flowspec 常量。只用于语言里的 `prefix` 值(取前缀、比较、显示),路由表和协议都不支持。
//! 参照 `lib/flowspec.c`。

use super::net::Px;
use rbird_core::{Prefix4, Prefix6};
use std::cmp::Ordering;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const OP_EQ: u8 = 1;
pub const OP_GEQ: u8 = 3;
pub const OP_LEQ: u8 = 5;
pub const OP_AND: u8 = 0x40;

/// 组件类型号。
pub mod ty {
    pub const DST: u8 = 1;
    pub const SRC: u8 = 2;
    pub const PROTO: u8 = 3;
    pub const PORT: u8 = 4;
    pub const DPORT: u8 = 5;
    pub const SPORT: u8 = 6;
    pub const ICMP_TYPE: u8 = 7;
    pub const ICMP_CODE: u8 = 8;
    pub const TCP_FLAGS: u8 = 9;
    pub const LENGTH: u8 = 10;
    pub const DSCP: u8 = 11;
    pub const FRAGMENT: u8 = 12;
    pub const LABEL: u8 = 13;
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Part {
    Prefix {
        px: Px,
        offset: u8,
    },
    /// (操作符, 值)
    Ops(Vec<(u8, u32)>),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Flow {
    pub ipv6: bool,
    /// 按类型号升序。
    pub parts: Vec<(u8, Part)>,
}

pub fn type_name(t: u8, ipv6: bool) -> &'static str {
    match t {
        ty::DST => "dst",
        ty::SRC => "src",
        ty::PROTO if ipv6 => "next header",
        ty::PROTO => "proto",
        ty::PORT => "port",
        ty::DPORT => "dport",
        ty::SPORT => "sport",
        ty::ICMP_TYPE => "icmp type",
        ty::ICMP_CODE => "icmp code",
        ty::TCP_FLAGS => "tcp flags",
        ty::LENGTH => "length",
        ty::DSCP => "dscp",
        ty::FRAGMENT => "fragment",
        _ => "label",
    }
}

impl Flow {
    fn prefix(&self, t: u8) -> Px {
        self.parts
            .iter()
            .find_map(|(k, p)| match p {
                Part::Prefix { px, .. } if *k == t => Some(*px),
                _ => None,
            })
            .or_else(|| {
                if self.ipv6 {
                    Prefix6::new(Ipv6Addr::UNSPECIFIED, 0).map(Px::V6)
                } else {
                    Prefix4::new(Ipv4Addr::UNSPECIFIED, 0).map(Px::V4)
                }
            })
            .expect("零长度前缀总是合法")
    }
    pub fn dst(&self) -> Px {
        self.prefix(ty::DST)
    }
    pub fn src(&self) -> Px {
        self.prefix(ty::SRC)
    }
    pub fn compare(&self, o: &Flow) -> Ordering {
        self.dst()
            .cmp(&o.dst())
            .then_with(|| self.parts.cmp(&o.parts))
    }
    /// 加一个组件;同类组件已有时忽略后来的。
    pub fn add(&mut self, t: u8, p: Part) {
        match self.parts.binary_search_by_key(&t, |x| x.0) {
            Ok(_) => {}
            Err(i) => self.parts.insert(i, (t, p)),
        }
    }
}

/// 数值参数的范围检查(`flow_check_cf_numeric_arg`)。
pub fn check_value(t: u8, ipv6: bool, v: u32) -> Result<(), String> {
    let max = match t {
        ty::DSCP => 0x3f,
        ty::PROTO | ty::ICMP_TYPE | ty::ICMP_CODE => 0xff,
        ty::PORT | ty::DPORT | ty::SPORT | ty::LENGTH => 0xffff,
        _ => return Ok(()),
    };
    if v > max {
        return Err(format!(
            "{} value {v} out of range (0-{max})",
            type_name(t, ipv6)
        ));
    }
    Ok(())
}

pub fn check_mask(t: u8, ipv6: bool, neg: bool, val: u32, mask: u32) -> Result<(), String> {
    if neg && val != 0 && val != mask {
        return Err("For negation, value must be zero or bitmask".into());
    }
    if t == ty::TCP_FLAGS && mask & !0xfff != 0 {
        return Err(format!("Invalid mask 0x{mask:x}, must not exceed 0xfff"));
    }
    let valid = if ipv6 { 0x0e } else { 0x0f };
    if t == ty::FRAGMENT && mask & !valid != 0 {
        return Err(format!(
            "Invalid mask 0x{mask:x}, must not exceed 0x{valid:x}"
        ));
    }
    if val & !mask != 0 {
        return Err(format!("Value 0x{val:x} outside bitmask 0x{mask:x}"));
    }
    Ok(())
}

/// `flow_builder_add_val_mask`。
pub fn push_mask(ops: &mut Vec<(u8, u32)>, mut op: u8, val: u32, mask: u32) {
    let (a, b) = (val & mask, !val & mask);
    if a != 0 {
        ops.push((op ^ 1, a));
        op |= OP_AND;
    }
    if b != 0 {
        ops.push((op ^ 2, b));
    }
}

fn fmt_num(f: &mut fmt::Formatter<'_>, ops: &[(u8, u32)]) -> fmt::Result {
    let mut i = 0;
    let mut last = 0u8;
    while let Some(&(op, val)) = ops.get(i) {
        let k = op & 7;
        if i > 0 {
            if op & OP_AND == 0 && matches!(k, OP_EQ | OP_GEQ) && matches!(last & 7, OP_EQ | OP_LEQ)
            {
                f.write_str(",")?;
            } else if op & OP_AND != 0 {
                f.write_str(" && ")?;
            } else {
                f.write_str(" || ")?;
            }
        }
        last = op;
        i += 1;
        match ops.get(i) {
            Some(&(op2, v2))
                if op & OP_AND == 0 && op2 & OP_AND != 0 && k == OP_GEQ && op2 & 7 == OP_LEQ =>
            {
                write!(f, "{val}..{v2}")?;
                last = op2;
                i += 1;
            }
            _ if k == OP_EQ => write!(f, "{val}")?,
            _ => {
                let s = ["false", "=", ">", ">=", "<", "<=", "!=", "true"][k as usize];
                write!(f, "{s} {val}")?
            }
        }
    }
    Ok(())
}

fn fmt_mask(f: &mut fmt::Formatter<'_>, t: u8, ops: &[(u8, u32)]) -> fmt::Result {
    for (i, &(op, val)) in ops.iter().enumerate() {
        if i > 0 {
            f.write_str(if op & OP_AND != 0 { " && " } else { " || " })?;
        }
        if matches!(op & 3, 0 | 3) {
            f.write_str("!")?;
        }
        let name = match val {
            1 => "dont_fragment",
            2 => "is_fragment",
            4 => "first_fragment",
            8 => "last_fragment",
            _ => "",
        };
        if t == ty::FRAGMENT && !name.is_empty() {
            write!(f, "{}{name}", if op & 1 != 0 { "" } else { "!" })?;
        } else {
            write!(f, "0x{:x}/0x{val:x}", if op & 1 != 0 { val } else { 0 })?;
        }
    }
    Ok(())
}

impl fmt::Display for Flow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "flow{} {{ ", if self.ipv6 { 6 } else { 4 })?;
        for (t, p) in &self.parts {
            write!(f, "{} ", type_name(*t, self.ipv6))?;
            match p {
                Part::Prefix { px, offset } => {
                    write!(f, "{px}")?;
                    if *offset != 0 {
                        write!(f, " offset {offset}")?;
                    }
                }
                Part::Ops(o) if matches!(*t, ty::TCP_FLAGS | ty::FRAGMENT) => fmt_mask(f, *t, o)?,
                Part::Ops(o) => fmt_num(f, o)?,
            }
            f.write_str("; ")?;
        }
        f.write_str("}")
    }
}
