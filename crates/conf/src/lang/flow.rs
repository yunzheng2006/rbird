//! 配置里写 flowspec 时的检查。格式、拼装、显示在 [`rbird_core::flow`]。参照 `lib/flowspec.c`。

pub use rbird_core::flow::*;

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
