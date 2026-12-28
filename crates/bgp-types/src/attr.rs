//! 属性编号、名字、标志位(参照 `proto/bgp/attrs.c` 的属性表)。

use rbird_core::AttrCode;

/// BIRD 的 `EA_CODE(PROTOCOL_BGP, id)`;`PROTOCOL_BGP` 是 4。
pub const fn code(id: u8) -> AttrCode {
    AttrCode(4 << 8 | id as u16)
}
/// 是 BGP 属性就返回线路上的类型号。
pub const fn id(c: AttrCode) -> Option<u8> {
    if c.0 >> 8 == 4 {
        Some(c.0 as u8)
    } else {
        None
    }
}

pub const ORIGIN: u8 = 1;
pub const AS_PATH: u8 = 2;
pub const NEXT_HOP: u8 = 3;
pub const MED: u8 = 4;
pub const LOCAL_PREF: u8 = 5;
pub const ATOMIC_AGGR: u8 = 6;
pub const AGGREGATOR: u8 = 7;
pub const COMMUNITY: u8 = 8;
pub const ORIGINATOR_ID: u8 = 9;
pub const CLUSTER_LIST: u8 = 10;
pub const MP_REACH: u8 = 14;
pub const MP_UNREACH: u8 = 15;
pub const EXT_COMMUNITY: u8 = 16;
pub const AS4_PATH: u8 = 17;
pub const AS4_AGGREGATOR: u8 = 18;
pub const AIGP: u8 = 26;
pub const LARGE_COMMUNITY: u8 = 32;
pub const OTC: u8 = 35;
/// BIRD 拿这个号存收到的标签栈。线路上来的一律不收,见 `rbird_bgp` 的解码;我们自己存在别处。
pub const MPLS_LABEL_STACK: u8 = 0xfe;

/// 线路上的标志位。
pub const OPTIONAL: u8 = 0x80;
pub const TRANSITIVE: u8 = 0x40;
pub const PARTIAL: u8 = 0x20;
pub const EXT_LEN: u8 = 0x10;

/// 已知属性的名字和标准标志;未知返回 `None`。
/// 名字是 `show route all` 里 `BGP.` 后面那段。
pub const fn known(id: u8) -> Option<(&'static str, u8)> {
    const T: u8 = TRANSITIVE;
    const O: u8 = OPTIONAL;
    const OT: u8 = OPTIONAL | TRANSITIVE;
    Some(match id {
        ORIGIN => ("origin", T),
        AS_PATH => ("as_path", T),
        NEXT_HOP => ("next_hop", T),
        MED => ("med", O),
        LOCAL_PREF => ("local_pref", T),
        ATOMIC_AGGR => ("atomic_aggr", T),
        AGGREGATOR => ("aggregator", OT),
        COMMUNITY => ("community", OT),
        ORIGINATOR_ID => ("originator_id", O),
        CLUSTER_LIST => ("cluster_list", O),
        MP_REACH => ("mp_reach_nlri", O),
        MP_UNREACH => ("mp_unreach_nlri", O),
        EXT_COMMUNITY => ("ext_community", OT),
        AS4_PATH => ("as4_path", OT),
        AS4_AGGREGATOR => ("as4_aggregator", OT),
        AIGP => ("aigp", O),
        LARGE_COMMUNITY => ("large_community", OT),
        OTC => ("otc", OT),
        // BIRD 没给它写标志,所以带"可选"或"可传递"的都算标志冲突
        MPLS_LABEL_STACK => ("mpls_label_stack", 0),
        _ => return None,
    })
}

/// `IGP` / `EGP` / `Incomplete`。
pub fn origin_name(v: u32) -> &'static str {
    match v {
        0 => "IGP",
        1 => "EGP",
        2 => "Incomplete",
        _ => "?",
    }
}

/// AGGREGATOR(8 字节:4 字节 ASN、4 字节地址)的显示。
pub fn format_aggregator(d: &[u8]) -> String {
    match d {
        &[a, b, c, e, ip0, ip1, ip2, ip3] => {
            let asn = u32::from_be_bytes([a, b, c, e]);
            format!("{ip0}.{ip1}.{ip2}.{ip3} AS{asn}")
        }
        _ => "?".into(),
    }
}

/// AIGP 属性里的度量;没有为 `None`。
pub fn aigp_metric(mut d: &[u8]) -> Option<u64> {
    while let &[t, h, l, ..] = d {
        let len = u16::from_be_bytes([h, l]) as usize;
        if len < 3 || len > d.len() {
            return None;
        }
        if t == 1 {
            return d.get(3..11)?.try_into().ok().map(u64::from_be_bytes);
        }
        d = &d[len..];
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_and_text() {
        assert_eq!(code(AS_PATH), AttrCode(0x402));
        assert_eq!(id(AttrCode(0x420)), Some(LARGE_COMMUNITY));
        assert_eq!(id(AttrCode(0x20)), None);
        assert_eq!(
            format_aggregator(&[0, 1, 0, 0, 192, 0, 2, 1]),
            "192.0.2.1 AS65536"
        );
        assert_eq!(aigp_metric(&[1, 0, 11, 0, 0, 0, 0, 0, 0, 1, 0]), Some(256));
        assert_eq!(aigp_metric(&[1, 0, 2, 0]), None);
    }
}
