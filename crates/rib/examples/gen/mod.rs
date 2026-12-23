//! 造路由:形状接近真实全表,同样的编号总是得到同样的路由。
use rbird_core::*;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

/// 相邻这么多个前缀共用一份属性。
pub const GROUP: u64 = 5;

pub fn mix(x: u64) -> u64 {
    let x = (x ^ x >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let x = (x ^ x >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ x >> 31
}
/// 第 `peer` 个来源(0..3)带不带第 `g` 组前缀:分别约 100%、60%、40%。
#[allow(dead_code)] // 两个例子共用本文件,喂路由的那个用不到
pub fn has(peer: u32, g: u64) -> bool {
    mix(g ^ 77) % 10 < [10, 6, 4][peer as usize]
}

pub fn attrs(peer: u32, k: u64, v6: bool, via: Option<&Arc<Recursive>>) -> Arc<RouteAttrs> {
    let h = mix(k ^ (peer as u64) << 40);
    let gw = if v6 {
        Ipv6Addr::from(0x2001_0db8_u128 << 96 | peer as u128).into()
    } else {
        Ipv4Addr::from(0xc633_6400 + peer).into()
    };
    let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::via(gw, IfIndex(1)), 100);
    a.from = Some(gw);
    if let Some(r) = via {
        a.dest = Dest::None;
        a.recursive = Some(r.clone());
    }
    let n = 2 + (h % 4) as u8;
    let mut path = vec![2, n];
    for i in 0..n {
        path.extend((4_200_000_000 + (mix(h + i as u64) % 60000) as u32).to_be_bytes());
    }
    let comm: Vec<u32> = (0..h % 6).map(|i| mix(h ^ i) as u32).collect();
    let mut b = ExtBuilder::new();
    let t = AttrFlags(0x40);
    b.push(AttrCode::BGP_ORIGIN, t, AttrRef::U32(0));
    b.push(AttrCode::BGP_AS_PATH, t, AttrRef::AsPath(&path));
    b.push(AttrCode::BGP_NEXT_HOP, t, AttrRef::NextHop(gw, None));
    b.push(AttrCode::BGP_LOCAL_PREF, t, AttrRef::U32(100 + peer));
    if !comm.is_empty() {
        b.push(
            AttrCode::BGP_COMMUNITY,
            AttrFlags(0xc0),
            AttrRef::Clist(&comm),
        );
    }
    a.ext = b.finish();
    Arc::new(a)
}

/// 前缀各不相同,取自保留段(240/4、fd00::/8),不对应任何真实网络。
/// 地址顺序打乱(每 2^20 个一段内一一对应)。按地址从小到大撤,正好撞上内核删 IPv4 路由
/// 最慢的情形:每删一条都要扫过前面已经空了的一大段;真实的表不会这么整齐。
pub fn prefix4(i: u64) -> Net {
    let i = i & !0xf_ffff | i.wrapping_mul(0x9_e375) & 0xf_ffff;
    let l = 24 + [0, 0, 0, 0, 0, 0, 1, 2][(mix(i) % 8) as usize];
    let a = (0xf000_0000 | (i as u32) << 8).into();
    Net::Ip4(Prefix4::masked(a, l).unwrap())
}
pub fn prefix6(i: u64) -> Net {
    let a = 0xfd00_u128 << 112 | (i as u128) << 80;
    Net::Ip6(Prefix6::masked(a.into(), 48).unwrap())
}
