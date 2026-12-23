//! 接口匹配(`iface_patt_match`),direct、device、OSPF、BFD、`router id from` 共用。

use crate::config::IfacePattern;
use crate::lang::net::{to_v6, FNet};
use crate::lang::value::patmatch;
use std::net::IpAddr;

impl IfacePattern {
    fn hit(&self, name: &str, addr: Option<(IpAddr, Option<IpAddr>)>) -> Option<bool> {
        let mut pos = self.positive;
        if let Some(p) = &self.name {
            // 引号里以 `-` 开头也表示取反
            let p = match p.strip_prefix('-') {
                Some(rest) => {
                    pos = !pos;
                    rest
                }
                None => p,
            };
            if !patmatch(p.as_bytes(), name.as_bytes()) {
                return None;
            }
        }
        let Some(px) = self.prefix.and_then(|n| FNet::Core(n).px()) else {
            return Some(pos);
        };
        // 长度为 0 的前缀 BIRD 当作没写
        if FNet::from(px).plen() == 0 {
            return Some(pos);
        }
        let (ip, peer) = addr?;
        let inside = |a: IpAddr| px.contains_ip(to_v6(a));
        (inside(ip) || peer.is_some_and(inside)).then_some(pos)
    }
}

/// 一条 `interface` 语句是否匹配。`addr` 是接口的一个地址及点对点对端;
/// 只按名字匹配时给 `None`。第一个命中的项说了算,都没命中为 `false`。
pub fn iface_match(
    pats: &[IfacePattern],
    name: &str,
    addr: Option<(IpAddr, Option<IpAddr>)>,
) -> bool {
    pats.iter().find_map(|p| p.hit(name, addr)).unwrap_or(false)
}
