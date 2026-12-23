//! 从解析好的配置换算成 BFD 自己的配置。

use crate::auth::{Alg, Password};
use crate::config::*;
use crate::ifs::{IfacePattern, PatternItem};
use crate::util::Debug;
use rbird_conf as c;
use rbird_core::{IfIndex, Secret};
use std::sync::Arc;
use std::time::Duration;

/// 微秒,超出时取最大值。
fn us(d: Duration) -> u32 {
    d.as_micros().min(u32::MAX as u128) as u32
}

pub fn pattern(p: &[c::IfacePattern]) -> IfacePattern {
    IfacePattern(
        p.iter()
            .map(|p| PatternItem {
                positive: p.positive,
                name: p.name.clone(),
                prefix: p.prefix,
            })
            .collect(),
    )
}

pub fn debug(flags: u32) -> Debug {
    Debug {
        events: flags & c::debug::EVENTS != 0,
        packets: flags & c::debug::PACKETS != 0,
    }
}

fn alg(a: c::MacAlg) -> Option<Alg> {
    use c::MacAlg as M;
    Some(match a {
        M::Md5 => Alg::Md5,
        M::Sha1 => Alg::Sha1,
        M::Sha256 => Alg::Sha256,
        M::Sha384 => Alg::Sha384,
        M::Sha512 => Alg::Sha512,
        M::Blake2s128 => Alg::Blake2s128,
        M::Blake2s256 => Alg::Blake2s256,
        M::Blake2b256 => Alg::Blake2b256,
        M::Blake2b512 => Alg::Blake2b512,
        M::HmacMd5 => Alg::HmacMd5,
        M::HmacSha1 => Alg::HmacSha1,
        M::HmacSha256 => Alg::HmacSha256,
        M::HmacSha384 => Alg::HmacSha384,
        M::HmacSha512 => Alg::HmacSha512,
        // 只有 TCP-AO 用,配置检查不会让它出现在这里
        M::CmacAes128 => return None,
    })
}

pub fn passwords(l: &[c::Password]) -> Arc<[Password]> {
    l.iter()
        .map(|p| Password {
            password: Secret::new(p.key.0.clone()),
            id: p.id,
            alg: p.alg.and_then(alg),
            accept_from: p.acc_from,
            accept_to: p.acc_to,
            generate_from: p.gen_from,
            generate_to: p.gen_to,
        })
        .collect()
}

fn auth(a: c::BfdAuth) -> AuthType {
    match a {
        c::BfdAuth::None => AuthType::None,
        c::BfdAuth::Simple => AuthType::Simple,
        c::BfdAuth::KeyedMd5 => AuthType::KeyedMd5,
        c::BfdAuth::MeticulousKeyedMd5 => AuthType::MeticulousKeyedMd5,
        c::BfdAuth::KeyedSha1 => AuthType::KeyedSha1,
        c::BfdAuth::MeticulousKeyedSha1 => AuthType::MeticulousKeyedSha1,
    }
}

fn iface(i: &c::BfdIface) -> IfaceOptions {
    IfaceOptions {
        min_rx: us(i.min_rx),
        min_tx: us(i.min_tx),
        idle_tx: us(i.idle_tx),
        multiplier: i.multiplier,
        passive: i.passive,
        auth: auth(i.auth),
        passwords: passwords(&i.passwords),
    }
}

/// 协议里 `bfd { … }` 的选项,给会话请求用。
pub fn request_options(o: &c::BfdOptions) -> RequestOptions {
    RequestOptions {
        min_rx: o.min_rx.map(us),
        min_tx: o.min_tx.map(us),
        idle_tx: o.idle_tx.map(us),
        multiplier: o.multiplier,
        passive: o.passive,
        auth: Some(auth(o.auth)).filter(|a| *a != AuthType::None),
        passwords: (!o.passwords.is_empty()).then(|| passwords(&o.passwords)),
    }
}

/// `vrf`:`None` 不限,`Some(0)` 默认 VRF,其余是由调用方按名字查到的主设备编号。
/// 不是 BFD 协议时返回 `None`。
pub fn config(p: &c::ProtoConfig, vrf: Option<IfIndex>) -> Option<BfdConfig> {
    let c::ProtoKind::Bfd(b) = &p.kind else {
        return None;
    };
    let mut o = BfdConfig::new(&*p.name);
    o.debug = debug(p.debug);
    o.vrf = vrf;
    o.accept_ipv4 = b.accept_ipv4;
    o.accept_ipv6 = b.accept_ipv6;
    o.accept_direct = b.accept_direct;
    o.accept_multihop = b.accept_multihop;
    o.strict_bind = b.strict_bind;
    o.zero_udp6_checksum_rx = b.zero_udp6_checksum_rx;
    o.ifaces = b
        .ifaces
        .iter()
        .map(|i| (pattern(&i.patterns), iface(i)))
        .collect();
    o.multihop = b.multihop.as_ref().map(iface);
    o.neighbors = b
        .neighbors
        .iter()
        .map(|n| NeighborConfig {
            addr: n.addr,
            local: n.local,
            iface: n.iface.clone(),
            multihop: n.multihop,
        })
        .collect();
    Some(o)
}
