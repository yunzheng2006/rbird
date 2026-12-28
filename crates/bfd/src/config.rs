//! BFD 配置。缺省值与 bird 的 `proto/bfd/config.Y` 相同,由配置模块填好交进来。

use crate::auth::Password;
use crate::ifs::IfacePattern;
use crate::util::Debug;
use rbird_core::IfIndex;
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum AuthType {
    #[default]
    None = 0,
    Simple = 1,
    KeyedMd5 = 2,
    MeticulousKeyedMd5 = 3,
    KeyedSha1 = 4,
    MeticulousKeyedSha1 = 5,
}

impl AuthType {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthType::None => "None",
            AuthType::Simple => "Simple",
            AuthType::KeyedMd5 => "Keyed MD5",
            AuthType::MeticulousKeyedMd5 => "Meticulous keyed MD5",
            AuthType::KeyedSha1 => "Keyed SHA1",
            AuthType::MeticulousKeyedSha1 => "Meticulous keyed SHA1",
        }
    }
}

/// `interface { … }` 或 `multihop { … }` 里的选项。时间单位微秒。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IfaceOptions {
    pub min_rx: u32,
    pub min_tx: u32,
    pub idle_tx: u32,
    pub multiplier: u8,
    pub passive: bool,
    pub auth: AuthType,
    pub passwords: Arc<[Password]>,
}

impl Default for IfaceOptions {
    fn default() -> Self {
        IfaceOptions {
            min_rx: 10_000,
            min_tx: 100_000,
            idle_tx: 1_000_000,
            multiplier: 5,
            passive: false,
            auth: AuthType::None,
            passwords: Arc::new([]),
        }
    }
}

/// 请求方自带的选项(如 BGP 的 `bfd { … }`),没写的取接口上的。
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct RequestOptions {
    pub min_rx: Option<u32>,
    pub min_tx: Option<u32>,
    pub idle_tx: Option<u32>,
    pub multiplier: Option<u8>,
    pub passive: Option<bool>,
    pub auth: Option<AuthType>,
    pub passwords: Option<Arc<[Password]>>,
}

/// `neighbor <ip> [dev …] [local <ip>] [multihop <bool>]`。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NeighborConfig {
    pub addr: IpAddr,
    pub local: Option<IpAddr>,
    /// 接口名。单跳且没写时按地址找直连接口。
    pub iface: Option<String>,
    pub multihop: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BfdConfig {
    pub name: String,
    pub debug: Debug,
    /// `None` 不限 VRF;`Some(0)` 为默认 VRF。
    pub vrf: Option<IfIndex>,
    pub accept_ipv4: bool,
    pub accept_ipv6: bool,
    pub accept_direct: bool,
    pub accept_multihop: bool,
    pub strict_bind: bool,
    pub zero_udp6_checksum_rx: bool,
    pub ifaces: Vec<(IfacePattern, IfaceOptions)>,
    pub multihop: Option<IfaceOptions>,
    pub neighbors: Vec<NeighborConfig>,
}

impl BfdConfig {
    pub fn new(name: impl Into<String>) -> Self {
        BfdConfig {
            name: name.into(),
            debug: Debug::default(),
            vrf: None,
            accept_ipv4: true,
            accept_ipv6: true,
            accept_direct: true,
            accept_multihop: true,
            strict_bind: false,
            zero_udp6_checksum_rx: false,
            ifaces: Vec::new(),
            multihop: None,
            neighbors: Vec::new(),
        }
    }

    /// 本实例是否接受这样的会话请求。多个 BFD 实例时,守护进程按配置次序交给第一个接受的。
    /// `vrf` 是请求方协议的 VRF 设置;没写和写了默认的一样看待。
    pub fn accepts(&self, addr: IpAddr, direct: bool, vrf: Option<IfIndex>) -> bool {
        self.vrf.is_none_or(|v| v == vrf.unwrap_or_default())
            && (if addr.is_ipv4() {
                self.accept_ipv4
            } else {
                self.accept_ipv6
            })
            && (if direct {
                self.accept_direct
            } else {
                self.accept_multihop
            })
    }
}

/// 数量上限。表在启动时按上限一次分配好。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limits {
    /// 会话数。满了之后新的请求立即得到 AdminDown 通知并记错误日志,已有会话不受影响。
    pub sessions: usize,
    /// 请求数(同一会话可以有多个请求方)。
    pub requests: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            sessions: 1024,
            requests: 4096,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_without_vrf_counts_as_default() {
        let a = "192.0.2.1".parse().unwrap();
        let mut c = BfdConfig::new("b");
        let mut got = |own: Option<u32>| {
            c.vrf = own.map(IfIndex);
            [None, Some(0), Some(9)].map(|q| c.accepts(a, true, q.map(IfIndex)))
        };
        assert_eq!(got(None), [true, true, true]);
        assert_eq!(got(Some(0)), [true, true, false]);
        assert_eq!(got(Some(9)), [false, false, true]);
    }
}
