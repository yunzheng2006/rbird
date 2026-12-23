//! 网络接口。

use crate::ids::IfIndex;
use crate::net::{Net, Prefix4, Prefix6, Scope};
use std::net::IpAddr;

/// 接口标志,含义同 BIRD 的 `IF_*`(按 `nl_parse_link` 换算过,不是内核的 `IFF_*`)。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct IfaceFlags {
    /// 可用:管理状态开启,且所属主设备已知(`IF_UP`)。
    pub up: bool,
    pub admin_up: bool,
    pub link_up: bool,
    pub loopback: bool,
    pub broadcast: bool,
    pub multicast: bool,
    pub multiaccess: bool,
    /// 路由协议默认不用(环回)。
    pub ignore: bool,
    /// 自己就是 VRF 主设备。
    pub vrf: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AddrKind {
    /// 普通网段地址。
    Net,
    /// 点对点:`prefix` 是**对端**的主机路由。
    Peer,
    /// /32 或 /128。
    Host,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IfaceAddr {
    pub ip: IpAddr,
    /// 所在网段,主机位为 0。
    pub prefix: IpAddr,
    pub plen: u8,
    /// 点对点的对端,或 /30、/31、/127 的另一头(BIRD 的 `opposite`)。
    pub peer: Option<IpAddr>,
    pub brd: Option<IpAddr>,
    pub scope: Scope,
    pub kind: AddrKind,
    pub secondary: bool,
    /// 该接口在本地址族(IPv6 再分全局与本地链路)的首选地址。
    pub primary: bool,
}

fn is_ll(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(a) if a.is_unicast_link_local())
}

impl IfaceAddr {
    /// 从地址、长度、对端推出其余字段;`peer` 只在主机长度且与 `ip` 不同时算点对点。
    /// `brd`、`secondary`、`primary` 自己再填。
    pub fn new(ip: IpAddr, plen: u8, peer: Option<IpAddr>) -> Self {
        let host = if ip.is_ipv4() { 32 } else { 128 };
        let (kind, base) = match peer {
            Some(p) if plen >= host && p != ip => (AddrKind::Peer, p),
            _ if plen >= host => (AddrKind::Host, ip),
            _ => (AddrKind::Net, ip),
        };
        let prefix = match base {
            IpAddr::V4(a) => Prefix4::masked(a, plen).map(|p| p.addr().into()),
            IpAddr::V6(a) => Prefix6::masked(a, plen).map(|p| p.addr().into()),
        };
        let scope = match ip {
            IpAddr::V4(a) => crate::net::host_scope4(a),
            IpAddr::V6(a) => crate::net::host_scope6(a),
        };
        Self {
            ip,
            prefix: prefix.unwrap_or(base),
            plen,
            peer,
            brd: None,
            scope: scope.unwrap_or(Scope::Undefined),
            kind,
            secondary: false,
            primary: false,
        }
    }
    /// 所在网段;点对点时是对端的主机路由。
    pub fn net(&self) -> Option<Net> {
        match self.prefix {
            IpAddr::V4(a) => Prefix4::masked(a, self.plen).map(Net::Ip4),
            IpAddr::V6(a) => Prefix6::masked(a, self.plen).map(Net::Ip6),
        }
    }
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.net().is_some_and(|n| n.covers(&Net::host(ip)))
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Iface {
    pub index: IfIndex,
    pub name: String,
    pub mtu: u32,
    pub flags: IfaceFlags,
    /// 所属 VRF 等主设备;没有为 0。
    pub master: IfIndex,
    /// 主设备的名字;还没见到时为 `None`。
    pub master_name: Option<String>,
    pub addrs: Vec<IfaceAddr>,
}

impl Iface {
    /// 首选 IPv4 地址。
    pub fn addr4(&self) -> Option<&IfaceAddr> {
        self.addrs.iter().find(|a| a.primary && a.ip.is_ipv4())
    }
    /// 首选 IPv6 全局地址。
    pub fn addr6(&self) -> Option<&IfaceAddr> {
        self.addrs
            .iter()
            .find(|a| a.primary && a.ip.is_ipv6() && !is_ll(a.ip))
    }
    /// 首选 IPv6 本地链路地址。
    pub fn llv6(&self) -> Option<&IfaceAddr> {
        self.addrs.iter().find(|a| a.primary && is_ll(a.ip))
    }
    /// `if_in_vrf()`:`vrf` 为 `None` 表示默认 VRF。
    pub fn in_vrf(&self, vrf: Option<IfIndex>) -> bool {
        if self.flags.vrf {
            vrf == Some(self.index)
        } else {
            vrf.unwrap_or_default() == self.master
        }
    }
}

#[derive(Clone, Debug)]
pub enum IfaceEvent {
    /// 新增或变化,带完整的当前状态。
    Update(std::sync::Arc<Iface>),
    Gone(IfIndex),
    /// 一轮完整扫描结束。
    ScanEnd,
}
