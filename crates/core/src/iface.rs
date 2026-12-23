//! 网络接口。

use crate::ids::IfIndex;
use std::net::IpAddr;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct IfaceFlags {
    pub admin_up: bool,
    pub link_up: bool,
    pub loopback: bool,
    pub broadcast: bool,
    pub multicast: bool,
    pub multiaccess: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IfaceAddr {
    pub ip: IpAddr,
    pub plen: u8,
    /// 点对点地址的对端。
    pub peer: Option<IpAddr>,
    pub secondary: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Iface {
    pub index: IfIndex,
    pub name: String,
    pub mtu: u32,
    pub flags: IfaceFlags,
    /// 所属 VRF 等主设备;没有为 0。
    pub master: IfIndex,
    pub addrs: Vec<IfaceAddr>,
}

#[derive(Clone, Debug)]
pub enum IfaceEvent {
    /// 新增或变化,带完整的当前状态。
    Update(std::sync::Arc<Iface>),
    Gone(IfIndex),
    /// 一轮完整扫描结束。
    ScanEnd,
}
