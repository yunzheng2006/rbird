//! 地址族。IPv4 / IPv6 单播已实现;组播、带标签单播和 VPN 的编号、名字在这里占位,
//! 编解码到 MPLS 阶段再做,见 [`AfDesc::supported`]。

use rbird_core::NetType;

/// AFI 与 SAFI,存成 `AFI << 16 | SAFI`(同 BIRD 的 `BGP_AF`)。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Af(pub u32);

impl Af {
    pub const IPV4: Af = Af::new(1, 1);
    pub const IPV6: Af = Af::new(2, 1);
    pub const IPV4_MC: Af = Af::new(1, 2);
    pub const IPV6_MC: Af = Af::new(2, 2);
    pub const IPV4_MPLS: Af = Af::new(1, 4);
    pub const IPV6_MPLS: Af = Af::new(2, 4);
    pub const FLOW4: Af = Af::new(1, 133);
    pub const FLOW6: Af = Af::new(2, 133);
    pub const VPN4_MPLS: Af = Af::new(1, 128);
    pub const VPN6_MPLS: Af = Af::new(2, 128);

    pub const fn new(afi: u16, safi: u8) -> Af {
        Af((afi as u32) << 16 | safi as u32)
    }
    pub const fn afi(self) -> u16 {
        (self.0 >> 16) as u16
    }
    pub const fn safi(self) -> u8 {
        self.0 as u8
    }
    pub fn is_ipv4(self) -> bool {
        self.afi() == 1
    }
    /// 显示用的名字。比 [`Af::desc`] 多认几个只会在对端能力里看到的。
    pub fn name(self) -> Option<&'static str> {
        match (self.afi(), self.safi()) {
            (1, 129) => Some("vpn4-mc"),
            (2, 129) => Some("vpn6-mc"),
            _ => self.desc().map(|d| d.name),
        }
    }
    /// flowspec:没有下一跳,前缀的写法也不同。
    pub fn is_flow(self) -> bool {
        self.safi() == 133
    }
    /// RFC 9234 的角色只管单播。
    pub fn role_applicable(self) -> bool {
        self == Af::IPV4 || self == Af::IPV6
    }
    pub fn desc(self) -> Option<&'static AfDesc> {
        TABLE.iter().find(|d| d.af == self)
    }
    /// 3 字节写法:AFI、SAFI。
    pub fn put3(self, o: &mut Vec<u8>) {
        o.extend_from_slice(&self.afi().to_be_bytes());
        o.push(self.safi());
    }
    /// 4 字节写法:AFI、中间一个字节、SAFI。
    pub fn put4(self, mid: u8, o: &mut Vec<u8>) {
        o.extend_from_slice(&self.afi().to_be_bytes());
        o.extend_from_slice(&[mid, self.safi()]);
    }
}

#[derive(Debug)]
pub struct AfDesc {
    pub af: Af,
    pub net: NetType,
    /// 通道名,`show protocols all` 里也用它。
    pub name: &'static str,
    pub mpls: bool,
    /// 编解码是否已实现。没实现的,配置阶段必须报不支持。
    pub supported: bool,
}

const fn d(af: Af, net: NetType, name: &'static str, mpls: bool, supported: bool) -> AfDesc {
    AfDesc {
        af,
        net,
        name,
        mpls,
        supported,
    }
}
static TABLE: [AfDesc; 10] = [
    d(Af::IPV4, NetType::Ip4, "ipv4", false, true),
    d(Af::IPV4_MC, NetType::Ip4, "ipv4-mc", false, true),
    d(Af::IPV4_MPLS, NetType::Ip4, "ipv4-mpls", true, false),
    d(Af::IPV6, NetType::Ip6, "ipv6", false, true),
    d(Af::IPV6_MC, NetType::Ip6, "ipv6-mc", false, true),
    d(Af::IPV6_MPLS, NetType::Ip6, "ipv6-mpls", true, false),
    d(Af::FLOW4, NetType::Flow4, "flow4", false, true),
    d(Af::FLOW6, NetType::Flow6, "flow6", false, true),
    d(Af::VPN4_MPLS, NetType::Vpn4, "vpn4-mpls", true, false),
    d(Af::VPN6_MPLS, NetType::Vpn6, "vpn6-mpls", true, false),
];
