//! 接口与地址报文,对应 `netlink.c` 的 `nl_parse_link` / `nl_parse_addr`。

use super::{u32_at, Attrs, Builder, Msg};
use crate::fd::Af;
use rbird_core::IfIndex;
use std::net::IpAddr;

const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_MASTER: u16 = 10;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_BROADCAST: u16 = 4;
const IFA_FLAGS: u16 = 8;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LinkMsg {
    pub new: bool,
    pub index: IfIndex,
    pub name: String,
    pub mtu: u32,
    pub master: IfIndex,
    /// 原始的 `IFF_*`。
    pub flags: u32,
    pub is_vrf: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AddrMsg {
    pub new: bool,
    pub index: IfIndex,
    pub plen: u8,
    pub address: Option<IpAddr>,
    pub local: Option<IpAddr>,
    pub broadcast: Option<IpAddr>,
    pub secondary: bool,
    pub tentative: bool,
}

/// 按地址族的长度读地址,长度不符返回 `None`。
pub(crate) fn ip(b: &[u8]) -> Option<IpAddr> {
    match b.len() {
        4 => b.first_chunk::<4>().map(|a| (*a).into()),
        16 => b.first_chunk::<16>().map(|a| (*a).into()),
        _ => None,
    }
}

/// 不是接口报文、缺名字或 MTU(无线扩展通知就是这样)时返回 `None`。
pub fn parse_link(m: &Msg<'_>) -> Option<LinkMsg> {
    let new = match m.ty {
        libc::RTM_NEWLINK => true,
        libc::RTM_DELLINK => false,
        _ => return None,
    };
    let mut r = LinkMsg {
        new,
        index: IfIndex(u32_at(m.body, 4)?),
        name: String::new(),
        mtu: 0,
        master: IfIndex(0),
        flags: u32_at(m.body, 8)?,
        is_vrf: false,
    };
    let mut has_mtu = false;
    for (t, v) in Attrs(m.body.get(16..)?) {
        match t {
            IFLA_IFNAME => {
                let n = v.split(|b| *b == 0).next().unwrap_or(&[]);
                r.name = String::from_utf8_lossy(n).into_owned();
            }
            IFLA_MTU => {
                r.mtu = u32_at(v, 0)?;
                has_mtu = true;
            }
            IFLA_MASTER => r.master = IfIndex(u32_at(v, 0)?),
            IFLA_LINKINFO => {
                r.is_vrf =
                    Attrs(v).any(|(t, v)| t == IFLA_INFO_KIND && (v == b"vrf" || v == b"vrf\0"));
            }
            _ => {}
        }
    }
    (has_mtu && !r.name.is_empty()).then_some(r)
}

pub fn parse_addr(m: &Msg<'_>) -> Option<AddrMsg> {
    let new = match m.ty {
        libc::RTM_NEWADDR => true,
        libc::RTM_DELADDR => false,
        _ => return None,
    };
    let (&family, &plen, &fl) = (m.body.first()?, m.body.get(1)?, m.body.get(2)?);
    let want = match family as i32 {
        libc::AF_INET => 4,
        libc::AF_INET6 => 16,
        _ => return None,
    };
    let mut r = AddrMsg {
        new,
        index: IfIndex(u32_at(m.body, 4)?),
        plen,
        address: None,
        local: None,
        broadcast: None,
        secondary: false,
        tentative: false,
    };
    let mut flags = u32::from(fl);
    for (t, v) in Attrs(m.body.get(8..)?) {
        match t {
            IFA_ADDRESS | IFA_LOCAL | IFA_BROADCAST => {
                if v.len() != want {
                    return None;
                }
                match t {
                    IFA_ADDRESS => r.address = ip(v),
                    IFA_LOCAL => r.local = ip(v),
                    _ => r.broadcast = ip(v),
                }
            }
            IFA_FLAGS => flags = u32_at(v, 0)?,
            _ => {}
        }
    }
    r.secondary = flags & libc::IFA_F_SECONDARY != 0;
    r.tentative = flags & libc::IFA_F_TENTATIVE != 0;
    Some(r)
}

pub fn dump_links(b: &mut Builder, seq: u32) {
    b.clear();
    b.begin(
        libc::RTM_GETLINK,
        (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16,
        seq,
    );
    b.raw(&[0; 16]);
    b.end();
}

pub fn dump_addrs(b: &mut Builder, seq: u32, af: Af) {
    b.clear();
    b.begin(
        libc::RTM_GETADDR,
        (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16,
        seq,
    );
    b.raw(&[af.raw() as u8, 0, 0, 0, 0, 0, 0, 0]);
    b.end();
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::nl::{testutil, Msgs};

    pub fn link(name: &str, index: u32) -> Vec<u8> {
        let mut b = Builder::default();
        b.begin(libc::RTM_NEWLINK, 0, 1);
        let mut h = [0u8; 16];
        h[4..8].copy_from_slice(&index.to_ne_bytes());
        h[8..12].copy_from_slice(&0x11043u32.to_ne_bytes());
        b.raw(&h);
        b.attr(IFLA_IFNAME, format!("{name}\0").as_bytes());
        b.attr_u32(IFLA_MTU, 1420);
        let n = b.open(IFLA_LINKINFO);
        b.attr(IFLA_INFO_KIND, b"vrf\0");
        b.close(n);
        b.end();
        b.bytes().to_vec()
    }

    pub fn addr() -> Vec<u8> {
        let mut b = Builder::default();
        b.begin(libc::RTM_NEWADDR, 0, 1);
        b.raw(&[2, 24, 0, 0, 3, 0, 0, 0]);
        b.attr(IFA_ADDRESS, &[192, 0, 2, 1]);
        b.attr(IFA_LOCAL, &[192, 0, 2, 1]);
        b.attr_u32(IFA_FLAGS, libc::IFA_F_SECONDARY);
        b.end();
        b.bytes().to_vec()
    }

    #[test]
    fn parses_link_and_address() {
        let d = link("wg0", 3);
        let l = parse_link(&Msgs(&d).next().unwrap()).unwrap();
        assert_eq!(
            (l.name.as_str(), l.index.0, l.mtu, l.is_vrf),
            ("wg0", 3, 1420, true)
        );
        let d = addr();
        let a = parse_addr(&Msgs(&d).next().unwrap()).unwrap();
        assert_eq!(a.local, Some([192, 0, 2, 1].into()));
        assert!(a.secondary && !a.tentative && a.plen == 24);
    }

    #[test]
    fn fuzz_never_panics() {
        for seed in [link("wg0", 3), addr()] {
            testutil::mutate(&seed, 50_000, |b| {
                for m in Msgs(b) {
                    let _ = (parse_link(&m), parse_addr(&m), m.error());
                }
            });
        }
    }
}
