//! 从解析好的配置换算成 OSPF 自己的配置。

use crate::config::*;
use rbird_bfd::from_conf::{debug, passwords, pattern};
use rbird_conf as c;
use rbird_core::{IfIndex, NetType, RouterId};

/// 解析器用这一位表示"二类开销"。
const EBIT: u32 = 0x0100_0000;

fn iface(i: &c::OspfIface) -> IfaceConfig {
    let u16 = |v: u32| v.min(u16::MAX as u32) as u16;
    IfaceConfig {
        pattern: pattern(&i.patterns),
        kind: match i.kind {
            c::OspfIfaceType::Broadcast => Some(IfaceKind::Broadcast),
            c::OspfIfaceType::Nbma => Some(IfaceKind::Nbma),
            c::OspfIfaceType::Ptp => Some(IfaceKind::Ptp),
            c::OspfIfaceType::Ptmp => Some(IfaceKind::Ptmp),
            c::OspfIfaceType::Vlink | c::OspfIfaceType::Auto => None,
        },
        stub: i.stub,
        cost: i.cost,
        hello: u16(i.hello),
        retransmit: i.retransmit,
        poll: i.poll,
        wait: i.wait,
        dead_count: i.dead_count,
        dead: i.dead,
        transmit_delay: u16(i.transmit_delay),
        neighbors: i
            .nbma
            .iter()
            .map(|n| NbmaNeighbor {
                ip: n.ip,
                eligible: n.eligible,
            })
            .collect(),
        priority: i.priority,
        tx_tos: i.tx_tos,
        tx_priority: i.tx_priority as i32,
        tx_length: u16(i.tx_length),
        rx_buffer: u16(i.rx_buffer),
        instance_id: i.instance_id,
        auth: match i.auth {
            c::OspfAuth::None => AuthType::None,
            c::OspfAuth::Simple => AuthType::Simple,
            c::OspfAuth::Cryptographic => AuthType::Cryptographic,
        },
        passwords: passwords(&i.passwords),
        strict_nonbroadcast: i.strict_nbma,
        check_link: i.check_link,
        ecmp_weight: i.ecmp_weight,
        link_lsa_suppression: i.link_lsa_suppression,
        real_broadcast: i.real_bcast,
        ptp_netmask: i.ptp_netmask,
        ptp_address: i.ptp_address,
        ttl_security: match i.ttl_security {
            c::TtlSecurity::Off => TtlSecurity::Off,
            c::TtlSecurity::On => TtlSecurity::On,
            c::TtlSecurity::TxOnly => TtlSecurity::TxOnly,
        },
        bfd: i.bfd,
    }
}

fn nets(l: &[c::OspfNetwork]) -> Vec<AreaNet> {
    l.iter()
        .map(|n| AreaNet {
            prefix: n.prefix,
            hidden: n.hidden,
            tag: n.tag,
        })
        .collect()
}

fn area(a: &c::OspfArea) -> AreaConfig {
    AreaConfig {
        id: RouterId(a.id),
        kind: match a.kind {
            c::OspfAreaType::Normal => AreaKind::Normal,
            c::OspfAreaType::Stub => AreaKind::Stub,
            c::OspfAreaType::Nssa => AreaKind::Nssa,
        },
        // 解析器给自动补上的骨干填 0,它用不到这一项
        default_cost: (a.default_cost & !EBIT).max(1),
        default_cost_type2: a.default_cost & EBIT != 0,
        summary: a.summary,
        default_nssa: a.default_nssa,
        translator: a.translator,
        translator_stability: a.transint,
        ifaces: a.ifaces.iter().map(iface).collect(),
        networks: nets(&a.networks),
        external: nets(&a.externals),
        stubnets: a
            .stubnets
            .iter()
            .map(|s| Stubnet {
                prefix: s.prefix,
                cost: s.cost,
                hidden: s.hidden,
                summary: s.summary,
            })
            .collect(),
    }
}

/// `router_id`:协议自己写的优先,否则用全局的,由调用方定。`vrf` 同 `rbird_bfd::from_conf::config`。
///
/// 结果已过 [`OspfConfig::finish`]。还没做的功能返回错误,不静默忽略。
pub fn config(
    p: &c::ProtoConfig,
    router_id: RouterId,
    vrf: Option<IfIndex>,
) -> Result<OspfConfig, String> {
    let c::ProtoKind::Ospf(o) = &p.kind else {
        return Err("not an OSPF protocol".into());
    };
    if !o.vlinks.is_empty() {
        return Err("Virtual links are not supported".into());
    }
    if o.gr_mode == c::GrMode::Able {
        return Err("OSPF graceful restart is not supported (aware mode is)".into());
    }
    let v = if o.v3 { Version::V3 } else { Version::V2 };
    let mut r = OspfConfig::new(&*p.name, v);
    r.debug = debug(p.debug);
    r.vrf = vrf;
    r.router_id = router_id;
    if p.net_type == Some(NetType::Ip4) {
        r.af = Af::Ip4;
    }
    r.af_ext = o.v3 && o.af_ext;
    r.af_mc = o.af_mc;
    r.tick = o.tick;
    r.rfc1583 = o.rfc1583;
    r.stub_router = o.stub_router;
    r.merge_external = o.merge_external;
    r.instance_id = o.instance_id;
    r.vpn_pe = o.vpn_pe;
    r.gr_aware = o.gr_mode != c::GrMode::Off;
    r.ecmp = o.ecmp.min(255) as u8;
    r.areas = o.areas.iter().map(area).collect();
    r.finish(!o.asbr)?;
    r.asbr = o.asbr;
    Ok(r)
}
