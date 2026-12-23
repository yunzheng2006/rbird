//! OSPF(`proto/ospf/config.Y`)。

use super::proto::{Kind, Raw};
use super::{PResult, Parser};
use crate::config::*;
use crate::lang::net::NetKind;

const LSINFINITY: u32 = 0xff_ffff;
/// 默认开销的二类标志。
const EBIT: u32 = 0x0100_0000;

pub fn defaults(v3: bool) -> OspfConfig {
    OspfConfig {
        v3,
        areas: Vec::new(),
        vlinks: Vec::new(),
        tick: 1,
        instance_id: None,
        rfc1583: false,
        af_ext: v3,
        af_mc: false,
        vpn_pe: false,
        stub_router: false,
        merge_external: false,
        gr_mode: GrMode::Aware,
        gr_time: 120,
        ecmp: 16,
        abr: false,
        asbr: false,
    }
}

fn iface() -> OspfIface {
    OspfIface {
        patterns: Vec::new(),
        kind: OspfIfaceType::Auto,
        nbma: Vec::new(),
        cost: 10,
        hello: 10,
        poll: 20,
        retransmit: 5,
        transmit_delay: 1,
        priority: 1,
        wait: 0,
        dead_count: 4,
        dead: 0,
        stub: false,
        strict_nbma: false,
        real_bcast: false,
        auth: OspfAuth::None,
        passwords: Vec::new(),
        check_link: true,
        ecmp_weight: 0,
        link_lsa_suppression: false,
        ptp_netmask: None,
        ptp_address: None,
        tx_tos: 0xc0,
        tx_priority: 7,
        tx_length: 0,
        rx_buffer: 0,
        ttl_security: TtlSecurity::Off,
        bfd: false,
        instance_id: None,
        vlink: None,
    }
}

impl Parser<'_> {
    pub(super) fn ospf_item(&mut self, p: &mut Raw) -> PResult<()> {
        let kind = match self.net_kind()? {
            Some(k) => Some(k),
            None if self.kw("mpls")? => Some(NetKind::Mpls),
            None => None,
        };
        if let Some(k) = kind {
            let mc = self.kw("multicast")?;
            self.channel_body(p, k)?;
            if let Kind::Ospf(c) = &mut p.kind {
                c.af_mc = mc;
            }
            p.net_type = Some(k);
            return Ok(());
        }
        let Kind::Ospf(c) = &mut p.kind else {
            return self.syntax();
        };
        if self.kw("rfc1583compat")? {
            c.rfc1583 = self.bool()?;
        } else if self.kw("rfc5838")? {
            c.af_ext = self.bool()?;
            if !c.v3 {
                return self.err("RFC5838 option requires OSPFv3");
            }
        } else if self.kw("vpn")? {
            self.expect_kw("pe")?;
            c.vpn_pe = self.bool()?;
        } else if self.kw("stub")? {
            self.expect_kw("router")?;
            c.stub_router = self.bool()?;
        } else if self.kw("graceful")? {
            self.expect_kw("restart")?;
            if self.kw("aware")? {
                c.gr_mode = GrMode::Aware;
            } else if self.kw("time")? {
                let m = "Graceful restart time must be in range 1-1800";
                c.gr_time = self.expr_in(1, 1800, m)?;
            } else {
                c.gr_mode = if self.bool()? {
                    GrMode::Able
                } else {
                    GrMode::Off
                };
            }
        } else if self.kw("ecmp")? {
            let on = self.bool()?;
            let n = if self.kw("limit")? { self.expr()? } else { 16 };
            c.ecmp = if on { n } else { 0 };
        } else if self.kw("merge")? {
            self.expect_kw("external")?;
            c.merge_external = self.bool()?;
        } else if self.kw("tick")? {
            c.tick = self.expr_in(1, i32::MAX as u32, "Tick must be greater than zero")?;
        } else if self.kw("instance")? {
            self.expect_kw("id")?;
            c.instance_id = Some(self.instance_id()?);
        } else {
            self.expect_kw("area")?;
            return self.area(c);
        }
        Ok(())
    }
    fn instance_id(&mut self) -> PResult<u8> {
        Ok(self.expr_in(0, 255, "Instance ID must be in range 0-255")? as u8)
    }

    fn area(&mut self, c: &mut OspfConfig) -> PResult<()> {
        let mut a = OspfArea {
            id: self.idval()?,
            kind: OspfAreaType::Normal,
            default_cost: 1000,
            summary: false,
            default_nssa: false,
            translator: false,
            transint: 40,
            networks: Vec::new(),
            externals: Vec::new(),
            stubnets: Vec::new(),
            ifaces: Vec::new(),
        };
        self.expect_ch(b'{')?;
        while !self.accept_ch(b'}')? {
            self.area_item(c, &mut a)?;
            self.expect_ch(b';')?;
        }
        let stub = a.kind != OspfAreaType::Normal;
        if a.id == 0 && stub {
            return self.err("Backbone area cannot be stub/NSSA");
        }
        if a.summary && !stub {
            return self.err("Only stub/NSSA areas can use summary propagation");
        }
        if a.default_nssa && (a.kind != OspfAreaType::Nssa || !a.summary) {
            return self.err("Only NSSA areas with summary propagation can use NSSA default route");
        }
        if a.default_cost & EBIT != 0 && !a.default_nssa {
            return self.err("Only NSSA default route can use type 2 metric");
        }
        c.areas.push(a);
        Ok(())
    }
    fn defcost(&mut self) -> PResult<u32> {
        let m = "Default cost must be in range 1-16777214";
        self.expr_in(1, LSINFINITY - 1, m)
    }

    fn area_item(&mut self, c: &mut OspfConfig, a: &mut OspfArea) -> PResult<()> {
        if self.kw("stub")? {
            if self.kw("cost")? {
                a.default_cost = self.defcost()?;
            } else if self.bool()? {
                a.kind = OspfAreaType::Stub;
            } else {
                a.kind = OspfAreaType::Normal;
            }
        } else if self.kw("nssa")? {
            a.kind = OspfAreaType::Nssa;
        } else if self.kw("summary")? {
            a.summary = self.bool()?;
        } else if self.kw("default")? {
            if self.kw("nssa")? {
                a.default_nssa = self.bool()?;
            } else if self.kw("cost")? {
                a.default_cost = self.defcost()?;
            } else {
                self.expect_kw("cost2")?;
                a.default_cost = self.defcost()? | EBIT;
            }
        } else if self.kw("translator")? {
            if self.kw("stability")? {
                a.transint = self.expr()?;
            } else {
                a.translator = self.bool()?;
            }
        } else if self.kw("networks")? {
            self.networks(&mut a.networks)?;
        } else if self.kw("external")? {
            self.networks(&mut a.externals)?;
        } else if self.kw("stubnet")? {
            let mut s = OspfStubnet {
                prefix: self.net_ip()?,
                hidden: false,
                summary: false,
                cost: 10,
            };
            if self.accept_ch(b'{')? {
                while !self.accept_ch(b'}')? {
                    if self.kw("hidden")? {
                        s.hidden = self.bool()?;
                    } else if self.kw("summary")? {
                        s.summary = self.bool()?;
                    } else {
                        self.expect_kw("cost")?;
                        s.cost = self.expr()?;
                    }
                    self.expect_ch(b';')?;
                }
            }
            a.stubnets.push(s);
        } else if self.kw("interface")? {
            let mut i = iface();
            i.patterns = self.iface_patterns()?;
            if c.v3 {
                self.check_names_only(&i.patterns)?;
            }
            if self.kw("instance")? {
                i.instance_id = Some(self.instance_id()?);
            }
            if self.accept_ch(b'{')? {
                while !self.accept_ch(b'}')? {
                    self.ospf_iface_item(c.v3, &mut i)?;
                    self.expect_ch(b';')?;
                }
            }
            self.ospf_iface_finish(c.v3, &mut i)?;
            a.ifaces.push(i);
        } else {
            self.kws(&["virtual", "link"])?;
            let vid = self.idval()?;
            if a.id == 0 {
                return self.err("Virtual link cannot be in backbone");
            }
            let mut i = OspfIface {
                kind: OspfIfaceType::Vlink,
                vlink: Some((a.id, vid)),
                cost: 0,
                poll: 0,
                priority: 0,
                check_link: false,
                ptp_netmask: Some(false),
                ptp_address: Some(false),
                tx_tos: 0,
                tx_priority: 0,
                ..iface()
            };
            if self.kw("instance")? {
                i.instance_id = Some(self.instance_id()?);
            }
            if self.accept_ch(b'{')? {
                while !self.accept_ch(b'}')? {
                    if !self.is_ch(b';')? && !self.ospf_timers(c.v3, &mut i)? {
                        return self.syntax();
                    }
                    self.expect_ch(b';')?;
                }
            }
            self.ospf_iface_finish(c.v3, &mut i)?;
            c.vlinks.push(i);
        }
        Ok(())
    }

    fn networks(&mut self, out: &mut Vec<OspfNetwork>) -> PResult<()> {
        self.expect_ch(b'{')?;
        while !self.accept_ch(b'}')? {
            let mut n = OspfNetwork {
                prefix: self.net_ip()?,
                hidden: false,
                tag: 0,
            };
            if self.kw("hidden")? {
                n.hidden = true;
            } else if self.kw("tag")? {
                n.tag = self.expr()?;
            }
            self.expect_ch(b';')?;
            out.push(n);
        }
        Ok(())
    }

    /// 普通接口与虚链路都有的选项。
    fn ospf_timers(&mut self, v3: bool, i: &mut OspfIface) -> PResult<bool> {
        if self.kw("hello")? {
            i.hello = self.expr_in(1, 65535, "Hello interval must be in range 1-65535")?;
        } else if self.kw("retransmit")? {
            i.retransmit = self.expr_in(2, !0, "Retransmit int must be greater than one")?;
        } else if self.kw("transmit")? {
            self.expect_kw("delay")?;
            let m = "Transmit delay must be in range 1-65535";
            i.transmit_delay = self.expr_in(1, 65535, m)?;
        } else if self.kw("wait")? {
            i.wait = self.expr_in(2, !0, "Wait interval must be greater than one")?;
        } else if self.kw("dead")? {
            if self.kw("count")? {
                i.dead_count = self.expr_in(2, !0, "Dead count must be greater than one")?;
            } else {
                i.dead = self.expr_in(2, !0, "Dead interval must be greater than one")?;
            }
        } else if self.kw("authentication")? {
            if self.kw("none")? {
                i.auth = OspfAuth::None;
            } else if self.kw("simple")? {
                i.auth = OspfAuth::Simple;
                if v3 {
                    return self.err("Plaintext authentication not supported in OSPFv3");
                }
            } else {
                self.expect_kw("cryptographic")?;
                i.auth = OspfAuth::Cryptographic;
            }
        } else {
            return self.password_list(&mut i.passwords);
        }
        Ok(true)
    }

    fn ospf_iface_item(&mut self, v3: bool, i: &mut OspfIface) -> PResult<()> {
        if self.kw("cost")? {
            i.cost = self.expr_in(1, 65535, "Cost must be in range 1-65535")?;
        } else if self.kw("poll")? {
            i.poll = self.expr_in(1, !0, "Poll int must be greater than zero")?;
        } else if self.kw("type")? {
            let Some(w) = self.peek_kw()? else {
                return self.syntax();
            };
            i.kind = match &*w {
                "broadcast" | "bcast" => OspfIfaceType::Broadcast,
                "nonbroadcast" | "nbma" => OspfIfaceType::Nbma,
                "pointopoint" | "ptp" => OspfIfaceType::Ptp,
                "pointomultipoint" | "ptmp" => OspfIfaceType::Ptmp,
                _ => return self.syntax(),
            };
            self.tok = None;
        } else if self.kw("real")? {
            self.expect_kw("broadcast")?;
            i.real_bcast = self.bool()?;
            self.v2_only(v3, "Real broadcast")?;
        } else if self.kw("ptp")? {
            if self.kw("netmask")? {
                i.ptp_netmask = Some(self.bool()?);
                self.v2_only(v3, "PtP netmask")?;
            } else {
                self.expect_kw("address")?;
                i.ptp_address = Some(self.bool()?);
                self.v2_only(v3, "PtP address")?;
            }
        } else if self.kw("priority")? {
            i.priority = self.expr_in(0, 255, "Priority must be in range 0-255")? as u8;
        } else if self.kw("strict")? {
            self.expect_kw("nonbroadcast")?;
            i.strict_nbma = self.bool()?;
        } else if self.kw("stub")? {
            i.stub = self.bool()?;
        } else if self.kw("check")? {
            self.expect_kw("link")?;
            i.check_link = self.bool()?;
        } else if self.kw("ecmp")? {
            self.expect_kw("weight")?;
            let w = self.expr_in(1, 256, "ECMP weight must be in range 1-256")?;
            i.ecmp_weight = (w - 1) as u8;
        } else if self.kw("link")? {
            self.kws(&["lsa", "suppression"])?;
            i.link_lsa_suppression = self.bool()?;
            if !v3 {
                return self.err("Link LSA suppression option requires OSPFv3");
            }
        } else if self.kw("neighbors")? {
            self.expect_ch(b'{')?;
            while !self.accept_ch(b'}')? {
                let ip = self.ipa()?;
                let eligible = self.kw("eligible")?;
                self.expect_ch(b';')?;
                i.nbma.push(OspfNbma { ip, eligible });
            }
        } else if self.kw("rx")? {
            self.expect_kw("buffer")?;
            i.rx_buffer = if self.kw("normal")? {
                0
            } else if self.kw("large")? {
                65535
            } else {
                self.expr_in(256, 65535, "Buffer size must be in range 256-65535")?
            };
        } else if self.kw("tx")? {
            if self.kw("priority")? {
                i.tx_priority = self.expr()?;
            } else if self.kw("length")? {
                i.tx_length = self.expr_in(256, 65535, "TX length must be in range 256-65535")?;
            } else if self.kw("class")? {
                let m = "TX class must be in range 0-255";
                i.tx_tos = self.expr_in(0, 255, m)? as u8 & 0xfc;
            } else {
                self.expect_kw("dscp")?;
                let m = "TX DSCP must be in range 0-63";
                i.tx_tos = (self.expr_in(0, 63, m)? as u8) << 2;
            }
        } else if self.kw("ttl")? {
            self.expect_kw("security")?;
            i.ttl_security = if self.kw("tx")? {
                self.expect_kw("only")?;
                TtlSecurity::TxOnly
            } else if self.bool()? {
                TtlSecurity::On
            } else {
                TtlSecurity::Off
            };
        } else if self.kw("bfd")? {
            i.bfd = self.bool()?;
        } else if !self.ospf_timers(v3, i)? {
            return self.syntax();
        }
        Ok(())
    }
    fn v2_only(&mut self, v3: bool, what: &str) -> PResult<()> {
        if v3 {
            return self.err(format!("{what} option requires OSPFv2"));
        }
        Ok(())
    }

    fn ospf_iface_finish(&mut self, v3: bool, i: &mut OspfIface) -> PResult<()> {
        let dead = i.dead_count.wrapping_mul(i.hello);
        if i.dead == 0 {
            i.dead = dead;
        }
        if i.wait == 0 {
            i.wait = dead;
        }
        let crypt = i.auth == OspfAuth::Cryptographic;
        if !v3 && crypt && i.hello < 5 {
            self.warn("Hello or poll interval less that 5 makes cryptographic authentication prone to replay attacks");
        }
        if i.auth == OspfAuth::None && !i.passwords.is_empty() {
            self.warn("Password option without authentication option does not make sense");
        }
        for p in &mut i.passwords {
            if p.alg.is_some() && !crypt {
                return self.err("Password algorithm option requires cryptographic authentication");
            }
            if p.alg.is_none() && crypt {
                p.alg = Some(if v3 { MacAlg::HmacSha256 } else { MacAlg::Md5 });
            }
            if v3 && i.auth != OspfAuth::None && p.alg.is_none_or(|a| (a as u8) < 0x10) {
                return self.err("Keyed hash algorithms are not allowed, use HMAC algorithms");
            }
        }
        Ok(())
    }

    /// `ospf_proto_finish`
    pub(super) fn ospf_postconfig(&mut self, p: &mut Raw) -> PResult<()> {
        let v3 = matches!(&p.kind, Kind::Ospf(c) if c.v3);
        if p.net_type.is_none() || p.main().is_none() {
            let k = if v3 { NetKind::Ip6 } else { NetKind::Ip4 };
            p.net_type = Some(k);
            self.chan_get(p, k.label(), k)?;
        }
        let v4 = p.net_type == Some(NetKind::Ip4);
        let export = p.main().is_none_or(|c| c.out_filter != Some(FILTER_REJECT));
        let Kind::Ospf(c) = &mut p.kind else {
            return Ok(());
        };
        if c.instance_id.is_some() {
            let id = c.instance_id;
            let own = c.areas.iter_mut().flat_map(|a| a.ifaces.iter_mut());
            for i in own.chain(c.vlinks.iter_mut()) {
                i.instance_id = i.instance_id.or(id);
            }
        }
        if v3 {
            let base = if v4 { 64u8 } else { 0 } + if c.af_mc { 32 } else { 0 };
            if c.af_ext {
                for i in c.areas.iter_mut().flat_map(|a| a.ifaces.iter_mut()) {
                    match i.instance_id {
                        None => i.instance_id = Some(base),
                        Some(n) if n >= 128 => {
                            self.warn(format!("Instance ID {n} from unassigned/private range"))
                        }
                        Some(n) if n < base || n >= base + 32 => {
                            return self
                                .err(format!("Instance ID {n} invalid for given channel type"))
                        }
                        _ => {}
                    }
                }
                if (v4 || c.af_mc) && !c.vlinks.is_empty() {
                    return self.err("Vlinks not supported in AFs other than IPv6 unicast");
                }
            } else if v4 || c.af_mc {
                return self.err("Different channel type");
            }
        }
        let Some(last) = c.areas.last() else {
            return self.err("No configured areas in OSPF");
        };
        let last_stub = last.kind == OspfAreaType::Stub;
        let n = c.areas.len();
        let nssa = c.areas.iter().any(|a| a.kind == OspfAreaType::Nssa);
        c.abr = n > 1;
        c.asbr = export || nssa && c.abr;
        if c.abr && !c.areas.iter().any(|a| a.id == 0) {
            c.areas.insert(
                0,
                OspfArea {
                    id: 0,
                    kind: OspfAreaType::Normal,
                    default_cost: 0,
                    summary: false,
                    default_nssa: false,
                    translator: false,
                    transint: 0,
                    networks: Vec::new(),
                    externals: Vec::new(),
                    stubnets: Vec::new(),
                    ifaces: Vec::new(),
                },
            );
        }
        if !c.abr && !c.vlinks.is_empty() {
            return self.err("Vlinks cannot be used on single area router");
        }
        if c.asbr && n == 1 && last_stub {
            return self.err("ASBR must be in non-stub area");
        }
        Ok(())
    }
}
