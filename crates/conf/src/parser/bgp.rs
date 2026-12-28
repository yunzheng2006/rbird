//! BGP(`proto/bgp/config.Y`)与 `bgp_postconfig()`。

use super::proto::{Chan, Kind, Raw};
use super::{PResult, Parser};
use crate::config::*;
use crate::lang::net::NetKind;
use rbird_core::TableId;
use std::net::IpAddr;

/// 解析中的 BGP 协议;`None` 表示没写。
#[derive(Clone)]
pub(crate) struct BgpRaw {
    pub c: BgpConfig,
    multihop: Option<u32>,
    llgr_mode: Option<GrMode>,
    check_link: Option<bool>,
}

/// 解析中的 BGP 通道;`None` 表示没写。
#[derive(Clone)]
pub(crate) struct BgpChanRaw {
    pub c: BgpChannelConfig,
    /// 没有 IGP 表(flowspec)。
    no_igp: bool,
    next_hop_keep: Option<NextHopMode>,
    next_hop_prefer: Option<NextHopPrefer>,
    gw_mode: Option<GwMode>,
    gr_able: Option<bool>,
    llgr_able: Option<bool>,
    llgr_time: Option<u32>,
    min_llgr_time: Option<u32>,
    max_llgr_time: Option<u32>,
    aigp: Option<bool>,
}

impl BgpChanRaw {
    pub fn finish(self) -> Option<BgpChannelConfig> {
        Some(BgpChannelConfig {
            next_hop_keep: self.next_hop_keep.unwrap_or_default(),
            next_hop_prefer: self.next_hop_prefer.unwrap_or(NextHopPrefer::Global),
            gw_mode: self.gw_mode.unwrap_or(GwMode::Direct),
            gr_able: self.gr_able.unwrap_or(false),
            llgr_able: self.llgr_able.unwrap_or(false),
            llgr_time: self.llgr_time.unwrap_or(0),
            min_llgr_time: self.min_llgr_time.unwrap_or(0),
            max_llgr_time: self.max_llgr_time.unwrap_or(!0),
            aigp: self.aigp.unwrap_or(false),
            ..self.c
        })
    }
}

impl Default for BgpRaw {
    fn default() -> Self {
        BgpRaw {
            multihop: None,
            llgr_mode: None,
            check_link: None,
            c: BgpConfig {
                local_as: 0,
                remote_as: 0,
                local_ip: None,
                remote_ip: None,
                remote_range: None,
                iface: None,
                local_port: 179,
                remote_port: 179,
                peer_type: None,
                multihop: 0,
                strict_bind: false,
                free_bind: false,
                ttl_security: false,
                check_link: false,
                compare_path_lengths: true,
                med_metric: false,
                igp_metric: true,
                prefer_older: false,
                deterministic_med: false,
                default_local_pref: 100,
                default_med: 0,
                capabilities: true,
                enable_refresh: true,
                enable_enhanced_refresh: true,
                enable_as4: true,
                enable_extended_messages: false,
                enable_hostname: false,
                require_refresh: false,
                require_enhanced_refresh: false,
                require_as4: false,
                require_extended_messages: false,
                require_hostname: false,
                require_gr: false,
                require_llgr: false,
                require_roles: false,
                rr_cluster_id: 0,
                rr_client: false,
                rs_client: false,
                confederation: 0,
                confederation_member: false,
                passive: false,
                interpret_communities: true,
                allow_local_as: 0,
                allow_local_pref: false,
                allow_med: false,
                allow_as_sets: true,
                enforce_first_as: false,
                gr_mode: GrMode::Aware,
                gr_time: 120,
                min_gr_time: 0,
                max_gr_time: !0,
                llgr_mode: GrMode::Off,
                llgr_time: 3600,
                min_llgr_time: 0,
                max_llgr_time: !0,
                auth: BgpAuth::None,
                password: None,
                ao_keys: Vec::new(),
                setkey: true,
                local_role: None,
                hold_time: 240,
                min_hold_time: 0,
                startup_hold_time: 240,
                keepalive_time: 0,
                min_keepalive_time: 0,
                send_hold_time: None,
                connect_delay_time: 5,
                connect_retry_time: 120,
                error_forget_time: 300,
                error_wait_time_min: 60,
                error_wait_time_max: 300,
                disable_after_error: false,
                disable_after_cease: 0,
                disable_rx: false,
                dynamic_name: "dynbgp".into(),
                dynamic_name_digits: 0,
                bfd: None,
            },
        }
    }
}

const GR_MAX: u32 = (1 << 12) - 1;
const LLGR_MAX: u32 = (1 << 24) - 1;

fn is_ll(a: Option<IpAddr>) -> bool {
    matches!(a, Some(IpAddr::V6(a)) if a.is_unicast_link_local())
}
/// `ip_addr` 里全零就是没有。
fn nonzero(a: IpAddr) -> Option<IpAddr> {
    let zero = match a {
        IpAddr::V6(a) => a.is_unspecified(),
        // IPv4 的 0.0.0.0 存成 ::ffff:0.0.0.0,不算零
        IpAddr::V4(_) => false,
    };
    (!zero).then_some(a)
}

impl Parser<'_> {
    pub(super) fn bgp_item(&mut self, p: &mut Raw) -> PResult<()> {
        if self.bgp_channel(p)? {
            return Ok(());
        }
        let Kind::Bgp(b) = &mut p.kind else {
            return self.syntax();
        };
        let Some(w) = self.peek_kw()? else {
            return self.syntax();
        };
        self.tok = None;
        let c = &mut b.c;
        match &*w {
            "local" => {
                if self.kw("role")? {
                    c.local_role = Some(self.role()?);
                    return Ok(());
                }
                if self.at_ipa()? {
                    c.local_ip = nonzero(self.ipa()?);
                    if let Some(i) = self.ipa_scope()? {
                        c.iface = Some(i);
                    }
                }
                loop {
                    if self.kw("port")? {
                        c.local_port = self.bgp_port()?;
                    } else if self.kw("as")? {
                        c.local_as = self.expr()?;
                    } else {
                        return Ok(());
                    }
                }
            }
            "neighbor" => {
                let taken = c.remote_ip.is_some() || c.remote_range.is_some();
                let mut addr = None;
                let mut range = None;
                let mut scope = None;
                if self.kw("range")? {
                    range = Some(self.net_ip()?);
                } else if self.at_ipa()? {
                    addr = Some(self.ipa()?);
                    scope = self.ipa_scope()?;
                }
                loop {
                    if self.kw("port")? {
                        c.remote_port = self.bgp_port()?;
                    } else if self.kw("as")? {
                        c.remote_as = self.expr()?;
                    } else if self.kw("internal")? {
                        c.peer_type = Some(PeerType::Internal);
                    } else if self.kw("external")? {
                        c.peer_type = Some(PeerType::External);
                    } else {
                        break;
                    }
                }
                // 重复检查在读到分号之后才做
                self.peek()?;
                if taken && (addr.is_some() || range.is_some()) {
                    return self.err("Only one neighbor per BGP instance is allowed");
                }
                if let Some(a) = addr {
                    c.remote_ip = nonzero(a);
                }
                if range.is_some() {
                    c.remote_range = range;
                }
                if scope.is_some() {
                    c.iface = scope;
                }
            }
            "interface" => c.iface = Some(self.text_lit()?.to_string()),
            "rr" => {
                if self.kw("cluster")? {
                    self.expect_kw("id")?;
                    c.rr_cluster_id = self.idval()?;
                } else {
                    self.expect_kw("client")?;
                    c.rr_client = self.bool()?;
                }
            }
            "rs" => {
                self.expect_kw("client")?;
                c.rs_client = self.bool()?;
            }
            "confederation" => {
                if self.kw("member")? {
                    c.confederation_member = self.bool()?;
                } else {
                    c.confederation = self.expr()?;
                }
            }
            "hold" => {
                self.expect_kw("time")?;
                let v = self.expr()?;
                self.peek()?;
                if (1..3).contains(&v) || v > 65535 {
                    return self.err("Hold time must be in range 3-65535 or zero");
                }
                c.hold_time = v;
            }
            "startup" => {
                self.kws(&["hold", "time"])?;
                c.startup_hold_time = self.expr()?;
            }
            "min" => {
                if self.kw("hold")? {
                    self.expect_kw("time")?;
                    c.min_hold_time = self.expr()?;
                } else if self.kw("keepalive")? {
                    self.expect_kw("time")?;
                    c.min_keepalive_time = self.expr()?;
                } else if self.kw("graceful")? {
                    self.kws(&["restart", "time"])?;
                    let m = "Min graceful restart time must be less than 4096";
                    c.min_gr_time = self.expr_in(0, GR_MAX, m)?;
                } else {
                    self.kws(&["long", "lived", "stale", "time"])?;
                    let m = "Min long-lived stale time must be less than 2^24";
                    c.min_llgr_time = self.expr_in(0, LLGR_MAX, m)?;
                }
            }
            "max" => {
                if self.kw("graceful")? {
                    self.kws(&["restart", "time"])?;
                    let m = "Max graceful restart time must be less than 4096";
                    c.max_gr_time = self.expr_in(0, GR_MAX, m)?;
                } else {
                    self.kws(&["long", "lived", "stale", "time"])?;
                    let m = "Max long-lived stale time must be less than 2^24";
                    c.max_llgr_time = self.expr_in(0, LLGR_MAX, m)?;
                }
            }
            "direct" => b.multihop = Some(0),
            "multihop" => {
                b.multihop = Some(if self.is_ch(b';')? {
                    64
                } else {
                    self.expr_in(1, 255, "Multihop must be in range 1-255")?
                });
            }
            "dynamic" => {
                self.expect_kw("name")?;
                if self.kw("digits")? {
                    let v = self.expr()?;
                    self.peek()?;
                    if v > 10 {
                        return self.err("Dynamic name digits must be at most 10");
                    }
                    c.dynamic_name_digits = v;
                } else {
                    let t = self.text()?;
                    self.peek()?;
                    if t.contains('%') {
                        return self.err("Forbidden character '%' in dynamic name");
                    }
                    if t.len() > super::lex::SYM_MAX_LEN - 16 {
                        return self.err("Dynamic name too long");
                    }
                    c.dynamic_name = t.to_string();
                }
            }
            "strict" | "free" => {
                self.expect_kw("bind")?;
                let v = self.bool()?;
                *if &*w == "strict" {
                    &mut c.strict_bind
                } else {
                    &mut c.free_bind
                } = v;
            }
            "path" | "med" | "igp" => {
                self.expect_kw("metric")?;
                let v = self.bool()?;
                *match &*w {
                    "path" => &mut c.compare_path_lengths,
                    "med" => &mut c.med_metric,
                    _ => &mut c.igp_metric,
                } = v;
            }
            "prefer" => {
                self.expect_kw("older")?;
                c.prefer_older = self.bool()?;
            }
            "deterministic" => {
                self.expect_kw("med")?;
                c.deterministic_med = self.bool()?;
            }
            "default" => {
                if self.kw("bgp_med")? {
                    c.default_med = self.expr()?;
                } else {
                    self.expect_kw("bgp_local_pref")?;
                    c.default_local_pref = self.expr()?;
                }
            }
            "source" => {
                self.expect_kw("address")?;
                c.local_ip = nonzero(self.ipa()?);
            }
            "start" => {
                self.kws(&["delay", "time"])?;
                c.connect_delay_time = self.expr()?;
                // BIRD 看到后面的分号才报,位置在分号上
                self.peek()?;
                self.warn(format!(
                    "{}: Start delay time option is deprecated, use connect delay time",
                    p.name
                ));
            }
            "connect" => {
                let delay = self.kw("delay")?;
                if !delay {
                    self.expect_kw("retry")?;
                }
                self.expect_kw("time")?;
                let v = self.expr()?;
                *if delay {
                    &mut c.connect_delay_time
                } else {
                    &mut c.connect_retry_time
                } = v;
            }
            "keepalive" => {
                self.expect_kw("time")?;
                let m = "Keepalive time must be in range 1-65535";
                c.keepalive_time = self.expr_in(1, 65535, m)?;
            }
            "send" => {
                self.kws(&["hold", "time"])?;
                c.send_hold_time = Some(self.expr()?);
            }
            "error" => {
                if self.kw("forget")? {
                    self.expect_kw("time")?;
                    c.error_forget_time = self.expr()?;
                } else {
                    self.kws(&["wait", "time"])?;
                    c.error_wait_time_min = self.expr()?;
                    self.expect_ch(b',')?;
                    c.error_wait_time_max = self.expr()?;
                }
            }
            "disable" => {
                if self.kw("rx")? {
                    c.disable_rx = self.bool()?;
                    if c.disable_rx {
                        return self.err("Option 'disable rx' is not supported");
                    }
                } else {
                    self.expect_kw("after")?;
                    if self.kw("error")? {
                        c.disable_after_error = self.bool()?;
                    } else {
                        self.expect_kw("cease")?;
                        c.disable_after_cease = self.cease_mask()?;
                    }
                }
            }
            "enable" | "require" => {
                let en = &*w == "enable";
                let f = if self.kw("route")? {
                    self.expect_kw("refresh")?;
                    if en {
                        &mut c.enable_refresh
                    } else {
                        &mut c.require_refresh
                    }
                } else if self.kw("enhanced")? {
                    self.kws(&["route", "refresh"])?;
                    if en {
                        &mut c.enable_enhanced_refresh
                    } else {
                        &mut c.require_enhanced_refresh
                    }
                } else if self.kw("as4")? {
                    if en {
                        &mut c.enable_as4
                    } else {
                        &mut c.require_as4
                    }
                } else if self.kw("extended")? {
                    self.expect_kw("messages")?;
                    if en {
                        &mut c.enable_extended_messages
                    } else {
                        &mut c.require_extended_messages
                    }
                } else if en {
                    return self.syntax();
                } else if self.kw("hostname")? {
                    &mut c.require_hostname
                } else if self.kw("graceful")? {
                    self.expect_kw("restart")?;
                    &mut c.require_gr
                } else if self.kw("long")? {
                    self.kws(&["lived", "graceful", "restart"])?;
                    &mut c.require_llgr
                } else {
                    self.expect_kw("roles")?;
                    &mut c.require_roles
                };
                *f = self.bool()?;
            }
            "advertise" => {
                self.expect_kw("hostname")?;
                c.enable_hostname = self.bool()?;
            }
            "capabilities" => c.capabilities = self.bool()?,
            "authentication" => {
                c.auth = if self.kw("none")? {
                    BgpAuth::None
                } else if self.kw("md5")? {
                    BgpAuth::Md5
                } else {
                    self.expect_kw("ao")?;
                    BgpAuth::Ao
                };
            }
            "keys" => c.ao_keys = self.ao_keys()?,
            "password" => c.password = Some(Secret(self.text()?.as_bytes().to_vec())),
            "setkey" => {
                // 只在 BSD 上有意义,Linux 版 BIRD 也不用它
                c.setkey = self.bool()?;
                self.no_effect("setkey");
            }
            "passive" => c.passive = self.bool()?,
            "interpret" => {
                self.expect_kw("communities")?;
                c.interpret_communities = self.bool()?;
            }
            "allow" => {
                if self.kw("local")? {
                    self.expect_kw("as")?;
                    c.allow_local_as = if self.is_ch(b';')? {
                        -1
                    } else {
                        self.expr()? as i32
                    };
                } else if self.kw("bgp_local_pref")? {
                    c.allow_local_pref = self.bool()?;
                } else if self.kw("bgp_med")? {
                    c.allow_med = self.bool()?;
                } else {
                    self.kws(&["as", "sets"])?;
                    c.allow_as_sets = self.bool()?;
                }
            }
            "graceful" => {
                self.expect_kw("restart")?;
                if self.kw("aware")? {
                    c.gr_mode = GrMode::Aware;
                } else if self.kw("time")? {
                    let m = "Graceful restart time must be less than 4096";
                    c.gr_time = self.expr_in(0, GR_MAX, m)?;
                } else {
                    c.gr_mode = self.gr_bool()?;
                }
            }
            "long" => {
                self.expect_kw("lived")?;
                if self.kw("stale")? {
                    self.expect_kw("time")?;
                    let m = "Long-lived stale time must be less than 2^24";
                    c.llgr_time = self.expr_in(0, LLGR_MAX, m)?;
                } else {
                    self.kws(&["graceful", "restart"])?;
                    b.llgr_mode = Some(if self.kw("aware")? {
                        GrMode::Aware
                    } else {
                        self.gr_bool()?
                    });
                }
            }
            "ttl" => {
                self.expect_kw("security")?;
                c.ttl_security = self.bool()?;
            }
            "check" => {
                self.expect_kw("link")?;
                b.check_link = Some(self.bool()?);
            }
            "bfd" => {
                if self.kw("graceful")? {
                    c.bfd.get_or_insert_with(Default::default).graceful = true;
                } else if self.accept_ch(b'{')? {
                    let mut o = c.bfd.take().unwrap_or_default();
                    self.bfd_block(&mut o)?;
                    c.bfd = Some(o);
                } else if self.bool()? {
                    c.bfd.get_or_insert_with(Default::default);
                } else {
                    c.bfd = None;
                }
            }
            "enforce" => {
                self.kws(&["first", "as"])?;
                c.enforce_first_as = self.bool()?;
            }
            _ => {
                self.tok = Some(super::lex::Tok::Word(w));
                return self.syntax();
            }
        }
        Ok(())
    }

    fn bgp_port(&mut self) -> PResult<u16> {
        Ok(self.expr_in(1, 65535, "Invalid port number")? as u16)
    }
    fn gr_bool(&mut self) -> PResult<GrMode> {
        Ok(if self.bool()? {
            GrMode::Able
        } else {
            GrMode::Off
        })
    }
    fn role(&mut self) -> PResult<BgpRole> {
        for (k, r) in [
            ("peer", BgpRole::Peer),
            ("provider", BgpRole::Provider),
            ("customer", BgpRole::Customer),
            ("rs_server", BgpRole::RsServer),
            ("rs_client", BgpRole::RsClient),
        ] {
            if self.kw(k)? {
                return Ok(r);
            }
        }
        self.syntax()
    }

    fn cease_mask(&mut self) -> PResult<u32> {
        if !self.accept_ch(b'{')? {
            // 除连接碰撞以外全部
            return Ok(if self.bool()? { !(1 << 7) } else { 0 });
        }
        let mut m = 0;
        loop {
            m |= if self.kw("cease")? {
                1
            } else if self.kw("prefix")? {
                self.kws(&["limit", "hit"])?;
                1 << 1
            } else if self.kw("administrative")? {
                if self.kw("shutdown")? {
                    1 << 2
                } else {
                    self.expect_kw("reset")?;
                    1 << 4
                }
            } else if self.kw("peer")? {
                self.expect_kw("deconfigured")?;
                1 << 3
            } else if self.kw("connection")? {
                if self.kw("rejected")? {
                    1 << 5
                } else {
                    self.expect_kw("collision")?;
                    1 << 7
                }
            } else if self.kw("configuration")? {
                self.expect_kw("change")?;
                1 << 6
            } else {
                self.kws(&["out", "of", "resources"])?;
                1 << 8
            };
            if self.accept_ch(b'}')? {
                return Ok(m);
            }
            self.expect_ch(b',')?;
        }
    }

    fn ao_keys(&mut self) -> PResult<Vec<AoKey>> {
        let mut v: Vec<AoKey> = Vec::new();
        self.expect_ch(b'{')?;
        while !self.accept_ch(b'}')? {
            self.expect_kw("key")?;
            self.expect_ch(b'{')?;
            let (mut send, mut recv, mut key) = (None, None, None);
            let mut alg = MacAlg::HmacSha1;
            let mut preference = 0;
            while !self.accept_ch(b'}')? {
                if self.kw("id")? {
                    let n = self.expr_in(0, 255, "Key ID must be in range 0-255")? as u8;
                    (send, recv) = (Some(n), Some(n));
                } else if self.kw("send")? {
                    self.expect_kw("id")?;
                    send = Some(self.expr_in(0, 255, "Send ID must be in range 0-255")? as u8);
                } else if self.kw("recv")? {
                    self.expect_kw("id")?;
                    recv = Some(self.expr_in(0, 255, "Recv ID must be in range 0-255")? as u8);
                } else if self.kw("algorithm")? {
                    alg = if self.kw("cmac")? {
                        self.expect_kw("aes128")?;
                        MacAlg::CmacAes128
                    } else {
                        self.mac_alg()?
                    };
                } else if self.kw("secret")? {
                    let k = self.secret()?;
                    if k.0.len() > 80 {
                        return self.err("TCP-AO secret too long");
                    }
                    key = Some(k);
                } else {
                    let new = if self.kw("preferred")? {
                        1
                    } else {
                        self.expect_kw("deprecated")?;
                        -1
                    };
                    if preference == -new {
                        return self.err("Key cannot be both preferred and deprecated");
                    }
                    preference = new;
                }
                self.expect_ch(b';')?;
            }
            let Some(send_id) = send else {
                return self.err("No key Send ID");
            };
            let Some(recv_id) = recv else {
                return self.err("No key Recv ID");
            };
            let Some(key) = key.filter(|k| !k.0.is_empty()) else {
                return self.err(format!("No secret defined for key {send_id}/{recv_id}"));
            };
            self.expect_ch(b';')?;
            v.push(AoKey {
                send_id,
                recv_id,
                alg,
                key,
                preference,
            });
        }
        // 重复检查在分号之后
        self.peek()?;
        for (i, k) in v.iter().enumerate() {
            if v[..i].iter().any(|o| o.send_id == k.send_id) {
                return self.err(format!("Multiple keys with Send ID {}", k.send_id));
            }
            if v[..i].iter().any(|o| o.recv_id == k.recv_id) {
                return self.err(format!("Multiple keys with Recv ID {}", k.recv_id));
            }
        }
        Ok(v)
    }

    // ---- 通道 ----

    fn bgp_channel(&mut self, p: &mut Raw) -> PResult<bool> {
        if self.kw("mpls")? {
            self.mpls_channel(p)?;
            return Ok(true);
        }
        let mut found = None;
        for (k, base) in [
            ("ipv4", NetKind::Ip4),
            ("ipv6", NetKind::Ip6),
            ("vpn4", NetKind::Vpn4),
            ("vpn6", NetKind::Vpn6),
            ("flow4", NetKind::Flow4),
            ("flow6", NetKind::Flow6),
        ] {
            if self.kw(k)? {
                found = Some(base);
                break;
            }
        }
        let Some(kind) = found else {
            return Ok(false);
        };
        let v6 = matches!(kind, NetKind::Ip6 | NetKind::Vpn6 | NetKind::Flow6);
        let i = v6 as usize;
        let afi = if v6 { 2u32 << 16 } else { 1 << 16 };
        let (name, afi) = match kind {
            NetKind::Ip4 | NetKind::Ip6 => {
                if self.kw("multicast")? {
                    (["ipv4-mc", "ipv6-mc"][i], afi | 2)
                } else if self.kw("mpls")? {
                    (["ipv4-mpls", "ipv6-mpls"][i], afi | 4)
                } else {
                    (["ipv4", "ipv6"][i], afi | 1)
                }
            }
            NetKind::Vpn4 | NetKind::Vpn6 => {
                if self.kw("mpls")? {
                    (["vpn4-mpls", "vpn6-mpls"][i], afi | 128)
                } else {
                    self.expect_kw("multicast")?;
                    (["vpn4-mc", "vpn6-mc"][i], afi | 129)
                }
            }
            _ => (["flow4", "flow6"][i], afi | 133),
        };
        let (i, new) = self.chan_get(p, name, kind)?;
        let c = &mut p.chans[i];
        if new {
            c.in_filter = None;
            c.out_filter = None;
            c.bgp = Some(Box::new(BgpChanRaw {
                no_igp: matches!(kind, NetKind::Flow4 | NetKind::Flow6),
                next_hop_keep: None,
                next_hop_prefer: None,
                gw_mode: None,
                gr_able: None,
                llgr_able: None,
                llgr_time: None,
                min_llgr_time: None,
                max_llgr_time: None,
                aigp: None,
                c: BgpChannelConfig {
                    afi,
                    next_hop_addr: None,
                    next_hop_self: NextHopMode::No,
                    next_hop_keep: NextHopMode::No,
                    next_hop_prefer: NextHopPrefer::Global,
                    llnh_format: LlnhFormat::Native,
                    mandatory: false,
                    gw_mode: GwMode::Direct,
                    secondary: false,
                    gr_able: false,
                    llgr_able: false,
                    llgr_time: 0,
                    min_llgr_time: 0,
                    max_llgr_time: 0,
                    ext_next_hop: false,
                    require_ext_next_hop: false,
                    add_path: AddPath::default(),
                    require_add_path: false,
                    aigp: false,
                    aigp_originate: false,
                    cost: 0,
                    import_table: false,
                    export_table: false,
                    igp_table4: None,
                    validate: false,
                    base_table: None,
                    igp_table6: None,
                },
            }));
        }
        if self.accept_ch(b'{')? {
            while !self.accept_ch(b'}')? {
                if !self.channel_item(c, true)? {
                    self.bgp_channel_item(&p.name, c)?;
                }
                self.expect_ch(b';')?;
            }
        }
        self.channel_end(c)?;
        Ok(true)
    }

    fn nh_mode(&mut self) -> PResult<NextHopMode> {
        Ok(if self.kw("ibgp")? {
            NextHopMode::Ibgp
        } else if self.kw("ebgp")? {
            NextHopMode::Ebgp
        } else if self.bool()? {
            NextHopMode::All
        } else {
            NextHopMode::No
        })
    }

    fn bgp_channel_item(&mut self, proto: &str, ch: &mut Chan) -> PResult<()> {
        let kinds = self.kinds.clone();
        let Some(b) = &mut ch.bgp else {
            return self.syntax();
        };
        let Some(w) = self.peek_kw()? else {
            return self.syntax();
        };
        self.tok = None;
        let c = &mut b.c;
        match &*w {
            "next" => {
                self.expect_kw("hop")?;
                if self.kw("address")? {
                    c.next_hop_addr = nonzero(self.ipa()?);
                } else if self.kw("self")? {
                    c.next_hop_self = self.nh_mode()?;
                } else if self.kw("keep")? {
                    b.next_hop_keep = Some(self.nh_mode()?);
                } else {
                    self.kws(&["prefer", "global"])?;
                    b.next_hop_prefer = Some(NextHopPrefer::Global);
                }
            }
            "link" => {
                self.kws(&["local", "next", "hop", "format"])?;
                c.llnh_format = if self.kw("native")? {
                    LlnhFormat::Native
                } else if self.kw("single")? {
                    LlnhFormat::Single
                } else {
                    self.expect_kw("double")?;
                    LlnhFormat::Double
                };
            }
            "mandatory" => c.mandatory = self.bool()?,
            "missing" => {
                self.expect_kw("lladdr")?;
                if !self.kw("self")? && !self.kw("drop")? {
                    self.expect_kw("ignore")?;
                }
                self.warn(format!(
                    "{proto}.{}: Missing lladdr option is deprecated and ignored, remove it",
                    ch.name
                ));
            }
            "gateway" => {
                b.gw_mode = Some(if self.kw("direct")? {
                    GwMode::Direct
                } else {
                    self.expect_kw("recursive")?;
                    GwMode::Recursive
                });
            }
            "secondary" => c.secondary = self.bool()?,
            "validate" => {
                c.validate = self.bool()?;
                if !b.no_igp {
                    return self.err("Validate option limited to flowspec channels");
                }
            }
            "graceful" => {
                self.expect_kw("restart")?;
                b.gr_able = Some(self.bool()?);
            }
            "long" => {
                self.expect_kw("lived")?;
                if self.kw("stale")? {
                    self.expect_kw("time")?;
                    let m = "Long-lived stale time must be less than 2^24";
                    b.llgr_time = Some(self.expr_in(0, LLGR_MAX, m)?);
                } else {
                    self.kws(&["graceful", "restart"])?;
                    b.llgr_able = Some(self.bool()?);
                }
            }
            "min" => {
                self.kws(&["long", "lived", "stale", "time"])?;
                let m = "Min long-lived stale time must be less than 2^24";
                b.min_llgr_time = Some(self.expr_in(0, LLGR_MAX, m)?);
            }
            "max" => {
                self.kws(&["long", "lived", "stale", "time"])?;
                let m = "Max long-lived stale time must be less than 2^24";
                b.max_llgr_time = Some(self.expr_in(0, LLGR_MAX, m)?);
            }
            "extended" => {
                self.kws(&["next", "hop"])?;
                c.ext_next_hop = self.bool()?;
            }
            "require" => {
                if self.kw("extended")? {
                    self.kws(&["next", "hop"])?;
                    c.require_ext_next_hop = self.bool()?;
                    if c.afi >> 16 != 1 {
                        self.warn("Require extended next hop option ignored for non-IPv4 channels");
                    }
                } else {
                    self.kws(&["add", "paths"])?;
                    c.require_add_path = self.bool()?;
                }
            }
            "add" => {
                self.expect_kw("paths")?;
                c.add_path = if self.kw("rx")? {
                    AddPath {
                        rx: true,
                        tx: false,
                    }
                } else if self.kw("tx")? {
                    AddPath {
                        rx: false,
                        tx: true,
                    }
                } else {
                    let v = self.bool()?;
                    AddPath { rx: v, tx: v }
                };
            }
            "aigp" => {
                if self.kw("originate")? {
                    (b.aigp, c.aigp_originate) = (Some(true), true);
                } else {
                    (b.aigp, c.aigp_originate) = (Some(self.bool()?), false);
                }
            }
            "cost" => c.cost = self.expr_in(1, !0, "Cost must be positive")?,
            "igp" => {
                self.expect_kw("table")?;
                let t = self.rtable()?;
                if b.no_igp {
                    return self.err("IGP table not allowed here");
                }
                match kinds.get(&t) {
                    Some(NetKind::Ip4) => c.igp_table4 = Some(t),
                    Some(NetKind::Ip6) => c.igp_table6 = Some(t),
                    _ => return self.err("Mismatched IGP table type"),
                }
            }
            "base" => {
                self.expect_kw("table")?;
                let t = self.rtable()?;
                if !b.no_igp {
                    return self.err("Base table option limited to flowspec channels");
                }
                match (kinds.get(&t), c.afi >> 16) {
                    (Some(NetKind::Ip4), 1) | (Some(NetKind::Ip6), 2) => c.base_table = Some(t),
                    _ => return self.err("Mismatched base table type"),
                }
            }
            _ => {
                self.tok = Some(super::lex::Tok::Word(w));
                return self.syntax();
            }
        }
        Ok(())
    }

    // ---- bgp_postconfig ----

    pub(super) fn bgp_postconfig(&mut self, p: &mut Raw) -> PResult<()> {
        let Kind::Bgp(b) = &mut p.kind else {
            return Ok(());
        };
        let c = &mut b.c;
        let peer = c.peer_type;
        if c.remote_as == 0 && peer == Some(PeerType::Internal) {
            c.remote_as = c.local_as;
        }
        let internal = c.local_as == c.remote_as;
        let interior = internal || c.confederation_member;
        c.multihop = b.multihop.unwrap_or(if internal { 64 } else { 0 });
        c.llgr_mode = b.llgr_mode.unwrap_or(if c.gr_mode != GrMode::Off {
            GrMode::Aware
        } else {
            GrMode::Off
        });
        c.check_link = b.check_link.unwrap_or(c.multihop == 0);
        let multihop = c.multihop != 0;
        let ll = is_ll(c.local_ip) || is_ll(c.remote_ip);

        // 次序与文字同 bgp_postconfig()
        let checks: &[(bool, &str)] = &[
            (c.local_as == 0, "Local AS number must be set"),
            (
                c.remote_ip.is_none() && c.remote_range.is_none(),
                "Neighbor must be configured",
            ),
            (
                c.local_ip.is_none() && c.strict_bind,
                "Local address must be configured for strict bind",
            ),
            (
                c.remote_as == 0 && peer.is_none(),
                "Remote AS number (or peer type) must be set",
            ),
            (
                peer == Some(PeerType::Internal) && !internal,
                "IBGP cannot have different ASNs",
            ),
            (
                peer == Some(PeerType::External) && internal,
                "EBGP cannot have the same ASNs",
            ),
            (
                c.iface.is_none() && ll,
                "Link-local addresses require defined interface",
            ),
            (
                !(c.capabilities && c.enable_as4) && c.remote_as > 0xffff,
                "Neighbor AS number out of range (AS4 not available)",
            ),
            (
                !internal && c.rr_client,
                "Only internal neighbor can be RR client",
            ),
            (
                internal && c.rs_client,
                "Only external neighbor can be RS client",
            ),
            (
                internal && c.local_role.is_some(),
                "Local role cannot be set on IBGP sessions",
            ),
        ];
        self.first_error(checks)?;
        let off = GrMode::Off;
        for (bad, msg) in [
            (
                interior && c.local_role.is_some(),
                "BGP roles are not recommended to be used within AS confederations",
            ),
            (
                c.require_enhanced_refresh && !(c.enable_refresh && c.enable_enhanced_refresh),
                "Enhanced refresh required but disabled",
            ),
            (
                c.require_as4 && !c.enable_as4,
                "AS4 support required but disabled",
            ),
            (
                c.require_extended_messages && !c.enable_extended_messages,
                "Extended messages required but not enabled",
            ),
            (
                c.require_gr && c.gr_mode == off,
                "Graceful restart required but not enabled",
            ),
            (
                c.require_llgr && c.llgr_mode == off,
                "Long-lived graceful restart required but not enabled",
            ),
        ] {
            if bad {
                self.warn(msg);
            }
        }
        let checks: &[(bool, &str)] = &[
            (
                c.require_roles && c.local_role.is_none(),
                "Local role must be set if roles are required",
            ),
            (
                c.confederation == 0 && c.confederation_member,
                "Confederation ID must be set for member sessions",
            ),
            (
                multihop && ll,
                "Multihop BGP cannot be used with link-local addresses",
            ),
            (
                multihop && c.iface.is_some(),
                "Multihop BGP cannot be bound to interface",
            ),
            (
                multihop && c.check_link,
                "Multihop BGP cannot depend on link state",
            ),
            (
                multihop && c.bfd.is_some() && c.local_ip.is_none(),
                "Multihop BGP with BFD requires specified local address",
            ),
            (
                c.gr_mode == off && c.llgr_mode != off,
                "Long-lived graceful restart requires basic graceful restart",
            ),
            (
                internal && c.enforce_first_as,
                "Enforce first AS check is requires EBGP sessions",
            ),
            (
                c.keepalive_time > c.hold_time,
                "Keepalive time must be at most hold time",
            ),
        ];
        self.first_error(checks)?;
        if c.keepalive_time > c.hold_time / 2 {
            self.warn("Keepalive time should be at most 1/2 of hold time");
        }
        let ka = if c.keepalive_time != 0 {
            c.keepalive_time
        } else {
            c.hold_time / 3
        };
        for (a, b, na, nb) in [
            (c.min_hold_time, c.hold_time, "hold time", "hold time"),
            (c.min_keepalive_time, ka, "keepalive time", "keepalive time"),
            (
                c.min_gr_time,
                c.max_gr_time,
                "graceful restart time",
                "max graceful restart time",
            ),
            (
                c.min_llgr_time,
                c.max_llgr_time,
                "long-lived stale time",
                "max long-lived stale time",
            ),
        ] {
            if a > b {
                return self.err(format!("Min {na} ({a}) exceeds {nb} ({b})"));
            }
        }
        if c.auth == BgpAuth::None && c.password.is_some() && c.ao_keys.is_empty() {
            self.warn("Missing authentication option, assuming MD5");
            c.auth = BgpAuth::Md5;
        }
        let checks: &[(bool, &str)] = &[
            (
                (c.auth == BgpAuth::Md5) != c.password.is_some(),
                "MD5 authentication and password option should be used together",
            ),
            (
                (c.auth == BgpAuth::Ao) == c.ao_keys.is_empty(),
                "AO authentication and keys option should be used together",
            ),
            (
                c.auth == BgpAuth::Ao && c.remote_range.is_some(),
                "AO authentication not supported on dynamic BGP sessions",
            ),
        ];
        self.first_error(checks)?;
        let c = c.clone();
        for i in 0..p.chans.len() {
            self.bgp_channel_postconfig(&c, &mut p.chans, i, interior)?;
        }
        Ok(())
    }

    fn first_error(&self, checks: &[(bool, &str)]) -> PResult<()> {
        match checks.iter().find(|c| c.0) {
            Some((_, m)) => self.err(*m),
            None => Ok(()),
        }
    }

    /// `bgp_default_igp_table`
    fn igp_default(&self, chans: &[Chan], i: usize, want: NetKind) -> PResult<TableId> {
        let table = |c: &Chan| c.table.filter(|t| self.kinds.get(t) == Some(&want));
        if let Some(t) = table(&chans[i]) {
            return Ok(t);
        }
        let afi = chans[i].bgp.as_ref().map_or(0, |b| b.c.afi) ^ 0x30000;
        let pair = chans
            .iter()
            .find(|c| c.bgp.as_ref().is_some_and(|b| b.c.afi == afi));
        if let Some((c, b)) = pair.and_then(|c| Some((c, c.bgp.as_ref()?))) {
            let own = if want == NetKind::Ip4 {
                b.c.igp_table4
            } else {
                b.c.igp_table6
            };
            if let Some(t) = own.or_else(|| table(c)) {
                return Ok(t);
            }
        }
        match self.def_tables.get(&want) {
            Some(t) => Ok(*t),
            None => self.err("Undefined IGP table"),
        }
    }

    /// `bgp_default_base_table()`
    fn base_default(&self, chans: &[Chan], afi: u32) -> PResult<TableId> {
        let (want, uni) = match afi >> 16 {
            1 => (NetKind::Ip4, 1 << 16 | 1),
            _ => (NetKind::Ip6, 2 << 16 | 1),
        };
        let pair = chans
            .iter()
            .find(|c| c.bgp.as_ref().is_some_and(|b| b.c.afi == uni));
        let own = pair.and_then(|c| c.table);
        match own
            .filter(|t| self.kinds.get(t) == Some(&want))
            .or_else(|| self.def_tables.get(&want).copied())
        {
            Some(t) => Ok(t),
            None => self.err("Undefined base table"),
        }
    }

    fn bgp_channel_postconfig(
        &mut self,
        c: &BgpConfig,
        chans: &mut [Chan],
        i: usize,
        interior: bool,
    ) -> PResult<()> {
        let Some(mut b) = chans[i].bgp.clone() else {
            return Ok(());
        };
        let ch = &mut chans[i];
        if ch.in_filter.is_none() {
            if !interior {
                return self.err("EBGP requires explicit import policy");
            }
            ch.in_filter = Some(FILTER_ACCEPT);
        }
        if ch.out_filter.is_none() {
            if !interior {
                return self.err("EBGP requires explicit export policy");
            }
            ch.out_filter = Some(FILTER_REJECT);
        }
        if ch.in_limit.action == LimitAction::Restart && c.disable_after_error {
            ch.in_limit.action = LimitAction::Disable;
        }
        let multihop = c.multihop != 0;
        b.next_hop_keep.get_or_insert(if c.rr_client {
            NextHopMode::Ibgp
        } else if c.rs_client {
            NextHopMode::All
        } else {
            NextHopMode::No
        });
        let gw = *b.gw_mode.get_or_insert(if multihop {
            GwMode::Recursive
        } else {
            GwMode::Direct
        });
        b.next_hop_prefer.get_or_insert(if gw == GwMode::Direct {
            NextHopPrefer::Global
        } else {
            NextHopPrefer::Local
        });
        b.gr_able.get_or_insert(c.gr_mode == GrMode::Able);
        b.llgr_able.get_or_insert(c.llgr_mode == GrMode::Able);
        b.llgr_time.get_or_insert(c.llgr_time);
        let min = *b.min_llgr_time.get_or_insert(c.min_llgr_time);
        let max = *b.max_llgr_time.get_or_insert(c.max_llgr_time);
        b.aigp.get_or_insert(interior);
        if gw == GwMode::Recursive && !b.no_igp {
            let v4 = b.c.afi >> 16 == 1;
            let ext = b.c.ext_next_hop;
            if b.c.igp_table4.is_none() && (v4 || ext) {
                b.c.igp_table4 = Some(self.igp_default(chans, i, NetKind::Ip4)?);
            }
            if b.c.igp_table6.is_none() && (!v4 || ext) {
                b.c.igp_table6 = Some(self.igp_default(chans, i, NetKind::Ip6)?);
            }
            let other = if v4 { b.c.igp_table6 } else { b.c.igp_table4 };
            if other.is_some() && !ext {
                return self.err("Mismatched IGP table type");
            }
        }
        if b.no_igp && b.c.validate && b.c.base_table.is_none() {
            b.c.base_table = Some(self.base_default(chans, b.c.afi)?);
        }
        if let Some(t) = b.c.base_table.and_then(|t| self.cfg.table(t)) {
            if !t.trie {
                let e = format!(
                    "Flowspec validation requires base table ({}) with trie",
                    t.name
                );
                return self.err(e);
            }
        }
        let sorted = chans[i]
            .table
            .and_then(|t| self.cfg.table(t))
            .is_some_and(|t| t.sorted);
        self.first_error(&[
            (
                multihop && gw == GwMode::Direct,
                "Multihop BGP cannot use direct gateway mode",
            ),
            (
                gw == GwMode::Recursive && sorted,
                "BGP in recursive mode prohibits sorted table",
            ),
            (
                c.deterministic_med && sorted,
                "BGP with deterministic MED prohibits sorted table",
            ),
            (
                b.c.secondary && !sorted,
                "BGP with secondary option requires sorted table",
            ),
        ])?;
        if b.c.require_ext_next_hop && !b.c.ext_next_hop {
            self.warn("Extended next hop required but not enabled");
        }
        if b.c.require_add_path && !b.c.add_path.rx && !b.c.add_path.tx {
            self.warn("ADD-PATH required but not enabled");
        }
        if min > max {
            return self.err(format!(
                "Min long-lived stale time ({min}) exceeds max long-lived stale time ({max})"
            ));
        }
        chans[i].bgp = Some(b);
        Ok(())
    }
}
