//! 协议块:公共部分、通道,以及 device / direct / static / kernel / pipe / bfd / rpki。
//! BGP、OSPF 在各自的文件里。

use super::bgp::{BgpChanRaw, BgpRaw};
use super::lex::Tok;
use super::{PResult, Parser, Symbol};
use crate::config::*;
use crate::lang::net::{FNet, NetKind};
use crate::lang::value::Value;
use rbird_core::flow::Flow;
use rbird_core::{ChannelId, FilterId, ProtoId, RouterId, TableId};
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::Arc;

/// 解析中的通道。`None` 的字段表示"没写",在 postconfig 里定默认值。
#[derive(Clone)]
pub(crate) struct Chan {
    pub name: &'static str,
    pub kind: NetKind,
    /// 从模板带来的,允许在协议里再写一次。
    pub inherited: bool,
    pub table: Option<TableId>,
    pub in_filter: Option<FilterId>,
    pub out_filter: Option<FilterId>,
    pub rx_limit: Limit,
    pub in_limit: Limit,
    pub out_limit: Limit,
    pub preference: u16,
    pub in_keep_filtered: bool,
    pub rpki_reload: bool,
    pub debug: u32,
    pub merge_limit: u32,
    pub bgp: Option<Box<BgpChanRaw>>,
    pub mpls: Option<MplsChannelConfig>,
}

#[derive(Clone, Default)]
pub(super) struct MrtRaw {
    table: Option<TableId>,
    pattern: Option<String>,
    filter: Option<FilterId>,
    filename: Option<String>,
    period: u32,
    always_add_path: bool,
}

#[derive(Clone)]
pub(crate) enum Kind {
    Device(DeviceConfig),
    Direct(DirectConfig),
    Static(StaticConfig),
    Kernel(KernelConfig),
    Pipe(Option<TableId>),
    Bgp(Box<BgpRaw>),
    Bfd(BfdConfig),
    Ospf(OspfConfig),
    Rpki(Box<RpkiRaw>),
    Mrt(MrtRaw),
    L3vpn(L3vpnRaw),
}

#[derive(Clone, Default)]
pub(crate) struct L3vpnRaw {
    /// 全零等于没写,与 BIRD 相同。
    pub rd: u64,
    pub import: Option<Vec<TargetRange>>,
    pub export: Option<Vec<TargetRange>>,
}

#[derive(Clone)]
pub(crate) struct RpkiRaw {
    pub c: RpkiConfig,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub tcp: bool,
}

/// 解析中的协议或模板。
#[derive(Clone)]
pub(crate) struct Raw {
    pub name: Arc<str>,
    pub is_template: bool,
    pub from: Option<Arc<str>>,
    pub description: Option<String>,
    pub disabled: bool,
    pub debug: u32,
    pub mrtdump: u32,
    pub router_id: Option<RouterId>,
    pub hostname: Option<String>,
    pub vrf: Vrf,
    pub net_type: Option<NetKind>,
    pub chans: Vec<Chan>,
    pub kind: Kind,
    pub location: (String, u32),
    pub id: ProtoId,
    pub chan_ids: Vec<ChannelId>,
}

impl Raw {
    /// `proto_cf_main_channel`:与协议网络类型相同的通道。
    pub fn main(&mut self) -> Option<&mut Chan> {
        match self.net_type {
            Some(k) => self.chans.iter_mut().find(|c| c.kind == k),
            None => self.chans.iter_mut().find(|c| c.mpls.is_none()),
        }
    }
    fn has_mpls(&self) -> bool {
        self.chans.iter().any(|c| c.mpls.is_some())
    }

    /// 变成对外的结构。此时所有检查都已做完。
    pub fn finish(self) -> PResult<ProtoConfig> {
        let (file, line, name) = (self.location.0.clone(), self.location.1, self.name.clone());
        let internal = |what: &str| crate::ConfigError {
            file: file.clone(),
            line,
            col: 0,
            msg: format!("Internal error: {what} not resolved in {name}"),
        };
        let mut channels = Vec::with_capacity(self.chans.len());
        for (c, id) in self.chans.into_iter().zip(self.chan_ids) {
            channels.push(ChannelConfig {
                id,
                name: c.name,
                net_type: c.kind.core().unwrap_or(rbird_core::NetType::Mpls),
                table: c.table.ok_or_else(|| internal("table"))?,
                in_filter: c.in_filter.unwrap_or(FILTER_ACCEPT),
                out_filter: c.out_filter.unwrap_or(FILTER_REJECT),
                rx_limit: c.rx_limit,
                in_limit: c.in_limit,
                out_limit: c.out_limit,
                preference: c.preference,
                in_keep_filtered: c.in_keep_filtered,
                rpki_reload: c.rpki_reload,
                debug: c.debug,
                merge_limit: c.merge_limit,
                bgp: c
                    .bgp
                    .map(|b| b.finish().ok_or_else(|| internal("channel")))
                    .transpose()?
                    .map(Box::new),
                mpls: c.mpls,
            });
        }
        let kind = match self.kind {
            Kind::Device(c) => ProtoKind::Device(c),
            Kind::Direct(c) => ProtoKind::Direct(c),
            Kind::Static(c) => ProtoKind::Static(c),
            Kind::Kernel(c) => ProtoKind::Kernel(c),
            Kind::Pipe(p) => ProtoKind::Pipe(PipeConfig {
                peer: p.ok_or_else(|| internal("peer table"))?,
            }),
            Kind::Bgp(c) => ProtoKind::Bgp(Box::new(c.c)),
            Kind::Bfd(c) => ProtoKind::Bfd(c),
            Kind::Ospf(c) => ProtoKind::Ospf(c),
            Kind::Rpki(c) => ProtoKind::Rpki(c.c),
            Kind::Mrt(c) => ProtoKind::Mrt(MrtConfig {
                tables: match (c.table, c.pattern) {
                    (Some(t), _) => MrtTables::One(t),
                    (None, p) => MrtTables::Match(p.ok_or_else(|| internal("table"))?),
                },
                filter: c.filter.unwrap_or(FILTER_ACCEPT),
                filename: c.filename.ok_or_else(|| internal("file name"))?,
                period: c.period,
                always_add_path: c.always_add_path,
            }),
            Kind::L3vpn(c) => ProtoKind::L3vpn(L3vpnConfig {
                rd: rbird_core::Rd(c.rd),
                import_target: c.import.ok_or_else(|| internal("import target"))?,
                export_target: c.export.ok_or_else(|| internal("export target"))?,
            }),
        };
        Ok(ProtoConfig {
            id: self.id,
            name: self.name,
            template: self.from,
            description: self.description,
            disabled: self.disabled,
            debug: self.debug,
            mrtdump: self.mrtdump,
            router_id: self.router_id,
            hostname: self.hostname,
            vrf: self.vrf,
            net_type: self.net_type.and_then(|k| k.core()),
            channels,
            kind,
            location: self.location,
        })
    }
}

/// 协议允许的通道类型(`channel_mask`)与默认优先级。
fn traits(k: &Kind) -> (&'static [NetKind], u16) {
    use NetKind::*;
    const IP: &[NetKind] = &[Ip4, Ip6];
    const ANY: &[NetKind] = &[
        Ip4, Ip6, Vpn4, Vpn6, Roa4, Roa6, Flow4, Flow6, Ip6Sadr, Mpls, Aspa,
    ];
    match k {
        Kind::Device(_) | Kind::Bfd(_) | Kind::Mrt(_) => (&[], 0),
        Kind::Direct(_) => (&[Ip4, Ip6, Ip6Sadr], 240),
        Kind::Static(_) => (ANY, 200),
        Kind::Kernel(_) => (&[Ip4, Ip6, Ip6Sadr, Mpls], 10),
        Kind::Pipe(_) => (ANY, 0),
        Kind::Bgp(_) => (&[Ip4, Ip6, Vpn4, Vpn6, Flow4, Flow6, Mpls], 100),
        Kind::Ospf(_) => (IP, 150),
        Kind::Rpki(_) => (&[Roa4, Roa6, Aspa], 100),
        // 普通通道的优先级按方向另给,见 `l3vpn_item`
        Kind::L3vpn(_) => (&[Ip4, Ip6, Vpn4, Vpn6, Mpls], 0),
    }
}

fn type_name(k: &Kind) -> &'static str {
    match k {
        Kind::Device(_) => "Device",
        Kind::Direct(_) => "Direct",
        Kind::Static(_) => "Static",
        Kind::Kernel(_) => "Kernel",
        Kind::Pipe(_) => "Pipe",
        Kind::Bgp(_) => "BGP",
        Kind::Bfd(_) => "BFD",
        Kind::Ospf(_) => "OSPF",
        Kind::Rpki(_) => "RPKI",
        Kind::Mrt(_) => "MRT",
        Kind::L3vpn(_) => "L3VPN",
    }
}

impl Parser<'_> {
    /// `protocol` / `template` 关键字之后。
    pub(super) fn proto(&mut self, is_template: bool) -> PResult<()> {
        let Some(w) = self.peek_kw()? else {
            return self.syntax();
        };
        self.tok = None;
        let (kind, stem) = match &*w {
            "device" => {
                if self.has_device {
                    return self.err("Kernel device protocol already defined");
                }
                self.has_device = true;
                let c = DeviceConfig {
                    scan_time: 60,
                    ifaces: Vec::new(),
                };
                (Kind::Device(c), "device")
            }
            "direct" => (Kind::Direct(DirectConfig::default()), "direct"),
            "static" => (Kind::Static(StaticConfig::default()), "static"),
            "kernel" => {
                let c = KernelConfig {
                    persist: false,
                    scan_time: 60,
                    learn: KrtLearn::None,
                    graceful_restart: false,
                    merge_paths: 0,
                    table_id: 254,
                    metric: 32,
                    netlink_rx_buffer: 0,
                };
                (Kind::Kernel(c), "kernel")
            }
            "pipe" => (Kind::Pipe(None), "pipe"),
            "bgp" => (Kind::Bgp(Box::default()), "bgp"),
            "bfd" => {
                let c = BfdConfig {
                    ifaces: Vec::new(),
                    multihop: None,
                    neighbors: Vec::new(),
                    accept_ipv4: true,
                    accept_ipv6: true,
                    accept_direct: true,
                    accept_multihop: true,
                    strict_bind: false,
                    zero_udp6_checksum_rx: false,
                };
                (Kind::Bfd(c), "bfd")
            }
            "ospf" => {
                let v3 = self.is_word("v3")?;
                if v3 || self.is_word("v2")? {
                    self.tok = None;
                }
                (Kind::Ospf(super::ospf::defaults(v3)), "ospf")
            }
            "rpki" => (Kind::Rpki(Box::new(rpki_defaults())), "rpki"),
            "mrt" => (Kind::Mrt(MrtRaw::default()), "mrt"),
            "l3vpn" => (Kind::L3vpn(L3vpnRaw::default()), "l3vpn"),
            "rip" | "babel" | "radv" | "perf" | "bmp" | "aggregator" => {
                return self.err(format!("Protocol {w} is not supported"));
            }
            _ => {
                self.tok = Some(Tok::Word(w));
                return self.syntax();
            }
        };
        let net_type = match &kind {
            Kind::Ospf(c) if !c.v3 => Some(NetKind::Ip4),
            _ => None,
        };
        let mut p = Raw {
            name: "".into(),
            is_template,
            from: None,
            description: None,
            disabled: false,
            debug: self.defaults.proto_debug,
            mrtdump: self.defaults.mrtdump,
            router_id: None,
            hostname: None,
            vrf: Vrf::NotSet,
            net_type,
            chans: Vec::new(),
            kind,
            location: (String::new(), 0),
            id: ProtoId(0),
            chan_ids: Vec::new(),
        };
        self.proto_name(&mut p, stem)?;
        if let Kind::Pipe(_) = p.kind {
            // pipe 的通道没有名字,选项直接写在协议块里
            if p.chans.is_empty() {
                p.chans.push(self.chan(&p, "", NetKind::Ip4));
                p.chans[0].table = None;
                p.chans[0].out_filter = Some(FILTER_ACCEPT);
            }
        }
        self.expect_ch(b'{')?;
        while !self.accept_ch(b'}')? {
            if !self.proto_item(&mut p)? {
                self.own_item(&mut p)?;
            }
            self.expect_ch(b';')?;
        }
        p.location = (self.lex.pos.file.to_string(), self.lex.pos.line);
        self.postconfig(&mut p)?;
        if is_template {
            self.templates.push(p);
        } else {
            self.raws.push(p);
        }
        Ok(())
    }

    /// 单词本身(`v2` / `v3` 不是普通关键字)。
    fn is_word(&mut self, k: &str) -> PResult<bool> {
        Ok(self.peek_kw()?.is_some_and(|w| &*w == k))
    }

    /// `[名字] [from 模板]`
    fn proto_name(&mut self, p: &mut Raw, stem: &'static str) -> PResult<()> {
        let mut name: Option<Rc<str>> = None;
        // `from` 本身也能当名字:后面跟着已定义的符号才是继承
        if !self.is_ch(b'{')? && !self.is_kw("from")? {
            name = Some(self.symbol()?);
        }
        let base = if self.kw("from")? {
            let (n, s) = self.known()?;
            let r = match s {
                Symbol::Template(i) => self.templates.get(i as usize).cloned(),
                Symbol::Proto(id) => self.raws.iter().find(|r| r.id == id).cloned(),
                _ => return self.err("Template or protocol name expected"),
            };
            Some((n, r))
        } else {
            None
        };
        let name = match name {
            Some(n) => n,
            None => self.default_name(stem),
        };
        p.name = (&*name).into();
        let sym = if p.is_template {
            Symbol::Template(self.templates.len() as u32)
        } else {
            p.id = ProtoId(self.alloc_id(0, &name));
            Symbol::Proto(p.id)
        };
        self.define(&name, sym)?;
        if let Some((n, r)) = base {
            let Some(r) = r else {
                return self.err("Template or protocol name expected");
            };
            self.inherit(p, r, &n)?;
        }
        Ok(())
    }

    /// `proto_copy_config`
    fn inherit(&mut self, p: &mut Raw, src: Raw, from: &str) -> PResult<()> {
        if std::mem::discriminant(&p.kind) != std::mem::discriminant(&src.kind) {
            return self.err("Can't copy configuration from a different protocol type");
        }
        if let Kind::Ospf(_) = p.kind {
            return self.err(format!(
                "Inheriting configuration for {} is not supported",
                type_name(&p.kind)
            ));
        }
        let mut r = src;
        r.name = p.name.clone();
        r.is_template = p.is_template;
        r.id = p.id;
        r.from = Some(from.into());
        r.chans.iter_mut().for_each(|c| c.inherited = true);
        if let Kind::Bfd(b) = &mut r.kind {
            // 接口与邻居不能共用(bfd_copy_config)
            b.ifaces.clear();
            b.neighbors.clear();
        }
        *p = r;
        Ok(())
    }

    /// 各协议都有的选项(`proto_item`)。不是就返回 `false`。
    fn proto_item(&mut self, p: &mut Raw) -> PResult<bool> {
        if self.is_ch(b';')? {
            return Ok(true);
        }
        if self.kw("disabled")? {
            p.disabled = self.bool()?;
        } else if self.kw("debug")? {
            p.debug = self.debug_mask()?;
        } else if self.kw("mrtdump")? {
            p.mrtdump = self.mrtdump_mask()?;
        } else if self.kw("router")? {
            self.expect_kw("id")?;
            let v = self.idval()?;
            p.router_id = (v != 0).then_some(RouterId(v));
        } else if self.kw("hostname")? {
            p.hostname = Some(self.text()?.to_string());
        } else if self.kw("description")? {
            p.description = Some(self.text()?.to_string());
        } else if self.kw("vrf")? {
            p.vrf = if self.kw("default")? {
                Vrf::Default
            } else {
                Vrf::Iface(self.text()?.to_string())
            };
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    fn own_item(&mut self, p: &mut Raw) -> PResult<()> {
        match &p.kind {
            Kind::Bgp(_) => self.bgp_item(p),
            Kind::Ospf(_) => self.ospf_item(p),
            Kind::Device(_) => self.device_item(p),
            Kind::Direct(_) => self.direct_item(p),
            Kind::Static(_) => self.static_item(p),
            Kind::Kernel(_) => self.kernel_item(p),
            Kind::Pipe(_) => self.pipe_item(p),
            Kind::Bfd(_) => self.bfd_item(p),
            Kind::Rpki(_) => self.rpki_item(p),
            Kind::Mrt(_) => self.mrt_item(p),
            Kind::L3vpn(_) => self.l3vpn_item(p),
        }
    }

    // ---- 通道 ----

    fn chan(&self, p: &Raw, name: &'static str, kind: NetKind) -> Chan {
        Chan {
            name,
            kind,
            inherited: false,
            table: self.def_tables.get(&kind).copied(),
            in_filter: Some(FILTER_ACCEPT),
            out_filter: Some(FILTER_REJECT),
            rx_limit: Limit::default(),
            in_limit: Limit::default(),
            out_limit: Limit::default(),
            preference: traits(&p.kind).1,
            in_keep_filtered: false,
            rpki_reload: true,
            debug: self.defaults.channel_debug,
            merge_limit: 0,
            bgp: None,
            mpls: None,
        }
    }

    /// `channel_config_get`:找从模板带来的同名通道,没有就新建。返回下标与是否新建。
    pub(super) fn chan_get(
        &mut self,
        p: &mut Raw,
        name: &'static str,
        kind: NetKind,
    ) -> PResult<(usize, bool)> {
        if let Some(i) = p.chans.iter().position(|c| c.name == name) {
            if !p.chans[i].inherited {
                return self.err(format!("Multiple {name} channels"));
            }
            p.chans[i].inherited = false;
            return Ok((i, false));
        }
        if !traits(&p.kind).0.contains(&kind) {
            return self.err("Unsupported channel type");
        }
        if p.net_type.is_some_and(|t| t != kind) && kind != NetKind::Mpls {
            return self.err("Different channel type");
        }
        self.core_type(kind)?;
        let c = self.chan(p, name, kind);
        p.chans.push(c);
        Ok((p.chans.len() - 1, true))
    }

    /// 一个普通通道语句。不是通道就返回 `None`。
    fn try_channel(&mut self, p: &mut Raw) -> PResult<Option<NetKind>> {
        let Some(k) = self.net_kind()? else {
            return Ok(None);
        };
        self.channel_body(p, k)?;
        Ok(Some(k))
    }
    pub(super) fn channel_body(&mut self, p: &mut Raw, k: NetKind) -> PResult<()> {
        let (i, _) = self.chan_get(p, k.label(), k)?;
        self.channel_opts(p, i)
    }
    /// `[{ 选项 }]`,然后是收尾检查。
    fn channel_opts(&mut self, p: &mut Raw, i: usize) -> PResult<()> {
        if self.accept_ch(b'{')? {
            while !self.accept_ch(b'}')? {
                if !self.channel_item(&mut p.chans[i], true)? {
                    return self.syntax();
                }
                self.expect_ch(b';')?;
            }
        }
        self.channel_end(&p.chans[i])
    }
    pub(super) fn channel_end(&self, c: &Chan) -> PResult<()> {
        if c.table.is_none() {
            return self.err("Routing table not specified");
        }
        Ok(())
    }

    /// `channel_item`;`debug` 在 pipe 里归协议管。
    pub(super) fn channel_item(&mut self, c: &mut Chan, debug: bool) -> PResult<bool> {
        if self.kw("table")? {
            let t = self.rtable()?;
            let k = self.kinds.get(&t).copied();
            if c.name.is_empty() {
                // pipe:表决定类型
                c.kind = k.unwrap_or(c.kind);
            } else if k != Some(c.kind) {
                return self.err("Incompatible table type");
            }
            c.table = Some(t);
        } else if self.kw("import")? {
            if self.kw("limit")? {
                c.in_limit = self.limit()?;
            } else if self.kw("keep")? {
                self.expect_kw("filtered")?;
                c.in_keep_filtered = self.bool()?;
            } else if c.bgp.is_some() && self.kw("table")? {
                let v = self.bool()?;
                if let Some(b) = &mut c.bgp {
                    b.c.import_table = v;
                }
            } else {
                c.in_filter = Some(self.imexport()?);
            }
        } else if self.kw("export")? {
            if self.kw("limit")? {
                c.out_limit = self.limit()?;
            } else if c.bgp.is_some() && self.kw("table")? {
                let v = self.bool()?;
                if let Some(b) = &mut c.bgp {
                    b.c.export_table = v;
                }
            } else {
                c.out_filter = Some(self.imexport()?);
            }
        } else if self.kw("receive")? {
            self.expect_kw("limit")?;
            c.rx_limit = self.limit()?;
        } else if self.kw("preference")? {
            let v = self.expr()?;
            c.preference = self.port(v)?;
        } else if self.kw("rpki")? {
            self.expect_kw("reload")?;
            c.rpki_reload = self.bool()?;
        } else if debug && self.kw("debug")? {
            c.debug = self.debug_mask()?;
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    fn limit(&mut self) -> PResult<Limit> {
        if self.kw("off")? {
            return Ok(Limit::default());
        }
        let limit = self.expr()?;
        let mut action = LimitAction::Disable;
        if self.kw("action")? {
            action = if self.kw("warn")? {
                LimitAction::Warn
            } else if self.kw("block")? {
                LimitAction::Block
            } else if self.kw("restart")? {
                LimitAction::Restart
            } else {
                self.expect_kw("disable")?;
                LimitAction::Disable
            };
        }
        Ok(Limit { limit, action })
    }

    /// `mpls { … }` 通道,`mpls` 已读过。
    pub(super) fn mpls_channel(&mut self, p: &mut Raw) -> PResult<()> {
        let (i, new) = self.chan_get(p, "mpls", NetKind::Mpls)?;
        if self.cfg.mpls_domains.is_empty() {
            let n = self.default_name("mpls");
            self.new_mpls_domain(&n)?;
            self.warn("No MPLS domain defined");
        }
        if new {
            p.chans[i].mpls = Some(MplsChannelConfig {
                domain: 0,
                range: usize::MAX,
                policy: MplsPolicy::Prefix,
            });
        }
        let Some(mut m) = p.chans[i].mpls.clone() else {
            return self.err("Unsupported channel type");
        };
        // 标签段属于哪个域
        let mut range_domain = None;
        if self.accept_ch(b'{')? {
            while !self.accept_ch(b'}')? {
                if self.kw("domain")? {
                    match self.known()?.1 {
                        Symbol::MplsDomain(d) => m.domain = d as usize,
                        _ => return self.err("MPLS domain name required"),
                    }
                } else if self.kw("label")? {
                    if self.kw("range")? {
                        if self.kw("static")? {
                            (m.range, range_domain) = (0, Some(m.domain));
                        } else if self.kw("dynamic")? {
                            (m.range, range_domain) = (1, Some(m.domain));
                        } else {
                            match self.known()?.1 {
                                Symbol::MplsRange(d, r) => {
                                    (m.range, range_domain) = (r as usize, Some(d as usize))
                                }
                                _ => return self.err("MPLS range name required"),
                            }
                        }
                    } else {
                        self.expect_kw("policy")?;
                        m.policy = if self.kw("static")? {
                            MplsPolicy::Static
                        } else if self.kw("prefix")? {
                            MplsPolicy::Prefix
                        } else if self.kw("aggregate")? {
                            MplsPolicy::Aggregate
                        } else {
                            self.expect_kw("vrf")?;
                            MplsPolicy::Vrf
                        };
                    }
                } else if !self.channel_item(&mut p.chans[i], true)? {
                    return self.syntax();
                }
                self.expect_ch(b';')?;
            }
        }
        if m.range == usize::MAX {
            m.range = 1;
        } else if range_domain.is_some_and(|d| d != m.domain) {
            return self.err("MPLS label range from different MPLS domain");
        }
        p.chans[i].mpls = Some(m);
        self.channel_end(&p.chans[i])
    }

    // ---- device ----

    fn device_item(&mut self, p: &mut Raw) -> PResult<()> {
        let Kind::Device(c) = &mut p.kind else {
            return self.syntax();
        };
        if self.kw("scan")? {
            self.expect_kw("time")?;
            c.scan_time = self.expr()?;
            return Ok(());
        }
        self.expect_kw("interface")?;
        let patterns = self.iface_patterns()?;
        self.check_names_only(&patterns)?;
        let mut d = DeviceIface {
            patterns,
            preferred_v4: None,
            preferred_v6: None,
            preferred_ll: None,
        };
        if self.accept_ch(b'{')? {
            while !self.accept_ch(b'}')? {
                self.expect_kw("preferred")?;
                let ip = self.ipa()?;
                *match ip {
                    IpAddr::V4(_) => &mut d.preferred_v4,
                    IpAddr::V6(a) if a.is_unicast_link_local() => &mut d.preferred_ll,
                    IpAddr::V6(_) => &mut d.preferred_v6,
                } = Some(ip);
                self.expect_ch(b';')?;
            }
        }
        c.ifaces.push(d);
        Ok(())
    }

    // ---- direct ----

    fn direct_item(&mut self, p: &mut Raw) -> PResult<()> {
        if self.try_channel(p)?.is_some() {
            return Ok(());
        }
        let Kind::Direct(c) = &mut p.kind else {
            return self.syntax();
        };
        if self.kw("interface")? {
            c.ifaces.push(self.iface_patterns()?);
        } else {
            self.kws(&["check", "link"])?;
            c.check_link = self.bool()?;
        }
        Ok(())
    }

    // ---- mrt ----

    fn mrt_item(&mut self, p: &mut Raw) -> PResult<()> {
        let Kind::Mrt(c) = &mut p.kind else {
            return self.syntax();
        };
        if self.kw("table")? {
            if let Tok::Text(_) = self.peek()? {
                c.pattern = Some(self.text()?.to_string());
            } else {
                c.table = Some(self.rtable()?);
            }
        } else if self.kw("filter")? {
            c.filter = Some(self.filter_ref()?);
        } else if self.is_kw("where")? {
            c.filter = Some(self.where_filter()?);
        } else if self.kw("filename")? {
            c.filename = Some(self.text()?.to_string());
        } else if self.kw("period")? {
            c.period = self.expr()?;
        } else {
            self.kws(&["always", "add", "path"])?;
            c.always_add_path = self.bool()?;
        }
        Ok(())
    }

    // ---- static ----

    fn igp_table(&mut self, t4: &mut Option<TableId>, t6: &mut Option<TableId>) -> PResult<()> {
        let t = self.rtable()?;
        match self.kinds.get(&t) {
            Some(NetKind::Ip4) => *t4 = Some(t),
            Some(NetKind::Ip6) => *t6 = Some(t),
            _ => return self.err("Incompatible IGP table type"),
        }
        Ok(())
    }

    fn static_item(&mut self, p: &mut Raw) -> PResult<()> {
        if self.kw("mpls")? {
            return self.mpls_channel(p);
        }
        if let Some(k) = self.try_channel(p)? {
            p.net_type = Some(k);
            return Ok(());
        }
        let Kind::Static(c) = &mut p.kind else {
            return self.syntax();
        };
        if self.kw("check")? {
            self.expect_kw("link")?;
            c.check_link = self.bool()?;
            return Ok(());
        }
        if self.kw("igp")? {
            self.expect_kw("table")?;
            return self.igp_table(&mut c.igp_table4, &mut c.igp_table6);
        }
        self.expect_kw("route")?;
        let net = self.net_any()?;
        let mut mpls_label = None;
        if self.kw("mpls")? {
            mpls_label =
                Some(self.expr_in(0, (1 << 20) - 1, "MPLS label must be less than 2^20")?);
        }
        let dest = self.static_dest(&net)?;
        let cmds = if self.accept_ch(b'{')? {
            self.route_cmds()?
        } else {
            None
        };
        if !self.is_ch(b';')? {
            return self.syntax();
        }
        let needs = !matches!(
            net.kind(),
            NetKind::Roa4 | NetKind::Roa6 | NetKind::Flow4 | NetKind::Flow6 | NetKind::Aspa
        );
        if needs == matches!(dest, StaticDest::None | StaticDest::Aspa(_)) {
            return self.err("Unexpected or missing nexthop/type");
        }
        let net = match net {
            FNet::Core(net) => net,
            FNet::Flow(f) => {
                let Some((net, pin)) = Flow::clone(&f).into_net() else {
                    return self.err("Too many flowspec rules");
                };
                self.cfg.flows.push(pin);
                net
            }
            FNet::Sadr { .. } => {
                if !self.lenient {
                    return self.err(format!("{} routes are not supported", net.kind().label()));
                }
                self.pending_nets.push(net);
                return Ok(());
            }
        };
        c.routes.push(StaticRoute {
            net,
            dest,
            mpls_label,
            cmds,
        });
        Ok(())
    }

    fn static_dest(&mut self, net: &FNet) -> PResult<StaticDest> {
        if self.is_kw("via")? {
            return self.nexthops().map(StaticDest::Nexthops);
        }
        if self.kw("recursive")? {
            let via = self.ipa()?;
            let labels = if self.kw("mpls")? {
                self.labels()?
            } else {
                Vec::new()
            };
            return Ok(StaticDest::Recursive { via, labels });
        }
        for (k, d) in [
            ("drop", StaticDest::Blackhole),
            ("reject", StaticDest::Unreachable),
            ("blackhole", StaticDest::Blackhole),
            ("unreachable", StaticDest::Unreachable),
            ("prohibit", StaticDest::Prohibit),
        ] {
            if self.kw(k)? {
                return Ok(d);
            }
        }
        let is_aspa = net.kind() == NetKind::Aspa;
        if self.kw("transit")? {
            if !is_aspa {
                return self.err("Transit settings available only for ASPA");
            }
            return Ok(StaticDest::Aspa(vec![0]));
        }
        if self.kw("providers")? {
            if !is_aspa {
                return self.err("Provider settings available only for ASPA");
            }
            let mut v = Vec::new();
            loop {
                let Tok::Num(n) = *self.peek()? else {
                    return self.syntax();
                };
                self.tok = None;
                v.push(n);
                if !self.accept_ch(b',')? {
                    break;
                }
            }
            return Ok(StaticDest::Aspa(v));
        }
        Ok(StaticDest::None)
    }

    /// `100/200/300`
    fn labels(&mut self) -> PResult<Vec<u32>> {
        let mut v = Vec::new();
        loop {
            let Tok::Num(n) = *self.peek()? else {
                return self.syntax();
            };
            self.tok = None;
            if v.len() >= 8 {
                return self.err("Too many labels in stack");
            }
            v.push(n);
            if !self.accept_ch(b'/')? {
                return Ok(v);
            }
        }
    }

    fn nexthops(&mut self) -> PResult<Vec<StaticNexthop>> {
        let mut v: Vec<StaticNexthop> = Vec::new();
        while self.kw("via")? {
            let mut h = StaticNexthop::default();
            if let Tok::Text(_) = self.peek()? {
                h.iface = Some(self.text_lit()?.to_string());
            } else {
                h.via = Some(self.ipa()?);
                h.iface = self.ipa_scope()?;
            }
            loop {
                if self.kw("dev")? {
                    h.iface = Some(self.text_lit()?.to_string());
                } else if self.kw("mpls")? {
                    h.labels = self.labels()?;
                } else if self.kw("onlink")? {
                    h.onlink = self.bool()?;
                } else if self.kw("weight")? {
                    let w = self.expr_in(1, 256, "Weight must be in range 1-256")?;
                    h.weight = (w - 1) as u8;
                } else if self.kw("bfd")? {
                    h.bfd = self.bool()?;
                } else {
                    break;
                }
                if h.bfd && h.onlink {
                    return self.err("Options 'bfd' and 'onlink' cannot be combined");
                }
            }
            v.push(h);
        }
        Ok(v)
    }

    // ---- kernel ----

    fn kernel_item(&mut self, p: &mut Raw) -> PResult<()> {
        if self.kw("mpls")? {
            self.mpls_channel(p)?;
            p.net_type = Some(NetKind::Mpls);
            return Ok(());
        }
        if let Some(k) = self.try_channel(p)? {
            p.net_type = Some(k);
            return Ok(());
        }
        let Kind::Kernel(c) = &mut p.kind else {
            return self.syntax();
        };
        if self.kw("persist")? {
            c.persist = self.bool()?;
        } else if self.kw("scan")? {
            self.expect_kw("time")?;
            c.scan_time = self.expr()?;
        } else if self.kw("learn")? {
            c.learn = if self.kw("all")? {
                KrtLearn::All
            } else if self.bool()? {
                KrtLearn::Alien
            } else {
                KrtLearn::None
            };
        } else if self.kw("graceful")? {
            self.expect_kw("restart")?;
            c.graceful_restart = self.bool()?;
        } else if self.kw("merge")? {
            self.expect_kw("paths")?;
            let on = self.bool()?;
            let n = if self.kw("limit")? {
                self.expr_in(1, 255, "Merge paths limit must be in range 1-255")?
            } else {
                16
            };
            c.merge_paths = if on { n } else { 0 };
        } else if self.kw("kernel")? {
            self.expect_kw("table")?;
            c.table_id = self.expr()?;
        } else if self.kw("metric")? {
            c.metric = self.expr()?;
        } else {
            self.kws(&["netlink", "rx", "buffer"])?;
            c.netlink_rx_buffer = self.expr()?;
            self.no_effect("netlink rx buffer");
        }
        Ok(())
    }

    // ---- pipe ----

    fn pipe_item(&mut self, p: &mut Raw) -> PResult<()> {
        if self.kw("peer")? {
            self.expect_kw("table")?;
            p.kind = Kind::Pipe(Some(self.rtable()?));
            return Ok(());
        }
        let Some(c) = p.chans.first_mut() else {
            return self.syntax();
        };
        if !self.channel_item(c, false)? {
            return self.syntax();
        }
        Ok(())
    }

    // ---- bfd ----

    fn bfd_auth(&mut self) -> PResult<BfdAuth> {
        if self.kw("none")? {
            return Ok(BfdAuth::None);
        }
        if self.kw("simple")? {
            return Ok(BfdAuth::Simple);
        }
        let met = self.kw("meticulous")?;
        self.expect_kw("keyed")?;
        let md5 = self.kw("md5")?;
        if !md5 {
            self.expect_kw("sha1")?;
        }
        Ok(match (met, md5) {
            (false, true) => BfdAuth::KeyedMd5,
            (true, true) => BfdAuth::MeticulousKeyedMd5,
            (false, false) => BfdAuth::KeyedSha1,
            (true, false) => BfdAuth::MeticulousKeyedSha1,
        })
    }

    /// 接口块与协议 `bfd { … }` 共有的选项。
    fn bfd_opt(&mut self, o: &mut BfdOptions) -> PResult<bool> {
        if self.kw("interval")? {
            let t = self.time()?;
            (o.min_rx, o.min_tx) = (Some(t), Some(t));
        } else if self.kw("min")? {
            let rx = self.kw("rx")?;
            if !rx {
                self.expect_kw("tx")?;
            }
            self.expect_kw("interval")?;
            let t = Some(self.time()?);
            if rx {
                o.min_rx = t;
            } else {
                o.min_tx = t;
            }
        } else if self.kw("idle")? {
            self.kws(&["tx", "interval"])?;
            o.idle_tx = Some(self.time()?);
        } else if self.kw("multiplier")? {
            // BIRD 存在一个字节里,不检查范围
            o.multiplier = Some(self.expr()? as u8);
        } else if self.kw("passive")? {
            o.passive = Some(self.bool()?);
        } else if self.kw("authentication")? {
            o.auth = self.bfd_auth()?;
        } else {
            return self.password_list(&mut o.passwords);
        }
        Ok(true)
    }
    fn bfd_auth_check(&self, auth: BfdAuth, pw: &[Password]) -> PResult<()> {
        if (auth == BfdAuth::None) != pw.is_empty() {
            self.warn("Authentication and password options should be used together");
        }
        if pw.iter().any(|p| p.alg.is_some()) {
            return self.err("Password algorithm option not available in BFD protocol");
        }
        Ok(())
    }
    /// 协议里的 `bfd { … }`,`{` 已读过。
    pub(super) fn bfd_block(&mut self, o: &mut BfdOptions) -> PResult<()> {
        o.passwords.clear();
        while !self.accept_ch(b'}')? {
            if self.kw("graceful")? {
                o.graceful = true;
            } else if !self.bfd_opt(o)? {
                return self.syntax();
            }
            self.expect_ch(b';')?;
        }
        self.bfd_auth_check(o.auth, &o.passwords)
    }

    fn bfd_iface(&mut self, patterns: Vec<IfacePattern>) -> PResult<BfdIface> {
        let mut o = BfdOptions::default();
        if self.accept_ch(b'{')? {
            while !self.accept_ch(b'}')? {
                if !self.bfd_opt(&mut o)? {
                    return self.syntax();
                }
                self.expect_ch(b';')?;
            }
        }
        self.bfd_auth_check(o.auth, &o.passwords)?;
        let d = BfdIface::default();
        Ok(BfdIface {
            patterns,
            min_rx: o.min_rx.unwrap_or(d.min_rx),
            min_tx: o.min_tx.unwrap_or(d.min_tx),
            idle_tx: o.idle_tx.unwrap_or(d.idle_tx),
            multiplier: o.multiplier.unwrap_or(d.multiplier),
            passive: o.passive.unwrap_or(false),
            auth: o.auth,
            passwords: o.passwords,
        })
    }

    fn bfd_item(&mut self, p: &mut Raw) -> PResult<()> {
        let Kind::Bfd(c) = &mut p.kind else {
            return self.syntax();
        };
        if self.kw("accept")? {
            (c.accept_ipv4, c.accept_ipv6) = (true, true);
            (c.accept_direct, c.accept_multihop) = (true, true);
            loop {
                if self.kw("ipv4")? {
                    (c.accept_ipv4, c.accept_ipv6) = (true, false);
                } else if self.kw("ipv6")? {
                    (c.accept_ipv4, c.accept_ipv6) = (false, true);
                } else if self.kw("direct")? {
                    (c.accept_direct, c.accept_multihop) = (true, false);
                } else if self.kw("multihop")? {
                    (c.accept_direct, c.accept_multihop) = (false, true);
                } else {
                    return Ok(());
                }
            }
        }
        if self.kw("interface")? {
            let v = self.iface_patterns()?;
            self.check_names_only(&v)?;
            c.ifaces.push(self.bfd_iface(v)?);
        } else if self.kw("multihop")? {
            c.multihop = Some(self.bfd_iface(Vec::new())?);
        } else if self.kw("strict")? {
            self.expect_kw("bind")?;
            c.strict_bind = self.bool()?;
        } else if self.kw("zero")? {
            self.kws(&["udp6", "checksum", "rx"])?;
            c.zero_udp6_checksum_rx = self.bool()?;
        } else {
            self.expect_kw("neighbor")?;
            let addr = self.ipa()?;
            let mut iface = self.ipa_scope()?;
            if iface.is_none() && self.kw("dev")? {
                iface = Some(self.text()?.to_string());
            }
            let local = if self.kw("local")? {
                Some(self.ipa()?)
            } else {
                None
            };
            let multihop = if self.kw("multihop")? {
                self.bool()?
            } else {
                false
            };
            // 检查在读到分号之后才做
            self.peek()?;
            if multihop && iface.is_some() {
                return self.err("Neighbor cannot set both interface and multihop");
            }
            if multihop && local.is_none() {
                return self.err("Multihop neighbor requires specified local address");
            }
            c.neighbors.push(BfdNeighbor {
                addr,
                local,
                iface,
                multihop,
            });
        }
        Ok(())
    }

    // ---- 口令 ----

    /// `bytestring_text`
    pub(super) fn secret(&mut self) -> PResult<Secret> {
        let v = match self.peek()?.clone() {
            Tok::Text(t) => {
                self.tok = None;
                return Ok(Secret(t.as_bytes().to_vec()));
            }
            Tok::Bytes(b) => {
                self.tok = None;
                return Ok(Secret(b.to_vec()));
            }
            Tok::Ch(b'(') => {
                self.tok = None;
                let t = self.term()?;
                self.expect_ch(b')')?;
                self.eval(t)?
            }
            _ if self.is_kw("from_hex")? => {
                let t = self.term()?;
                self.eval(t)?
            }
            _ => match self.known()?.1 {
                Symbol::Const(v) => v,
                _ => return self.err("Bytestring or string value expected"),
            },
        };
        match v {
            Value::Str(s) => Ok(Secret(s.as_bytes().to_vec())),
            Value::Bytes(b) => Ok(Secret(b.to_vec())),
            _ => self.err("Bytestring or string value expected"),
        }
    }

    /// `password_list`。不是就返回 `false`。
    pub(super) fn password_list(&mut self, out: &mut Vec<Password>) -> PResult<bool> {
        if self.kw("passwords")? {
            self.expect_ch(b'{')?;
            while !self.accept_ch(b'}')? {
                if !self.password(out)? {
                    return self.syntax();
                }
                self.expect_ch(b';')?;
            }
            return Ok(true);
        }
        self.password(out)
    }

    fn password(&mut self, out: &mut Vec<Password>) -> PResult<bool> {
        if !self.kw("password")? && !self.kw("key")? {
            return Ok(false);
        }
        let key = self.secret()?;
        let mut p = Password {
            key,
            id: (out.len() + 1) as u8,
            alg: None,
            gen_from: 0,
            gen_to: i64::MAX,
            acc_from: 0,
            acc_to: i64::MAX,
        };
        if self.accept_ch(b'{')? {
            while !self.accept_ch(b'}')? {
                if self.kw("generate")? {
                    let from = self.is_from()?;
                    let t = self.datetime()?;
                    *if from { &mut p.gen_from } else { &mut p.gen_to } = t;
                } else if self.kw("accept")? {
                    let from = self.is_from()?;
                    let t = self.datetime()?;
                    *if from { &mut p.acc_from } else { &mut p.acc_to } = t;
                } else if self.kw("id")? {
                    let m = "Password ID must be in range 0-255";
                    p.id = self.expr_in(0, 255, m)? as u8;
                } else if self.kw("algorithm")? {
                    p.alg = Some(self.mac_alg()?);
                } else {
                    let from = self.is_from()?;
                    let t = self.datetime()?;
                    if from {
                        (p.gen_from, p.acc_from) = (t, t);
                    } else {
                        (p.gen_to, p.acc_to) = (t, t);
                    }
                }
                self.expect_ch(b';')?;
            }
        }
        self.check_key(&p)?;
        out.push(p);
        Ok(true)
    }
    /// `password_validate_length`:只有 BLAKE2 限制长度。
    fn check_key(&self, p: &Password) -> PResult<()> {
        let (max, name) = match p.alg {
            Some(MacAlg::Blake2s128) => (32, "Blake2s-128"),
            Some(MacAlg::Blake2s256) => (32, "Blake2s-256"),
            Some(MacAlg::Blake2b256) => (64, "Blake2b-256"),
            Some(MacAlg::Blake2b512) => (64, "Blake2b-512"),
            _ => return Ok(()),
        };
        let n = p.key.0.len();
        if n > max {
            return self.err(format!(
                "Key length ({n} B) exceeds maximum length of {max} B for {name}"
            ));
        }
        Ok(())
    }
    fn is_from(&mut self) -> PResult<bool> {
        if self.kw("from")? {
            return Ok(true);
        }
        self.expect_kw("to")?;
        Ok(false)
    }
    /// `password_algorithm`
    pub(super) fn mac_alg(&mut self) -> PResult<MacAlg> {
        for (k, a) in [
            ("blake2s128", MacAlg::Blake2s128),
            ("blake2s256", MacAlg::Blake2s256),
            ("blake2b256", MacAlg::Blake2b256),
            ("blake2b512", MacAlg::Blake2b512),
        ] {
            if self.kw(k)? {
                return Ok(a);
            }
        }
        let hmac = self.kw("hmac")?;
        if !hmac {
            self.expect_kw("keyed")?;
        }
        for (k, plain, mac) in [
            ("md5", MacAlg::Md5, MacAlg::HmacMd5),
            ("sha1", MacAlg::Sha1, MacAlg::HmacSha1),
            ("sha256", MacAlg::Sha256, MacAlg::HmacSha256),
            ("sha384", MacAlg::Sha384, MacAlg::HmacSha384),
            ("sha512", MacAlg::Sha512, MacAlg::HmacSha512),
        ] {
            if self.kw(k)? {
                return Ok(if hmac { mac } else { plain });
            }
        }
        self.syntax()
    }
    /// `"yyyy-mm-dd[ hh:mm:ss[.sss]]"`,UNIX 微秒。
    fn datetime(&mut self) -> PResult<i64> {
        let t = self.text_lit()?;
        match parse_time(&t) {
            Some(v) => Ok(v),
            None => self.err("Invalid date/time"),
        }
    }

    // ---- rpki ----

    fn rpki_item(&mut self, p: &mut Raw) -> PResult<()> {
        if self.try_channel(p)?.is_some() {
            return Ok(());
        }
        let Kind::Rpki(r) = &mut p.kind else {
            return self.syntax();
        };
        if self.kw("remote")? {
            let (host, ip) = self.text_or_ipa()?;
            if r.host.is_some() {
                return self.err("Only one cache server per protocol allowed");
            }
            r.host = Some(host);
            r.c.ip = ip;
            if self.kw("port")? {
                let v = self.expr()?;
                r.port = Some(self.port(v)?);
            }
        } else if self.kw("port")? {
            let v = self.expr()?;
            r.port = Some(self.port(v)?);
        } else if self.kw("local")? {
            self.expect_kw("address")?;
            r.c.local_ip = Some(self.ipa()?);
        } else if self.kw("transport")? {
            return self.rpki_transport(p);
        } else if self.kw("refresh")? {
            r.c.keep_refresh = self.kw("keep")?;
            r.c.refresh = self.interval("refresh", 1, 86400)?;
        } else if self.kw("retry")? {
            r.c.keep_retry = self.kw("keep")?;
            r.c.retry = self.interval("retry", 1, 7200)?;
        } else if self.kw("expire")? {
            r.c.keep_expire = self.kw("keep")?;
            r.c.expire = self.interval("expire", 600, 172800)?;
        } else if self.kw("ignore")? {
            self.kws(&["max", "length"])?;
            r.c.ignore_max_length = self.bool()?;
        } else {
            let min = self.kw("min")?;
            if !min {
                self.expect_kw("max")?;
            }
            self.expect_kw("version")?;
            let v = self.expr()?;
            if v > 2 {
                let w = if min { "min" } else { "max" };
                return self.err(format!(
                    "RPKI version {v} unsupported, {w} version must be in range 0-2"
                ));
            }
            *if min {
                &mut r.c.min_version
            } else {
                &mut r.c.max_version
            } = v as u8;
        }
        Ok(())
    }
    fn interval(&mut self, name: &str, lo: u32, hi: u32) -> PResult<u32> {
        let v = self.expr()?;
        if v < lo {
            let s = if lo == 1 { "" } else { "s" };
            return self.err(format!("Minimum allowed {name} interval is {lo} second{s}"));
        }
        if v > hi {
            return self.err(format!("Maximum allowed {name} interval is {hi} seconds"));
        }
        Ok(v)
    }
    fn rpki_ssh(&mut self, p: &mut Raw) -> PResult<()> {
        let Kind::Rpki(r) = &mut p.kind else {
            return self.syntax();
        };
        let mut c = RpkiSsh::default();
        let mut user = None;
        self.expect_ch(b'{')?;
        while !self.accept_ch(b'}')? {
            if self.kw("bird")? {
                self.kws(&["private", "key"])?;
                c.private_key = Some(self.text()?.to_string());
            } else if self.kw("remote")? {
                self.kws(&["public", "key"])?;
                c.remote_key = Some(self.text()?.to_string());
            } else {
                self.expect_kw("user")?;
                user = Some(self.text()?.to_string());
            }
            self.expect_ch(b';')?;
        }
        let Some(user) = user else {
            return self.err("User must be set");
        };
        c.user = user;
        r.c.ssh = Some(c);
        Ok(())
    }
    fn rpki_transport(&mut self, p: &mut Raw) -> PResult<()> {
        let Kind::Rpki(r) = &mut p.kind else {
            return self.syntax();
        };
        let ssh = self.kw("ssh")?;
        if !ssh {
            self.expect_kw("tcp")?;
        }
        if r.tcp {
            return self.err("At the most one transport per protocol allowed");
        }
        r.tcp = true;
        if ssh {
            return self.rpki_ssh(p);
        }
        let mut md5 = false;
        if self.accept_ch(b'{')? {
            while !self.accept_ch(b'}')? {
                if self.kw("password")? {
                    r.c.password = Some(Secret(self.text()?.as_bytes().to_vec()));
                } else {
                    self.expect_kw("authentication")?;
                    md5 = self.kw("md5")?;
                    if !md5 {
                        self.expect_kw("none")?;
                    }
                }
                self.expect_ch(b';')?;
            }
        }
        if md5 != r.c.password.is_some() {
            return self.err("Authentication and password options should be used together");
        }
        Ok(())
    }

    // ---- l3vpn ----

    fn l3vpn_item(&mut self, p: &mut Raw) -> PResult<()> {
        if self.kw("mpls")? {
            return self.mpls_channel(p);
        }
        if let Some(k) = self.net_kind()? {
            let (i, new) = self.chan_get(p, k.label(), k)?;
            if new {
                let c = &mut p.chans[i];
                c.out_filter = Some(FILTER_ACCEPT);
                // 进 IP 表的低于 BGP,进 VPN 表的高于 BGP:两边都有时先用本地的
                c.preference = match k {
                    NetKind::Ip4 | NetKind::Ip6 => 80,
                    _ => 120,
                };
            }
            return self.channel_opts(p, i);
        }
        let Kind::L3vpn(c) = &mut p.kind else {
            return self.syntax();
        };
        if self.kw("rd")? {
            c.rd = self.rd()?;
        } else if self.kw("route")? {
            if self.kw("distinguisher")? {
                c.rd = self.rd()?;
            } else {
                self.expect_kw("target")?;
                let t = self.targets()?;
                c.import = Some(t.clone());
                c.export = Some(t);
            }
        } else if self.kw("import")? {
            self.expect_kw("target")?;
            c.import = Some(self.targets()?);
        } else {
            self.expect_kw("export")?;
            self.expect_kw("target")?;
            c.export = Some(self.targets()?);
        }
        Ok(())
    }

    fn rd(&mut self) -> PResult<u64> {
        let Tok::Rd(v) = *self.peek()? else {
            return self.syntax();
        };
        self.tok = None;
        Ok(v)
    }

    // ---- 收尾检查(各协议的 *_postconfig) ----

    /// 模板同样要查,与 BIRD 相同。
    fn l3vpn_postconfig(&mut self, p: &mut Raw) -> PResult<()> {
        let Kind::L3vpn(c) = &p.kind else {
            return Ok(());
        };
        let has = |k| p.chans.iter().any(|c| c.kind == k);
        for (ip, vpn, v) in [
            (NetKind::Ip4, NetKind::Vpn4, 4),
            (NetKind::Ip6, NetKind::Vpn6, 6),
        ] {
            if has(ip) != has(vpn) {
                return self.err(format!(
                    "For IPv{v} L3VPN, both IPv{v} and VPNv{v} channels must be specified"
                ));
            }
        }
        let missing = if !has(NetKind::Mpls) {
            "MPLS channel"
        } else if c.rd == 0 {
            "Route distinguisher"
        } else if c.import.is_none() && c.export.is_none() {
            "Route target"
        } else if c.import.is_none() {
            "Import target"
        } else if c.export.is_none() {
            "Export target"
        } else {
            return Ok(());
        };
        self.err(format!("{missing} not specified"))
    }

    fn postconfig(&mut self, p: &mut Raw) -> PResult<()> {
        match &p.kind {
            Kind::Bgp(_) if !p.is_template => self.bgp_postconfig(p)?,
            Kind::Ospf(_) => self.ospf_postconfig(p)?,
            Kind::Static(_) => self.static_postconfig(p)?,
            Kind::Kernel(_) if !p.is_template => self.kernel_postconfig(p)?,
            Kind::Pipe(_) => self.pipe_postconfig(p)?,
            Kind::Rpki(_) => self.rpki_postconfig(p)?,
            Kind::Mrt(c) => {
                if c.table.is_none() && c.pattern.is_none() {
                    return self.err("Table not specified");
                } else if c.filename.is_none() {
                    return self.err("File not specified");
                } else if c.period == 0 {
                    return self.err("Period not specified");
                }
            }
            Kind::L3vpn(_) => self.l3vpn_postconfig(p)?,
            Kind::Direct(_)
                if [NetKind::Ip6, NetKind::Ip6Sadr]
                    .iter()
                    .all(|k| p.chans.iter().any(|c| c.kind == *k)) =>
            {
                return self.err("Both ipv6 and ipv6-sadr channels");
            }
            _ => {}
        }
        if !p.is_template {
            let mut ids = Vec::with_capacity(p.chans.len());
            for c in &p.chans {
                let key = format!("{}.{}", p.name, c.name);
                ids.push(ChannelId(self.alloc_id(1, &key)));
            }
            p.chan_ids = ids;
        }
        Ok(())
    }

    fn static_postconfig(&mut self, p: &mut Raw) -> PResult<()> {
        if p.net_type.is_none() && p.has_mpls() {
            p.net_type = Some(NetKind::Mpls);
        }
        let main = if p.net_type.is_some() {
            p.main().and_then(|c| c.table)
        } else {
            None
        };
        let Some(table) = main else {
            return self.err("Channel not specified");
        };
        let kind = self.kinds.get(&table).copied();
        let def = |p: &Self, k: NetKind| {
            if kind == Some(k) {
                Some(table)
            } else {
                p.def_tables.get(&k).copied()
            }
        };
        let (t4, t6) = (def(self, NetKind::Ip4), def(self, NetKind::Ip6));
        let mpls = p.has_mpls();
        let want = p.net_type;
        for n in std::mem::take(&mut self.pending_nets) {
            if Some(n.kind()) != want {
                return self.err(format!("Route {n} incompatible with channel type"));
            }
            self.cfg.tests.nets.push((table, n));
        }
        let Kind::Static(c) = &mut p.kind else {
            return Ok(());
        };
        c.igp_table4 = c.igp_table4.or(t4);
        c.igp_table6 = c.igp_table6.or(t6);
        for r in &c.routes {
            let n = FNet::of(r.net);
            if Some(n.kind()) != want {
                return self.err(format!("Route {n} incompatible with channel type"));
            }
            if r.mpls_label.is_some() && !mpls {
                return self.err(format!(
                    "Route {n} has MPLS label, but MPLS channel not specified"
                ));
            }
        }
        Ok(())
    }

    fn kernel_postconfig(&mut self, p: &mut Raw) -> PResult<()> {
        let merge = match &p.kind {
            Kind::Kernel(c) => c.merge_paths,
            _ => 0,
        };
        let name = p.name.clone();
        let Some(c) = p.net_type.is_some().then(|| p.main()).flatten() else {
            return self.err("Channel not specified");
        };
        c.merge_limit = merge;
        let Some(t) = c.table else {
            return self.err("Routing table not specified");
        };
        if let Some(o) = self.krt_attached.get(&t) {
            let tab = self.cfg.table(t).map(|t| t.name.clone());
            return self.err(format!(
                "Kernel syncer ({o}) already attached to table {}",
                tab.unwrap_or_default()
            ));
        }
        self.krt_attached.insert(t, name);
        Ok(())
    }

    fn pipe_postconfig(&mut self, p: &mut Raw) -> PResult<()> {
        let peer = match &p.kind {
            Kind::Pipe(t) => *t,
            _ => None,
        };
        let debug = p.debug;
        let Some(c) = p.chans.first_mut() else {
            return Ok(());
        };
        let Some(t) = c.table else {
            return self.err("Primary routing table not specified");
        };
        let Some(peer) = peer else {
            return self.err("Secondary routing table not specified");
        };
        if t == peer {
            return self.err("Primary table and peer table must be different");
        }
        if self.kinds.get(&t) != self.kinds.get(&peer) {
            return self.err("Primary table and peer table must have the same type");
        }
        if c.rx_limit.action != LimitAction::None {
            return self.err("Pipe protocol does not support receive limits");
        }
        if c.in_keep_filtered {
            return self.err("Pipe protocol prohibits keeping filtered routes");
        }
        c.debug = debug;
        Ok(())
    }

    fn rpki_postconfig(&mut self, p: &mut Raw) -> PResult<()> {
        let no_channel = p.chans.is_empty();
        let template = p.is_template;
        let Kind::Rpki(r) = &mut p.kind else {
            return Ok(());
        };
        if r.c.min_version > r.c.max_version {
            return self.err(format!(
                "Impossible min/max version for RPKI: {}/{}",
                r.c.min_version, r.c.max_version
            ));
        }
        if !template {
            let Some(h) = r.host.clone() else {
                return self.err("IP address or hostname of cache server must be set");
            };
            r.c.hostname = h;
            let usual = if r.c.ssh.is_some() { 22 } else { 323 };
            r.c.port = r.port.filter(|p| *p != 0).unwrap_or(usual);
        }
        if no_channel {
            return self.err("Channel not specified");
        }
        Ok(())
    }
}

fn rpki_defaults() -> RpkiRaw {
    RpkiRaw {
        c: RpkiConfig {
            hostname: String::new(),
            ip: None,
            port: 323,
            local_ip: None,
            password: None,
            ssh: None,
            retry: 600,
            refresh: 3600,
            expire: 7200,
            keep_retry: false,
            keep_refresh: false,
            keep_expire: false,
            ignore_max_length: false,
            min_version: 0,
            max_version: 2,
        },
        host: None,
        port: None,
        tcp: false,
    }
}

/// `tm_parse_time`:与 `sscanf("%d-%d-%d %d:%d:%d.%d")` 加 `mktime` 的宽松程度相同,
/// 超出范围的月、日、时会进位(`2021-13-01` 就是 2022 年 1 月)。
/// BIRD 按本地时区解释;这里按 UTC,服务器通常就是 UTC。
fn parse_time(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let mut at = 0;
    let num = |at: &mut usize| -> Option<i64> {
        while b.get(*at).is_some_and(u8::is_ascii_whitespace) {
            *at += 1;
        }
        let start = *at;
        if matches!(b.get(*at), Some(b'+' | b'-')) {
            *at += 1;
        }
        while b.get(*at).is_some_and(u8::is_ascii_digit) {
            *at += 1;
        }
        s.get(start..*at)?.parse::<i32>().ok().map(i64::from)
    };
    let mut v = [0i64; 6];
    let mut us = 0;
    for i in 0..6 {
        if i == 3 && at == b.len() {
            break; // 只有日期
        }
        if let Some(sep) = [None, Some(b'-'), Some(b'-'), None, Some(b':'), Some(b':')][i] {
            if b.get(at) != Some(&sep) {
                return None;
            }
            at += 1;
        }
        v[i] = num(&mut at)?;
    }
    if b.get(at) == Some(&b'.') {
        at += 1;
        let start = at;
        let f = num(&mut at)?;
        let digits = at - start;
        if !(0..=999_999).contains(&f) || digits > 6 {
            return None;
        }
        us = f * 10i64.pow(6 - digits as u32);
    }
    if at != b.len() {
        return None;
    }
    let [y, m, day, hour, min, sec] = v;
    let (y, m) = (y + (m - 1).div_euclid(12), (m - 1).rem_euclid(12) + 1);
    // 儒略日算法,对很早的年份也成立;负数由下面的检查挡掉
    let a = (14 - m) / 12;
    let (yy, mm) = (y + 4800 - a, m + 12 * a - 3);
    let days = (153 * mm + 2) / 5 + 365 * yy + yy.div_euclid(4) - yy.div_euclid(100)
        + yy.div_euclid(400)
        + day
        - 32045
        - 2440588;
    let ts = days * 86_400 + hour * 3600 + min * 60 + sec;
    (0..=1i64 << 40).contains(&ts).then(|| ts * 1_000_000 + us)
}
