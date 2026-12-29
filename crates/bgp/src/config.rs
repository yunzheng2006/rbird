//! BGP 协议块的配置。默认值与 `proto/bgp/config.Y` 相同;
//! 解析完调用 [`BgpConfig::finalize`],它对应 `bgp_postconfig()`,报错文字也一样。

use crate::af::Af;
use rbird_core::{NetType, Secret, TableId};
use std::net::IpAddr;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PeerType {
    Internal,
    External,
}

/// `next hop self` / `next hop keep` 的取值。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum NhMode {
    #[default]
    No,
    All,
    Ibgp,
    Ebgp,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GwMode {
    Direct,
    Recursive,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NhPrefer {
    Global,
    Local,
}
/// 只有本地链路下一跳时的写法。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum LlnhFormat {
    #[default]
    Native,
    Single,
    Double,
}
/// 平滑重启的三种模式;长期平滑重启(LLGR)也用它。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GrMode {
    Off,
    /// 完整支持:本机重启时请对方保留路由。
    Able,
    /// 只帮对方保留。
    Aware,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Role {
    Provider = 0,
    RsServer = 1,
    RsClient = 2,
    Customer = 3,
    Peer = 4,
}
impl Role {
    pub fn name(v: Option<u8>) -> &'static str {
        match v {
            None => "undefined",
            Some(0) => "provider",
            Some(1) => "rs_server",
            Some(2) => "rs_client",
            Some(3) => "customer",
            Some(4) => "peer",
            Some(_) => "?",
        }
    }
}
/// `authentication` 选项。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum AuthType {
    #[default]
    None,
    Md5,
    /// TCP-AO 没实现,`finalize` 会报错。
    Ao,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BfdMode {
    /// BFD 断开就断会话。
    Down,
    /// `bfd graceful`:触发平滑重启。
    Graceful,
}

/// `add paths` 的位。
pub const ADD_PATH_RX: u8 = 1;
pub const ADD_PATH_TX: u8 = 2;

/// 邻居地址段(`neighbor range`)。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct IpRange {
    pub addr: IpAddr,
    pub len: u8,
}
impl IpRange {
    pub fn contains(&self, ip: IpAddr) -> bool {
        crate::neigh::in_prefix(ip, self.addr, self.len)
    }
}

/// 一个协议块。时间单位都是秒。`Option` 且注明"未写"的,`finalize` 之后一定是 `Some`。
#[derive(Clone, PartialEq, Debug)]
pub struct BgpConfig {
    pub local_as: u32,
    /// 有 `mpls` 通道时它的 `label policy`(数值同 BIRD 的 `MPLS_POLICY_*`),没有是 `None`。
    pub mpls_policy: Option<u32>,
    /// 0 表示没写(配合 `external` 时接受任意外部 AS)。
    pub remote_as: u32,
    pub local_ip: Option<IpAddr>,
    pub remote_ip: Option<IpAddr>,
    pub remote_range: Option<IpRange>,
    /// `neighbor fe80::1%eth0` 或 `interface "eth0"`。
    pub iface: Option<String>,
    pub local_port: u16,
    pub remote_port: u16,
    pub peer_type: Option<PeerType>,
    /// 跳数,0 是 `direct`。未写为 `None`。
    pub multihop: Option<u8>,
    pub strict_bind: bool,
    pub free_bind: bool,
    pub ttl_security: bool,
    pub compare_path_lengths: bool,
    pub med_metric: bool,
    pub igp_metric: bool,
    pub prefer_older: bool,
    pub deterministic_med: bool,
    pub default_local_pref: u32,
    pub default_med: u32,
    pub capabilities: bool,
    pub enable_refresh: bool,
    pub enable_enhanced_refresh: bool,
    pub enable_as4: bool,
    pub enable_extended_messages: bool,
    pub enable_hostname: bool,
    /// 0 表示用本机路由器号。
    pub rr_cluster_id: u32,
    pub rr_client: bool,
    pub rs_client: bool,
    pub confederation: u32,
    pub confederation_member: bool,
    pub passive: bool,
    pub interpret_communities: bool,
    /// 允许 AS 路径里出现本机 AS 几次;`None` 是 `allow local as`(不限)。
    pub allow_local_as: Option<u32>,
    pub allow_local_pref: bool,
    pub allow_med: bool,
    pub allow_as_sets: bool,
    pub enforce_first_as: bool,
    pub gr_mode: GrMode,
    /// 未写为 `None`。
    pub llgr_mode: Option<GrMode>,
    pub gr_time: u32,
    pub min_gr_time: u32,
    pub max_gr_time: u32,
    pub llgr_time: u32,
    pub min_llgr_time: u32,
    pub max_llgr_time: u32,
    pub auth: AuthType,
    pub password: Option<Secret>,
    pub local_role: Option<Role>,
    pub require_roles: bool,
    /// 未写为 `None`,按 2 倍保持时间。
    pub send_hold_time: Option<u32>,
    pub connect_delay_time: u32,
    pub connect_retry_time: u32,
    pub hold_time: u32,
    pub min_hold_time: u32,
    pub initial_hold_time: u32,
    /// 0 表示保持时间的三分之一。
    pub keepalive_time: u32,
    pub min_keepalive_time: u32,
    pub error_amnesia_time: u32,
    pub error_delay_time_min: u32,
    pub error_delay_time_max: u32,
    pub disable_after_error: bool,
    /// `disable after cease` 的位图:第 n 位对应 Cease 子码 n,第 0 位是其他。
    pub disable_after_cease: u32,
    pub dynamic_name: String,
    pub dynamic_name_digits: u32,
    /// 未写为 `None`。
    pub check_link: Option<bool>,
    pub require_refresh: bool,
    pub require_enhanced_refresh: bool,
    pub require_as4: bool,
    pub require_extended_messages: bool,
    pub require_hostname: bool,
    pub require_gr: bool,
    pub require_llgr: bool,
    pub bfd: Option<BfdMode>,
    pub channels: Vec<BgpChannelConfig>,
}

impl Default for BgpConfig {
    fn default() -> Self {
        BgpConfig {
            local_as: 0,
            mpls_policy: None,
            remote_as: 0,
            local_ip: None,
            remote_ip: None,
            remote_range: None,
            iface: None,
            local_port: 179,
            remote_port: 179,
            peer_type: None,
            multihop: None,
            strict_bind: false,
            free_bind: false,
            ttl_security: false,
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
            rr_cluster_id: 0,
            rr_client: false,
            rs_client: false,
            confederation: 0,
            confederation_member: false,
            passive: false,
            interpret_communities: true,
            allow_local_as: Some(0),
            allow_local_pref: false,
            allow_med: false,
            allow_as_sets: true,
            enforce_first_as: false,
            gr_mode: GrMode::Aware,
            llgr_mode: None,
            gr_time: 120,
            min_gr_time: 0,
            max_gr_time: u32::MAX,
            llgr_time: 3600,
            min_llgr_time: 0,
            max_llgr_time: u32::MAX,
            auth: AuthType::None,
            password: None,
            local_role: None,
            require_roles: false,
            send_hold_time: None,
            connect_delay_time: 5,
            connect_retry_time: 120,
            hold_time: 240,
            min_hold_time: 0,
            initial_hold_time: 240,
            keepalive_time: 0,
            min_keepalive_time: 0,
            error_amnesia_time: 300,
            error_delay_time_min: 60,
            error_delay_time_max: 300,
            disable_after_error: false,
            disable_after_cease: 0,
            dynamic_name: "dynbgp".into(),
            dynamic_name_digits: 0,
            check_link: None,
            require_refresh: false,
            require_enhanced_refresh: false,
            require_as4: false,
            require_extended_messages: false,
            require_hostname: false,
            require_gr: false,
            require_llgr: false,
            bfd: None,
            channels: vec![],
        }
    }
}

/// 一个 BGP 通道里属于 BGP 的选项。过滤器、限额等通用选项由配置模块另存。
#[derive(Clone, PartialEq, Debug)]
pub struct BgpChannelConfig {
    pub af: Af,
    pub table: TableId,
    pub preference: u16,
    /// 有没有写 `import` / `export`:eBGP 不写要报错。
    pub import_set: bool,
    pub export_set: bool,
    pub next_hop_addr: Option<IpAddr>,
    pub next_hop_self: NhMode,
    /// 未写为 `None`。
    pub next_hop_keep: Option<NhMode>,
    /// 未写为 `None`。
    pub next_hop_prefer: Option<NhPrefer>,
    pub llnh_format: LlnhFormat,
    pub mandatory: bool,
    /// 未写为 `None`。
    pub gw_mode: Option<GwMode>,
    pub secondary: bool,
    pub gr_able: Option<bool>,
    pub llgr_able: Option<bool>,
    pub llgr_time: Option<u32>,
    pub min_llgr_time: Option<u32>,
    pub max_llgr_time: Option<u32>,
    pub ext_next_hop: bool,
    pub require_ext_next_hop: bool,
    /// [`ADD_PATH_RX`] 与 [`ADD_PATH_TX`] 的组合。
    pub add_path: u8,
    pub require_add_path: bool,
    pub aigp: Option<bool>,
    pub aigp_originate: bool,
    pub cost: u32,
    pub import_table: bool,
    pub export_table: bool,
    pub igp_table_ip4: Option<TableId>,
    pub igp_table_ip6: Option<TableId>,
    /// flowspec 规则要校验来源,照 `base_table`。
    pub validate: bool,
    /// 不校验时也可以写,只是显示出来。
    pub base_table: Option<TableId>,
}

impl BgpChannelConfig {
    /// `preference` 默认 100(DEF_PREF_BGP)。
    pub fn new(af: Af, table: TableId) -> Self {
        BgpChannelConfig {
            af,
            table,
            preference: 100,
            import_set: false,
            export_set: false,
            next_hop_addr: None,
            next_hop_self: NhMode::No,
            next_hop_keep: None,
            next_hop_prefer: None,
            llnh_format: LlnhFormat::Native,
            mandatory: false,
            gw_mode: None,
            secondary: false,
            gr_able: None,
            llgr_able: None,
            llgr_time: None,
            min_llgr_time: None,
            max_llgr_time: None,
            ext_next_hop: false,
            require_ext_next_hop: false,
            add_path: 0,
            require_add_path: false,
            aigp: None,
            aigp_originate: false,
            cost: 0,
            import_table: false,
            export_table: false,
            igp_table_ip4: None,
            igp_table_ip6: None,
            validate: false,
            base_table: None,
        }
    }
    pub(crate) fn recursive(&self) -> bool {
        self.gw_mode == Some(GwMode::Recursive)
    }
}

/// `finalize` 需要知道的路由表情况。
pub trait TableInfo {
    fn net_type(&self, t: TableId) -> Option<NetType>;
    fn sorted(&self, t: TableId) -> bool;
    /// 某类型的默认表(`master4`、`master6`)。
    fn default_table(&self, t: NetType) -> Option<TableId>;
}

/// `finalize` 成功时的附带结果。
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Finalized {
    /// 要写日志的警告。
    pub warnings: Vec<String>,
    /// `disable after error` 时,`import limit ... action restart` 要改成 `disable`。
    pub restart_limit_to_disable: bool,
}

fn is_link_local(ip: Option<IpAddr>) -> bool {
    ip.is_some_and(crate::neigh::is_link_local)
}

impl BgpConfig {
    pub fn is_internal(&self) -> bool {
        self.local_as == self.remote_as
    }
    /// iBGP 或联盟内部。
    pub fn is_interior(&self) -> bool {
        self.is_internal() || self.confederation_member
    }
    pub fn is_dynamic(&self) -> bool {
        self.remote_ip.is_none()
    }
    pub(crate) fn hops(&self) -> u8 {
        self.multihop.unwrap_or(0)
    }
    pub(crate) fn llgr(&self) -> GrMode {
        self.llgr_mode.unwrap_or(GrMode::Off)
    }

    /// 补默认值并检查。模板不要调用。
    ///
    /// 通道没写 `import` / `export` 时:内部会话按 `import all`、`export none` 处理
    /// (由配置模块填过滤器),外部会话在这里报错。
    pub fn finalize(&mut self, tables: &dyn TableInfo) -> Result<Finalized, String> {
        let mut out = Finalized::default();
        let err = |s: &str| Err(s.to_string());
        let warn = |o: &mut Finalized, c: bool, s: &str| {
            if c {
                o.warnings.push(s.to_string())
            }
        };

        if self.remote_as == 0 && self.peer_type == Some(PeerType::Internal) {
            self.remote_as = self.local_as;
        }
        let internal = self.is_internal();
        let interior = self.is_interior();
        let multihop = *self.multihop.get_or_insert(if internal { 64 } else { 0 });
        let llgr = *self
            .llgr_mode
            .get_or_insert(if self.gr_mode == GrMode::Off {
                GrMode::Off
            } else {
                GrMode::Aware
            });
        let check_link = *self.check_link.get_or_insert(multihop == 0);

        if self.local_as == 0 {
            return err("Local AS number must be set");
        }
        if self.remote_ip.is_none() && self.remote_range.is_none() {
            return err("Neighbor must be configured");
        }
        if self.local_ip.is_none() && self.strict_bind {
            return err("Local address must be configured for strict bind");
        }
        if self.remote_as == 0 && self.peer_type.is_none() {
            return err("Remote AS number (or peer type) must be set");
        }
        if self.peer_type == Some(PeerType::Internal) && !internal {
            return err("IBGP cannot have different ASNs");
        }
        if self.peer_type == Some(PeerType::External) && internal {
            return err("EBGP cannot have the same ASNs");
        }
        let link_local = is_link_local(self.local_ip) || is_link_local(self.remote_ip);
        if self.iface.is_none() && link_local {
            return err("Link-local addresses require defined interface");
        }
        if !(self.capabilities && self.enable_as4) && self.remote_as > 0xffff {
            return err("Neighbor AS number out of range (AS4 not available)");
        }
        if !internal && self.rr_client {
            return err("Only internal neighbor can be RR client");
        }
        if internal && self.rs_client {
            return err("Only external neighbor can be RS client");
        }
        if internal && self.local_role.is_some() {
            return err("Local role cannot be set on IBGP sessions");
        }
        warn(
            &mut out,
            interior && self.local_role.is_some(),
            "BGP roles are not recommended to be used within AS confederations",
        );
        warn(
            &mut out,
            self.require_enhanced_refresh && !(self.enable_refresh && self.enable_enhanced_refresh),
            "Enhanced refresh required but disabled",
        );
        warn(
            &mut out,
            self.require_as4 && !self.enable_as4,
            "AS4 support required but disabled",
        );
        warn(
            &mut out,
            self.require_extended_messages && !self.enable_extended_messages,
            "Extended messages required but not enabled",
        );
        warn(
            &mut out,
            self.require_gr && self.gr_mode == GrMode::Off,
            "Graceful restart required but not enabled",
        );
        warn(
            &mut out,
            self.require_llgr && llgr == GrMode::Off,
            "Long-lived graceful restart required but not enabled",
        );
        if self.require_roles && self.local_role.is_none() {
            return err("Local role must be set if roles are required");
        }
        if self.confederation == 0 && self.confederation_member {
            return err("Confederation ID must be set for member sessions");
        }
        if multihop != 0 {
            if link_local {
                return err("Multihop BGP cannot be used with link-local addresses");
            }
            if self.iface.is_some() {
                return err("Multihop BGP cannot be bound to interface");
            }
            if check_link {
                return err("Multihop BGP cannot depend on link state");
            }
            if self.bfd.is_some() && self.local_ip.is_none() {
                return err("Multihop BGP with BFD requires specified local address");
            }
        }
        if self.gr_mode == GrMode::Off && llgr != GrMode::Off {
            return err("Long-lived graceful restart requires basic graceful restart");
        }
        if internal && self.enforce_first_as {
            // 原文如此
            return err("Enforce first AS check is requires EBGP sessions");
        }
        if self.keepalive_time > self.hold_time {
            return err("Keepalive time must be at most hold time");
        }
        warn(
            &mut out,
            self.keepalive_time > self.hold_time / 2,
            "Keepalive time should be at most 1/2 of hold time",
        );
        if self.min_hold_time > self.hold_time {
            return Err(format!(
                "Min hold time ({}) exceeds hold time ({})",
                self.min_hold_time, self.hold_time
            ));
        }
        let keepalive = match self.keepalive_time {
            0 => self.hold_time / 3,
            k => k,
        };
        if self.min_keepalive_time > keepalive {
            return Err(format!(
                "Min keepalive time ({}) exceeds keepalive time ({keepalive})",
                self.min_keepalive_time
            ));
        }
        if self.min_gr_time > self.max_gr_time {
            return Err(format!(
                "Min graceful restart time ({}) exceeds max graceful restart time ({})",
                self.min_gr_time, self.max_gr_time
            ));
        }
        let llgr_range = |lo: u32, hi: u32| {
            if lo > hi {
                return Err(format!(
                    "Min long-lived stale time ({lo}) exceeds max long-lived stale time ({hi})"
                ));
            }
            Ok(())
        };
        llgr_range(self.min_llgr_time, self.max_llgr_time)?;

        if self.auth == AuthType::Ao {
            return err("TCP-AO authentication is not supported");
        }
        if self.auth == AuthType::None && self.password.is_some() {
            warn(
                &mut out,
                true,
                "Missing authentication option, assuming MD5",
            );
            self.auth = AuthType::Md5;
        }
        if (self.auth == AuthType::Md5) != self.password.is_some() {
            return err("MD5 authentication and password option should be used together");
        }
        out.restart_limit_to_disable = self.disable_after_error;

        let pairs: Vec<_> = self
            .channels
            .iter()
            .map(|c| (c.af, c.table, c.igp_table_ip4, c.igp_table_ip6))
            .collect();
        // bgp_default_igp_table()
        let igp_default = |cc: &BgpChannelConfig, t: NetType| {
            if tables.net_type(cc.table) == Some(t) {
                return Ok(cc.table);
            }
            let other = pairs.iter().find(|p| p.0 .0 == cc.af.0 ^ 0x30000);
            other
                .and_then(|p| if t == NetType::Ip4 { p.2 } else { p.3 })
                .or_else(|| {
                    other
                        .map(|p| p.1)
                        .filter(|x| tables.net_type(*x) == Some(t))
                })
                .or_else(|| tables.default_table(t))
                .ok_or_else(|| "Undefined IGP table".to_string())
        };

        for cc in &mut self.channels {
            let desc = cc.af.desc().filter(|d| d.supported);
            let Some(desc) = desc else {
                let name = cc.af.desc().map_or("?", |d| d.name);
                return Err(format!("BGP channel {name} is not supported"));
            };
            if !interior && !cc.import_set {
                return err("EBGP requires explicit import policy");
            }
            if !interior && !cc.export_set {
                return err("EBGP requires explicit export policy");
            }
            if tables.net_type(cc.table) != Some(desc.net) {
                return err("Incompatible channel table type");
            }
            cc.next_hop_keep.get_or_insert(if self.rr_client {
                NhMode::Ibgp
            } else if self.rs_client {
                NhMode::All
            } else {
                NhMode::No
            });
            let gw = *cc.gw_mode.get_or_insert(if multihop != 0 {
                GwMode::Recursive
            } else {
                GwMode::Direct
            });
            cc.next_hop_prefer.get_or_insert(if gw == GwMode::Direct {
                NhPrefer::Global
            } else {
                NhPrefer::Local
            });
            cc.gr_able.get_or_insert(self.gr_mode == GrMode::Able);
            cc.llgr_able.get_or_insert(llgr == GrMode::Able);
            cc.llgr_time.get_or_insert(self.llgr_time);
            let lo = *cc.min_llgr_time.get_or_insert(self.min_llgr_time);
            let hi = *cc.max_llgr_time.get_or_insert(self.max_llgr_time);
            cc.aigp.get_or_insert(interior);

            if gw == GwMode::Recursive {
                let v4 = cc.af.is_ipv4();
                if cc.igp_table_ip4.is_none() && (v4 || cc.ext_next_hop) {
                    cc.igp_table_ip4 = Some(igp_default(cc, NetType::Ip4)?);
                }
                if cc.igp_table_ip6.is_none() && (!v4 || cc.ext_next_hop) {
                    cc.igp_table_ip6 = Some(igp_default(cc, NetType::Ip6)?);
                }
                let stray = if v4 {
                    cc.igp_table_ip6
                } else {
                    cc.igp_table_ip4
                };
                if stray.is_some() && !cc.ext_next_hop {
                    return err("Mismatched IGP table type");
                }
                if tables.sorted(cc.table) {
                    return err("BGP in recursive mode prohibits sorted table");
                }
            } else if multihop != 0 {
                return err("Multihop BGP cannot use direct gateway mode");
            }
            if self.deterministic_med && tables.sorted(cc.table) {
                return err("BGP with deterministic MED prohibits sorted table");
            }
            if cc.secondary && !tables.sorted(cc.table) {
                return err("BGP with secondary option requires sorted table");
            }
            warn(
                &mut out,
                cc.require_ext_next_hop && !cc.ext_next_hop,
                "Extended next hop required but not enabled",
            );
            warn(
                &mut out,
                cc.require_add_path && cc.add_path == 0,
                "ADD-PATH required but not enabled",
            );
            llgr_range(lo, hi)?;
        }
        Ok(out)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// 表 1 是 IPv4,表 2 是 IPv6。
    pub struct T;
    impl TableInfo for T {
        fn net_type(&self, t: TableId) -> Option<NetType> {
            [None, Some(NetType::Ip4), Some(NetType::Ip6)]
                .get(t.index())
                .copied()
                .flatten()
        }
        fn sorted(&self, _: TableId) -> bool {
            false
        }
        fn default_table(&self, t: NetType) -> Option<TableId> {
            match t {
                NetType::Ip4 => Some(TableId(1)),
                NetType::Ip6 => Some(TableId(2)),
                _ => None,
            }
        }
    }

    pub fn base(local: u32, remote: u32) -> BgpConfig {
        let mut c = BgpConfig {
            local_as: local,
            remote_as: remote,
            local_ip: Some("192.0.2.1".parse().unwrap()),
            remote_ip: Some("192.0.2.2".parse().unwrap()),
            ..Default::default()
        };
        let mut ch = BgpChannelConfig::new(Af::IPV4, TableId(1));
        ch.import_set = true;
        ch.export_set = true;
        c.channels.push(ch);
        c
    }

    #[test]
    fn defaults_follow_session_type() {
        let mut c = base(64496, 64497);
        c.finalize(&T).unwrap();
        assert_eq!(c.multihop, Some(0));
        assert_eq!(c.channels[0].gw_mode, Some(GwMode::Direct));
        let mut c = base(64496, 64496);
        c.rr_client = true;
        c.finalize(&T).unwrap();
        assert_eq!(c.multihop, Some(64));
        assert_eq!(c.channels[0].gw_mode, Some(GwMode::Recursive));
        assert_eq!(c.channels[0].next_hop_keep, Some(NhMode::Ibgp));
        assert_eq!(c.channels[0].igp_table_ip4, Some(TableId(1)));
        assert_eq!(c.llgr_mode, Some(GrMode::Aware));
    }

    #[test]
    fn rejects() {
        let mut c = base(64496, 64497);
        c.channels[0].import_set = false;
        assert_eq!(
            c.finalize(&T).unwrap_err(),
            "EBGP requires explicit import policy"
        );
        let mut c = base(64496, 64497);
        c.rr_client = true;
        assert_eq!(
            c.finalize(&T).unwrap_err(),
            "Only internal neighbor can be RR client"
        );
        let mut c = base(64496, 64497);
        c.channels[0].af = Af::VPN4_MPLS;
        assert_eq!(
            c.finalize(&T).unwrap_err(),
            "Incompatible channel table type"
        );
        c.channels[0].af = Af::new(1, 129);
        assert_eq!(
            c.finalize(&T).unwrap_err(),
            "BGP channel ? is not supported"
        );
        let mut c = base(64496, 64497);
        c.password = Some(Secret::new("xyz"));
        assert_eq!(c.finalize(&T).unwrap().warnings.len(), 1);
        assert_eq!(c.auth, AuthType::Md5);
    }
}
