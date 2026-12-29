//! 配置模块的 BGP 配置 → 会话模块的配置。两边字段一一对应,只是类型各自定义。

use rbird_bgp::config as b;
use rbird_bgp::types::af::Af;
use rbird_conf as c;
use rbird_core::{Net, NetType, TableId};

fn gr(m: c::GrMode) -> b::GrMode {
    match m {
        c::GrMode::Off => b::GrMode::Off,
        c::GrMode::Able => b::GrMode::Able,
        c::GrMode::Aware => b::GrMode::Aware,
    }
}
fn nh(m: c::NextHopMode) -> b::NhMode {
    match m {
        c::NextHopMode::No => b::NhMode::No,
        c::NextHopMode::All => b::NhMode::All,
        c::NextHopMode::Ibgp => b::NhMode::Ibgp,
        c::NextHopMode::Ebgp => b::NhMode::Ebgp,
    }
}

struct Tables<'a>(&'a c::Config);
impl b::TableInfo for Tables<'_> {
    fn net_type(&self, t: TableId) -> Option<NetType> {
        self.0.table(t).map(|t| t.net_type)
    }
    fn sorted(&self, t: TableId) -> bool {
        self.0.table(t).is_some_and(|t| t.sorted)
    }
    fn default_table(&self, t: NetType) -> Option<TableId> {
        self.0.tables.iter().find(|x| x.net_type == t).map(|t| t.id)
    }
}

/// 会话的第几个通道是配置里的第几个:`mpls` 通道不归会话。
pub fn sessions(p: &c::ProtoConfig) -> Vec<usize> {
    let all = p.channels.iter().enumerate();
    all.filter(|(_, c)| c.mpls.is_none())
        .map(|(i, _)| i)
        .collect()
}

/// 配置模块已做过检查;这里再过一遍会话模块的,两边规则万一不一致时报错而不是带病运行。
pub fn convert(
    cfg: &c::Config,
    p: &c::ProtoConfig,
    f: &c::BgpConfig,
) -> Result<b::BgpConfig, String> {
    let mut o = b::BgpConfig {
        mpls_policy: (p.channels.iter()).find_map(|c| Some(c.mpls.as_ref()?.policy as u32)),
        local_as: f.local_as,
        remote_as: f.remote_as,
        local_ip: f.local_ip,
        remote_ip: f.remote_ip,
        remote_range: f.remote_range.and_then(|n| match n {
            Net::Ip4(p) => Some(b::IpRange {
                addr: p.addr().into(),
                len: p.plen(),
            }),
            Net::Ip6(p) => Some(b::IpRange {
                addr: p.addr().into(),
                len: p.plen(),
            }),
            _ => None,
        }),
        iface: f.iface.clone(),
        local_port: f.local_port,
        remote_port: f.remote_port,
        peer_type: f.peer_type.map(|t| match t {
            c::PeerType::Internal => b::PeerType::Internal,
            c::PeerType::External => b::PeerType::External,
        }),
        multihop: Some(f.multihop.min(255) as u8),
        strict_bind: f.strict_bind,
        free_bind: f.free_bind,
        ttl_security: f.ttl_security,
        compare_path_lengths: f.compare_path_lengths,
        med_metric: f.med_metric,
        igp_metric: f.igp_metric,
        prefer_older: f.prefer_older,
        deterministic_med: f.deterministic_med,
        default_local_pref: f.default_local_pref,
        default_med: f.default_med,
        capabilities: f.capabilities,
        enable_refresh: f.enable_refresh,
        enable_enhanced_refresh: f.enable_enhanced_refresh,
        enable_as4: f.enable_as4,
        enable_extended_messages: f.enable_extended_messages,
        enable_hostname: f.enable_hostname,
        rr_cluster_id: f.rr_cluster_id,
        rr_client: f.rr_client,
        rs_client: f.rs_client,
        confederation: f.confederation,
        confederation_member: f.confederation_member,
        passive: f.passive,
        interpret_communities: f.interpret_communities,
        allow_local_as: u32::try_from(f.allow_local_as).ok(),
        allow_local_pref: f.allow_local_pref,
        allow_med: f.allow_med,
        allow_as_sets: f.allow_as_sets,
        enforce_first_as: f.enforce_first_as,
        gr_mode: gr(f.gr_mode),
        llgr_mode: Some(gr(f.llgr_mode)),
        gr_time: f.gr_time,
        min_gr_time: f.min_gr_time,
        max_gr_time: f.max_gr_time,
        llgr_time: f.llgr_time,
        min_llgr_time: f.min_llgr_time,
        max_llgr_time: f.max_llgr_time,
        auth: match f.auth {
            c::BgpAuth::None => b::AuthType::None,
            c::BgpAuth::Md5 => b::AuthType::Md5,
            c::BgpAuth::Ao => b::AuthType::Ao,
        },
        password: f
            .password
            .as_ref()
            .map(|p| rbird_core::Secret::new(p.0.clone())),
        local_role: f.local_role.map(|r| match r {
            c::BgpRole::Provider => b::Role::Provider,
            c::BgpRole::RsServer => b::Role::RsServer,
            c::BgpRole::RsClient => b::Role::RsClient,
            c::BgpRole::Customer => b::Role::Customer,
            c::BgpRole::Peer => b::Role::Peer,
        }),
        require_roles: f.require_roles,
        send_hold_time: f.send_hold_time,
        connect_delay_time: f.connect_delay_time,
        connect_retry_time: f.connect_retry_time,
        hold_time: f.hold_time,
        min_hold_time: f.min_hold_time,
        initial_hold_time: f.startup_hold_time,
        keepalive_time: f.keepalive_time,
        min_keepalive_time: f.min_keepalive_time,
        error_amnesia_time: f.error_forget_time,
        error_delay_time_min: f.error_wait_time_min,
        error_delay_time_max: f.error_wait_time_max,
        disable_after_error: f.disable_after_error,
        disable_after_cease: f.disable_after_cease,
        dynamic_name: f.dynamic_name.clone(),
        dynamic_name_digits: f.dynamic_name_digits,
        check_link: Some(f.check_link),
        require_refresh: f.require_refresh,
        require_enhanced_refresh: f.require_enhanced_refresh,
        require_as4: f.require_as4,
        require_extended_messages: f.require_extended_messages,
        require_hostname: f.require_hostname,
        require_gr: f.require_gr,
        require_llgr: f.require_llgr,
        bfd: f.bfd.as_ref().map(|x| {
            if x.graceful {
                b::BfdMode::Graceful
            } else {
                b::BfdMode::Down
            }
        }),
        channels: Vec::new(),
    };
    // 会话只管收发路由的通道;`mpls` 通道在主线程手里,两边的下标用 [`sessions`] 换算
    for ch in sessions(p) {
        let ch = &p.channels[ch];
        let Some(x) = &ch.bgp else {
            return Err(format!("Channel {} not supported", ch.name));
        };
        let af = Af(x.afi);
        if !af.desc().is_some_and(|d| d.supported) {
            return Err(format!("Channel {} not supported", ch.name));
        }
        o.channels.push(b::BgpChannelConfig {
            preference: ch.preference,
            // 没写时配置模块已经报过错或填了默认
            import_set: true,
            export_set: true,
            next_hop_addr: x.next_hop_addr,
            next_hop_self: nh(x.next_hop_self),
            next_hop_keep: Some(nh(x.next_hop_keep)),
            next_hop_prefer: Some(match x.next_hop_prefer {
                c::NextHopPrefer::Global => b::NhPrefer::Global,
                c::NextHopPrefer::Local => b::NhPrefer::Local,
            }),
            llnh_format: match x.llnh_format {
                c::LlnhFormat::Native => b::LlnhFormat::Native,
                c::LlnhFormat::Single => b::LlnhFormat::Single,
                c::LlnhFormat::Double => b::LlnhFormat::Double,
            },
            mandatory: x.mandatory,
            gw_mode: Some(match x.gw_mode {
                c::GwMode::Direct => b::GwMode::Direct,
                c::GwMode::Recursive => b::GwMode::Recursive,
            }),
            secondary: x.secondary,
            gr_able: Some(x.gr_able),
            llgr_able: Some(x.llgr_able),
            llgr_time: Some(x.llgr_time),
            min_llgr_time: Some(x.min_llgr_time),
            max_llgr_time: Some(x.max_llgr_time),
            ext_next_hop: x.ext_next_hop,
            require_ext_next_hop: x.require_ext_next_hop,
            add_path: u8::from(x.add_path.rx) * b::ADD_PATH_RX
                + u8::from(x.add_path.tx) * b::ADD_PATH_TX,
            require_add_path: x.require_add_path,
            aigp: Some(x.aigp),
            aigp_originate: x.aigp_originate,
            cost: x.cost,
            import_table: x.import_table,
            export_table: x.export_table,
            igp_table_ip4: x.igp_table4,
            igp_table_ip6: x.igp_table6,
            validate: x.validate,
            base_table: x.base_table,
            ..b::BgpChannelConfig::new(af, ch.table)
        });
    }
    o.finalize(&Tables(cfg))?;
    Ok(o)
}
