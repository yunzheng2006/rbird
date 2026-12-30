//! 重配置要用的比较。规则取自各协议的 `*_reconfigure()`:
//! 一样的保留,只有过滤器等变了的重载路由,其余才重启。

use crate::config::*;
use rbird_core::FilterId;

/// 一个通道要做什么(`channel_reconfigure`)。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ChannelDiff {
    /// 要重启协议。
    pub restart: bool,
    /// 入方向要重新来一遍:过滤器或优先级变了。
    pub reload_in: bool,
    /// 出方向要重新下发。
    pub reload_out: bool,
    /// 有不需要重载的字段变了(限额、调试标志等),换上新配置即可。
    pub other: bool,
}

/// 一个协议要做什么(`protos_commit`)。
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ProtoDiff {
    /// 完全相同。
    Same,
    /// 不重启,原地换配置;`channels` 与新配置的通道一一对应。
    Reconfigure { channels: Vec<ChannelDiff> },
    /// 停掉再起。
    Restart,
}

/// 比较两份配置里的同名协议。
///
/// 不看 `disabled`:要不要开关,得拿新配置和现在实际开没开比(中间可能用命令改过),由调用方判断。
pub fn proto_diff(old: &Config, o: &ProtoConfig, new: &Config, n: &ProtoConfig) -> ProtoDiff {
    if std::mem::discriminant(&o.kind) != std::mem::discriminant(&n.kind)
        || o.net_type != n.net_type
        || o.vrf != n.vrf
        || o.channels.len() != n.channels.len()
    {
        return ProtoDiff::Restart;
    }
    // 协议自己的 router id 没写时跟随全局的
    let rid = |c: &Config, p: &ProtoConfig| p.router_id.or(c.router_id);
    if matches!(n.kind, ProtoKind::Bgp(_) | ProtoKind::Ospf(_)) && rid(old, o) != rid(new, n) {
        return ProtoDiff::Restart;
    }
    if kind_restart(old, o, new, n) {
        return ProtoDiff::Restart;
    }
    let mut channels = Vec::with_capacity(n.channels.len());
    for nc in &n.channels {
        let Some(oc) = o
            .channels
            .iter()
            .find(|c| c.name == nc.name && c.net_type == nc.net_type)
        else {
            return ProtoDiff::Restart;
        };
        let d = channel_diff(old, oc, new, nc);
        if d.restart {
            return ProtoDiff::Restart;
        }
        channels.push(d);
    }
    let quiet = channels.iter().all(|d| *d == ChannelDiff::default());
    if quiet && same_meta(o, n) && same_kind(old, o, new, n) {
        ProtoDiff::Same
    } else {
        ProtoDiff::Reconfigure { channels }
    }
}

fn same_meta(o: &ProtoConfig, n: &ProtoConfig) -> bool {
    (o.debug, o.mrtdump, &o.description, &o.hostname)
        == (n.debug, n.mrtdump, &n.description, &n.hostname)
}

/// 静态路由后面的语句要按内容比,编号不能直接比。
fn same_kind(old: &Config, o: &ProtoConfig, new: &Config, n: &ProtoConfig) -> bool {
    match (&o.kind, &n.kind) {
        (ProtoKind::Static(a), ProtoKind::Static(b)) => {
            (a.check_link, a.igp_table4, a.igp_table6) == (b.check_link, b.igp_table4, b.igp_table6)
                && a.routes.len() == b.routes.len()
                && a.routes
                    .iter()
                    .zip(&b.routes)
                    .all(|(x, y)| route_same(old, x, new, y))
        }
        (a, b) => a == b,
    }
}

/// 两条静态路由是否等价(`srt_equal`),语句按内容比。
pub fn route_same(old: &Config, a: &StaticRoute, new: &Config, b: &StaticRoute) -> bool {
    let cmds = match (a.cmds, b.cmds) {
        (None, None) => true,
        (Some(x), Some(y)) => filter_same(new, y, old, x),
        _ => false,
    };
    cmds && (a.net, &a.dest, a.mpls_label) == (b.net, &b.dest, b.mpls_label)
}

/// 两份配置里的过滤器是否等价。
pub fn filter_same(a: &Config, x: FilterId, b: &Config, y: FilterId) -> bool {
    a.program.filter_same(x, &b.program, y)
}

/// 协议自身的字段变化要不要重启(各 `*_reconfigure` 返回 0 的条件)。
fn kind_restart(old: &Config, o: &ProtoConfig, new: &Config, n: &ProtoConfig) -> bool {
    match (&o.kind, &n.kind) {
        // 接口扫描协议总能原地换
        (ProtoKind::Device(_), ProtoKind::Device(_)) => false,
        (ProtoKind::Direct(a), ProtoKind::Direct(b)) => a != b,
        // 路由增减在原地做
        (ProtoKind::Static(a), ProtoKind::Static(b)) => {
            (a.igp_table4, a.igp_table6) != (b.igp_table4, b.igp_table6)
        }
        (ProtoKind::Kernel(a), ProtoKind::Kernel(b)) => {
            (a.table_id, a.metric, a.scan_time, a.learn)
                != (b.table_id, b.metric, b.scan_time, b.learn)
        }
        (ProtoKind::Pipe(a), ProtoKind::Pipe(b)) => a.peer != b.peer,
        (ProtoKind::Bgp(a), ProtoKind::Bgp(b)) => {
            let host = |c: &Config, p: &ProtoConfig| p.hostname.clone().or(c.hostname.clone());
            host(old, o) != host(new, n) || bgp_restart(a, b)
        }
        (ProtoKind::Bfd(a), ProtoKind::Bfd(b)) => {
            (
                a.accept_ipv4,
                a.accept_ipv6,
                a.accept_direct,
                a.accept_multihop,
                a.strict_bind,
                a.zero_udp6_checksum_rx,
            ) != (
                b.accept_ipv4,
                b.accept_ipv6,
                b.accept_direct,
                b.accept_multihop,
                b.strict_bind,
                b.zero_udp6_checksum_rx,
            )
        }
        (ProtoKind::Ospf(a), ProtoKind::Ospf(b)) => {
            (
                a.v3,
                a.rfc1583,
                a.instance_id,
                a.abr,
                a.vpn_pe,
                a.af_ext,
                a.af_mc,
            ) != (
                b.v3,
                b.rfc1583,
                b.instance_id,
                b.abr,
                b.vpn_pe,
                b.af_ext,
                b.af_mc,
            ) || a.areas.len() == 1 && b.areas.len() == 1 && a.areas[0].kind != b.areas[0].kind
        }
        // 版本范围、`ignore max length` 和周期要不要重启,得看连接当时的样子,由协议自己定
        (ProtoKind::Rpki(a), ProtoKind::Rpki(b)) => {
            let key = |c: &RpkiConfig| {
                let c = c.clone();
                (c.hostname, c.ip, c.port, c.local_ip, c.password)
            };
            key(a) != key(b)
        }
        // 都能原地换:下一次写文件时用新的
        (ProtoKind::Mrt(_), ProtoKind::Mrt(_)) => false,
        // 路由目标变了只重新下发,不重启
        (ProtoKind::L3vpn(a), ProtoKind::L3vpn(b)) => a.rd != b.rd,
        _ => true,
    }
}

/// `bgp_reconfigure` 比较的是结构里 `password` 之前的全部字段,加上密码、范围、动态名字。
/// `bfd`、`check_link` 和各种 `require` 变了不用重启(但要重新检查对方的能力)。
fn bgp_restart(a: &BgpConfig, b: &BgpConfig) -> bool {
    let key = |c: &BgpConfig| BgpConfig {
        bfd: None,
        check_link: false,
        require_refresh: false,
        require_enhanced_refresh: false,
        require_as4: false,
        require_extended_messages: false,
        require_hostname: false,
        require_gr: false,
        require_llgr: false,
        ..c.clone()
    };
    key(a) != key(b)
}

pub fn channel_diff(
    old: &Config,
    o: &ChannelConfig,
    new: &Config,
    n: &ChannelConfig,
) -> ChannelDiff {
    let mut d = ChannelDiff::default();
    // 能不能合并下一跳(RA_MERGED)变了要重启,上限变了只重新下发
    if o.table != n.table || (o.merge_limit == 0) != (n.merge_limit == 0) {
        d.restart = true;
        return d;
    }
    d.reload_in = !filter_same(new, n.in_filter, old, o.in_filter) || o.preference != n.preference;
    // 换了标签域要重启;换标签段或策略只需要路由重新来一遍(`mpls_channel_reconfigure`)。
    // 段的内容变了由守护进程看:这里只看得出名字
    let domain =
        |c: &Config, m: &MplsChannelConfig| Some(c.mpls_domains.get(m.domain)?.name.clone());
    let range = |c: &Config, m: &MplsChannelConfig| {
        Some(
            c.mpls_domains
                .get(m.domain)?
                .ranges
                .get(m.range)?
                .name
                .clone(),
        )
    };
    match (&o.mpls, &n.mpls) {
        (Some(a), Some(b)) if domain(old, a) == domain(new, b) => {
            d.reload_in |= range(old, a) != range(new, b) || a.policy != b.policy;
        }
        (None, None) => {}
        _ => {
            d.restart = true;
            return d;
        }
    }
    d.reload_out =
        !filter_same(new, n.out_filter, old, o.out_filter) || o.merge_limit != n.merge_limit;
    d.other = (
        (o.rx_limit, o.in_limit, o.out_limit),
        (o.in_keep_filtered, o.rpki_reload, o.debug),
    ) != (
        (n.rx_limit, n.in_limit, n.out_limit),
        (n.in_keep_filtered, n.rpki_reload, n.debug),
    );
    // 名字没变、下标变了(前面多了一个域或一段):不用重载,但必须换上新的下标
    d.other |= o.mpls != n.mpls;
    match (&o.bgp, &n.bgp) {
        (Some(a), Some(b)) => bgp_channel_diff(a, b, &mut d),
        (None, None) => {}
        _ => d.restart = true,
    }
    d
}

/// `bgp_channel_reconfigure`。
fn bgp_channel_diff(a: &BgpChannelConfig, b: &BgpChannelConfig, d: &mut ChannelDiff) {
    let key = |c: &BgpChannelConfig| {
        (
            (c.secondary, c.gr_able, c.llgr_able, c.llgr_time),
            (c.ext_next_hop, c.add_path, c.import_table, c.export_table),
            (c.igp_table4, c.igp_table6, c.next_hop_addr),
        )
    };
    if key(a) != key(b) || b.mandatory && !a.mandatory {
        d.restart = true;
        return;
    }
    if (a.gw_mode, a.next_hop_prefer, a.aigp, a.cost)
        != (b.gw_mode, b.next_hop_prefer, b.aigp, b.cost)
    {
        d.reload_in = true;
    }
    if (
        a.next_hop_self,
        a.next_hop_keep,
        a.llnh_format,
        a.aigp,
        a.aigp_originate,
    ) != (
        b.next_hop_self,
        b.next_hop_keep,
        b.llnh_format,
        b.aigp,
        b.aigp_originate,
    ) {
        d.reload_out = true;
    }
    if a != b {
        d.other = true;
    }
}
