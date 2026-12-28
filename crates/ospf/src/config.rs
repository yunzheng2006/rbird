//! OSPF 配置。缺省值与检查对照 bird 的 `proto/ospf/config.Y`。
//!
//! 配置模块填好各字段后调用一次 [`OspfConfig::finish`],它补上推出来的值并报告错误。

use rbird_bfd::auth::{Alg, Password};
use rbird_bfd::ifs::{net_len, IfacePattern};
use rbird_bfd::util::Debug;
use rbird_core::{IfIndex, Net, RouterId};
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Version {
    V2,
    V3,
}

/// 通道的地址族。v2 只能是 IPv4;v3 缺省 IPv6,RFC 5838 允许 IPv4。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Af {
    Ip4,
    Ip6,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AreaKind {
    Normal,
    Stub,
    Nssa,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum IfaceKind {
    Broadcast = 0,
    Nbma = 1,
    Ptp = 2,
    Ptmp = 3,
}

impl IfaceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            IfaceKind::Broadcast => "broadcast",
            IfaceKind::Nbma => "nbma",
            IfaceKind::Ptp => "ptp",
            IfaceKind::Ptmp => "ptmp",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum AuthType {
    #[default]
    None = 0,
    /// 只有 v2。
    Simple = 1,
    Cryptographic = 2,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum TtlSecurity {
    #[default]
    Off,
    On,
    TxOnly,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NbmaNeighbor {
    pub ip: IpAddr,
    pub eligible: bool,
}

/// `interface … { … }`。时间单位秒。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IfaceConfig {
    pub pattern: IfacePattern,
    /// `type`;不写则按接口判断。
    pub kind: Option<IfaceKind>,
    pub stub: bool,
    pub cost: u32,
    pub hello: u16,
    pub retransmit: u32,
    pub poll: u32,
    /// 0 表示没写:取 `dead_count * hello`。
    pub wait: u32,
    pub dead_count: u32,
    /// 0 表示没写:取 `dead_count * hello`。
    pub dead: u32,
    pub transmit_delay: u16,
    pub neighbors: Vec<NbmaNeighbor>,
    pub priority: u8,
    pub tx_tos: u8,
    pub tx_priority: i32,
    /// 0 表示取接口 MTU。
    pub tx_length: u16,
    /// 0 表示取接口 MTU,并允许按需加大。
    pub rx_buffer: u16,
    pub instance_id: Option<u8>,
    pub auth: AuthType,
    pub passwords: Arc<[Password]>,
    pub strict_nonbroadcast: bool,
    pub check_link: bool,
    /// 实际权重减 1。
    pub ecmp_weight: u8,
    pub link_lsa_suppression: bool,
    pub real_broadcast: bool,
    pub ptp_netmask: Option<bool>,
    pub ptp_address: Option<bool>,
    pub ttl_security: TtlSecurity,
    pub bfd: bool,
}

impl Default for IfaceConfig {
    fn default() -> Self {
        IfaceConfig {
            pattern: IfacePattern::default(),
            kind: None,
            stub: false,
            cost: 10,
            hello: 10,
            retransmit: 5,
            poll: 20,
            wait: 0,
            dead_count: 4,
            dead: 0,
            transmit_delay: 1,
            neighbors: Vec::new(),
            priority: 1,
            tx_tos: 0xc0,
            tx_priority: 7,
            tx_length: 0,
            rx_buffer: 0,
            instance_id: None,
            auth: AuthType::None,
            passwords: Arc::new([]),
            strict_nonbroadcast: false,
            check_link: true,
            ecmp_weight: 0,
            link_lsa_suppression: false,
            real_broadcast: false,
            ptp_netmask: None,
            ptp_address: None,
            ttl_security: TtlSecurity::Off,
            bfd: false,
        }
    }
}

/// `networks` / `external` 里的一项。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AreaNet {
    pub prefix: Net,
    pub hidden: bool,
    pub tag: u32,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Stubnet {
    pub prefix: Net,
    /// 缺省 10。
    pub cost: u32,
    pub hidden: bool,
    pub summary: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AreaConfig {
    pub id: RouterId,
    pub kind: AreaKind,
    pub default_cost: u32,
    /// 写的是 `default cost2`。
    pub default_cost_type2: bool,
    pub summary: bool,
    pub default_nssa: bool,
    pub translator: bool,
    pub translator_stability: u32,
    pub ifaces: Vec<IfaceConfig>,
    pub networks: Vec<AreaNet>,
    pub external: Vec<AreaNet>,
    pub stubnets: Vec<Stubnet>,
}

impl AreaConfig {
    pub fn new(id: RouterId) -> Self {
        AreaConfig {
            id,
            kind: AreaKind::Normal,
            default_cost: 1000,
            default_cost_type2: false,
            summary: false,
            default_nssa: false,
            translator: false,
            translator_stability: 40,
            ifaces: Vec::new(),
            networks: Vec::new(),
            external: Vec::new(),
            stubnets: Vec::new(),
        }
    }
}

/// 可选的快速调度,**缺省不开**,bird 没有对应的东西。
///
/// bird 只在每 `tick` 秒的调度里更新 LSA、算路由,一次变化平均要多等半个 tick。打开后,拓扑变化
/// 在 `initial` 之后就处理;连续变化时两次处理的间隔从 `hold` 起逐次加倍到 `max`,安静 `max`
/// 之后复位。每 `tick` 秒的调度照旧。MinLSInterval(5 秒)等协议限制不变。单位毫秒。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FastSpf {
    pub initial: u32,
    pub hold: u32,
    pub max: u32,
}

impl Default for FastSpf {
    fn default() -> Self {
        FastSpf {
            initial: 20,
            hold: 200,
            max: 5000,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct OspfConfig {
    pub name: String,
    pub debug: Debug,
    /// `None` 不限 VRF;`Some(0)` 为默认 VRF。
    pub vrf: Option<IfIndex>,
    pub router_id: RouterId,
    pub version: Version,
    pub af: Af,
    /// RFC 5838 地址族扩展;v3 缺省开。
    pub af_ext: bool,
    /// 通道写了 `multicast`。
    pub af_mc: bool,
    pub tick: u32,
    pub rfc1583: bool,
    pub stub_router: bool,
    pub merge_external: bool,
    pub instance_id: Option<u8>,
    pub vpn_pe: bool,
    /// 帮助邻居平滑重启。对应 `graceful restart` 不为 `off`。
    pub gr_aware: bool,
    /// 本机自己也平滑重启:`graceful restart yes`。
    pub gr_able: bool,
    /// 请邻居最多等多少秒,也是自己恢复期的上限。
    pub gr_time: u32,
    /// 0 表示关;`ecmp yes` 为 16。缺省 16。
    pub ecmp: u8,
    pub areas: Vec<AreaConfig>,
    /// 出方向过滤器不是 `none`(或本机要做 NSSA 转换)。由 [`OspfConfig::finish`] 填。
    pub asbr: bool,
    pub fast_spf: Option<FastSpf>,
}

impl OspfConfig {
    /// 能不能引入路由;主区(只有一个区时是它,否则是 0 区)是 stub 时不能。
    pub fn accepts_export(&self) -> bool {
        let main = match &self.areas[..] {
            [a] => Some(a),
            l => l.iter().find(|a| a.id.0 == 0),
        };
        main.is_some_and(|a| a.kind != AreaKind::Stub)
    }

    pub fn new(name: impl Into<String>, version: Version) -> Self {
        OspfConfig {
            name: name.into(),
            debug: Debug::default(),
            vrf: None,
            router_id: RouterId(0),
            version,
            af: if version == Version::V2 {
                Af::Ip4
            } else {
                Af::Ip6
            },
            af_ext: version == Version::V3,
            af_mc: false,
            tick: 1,
            rfc1583: false,
            stub_router: false,
            merge_external: false,
            instance_id: None,
            vpn_pe: false,
            gr_aware: true,
            gr_able: false,
            gr_time: 120,
            ecmp: 16,
            areas: Vec::new(),
            asbr: false,
            fast_spf: None,
        }
    }

    /// 补上推出来的值并检查。`export_none`:出方向过滤器是 `none`。返回警告;错误的字样与 bird 相同。
    pub fn finish(&mut self, export_none: bool) -> Result<Vec<String>, String> {
        let mut warn = Vec::new();
        let v3 = self.version == Version::V3;
        let err = |s: &str| Err(s.to_string());
        if !v3 && self.af_ext {
            return err("RFC5838 option requires OSPFv3");
        }
        if self.tick == 0 {
            return err("Tick must be greater than zero");
        }
        for a in &mut self.areas {
            if a.id.0 == 0 && a.kind != AreaKind::Normal {
                return err("Backbone area cannot be stub/NSSA");
            }
            if a.summary && a.kind == AreaKind::Normal {
                return err("Only stub/NSSA areas can use summary propagation");
            }
            if a.default_nssa && (a.kind != AreaKind::Nssa || !a.summary) {
                return err("Only NSSA areas with summary propagation can use NSSA default route");
            }
            if a.default_cost_type2 && !a.default_nssa {
                return err("Only NSSA default route can use type 2 metric");
            }
            if a.default_cost == 0 || a.default_cost >= 0xff_ffff {
                return err("Default cost must be in range 1-16777214");
            }
            let nets = a.networks.iter().chain(&a.external).map(|n| &n.prefix);
            for p in nets.chain(a.stubnets.iter().map(|s| &s.prefix)) {
                if matches!(p, Net::Ip4(_)) != (self.af == Af::Ip4) {
                    return Err(format!("Prefix {p} does not match the channel type"));
                }
            }
            for i in &mut a.ifaces {
                Self::finish_iface(i, v3, &mut warn)?;
            }
        }
        if v3 {
            let base =
                (if self.af == Af::Ip4 { 64 } else { 0 }) + (if self.af_mc { 32 } else { 0 });
            for i in self.areas.iter_mut().flat_map(|a| &mut a.ifaces) {
                i.instance_id = i.instance_id.or(self.instance_id);
                match i.instance_id {
                    _ if !self.af_ext => {}
                    None => i.instance_id = Some(base),
                    Some(id) if id >= 128 => {
                        warn.push(format!("Instance ID {id} from unassigned/private range"))
                    }
                    Some(id) if id < base || id >= base + 32 => {
                        return Err(format!("Instance ID {id} invalid for given channel type"))
                    }
                    _ => {}
                }
            }
            if !self.af_ext && (self.af == Af::Ip4 || self.af_mc) {
                return err("Different channel type");
            }
        } else {
            for i in self.areas.iter_mut().flat_map(|a| &mut a.ifaces) {
                i.instance_id = i.instance_id.or(self.instance_id);
            }
        }
        if self.areas.is_empty() {
            return err("No configured areas in OSPF");
        }
        let n = self.areas.len();
        let nssa = self.areas.iter().any(|a| a.kind == AreaKind::Nssa);
        self.asbr = !export_none || (nssa && n > 1);
        if n > 1 && !self.areas.iter().any(|a| a.id.0 == 0) {
            self.areas.insert(0, AreaConfig::new(RouterId(0)));
        }
        if self.asbr && n == 1 && self.areas[0].kind == AreaKind::Stub {
            return err("ASBR must be in non-stub area");
        }
        Ok(warn)
    }

    fn finish_iface(i: &mut IfaceConfig, v3: bool, warn: &mut Vec<String>) -> Result<(), String> {
        let err = |s: &str| Err(s.to_string());
        if i.dead == 0 {
            i.dead = i.dead_count.saturating_mul(i.hello as u32);
        }
        if i.wait == 0 {
            i.wait = i.dead_count.saturating_mul(i.hello as u32);
        }
        if i.cost == 0 || i.cost > 0xffff {
            return err("Cost must be in range 1-65535");
        }
        if i.hello == 0 {
            return err("Hello interval must be in range 1-65535");
        }
        if i.retransmit <= 1 {
            return err("Retransmit int must be greater than one");
        }
        if i.poll == 0 {
            return err("Poll int must be greater than zero");
        }
        if i.dead <= 1 {
            return err("Dead interval must be greater than one");
        }
        if i.transmit_delay == 0 {
            return err("Transmit delay must be in range 1-65535");
        }
        if i.tx_length != 0 && i.tx_length < 256 {
            return err("TX length must be in range 256-65535");
        }
        if i.rx_buffer != 0 && i.rx_buffer < 256 {
            return err("Buffer size must be in range 256-65535");
        }
        if v3 && i.auth == AuthType::Simple {
            return err("Plaintext authentication not supported in OSPFv3");
        }
        if v3 && i.real_broadcast {
            return err("Real broadcast option requires OSPFv2");
        }
        if v3 && (i.ptp_netmask.is_some() || i.ptp_address.is_some()) {
            return err("PtP netmask option requires OSPFv2");
        }
        if !v3 && i.link_lsa_suppression {
            return err("Link LSA suppression option requires OSPFv3");
        }
        if !v3 && i.auth == AuthType::Cryptographic && i.hello < 5 {
            warn.push(
                "Hello or poll interval less that 5 makes cryptographic authentication prone to replay attacks".into(),
            );
        }
        if i.auth == AuthType::None && !i.passwords.is_empty() {
            warn.push("Password option without authentication option does not make sense".into());
        }
        let mut pw = i.passwords.to_vec();
        for p in &mut pw {
            match (p.alg, i.auth) {
                (Some(_), AuthType::None | AuthType::Simple) => {
                    return err("Password algorithm option requires cryptographic authentication")
                }
                (Some(a), _) if v3 && !a.is_hmac() => {
                    return err("Keyed hash algorithms are not allowed, use HMAC algorithms")
                }
                (None, AuthType::Cryptographic) => {
                    p.alg = Some(if v3 { Alg::HmacSha256 } else { Alg::Md5 })
                }
                _ => {}
            }
        }
        i.passwords = pw.into();
        Ok(())
    }

    /// 有不止一个区:本机是区域边界路由器。
    pub(crate) fn is_v2(&self) -> bool {
        self.version == Version::V2
    }

    pub(crate) fn max_plen(&self) -> u8 {
        if self.af == Af::Ip4 {
            32
        } else {
            128
        }
    }
}

impl Stubnet {
    /// 接口网段是否被这条 `stubnet` 顶替。
    pub(crate) fn covers(&self, p: &Net) -> bool {
        if !self.summary {
            return self.prefix == *p;
        }
        net_len(p) >= net_len(&self.prefix)
            && rbird_bfd::ifs::in_net(rbird_bfd::ifs::net_addr(p), &self.prefix)
    }
}

/// 上限。见 `docs/modules/ospf.md` 的"内存与上限"。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limits {
    /// 库里 LSA 总数的硬上限。
    pub lsas: usize,
    /// LSA 正文总字节数的硬上限。
    pub lsa_bytes: usize,
    /// 外部 LSA(AS-external、NSSA)最多占上面两项的百分之几。留出的部分只给拓扑 LSA。
    pub external_percent: u8,
    /// 启动时预留多少条 LSA 的位置。
    pub reserve_lsas: usize,
    /// 全部接口上的邻居总数。
    pub neighbors: usize,
    /// 一批里给同一个邻居的数据库应答最多攒多少字节:整库的 [`REPLY_DB`] 倍,夹在这两个数之间。
    pub reply_min: usize,
    pub reply_max: usize,
    /// 一批里给各邻居的数据库应答合计最多多少字节。只数应答:把泛洪、重传也算进来的话,
    /// 一个邻居灌的大 LSA 就能把别人的应答挡掉。
    pub reply_total: usize,
}

/// 整库按"LSA 头加正文"算,占的内存是报文缓冲,小报文也占 2 KiB,最浪费时(一包只装得下一条)
/// 约 2.8 倍;取 4 倍,对方一批里把整库要一遍也碰不到。
pub(crate) const REPLY_DB: usize = 4;

impl Limits {
    /// `v` 里外部 LSA 最多占多少。
    pub(crate) fn external_part(&self, v: usize) -> usize {
        (v as u64 * self.external_percent.min(100) as u64 / 100) as usize
    }
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            lsas: 100_000,
            lsa_bytes: 64 << 20,
            external_percent: 80,
            // 等于 lsas:运行中不再扩数组。没用到的部分只占地址空间
            reserve_lsas: 100_000,
            neighbors: 1024,
            // 实际部署的库约 100–130 条、10 KB 上下,4 倍远不到这个下限
            reply_min: 1 << 20,
            // MTU 1500 的一个请求最多要 121 条,每条最大 64 KB,合 7.9 MB。正常邻居要齐一批才要下一批,
            // 所以不管 LSA 多大都碰不到。库可以被邻居灌到 64 MiB,倍数管不住,靠这个封顶
            reply_max: 8 << 20,
            // 三个邻居各到上限,还剩 8 MiB 给别人。一千个邻居各来一个装满的请求、LSA 都是平常大小时约 15 MB,也碰不到
            reply_total: 32 << 20,
        }
    }
}
