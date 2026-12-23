//! 对外的消息类型。流程见 `docs/modules/ospf.md`。

use crate::spf::SpfJob;
use rbird_bfd::util::Level;
use rbird_core::{
    AttrCode, AttrValue, Dest, IfIndex, IfaceEvent, Net, NextHops, RouteAttrs, RouterId, RtsSource,
};
use std::net::IpAddr;

/// OSPF 接口编号。v2 每个地址一个接口,v3 每个(链路本地地址, 实例号)一个。不复用。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct IfaceId(pub u32);

/// 邻居编号,用来对应 BFD 请求。不复用。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct NeighId(pub u32);

#[derive(Debug)]
pub enum Input {
    Iface(IfaceEvent),
    /// 对 [`Output::Open`] 的答复。失败时接口改为 stub(与 bird 相同)。
    SocketReady {
        iface: IfaceId,
        result: Result<(), String>,
    },
    /// 对 [`Output::RunSpf`] 的答复:在别的线程里 `run()` 过的任务。
    SpfDone(Box<SpfJob>),
    /// 要引入的路由:已过出方向过滤器、不是本实例自己产生的。`None` 为撤销。
    Export {
        net: Net,
        route: Option<ExportRoute>,
    },
    /// 一次完整下发开始 / 全部分片都发完。中间没再出现的外部路由在结束时撤掉。
    FeedBegin,
    FeedEnd,
    /// BFD 通知里的 `down`。
    BfdDown(NeighId),
}

/// 引入的路由里 OSPF 用得到的部分。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ExportRoute {
    /// 有没有设置过 `ospf_metric1/2` 决定是 E1 还是 E2,所以必须区分"没设"。
    pub metric1: Option<u32>,
    pub metric2: Option<u32>,
    pub tag: u32,
    /// 单播路由第一个下一跳的网关与接口,可能用作转发地址。
    pub gw: Option<(IpAddr, IfIndex)>,
}

/// `EA_CODE(PROTOCOL_OSPF, n)`
pub const EA_METRIC1: AttrCode = AttrCode(0x0a00);
pub const EA_METRIC2: AttrCode = AttrCode(0x0a01);
pub const EA_TAG: AttrCode = AttrCode(0x0a02);
pub const EA_ROUTER_ID: AttrCode = AttrCode(0x0a03);

pub const LSINFINITY: u32 = 0xff_ffff;

impl ExportRoute {
    pub fn from_attrs(a: &RouteAttrs) -> Self {
        let int = |c| match a.get(c) {
            Some(AttrValue::U32(v)) => Some(*v),
            _ => None,
        };
        let gw = match &a.dest {
            Dest::Unicast(n) => n.first().and_then(|n| Some((n.gw?, n.iface))),
            _ => None,
        };
        ExportRoute {
            metric1: int(EA_METRIC1),
            metric2: int(EA_METRIC2),
            tag: int(EA_TAG).unwrap_or(0),
            gw,
        }
    }
}

/// 算出来的一条路由。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct OspfRoute {
    pub source: RtsSource,
    pub metric1: u32,
    /// 只有 E2 有意义。
    pub metric2: u32,
    pub tag: u32,
    /// 宣告者。
    pub router_id: RouterId,
    pub nexthops: NextHops,
}

impl OspfRoute {
    pub fn to_attrs(&self) -> RouteAttrs {
        let mut ext = vec![(EA_METRIC1, AttrValue::U32(self.metric1))];
        if self.source == RtsSource::OspfExt2 {
            ext.push((EA_METRIC2, AttrValue::U32(self.metric2)));
        }
        if matches!(self.source, RtsSource::OspfExt1 | RtsSource::OspfExt2) {
            ext.push((EA_TAG, AttrValue::U32(self.tag)));
        }
        ext.push((EA_ROUTER_ID, AttrValue::RouterId(self.router_id)));
        RouteAttrs {
            source: self.source,
            dest: Dest::Unicast(self.nexthops.clone()),
            from: None,
            igp_metric: 0,
            recursive_via: None,
            ext,
        }
    }
}

/// 原始套接字参数:IP 协议号 89。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SocketSpec {
    pub iface: IfaceId,
    pub ifindex: IfIndex,
    /// 源地址,发送时必须用它。
    pub local: IpAddr,
    /// 加入的组播组;为 `None` 时不加入任何组(NBMA、PTMP)。
    pub join: Option<IpAddr>,
    /// `real broadcast`:要能发广播。
    pub broadcast: bool,
    pub ttl: u8,
    /// 要取得每个报文的 TTL。
    pub want_ttl: bool,
    pub tos: u8,
    pub priority: i32,
    /// v3 且未启用认证:由内核在偏移 12 处填写并校验检验和(`IPV6_CHECKSUM`)。
    pub kernel_checksum: bool,
}

#[derive(Debug)]
pub enum Output {
    Open(SocketSpec),
    Close(IfaceId),
    /// v3 改变认证方式后重设 `IPV6_CHECKSUM`。
    KernelChecksum(IfaceId, bool),
    /// 加入 / 退出"指定路由器"组播组。
    JoinDr(IfaceId, IpAddr),
    LeaveDr(IfaceId, IpAddr),
    /// `data` 是 IP 载荷。发完后可用 [`crate::Ospf::recycle`] 还回缓冲。
    Send {
        iface: IfaceId,
        dst: IpAddr,
        data: Vec<u8>,
    },
    /// 请求一个单跳 BFD 会话。
    BfdAdd {
        neigh: NeighId,
        addr: IpAddr,
        local: IpAddr,
        ifindex: IfIndex,
    },
    BfdDel(NeighId),
    /// 路由计算。应交给另一个线程执行 `run()`,再用 [`Input::SpfDone`] 送回;同一时刻最多一个。
    RunSpf(Box<SpfJob>),
    Log(Level, String),
}

/// 收到的报文。
#[derive(Clone, Copy, Debug)]
pub struct Rx<'a> {
    pub iface: IfaceId,
    pub src: IpAddr,
    pub dst: IpAddr,
    /// 只有 `want_ttl` 时需要。
    pub ttl: Option<u8>,
    /// 去掉 IP 头之后的部分(IPv4 原始套接字会带 IP 头,由收包方按 IHL 剥掉)。
    pub data: &'a [u8],
}

/// 两条都来自 OSPF 的路由(优先级相同)哪条更好:`new` 更好时返回真。对照 `ospf_rte_better()`。
pub fn rte_better(new: &RouteAttrs, old: &RouteAttrs) -> bool {
    let int = |a: &RouteAttrs, c| match a.get(c) {
        Some(AttrValue::U32(v)) => *v,
        _ => LSINFINITY,
    };
    let m1 = int(new, EA_METRIC1);
    if m1 == LSINFINITY || new.source > old.source {
        return false;
    }
    if new.source < old.source {
        return true;
    }
    if new.source == RtsSource::OspfExt2 {
        let (n, o) = (int(new, EA_METRIC2), int(old, EA_METRIC2));
        if n != o {
            return n < o;
        }
    }
    m1 < int(old, EA_METRIC1)
}

/// 递归下一跳落在 OSPF 路由上时的 IGP 开销;E2 为未知(`u32::MAX`)。对照 `ospf_rte_igp_metric()`。
pub fn igp_metric(a: &RouteAttrs) -> u32 {
    match a.get(EA_METRIC1) {
        _ if a.source == RtsSource::OspfExt2 => u32::MAX,
        Some(AttrValue::U32(v)) => *v,
        _ => LSINFINITY,
    }
}

/// `show route` 里紧跟协议名之后的那段,如 ` E2 (150/20/10000) [1a] [192.0.2.1]`。
/// 对照 `ospf_get_route_info()`;前面有一个空格。
pub fn route_info(a: &RouteAttrs, preference: u16) -> String {
    let int = |c| match a.get(c) {
        Some(AttrValue::U32(v)) => Some(*v),
        _ => None,
    };
    let t = match a.source {
        RtsSource::Ospf => "I",
        RtsSource::OspfIa => "IA",
        RtsSource::OspfExt1 => "E1",
        RtsSource::OspfExt2 => "E2",
        _ => "<bug>",
    };
    let mut s = format!(
        " {t} ({preference}/{}",
        int(EA_METRIC1).unwrap_or(LSINFINITY)
    );
    if a.source == RtsSource::OspfExt2 {
        s += &format!("/{}", int(EA_METRIC2).unwrap_or(LSINFINITY));
    }
    s.push(')');
    if matches!(a.source, RtsSource::OspfExt1 | RtsSource::OspfExt2) {
        if let Some(t) = int(EA_TAG).filter(|t| *t > 0) {
            s += &format!(" [{t:x}]");
        }
    }
    if let Some(AttrValue::RouterId(r)) = a.get(EA_ROUTER_ID) {
        s += &format!(" [{r}]");
    }
    s
}
