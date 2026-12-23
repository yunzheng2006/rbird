//! 路由属性。多条路由共用同一份(`Arc`),由路由表侧去重。

use crate::ext::{AttrFlags, AttrRef, AttrValue, ExtAttr, ExtAttrs};
use crate::ids::{IfIndex, ProtoId, RouterId, TableId};
use crate::net::Scope;
use crate::nexthop::{Dest, Label};
use crate::proto::ProtoClass;
use smallvec::SmallVec;
use std::net::IpAddr;
use std::sync::Arc;

/// 没有协议给出度量时的 IGP 开销(BIRD 的 `IGP_METRIC_UNKNOWN`)。
pub const IGP_METRIC_UNKNOWN: u32 = 0x8000_0000;

/// 扩展属性编号,取值与 BIRD 的 `EA_CODE(proto, id)` 相同,便于对照。
/// 最高位为 1 的是配置里 `attribute` 语句自定义的属性。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct AttrCode(pub u16);

impl AttrCode {
    pub const CUSTOM_BIT: u16 = 0x8000;

    pub const fn new(class: ProtoClass, id: u8) -> Self {
        Self((class as u16) << 8 | id as u16)
    }
    pub const fn custom(id: u16) -> Self {
        Self(id | Self::CUSTOM_BIT)
    }
    pub const fn is_custom(self) -> bool {
        self.0 & Self::CUSTOM_BIT != 0
    }
    /// 协议类别号(`EA_PROTO`);自定义属性没有意义。
    pub const fn class_id(self) -> u8 {
        (self.0 >> 8) as u8
    }
    pub const fn id(self) -> u8 {
        self.0 as u8
    }

    pub const IGP_METRIC: Self = Self::new(ProtoClass::None, 0);
    pub const MPLS_LABEL: Self = Self::new(ProtoClass::None, 1);
    pub const MPLS_POLICY: Self = Self::new(ProtoClass::None, 2);
    pub const MPLS_CLASS: Self = Self::new(ProtoClass::None, 3);

    pub const BGP_ORIGIN: Self = Self::new(ProtoClass::Bgp, 0x01);
    pub const BGP_AS_PATH: Self = Self::new(ProtoClass::Bgp, 0x02);
    pub const BGP_NEXT_HOP: Self = Self::new(ProtoClass::Bgp, 0x03);
    pub const BGP_MED: Self = Self::new(ProtoClass::Bgp, 0x04);
    pub const BGP_LOCAL_PREF: Self = Self::new(ProtoClass::Bgp, 0x05);
    pub const BGP_ATOMIC_AGGR: Self = Self::new(ProtoClass::Bgp, 0x06);
    pub const BGP_AGGREGATOR: Self = Self::new(ProtoClass::Bgp, 0x07);
    pub const BGP_COMMUNITY: Self = Self::new(ProtoClass::Bgp, 0x08);
    pub const BGP_ORIGINATOR_ID: Self = Self::new(ProtoClass::Bgp, 0x09);
    pub const BGP_CLUSTER_LIST: Self = Self::new(ProtoClass::Bgp, 0x0a);
    pub const BGP_EXT_COMMUNITY: Self = Self::new(ProtoClass::Bgp, 0x10);
    pub const BGP_AIGP: Self = Self::new(ProtoClass::Bgp, 0x1a);
    pub const BGP_LARGE_COMMUNITY: Self = Self::new(ProtoClass::Bgp, 0x20);
    pub const BGP_OTC: Self = Self::new(ProtoClass::Bgp, 0x23);
    pub const BGP_MPLS_LABEL_STACK: Self = Self::new(ProtoClass::Bgp, 0xfe);

    pub const OSPF_METRIC1: Self = Self::new(ProtoClass::Ospf, 0);
    pub const OSPF_METRIC2: Self = Self::new(ProtoClass::Ospf, 1);
    pub const OSPF_TAG: Self = Self::new(ProtoClass::Ospf, 2);
    pub const OSPF_ROUTER_ID: Self = Self::new(ProtoClass::Ospf, 3);

    pub const KRT_SOURCE: Self = Self::new(ProtoClass::Kernel, 0);
    pub const KRT_METRIC: Self = Self::new(ProtoClass::Kernel, 1);
    pub const KRT_PREFSRC: Self = Self::new(ProtoClass::Kernel, 0x10);
    pub const KRT_REALM: Self = Self::new(ProtoClass::Kernel, 0x11);
    pub const KRT_SCOPE: Self = Self::new(ProtoClass::Kernel, 0x12);
    /// `krt_lock_*`、`krt_mtu` 等是它加上 `RTAX_*` 编号。
    pub const KRT_METRICS: Self = Self::new(ProtoClass::Kernel, 0x20);
}

/// 对应 BIRD 的 RTS_*。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum RtsSource {
    Static = 1,
    Inherit = 2,
    Device = 3,
    StaticDevice = 4,
    Redirect = 5,
    Ospf = 7,
    OspfIa = 8,
    OspfExt1 = 9,
    OspfExt2 = 10,
    Bgp = 11,
    Pipe = 12,
    Rpki = 14,
    L3vpn = 16,
}

impl RtsSource {
    /// `show route all` 里 `Type:` 后面的字样。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Inherit => "inherit",
            Self::Device => "device",
            Self::StaticDevice => "static-device",
            Self::Redirect => "redirect",
            Self::Ospf => "OSPF",
            Self::OspfIa => "OSPF-IA",
            Self::OspfExt1 => "OSPF-E1",
            Self::OspfExt2 => "OSPF-E2",
            Self::Bgp => "BGP",
            Self::Pipe => "pipe",
            Self::Rpki => "RPKI",
            Self::L3vpn => "L3VPN",
        }
    }
}

/// 递归下一跳:要按另一张表解析的地址。协议只填这个;解析结果由路由表写进
/// `RouteAttrs::dest` 和 `igp_metric`。
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Recursive {
    /// 按哪张表解析(通道的 `igp table`)。
    pub table: TableId,
    pub via: IpAddr,
    /// 解析到直连网段时实际用的网关(BGP 的本地链路地址);`None` 就用 `via`。
    pub ll: Option<IpAddr>,
    /// 路由自带的标签,接在解析出的标签后面(BIRD 的 `labels_orig`)。
    pub labels: SmallVec<[Label; 2]>,
}

/// 路由来自哪个 BGP 会话。会话建立时新建一份,只读;跟着属性走,选路和反射就不用跨线程查会话。
#[derive(Clone, Debug)]
pub struct BgpPeer {
    pub proto: ProtoId,
    pub remote_ip: IpAddr,
    /// 单跳会话所在接口;多跳为 0。
    pub iface: IfIndex,
    pub local_as: u32,
    pub remote_as: u32,
    pub confederation: u32,
    pub remote_id: RouterId,
    pub rr_cluster_id: u32,
    pub is_internal: bool,
    pub is_interior: bool,
    pub rr_client: bool,
    pub rs_client: bool,
    // 以下是选路要用的会话选项
    pub default_local_pref: u32,
    pub default_med: u32,
    pub compare_path_lengths: bool,
    pub med_metric: bool,
    pub igp_metric: bool,
    pub prefer_older: bool,
    pub deterministic_med: bool,
}

/// 按指针比较和求哈希的 `Arc<BgpPeer>`:同一次会话才算相同。
#[derive(Clone, Debug)]
pub struct PeerRef(pub Arc<BgpPeer>);

impl PartialEq for PeerRef {
    fn eq(&self, o: &Self) -> bool {
        Arc::ptr_eq(&self.0, &o.0)
    }
}
impl Eq for PeerRef {}
impl std::hash::Hash for PeerRef {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        (Arc::as_ptr(&self.0) as usize).hash(h)
    }
}
impl std::ops::Deref for PeerRef {
    type Target = BgpPeer;
    fn deref(&self) -> &BgpPeer {
        &self.0
    }
}

/// 对应 BIRD 的 `struct rta`。用 [`RouteAttrs::new`] 建,别的 crate 不要写全字段的字面量,
/// 以后加字段才不会改到所有人。
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct RouteAttrs {
    pub dest: Dest,
    /// 学到这条路由的邻居。
    pub from: Option<IpAddr>,
    /// 到下一跳的 IGP 开销(`rta.igp_metric`)。非递归路由由协议填,没有就是 0;
    /// 递归路由由路由表填,解析不到时是 0(与 BIRD 相同)。
    /// 注意和扩展属性 `AttrCode::IGP_METRIC` 是两回事。
    pub igp_metric: u32,
    /// 协议提交时填通道的默认优先级,过滤器可以改。
    pub preference: u16,
    pub source: RtsSource,
    pub scope: Scope,
    /// 过滤器改了 `gw`、`dest`、`ifname` 时要清成 `None`;经 pipe 进别的表的副本也是 `None`,
    /// 靠源表重新通知来更新(`proto/pipe/pipe.c`:`a->hostentry = NULL`)。
    pub recursive: Option<Arc<Recursive>>,
    /// 从哪个 BGP 会话来的。有对端的,`source` 应当是 [`RtsSource::Bgp`];判断来源时看 `source`,不从这里推。
    pub bgp: Option<PeerRef>,
    pub ext: ExtAttrs,
}

impl RouteAttrs {
    pub fn new(source: RtsSource, dest: Dest, preference: u16) -> Self {
        Self {
            dest,
            from: None,
            igp_metric: 0,
            preference,
            source,
            scope: Scope::Universe,
            recursive: None,
            bgp: None,
            ext: ExtAttrs::default(),
        }
    }
    /// 复制一份,换上下一跳的解析结果,路由自带的标签接在后面(`rta_apply_hostentry()`)。
    /// 比先整份复制再改省掉一次下一跳表的复制。
    pub fn resolved(&self, dest: &Dest, igp_metric: u32) -> Self {
        Self {
            dest: dest.labelled(self.own_labels()),
            igp_metric,
            from: self.from,
            preference: self.preference,
            source: self.source,
            scope: self.scope,
            recursive: self.recursive.clone(),
            bgp: self.bgp.clone(),
            ext: self.ext.clone(),
        }
    }
    /// 递归路由自带的标签;解析结果是按地址共用的,不含它。
    pub fn own_labels(&self) -> &[Label] {
        self.recursive.as_ref().map_or(&[], |r| &r.labels)
    }
    /// 除扩展属性以外的部分的哈希,与 [`same_but_ext`](Self::same_but_ext) 对应。
    pub fn hash_but_ext(&self, h: &mut impl std::hash::Hasher) {
        use std::hash::Hash;
        (&self.dest, self.from, self.igp_metric, self.preference).hash(h);
        (self.source, self.scope, &self.recursive, &self.bgp).hash(h);
    }
    /// 除扩展属性以外都相同。
    pub fn same_but_ext(&self, o: &Self) -> bool {
        // 拆开写:以后加了字段,这里编译不过,不会漏比
        let Self {
            dest,
            from,
            igp_metric,
            preference,
            source,
            scope,
            recursive,
            bgp,
            ext: _,
        } = self;
        *dest == o.dest
            && *from == o.from
            && *igp_metric == o.igp_metric
            && *preference == o.preference
            && *source == o.source
            && *scope == o.scope
            && *recursive == o.recursive
            && *bgp == o.bgp
    }
    pub fn get(&self, code: AttrCode) -> Option<AttrRef<'_>> {
        self.ext.get(code)
    }
    /// 32 位整数属性;没有或类型不符时返回 `None`。
    pub fn get_u32(&self, code: AttrCode) -> Option<u32> {
        self.ext.get_u32(code)
    }
    /// 连同标志位。
    pub fn entry(&self, code: AttrCode) -> Option<ExtAttr<'_>> {
        self.ext.entry(code)
    }
    /// 过滤器赋值,见 [`ExtAttrs::set`]。
    pub fn set(&mut self, code: AttrCode, flags: AttrFlags, v: &AttrValue) {
        self.ext.set(code, flags, v.as_ref())
    }
    /// 过滤器删除,见 [`ExtAttrs::unset`]。
    pub fn unset(&mut self, code: AttrCode) {
        self.ext.unset(code)
    }
    /// 协议自己放属性(解码、协议内部改写),见 [`ExtAttrs::put`]。
    pub fn put(&mut self, code: AttrCode, flags: AttrFlags, v: AttrRef<'_>) {
        self.ext.put(code, flags, v)
    }
}
