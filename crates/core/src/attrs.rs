//! 路由属性。多条路由共用同一份(`Arc`),由路由表侧去重。

use crate::ext::{AttrFlags, AttrRef, AttrValue, ExtAttr, ExtAttrs};
use crate::ids::{IfIndex, ProtoId, RouterId, TableId};
use crate::net::{Net, Scope};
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
    /// 不进 [`ExtAttrs`] 的两个:见 [`Mpls`]。
    #[inline]
    pub const fn is_mpls(self) -> bool {
        self.0 >> 8 == Self::LABELS
    }
    /// 标签两个编号所在的类别,没有协议用。单占一类,一次比较就认得出:每取一次属性都要问。
    const LABELS: u16 = 5;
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
    /// BIRD 里是 1。
    pub const MPLS_LABEL: Self = Self(Self::LABELS << 8 | 1);
    pub const MPLS_POLICY: Self = Self::new(ProtoClass::None, 2);
    pub const MPLS_CLASS: Self = Self::new(ProtoClass::None, 3);
    /// ASPA 记录里的提供者(`Clist`);单独一个 0 表示没有提供者。
    pub const ASPA_PROVIDERS: Self = Self::new(ProtoClass::None, 4);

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
    /// BIRD 里是 BGP 的 0xfe,和线路上能收到的类型号是同一个数。这里放在没有协议用的 5 号类别:对端发
    /// 什么都撞不到它,它也不会被当成 BGP 属性编码出去。
    pub const BGP_MPLS_LABEL_STACK: Self = Self(Self::LABELS << 8);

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

/// flowspec 规则能不能用,要和单播表对的几样(RFC 8955 第 6 节)。
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct FlowRule {
    /// 规则的目的前缀,写成单播的键。
    pub dst: Net,
    /// 路径里第一个正常段的第一个 AS;没有是 0。
    pub asn: u32,
    /// ORIGINATOR_ID,没有是 0。
    pub originator: u32,
    /// 从哪个邻居收到的。
    pub from: Option<IpAddr>,
    /// 本 AS、本联盟里的邻居。
    pub interior: bool,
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
    /// 不是下一跳,是 flowspec 规则要校验的来源:照 `table` 判通不通过,`via` 只是目的前缀的地址。
    pub flow: Option<Arc<FlowRule>>,
}

/// 路由自己的 MPLS 标签。单独放,不进 [`ExtAttrs`]:标签往往每个前缀一个,放进去的话每条路由都要
/// 把整块扩展属性复制一遍,对端用一块大属性加几千个标签就能把内存撑大几百倍。
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
pub struct Mpls {
    /// [`AttrCode::MPLS_LABEL`]:本机分配的标签。
    pub label: Option<u32>,
    /// [`AttrCode::BGP_MPLS_LABEL_STACK`]:收到的、或原样转发的标签栈;空的就是没有这个属性。
    /// 只管显示和转发给别人,往哪里送看下一跳上的标签。
    pub stack: SmallVec<[u32; 2]>,
    /// `label` 是通道刚给它分的,进出路由表要记数,见 [`Labels`](crate::mpls::Labels);写在配置里、还没分的不算。
    pub held: bool,
}

/// 路由来自哪个 BGP 会话。会话建立时新建一份,只读;跟着属性走,选路和反射就不用跨线程查会话。
#[derive(Clone, Debug)]
pub struct BgpPeer {
    pub proto: ProtoId,
    pub remote_ip: IpAddr,
    /// 单跳会话所在接口;多跳为 0。
    pub iface: IfIndex,
    /// 会话写的 `vrf`;`None` 是没写,`Some(None)` 是默认的。
    pub vrf: Option<Option<IfIndex>>,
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
    /// 都空时一定是 `None`,所以只通过 [`RouteAttrs::set_label`]、[`RouteAttrs::set_stack`] 改。
    mpls: Option<Arc<Mpls>>,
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
            mpls: None,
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
            mpls: self.mpls.clone(),
        }
    }
    /// 递归路由自带的标签;解析结果是按地址共用的,不含它。
    pub fn own_labels(&self) -> &[Label] {
        self.recursive.as_ref().map_or(&[], |r| &r.labels)
    }
    pub fn mpls(&self) -> Option<&Arc<Mpls>> {
        self.mpls.as_ref()
    }
    /// 本机分配的标签。
    pub fn label(&self) -> Option<u32> {
        self.mpls.as_ref()?.label
    }
    /// 标签栈;没有就是空的。
    pub fn stack(&self) -> &[u32] {
        self.mpls.as_ref().map_or(&[], |m| &m.stack)
    }
    pub fn set_label(&mut self, l: Option<u32>) {
        if self.label() != l {
            self.edit_mpls(|m| (m.label, m.held) = (l, false));
        }
    }
    /// 通道给分的标签。
    pub fn hold_label(&mut self, l: u32) {
        self.edit_mpls(|m| (m.label, m.held) = (Some(l), true));
    }
    /// 进出路由表要记数的标签。
    pub fn held_label(&self) -> Option<u32> {
        self.mpls.as_ref().filter(|m| m.held)?.label
    }
    pub fn set_stack(&mut self, l: &[u32]) {
        if self.stack() != l {
            self.edit_mpls(|m| m.stack = l.into());
        }
    }
    #[cold]
    fn edit_mpls(&mut self, f: impl FnOnce(&mut Mpls)) {
        let mut m = self.mpls.take().unwrap_or_default();
        f(Arc::make_mut(&mut m));
        // 归一:否则同样的属性比起来不相等、哈希也不同
        self.mpls = (*m != Mpls::default()).then_some(m);
    }
    #[inline]
    pub fn get(&self, code: AttrCode) -> Option<AttrRef<'_>> {
        if code.is_mpls() {
            return self.get_mpls(code);
        }
        self.ext.get(code)
    }
    #[cold]
    fn get_mpls(&self, code: AttrCode) -> Option<AttrRef<'_>> {
        if code == AttrCode::MPLS_LABEL {
            return self.label().map(AttrRef::U32);
        }
        let l = self.stack();
        (!l.is_empty()).then_some(AttrRef::Clist(l))
    }
    /// 32 位整数属性;没有或类型不符时返回 `None`。
    #[inline]
    pub fn get_u32(&self, code: AttrCode) -> Option<u32> {
        match code {
            AttrCode::MPLS_LABEL => self.label(),
            _ => self.ext.get_u32(code),
        }
    }
    /// 连同标志位。
    #[inline]
    pub fn entry(&self, code: AttrCode) -> Option<ExtAttr<'_>> {
        if code.is_mpls() {
            let flags = AttrFlags::NONE;
            return self.get(code).map(|value| ExtAttr { code, flags, value });
        }
        self.ext.entry(code)
    }
    /// 全部属性,按编号升序,包括放在外面的标签。显示、过滤器遍历都用它,不要直接遍历 `ext`。
    pub fn attrs(&self) -> impl Iterator<Item = ExtAttr<'_>> + '_ {
        let mut own = [AttrCode::MPLS_LABEL, AttrCode::BGP_MPLS_LABEL_STACK]
            .into_iter()
            .filter_map(|c| self.entry(c))
            .peekable();
        let mut ext = self.ext.iter().peekable();
        // 显示在 BIRD 那两个编号的位置
        let at = |c: AttrCode| match c {
            AttrCode::MPLS_LABEL => AttrCode::new(ProtoClass::None, 1),
            AttrCode::BGP_MPLS_LABEL_STACK => AttrCode::new(ProtoClass::Bgp, 0xfe),
            c => c,
        };
        std::iter::from_fn(move || match (own.peek(), ext.peek()) {
            (Some(a), Some(b)) if at(a.code) > b.code => ext.next(),
            (Some(_), _) => own.next(),
            (None, _) => ext.next(),
        })
    }
    /// 过滤器赋值,见 [`ExtAttrs::set`]。
    pub fn set(&mut self, code: AttrCode, flags: AttrFlags, v: &AttrValue) {
        if code.is_mpls() {
            return self.put(code, flags, v.as_ref());
        }
        self.ext.set(code, flags, v.as_ref())
    }
    /// 过滤器删除,见 [`ExtAttrs::unset`]。
    pub fn unset(&mut self, code: AttrCode) {
        match code {
            AttrCode::MPLS_LABEL => self.set_label(None),
            AttrCode::BGP_MPLS_LABEL_STACK => self.set_stack(&[]),
            _ => self.ext.unset(code),
        }
    }
    /// 协议自己放属性(解码、协议内部改写),见 [`ExtAttrs::put`]。标签没有标志位。
    pub fn put(&mut self, code: AttrCode, flags: AttrFlags, v: AttrRef<'_>) {
        match (code, v) {
            (AttrCode::MPLS_LABEL, AttrRef::U32(l)) => self.set_label(Some(l)),
            (AttrCode::BGP_MPLS_LABEL_STACK, AttrRef::Clist(l)) => self.set_stack(l),
            _ if code.is_mpls() => debug_assert!(false, "标签的类型不对:{v:?}"),
            _ => self.ext.put(code, flags, v),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> RouteAttrs {
        let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::None, 100);
        for c in [AttrCode(0), AttrCode::MPLS_POLICY, AttrCode::BGP_ORIGIN] {
            a.put(c, AttrFlags::NONE, AttrRef::U32(7));
        }
        a.put(AttrCode::custom(1), AttrFlags::NONE, AttrRef::U32(8));
        a
    }

    /// 标签改来改去不碰扩展属性块;清空之后与从没有过的相等。
    #[test]
    fn labels_live_outside_the_block() {
        let (old, mut a) = (base(), base());
        a.ext = old.ext.clone();
        a.put(AttrCode::MPLS_LABEL, AttrFlags::NONE, AttrRef::U32(100));
        a.put(
            AttrCode::BGP_MPLS_LABEL_STACK,
            AttrFlags::NONE,
            AttrRef::Clist(&[3]),
        );
        assert!(a.ext.ptr_eq(&old.ext) && a != old);
        assert_eq!((a.label(), a.stack()), (Some(100), &[3][..]));
        assert_eq!(a.get_u32(AttrCode::MPLS_LABEL), Some(100));
        let b = a.clone();
        assert!(Arc::ptr_eq(a.mpls().unwrap(), b.mpls().unwrap()));
        a.unset(AttrCode::MPLS_LABEL);
        assert_eq!((a.label(), b.label()), (None, Some(100)));
        a.set_stack(&[]);
        assert!(a.mpls().is_none() && a == old);
    }

    /// 合起来遍历按编号排,标签插在该在的位置。
    #[test]
    fn walk_is_in_code_order() {
        let mut a = base();
        let codes = |a: &RouteAttrs| a.attrs().map(|e| e.code).collect::<Vec<_>>();
        assert_eq!(codes(&a).len(), 4);
        a.set_label(Some(5));
        a.set_stack(&[1, 2]);
        let want = [
            AttrCode(0),
            AttrCode::MPLS_LABEL,
            AttrCode::MPLS_POLICY,
            AttrCode::BGP_ORIGIN,
            AttrCode::BGP_MPLS_LABEL_STACK,
            AttrCode::custom(1),
        ];
        assert_eq!(codes(&a), want);
        for e in a.attrs() {
            assert_eq!(a.entry(e.code), Some(e));
        }
        let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::None, 100);
        a.set_stack(&[9]);
        assert_eq!(codes(&a), [AttrCode::BGP_MPLS_LABEL_STACK]);
    }
}
