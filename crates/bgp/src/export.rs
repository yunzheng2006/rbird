//! 出方向:能不能发(`bgp_preexport`)、发之前怎么改属性(`bgp_update_attrs`)。

use crate::af::Af;
use crate::aspath;
use crate::attrs::*;
use crate::community as com;
use crate::config::*;
use crate::labeled::{Labels, SentLabels, Shape, IMPLICIT_NULL};
use rbird_bgp_types::attr::{self, *};
use rbird_core::*;
use smallvec::SmallVec;
use std::borrow::Cow;
use std::cell::RefCell;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::Arc;

/// 出方向要用到的会话状态。会话建立时算好,之后只读。
#[derive(Clone, Debug)]
pub struct ExportCtx {
    pub proto: ProtoId,
    pub is_interior: bool,
    pub public_as: u32,
    pub rr_cluster_id: u32,
    pub remote_ip: IpAddr,
    /// 单跳会话所在接口。
    pub iface: Option<IfIndex>,
    /// 会话写了 `vrf` 才有。
    pub vrf: Option<VrfIfaces>,
    pub as4: bool,
    pub peer_llgr_aware: bool,
}

/// 会话所属的 VRF,和现在在里面的接口。接口变了由会话换一份新的。
#[derive(Clone, PartialEq, Debug)]
pub struct VrfIfaces {
    pub vrf: Option<IfIndex>,
    pub inside: Arc<[IfIndex]>,
}
impl VrfIfaces {
    pub fn new(vrf: Option<IfIndex>, ifaces: &[Arc<Iface>]) -> Self {
        let inside = ifaces.iter().filter(|i| i.in_vrf(vrf));
        Self {
            vrf,
            inside: inside.map(|i| i.index).collect(),
        }
    }
}

/// 出方向要用到的通道状态。
#[derive(Clone, Debug)]
pub struct ExportChan {
    pub af: Af,
    pub ext_next_hop: bool,
    /// 自己当下一跳时用的地址。
    pub next_hop: Nh,
}

const ORIGIN_INCOMPLETE: u32 = 2;

/// 只看来历就能断定不发的([`preexport`] 必定返回假):本会话自己送来的、iBGP 不转给 iBGP 的。
/// 路由表据此提前挡掉,所以只能放恒定成立的:有关的选项改了都会重启会话、重新下发。
pub fn never(x: &ExportCtx, cf: &BgpConfig, from: ProtoId, src: Option<&BgpPeer>) -> bool {
    from == x.proto || src.is_some_and(|s| both_internal(cf, s) && !cf.rr_client && !s.rr_client)
}
fn both_internal(cf: &BgpConfig, src: &BgpPeer) -> bool {
    cf.is_internal() && src.is_internal && cf.local_as == src.local_as
}

/// 过滤器之前的检查:返回假就不发(BIRD 的 preexport)。
pub fn preexport(
    x: &ExportCtx,
    cf: &BgpConfig,
    af: Af,
    from: ProtoId,
    a: &ExtAttrs,
    src: Option<&BgpPeer>,
) -> bool {
    if never(x, cf, from, src) {
        return false;
    }
    let Some(src) = src else { return true };
    let internal = cf.is_internal();
    if both_internal(cf, src)
        && x.rr_cluster_id != 0
        && a.clist(CLUSTER_LIST)
            .is_some_and(|l| l.contains(&x.rr_cluster_id))
    {
        return false;
    }
    if let (true, Some(l)) = (cf.interpret_communities, a.clist(COMMUNITY)) {
        let stop = |c: u32| match c {
            com::NO_ADVERTISE => true,
            com::NO_EXPORT_SUBCONFED => !internal,
            com::NO_EXPORT => !cf.is_interior(),
            com::LLGR_STALE => !x.peer_llgr_aware,
            _ => false,
        };
        // 要认的都是 65535:x,绝大多数路由没有,扫一遍就能排除
        if l.iter().any(|c| c >> 16 == 0xffff && stop(*c)) {
            return false;
        }
    }
    let upstream = matches!(
        cf.local_role,
        Some(Role::Customer | Role::Peer | Role::RsClient)
    );
    !(upstream && af.role_applicable() && a.find(OTC).is_some())
}

fn mode_matches(m: NhMode, src: Option<&BgpPeer>) -> bool {
    match m {
        NhMode::No => false,
        NhMode::All => true,
        NhMode::Ibgp => src.is_some_and(|s| s.is_internal),
        NhMode::Ebgp => src.is_some_and(|s| !s.is_internal),
    }
}

/// 路由自己的 IGP 开销(`rt_get_igp_metric`)。
fn own_igp_metric(r: &RouteAttrs) -> Option<u32> {
    r.get_u32(AttrCode::IGP_METRIC)
        .or_else(|| (r.source == RtsSource::Device).then_some(0))
        .or_else(|| r.get_u32(AttrCode::OSPF_METRIC1))
        .filter(|m| *m < IGP_METRIC_UNKNOWN)
}

fn set_aigp(old: &[u8], metric: u64) -> Vec<u8> {
    let mut o = vec![1, 0, 11];
    o.extend_from_slice(&metric.to_be_bytes());
    let mut d = old;
    let mut dropped = false;
    // 度量是类型 1,排最前;其余 TLV 照抄
    while let &[t, h, l, ..] = d {
        let n = u16::from_be_bytes([h, l]) as usize;
        if n < 3 || n > d.len() {
            break;
        }
        if t != 1 || dropped {
            o.extend_from_slice(&d[..n]);
        }
        dropped |= t == 1;
        d = &d[n..];
    }
    o
}

/// 对原属性的改动。先收集、最后一次写成:逐个改的话,每改一个都要重建整块属性表。
#[derive(Default)]
struct Edits<'a> {
    list: SmallVec<[(u8, AttrFlags, Edit<'a>); 8]>,
}
enum Edit<'a> {
    Drop,
    U32(u32),
    RouterId(RouterId),
    NextHop(Nh),
    Path(Cow<'a, [u8]>),
    Clist(Vec<u32>),
    Opaque(Vec<u8>),
}
impl<'a> Edits<'a> {
    fn set(&mut self, id: u8, e: Edit<'a>) {
        self.set_flags(id, flags(id, 0), e);
    }
    fn set_flags(&mut self, id: u8, f: AttrFlags, e: Edit<'a>) {
        self.list.retain(|x| x.0 != id);
        self.list.push((id, f, e));
    }
}

/// 解开一次的原属性。这里要按编号问十来次,每次从头在块里找太贵。
struct Old<'a>(SmallVec<[ExtAttr<'a>; 12]>);
impl<'a> Old<'a> {
    fn find(&self, id: u8) -> Option<&ExtAttr<'a>> {
        let c = code(id);
        self.0.iter().find(|e| e.code == c)
    }
    fn has(&self, id: u8) -> bool {
        self.find(id).is_some()
    }
    fn path(&self) -> Option<&'a [u8]> {
        match self.find(AS_PATH)?.value {
            AttrRef::AsPath(p) => Some(p),
            _ => None,
        }
    }
}

/// 改好的属性。标签单放:它写在每条前缀里,标签不同的前缀仍共用一份属性。
#[derive(Clone, PartialEq, Debug, Default)]
pub struct Out {
    pub ext: ExtAttrs,
    pub labels: SentLabels,
}

/// 算出要发的属性。`Err` 是写日志的原因,此时这条路由改为撤销。
/// `out` 只是可以反复用的缓冲。
#[allow(clippy::too_many_arguments)]
pub fn update_attrs(
    x: &ExportCtx,
    cf: &BgpConfig,
    cc: &BgpChannelConfig,
    ch: &ExportChan,
    r: &RouteAttrs,
    src: Option<&BgpPeer>,
    out: &mut ExtBuilder,
) -> Result<Out, String> {
    // 标签不在这里面,见 `RouteAttrs::stack`
    let a0 = &Old(r.ext.iter().collect());
    let internal = cf.is_internal();
    let interior = cf.is_interior();

    let mut path = Cow::Borrowed(a0.path().unwrap_or(&[]));
    let external = !internal && !cf.rs_client;
    if external {
        if (cf.confederation == 0 || !interior) && aspath::contains_confed(&path) {
            path = aspath::strip_confed(&path).into();
        }
        let kind = if interior {
            aspath::CONFED_SEQUENCE
        } else {
            aspath::SEQUENCE
        };
        path = aspath::prepend_kind(&path, kind, x.public_as).into();
    }
    let path: &[u8] = &path;
    let mut ed = Edits::default();

    if !a0.has(ORIGIN) {
        let v = if src.is_some() { ORIGIN_INCOMPLETE } else { 0 };
        ed.set(ORIGIN, Edit::U32(v));
    }

    if !external {
        // 联盟段在这里不剥:BIRD 算了但没写回,见 docs/modules/bgp.md
        if a0.path().is_none() {
            ed.set(AS_PATH, Edit::Path(Cow::Borrowed(&[])));
        }
    } else {
        ed.set(AS_PATH, Edit::Path(path.into()));
        // 别人给的 MED 不往外传,出方向过滤器刚设的除外
        let fresh = |e: &ExtAttr<'_>| e.flags.contains(AttrFlags::FRESH);
        if !interior && !cf.allow_med && !a0.find(MED).is_some_and(fresh) {
            ed.set(MED, Edit::Drop);
        }
    }

    // flowspec 没有下一跳(`bgp_update_next_hop_none()`)
    let nh = match ch.af.is_flow() {
        true => {
            ed.set(NEXT_HOP, Edit::Drop);
            NextHopChoice::Keep
        }
        false => next_hop(x, cc, ch, r, a0, src)?,
    };
    let local_nh = matches!(nh, NextHopChoice::Local(_));
    let mpls = Shape::of(ch.af).is_some_and(|s| s.mpls);
    let labels = match mpls || r.mpls().is_some() {
        true => sent_labels(&nh, mpls, r)?,
        false => None,
    };
    if let NextHopChoice::Local(n) | NextHopChoice::Gateway(n) = nh {
        ed.set(NEXT_HOP, Edit::NextHop(n));
    }

    if interior && !a0.has(LOCAL_PREF) {
        ed.set(LOCAL_PREF, Edit::U32(cf.default_local_pref));
    }

    if local_nh {
        let old = a0.find(AIGP).and_then(|e| match e.value {
            AttrRef::Opaque(b) => Some(b),
            _ => None,
        });
        let base = old.and_then(aigp_metric);
        let step = match r.igp_metric {
            _ if r.dest == Dest::Unreachable => u64::MAX,
            m if m >= IGP_METRIC_UNKNOWN => u64::MAX,
            m => m.max(1) as u64,
        };
        let m = match base {
            Some(b) => Some(b.saturating_add(step)),
            None if cc.aigp_originate && r.source != RtsSource::Bgp => {
                own_igp_metric(r).map(u64::from)
            }
            None => None,
        };
        if let Some(m) = m {
            let old = old.filter(|_| base.is_some()).unwrap_or(&[]);
            ed.set(AIGP, Edit::Opaque(set_aigp(old, m)));
        }
    }

    if let Some(s) = src.filter(|s| s.is_internal && internal && s.local_as == cf.local_as) {
        if !a0.has(ORIGINATOR_ID) {
            ed.set(ORIGINATOR_ID, Edit::RouterId(s.remote_id));
        }
        let mut l = match a0.find(CLUSTER_LIST).map(|e| e.value) {
            Some(AttrRef::Clist(l)) => l.to_vec(),
            _ => vec![],
        };
        let mut front = |id: u32| {
            if id != 0 && !l.contains(&id) {
                l.insert(0, id);
            }
        };
        front(s.rr_cluster_id);
        if s.rr_cluster_id != x.rr_cluster_id {
            front(x.rr_cluster_id);
        }
        ed.set(CLUSTER_LIST, Edit::Clist(l));
    }

    if !x.as4 {
        if aspath::contains_as4(path) {
            ed.set(AS_PATH, Edit::Path(aspath::to_old(path).into()));
            ed.set(AS4_PATH, Edit::Path(aspath::strip_confed(path).into()));
        }
        let agg = a0.find(AGGREGATOR).and_then(|e| match e.value {
            AttrRef::Opaque(g) if g.len() == 8 && g[..2] != [0, 0] => Some((e.flags, g)),
            _ => None,
        });
        if let Some((f, g)) = agg {
            let mut old = g.to_vec();
            old[..4].copy_from_slice(&aspath::AS_TRANS.to_be_bytes());
            // 改写原有属性:沿用它的 ORIGINATED
            let orig = AttrFlags(f.0 & AttrFlags::ORIGINATED.0);
            let f = flags(AGGREGATOR, 0).with(orig);
            ed.set_flags(AGGREGATOR, f, Edit::Opaque(old));
            ed.set(AS4_AGGREGATOR, Edit::Opaque(g.to_vec()));
        }
    }

    let downstream = matches!(
        cf.local_role,
        Some(Role::Provider | Role::Peer | Role::RsServer)
    );
    if ch.af.role_applicable() && downstream && !a0.has(OTC) {
        ed.set(OTC, Edit::U32(x.public_as));
    }

    // 上次中途出错可能留了东西
    let _ = out.finish();
    let mut w = Normalize {
        cf,
        aigp: cc.aigp == Some(true),
        from_bgp: src.is_some(),
        out,
    };
    // 按编号归并:原属性本来就有序,排好改动再合,最后不用重排
    ed.list.sort_unstable_by_key(|x| x.0);
    let mut edits = ed.list.iter().peekable();
    let mut old = a0.0.iter().copied().peekable();
    loop {
        let e = match (old.peek(), edits.peek()) {
            (Some(o), Some(n)) if o.code < code(n.0) => old.next(),
            (Some(_), None) => old.next(),
            (o, Some(n)) => {
                if o.is_some_and(|o| o.code == code(n.0)) {
                    old.next();
                }
                None
            }
            (None, None) => break,
        };
        if let Some(e) = e {
            w.put(e)?;
            continue;
        }
        let Some((id, flags, e)) = edits.next() else {
            break;
        };
        let value = match e {
            Edit::Drop => continue,
            Edit::U32(v) => AttrRef::U32(*v),
            Edit::RouterId(v) => AttrRef::RouterId(*v),
            Edit::NextHop(n) => (*n).into(),
            Edit::Path(p) => AttrRef::AsPath(p),
            Edit::Clist(l) => AttrRef::Clist(l),
            Edit::Opaque(b) => AttrRef::Opaque(b),
        };
        w.put(ExtAttr {
            code: code(*id),
            flags: *flags,
            value,
        })?;
    }
    let ext = w.out.finish();
    if let Some(l) = &labels {
        if !mpls {
            return Err("Unexpected MPLS stack".into());
        }
        if let Some(l) = l.iter().find(|l| **l > 0xf_ffff) {
            return Err(format!("Malformed MPLS stack - invalid label ({l})"));
        }
    }
    Ok(Out { ext, labels })
}

/// 发出去带什么标签;`mpls`:这个地址族带不带。
#[cold]
fn sent_labels(nh: &NextHopChoice, mpls: bool, r: &RouteAttrs) -> Result<SentLabels, String> {
    let mut l = Labels::new();
    // 标签跟着下一跳走:指向网关就用那条路上的,指向自己就用本机分配的
    match (nh, &r.dest) {
        (NextHopChoice::Local(_) | NextHopChoice::Gateway(_), _) if !mpls => {}
        (NextHopChoice::Local(_), _) => l.extend(r.label()),
        (NextHopChoice::Gateway(_), Dest::Unicast(n)) => {
            l.extend(n[0].labels.iter().map(|l| l.0));
        }
        (NextHopChoice::Gateway(_), _) => {}
        _ => {
            l.extend_from_slice(r.stack());
            if mpls && l.is_empty() {
                return Err("Missing MPLS stack".into());
            }
        }
    }
    if mpls && l.is_empty() {
        l.push(IMPLICIT_NULL.0);
    }
    Ok((!l.is_empty()).then(|| Arc::new(l)))
}

/// 参数组:[`update_attrs`] 用到的会话参数全都相同的一组会话。编号不重复使用。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Group(u32);

/// 影响 [`update_attrs`] 结果的全部参数,只差对端地址(它只用来检查下一跳,由 [`shared`] 另做)。
/// 漏了哪个,调试版里命中时的比对会报错。
#[derive(Clone, PartialEq, Debug)]
struct Params {
    x: (bool, u32, u32, Option<IfIndex>, bool),
    cf: (u32, bool, bool, u32, bool),
    more: (bool, bool, u32, Option<Role>),
    cc: (NhMode, Option<NhMode>, Option<bool>, bool),
    ch: (Af, bool, Nh),
    vrf: Option<VrfIfaces>,
}

/// 一个线程记多少份改好的属性。一轮最多取几百条,同组的会话轮流取,都要还在。
const SHARED: usize = 1024;
/// 太大的不记:份数封了顶,每份的大小由对端说了算(扩展报文里能到 64 KB)。正常的只有一两百字节。
const SHARED_BYTES: usize = 2048;

struct Done {
    group: Group,
    input: Arc<RouteAttrs>,
    out: Out,
    next_hop: Option<Nh>,
}

#[derive(Default)]
struct Shared {
    groups: Vec<(Params, Group)>,
    done: Vec<Option<Done>>,
}

thread_local! {
    static SHARED_ATTRS: RefCell<Shared> = RefCell::default();
}

/// 找出(或新建)参数组。会话参数一变就要重新找。
pub fn group(x: &ExportCtx, cf: &BgpConfig, cc: &BgpChannelConfig, ch: &ExportChan) -> Group {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    // 逐个列出,以后加字段时编译器会要求在这里表态
    let ExportCtx {
        proto: _,
        is_interior,
        public_as,
        rr_cluster_id,
        remote_ip: _,
        iface,
        ref vrf,
        as4,
        peer_llgr_aware: _,
    } = *x;
    let ExportChan {
        af,
        ext_next_hop,
        next_hop,
    } = *ch;
    let p = Params {
        x: (is_interior, public_as, rr_cluster_id, iface, as4),
        vrf: vrf.clone(),
        cf: (
            cf.local_as,
            // 只看是不是内部,不看对端 AS 本身:放进来的话每个 eBGP 对端各成一组,就共用不了
            cf.is_internal(),
            cf.confederation_member,
            cf.confederation,
            cf.rs_client,
        ),
        more: (
            cf.allow_med,
            cf.allow_local_pref,
            cf.default_local_pref,
            cf.local_role,
        ),
        cc: (
            cc.next_hop_self,
            cc.next_hop_keep,
            cc.aigp,
            cc.aigp_originate,
        ),
        ch: (af, ext_next_hop, next_hop),
    };
    SHARED_ATTRS.with_borrow_mut(|s| {
        if let Some((_, g)) = s.groups.iter().find(|g| g.0 == p) {
            return *g;
        }
        if s.groups.len() >= 256 {
            // 反复改配置攒下来的;还在用的会话手里有编号,不受影响
            s.groups.clear();
        }
        let g = Group(NEXT.fetch_add(1, Relaxed));
        s.groups.push((p, g));
        g
    })
}

/// 和 [`update_attrs`] 一样,只是同组的会话对同一份属性只算一次。
pub fn shared(
    g: Group,
    x: &ExportCtx,
    cf: &BgpConfig,
    cc: &BgpChannelConfig,
    ch: &ExportChan,
    r: &Arc<RouteAttrs>,
    build: &mut ExtBuilder,
) -> Result<Out, String> {
    let h = (Arc::as_ptr(r) as usize as u64 >> 4 ^ (g.0 as u64) << 44)
        .wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let at = (h >> 32) as usize % SHARED;
    let hit = SHARED_ATTRS.with_borrow(|s| {
        let d = s.done.get(at)?.as_ref()?;
        // 手里留着那份输入,地址就不会被别的属性占用
        let same = d.group == g && Arc::ptr_eq(&d.input, r);
        (same && d.next_hop.is_none_or(|n| !is_peer(x, n))).then(|| d.out.clone())
    });
    if let Some(a) = hit {
        debug_assert_eq!(
            Ok(&a),
            update_attrs(x, cf, cc, ch, r, r.bgp.as_deref(), build).as_ref()
        );
        return Ok(a);
    }
    let out = update_attrs(x, cf, cc, ch, r, r.bgp.as_deref(), build)?;
    if out.ext.heap_bytes().max(r.ext.heap_bytes()) > SHARED_BYTES {
        return Ok(out);
    }
    let d = Done {
        group: g,
        input: r.clone(),
        next_hop: out.ext.next_hop(),
        out: out.clone(),
    };
    SHARED_ATTRS.with_borrow_mut(|s| {
        if s.done.is_empty() {
            s.done.resize_with(SHARED, || None);
        }
        s.done[at] = Some(d);
    });
    Ok(out)
}

/// 下一跳就是对端自己。
fn is_peer(x: &ExportCtx, nh: Nh) -> bool {
    nh.addr == x.remote_ip || nh.ll.map(IpAddr::V6) == Some(x.remote_ip)
}

/// 逐个属性的检查、排序和取舍(`bgp_export_attrs`)。
struct Normalize<'c> {
    cf: &'c BgpConfig,
    aigp: bool,
    from_bgp: bool,
    out: &'c mut ExtBuilder,
}

impl Normalize<'_> {
    fn put(&mut self, e: ExtAttr<'_>) -> Result<(), String> {
        const OT: u8 = OPTIONAL | TRANSITIVE;
        let internal = self.cf.is_internal();
        let interior = self.cf.is_interior();
        let Some(id) = attr::id(e.code) else {
            return Ok(());
        };
        let mut f = e.flags.wire();
        if let Some((_, std)) = attr::known(id) {
            f = std | f & PARTIAL;
            if self.from_bgp && e.flags.contains(AttrFlags::ORIGINATED) && std & OT == OT {
                f |= PARTIAL;
            }
        } else if f & TRANSITIVE == 0 {
            return Ok(());
        } else {
            f |= PARTIAL;
        }
        let f = AttrFlags(f as u16);
        let mut put = |v: AttrRef<'_>| self.out.push(e.code, f, v);
        match (e.value, id) {
            (AttrRef::U32(v), ORIGIN) if v > 2 => {
                return Err(format!("Malformed ORIGIN attribute - invalid value ({v})"));
            }
            (_, LOCAL_PREF) if !interior && !self.cf.allow_local_pref => {}
            (_, ORIGINATOR_ID | CLUSTER_LIST) if !internal => {}
            (_, AIGP) if !self.aigp => {}
            (AttrRef::Clist([]) | AttrRef::Lclist([]), _) => {}
            (AttrRef::Clist(l), COMMUNITY) if !l.is_sorted() => {
                let mut v = l.to_vec();
                v.sort_unstable();
                put(AttrRef::Clist(&v));
            }
            (AttrRef::Lclist(l), _) if !l.is_sorted() => {
                let mut v = l.to_vec();
                v.sort_unstable();
                put(AttrRef::Lclist(&v));
            }
            (AttrRef::Eclist(l), _) => {
                let keep = |c: &u64| interior || c & com::EC_NONTRANSITIVE == 0;
                let mut v: Vec<u64> = l.iter().filter(keep).collect();
                v.sort_unstable();
                if !v.is_empty() {
                    put(AttrRef::Eclist(EcSlice::Plain(&v)));
                }
            }
            (v, _) => put(v),
        }
        Ok(())
    }
}

/// 下一跳怎么来。
enum NextHopChoice {
    /// 用路由上现成的属性。
    Keep,
    /// 用路由的网关。
    Gateway(Nh),
    /// 用本机地址。
    Local(Nh),
}

/// 决定下一跳,并检查合不合法。
fn next_hop(
    x: &ExportCtx,
    cc: &BgpChannelConfig,
    ch: &ExportChan,
    r: &RouteAttrs,
    a0: &Old<'_>,
    src: Option<&BgpPeer>,
) -> Result<NextHopChoice, String> {
    let v4 = ch.af.is_ipv4();
    let force_self = mode_matches(cc.next_hop_self, src);
    let af_ok = |ip: IpAddr| ip.is_ipv4() == v4 || ch.ext_next_hop;
    let same_iface = |i: IfIndex| x.iface == Some(i) && i != IfIndex(0);
    let cur = a0.find(NEXT_HOP);
    let use_attr = cur.is_some_and(|e| {
        let Some(nh) = nh_get(e.value) else {
            return false;
        };
        if force_self {
            return false;
        }
        if mode_matches(cc.next_hop_keep.unwrap_or_default(), src)
            || e.flags.contains(AttrFlags::FRESH)
        {
            return true;
        }
        if !af_ok(nh.addr) {
            return false;
        }
        // 不同 VRF 之间不传;有一边没写 `vrf` 就不管
        if let (Some(v), Some(Some(from))) = (&x.vrf, src.map(|s| s.vrf)) {
            if v.vrf != from {
                return false;
            }
        }
        // 和 BIRD 一样只看主地址:只有本地链路的下一跳不传给内部邻居
        (x.is_interior && nh.addr != ZERO6) || src.is_some_and(|s| same_iface(s.iface))
    });
    let (choice, nh) = if use_attr {
        let nh = cur.and_then(|e| nh_get(e.value));
        let nh = nh.ok_or_else(|| "Missing NEXT_HOP attribute".to_string())?;
        (NextHopChoice::Keep, nh)
    } else {
        let gw = match &r.dest {
            Dest::Unicast(n) if n.len() == 1 && !force_self => n[0]
                .gw
                .filter(|g| !crate::neigh::is_link_local(*g) && af_ok(*g))
                .filter(|_| {
                    let i = n[0].iface;
                    let mine = |v: &VrfIfaces| i == IfIndex(0) || v.inside.contains(&i);
                    x.vrf.as_ref().is_none_or(mine) && (x.is_interior || same_iface(i))
                }),
            _ => None,
        };
        match gw.map(|addr| Nh { addr, ll: None }) {
            Some(n) => (NextHopChoice::Gateway(n), n),
            None => (NextHopChoice::Local(ch.next_hop), ch.next_hop),
        }
    };
    let bad = |s: String| Err(format!("Invalid NEXT_HOP attribute - {s}"));
    if nh.addr.is_unspecified() && nh.ll.is_none() {
        return bad("zero address".into());
    }
    if is_peer(x, nh) {
        return bad(format!("neighbor address {}", x.remote_ip));
    }
    if !af_ok(nh.addr) {
        let name = ch.af.desc().map_or("?", |d| d.name);
        return bad(format!(
            "mismatched address family ({} for {name})",
            nh.addr
        ));
    }
    Ok(choice)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::{base, T};
    use rbird_bgp_types::aspath::{CONFED_SEQUENCE, SEQUENCE};
    use std::sync::Arc;

    fn export(cf: &mut BgpConfig, path: &[u8]) -> String {
        cf.finalize(&T).unwrap();
        let x = ExportCtx {
            proto: ProtoId(1),
            is_interior: cf.is_interior(),
            public_as: 64496,
            rr_cluster_id: 0,
            remote_ip: "192.0.2.2".parse().unwrap(),
            iface: None,
            vrf: None,
            as4: true,
            peer_llgr_aware: true,
        };
        let nh = Nh {
            addr: "192.0.2.1".parse().unwrap(),
            ll: None,
        };
        let ch = ExportChan {
            af: Af::IPV4,
            ext_next_hop: false,
            next_hop: nh,
        };
        let mut r = RouteAttrs::new(RtsSource::Bgp, Dest::Blackhole, 100);
        r.put(
            AttrCode::BGP_AS_PATH,
            AttrFlags(0x40),
            AttrRef::AsPath(path),
        );
        let a = update_attrs(
            &x,
            cf,
            &cf.channels[0],
            &ch,
            &r,
            None,
            &mut ExtBuilder::new(),
        )
        .unwrap();
        aspath::format(a.ext.path().unwrap())
    }

    /// 众所周知的团体对各种会话的作用,对照 `bgp_preexport()`。
    #[test]
    fn well_known_communities() {
        let allows = |cf: &BgpConfig, aware: bool, l: &[u32]| {
            let mut cf = cf.clone();
            cf.finalize(&T).unwrap();
            let x = ExportCtx {
                proto: ProtoId(1),
                is_interior: cf.is_interior(),
                public_as: 64496,
                rr_cluster_id: 0,
                remote_ip: "192.0.2.2".parse().unwrap(),
                iface: None,
                vrf: None,
                as4: true,
                peer_llgr_aware: aware,
            };
            let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::Blackhole, 100);
            a.put(AttrCode::BGP_COMMUNITY, AttrFlags(0xc0), AttrRef::Clist(l));
            let r = Route {
                net: Net::Ip4(Prefix4::masked("198.51.100.0".parse().unwrap(), 24).unwrap()),
                src: RouteSrc {
                    proto: ProtoId(2),
                    private: 0,
                    global: 1,
                },
                sender: ChannelId(0),
                attrs: a.into(),
                lastmod: BTime(0),
                filtered: false,
            };
            // 团体只在知道来源会话时才看
            let from = Arc::new(BgpPeer {
                proto: ProtoId(2),
                remote_ip: "192.0.2.3".parse().unwrap(),
                iface: IfIndex(1),
                vrf: None,
                local_as: 64496,
                remote_as: 64499,
                confederation: 0,
                remote_id: RouterId(3),
                rr_cluster_id: 0,
                is_internal: false,
                is_interior: false,
                rr_client: false,
                rs_client: false,
                default_local_pref: 100,
                default_med: 0,
                compare_path_lengths: true,
                med_metric: false,
                igp_metric: true,
                prefer_older: false,
                deterministic_med: false,
            });
            preexport(&x, &cf, Af::IPV4, r.src.proto, &r.attrs.ext, Some(&from))
        };
        let (ebgp, ibgp) = (base(64496, 64497), base(64496, 64496));
        let mut confed = base(64506, 64507);
        confed.confederation = 64496;
        confed.confederation_member = true;
        // 各列:外部、内部、联盟内的外部
        for (c, want) in [
            (com::NO_ADVERTISE, [false, false, false]),
            (com::NO_EXPORT, [false, true, true]),
            (com::NO_EXPORT_SUBCONFED, [false, true, false]),
            (com::NO_LLGR, [true, true, true]),
            (0xffff_029a, [true, true, true]),
            (0xfc00_ff02, [true, true, true]),
        ] {
            for (cf, want) in [&ebgp, &ibgp, &confed].into_iter().zip(want) {
                for l in [&[c][..], &[7, c, 9], &[0xffff_0001, c]] {
                    assert_eq!(allows(cf, true, l), want, "{c:x} {l:x?}");
                }
                assert!(allows(cf, true, &[7, 9]));
                assert!(allows(cf, true, &[com::LLGR_STALE]));
                assert!(!allows(cf, false, &[com::LLGR_STALE]));
            }
        }
        let mut deaf = ebgp;
        deaf.interpret_communities = false;
        assert!(allows(&deaf, true, &[com::NO_ADVERTISE]));
    }

    /// 联盟段出联盟时的处理,逐种会话对照 `bgp_update_attrs()`。
    #[test]
    fn confederation_segments() {
        let p = aspath::prepend_kind(&[], SEQUENCE, 64510);
        let p = aspath::prepend_kind(&p, CONFED_SEQUENCE, 64505);
        assert_eq!(
            export(&mut base(64496, 64497), &p),
            "64496 64510",
            "普通 eBGP 去掉"
        );
        let mut member = base(64506, 64507);
        member.confederation = 64496;
        member.confederation_member = true;
        assert_eq!(export(&mut member, &p), "(64496 64505) 64510");
        // BIRD 2.17.5 算出了剥掉联盟段的路径却没写回属性(attrs.c 的 bgp_update_attrs),
        // 所以发给 rs client 的路径里带着联盟内部的 AS。以 BIRD 为准,见 docs/modules/bgp.md
        let mut rs = base(64496, 64497);
        rs.rs_client = true;
        assert_eq!(export(&mut rs, &p), "(64505) 64510");
    }

    /// 许多参数不同的会话轮流导出同一批属性:共用的结果必须和各自单独算的一样。
    #[test]
    fn shared_equals_own() {
        let mut r = crate::util::Rng::new(5);
        let ips: [IpAddr; 3] = ["192.0.2.1", "192.0.2.2", "192.0.2.3"].map(|a| a.parse().unwrap());
        let nh = |i: usize| Nh {
            addr: ips[i],
            ll: None,
        };
        let mode = |r: &mut crate::util::Rng| {
            [NhMode::No, NhMode::All, NhMode::Ibgp, NhMode::Ebgp][r.below(4) as usize]
        };
        let mut ss = vec![];
        while ss.len() < 120 {
            let mut cf = base(64496, 64496 + r.below(2) as u32);
            cf.rs_client = r.below(4) == 0;
            cf.allow_med = r.below(2) == 0;
            cf.allow_local_pref = r.below(2) == 0;
            cf.default_local_pref = 100 + r.below(2) as u32;
            if r.below(4) == 0 {
                (cf.confederation, cf.confederation_member) = (64510, r.below(2) == 0);
            }
            if cf.finalize(&T).is_err() {
                continue;
            }
            cf.channels[0].next_hop_self = mode(&mut r);
            cf.channels[0].next_hop_keep = (r.below(2) == 0).then(|| mode(&mut r));
            cf.channels[0].aigp = [None, Some(true), Some(false)][r.below(3) as usize];
            let x = ExportCtx {
                proto: ProtoId(ss.len() as u32),
                is_interior: cf.is_interior(),
                public_as: 64496 + r.below(2) as u32,
                rr_cluster_id: r.below(3) as u32,
                remote_ip: ips[r.below(3) as usize],
                iface: [None, Some(IfIndex(1))][r.below(2) as usize],
                vrf: None,
                as4: r.below(3) > 0,
                peer_llgr_aware: true,
            };
            let ch = ExportChan {
                af: Af::IPV4,
                ext_next_hop: false,
                next_hop: nh(r.below(3) as usize),
            };
            let g = group(&x, &cf, &cf.channels[0], &ch);
            ss.push((g, x, cf, ch));
        }
        let mut b = ExtBuilder::new();
        let (mut good, mut bad) = (0, 0);
        for i in 0..300u32 {
            let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::Blackhole, 100);
            let path = [2, 1, 0, 3, 0, i as u8];
            a.put(
                AttrCode::BGP_AS_PATH,
                AttrFlags(0x40),
                AttrRef::AsPath(&path),
            );
            a.ext.put_bgp(NEXT_HOP, (nh(r.below(3) as usize)).into());
            if r.below(2) == 0 {
                a.ext.put_bgp(MED, AttrRef::U32(i));
            }
            if r.below(2) == 0 {
                a.ext.put_bgp(LOCAL_PREF, AttrRef::U32(i));
            }
            let a = Arc::new(a);
            for (g, x, cf, ch) in &ss {
                let cc = &cf.channels[0];
                let own = update_attrs(x, cf, cc, ch, &a, None, &mut b);
                for _ in 0..2 {
                    assert_eq!(shared(*g, x, cf, cc, ch, &a, &mut b), own);
                }
                match own {
                    Ok(_) => good += 1,
                    Err(_) => bad += 1,
                }
            }
        }
        assert!(good > 1000 && bad > 1000, "{good} {bad}");
    }

    /// 特大的属性不留在共用表里:谁都可以发来一千多份各不相同的。
    #[test]
    fn huge_attributes_are_not_kept() {
        let mut cf = base(64496, 65001);
        cf.finalize(&T).unwrap();
        let x = ExportCtx {
            proto: ProtoId(1),
            is_interior: false,
            public_as: 64496,
            rr_cluster_id: 0,
            remote_ip: "198.51.100.1".parse().unwrap(),
            iface: None,
            vrf: None,
            as4: true,
            peer_llgr_aware: true,
        };
        let ch = ExportChan {
            af: Af::IPV4,
            ext_next_hop: false,
            next_hop: Nh {
                addr: "192.0.2.1".parse().unwrap(),
                ll: None,
            },
        };
        let g = group(&x, &cf, &cf.channels[0], &ch);
        let mut b = ExtBuilder::new();
        for (n, kept) in [(10, true), (4000, false)] {
            let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::Blackhole, 100);
            let l: Vec<u32> = (0..n).collect();
            a.ext.put_bgp(COMMUNITY, AttrRef::Clist(&l));
            let a = Arc::new(a);
            let mut get = || shared(g, &x, &cf, &cf.channels[0], &ch, &a, &mut b).unwrap();
            assert_eq!(get().ext.ptr_eq(&get().ext), kept);
            assert_eq!(Arc::strong_count(&a), 1 + kept as usize);
        }
    }

    /// 只有对端地址、对端 AS 不同的外部会话要归到同一组,第二个会话拿到的就是第一个算好的那份。
    #[test]
    fn external_peers_share_a_group() {
        let nh = Nh {
            addr: "192.0.2.1".parse().unwrap(),
            ll: None,
        };
        let one = |n: u8| {
            let mut cf = base(64496, 65000 + n as u32);
            cf.finalize(&T).unwrap();
            let x = ExportCtx {
                proto: ProtoId(n as u32),
                is_interior: false,
                public_as: 64496,
                rr_cluster_id: 0,
                remote_ip: IpAddr::from([198, 51, 100, n]),
                iface: None,
                vrf: None,
                as4: true,
                peer_llgr_aware: n == 1,
            };
            let ch = ExportChan {
                af: Af::IPV4,
                ext_next_hop: false,
                next_hop: nh,
            };
            (group(&x, &cf, &cf.channels[0], &ch), x, cf, ch)
        };
        let (a, b, inner) = (one(1), one(2), one(200));
        assert_eq!(a.0, b.0);
        let mut cf = base(64496, 64496);
        cf.finalize(&T).unwrap();
        assert_ne!(a.0, group(&inner.1, &cf, &cf.channels[0], &inner.3));
        let mut r = RouteAttrs::new(RtsSource::Bgp, Dest::Blackhole, 100);
        let path = [2, 1, 0, 3, 0, 1];
        r.put(
            AttrCode::BGP_AS_PATH,
            AttrFlags(0x40),
            AttrRef::AsPath(&path),
        );
        let (r, mut w) = (Arc::new(r), ExtBuilder::new());
        let mut get = |s: &(Group, ExportCtx, BgpConfig, ExportChan)| {
            shared(s.0, &s.1, &s.2, &s.2.channels[0], &s.3, &r, &mut w)
                .unwrap()
                .ext
        };
        assert!(get(&a).ptr_eq(&get(&b)));
    }

    /// `never` 答真时 `preexport` 一定答假;会话种类随机,路由的来历和属性也随机。
    #[test]
    fn never_implies_rejected() {
        let mut r = crate::util::Rng::new(11);
        let (mut said, mut other) = (0, 0);
        for _ in 0..40_000 {
            let local = 64496 + r.below(2) as u32;
            let mut cf = base(local, 64496 + r.below(3) as u32);
            cf.rr_client = cf.remote_as == cf.local_as && r.below(2) == 0;
            if r.below(4) == 0 {
                cf.confederation = 64510;
                cf.confederation_member = r.below(2) == 0;
            }
            cf.interpret_communities = r.below(2) == 0;
            if cf.finalize(&T).is_err() {
                continue;
            }
            let x = ExportCtx {
                proto: ProtoId(r.below(3) as u32),
                is_interior: cf.is_interior(),
                public_as: local,
                rr_cluster_id: r.below(3) as u32,
                remote_ip: "192.0.2.2".parse().unwrap(),
                iface: None,
                vrf: None,
                as4: true,
                peer_llgr_aware: r.below(2) == 0,
            };
            let from = ProtoId(r.below(3) as u32);
            let internal = r.below(2) == 0;
            let peer = PeerRef(Arc::new(BgpPeer {
                proto: from,
                remote_ip: "192.0.2.3".parse().unwrap(),
                iface: IfIndex(1),
                vrf: None,
                local_as: 64496 + r.below(2) as u32,
                remote_as: 64499,
                confederation: 0,
                remote_id: RouterId(3),
                rr_cluster_id: 0,
                is_internal: internal,
                is_interior: internal || r.below(2) == 0,
                rr_client: r.below(2) == 0,
                rs_client: false,
                default_local_pref: 100,
                default_med: 0,
                compare_path_lengths: true,
                med_metric: false,
                igp_metric: true,
                prefer_older: false,
                deterministic_med: false,
            }));
            let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::Blackhole, 100);
            if r.below(2) == 0 {
                let l = [[7], [com::NO_EXPORT], [com::LLGR_STALE]][r.below(3) as usize];
                a.put(AttrCode::BGP_COMMUNITY, AttrFlags(0xc0), AttrRef::Clist(&l));
            }
            a.bgp = (r.below(5) > 0).then(|| peer.clone());
            let r = Route {
                net: Net::Ip4(Prefix4::masked("198.51.100.0".parse().unwrap(), 24).unwrap()),
                src: RouteSrc {
                    proto: from,
                    private: 0,
                    global: 1,
                },
                sender: ChannelId(0),
                attrs: a.into(),
                lastmod: BTime(0),
                filtered: false,
            };
            let src = r.attrs.bgp.as_deref();
            if never(&x, &cf, from, src) {
                said += 1;
                assert!(!preexport(
                    &x,
                    &cf,
                    Af::IPV4,
                    r.src.proto,
                    &r.attrs.ext,
                    src
                ));
            } else {
                other += 1;
            }
            // 直白写法:两条规则,不多不少
            let want = from == x.proto
                || src.is_some_and(|s| {
                    cf.remote_as == cf.local_as
                        && s.is_internal
                        && s.local_as == cf.local_as
                        && !(cf.rr_client || s.rr_client)
                });
            assert_eq!(never(&x, &cf, from, src), want);
        }
        assert!(said > 5_000 && other > 5_000, "{said} {other}");
    }
}
