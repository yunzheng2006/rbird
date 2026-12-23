//! 静态路由和 OSPF 的选路规则。BGP 的由 `rbird-bgp-types` 提供,装配时注册。

use rbird_core::*;

/// OSPF 的无穷大度量(`LSINFINITY`)。
const LSINFINITY: u32 = 0xff_ffff;

/// `proto/static/static.c`
pub struct StaticOps;

impl StaticOps {
    fn metric(r: &RouteView<'_>) -> u32 {
        r.attrs
            .get_u32(AttrCode::IGP_METRIC)
            .unwrap_or(IGP_METRIC_UNKNOWN)
    }
}
impl RouteOps for StaticOps {
    fn better(&self, new: &RouteView<'_>, old: &RouteView<'_>) -> bool {
        Self::metric(new) < Self::metric(old)
    }
    fn mergable(&self, pri: &RouteView<'_>, sec: &RouteView<'_>) -> bool {
        Self::metric(pri) == Self::metric(sec)
    }
}

/// `proto/ospf/ospf.c`
pub struct OspfOps;

impl RouteOps for OspfOps {
    fn better(&self, new: &RouteView<'_>, old: &RouteView<'_>) -> bool {
        let get = |r: &RouteView<'_>, c| r.attrs.get_u32(c).unwrap_or(LSINFINITY);
        let n1 = get(new, AttrCode::OSPF_METRIC1);
        if n1 == LSINFINITY {
            return false;
        }
        let (ns, os) = (new.attrs.source, old.attrs.source);
        if ns != os {
            return ns < os;
        }
        if ns == RtsSource::OspfExt2 {
            let (n2, o2) = (
                get(new, AttrCode::OSPF_METRIC2),
                get(old, AttrCode::OSPF_METRIC2),
            );
            if n2 != o2 {
                return n2 < o2;
            }
        }
        n1 < get(old, AttrCode::OSPF_METRIC1)
    }
    fn igp_metric(&self, r: &RouteView<'_>) -> u32 {
        if r.attrs.source == RtsSource::OspfExt2 {
            return IGP_METRIC_UNKNOWN;
        }
        r.attrs
            .get_u32(AttrCode::OSPF_METRIC1)
            .unwrap_or(LSINFINITY)
    }
}
