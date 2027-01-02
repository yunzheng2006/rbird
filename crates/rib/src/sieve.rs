//! 查询的筛子:分片里就能断定不会显示的,只计数,不搬出来。
//!
//! 整表带条件的查询多半一条都选不中,贵的不是走一遍表,是每条都拼好属性、装包、送到查询线程再扔掉。
//! 依据与导出路由时就地挡下的一样:过滤器的线索([`RouteFilter::clues`])、凭来源必拒、协议凭来历必拒,
//! 都不跑过滤器,所以过滤器再慢也只慢查询线程。断不定的照常送过去,由那边判。
use crate::api::*;
use crate::clue::{Clues, Seen, Want};
use crate::query::{ExportView, Pick, Query, Store};
use crate::rib::Inner;
use rbird_core::*;
use std::sync::Arc;

pub(crate) struct Sieve {
    clues: Clues,
    /// 要显示至少得中其中一条。
    want: Option<Want>,
    /// BGP 来的一定过不了出方向过滤器。
    no_bgp: bool,
    /// 按出方向看的才有。
    policy: Option<Arc<dyn ExportPolicy>>,
    /// 要看前缀的线索:同一份属性换个前缀,结论可能不同。
    by_net: bool,
    /// 一个前缀只看头一条:它不显示,后面的也不显示。
    pub first: bool,
}

impl Sieve {
    /// 没有什么能提前断定的就没有。要分析一遍过滤器,在查询线程里做。
    pub fn new(
        rib: &Inner,
        q: &Query,
        export: Option<(&ChannelConfig, ExportView)>,
    ) -> Option<Self> {
        // 找最长的要先定前缀、再看条件;查一个前缀的用不着
        if q.plain || !matches!(q.pick, Pick::Within(_)) {
            return None;
        }
        let table = match q.store {
            Store::Table => q.table,
            Store::Import(c) => rib.channel(c)?.cfg().table,
            Store::Export(_) => return None,
        };
        let v6 = match rib.table(table)?.net_type {
            NetType::Ip4 => Some(false),
            NetType::Ip6 => Some(true),
            _ => None,
        };
        let mut s = Self {
            clues: Clues::default(),
            want: None,
            no_bgp: false,
            policy: None,
            by_net: false,
            first: false,
        };
        let v = match export {
            // 属性还是表里那份,条件可以直接看
            None | Some((_, ExportView::Exported)) => {
                v6.and_then(|v6| q.filter.as_ref()?.clues(v6))
            }
            // 先过协议检查,有的还要过出方向过滤器;过滤器会改属性,`where` 要等它改完才能看
            Some((cfg, view)) => {
                s.policy = Some(cfg.policy.clone());
                s.first = matches!(cfg.mode, ExportMode::Optimal | ExportMode::Merged(_));
                let pass = view == ExportView::Export;
                s.no_bgp = pass && cfg.out_filter.rejects_source(RtsSource::Bgp);
                v6.filter(|_| pass).and_then(|v6| cfg.out_filter.clues(v6))
            }
        };
        let by_net = |c: &Clue| matches!(c, Clue::Set(_) | Clue::Net(_));
        s.by_net = v.iter().flatten().any(by_net);
        s.want = v.and_then(|v| s.clues.add(v, 0));
        (s.want.is_some() || s.policy.is_some()).then_some(s)
    }

    /// 只有线索的,单测用。
    #[cfg(test)]
    pub fn of(v: Vec<Clue>) -> Self {
        let mut clues = Clues::default();
        Self {
            want: clues.add(v, 0),
            clues,
            no_bgp: false,
            policy: None,
            by_net: true,
            first: false,
        }
    }
    /// 结论只随属性和来源变。
    pub fn by_attr(&self) -> bool {
        !self.by_net
    }
    /// 一定不显示。
    pub fn blocks(&self, src: ProtoId, peer: Option<&PeerRef>, a: &RouteAttrs, net: &Net) -> bool {
        if let Some(p) = &self.policy {
            if p.never(src, peer) {
                return true;
            }
            // 协议可能让它不过过滤器就出去的,断不定
            if (self.no_bgp || self.want.is_some()) && !p.passes(src, a) {
                return false;
            }
        }
        self.no_bgp && a.source == RtsSource::Bgp
            || (self.want)
                .is_some_and(|w| !Seen::default().any(&self.clues, w, net, &a.ext))
    }
}
