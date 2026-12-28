//! 过滤器能查的外部状态([`FilterEnv`])的实现。每个线程一份,里面缓存快照。

use crate::host::IfaceTable;
use crate::rib::Inner;
use crate::roa::{RoaTable, RoaView};
use rbird_core::*;
use std::cell::{Cell, RefCell};
use std::net::IpAddr;
use std::sync::atomic::Ordering::*;
use std::sync::Arc;

struct Cached {
    id: TableId,
    table: Arc<RoaTable>,
    version: u64,
    snap: Arc<RoaView>,
}

/// 给过滤器用。非分片、非通道的场合(`eval`、`show route where`)用 `Rib::filter_env()` 取。
pub struct RibEnv {
    rib: Arc<Inner>,
    roa: RefCell<Vec<Cached>>,
    /// 问过的 ROA 里,有答案以后可能会变的:那张表首次还没收齐,ROA 答的又不是"有效"。
    unsure: Cell<bool>,
}

impl RibEnv {
    pub(crate) fn new(rib: Arc<Inner>) -> Self {
        Self {
            rib,
            roa: RefCell::new(Vec::new()),
            unsure: Cell::new(false),
        }
    }
    /// 见 [`RibEnv::unsure`];取走就清掉。
    pub(crate) fn take_unsure(&self) -> bool {
        self.unsure.take()
    }
    /// `filling` 要在取快照之前读:先看到"收齐了",取到的就一定是收齐以后的。
    fn note(&self, unsure: bool) {
        if unsure {
            self.unsure.set(true);
        }
    }
    /// 拿 `table` 此刻的快照来答。`moves`:这个问题的答案会不会随表变。表不存在时答 `None`;
    /// 前一项是那张表首次还没收齐。
    fn ask(
        &self,
        table: TableId,
        moves: impl Fn(&RoaTable) -> bool,
        judge: impl FnOnce(&RoaView) -> RoaResult,
    ) -> Option<(bool, RoaResult)> {
        let mut c = self.roa.borrow_mut();
        let i = c.iter().position(|x| x.id == table);
        if let Some(i) = i {
            let x = &mut c[i];
            let filling = x.table.filling.load(Acquire) && moves(&x.table);
            let v = x.table.version.load(Acquire);
            if !x.table.closed.load(Relaxed) {
                if v != x.version {
                    x.version = v;
                    x.snap = x.table.get();
                }
                return Some((filling, judge(&x.snap)));
            }
            c.swap_remove(i);
        }
        let t = self.rib.roa_table(table)?;
        let filling = t.filling.load(Acquire) && moves(&t);
        let version = t.version.load(Acquire);
        let snap = t.get();
        let r = judge(&snap);
        c.push(Cached {
            id: table,
            table: t,
            version,
            snap,
        });
        Some((filling, r))
    }
    fn ifaces(&self) -> Arc<IfaceTable> {
        self.rib.ifaces()
    }
}

impl FilterEnv for RibEnv {
    fn roa_check(&self, table: TableId, net: &Net, asn: u32) -> RoaResult {
        let r = self.ask(table, |t| t.answers(net), |v| v.check(net, asn));
        let Some((filling, r)) = r else {
            return RoaResult::Unknown;
        };
        // 首次灌表只加不减,有效的不会再变
        self.note(filling && r != RoaResult::Valid);
        r
    }
    fn with_aspa(
        &self,
        table: TableId,
        judge: &mut dyn FnMut(&dyn AspaTable) -> RoaResult,
    ) -> RoaResult {
        let Some((filling, r)) = self.ask(table, |_| true, |v| judge(&v.aspa())) else {
            return judge(&NoAspa);
        };
        // ASPA 一条就是整份:收齐之前换过一份的话,有效的也会变成无效
        self.note(filling);
        r
    }
    fn proto_name(&self, proto: ProtoId) -> Option<Arc<str>> {
        self.rib.proto(proto).map(|p| p.name)
    }
    fn iface(&self, index: IfIndex) -> Option<Arc<Iface>> {
        self.ifaces().get(index).cloned()
    }
    fn iface_by_name(&self, name: &str) -> Option<Arc<Iface>> {
        self.ifaces().by_name(name).cloned()
    }
    fn neighbor(&self, ip: IpAddr, iface: Option<IfIndex>, onlink: bool) -> Option<IfIndex> {
        self.ifaces().neighbor(ip, iface, onlink)
    }
}
