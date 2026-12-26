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
    /// 问过的 ROA 里,有答案以后可能会变的:那张表首次还没收齐,答的又不是"有效"(首次灌表只加不减,
    /// 有效的不会再变)。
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
    fn note(&self, filling: bool, r: RoaResult) -> RoaResult {
        if filling && r != RoaResult::Valid {
            self.unsure.set(true);
        }
        r
    }
    fn ifaces(&self) -> Arc<IfaceTable> {
        self.rib.ifaces()
    }
}

impl FilterEnv for RibEnv {
    fn roa_check(&self, table: TableId, net: &Net, asn: u32) -> RoaResult {
        let mut c = self.roa.borrow_mut();
        let i = c.iter().position(|x| x.id == table);
        if let Some(i) = i {
            let x = &mut c[i];
            let filling = x.table.filling.load(Acquire) && x.table.answers(net);
            let v = x.table.version.load(Acquire);
            if !x.table.closed.load(Relaxed) {
                if v != x.version {
                    x.version = v;
                    x.snap = x.table.get();
                }
                return self.note(filling, x.snap.check(net, asn));
            }
            c.swap_remove(i);
        }
        let Some(t) = self.rib.roa_table(table) else {
            return RoaResult::Unknown;
        };
        let filling = t.filling.load(Acquire) && t.answers(net);
        let version = t.version.load(Acquire);
        let snap = t.get();
        let r = snap.check(net, asn);
        c.push(Cached {
            id: table,
            table: t,
            version,
            snap,
        });
        self.note(filling, r)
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
