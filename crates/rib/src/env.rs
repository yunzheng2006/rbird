//! 过滤器能查的外部状态([`FilterEnv`])的实现。每个线程一份,里面缓存快照。

use crate::host::IfaceTable;
use crate::rib::Inner;
use crate::roa::{RoaSnap, RoaTable};
use rbird_core::*;
use std::cell::RefCell;
use std::net::IpAddr;
use std::sync::atomic::Ordering::*;
use std::sync::Arc;

struct Cached {
    id: TableId,
    table: Arc<RoaTable>,
    version: u64,
    snap: Arc<RoaSnap>,
}

/// 给过滤器用。非分片、非通道的场合(`eval`、`show route where`)用 `Rib::filter_env()` 取。
pub struct RibEnv {
    rib: Arc<Inner>,
    roa: RefCell<Vec<Cached>>,
}

impl RibEnv {
    pub(crate) fn new(rib: Arc<Inner>) -> Self {
        Self {
            rib,
            roa: RefCell::new(Vec::new()),
        }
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
            let v = x.table.version.load(Acquire);
            if !x.table.closed.load(Relaxed) {
                if v != x.version {
                    x.version = v;
                    x.snap = x.table.get();
                }
                return x.snap.check(net, asn);
            }
            c.swap_remove(i);
        }
        let Some(t) = self.rib.roa_table(table) else {
            return RoaResult::Unknown;
        };
        let version = t.version.load(Acquire);
        let snap = t.get();
        let r = snap.check(net, asn);
        c.push(Cached {
            id: table,
            table: t,
            version,
            snap,
        });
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
