//! 路由表:分片、选路、pipe、递归下一跳、ROA。用法见 `docs/modules/rib.md`。

mod api;
mod channel;
#[cfg(all(test, not(loom)))]
mod cost;
mod drive;
mod env;
mod export;
mod hash;
mod host;
mod import;
mod index;
mod mailbox;
mod missing;
mod nets;
mod ops;
mod pack;
mod query;
mod rib;
mod roa;
mod shard;
mod slab;
mod sync;
mod tabs;
mod trial;
mod warm;
mod wave;

pub use api::*;
pub use drive::Owed;
pub use env::RibEnv;
pub use export::Exporter;
pub use import::Importer;
pub use mailbox::Waker;
pub use ops::{OspfOps, StaticOps};
pub use query::{
    ExportView, Overloaded, Pick, Query, QueryIter, Shown, ShownNet, Store, Totals, BIRD_ORDER_MAX,
};
pub use rib::{Changed, Channel, Fence, ProtoInfo, Rib, RibConfig, RibError, MAX_SHARDS};
pub use trial::{Trial, TrialKind, TrialResult};
