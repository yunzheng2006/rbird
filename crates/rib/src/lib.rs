//! 路由表:分片、选路、pipe、递归下一跳、ROA。用法见 `docs/modules/rib.md`。

mod ahead;
mod api;
mod aspa;
mod channel;
mod clue;
#[cfg(all(test, not(loom)))]
mod cost;
mod drive;
mod env;
mod export;
mod flow;
mod hash;
mod host;
mod import;
mod index;
mod mailbox;
mod missing;
mod nets;
mod ops;
mod query;
mod recheck;
mod rib;
mod roa;
mod shard;
mod sieve;
mod slab;
mod sources;
mod sync;
mod tabs;
mod trial;
mod wave;

pub use api::*;
pub use drive::Owed;
pub use env::RibEnv;
pub use export::Exporter;
pub use import::{Behind, Importer, Sent};
pub use mailbox::Waker;
pub use ops::{OspfOps, StaticOps};
pub use query::{
    ExportView, Overloaded, Pick, Query, QueryIter, Shown, ShownNet, Store, Totals, BIRD_ORDER_MAX,
};
pub use recheck::{RecheckNow, RecheckReport};
pub use rib::{Changed, Channel, Fence, ProtoInfo, Rib, RibConfig, RibError, MAX_SHARDS};
pub use sources::SourceBounds;
pub use trial::{Trial, TrialKind, TrialResult};
