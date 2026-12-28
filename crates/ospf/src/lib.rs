//! OSPFv2(RFC 2328)与 OSPFv3(RFC 5340)。行为对照 bird 2.17.5 的 `proto/ospf/`。
//!
//! 不碰套接字、不开线程、不读时钟:调用方给出报文、事件和当前时刻,取走要做的事。
//! 用法、线程与调度要求见 `docs/modules/ospf.md`。

pub mod api;
pub mod config;
mod first;
pub mod from_conf;
mod iface;
mod lsa;
mod lsdb;
mod neigh;
mod packet;
mod proto;
mod restart;
pub mod show;
mod spf;
mod topology;

#[cfg(test)]
mod sim;

pub use api::*;
pub use config::{Limits, OspfConfig};
pub use proto::{Ospf, OutStats, Stats};
pub use restart::QUIET;
pub use spf::SpfJob;
