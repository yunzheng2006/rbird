//! BGP 编解码与会话状态机。不碰套接字,用法见 `docs/modules/bgp.md`。

pub mod api;
pub mod attrs;
pub mod config;
pub mod export;
pub mod labeled;
pub mod msg;
pub mod neigh;
mod seen;
pub mod session;
pub mod show;
pub mod tx;
pub mod update;

pub use api::*;
pub use config::{BgpChannelConfig, BgpConfig};
pub use rbird_bgp_types as types;
pub use rbird_bgp_types::{af, aspath, community, util};
pub use session::{ExportRules, Handed, Session, SessionParams, UpdateLog};
