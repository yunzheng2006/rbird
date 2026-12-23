//! BFD(RFC 5880/5881/5883),异步模式。行为对照 bird 2.17.5 的 `proto/bfd/`。
//!
//! 不碰套接字、不开线程、不读时钟:调用方给出报文、命令和当前时刻,取走要做的事。
//! 用法、线程与调度要求见 `docs/modules/bfd.md`。

pub mod auth;
pub mod config;
pub mod from_conf;
pub mod ifs;
mod packet;
mod session;
pub mod util;

pub use config::{AuthType, BfdConfig, IfaceOptions, Limits, NeighborConfig, RequestOptions};
pub use packet::{Packet, CONTROL_PORT, MAX_LEN, MULTIHOP_PORT};
pub use session::{
    Bfd, Command, Diag, Event, Output, ReqId, Rx, SessionInfo, SessionQuery, SockId, State, Stats,
    TxSocket, TABLE_HEADER,
};
