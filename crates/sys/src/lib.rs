//! 和操作系统打交道的部分:事件循环、计时、套接字、接口监听、内核路由。
//! 工作区里只有这个 crate 允许写 `unsafe`。

pub mod event;
pub mod fd;
mod hash;
pub mod iface;
pub mod krt;
mod ledger;
pub mod log;
pub mod nl;
pub mod pressure;
pub mod process;
pub mod signal;
pub mod sock;
pub mod ssh;
pub mod thread;

pub use event::{
    Event, Interest, Lane, Mailbox, QueueGauge, Reactor, ReactorSize, SendError, TimerId, Token,
};
pub use iface::IfaceTable;
