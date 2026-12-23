//! BGP 数据的底层函数,过滤器、路由表、控制口和 BGP 协议共用。只依赖 `rbird-core`。

pub mod af;
pub mod aspath;
pub mod attr;
pub mod community;
pub mod select;
pub mod util;

pub use af::{Af, AfDesc};
