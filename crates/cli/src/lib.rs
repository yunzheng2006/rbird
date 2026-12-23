//! 控制口:协议的收发格式(`session`)、命令解析(`command`)、通用输出格式(`fmt`)。
//! 与官方 2.17.5 的 `birdc` 逐字兼容。这里不碰套接字,也不执行命令。

pub mod command;
pub mod fmt;
pub mod session;

pub use command::{parse, Command, MplsSym, SymClass, SymTab};
pub use session::Session;

/// 对外报的版本。上层系统按它判断是不是需要的那个 BIRD。
pub const VERSION: &str = "2.17.5";
