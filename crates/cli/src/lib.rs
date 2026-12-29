//! 控制口:协议的收发格式(`session`)、命令解析(`command`)、通用输出格式(`fmt`)。
//! 与官方 2.17.5 的 `birdc` 逐字兼容。这里不碰套接字,也不执行命令。

pub mod command;
pub mod fmt;
pub mod session;

pub use command::{parse, Command, MplsSym, SymClass, SymTab};
pub use session::Session;

/// 对外报的版本。上层系统按它判断是不是需要的那个 BIRD。
pub const VERSION: &str = "2.17.5";
/// 自己的版本,取自工作区的 `Cargo.toml`。
pub const OWN_VERSION: &str = env!("CARGO_PKG_VERSION");
/// 是哪个提交编的:编译时环境变量 `RBIRD_COMMIT`(短号),没给就是 `unknown`。
/// 不自己去问 git,也不记编译时刻:同样的源码和环境变量要编出一模一样的程序。
pub const COMMIT: &str = match option_env!("RBIRD_COMMIT") {
    Some(c) if !c.is_empty() => c,
    _ => "unknown",
};
