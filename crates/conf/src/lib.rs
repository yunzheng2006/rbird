//! BIRD 2.17.5 配置的解析与语义检查,以及过滤器语言本身(语法树、字节码、执行)。
//!
//! 入口是 [`parse`] / [`parse_with`],结果是 [`Config`]。可执行的过滤器由 `rbird-filter` 给出。

pub mod cli;
pub mod config;
pub mod diff;
pub mod iface;
pub mod lang;
pub(crate) mod parser;
pub mod sources;
#[doc(hidden)]
pub mod testing;

pub use config::*;
pub use parser::{custom_attr_name, Symbol};
pub use sources::Sources;
use std::path::Path;

/// 配置错误。显示格式与 BIRD 相同:`文件:行:列 说明`。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ConfigError {
    pub file: String,
    /// 0 表示与具体位置无关(例如主配置文件打不开)。
    pub line: u32,
    pub col: u32,
    pub msg: String,
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.line == 0 {
            return f.write_str(&self.msg);
        }
        write!(f, "{}:{}:{} {}", self.file, self.line, self.col, self.msg)
    }
}
impl std::error::Error for ConfigError {}

/// 解析第一份配置。
pub fn parse(path: impl AsRef<Path>) -> Result<Config, ConfigError> {
    parse_with(path, None)
}

/// 重配置时用:`prev` 里同名的协议、通道、路由表沿用原来的编号,
/// 内容没变的大集合也直接共用,新旧两份同时在内存里时不会翻倍。
pub fn parse_with(path: impl AsRef<Path>, prev: Option<&Config>) -> Result<Config, ConfigError> {
    parser::parse_file(path.as_ref(), prev, false)
}

/// 解析内存里的文字。`name` 用于报错,`include` 的相对路径也以它为准。
pub fn parse_text(
    name: &str,
    text: impl Into<Vec<u8>>,
    prev: Option<&Config>,
) -> Result<Config, ConfigError> {
    parser::parse_text(name, text.into(), prev, false)
}

/// 从存档重新解析,完全不碰磁盘。存档里没有的文件按打不开报错;
/// 报错里的文件名和行号与直接解析时相同。
pub fn parse_sources(s: &Sources, prev: Option<&Config>) -> Result<Config, ConfigError> {
    parser::parse_sources(s, prev)
}
