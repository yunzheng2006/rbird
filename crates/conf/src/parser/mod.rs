//! 解析器。

use crate::cli::CliFilter;
use crate::lang::inst::Ea;
use crate::lang::value::{FType, Value};
use crate::{Config, ConfigError};
use rbird_core::{FilterId, ProtoId, TableId};
use std::path::Path;

/// 符号的含义。
#[derive(Clone, Debug)]
pub enum Symbol {
    Proto(ProtoId),
    /// 模板没有编号,值是模板表里的序号。
    Template(u32),
    /// `Program::units` 的下标。
    Function(u32),
    Filter(FilterId),
    Table(TableId),
    Attr(Ea),
    Const(Value<'static>),
    /// 类型与槽号,只在过滤器内部出现。
    Var(FType, u8),
    MplsDomain(u32),
    MplsRange(u32, u32),
}

fn todo_err<T>() -> Result<T, ConfigError> {
    Err(ConfigError {
        file: String::new(),
        line: 0,
        col: 0,
        msg: "Configuration parser not implemented yet".into(),
    })
}

pub fn parse_file(_: &Path, _: Option<&Config>, _: bool) -> Result<Config, ConfigError> {
    todo_err()
}
pub fn parse_cli_filter(_: &Config, _: &str) -> Result<CliFilter, ConfigError> {
    todo_err()
}
pub fn eval_cli(_: &Config, _: &str) -> Result<String, ConfigError> {
    todo_err()
}
