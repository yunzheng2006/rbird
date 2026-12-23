//! 只给测试用:跑 BIRD 自带的过滤器测试(`bt_test_suite` / `bt_test_same`)。

use crate::lang::net::FNet;
use crate::{parser, Config, ConfigError};
use rbird_core::TableId;
use std::path::Path;

#[derive(Default, Debug, Clone)]
pub struct TestData {
    /// (函数的代码下标, 函数名, 说明)
    pub suites: Vec<(u32, String, String)>,
    /// (函数, 函数, 期望是否相同)
    pub same: Vec<(u32, u32, bool)>,
    /// 路由表不支持的类型的静态路由:(表, 前缀, ASPA 上游)。
    pub nets: Vec<(TableId, FNet, Vec<u32>)>,
}

/// 放行 flowspec、SADR、ASPA 表的解析。
pub fn parse_lenient(path: impl AsRef<Path>) -> Result<Config, ConfigError> {
    parser::parse_file(path.as_ref(), None, true)
}

/// 不整理字节码(不内联、不分地址族)。与正常解析的结果对照用。
pub fn parse_plain(name: &str, text: &str) -> Result<Config, ConfigError> {
    parser::parse_plain(name, text)
}
