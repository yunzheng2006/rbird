//! 控制口里要用到配置符号表的片段:`where <表达式>`、`filter <名字>`、`filter { … }`、
//! `eval <表达式>`、`show symbols`。

use crate::lang::program::Program;
use crate::parser;
use crate::{Config, ConfigError, Symbol};
use rbird_core::{FilterEnv, FilterId};
use std::sync::Arc;

/// 临时过滤器。用 `rbird_filter::compile_program(&f.program, f.id)` 得到可执行的。
pub struct CliFilter {
    pub program: Arc<Program>,
    pub id: FilterId,
    /// 片段用掉了多少字节;后面可以接着是别的参数(`where … all`)。
    pub used: usize,
}

/// 解析 `where …`、`filter 名字`、`filter { … }`。`text` 从关键字开始。
pub fn parse_filter(cfg: &Config, text: &str) -> Result<CliFilter, ConfigError> {
    parser::parse_cli_filter(cfg, text)
}

/// `flow4 { … }`、`flow6 { … }`。`text` 从关键字开始;第二项是用掉的字节数。
pub fn parse_flow(
    cfg: &Config,
    text: &str,
) -> Result<(rbird_core::flow::Flow, usize), ConfigError> {
    parser::parse_cli_flow(cfg, text)
}

/// `eval <表达式>`:求值并按 BIRD 的格式给出文字。
/// 运行时错误时 `msg` 以 `runtime error` 开头,后面是细节。
///
/// `env` 现建一份查 ROA 表用的环境。求值在另一个线程里做,环境带着缓存、不能跨线程借用,
/// 所以给的是建法。
pub fn eval<E: FilterEnv>(
    cfg: &Config,
    text: &str,
    env: impl FnOnce() -> E + Send,
) -> Result<String, ConfigError> {
    parser::eval_cli(cfg, text, env)
}

impl Symbol {
    /// `cf_symbol_class_name()`。
    pub fn class_name(&self) -> &'static str {
        match self {
            Symbol::Proto(_) => "protocol",
            Symbol::Template(_) => "protocol template",
            Symbol::Function(_) => "function",
            Symbol::Filter(_) => "filter",
            Symbol::Table(_) => "routing table",
            Symbol::Attr(_) => "custom attribute",
            Symbol::MplsDomain(_) => "MPLS domain",
            Symbol::MplsRange(..) => "MPLS label range",
            Symbol::Const(_) => "constant",
            Symbol::Var(..) => "variable",
        }
    }
}

/// `show symbols` 的次序:BIRD 遍历符号哈希表的次序。
pub fn symbols(cfg: &Config) -> Vec<(&str, &Symbol)> {
    let mut v: Vec<(u32, usize, &str)> = cfg
        .symbol_order
        .iter()
        .enumerate()
        .map(|(i, n)| (hash(n), i, &**n))
        .collect();
    // 同一个桶里后插入的在前;扩容重排会改变桶内次序,那部分不追求一致
    v.sort_by_key(|x| (x.0, std::cmp::Reverse(x.1)));
    v.into_iter()
        .filter_map(|x| Some((x.2, cfg.symbols.get(x.2)?)))
        .collect()
}

/// `cf_hash()`
fn hash(s: &str) -> u32 {
    s.bytes().fold(13 << 24, |h: u32, c| {
        h.wrapping_add(h >> 2)
            .wrapping_add(h >> 5)
            .wrapping_add((c as u32) << 24)
    })
}
