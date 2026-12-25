//! 过滤器语言:值、集合、语法树、字节码、执行。解析期求值和运行时用的是同一套。

mod clue;
pub mod env;
#[cfg(feature = "eval-count")]
pub mod eval_count;
pub mod exec;
pub mod flow;
pub mod inst;
mod memo;
pub mod net;
pub mod ops;
mod opt;
pub mod program;
pub mod set;
pub mod trie;
pub mod value;

/// 路径掩码里已经定下来的一项。
pub type MaskPart = rbird_bgp_types::aspath::MaskItem<std::sync::Arc<set::Set>>;
