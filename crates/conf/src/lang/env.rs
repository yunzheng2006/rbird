//! 执行过滤器时的输出口。要向外问的东西(接口、邻居、ROA)在 `rbird_core::FilterEnv`。

use rbird_core::TableId;

/// 日志类别,对应 BIRD 的 `L_INFO`(`print`)和 `L_ERR`(运行时错误,BIRD 对它限速)。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LogClass {
    Info,
    Err,
}

/// 会被很多线程同时调用,**不得阻塞**:只能把文字放进队列。
pub trait Sink: Sync {
    fn log(&self, class: LogClass, msg: &str);
    /// 单元测试用的断言(`bt_assert`)。不收断言的返回假,过滤器按出错处理(与 BIRD 相同)。
    #[doc(hidden)]
    fn assertion(&self, _ok: bool, _line: u32, _text: &str) -> bool {
        false
    }
    /// 一条 ASPA 记录的上游列表。路由表还不支持 ASPA,只有测试实现它。
    #[doc(hidden)]
    fn aspa_providers(&self, _table: TableId, _asn: u32) -> Option<Vec<u32>> {
        None
    }
}

/// 丢掉所有输出。
pub struct Quiet;
impl Sink for Quiet {
    fn log(&self, _: LogClass, _: &str) {}
}
