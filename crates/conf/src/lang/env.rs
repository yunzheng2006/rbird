//! 过滤器运行时要向外问的东西。

use rbird_core::{IfIndex, Net, ProtoId, TableId};
use std::net::IpAddr;
use std::sync::Arc;

/// 日志类别,对应 BIRD 的 `L_INFO`、`L_ERR`。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LogClass {
    Info,
    Err,
}

/// `ROA_*`。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Roa {
    Unknown = 0,
    Valid = 1,
    Invalid = 2,
}

/// 由装配层实现。会被很多线程同时调用,**不得阻塞、不得做 I/O**;`log` 只能把文字放进队列。
///
/// 协议名先查配置里的名字表,查不到(动态 BGP 会话)才问这里。
pub trait FilterEnv: Send + Sync {
    fn proto_name(&self, id: ProtoId) -> Option<Arc<str>>;
    fn iface_name(&self, i: IfIndex) -> Option<Arc<str>>;
    fn iface_by_name(&self, name: &str) -> Option<IfIndex>;
    /// 给 `gw` 赋值时找出接口(`neigh_find`)。`proto` 是路由的来源协议;
    /// `iface` 只在链路本地地址或 `onlink` 时给出。
    /// 地址不可达或是本机地址时返回 `None`。
    fn neighbor(
        &self,
        proto: ProtoId,
        ip: IpAddr,
        iface: Option<IfIndex>,
        onlink: bool,
    ) -> Option<IfIndex>;
    /// 在 ROA 表里查(`net_roa_check`)。`net` 与表的地址族保证一致。
    fn roa_check(&self, table: TableId, net: &Net, asn: u32) -> Roa;
    /// 一条 ASPA 记录的上游列表;没有记录返回 `None`。目前没有表支持 ASPA。
    fn aspa_providers(&self, _table: TableId, _asn: u32) -> Option<Vec<u32>> {
        None
    }
    fn log(&self, class: LogClass, msg: &str);
    /// 单元测试用的断言(`bt_assert`)。
    #[doc(hidden)]
    fn assertion(&self, _ok: bool, _line: u32, _text: &str) {}
}
