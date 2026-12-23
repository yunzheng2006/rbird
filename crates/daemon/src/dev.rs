//! 接口编号 → 套接字要绑定的设备名。全仓只有这一处,别处不要自己查。
//!
//! 同一个错出过两次:设备找不到时当成"没配",套接字就不绑定,别的 VRF 的报文和连接也收得到。
//! 所以"没配"和"配了但找不到"在返回类型上分开,调用方必须处理后者。

use rbird_core::{IfIndex, Iface};
use std::io;
use std::sync::Arc;

/// `Ok(None)`:没配(编号 0),不绑定。配了但现在没有这个设备是错误(ENODEV,与内核绑定
/// 不存在的设备时相同),这时不得打开套接字。
pub fn device(ix: IfIndex, ifs: &[Arc<Iface>]) -> io::Result<Option<String>> {
    if ix.0 == 0 {
        return Ok(None);
    }
    match ifs.iter().find(|i| i.index == ix) {
        Some(i) => Ok(Some(i.name.clone())),
        None => Err(io::Error::from_raw_os_error(ENODEV)),
    }
}

pub const ENODEV: i32 = 19;

/// 只用来显示。绑定套接字用 [`device`]。
pub fn shown_name(ix: Option<IfIndex>, ifs: &[Arc<Iface>]) -> &str {
    let hit = ix.and_then(|ix| ifs.iter().find(|i| i.index == ix));
    hit.map_or("---", |i| &i.name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_device_is_not_the_same_as_none() {
        assert_eq!(device(IfIndex(0), &[]).unwrap(), None);
        for i in [7, u32::MAX] {
            let e = device(IfIndex(i), &[]).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(ENODEV));
        }
    }
}
