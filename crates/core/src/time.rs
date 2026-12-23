//! 时间。内部一律用单调时钟的微秒数;显示时再换算成墙上时间。

use std::sync::OnceLock;
use std::time::Instant;

/// 进程启动以来的微秒数。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
pub struct BTime(pub i64);

impl BTime {
    pub fn now() -> Self {
        static START: OnceLock<Instant> = OnceLock::new();
        BTime(START.get_or_init(Instant::now).elapsed().as_micros() as i64)
    }
    pub fn from_secs(s: i64) -> Self {
        BTime(s * 1_000_000)
    }
}
