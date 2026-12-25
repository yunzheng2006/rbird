//! 过滤器求值计数(仅 `eval-count` 特性下编入)。
//!
//! 计三种:
//! - `eval`: 真正从头执行字节码
//! - `memo_hit`: 沿用了上次的缓存结果
//! - `trivial`: ACCEPT/REJECT 常量过滤器,不走字节码也不走缓存
//!
//! configure 完成后由上层读出并清零;日志里写明次数,
//! 便于看清 rbird 快在哪(全算、合并算、还是大量命中缓存)。

use std::sync::atomic::{AtomicU64, Ordering};

static EVAL: AtomicU64 = AtomicU64::new(0);
static MEMO_HIT: AtomicU64 = AtomicU64::new(0);
static TRIVIAL: AtomicU64 = AtomicU64::new(0);

/// 记一次真正的字节码执行。
#[inline]
pub fn count_eval() {
    EVAL.fetch_add(1, Ordering::Relaxed);
}

/// 记一次缓存命中(沿用上次结果)。
#[inline]
pub fn count_memo_hit() {
    MEMO_HIT.fetch_add(1, Ordering::Relaxed);
}

/// 记一次常量过滤器(ACCEPT/REJECT)。
#[inline]
pub fn count_trivial() {
    TRIVIAL.fetch_add(1, Ordering::Relaxed);
}

/// 读出并清零。返回 `(eval, memo_hit, trivial)`。
pub fn take() -> (u64, u64, u64) {
    let e = EVAL.swap(0, Ordering::Relaxed);
    let m = MEMO_HIT.swap(0, Ordering::Relaxed);
    let t = TRIVIAL.swap(0, Ordering::Relaxed);
    (e, m, t)
}
