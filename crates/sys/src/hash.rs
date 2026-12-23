//! 简单快速的乘法散列。

use std::hash::Hasher;

/// **只用于进程内部的编号和内核里已有的前缀**:常数固定,谁能挑选键谁就能凑出碰撞,
/// 所以键由对端直接决定的地方不许用。
#[derive(Default)]
pub(crate) struct FastHasher(u64);
impl Hasher for FastHasher {
    fn finish(&self) -> u64 {
        self.0 ^ (self.0 >> 32)
    }
    fn write(&mut self, b: &[u8]) {
        for x in b {
            self.write_u64((*x).into());
        }
    }
    fn write_u8(&mut self, v: u8) {
        self.write_u64(v.into());
    }
    fn write_u32(&mut self, v: u32) {
        self.write_u64(v.into());
    }
    fn write_u64(&mut self, v: u64) {
        self.0 = (self.0.rotate_left(23) ^ v).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
}
