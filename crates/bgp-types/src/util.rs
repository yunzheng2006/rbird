//! 小工具:随机数(计时抖动、测试)和快速哈希。

/// xorshift64*。只用于计时抖动和测试,不用于安全用途。
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 8
    }
    /// `0..n`;`n` 为 0 时返回 0。
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next() % n
        }
    }
}

/// 本进程的哈希状态,密钥每次启动随机。
///
/// 键来自对端(前缀、属性)的表都要用它:固定常数的哈希能被刻意构造出大量碰撞,把查找拖成
/// 逐个比对。选 ahash 是因为快:一条 IPv4 前缀 8.7 ns,标准库的 SipHash 是 39 ns,
/// 不带密钥的乘法哈希是 6.3 ns;180 字节的属性分别是 26、84、45 ns。
pub fn state() -> &'static ahash::RandomState {
    static S: std::sync::OnceLock<ahash::RandomState> = std::sync::OnceLock::new();
    S.get_or_init(ahash::RandomState::new)
}

pub fn hash<T: std::hash::Hash + ?Sized>(v: &T) -> u64 {
    state().hash_one(v)
}
