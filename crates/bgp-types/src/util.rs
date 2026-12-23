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

/// 表键用的哈希。键来自对端时最多让查找变慢,而待发队列本身有上限(路由表大小)。
#[derive(Clone, Copy, Default)]
pub struct Hasher(u64);

impl Hasher {
    #[inline]
    fn mix(&mut self, v: u64) {
        let m = (self.0 ^ v) as u128 * 0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835u128;
        self.0 = (m >> 64) as u64 ^ m as u64;
    }
}

impl std::hash::Hasher for Hasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, b: &[u8]) {
        let (c, r) = b.as_chunks::<8>();
        for x in c {
            self.mix(u64::from_le_bytes(*x));
        }
        let mut last = [0u8; 8];
        last[..r.len()].copy_from_slice(r);
        self.mix(u64::from_le_bytes(last) ^ (b.len() as u64) << 56);
    }
    fn write_u8(&mut self, v: u8) {
        self.mix(v as u64)
    }
    fn write_u16(&mut self, v: u16) {
        self.mix(v as u64)
    }
    fn write_u32(&mut self, v: u32) {
        self.mix(v as u64)
    }
    fn write_u64(&mut self, v: u64) {
        self.mix(v)
    }
    fn write_usize(&mut self, v: usize) {
        self.mix(v as u64)
    }
}

pub fn hash<T: std::hash::Hash + ?Sized>(v: &T) -> u64 {
    let mut h = Hasher(0x51_7c_c1_b7_27_22_0a_95);
    v.hash(&mut h);
    std::hash::Hasher::finish(&h)
}
