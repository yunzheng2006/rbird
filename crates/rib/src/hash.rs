//! 前缀的哈希。分片选择和表内查找共用一个 64 位值的不同部分。
//!
//! 用带进程随机密钥的 ahash:对端能随意构造前缀和属性,固定常数的哈希会被人刻意凑出
//! 碰撞,或者把前缀全打到同一个分片。密钥不外露,输出的各位互相独立,所以取不同的位
//! 与用两个种子各算一次一样安全。

use rbird_core::Net;

#[derive(Clone, Debug)]
pub(crate) struct Seeds(ahash::RandomState);

impl Seeds {
    pub fn random() -> Self {
        Self(ahash::RandomState::new())
    }
    #[inline]
    pub fn h1(&self, x: u64) -> u64 {
        self.0.hash_one(x)
    }
    #[inline]
    pub fn h2(&self, x: u64, y: u64) -> u64 {
        self.0.hash_one((x, y))
    }
    #[inline]
    pub fn h3(&self, x: u64, y: u64, z: u64) -> u64 {
        self.0.hash_one((x, y, z))
    }
    pub fn net(&self, n: &Net) -> u64 {
        crate::nets::hash_net(self, n)
    }
    /// 分片号。取中间的位:低位给表内寻址,最高 7 位给哈希表的标签,
    /// 同一分片里的键在表内不会扎堆。
    #[inline]
    pub fn shard(hash: u64, shards: usize) -> usize {
        (((hash >> 32) & 0xffff) as usize * shards) >> 16
    }
}
