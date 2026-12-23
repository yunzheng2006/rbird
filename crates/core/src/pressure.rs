//! 过载与内存保护的公共部分(`docs/DESIGN.md` 第 5 节):压力级别、内存记账、排队时延。
//!
//! 监视线程写,其余线程无锁读。阈值判断和升降级策略不在这里。

use std::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, AtomicU8, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError, Weak};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
#[repr(u8)]
pub enum PressureLevel {
    #[default]
    Normal = 0,
    /// 约 70%:完整下发、重载、遍历改成小步慢走;归还空闲内存;批量改小。
    Elevated = 1,
    /// 约 85%:限速读取 eBGP;遍历再放慢。
    High = 2,
    /// 约 95%:读取 eBGP 放到最慢。缺省到此为止,不拒收、不丢弃;打开了才会。
    Critical = 3,
}

impl PressureLevel {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Normal,
            1 => Self::Elevated,
            2 => Self::High,
            _ => Self::Critical,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Elevated => "elevated",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// 当前压力。整个进程一份,`Arc` 传给需要的模块。
#[derive(Debug, Default)]
pub struct Pressure {
    level: AtomicU8,
    /// 最近一次采样的级别,没有降级延时。低四位是内存,高四位是 CPU。
    now: AtomicU8,
    mem: AtomicU8,
    cpu: AtomicU8,
    /// 上次取走之后见过的最长排队时延,微秒。
    max_delay_us: AtomicU32,
    accounts: Mutex<Vec<(Arc<str>, Weak<MemAccount>)>>,
}

impl Pressure {
    /// 热路径上随便读:一次普通内存读取。
    #[inline]
    pub fn level(&self) -> PressureLevel {
        PressureLevel::from_u8(self.level.load(Relaxed))
    }
    /// 内存和 CPU 各自的级别;丢弃路由只看内存。
    pub fn parts(&self) -> (PressureLevel, PressureLevel) {
        let g = |a: &AtomicU8| PressureLevel::from_u8(a.load(Relaxed));
        (g(&self.mem), g(&self.cpu))
    }
    /// 此刻内存和 CPU 各自的级别,压力一过马上就低下来。只给放慢读取用:反复快慢没有代价,
    /// 而多慢一秒,压着没读的就晚补齐一秒。别的动作看 [`level`](Self::level)。
    #[inline]
    pub fn now(&self) -> (PressureLevel, PressureLevel) {
        let v = self.now.load(Relaxed);
        (
            PressureLevel::from_u8(v & 15),
            PressureLevel::from_u8(v >> 4),
        )
    }
    /// 只由监视线程调用,每次采样都调。
    pub fn set_now(&self, mem: PressureLevel, cpu: PressureLevel) {
        self.now.store(mem as u8 | (cpu as u8) << 4, Relaxed);
    }
    /// 只由监视线程调用。总级别取两者中高的。
    pub fn set(&self, mem: PressureLevel, cpu: PressureLevel) {
        self.mem.store(mem as u8, Relaxed);
        self.cpu.store(cpu as u8, Relaxed);
        self.level.store(mem.max(cpu) as u8, Relaxed);
    }

    /// 各队列的消费者报告"消息从进队到处理"花了多久。
    #[inline]
    pub fn report_delay(&self, us: u32) {
        // 先读:绝大多数时候不用写,避免争抢缓存行
        if us > self.max_delay_us.load(Relaxed) {
            self.max_delay_us.fetch_max(us, Relaxed);
        }
    }
    /// 监视线程取走并清零。
    pub fn take_max_delay(&self) -> u32 {
        self.max_delay_us.swap(0, Relaxed)
    }

    /// 登记一本账,名字给人看(`rib shard 3`、`bgp peer1`)。账本释放后自动消失。
    pub fn account(&self, name: impl Into<Arc<str>>) -> Arc<MemAccount> {
        let a = Arc::new(MemAccount::default());
        let mut g = self.accounts.lock().unwrap_or_else(PoisonError::into_inner);
        g.retain(|(_, w)| w.strong_count() > 0);
        g.push((name.into(), Arc::downgrade(&a)));
        a
    }
    pub fn accounts(&self) -> Vec<(Arc<str>, usize)> {
        let g = self.accounts.lock().unwrap_or_else(PoisonError::into_inner);
        g.iter()
            .filter_map(|(n, w)| Some((n.clone(), w.upgrade()?.used())))
            .collect()
    }
}

/// 一本内存账:字节数,允许多线程加减。
#[derive(Debug, Default)]
pub struct MemAccount {
    used: AtomicI64,
    /// 累计申请量,看增长速度用。
    total: AtomicU64,
}

impl MemAccount {
    pub fn add(&self, bytes: usize) {
        self.used.fetch_add(bytes as i64, Relaxed);
        self.total.fetch_add(bytes as u64, Relaxed);
    }
    pub fn sub(&self, bytes: usize) {
        self.used.fetch_sub(bytes as i64, Relaxed);
    }
    /// 只有一个写者时可以自己算好总数,隔一阵直接写入,比逐次加减便宜。
    pub fn store(&self, bytes: usize) {
        self.used.store(bytes as i64, Relaxed);
    }
    pub fn used(&self) -> usize {
        self.used.load(Relaxed).max(0) as usize
    }
    pub fn total(&self) -> u64 {
        self.total.load(Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn momentary_levels_are_kept_apart() {
        use PressureLevel::*;
        let p = Pressure::default();
        assert_eq!(p.now(), (Normal, Normal));
        for m in [Normal, Elevated, High, Critical] {
            for c in [Normal, Elevated, High, Critical] {
                p.set_now(m, c);
                assert_eq!(p.now(), (m, c));
            }
        }
        assert_eq!(p.level(), Normal, "两套互不影响");
    }

    #[test]
    fn level_is_max_of_parts() {
        let p = Pressure::default();
        assert_eq!(p.level(), PressureLevel::Normal);
        p.set(PressureLevel::Elevated, PressureLevel::High);
        assert_eq!(p.level(), PressureLevel::High);
        assert_eq!(p.parts().0, PressureLevel::Elevated);
    }

    #[test]
    fn accounts_vanish_with_owner() {
        let p = Pressure::default();
        let a = p.account("a");
        a.add(10);
        a.sub(4);
        {
            let _b = p.account("b");
            assert_eq!(p.accounts().len(), 2);
        }
        assert_eq!(p.accounts(), vec![(Arc::from("a"), 6)]);
        p.report_delay(5);
        p.report_delay(3);
        assert_eq!((p.take_max_delay(), p.take_max_delay()), (5, 0));
    }
}
