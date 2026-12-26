//! 过载与内存保护的公共部分(`docs/DESIGN.md` 第 5 节):压力级别、内存记账、排队时延。
//!
//! 监视线程写,其余线程无锁读。阈值判断和升降级策略不在这里。

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicU8};
use std::sync::atomic::{Ordering::AcqRel, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};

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

/// 监视线程平静时睡着,出了这几种事由当事的线程叫醒它:消息排队太久,记账的内存变了很多。
#[derive(Default)]
pub struct Alarm {
    /// 监视线程睡下了,还没人叫过。
    armed: AtomicBool,
    /// 排队多久要叫,微秒。0 是还没设。
    delay: AtomicU32,
    /// 内存变化多少字节要叫,以及上次看过之后已经变了多少。
    step: AtomicI64,
    moved: AtomicI64,
    wake: OnceLock<Box<dyn Fn() + Send + Sync>>,
}

impl std::fmt::Debug for Alarm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Alarm").finish_non_exhaustive()
    }
}

impl Alarm {
    /// `wake` 会在任何线程上调用,不能等。
    pub fn connect(&self, delay_us: u32, wake: Box<dyn Fn() + Send + Sync>) {
        if self.wake.set(wake).is_ok() {
            self.delay.store(delay_us.max(1), Relaxed);
        }
    }
    /// 监视线程要睡了。之后必须把各项再看一遍才能真睡:在这之前发生的不会叫。
    pub fn arm(&self) {
        // 读改写才能看到先来叫过的线程之前写下的数
        self.armed.swap(true, AcqRel);
    }
    /// 叫醒;返回它刚才是不是睡着。
    pub fn ring(&self) -> bool {
        let slept = self.armed.swap(false, AcqRel);
        if let (true, Some(w)) = (slept, self.wake.get()) {
            w();
        }
        slept
    }
    /// 报告一次排队时延。要在时延已经记到监视线程看得见的地方之后调。
    #[inline]
    pub fn delayed(&self, us: i64) {
        let d = self.delay.load(Relaxed);
        if d != 0 && us >= i64::from(d) {
            self.ring();
        }
    }
    fn moved(&self, d: i64) {
        let n = self.moved.fetch_add(d, Relaxed) + d;
        let step = self.step.load(Relaxed);
        if step != 0 && n.abs() >= step {
            self.ring();
        }
    }
    /// 上次看过之后变了多少;从头计,之后每变 `step` 叫一次。
    pub fn take_moved(&self, step: i64) -> i64 {
        self.step.store(step, Relaxed);
        self.moved.swap(0, Relaxed)
    }
    /// 变化是不是已经够叫一次了。
    pub fn has_moved(&self) -> bool {
        self.moved.load(Relaxed).abs() >= self.step.load(Relaxed).max(1)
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
    /// 批量至少按哪一级收小(保守模式)。和真实的级别分开放:限速、拒收、丢弃和给人看的级别都不看它。
    floor: AtomicU8,
    /// 上次取走之后见过的最长排队时延,微秒。
    max_delay_us: AtomicU32,
    accounts: Mutex<Vec<(Arc<str>, Weak<MemAccount>)>>,
    alarm: Arc<Alarm>,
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
    /// 此刻内存和 CPU 各自的级别,压力一过马上就低下来。只给放慢读取、放慢完整下发用:
    /// 反复快慢没有代价,而多慢一秒,压着没做的就晚补齐一秒。别的动作看 [`level`](Self::level)。
    #[inline]
    pub fn now(&self) -> (PressureLevel, PressureLevel) {
        let v = self.now.load(Relaxed);
        (
            PressureLevel::from_u8(v & 15),
            PressureLevel::from_u8(v >> 4),
        )
    }
    /// 定批量大小用的级别:真实的 `real`,但不低于保守模式要求的。只给批量用,别的动作直接看真实级别。
    #[inline]
    pub fn sizing(&self, real: PressureLevel) -> PressureLevel {
        real.max(PressureLevel::from_u8(self.floor.load(Relaxed)))
    }
    pub fn set_floor(&self, l: PressureLevel) {
        self.floor.store(l as u8, Relaxed);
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
        self.alarm.delayed(us.into());
    }
    pub fn alarm(&self) -> &Arc<Alarm> {
        &self.alarm
    }
    /// 监视线程取走并清零。
    pub fn take_max_delay(&self) -> u32 {
        self.max_delay_us.swap(0, Relaxed)
    }

    /// 登记一本账,名字给人看(`rib shard 3`、`bgp peer1`)。账本释放后自动消失。
    pub fn account(&self, name: impl Into<Arc<str>>) -> Arc<MemAccount> {
        let a = Arc::new(MemAccount {
            alarm: self.alarm.clone(),
            ..Default::default()
        });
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
    alarm: Arc<Alarm>,
}

impl MemAccount {
    pub fn add(&self, bytes: usize) {
        self.used.fetch_add(bytes as i64, Relaxed);
        self.alarm.moved(bytes as i64);
        self.total.fetch_add(bytes as u64, Relaxed);
    }
    pub fn sub(&self, bytes: usize) {
        self.used.fetch_sub(bytes as i64, Relaxed);
        self.alarm.moved(-(bytes as i64));
    }
    /// 只有一个写者时可以自己算好总数,隔一阵直接写入,比逐次加减便宜。
    pub fn store(&self, bytes: usize) {
        let old = self.used.swap(bytes as i64, Relaxed);
        self.alarm.moved(bytes as i64 - old);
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
    fn the_floor_only_changes_sizing() {
        use PressureLevel::*;
        let p = Pressure::default();
        for l in [Normal, Elevated, High, Critical] {
            assert_eq!(p.sizing(l), l, "没设时就是真实级别");
        }
        p.set_floor(Elevated);
        assert_eq!(p.sizing(Normal), Elevated);
        assert_eq!(p.sizing(Critical), Critical, "真实的更高就按真实的");
        assert_eq!(
            (p.level(), p.parts(), p.now()),
            (Normal, (Normal, Normal), (Normal, Normal))
        );
        p.set_floor(Normal);
        assert_eq!(p.sizing(Normal), Normal);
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
    fn alarm_rings_once_per_sleep() {
        let p = Pressure::default();
        let n = Arc::new(AtomicU32::new(0));
        let m = n.clone();
        let rung = || n.swap(0, Relaxed);
        // 没接上之前随便报
        p.report_delay(1_000_000);
        let wake = move || {
            m.fetch_add(1, Relaxed);
        };
        p.alarm().connect(50_000, Box::new(wake));
        p.report_delay(60_000);
        assert_eq!(rung(), 0, "醒着的时候不叫");
        p.alarm().arm();
        p.report_delay(49_999);
        assert_eq!(rung(), 0);
        p.report_delay(50_000);
        p.report_delay(70_000);
        assert_eq!(rung(), 1);
        // 内存:涨和跌都算,来回抵消的不算
        let a = p.account("a");
        p.alarm().take_moved(1000);
        p.alarm().arm();
        a.store(900);
        a.store(100);
        a.add(800);
        assert!(rung() == 0 && !p.alarm().has_moved());
        a.add(100);
        assert!(rung() == 1 && p.alarm().has_moved());
        assert_eq!(p.alarm().take_moved(1000), 1000);
        p.alarm().arm();
        a.sub(1000);
        assert_eq!(rung(), 1);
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
