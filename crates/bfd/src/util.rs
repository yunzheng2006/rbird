//! 小工具:日志级别、随机数、计时堆、计时误差统计。

use rbird_core::time::BTime;

/// 日志级别,字样与 bird 日志里的 `<TRACE>`、`<RMT>` 等对应。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level {
    Debug,
    Trace,
    Info,
    Remote,
    Warn,
    Error,
    Auth,
    Bug,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Debug => "DBG",
            Level::Trace => "TRACE",
            Level::Info => "INFO",
            Level::Remote => "RMT",
            Level::Warn => "WARN",
            Level::Error => "ERR",
            Level::Auth => "AUTH",
            Level::Bug => "BUG",
        }
    }
}

/// 协议的 `debug` 选项里与本模块有关的两项。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Debug {
    pub events: bool,
    pub packets: bool,
}

/// 日志限速(令牌桶),对照 bird 的 `lib/tbf.c` 与 `log_rl()`。
#[derive(Clone, Debug)]
pub struct Tbf {
    rate: u64,
    burst: u64,
    count: u64,
    at: BTime,
    drop: u32,
}

impl Tbf {
    pub fn new(rate: u64, burst: u64) -> Self {
        Tbf {
            rate,
            burst,
            count: 0,
            at: BTime(i64::MIN / 2),
            drop: 0,
        }
    }
    /// 返回要记的内容:正常为原文;刚开始被限时记一次 `...`;之后不记。
    pub fn limit(&mut self, now: BTime, msg: impl FnOnce() -> String) -> Option<String> {
        let delta = now.0.saturating_sub(self.at.0).max(0) as u64;
        self.count =
            (self.count.saturating_add(delta.saturating_mul(self.rate))).min(self.burst << 20);
        self.at = self.at.max(now);
        if self.count < 1_000_000 {
            self.drop = self.drop.saturating_add(1);
            return (self.drop == 1).then(|| "...".into());
        }
        self.count -= 1_000_000;
        self.drop = 0;
        Some(msg())
    }
    /// 上一条是否被限掉(同一件事的后续几行据此决定记不记)。
    pub fn dropping(&self) -> bool {
        self.drop > 0
    }
}

/// 伪随机数(splitmix64)。种子由外面给,测试可重放。
#[derive(Clone, Debug)]
pub struct Rng(pub u64);

impl Rng {
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }
    /// `0..n`;`n` 为 0 时返回 0。
    pub fn below(&mut self, n: u32) -> u32 {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as u32
        }
    }
}

/// 可改期的计时堆。容量在创建时一次分配好,之后不再分配。
#[derive(Debug)]
pub struct TimerHeap {
    heap: Vec<(BTime, u32)>,
    pos: Vec<u32>,
}

const NONE: u32 = u32::MAX;

impl TimerHeap {
    /// `n`:计时器个数,编号 `0..n`。
    pub fn new(n: usize) -> Self {
        TimerHeap {
            heap: Vec::with_capacity(n),
            pos: vec![NONE; n],
        }
    }

    pub fn first(&self) -> Option<(BTime, u32)> {
        self.heap.first().copied()
    }

    pub fn get(&self, id: u32) -> Option<BTime> {
        let p = *self.pos.get(id as usize)?;
        self.heap.get(p as usize).map(|e| e.0)
    }

    pub fn set(&mut self, id: u32, when: BTime) {
        let Some(&p) = self.pos.get(id as usize) else {
            return;
        };
        let i = if p == NONE {
            self.heap.push((when, id));
            self.pos[id as usize] = self.heap.len() as u32 - 1;
            self.heap.len() - 1
        } else {
            self.heap[p as usize].0 = when;
            p as usize
        };
        let i = self.up(i);
        self.down(i);
    }

    pub fn stop(&mut self, id: u32) {
        let Some(&p) = self.pos.get(id as usize).filter(|p| **p != NONE) else {
            return;
        };
        let p = p as usize;
        self.swap(p, self.heap.len() - 1);
        self.heap.pop();
        self.pos[id as usize] = NONE;
        if p < self.heap.len() {
            let i = self.up(p);
            self.down(i);
        }
    }

    fn swap(&mut self, a: usize, b: usize) {
        self.heap.swap(a, b);
        self.pos[self.heap[a].1 as usize] = a as u32;
        self.pos[self.heap[b].1 as usize] = b as u32;
    }
    fn up(&mut self, mut i: usize) -> usize {
        while i > 0 && self.heap[i] < self.heap[(i - 1) / 2] {
            self.swap(i, (i - 1) / 2);
            i = (i - 1) / 2;
        }
        i
    }
    fn down(&mut self, mut i: usize) {
        loop {
            let mut m = i;
            for c in [2 * i + 1, 2 * i + 2] {
                if c < self.heap.len() && self.heap[c] < self.heap[m] {
                    m = c;
                }
            }
            if m == i {
                return;
            }
            self.swap(i, m);
            i = m;
        }
    }
}

/// 计时误差:计时器实际处理的时刻比应到时刻晚多少。
///
/// 第 `i` 格是 `[2^i, 2^(i+1))` 微秒(第 0 格含 0)。固定大小,可以一直开着。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Lateness {
    pub buckets: [u64; 32],
    pub count: u64,
    pub max_us: i64,
}

impl Lateness {
    pub fn add(&mut self, us: i64) {
        let us = us.max(0);
        let b = (64 - (us as u64 | 1).leading_zeros() as usize - 1).min(31);
        self.buckets[b] += 1;
        self.count += 1;
        self.max_us = self.max_us.max(us);
    }

    /// 至少 `q`(0–1)的样本不超过返回值(微秒,取所在格的上界)。
    pub fn quantile(&self, q: f64) -> i64 {
        let want = (self.count as f64 * q).ceil() as u64;
        let mut n = 0;
        for (i, b) in self.buckets.iter().enumerate() {
            n += b;
            if n >= want {
                return ((2i64 << i) - 1).min(self.max_us);
            }
        }
        self.max_us
    }
}

/// bird 的 `%t`:`<秒>.<毫秒>`,整体宽度 `width`(0 为不补)。
pub fn fmt_time(us: i64, width: usize) -> String {
    let w = width.saturating_sub(4);
    format!("{:>w$}.{:03}", us / 1_000_000, us % 1_000_000 / 1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heap_matches_sorted_model() {
        let mut r = Rng(7);
        let mut h = TimerHeap::new(50);
        let mut model = std::collections::BTreeMap::new();
        for _ in 0..20_000 {
            let id = r.below(50);
            if r.below(3) == 0 {
                h.stop(id);
                model.remove(&id);
            } else {
                let t = BTime(r.below(1000) as i64);
                h.set(id, t);
                model.insert(id, t);
            }
            assert_eq!(h.first().map(|x| x.0), model.values().min().copied());
            assert_eq!(h.get(id), model.get(&id).copied());
        }
    }

    #[test]
    fn time_format() {
        assert_eq!(fmt_time(5_000_000, 7), "  5.000");
        assert_eq!(fmt_time(1_234_567, 0), "1.234");
        assert_eq!(fmt_time(1_000_000_000, 6), "1000.000");
    }

    #[test]
    fn lateness() {
        let mut l = Lateness::default();
        for i in 0..100 {
            l.add(i);
        }
        assert_eq!(l.max_us, 99);
        assert!(l.quantile(0.5) >= 49);
    }
}
