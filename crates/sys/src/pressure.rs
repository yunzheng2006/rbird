//! 压力判定(设计文档 5.2):读 cgroup / 系统的内存与 PSI,加上各线程的排队时延,算出级别。
//!
//! `Sampler` 只负责取数,`judge_*` 是纯函数,`Hysteresis` 管升降级的时机;
//! 监视线程由守护进程起,把结果写进全局原子量。

use rbird_core::pressure::PressureLevel as Level;
use rbird_core::time::BTime;
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

/// 级别由什么引起,写日志和命令输出用。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Reason {
    #[default]
    None,
    /// 用量接近上限。
    Memory,
    /// 内存 PSI:有线程在等内存。
    MemoryStall,
    /// 正在大量换页。
    Swap,
    /// 消息排队太久。
    Queue,
    /// CPU PSI 高,同时已有排队。
    CpuStall,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::None => "none",
            Reason::Memory => "memory usage",
            Reason::MemoryStall => "memory stall",
            Reason::Swap => "swapping",
            Reason::Queue => "queueing delay",
            Reason::CpuStall => "cpu stall",
        }
    }
}

/// 一次采样。比例都是千分数。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Sample {
    /// 生效的内存上限(字节)。
    pub limit: u64,
    /// 本进程常驻加换出。
    pub used: u64,
    /// 所在 cgroup 的工作集(扣掉可直接回收的文件缓存)及其上限;没有上限时为 0。
    pub cg_used: u64,
    pub cg_limit: u64,
    /// 上一个采样间隔里,至少一个 / 全部线程在等内存的时间比例。
    pub mem_some: u32,
    pub mem_full: u32,
    pub cpu_some: u32,
    /// 每秒换入换出的页数。
    pub swap_rate: u64,
    /// 各线程排队时延里最长的(微秒)。
    pub queue_delay: i64,
}

/// 阈值。来自 `rbird.limits`,默认值见 `Default`。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Thresholds {
    /// 用量占上限的千分数:偏高、高、危急。
    pub memory: [u32; 3],
    /// 离上限不到这么多字节就算危急,不管占了几成(见 [`Thresholds::gap`])。
    pub reserve: u64,
    /// 内存 PSI some:偏高;full:高。
    pub mem_some: u32,
    pub mem_full: u32,
    /// 每秒换页数:偏高、高。
    pub swap: [u64; 2],
    /// 排队时延(微秒):偏高、高。CPU 不够不会判成危急:丢路由省不出多少 CPU。
    pub queue_delay: [i64; 2],
    pub cpu_some: u32,
    /// 降一级之前要连续低于当前级别这么久(微秒)。
    pub hold: i64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            memory: [700, 850, 950],
            reserve: 16 << 20,
            mem_some: 100,
            mem_full: 100,
            swap: [1_000, 10_000],
            queue_delay: [200_000, 1_000_000],
            cpu_some: 500,
            hold: 10_000_000,
        }
    }
}

/// 支持的最小内存上限。再小的话,空进程、在途数据和给它们留的余量就占去了大半,限速救不了。
pub const MIN_LIMIT: u64 = 64 << 20;

impl Thresholds {
    /// 离 `limit` 不到多少字节算危急。放慢读取之前已经收下、正在处理的数据还要占内存,
    /// 占多少与上限大小无关,所以小机器上只按比例留不够。
    ///
    /// 缺省 16 MB 的依据:五路会话塞满前缀、不限速地改路由,在途数据实测最多 13.7 MB。
    /// 上限低于 [`MIN_LIMIT`] 时最多留四分之一,不然一起动就是危急。
    pub fn gap(&self, limit: u64) -> u64 {
        self.reserve.min(limit / 4)
    }
}

/// 某一方面的级别及其原因。
pub type Verdict = (Level, Reason);

const CALM: Verdict = (Level::Normal, Reason::None);

/// 只看这一次采样,内存该是什么级别。
pub fn judge_memory(s: &Sample, t: &Thresholds) -> Verdict {
    let mut best = CALM;
    let mut raise = |l: Level, r: Reason| {
        if l > best.0 {
            best = (l, r);
        }
    };
    let usage = permille(s.used, s.limit).max(permille(s.cg_used, s.cg_limit));
    for (th, l) in t
        .memory
        .iter()
        .zip([Level::Elevated, Level::High, Level::Critical])
    {
        if usage >= *th {
            raise(l, Reason::Memory);
        }
    }
    let near = |used: u64, limit: u64| limit > 0 && limit.saturating_sub(used) < t.gap(limit);
    if near(s.used, s.limit) || near(s.cg_used, s.cg_limit) {
        raise(Level::Critical, Reason::Memory);
    }
    if s.mem_full >= t.mem_full {
        raise(Level::High, Reason::MemoryStall);
    } else if s.mem_some >= t.mem_some {
        raise(Level::Elevated, Reason::MemoryStall);
    }
    for (th, l) in t.swap.iter().zip([Level::Elevated, Level::High]) {
        if s.swap_rate >= *th {
            raise(l, Reason::Swap);
        }
    }
    best
}

/// 只看这一次采样,CPU 该是什么级别。
pub fn judge_cpu(s: &Sample, t: &Thresholds) -> Verdict {
    let mut best = CALM;
    for (th, l) in t.queue_delay.iter().zip([Level::Elevated, Level::High]) {
        if s.queue_delay >= *th {
            best = (l, Reason::Queue);
        }
    }
    // 跑满但不排队不算过载。
    if best == CALM && s.cpu_some >= t.cpu_some && s.queue_delay >= t.queue_delay[0] / 4 {
        best = (Level::Elevated, Reason::CpuStall);
    }
    best
}

fn permille(a: u64, b: u64) -> u32 {
    if b == 0 {
        return 0;
    }
    (a as u128 * 1000 / b as u128).min(u32::MAX as u128) as u32
}

fn below(l: Level) -> Level {
    match l {
        Level::Critical => Level::High,
        Level::High => Level::Elevated,
        _ => Level::Normal,
    }
}

/// 升级立即生效;降级要持续低于当前级别一段时间,而且一次只降一级。
#[derive(Clone, Copy, Debug, Default)]
pub struct Hysteresis {
    pub level: Level,
    pub reason: Reason,
    calm_since: Option<BTime>,
}

impl Hysteresis {
    /// 级别变了返回 `true`。
    pub fn update(&mut self, now: BTime, raw: Verdict, hold: i64) -> bool {
        if raw.0 >= self.level {
            let changed = raw.0 > self.level;
            self.calm_since = None;
            if raw.0 > Level::Normal {
                self.reason = raw.1;
            }
            self.level = raw.0;
            return changed;
        }
        let since = *self.calm_since.get_or_insert(now);
        if now.0 - since.0 < hold {
            return false;
        }
        self.calm_since = Some(now);
        self.level = below(self.level);
        if self.level == Level::Normal {
            self.reason = Reason::None;
        }
        true
    }
}

/// 一个 `total=` 形式的 PSI 计数,换算成上个间隔的千分数。
#[derive(Default)]
struct StallRate(Option<u64>);

impl StallRate {
    fn step(&mut self, total: Option<u64>, dt_us: i64) -> u32 {
        let prev = std::mem::replace(&mut self.0, total);
        match (prev, total) {
            (Some(a), Some(b)) if dt_us > 0 => permille(b.saturating_sub(a), dt_us as u64),
            _ => 0,
        }
    }
}

/// 取数。文件只在建立时打开一次,之后反复从头读,不分配内存。
pub struct Sampler {
    cg_current: Option<File>,
    cg_stat: Option<File>,
    /// 自己到根的各级 `memory.max`。
    cg_max: Vec<File>,
    mem_psi: Option<File>,
    cpu_psi: Option<File>,
    vmstat: Option<File>,
    status: Option<File>,
    total_ram: u64,
    /// 没有别的限制时,最多用物理内存的这个千分数。
    ram_share: u32,
    configured: Option<u64>,
    last: Option<BTime>,
    some: StallRate,
    full: StallRate,
    cpu: StallRate,
    swap: Option<u64>,
    buf: Box<[u8]>,
}

impl Sampler {
    pub fn new(configured: Option<u64>, ram_share: u32) -> Self {
        let dir = own_cgroup(Path::new("/sys/fs/cgroup"));
        let open = |n: &str| dir.as_ref().and_then(|d| File::open(d.join(n)).ok());
        let mut cg_max = Vec::new();
        let mut d = dir.as_deref();
        while let Some(p) = d {
            cg_max.extend(File::open(p.join("memory.max")).ok());
            d = p.parent().filter(|p| p.starts_with("/sys/fs/cgroup"));
        }
        let mut s = Self {
            cg_current: open("memory.current"),
            cg_stat: open("memory.stat"),
            mem_psi: open("memory.pressure").or_else(|| File::open("/proc/pressure/memory").ok()),
            cpu_psi: open("cpu.pressure").or_else(|| File::open("/proc/pressure/cpu").ok()),
            cg_max,
            vmstat: File::open("/proc/vmstat").ok(),
            status: File::open("/proc/self/status").ok(),
            total_ram: 0,
            ram_share,
            configured,
            last: None,
            some: StallRate::default(),
            full: StallRate::default(),
            cpu: StallRate::default(),
            swap: None,
            buf: vec![0; 16384].into_boxed_slice(),
        };
        s.total_ram = File::open("/proc/meminfo")
            .ok()
            .and_then(|f| field(read(&f, &mut s.buf), "MemTotal:"))
            .unwrap_or(0)
            * 1024;
        s
    }

    pub fn sample(&mut self, now: BTime, queue_delay: i64) -> Sample {
        let dt = self.last.map_or(0, |l| now.0 - l.0);
        self.last = Some(now);
        let buf = &mut self.buf;

        let cg_limit = self
            .cg_max
            .iter()
            .filter_map(|f| read(f, buf).trim().parse::<u64>().ok())
            .min()
            .unwrap_or(0);
        let ram = (self.total_ram as u128 * self.ram_share as u128 / 1000) as u64;
        let limit = [self.configured, Some(cg_limit), Some(ram)]
            .into_iter()
            .flatten()
            .filter(|v| *v > 0)
            .min()
            .unwrap_or(0);

        let used = self.status.as_ref().map_or(0, |f| {
            let t = read(f, buf);
            (field(t, "VmRSS:").unwrap_or(0) + field(t, "VmSwap:").unwrap_or(0)) * 1024
        });
        let current: u64 = self
            .cg_current
            .as_ref()
            .and_then(|f| read(f, buf).trim().parse().ok())
            .unwrap_or(0);
        let mut swapped = None;
        let mut inactive = 0;
        if let Some(f) = &self.cg_stat {
            let t = read(f, buf);
            inactive = field(t, "inactive_file").unwrap_or(0);
            swapped = field(t, "pswpin").zip(field(t, "pswpout"));
        }
        if swapped.is_none() {
            swapped = self.vmstat.as_ref().and_then(|f| {
                let t = read(f, buf);
                field(t, "pswpin").zip(field(t, "pswpout"))
            });
        }
        let swapped = swapped.map(|(a, b)| a.saturating_add(b));
        let swap_rate = match (std::mem::replace(&mut self.swap, swapped), swapped) {
            (Some(a), Some(b)) if dt > 0 => {
                (b.saturating_sub(a) as u128 * 1_000_000 / dt as u128) as u64
            }
            _ => 0,
        };

        let (some, full) = self
            .mem_psi
            .as_ref()
            .map_or((None, None), |f| psi(read(f, buf)));
        let (cpu, _) = self
            .cpu_psi
            .as_ref()
            .map_or((None, None), |f| psi(read(f, buf)));
        Sample {
            limit,
            used,
            cg_used: current.saturating_sub(inactive),
            cg_limit,
            mem_some: self.some.step(some, dt),
            mem_full: self.full.step(full, dt),
            cpu_some: self.cpu.step(cpu, dt),
            swap_rate,
            queue_delay,
        }
    }
}

fn read<'a>(f: &File, buf: &'a mut [u8]) -> &'a str {
    let n = f.read_at(buf, 0).unwrap_or(0);
    let b = buf.get(..n).unwrap_or(&[]);
    // 缓冲区可能截在中间,只取合法的部分。
    match std::str::from_utf8(b) {
        Ok(s) => s,
        Err(e) => std::str::from_utf8(b.get(..e.valid_up_to()).unwrap_or(&[])).unwrap_or(""),
    }
}

/// `名字 数值 …` 形式的一行里的数值。
fn field(text: &str, name: &str) -> Option<u64> {
    text.lines().find_map(|l| {
        let mut w = l.split_ascii_whitespace();
        (w.next()? == name).then(|| w.next()?.parse().ok())?
    })
}

/// PSI 文件里 some 和 full 的累计微秒数。
fn psi(text: &str) -> (Option<u64>, Option<u64>) {
    let get = |kind: &str| {
        text.lines().find_map(|l| {
            let mut w = l.split_ascii_whitespace();
            (w.next()? == kind).then(|| w.find_map(|x| x.strip_prefix("total="))?.parse().ok())?
        })
    };
    (get("some"), get("full"))
}

/// 本进程所在的 cgroup v2 目录。
fn own_cgroup(root: &Path) -> Option<PathBuf> {
    let t = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let rel = t.lines().find_map(|l| l.strip_prefix("0::"))?;
    let d = root.join(rel.trim_start_matches('/'));
    d.is_dir().then_some(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: Thresholds = Thresholds {
        memory: [700, 850, 950],
        reserve: 0,
        mem_some: 100,
        mem_full: 100,
        swap: [1_000, 10_000],
        queue_delay: [200_000, 1_000_000],
        cpu_some: 500,
        hold: 10_000_000,
    };

    #[test]
    fn memory_levels() {
        for (used, l) in [
            (699, Level::Normal),
            (700, Level::Elevated),
            (850, Level::High),
            (950, Level::Critical),
            (5000, Level::Critical),
        ] {
            let s = Sample {
                used,
                limit: 1000,
                ..Default::default()
            };
            assert_eq!(judge_memory(&s, &T).0, l, "{used}");
        }
        // 不知道上限时不瞎判
        let s = Sample {
            used: 1 << 40,
            ..Default::default()
        };
        assert_eq!(judge_memory(&s, &T).0, Level::Normal);
    }

    /// 按比例和按离上限多少字节,哪个先到算哪个。
    #[test]
    fn critical_comes_early_enough_on_small_limits() {
        const M: u64 = 1 << 20;
        let t = Thresholds::default();
        let at = |used: u64, limit: u64| {
            let own = Sample {
                used: used * M,
                limit: limit * M,
                ..Default::default()
            };
            let group = Sample {
                cg_used: used * M,
                cg_limit: limit * M,
                ..Default::default()
            };
            assert_eq!(judge_memory(&own, &t), judge_memory(&group, &t));
            judge_memory(&own, &t).0
        };
        // 大上限:95% 先到
        assert_eq!(
            (at(949, 1000), at(950, 1000)),
            (Level::High, Level::Critical)
        );
        // 小上限:离上限 16 MB 先到(71 MB 的 95% 是 67.5)
        assert_eq!((at(55, 71), at(56, 71)), (Level::Elevated, Level::Critical));
        // 比支持的最小值还小:最多留四分之一
        assert_eq!((at(24, 32), at(25, 32)), (Level::Elevated, Level::Critical));
        assert_eq!(t.gap(MIN_LIMIT), 16 * M);
    }

    #[test]
    fn busy_cpu_without_queueing_is_not_overload() {
        let mut s = Sample {
            cpu_some: 1000,
            ..Default::default()
        };
        assert_eq!(judge_cpu(&s, &T).0, Level::Normal);
        s.queue_delay = 60_000;
        assert_eq!(judge_cpu(&s, &T), (Level::Elevated, Reason::CpuStall));
        s.queue_delay = i64::MAX;
        assert_eq!(judge_cpu(&s, &T), (Level::High, Reason::Queue));
    }

    #[test]
    fn up_at_once_down_slowly_one_step_at_a_time() {
        let mut h = Hysteresis::default();
        let calm = CALM;
        let at = |s: i64| BTime::from_secs(s);
        assert!(h.update(at(0), (Level::Critical, Reason::Memory), T.hold));
        assert!(!h.update(at(1), calm, T.hold));
        assert!(!h.update(at(10), calm, T.hold));
        assert!(h.update(at(11), calm, T.hold));
        assert_eq!((h.level, h.reason), (Level::High, Reason::Memory));
        // 中途又回到当前级别:重新计时
        assert!(!h.update(at(20), (Level::High, Reason::Swap), T.hold));
        assert!(!h.update(at(21), calm, T.hold));
        assert!(!h.update(at(30), calm, T.hold));
        assert!(h.update(at(31), calm, T.hold));
        assert!(h.update(at(41), calm, T.hold));
        assert_eq!((h.level, h.reason), (Level::Normal, Reason::None));
    }

    #[test]
    fn parses_kernel_files() {
        let t = "some avg10=0.00 avg60=0.00 avg300=0.00 total=150\nfull avg10=0.00 total=20\n";
        assert_eq!(psi(t), (Some(150), Some(20)));
        assert_eq!(psi("garbage"), (None, None));
        assert_eq!(field("VmRSS:\t  12 kB\nVmSwap: 3 kB", "VmSwap:"), Some(3));
        let mut r = StallRate::default();
        assert_eq!(r.step(Some(100), 0), 0);
        assert_eq!(r.step(Some(150), 200), 250);
        assert_eq!(r.step(Some(10), 200), 0);
    }

    #[test]
    fn sampler_reads_this_machine() {
        let mut s = Sampler::new(None, 800);
        s.sample(BTime(0), 0);
        let a = s.sample(BTime(200_000), 5);
        assert!(a.limit > 0 && a.used > 0 && a.queue_delay == 5, "{a:?}");
    }
}
