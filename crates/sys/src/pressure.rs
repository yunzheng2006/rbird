//! 压力判定(设计文档 5.2):读 cgroup / 系统的内存与 PSI,加上各线程的排队时延,算出级别。
//!
//! `Sampler` 只负责取数,`judge_*` 是纯函数,`Hysteresis` 管升降级的时机;
//! 监视线程由守护进程起,把结果写进全局原子量。

use crate::fd::own;
use rbird_core::pressure::PressureLevel as Level;
use rbird_core::time::BTime;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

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
            mem_some: 100,
            mem_full: 100,
            swap: [1_000, 10_000],
            queue_delay: [200_000, 1_000_000],
            cpu_some: 500,
            hold: 10_000_000,
        }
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

/// 醒着时多久看一轮。
pub const PERIOD: i64 = 200_000;
/// 平静多久才睡下。
const AWAKE: i64 = 1_000_000;
/// 睡着时最多隔多久看一眼:没有内核的压力通知、或离界线不远时,与其余时候。
const NAP: i64 = 1_000_000;
const SLEEP: i64 = 10_000_000;
/// 记账的内存变化多少就要看一眼(字节);离界线近时更小。
const STEP: u64 = 16 << 20;

/// 监视线程什么时候能睡、睡多久、内存变多少要叫醒它。
#[derive(Default)]
pub struct Pace {
    /// 最近一次有动静。
    stirred: Option<BTime>,
    tight: bool,
    step: i64,
}

impl Pace {
    /// 取过一次数。`open`:有事没办完。级别不是正常时绝不睡,照样每轮看:逐级降下来按时间算,
    /// 限速的放开和收回按次数算,都要靠它按时取数。
    pub fn took(&mut self, now: BTime, level: Level, open: bool, s: &Sample, t: &Thresholds) {
        if level > Level::Normal
            || open
            || s.queue_delay >= t.queue_delay[0] / 4
            || self.stirred.is_none()
        {
            self.stirred = Some(now);
        }
        // 离"偏高"还差多少
        let room = |used: u64, limit: u64| match limit {
            0 => u64::MAX,
            _ => (limit / 1000 * u64::from(t.memory[0])).saturating_sub(used),
        };
        let left = room(s.used, s.limit).min(room(s.cg_used, s.cg_limit));
        self.tight = left < STEP * 4;
        self.step = (left / 8).clamp(1 << 20, STEP) as i64;
    }
    pub fn stir(&mut self, now: BTime) {
        self.stirred = Some(now);
    }
    pub fn step(&self) -> i64 {
        self.step
    }
    /// 可以睡多久;`None` 是还要接着每轮看。`told`:内核会在内存紧张时通知。
    pub fn nap(&self, now: BTime, told: bool) -> Option<i64> {
        let calm = now.0 - self.stirred?.0 >= AWAKE;
        let far = told && !self.tight;
        calm.then_some(if far { SLEEP } else { NAP })
    }
}

/// 为什么醒了。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Woke {
    Timeout,
    /// 别的线程叫的([`rbird_core::pressure::Alarm`])。
    Rung,
    /// 内核说有线程在等内存。
    Stall,
}

/// 睡着的监视线程听的两样东西:别的线程写的 eventfd,内核的内存压力通知。
pub struct Bell {
    fd: Arc<OwnedFd>,
    psi: Option<File>,
    /// 通知和 [`Sampler`] 读的是同一个文件。不是的话可能是别的程序在等,要量过才知道。
    pub own: bool,
}

impl Bell {
    pub fn new(t: &Thresholds) -> io::Result<Self> {
        // SAFETY: 不涉及内存,返回值由 `own` 检查。
        let fd = own(unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) })?;
        let dir = own_cgroup(Path::new("/sys/fs/cgroup"));
        let group = dir.map(|d| d.join("memory.pressure"));
        let first = group.as_deref().and_then(|p| psi_trigger(p, t.mem_some));
        let own = first.is_some();
        let all = || psi_trigger(Path::new("/proc/pressure/memory"), t.mem_some);
        Ok(Self {
            fd: Arc::new(fd),
            psi: first.or_else(all),
            own: own || group.is_none_or(|p| !p.exists()),
        })
    }
    /// 有没有内核的通知。
    pub fn told(&self) -> bool {
        self.psi.is_some()
    }
    pub fn waker(&self) -> impl Fn() + Send + Sync + 'static {
        let fd = self.fd.clone();
        move || {
            let one = 1u64;
            // SAFETY: 写 8 字节本地变量;写不进去说明已经叫过了。
            unsafe {
                libc::write(fd.as_raw_fd(), (&one as *const u64).cast(), 8);
            }
        }
    }
    /// 等人叫,最多等 `us` 微秒。
    pub fn wait(&mut self, us: i64) -> Woke {
        let entry = |fd, events| libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        // 负的描述符 `poll` 不看
        let psi = self.psi.as_ref().map_or(-1, |f| f.as_raw_fd());
        let mut v = [
            entry(self.fd.as_raw_fd(), libc::POLLIN),
            entry(psi, libc::POLLPRI),
        ];
        let ms = (us.max(0) as u64).div_ceil(1000).min(i32::MAX as u64) as i32;
        // SAFETY: 指针和长度描述同一个本地数组。
        let n = unsafe { libc::poll(v.as_mut_ptr(), v.len() as libc::nfds_t, ms) };
        if n <= 0 {
            return Woke::Timeout;
        }
        if v[1].revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
            // 所在的组没了:以后勤看着点
            self.psi = None;
        }
        if v[0].revents != 0 {
            let mut x = 0u64;
            // SAFETY: 读 8 字节进本地变量。
            unsafe {
                libc::read(self.fd.as_raw_fd(), (&mut x as *mut u64).cast(), 8);
            }
        }
        match v[1].revents & libc::POLLPRI != 0 {
            true => Woke::Stall,
            false if v[0].revents != 0 => Woke::Rung,
            false => Woke::Timeout,
        }
    }
}

/// 请内核在内存 PSI(some)到界线时通知。醒着时一轮 200 毫秒,界线照这个长度算;内核最短的窗口
/// 是 500 毫秒,没有特权时只能是 2 秒的倍数。
fn psi_trigger(p: &Path, permille: u32) -> Option<File> {
    let stall = i64::from(permille) * PERIOD / 1000;
    [500_000, 2_000_000].into_iter().find_map(|window| {
        let mut f = File::options()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(p)
            .ok()?;
        let ask = format!("some {} {window}\0", stall.clamp(1, window));
        f.write_all(ask.as_bytes()).ok()?;
        Some(f)
    })
}

/// 睡着时每隔多久醒一下,只为看出进程停住过。只有一次系统调用,不读文件。
pub const TICK: i64 = 1_000_000;

/// 整个进程停住过(被停、整机被抢占)时,那段时间不算排队:停住不等于忙。
///
/// 只认监视线程自己的证据:该醒的时候没醒,而且那段时间它不在等 CPU。别的线程排队再久,只要
/// 监视线程按时醒了,就是真的过载;监视线程自己也抢不到 CPU,同样是真的过载。
#[derive(Default)]
pub struct Frozen {
    end: i64,
    len: i64,
}

impl Frozen {
    /// 监视线程打算睡 `plan`,实际 `took` 之后才接着跑。`waited`:这期间它等 CPU 等了多久,
    /// 晚了才问。
    pub fn woke(&mut self, now: BTime, plan: i64, took: i64, waited: impl FnOnce() -> i64) {
        const LATE: i64 = 300_000;
        if took - plan < LATE {
            return;
        }
        let took = took - waited();
        if took - plan >= LATE {
            // 停住发生在这一觉的哪一刻不知道,整觉都算进去:最多少算 `plan` 那么久的排队
            (self.end, self.len) = (now.0, took);
        }
    }
    /// 停住之前就在排的,扣掉停住的时间;剩下的照算。
    pub fn fix(&self, now: BTime, delay: i64) -> i64 {
        match now.0 - delay < self.end {
            true => (delay - self.len).max(0),
            false => delay,
        }
    }
}

/// 本线程想跑却没有 CPU 的累计时间(`schedstat` 第二列)。
pub struct CpuWait {
    file: Option<File>,
    last: i64,
}

impl CpuWait {
    /// 要在被量的那个线程上建。
    pub fn new() -> Self {
        let file = File::open("/proc/thread-self/schedstat").ok();
        let mut w = Self { file, last: 0 };
        w.since();
        w
    }
    /// 上次问过之后又等了多久,微秒。内核没有这项统计时总是 0。
    pub fn since(&mut self) -> i64 {
        let mut b = [0; 96];
        let total = self.file.as_ref().and_then(|f| {
            let ns: i64 = read(f, &mut b).split_whitespace().nth(1)?.parse().ok()?;
            Some(ns / 1000)
        });
        let now = total.unwrap_or(0);
        now - std::mem::replace(&mut self.last, now)
    }
}

impl Default for CpuWait {
    fn default() -> Self {
        Self::new()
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
    /// `memory.stat` 里有没有换页计数(较新的内核才有);没有就看全机的。
    cg_swap: bool,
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
            cg_swap: false,
            buf: vec![0; 16384].into_boxed_slice(),
        };
        s.cg_swap = s
            .cg_stat
            .as_ref()
            .is_some_and(|f| field(read(f, &mut s.buf), "pswpin").is_some());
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
        // 文件很长。组没有上限又没有换页计数时,里面没有用得上的
        let stat = self.cg_stat.as_ref();
        if let Some(f) = stat.filter(|_| self.cg_swap || cg_limit > 0) {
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

/// `名字 数值 …` 形式的一行里的数值。文件有一两百行,逐行拆词太贵,直接找名字。
fn field(text: &str, name: &str) -> Option<u64> {
    text.match_indices(name).find_map(|(at, _)| {
        let head = at == 0 || text.as_bytes().get(at - 1) == Some(&b'\n');
        let rest = text.get(at + name.len()..)?;
        if !head || !rest.starts_with([' ', '\t']) {
            return None;
        }
        let line = rest.split('\n').next()?;
        line.split_ascii_whitespace().next()?.parse().ok()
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
        // 只认行首的整个名字
        let t = "zswpin 9\npswpin_x 8\npswpin 7\nlast";
        assert_eq!((field(t, "pswpin"), field(t, "last")), (Some(7), None));
        assert_eq!(field("a\nb 1", "a"), None);
        let mut r = StallRate::default();
        assert_eq!(r.step(Some(100), 0), 0);
        assert_eq!(r.step(Some(150), 200), 250);
        assert_eq!(r.step(Some(10), 200), 0);
    }

    #[test]
    fn sleeps_only_when_calm() {
        const G: u64 = 1 << 30;
        let at = |ms: i64| BTime(ms * 1000 + 1);
        let roomy = Sample {
            used: G,
            limit: 4 * G,
            ..Default::default()
        };
        let mut p = Pace::default();
        assert_eq!(p.nap(at(0), true), None);
        p.took(at(0), Level::Normal, false, &roomy, &T);
        // 刚起来、刚有动静的一秒里都醒着
        assert_eq!(p.nap(at(999), true), None);
        assert_eq!(p.nap(at(1000), true), Some(SLEEP));
        assert_eq!(p.nap(at(1000), false), Some(NAP));
        assert_eq!(p.step(), STEP as i64);
        p.took(at(1000), Level::Normal, true, &roomy, &T);
        assert_eq!(p.nap(at(1500), true), None);
        let queued = Sample {
            queue_delay: 50_000,
            ..roomy
        };
        p.took(at(3000), Level::Normal, false, &queued, &T);
        assert_eq!(p.nap(at(3900), true), None);
        // 本身还宽裕,组离界线不远:勤看,变一点就叫
        let tight = Sample {
            cg_used: 7 * G / 5 - (48 << 20),
            cg_limit: 2 * G,
            ..roomy
        };
        p.took(at(3000), Level::Normal, false, &tight, &T);
        assert_eq!(p.nap(at(9000), true), Some(NAP));
        assert!(p.step() < 7 << 20, "{}", p.step());
        // 已经过了界线
        let over = Sample {
            used: 3 * G,
            ..roomy
        };
        p.took(at(3000), Level::Normal, false, &over, &T);
        assert_eq!(p.step(), 1 << 20);
    }

    /// 级别不是正常就一直每轮看,多久都不睡;降回正常后再看一秒。
    #[test]
    fn never_sleeps_while_the_level_is_raised() {
        let calm = Sample::default();
        let mut p = Pace::default();
        for level in [Level::Elevated, Level::High, Level::Critical] {
            let mut now = BTime::from_secs(1);
            for _ in 0..3000 {
                p.took(now, level, false, &calm, &T);
                assert_eq!(p.nap(now, true), None, "{level:?}");
                now = BTime(now.0 + PERIOD);
            }
            let end = now.0 - PERIOD + AWAKE;
            while now.0 < end {
                p.took(now, Level::Normal, false, &calm, &T);
                assert_eq!(p.nap(now, true), None);
                now = BTime(now.0 + PERIOD);
            }
            p.took(now, Level::Normal, false, &calm, &T);
            assert!(p.nap(now, true).is_some());
        }
    }

    #[test]
    fn bell_wakes_and_does_not_ring_twice() {
        let mut b = Bell::new(&T).unwrap();
        let wake = b.waker();
        assert!(b.wait(0) != Woke::Rung);
        let h = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(20));
            wake();
            wake();
        });
        let t = std::time::Instant::now();
        // 机器正好内存紧张时会先收到内核的通知
        while b.wait(5_000_000) == Woke::Stall {}
        assert!(t.elapsed().as_secs() < 4);
        h.join().unwrap();
        while b.wait(0) == Woke::Rung {}
        assert!(b.wait(1000) != Woke::Rung);
    }

    /// 整个进程停 3 秒:监视线程晚醒,又没有在等 CPU。
    #[test]
    fn a_stopped_process_is_not_overloaded() {
        const S: i64 = 1_000_000;
        let at = BTime::from_secs;
        let mut f = Frozen::default();
        // 睡下 0.4 秒后停住,到第 13.4 秒才接着跑;停之前 0.1 秒进队的消息看着等了 3.1 秒
        f.woke(BTime(13_400_000), S, 3_400_000, || 0);
        assert_eq!(f.fix(BTime(13_400_000), 3_100_000), 0);
        // 接着跑了之后还是没人处理:从接着跑算起
        assert_eq!(f.fix(at(15), 4_700_000), 1_300_000);
        // 之后才进队的照算
        assert_eq!(f.fix(at(20), 3 * S), 3 * S);
    }

    /// 一个线程被占住 3 秒,监视线程按时醒:照实报。
    #[test]
    fn a_stuck_thread_is_overload() {
        const S: i64 = 1_000_000;
        let mut f = Frozen::default();
        f.woke(BTime(13 * S), S, 1_000_300, || panic!("没晚,不用问"));
        f.woke(BTime(13 * S), S, 1_290_000, || panic!("没晚,不用问"));
        assert_eq!(f.fix(BTime(13 * S), 3 * S), 3 * S);
        // 被叫醒的,比打算的还早
        f.woke(BTime(13 * S), S, 50_000, || panic!("没晚,不用问"));
        assert_eq!(f.fix(BTime(13 * S), 3 * S), 3 * S);
    }

    /// CPU 被抢光,监视线程自己也晚醒 3 秒:它在等 CPU,是真的过载。
    #[test]
    fn a_starved_monitor_does_not_hide_overload() {
        const S: i64 = 1_000_000;
        let mut f = Frozen::default();
        f.woke(BTime(20 * S), S, 4 * S, || 2_950_000);
        assert_eq!(f.fix(BTime(20 * S), 3 * S), 3 * S);
    }

    /// 先有线程被占住 3 秒,接着整个进程又停 3 秒:只扣停住的那段。
    #[test]
    fn a_stop_on_top_of_a_stuck_thread() {
        const S: i64 = 1_000_000;
        let mut f = Frozen::default();
        // 醒着,一轮 0.2 秒
        f.woke(BTime(20 * S), PERIOD, 3_200_000, || 0);
        assert_eq!(f.fix(BTime(20 * S), 6 * S), 2_800_000);
        // 睡着(卡住的线程还没人发现):最多少算一觉
        f.woke(BTime(30 * S), TICK, 4 * S, || 0);
        assert_eq!(f.fix(BTime(30 * S), 6 * S), 2 * S);
        // 停住加上抢不到 CPU:只扣停住的
        f.woke(BTime(40 * S), PERIOD, 5 * S, || 2 * S);
        assert_eq!(f.fix(BTime(40 * S), 6 * S), 3 * S);
    }

    #[test]
    fn cpu_wait_reads_this_thread() {
        let mut w = CpuWait::new();
        let t = std::time::Instant::now();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let n = w.since();
        assert!((0..=t.elapsed().as_micros() as i64).contains(&n), "{n}");
    }

    #[test]
    fn sampler_reads_this_machine() {
        let mut s = Sampler::new(None, 800);
        s.sample(BTime(0), 0);
        let a = s.sample(BTime(200_000), 5);
        assert!(a.limit > 0 && a.used > 0 && a.queue_delay == 5, "{a:?}");
    }
}
