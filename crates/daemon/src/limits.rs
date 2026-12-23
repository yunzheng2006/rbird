//! `rbird.limits`:过载保护的阈值(设计文档第 5 节)。单独一个文件,不碰 BIRD 的配置语法。
//!
//! 每行 `名字 = 值`,`#` 起注释。没有文件就全用默认值;写错的行报错并指出行号,不悄悄忽略。

use rbird_sys::pressure::Thresholds;
use rbird_sys::thread::SchedPolicy;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LockMemory {
    Off,
    /// 只锁 BFD、OSPF 线程用到的。
    Critical,
    All,
}

#[derive(Clone, Debug)]
pub struct Limits {
    /// 内存上限(字节);实际取它、cgroup 上限、物理内存比例三者最小。
    pub memory: Option<u64>,
    /// 最多用物理内存的千分之几。
    pub ram_share: u32,
    pub thresholds: Thresholds,
    pub sched: SchedPolicy,
    pub lock_memory: LockMemory,
    /// 路由表分片数、BGP 线程数;0 = 自动,见 [`auto_threads`]。
    pub shards: usize,
    pub bgp_threads: usize,
    /// 零散更新不超过这么多条时,由会话线程当场改路由表;0 = 总是交给分片线程。
    pub direct: usize,
    /// 允许在危急时丢弃 eBGP 收到的路由。默认只限速。
    pub shed: bool,
    /// 写内核路由最多占多少时间(千分之几):这把锁全机共用。
    pub kernel_share: u32,
    /// 每批写内核的目标耗时,微秒。
    pub kernel_batch: i64,
    /// 零散更新由会话线程当场写内核时,一次最多占多久(微秒);0 是都交给写入线程,默认如此。
    pub kernel_direct: i64,
    /// 内核写入落后这么久就告警,微秒;之后每翻一倍再告警一次。
    pub kernel_lag: i64,
    /// 不经两次确认就应用配置的途径(脚本里的 `configure`、SIGHUP)一律拒绝。
    pub strict: bool,
    /// 配置版本存在哪里;不写按控制口的路径取默认位置。
    pub state_dir: Option<String>,
    /// 留多少份。
    pub history: usize,
    /// 试算宣告增减最多花多久,微秒。
    pub plan_time: i64,
    /// 这么多秒内异常退出这么多次,下次以保守模式启动。
    pub crash_window: u32,
    pub crash_count: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            memory: None,
            ram_share: 800,
            thresholds: Thresholds::default(),
            sched: SchedPolicy::default(),
            lock_memory: LockMemory::Critical,
            shards: 0,
            bgp_threads: 0,
            direct: 64,
            shed: false,
            // 依据见 docs/DESIGN.md 5.7
            kernel_share: 250,
            kernel_batch: 2000,
            kernel_direct: 0,
            kernel_lag: 10_000_000,
            strict: false,
            state_dir: None,
            history: 20,
            plan_time: 3_000_000,
            crash_window: 600,
            crash_count: 3,
        }
    }
}

/// 分片数、BGP 线程数的默认值:两者取相同,会话线程是瓶颈,只加一种没有用。
/// 内存小的机器优先省内存;核多也到 4 为止,再多要手工写。数据见 `docs/modules/rib.md`。
pub fn auto_threads(cores: usize, memory: u64) -> usize {
    // 6 GB 的机器,内核报出来的要少一些
    if memory < 5632 << 20 {
        return 1;
    }
    match cores {
        0..=2 => 1,
        3..=7 => 2,
        _ => 4,
    }
}

pub fn parse(text: &str) -> Result<Limits, String> {
    let mut l = Limits::default();
    for (i, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let r = match line.split_once('=') {
            Some((k, v)) => set(&mut l, k.trim(), v.trim()),
            None => Err("expected `name = value`".into()),
        };
        r.map_err(|e| format!("{}: {e}", i + 1))?;
    }
    let m = l.thresholds.memory;
    if !(m[0] < m[1] && m[1] < m[2] && m[2] <= 1000) {
        return Err("memory-elevated < memory-high < memory-critical <= 100% required".into());
    }
    Ok(l)
}

fn set(l: &mut Limits, k: &str, v: &str) -> Result<(), String> {
    let t = &mut l.thresholds;
    match k {
        "memory-limit" => l.memory = Some(bytes(v)?),
        "ram-share" => l.ram_share = percent(v)?,
        "memory-elevated" => t.memory[0] = percent(v)?,
        "memory-high" => t.memory[1] = percent(v)?,
        "memory-critical" => t.memory[2] = percent(v)?,
        "memory-stall-some" => t.mem_some = percent(v)?,
        "memory-stall-full" => t.mem_full = percent(v)?,
        "queue-delay-elevated" => t.queue_delay[0] = time(v)?,
        "queue-delay-high" => t.queue_delay[1] = time(v)?,
        "cpu-stall" => t.cpu_some = percent(v)?,
        "recover-hold" => t.hold = time(v)?,
        "realtime" => l.sched.realtime = boolean(v)?,
        "worker-nice" => l.sched.worker_nice = num(v, 0, 19)? as i32,
        "reserve-cores" => l.sched.reserve_cores = num(v, 0, 64)? as usize,
        "shards" => l.shards = num(v, 0, 16)? as usize,
        "bgp-threads" => l.bgp_threads = num(v, 0, 64)? as usize,
        "direct-updates" => l.direct = num(v, 0, 1024)? as usize,
        "kernel-share" => l.kernel_share = percent(v)?.max(10),
        "kernel-batch-time" => l.kernel_batch = time(v)?.clamp(100, 1_000_000),
        "kernel-direct-time" if matches!(v, "0" | "0ms") => l.kernel_direct = 0,
        "kernel-direct-time" => l.kernel_direct = time(v)?.clamp(1000, 100_000),
        "kernel-lag-warning" => l.kernel_lag = time(v)?,
        "config-mode" => {
            l.strict = match v {
                "compat" => false,
                "strict" => true,
                _ => return Err(format!("expected compat or strict, got `{v}`")),
            }
        }
        "state-dir" if v.starts_with('/') => l.state_dir = Some(v.into()),
        "state-dir" => return Err("expected an absolute path".into()),
        "config-history" => l.history = num(v, 2, 1000)? as usize,
        "plan-time" => l.plan_time = num(v, 1, 600_000)? as i64 * 1000,
        "shed-received-routes" => l.shed = boolean(v)?,
        "crash-window" => l.crash_window = (time(v)? / 1_000_000) as u32,
        "crash-count" => l.crash_count = num(v, 0, 1000)? as u32,
        "lock-memory" => {
            l.lock_memory = match v {
                "off" => LockMemory::Off,
                "critical" => LockMemory::Critical,
                "all" => LockMemory::All,
                _ => return Err(format!("expected off, critical or all, got `{v}`")),
            }
        }
        _ => return Err(format!("unknown setting `{k}`")),
    }
    Ok(())
}

fn num(v: &str, lo: u64, hi: u64) -> Result<u64, String> {
    v.parse()
        .ok()
        .filter(|n| (lo..=hi).contains(n))
        .ok_or_else(|| format!("expected a number in {lo}-{hi}, got `{v}`"))
}
fn boolean(v: &str) -> Result<bool, String> {
    match v {
        "yes" | "on" | "true" => Ok(true),
        "no" | "off" | "false" => Ok(false),
        _ => Err(format!("expected yes or no, got `{v}`")),
    }
}
/// `85%` → 850
fn percent(v: &str) -> Result<u32, String> {
    let n = v.strip_suffix('%').unwrap_or(v).trim();
    Ok(num(n, 1, 100)? as u32 * 10)
}
fn unit(v: &str, units: &[(&str, u64)]) -> Result<u64, String> {
    let at = v.find(|c: char| !c.is_ascii_digit()).unwrap_or(v.len());
    let (n, u) = v.split_at(at);
    let m = units.iter().find(|x| x.0 == u.trim()).map(|x| x.1);
    n.parse::<u64>()
        .ok()
        .zip(m)
        .and_then(|(n, m)| n.checked_mul(m))
        .filter(|n| *n > 0)
        .ok_or_else(|| format!("bad value `{v}`"))
}
fn bytes(v: &str) -> Result<u64, String> {
    unit(
        v,
        &[("", 1), ("K", 1 << 10), ("M", 1 << 20), ("G", 1 << 30)],
    )
}
/// 微秒。
fn time(v: &str) -> Result<i64, String> {
    unit(v, &[("ms", 1000), ("s", 1_000_000), ("min", 60_000_000)])
        .map(|n| n.min(i64::MAX as u64) as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_kernel_writes_are_off_unless_asked_for() {
        assert_eq!(Limits::default().kernel_direct, 0);
        for (v, want) in [("0", 0), ("0ms", 0), ("5ms", 5000), ("9s", 100_000)] {
            let l = parse(&format!("kernel-direct-time = {v}\n")).unwrap();
            assert_eq!(l.kernel_direct, want, "{v}");
        }
        assert!(parse("kernel-direct-time = 5\n").is_err());
    }

    #[test]
    fn small_machines_use_one_thread() {
        const G: u64 = 1 << 30;
        let t = [
            (1, 8),
            (2, 32),
            (4, 4),
            (4, 8),
            (7, 8),
            (8, 4),
            (8, 16),
            (64, 256),
        ];
        let v = t.map(|(c, m)| auto_threads(c, m * G));
        assert_eq!(v, [1, 1, 1, 2, 2, 1, 4, 4]);
    }

    #[test]
    fn reads_and_rejects() {
        let l = parse("# 注释\n\nmemory-limit = 2G\nmemory-high= 80%  # x\nrecover-hold = 30 s\nlock-memory = all\nshed-received-routes = yes\n").unwrap();
        assert_eq!(l.memory, Some(2 << 30));
        assert_eq!(l.thresholds.memory, [700, 800, 950]);
        assert_eq!(l.thresholds.hold, 30_000_000);
        assert!(l.shed && l.lock_memory == LockMemory::All);
        assert!(!parse("").unwrap().shed, "默认不丢路由");
        for (t, e) in [
            ("\nfoo = 1", "2: unknown setting `foo`"),
            ("memory-high", "1: expected `name = value`"),
            ("shards = 99", "1: expected a number in 0-16, got `99`"),
            (
                "memory-limit = 99999999999999G",
                "1: bad value `99999999999999G`",
            ),
        ] {
            assert_eq!(parse(t).unwrap_err(), e);
        }
        assert!(parse("memory-elevated = 90%").is_err());
    }
}
