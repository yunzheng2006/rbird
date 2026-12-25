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
    /// 默认关掉透明大页,和官方一样。打开就照系统的设置来。
    pub huge_pages: bool,
    /// 路由表分片数、BGP 线程数。默认各 1 个,与核数无关;什么时候该调高见 `docs/modules/daemon.md`。
    pub shards: usize,
    pub bgp_threads: usize,
    /// 零散更新不超过这么多条时,由会话线程当场改路由表;0 = 总是交给分片线程。
    pub direct: usize,
    /// 动态邻居最多生成多少个会话。官方不限;地址段里谁都能连进来,不限就能把内存占满。
    pub dynamic: usize,
    /// 允许在内存危急时拒收 eBGP 的新前缀。缺省关:只放慢读取,一条不少。
    pub refuse: bool,
    /// 允许在内存危急时丢弃 eBGP 收到的路由;打开它就等于也打开 `refuse`,否则丢掉的马上又收回来。
    pub shed: bool,
    /// 等首次 ROA 收齐期间,最多拿多少字节留着过滤前的路由,收齐后重判(见 `recheck.rs`)。0 是不重判;
    /// 不写是可用内存的十分之一。
    pub recheck: Option<u64>,
    /// 写内核路由最多占多少时间(千分之几):这把锁全机共用。
    pub kernel_share: u32,
    /// 每批写内核的目标耗时,微秒。
    pub kernel_batch: i64,
    /// 变化接连不断时,内核写入最多攒多久(微秒);0 是不攒,默认如此。
    pub kernel_gather: i64,
    /// 内核写入落后这么久就告警,微秒;之后每翻一倍再告警一次。
    pub kernel_lag: i64,
    /// 不经两次确认就应用配置的途径(脚本里的 `configure`、SIGHUP)一律拒绝。
    pub strict: bool,
    /// 存不存配置版本。关掉时存档目录完全不碰:不建、不写,也不读里面已有的。
    pub archive: bool,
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
            huge_pages: false,
            shards: 1,
            bgp_threads: 1,
            direct: 64,
            refuse: false,
            dynamic: 1000,
            shed: false,
            recheck: None,
            // 依据见 docs/DESIGN.md 5.7
            kernel_share: 250,
            kernel_batch: 2000,
            kernel_gather: 0,
            kernel_lag: 10_000_000,
            strict: false,
            archive: true,
            state_dir: None,
            history: 20,
            plan_time: 3_000_000,
            crash_window: 600,
            crash_count: 3,
        }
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
    l.refuse |= l.shed;
    if l.strict && !l.archive {
        // 只许两段式提交,却又没有退路可存:什么都改不了
        return Err("config-mode = strict needs config-archive = yes".into());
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
        "shards" => l.shards = num(v, 0, 16)?.max(1) as usize,
        "bgp-threads" => l.bgp_threads = num(v, 0, 64)?.max(1) as usize,
        "direct-updates" => l.direct = num(v, 0, 1024)? as usize,
        "dynamic-neighbors" => l.dynamic = num(v, 0, 8192)? as usize,
        "kernel-share" => l.kernel_share = percent(v)?.max(10),
        "kernel-gather-time" if matches!(v, "0" | "0ms") => l.kernel_gather = 0,
        "kernel-gather-time" => l.kernel_gather = time(v)?.clamp(0, 1_000_000),
        "kernel-batch-time" => l.kernel_batch = time(v)?.clamp(100, 1_000_000),
        "kernel-lag-warning" => l.kernel_lag = time(v)?,
        "config-mode" => {
            l.strict = match v {
                "compat" => false,
                "strict" => true,
                _ => return Err(format!("expected compat or strict, got `{v}`")),
            }
        }
        "config-archive" => l.archive = boolean(v)?,
        "state-dir" if v.starts_with('/') => l.state_dir = Some(v.into()),
        "state-dir" => return Err("expected an absolute path".into()),
        "config-history" => l.history = num(v, 2, 1000)? as usize,
        "plan-time" => l.plan_time = num(v, 1, 600_000)? as i64 * 1000,
        "roa-recheck-memory" if v == "0" => l.recheck = Some(0),
        "roa-recheck-memory" => l.recheck = Some(bytes(v)?),
        "refuse-new-routes" => l.refuse = boolean(v)?,
        "shed-received-routes" => l.shed = boolean(v)?,
        "crash-window" => l.crash_window = (time(v)? / 1_000_000) as u32,
        "crash-count" => l.crash_count = num(v, 0, 1000)? as u32,
        "huge-pages" => l.huge_pages = boolean(v)?,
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
    unit(
        v,
        &[
            ("us", 1),
            ("ms", 1000),
            ("s", 1_000_000),
            ("min", 60_000_000),
        ],
    )
    .map(|n| n.min(i64::MAX as u64) as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gathering_is_off_unless_asked_for() {
        assert_eq!(Limits::default().kernel_gather, 0);
        for (v, want) in [("0", 0), ("0ms", 0), ("5ms", 5000), ("25ms", 25_000)] {
            let l = parse(&format!("kernel-gather-time = {v}\n")).unwrap();
            assert_eq!(l.kernel_gather, want, "{v}");
        }
        assert!(parse("kernel-gather-time = 5\n").is_err());
    }

    #[test]
    fn batch_time_accepts_microseconds() {
        for (v, want) in [
            ("100us", 100),
            ("500us", 500),
            ("1ms", 1000),
            ("1s", 1_000_000),
        ] {
            let l = parse(&format!("kernel-batch-time = {v}\n")).unwrap();
            assert_eq!(l.kernel_batch, want, "{v}");
        }
        // 下限 100us
        let l = parse("kernel-batch-time = 50us\n").unwrap();
        assert_eq!(l.kernel_batch, 100, "clamp to 100");
        // 无单位不行
        assert!(parse("kernel-batch-time = 100\n").is_err());
    }

    #[test]
    fn one_thread_unless_asked() {
        let l = parse("").unwrap();
        assert_eq!((l.shards, l.bgp_threads), (1, 1));
        // 0 以前表示"自动",留着不报错
        let l = parse("shards = 0\nbgp-threads = 3").unwrap();
        assert_eq!((l.shards, l.bgp_threads), (1, 3));
    }

    #[test]
    fn the_archive_can_be_turned_off_but_not_in_strict_mode() {
        assert!(parse("").unwrap().archive);
        assert!(!parse("config-archive = no").unwrap().archive);
        assert!(parse("config-archive = maybe").is_err());
        for t in [
            "config-mode = strict\nconfig-archive = no",
            "config-archive = no\nconfig-mode = strict",
        ] {
            assert!(parse(t).is_err(), "{t}");
        }
        assert!(parse("config-mode = strict\nconfig-archive = yes").is_ok());
    }

    #[test]
    fn huge_pages_can_be_turned_off() {
        assert!(!parse("huge-pages = no").unwrap().huge_pages);
        assert!(parse("huge-pages = maybe").is_err());
    }

    #[test]
    fn reads_and_rejects() {
        let l = parse("# 注释\n\nmemory-limit = 2G\nmemory-high= 80%  # x\nrecover-hold = 30 s\nlock-memory = all\nshed-received-routes = yes\n").unwrap();
        assert_eq!(l.memory, Some(2 << 30));
        assert_eq!(l.thresholds.memory, [700, 800, 950]);
        assert_eq!(l.thresholds.hold, 30_000_000);
        assert!(l.shed && l.lock_memory == LockMemory::All);
        assert!(l.refuse, "丢弃离不开拒收");
        assert_eq!(parse("roa-recheck-memory = 0").unwrap().recheck, Some(0));
        let m = parse("roa-recheck-memory = 64M").unwrap().recheck;
        assert_eq!(m, Some(64 << 20));
        let d = parse("").unwrap();
        assert!(!d.shed && !d.refuse, "缺省一条都不能少");
        let r = parse("refuse-new-routes = yes").unwrap();
        assert!(r.refuse && !r.shed);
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
