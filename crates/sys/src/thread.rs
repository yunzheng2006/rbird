//! 线程封装:名字、调度优先级、留核、锁内存。

use crate::fd::cvt;
use std::io;
use std::thread::{Builder, JoinHandle};

/// 线程的重要程度(设计文档 5.1、5.5)。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Class {
    /// BFD、OSPF:优先于其他线程得到 CPU。
    Critical,
    /// 主线程、接口监听、压力监视。
    Normal,
    /// BGP 会话、内核写入、扫描:不占留给关键线程的核,也可以调低优先级。
    Worker,
}

/// 调度设置,由 `rbird.limits` 决定。
#[derive(Clone, Copy, Debug)]
pub struct SchedPolicy {
    /// 关键线程用实时调度;否则(或没权限时)只降低 nice。
    pub realtime: bool,
    /// 0 是不动,照进程起来时的。缺省不调低:单线程的路由程序平常就是普通优先级,调低以后有别的
    /// 进程抢 CPU 时只分到一小份,写内核落后就是转发在断;拿着内核锁被抢走也要更久才轮得回来。
    pub worker_nice: i32,
    /// 给关键线程留几个核不让工作线程用。总核数不够时自动减少。
    pub reserve_cores: usize,
}

impl Default for SchedPolicy {
    fn default() -> Self {
        Self {
            realtime: true,
            worker_nice: 0,
            reserve_cores: 1,
        }
    }
}

/// 起一个有名字的线程(名字最多 15 字节,`top -H` 里能看到)。
///
/// 调度设置失败(没有权限)不算错,交给 `on_warn` 记日志后照常运行。
/// 信号由主线程的 `signal::Signals` 收;新线程继承屏蔽字,这里不用管。
pub fn spawn<T: Send + 'static>(
    name: &str,
    class: Class,
    policy: SchedPolicy,
    on_warn: fn(&str),
    f: impl FnOnce() -> T + Send + 'static,
) -> io::Result<JoinHandle<T>> {
    let n: String = name.chars().take(15).collect();
    Builder::new().name(n.clone()).spawn(move || {
        if let Err(e) = apply(class, policy) {
            on_warn(&format!("Cannot set scheduling policy of thread {n}: {e}"));
        }
        f()
    })
}

fn apply(class: Class, p: SchedPolicy) -> io::Result<()> {
    match class {
        Class::Normal => Ok(()),
        Class::Critical => {
            if p.realtime && set_realtime(50).is_ok() {
                return Ok(());
            }
            set_nice(-20)
        }
        Class::Worker => {
            reserve(p.reserve_cores)?;
            match p.worker_nice {
                0 => Ok(()),
                n => set_nice(n),
            }
        }
    }
}

/// 当前线程用实时调度。
fn set_realtime(prio: i32) -> io::Result<()> {
    let p = libc::sched_param {
        sched_priority: prio,
    };
    // SAFETY: `p` 在调用期间有效;0 表示当前线程。
    cvt(unsafe { libc::sched_setscheduler(0, libc::SCHED_FIFO, &p) }).map(drop)
}

/// Linux 上 nice 是逐线程的,`who = 0` 指当前线程。
fn set_nice(n: i32) -> io::Result<()> {
    // SAFETY: 不涉及内存。
    cvt(unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, n) }).map(drop)
}

/// 本进程可用的核。
fn cpu_set() -> io::Result<libc::cpu_set_t> {
    // SAFETY: 全零是合法的 `cpu_set_t`,长度与类型相符。
    unsafe {
        let mut s: libc::cpu_set_t = std::mem::zeroed();
        cvt(libc::sched_getaffinity(
            0,
            std::mem::size_of_val(&s),
            &mut s,
        ))?;
        Ok(s)
    }
}

/// 从当前线程的可用核里去掉前 `n` 个;至少留一半(向上取整)给自己。
fn reserve(n: usize) -> io::Result<()> {
    let mut s = cpu_set()?;
    // SAFETY: `CPU_*` 只读写 `s`,编号小于 CPU_SETSIZE。
    unsafe {
        let total = libc::CPU_COUNT(&s) as usize;
        let mut left = n.min(total / 2);
        for c in 0..libc::CPU_SETSIZE as usize {
            if left > 0 && libc::CPU_ISSET(c, &s) {
                libc::CPU_CLR(c, &mut s);
                left -= 1;
            }
        }
        cvt(libc::sched_setaffinity(0, std::mem::size_of_val(&s), &s)).map(drop)
    }
}

/// 把当前线程的栈锁在内存里,并保证 `depth` 字节以内的栈都已分配。
/// 堆上的预留缓冲由使用者用 `lock_slice` 锁。
pub fn lock_stack(depth: usize) -> io::Result<()> {
    // 分块压栈,逐页写到,免得以后第一次用到时才缺页。
    #[inline(never)]
    fn touch(left: usize) -> io::Result<()> {
        let mut page = [0u8; 4096];
        std::hint::black_box(&mut page);
        lock_slice(&page)?;
        if left > 4096 {
            touch(left - 4096)?;
        }
        std::hint::black_box(&page);
        Ok(())
    }
    touch(depth.min(512 * 1024))
}

/// 锁住一段内存,不被换出。
pub fn lock_slice<T>(s: &[T]) -> io::Result<()> {
    if std::mem::size_of_val(s) == 0 {
        return Ok(());
    }
    // SAFETY: 地址范围来自有效切片;mlock 不改内容。
    cvt(unsafe { libc::mlock(s.as_ptr().cast(), std::mem::size_of_val(s)) }).map(drop)
}

/// 整个进程都锁住,用到哪页锁哪页:只预留没用到的不填实,否则小内存的机器光线程栈就能撑爆。
/// 全表时占用可观,默认不用。锁住的内存分配器也还不回去。
///
/// 可锁的量有上限时不锁,返回错误:锁上之后一超限,申请内存就会失败,进程跟着退出。
pub fn lock_all() -> io::Result<()> {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    if !has_cap(&status, CAP_IPC_LOCK) {
        // SAFETY: 全零是合法的 `rlimit`,由内核填写。
        let r = unsafe {
            let mut r: libc::rlimit = std::mem::zeroed();
            cvt(libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut r))?;
            r
        };
        if r.rlim_cur != libc::RLIM_INFINITY {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
    }
    let how = libc::MCL_CURRENT | libc::MCL_FUTURE | libc::MCL_ONFAULT;
    // SAFETY: 不涉及内存访问。
    cvt(unsafe { libc::mlockall(how) }).map(drop)
}

/// 锁住现在已有的映射:程序代码、已经起来的线程的栈和堆,用到哪页锁哪页。以后新映射的不算,
/// 所以在关键线程起来之后、大量占内存的部分起来之前调。
pub fn lock_current() -> io::Result<()> {
    // SAFETY: 不涉及内存访问。
    cvt(unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_ONFAULT) }).map(drop)
}

const CAP_IPC_LOCK: u32 = 14;

fn has_cap(status: &str, cap: u32) -> bool {
    let v = status.lines().find_map(|l| l.strip_prefix("CapEff:"));
    v.and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
        .is_some_and(|v| v & 1 << cap != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_effective_capabilities() {
        let s = "CapPrm:\t000001ffffffffff\nCapEff:\t0000000000004000\n";
        assert!(has_cap(s, CAP_IPC_LOCK) && !has_cap(s, 12) && !has_cap("", 14));
    }

    #[test]
    fn workers_leave_a_core_free() {
        // SAFETY: 只读取刚填好的集合。
        let count = || unsafe { libc::CPU_COUNT(&cpu_set().unwrap()) };
        let total = count();
        let p = SchedPolicy {
            reserve_cores: 1,
            ..Default::default()
        };
        let n = spawn("w", Class::Worker, p, |e| panic!("{e}"), count)
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(n, if total >= 2 { total - 1 } else { total });
    }

    /// 缺省不调低工作线程;设了才调。
    #[test]
    fn workers_keep_the_priority_of_the_process() {
        // SAFETY: 只读本线程的 nice。
        let nice = || unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
        let of = |p| {
            let t = spawn("w", Class::Worker, p, |e| panic!("{e}"), nice);
            t.unwrap().join().unwrap()
        };
        let p = SchedPolicy::default();
        assert_eq!(of(p), nice());
        // 内核最低只到 19;本进程已经是 19 时,这一条分不出设没设
        let worker_nice = (nice().max(0) + 3).min(19);
        assert_eq!(of(SchedPolicy { worker_nice, ..p }), worker_nice);
    }

    #[test]
    fn missing_privilege_is_not_fatal() {
        let r = spawn("bfd", Class::Critical, SchedPolicy::default(), |_| {}, || 7);
        assert_eq!(r.unwrap().join().unwrap(), 7);
    }
}
