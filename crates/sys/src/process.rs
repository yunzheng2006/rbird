//! 进程层面的事:转后台、换用户、用户名查询。顺序由守护进程按 BIRD 的 `main()` 安排。

use crate::fd::cvt;
use std::ffi::CString;
use std::fs::OpenOptions;
use std::io;
use std::os::fd::AsRawFd;

/// 让分配器把整页空着的内存还给系统。会依次锁住每个分配区,耗时随堆的大小涨
/// (几百 MB 时几十毫秒),只在大批释放之后调,不要在有时限的线程里调。
pub fn trim_heap() {
    #[cfg(target_env = "gnu")]
    {
        // SAFETY: 不涉及内存参数,分配器自己加锁。
        unsafe { libc::malloc_trim(0) };
        tops::trim();
    }
}

/// 起线程时在新线程里调一次,之后 [`trim_heap`] 才缩得了这个线程的堆顶。
pub fn hold_heap() {
    #[cfg(target_env = "gnu")]
    tops::hold();
}

/// 各线程的堆顶。
///
/// `malloc_trim` 还的是夹在中间的空页,除了主线程的堆,别的堆末尾那一整块它不动,一大批释放之后常剩十几到几十 MB。
/// 那一块只在往这个堆里释放大块时才缩。缩的是被释放的那块所在的堆,由谁来释放都行:所以每个线程起来时留一小块
/// 当把手,由调的人把它撑大再缩回去,缩下来的那截就是一次大块释放。线程自己不用醒来。
#[cfg(target_env = "gnu")]
mod tops {
    use libc::c_void;
    use std::sync::{Mutex, PoisonError};

    struct Handle(*mut c_void);
    // SAFETY: 那一小块没有别人用,只在锁里碰;分配器允许换线程释放和改大小。
    unsafe impl Send for Handle {}
    static HANDLES: Mutex<Vec<Handle>> = Mutex::new(Vec::new());
    /// 常驻的线程没这么多;再多就是短命的,不留。
    const MOST: usize = 128;
    const SMALL: usize = 64;
    /// 释放超过 64 KB 才会去缩堆顶;不到 128 KB 就不会另外映射一块。
    const BIG: usize = 100 << 10;
    /// 堆顶空着不到这么多不缩。
    const LEAVE: i32 = 1 << 20;
    /// 平时的门槛。分配器自己会随释放过的大块往上调,最高 64 MB;设过一次就不再自己调,所以要给个定值:
    /// 太低的话灌表时反复缩了又长。
    const USUAL: i32 = 32 << 20;

    pub fn hold() {
        // 不能直接要一小块:线程刚起来时放掉过父线程交给它的东西,那块留在本线程的小块缓存里,
        // 再要一小块拿到的就是它,属于父线程的堆。大块不走缓存,一定出自自己的堆,要来再缩小
        // SAFETY: 普通分配;失败返回空,不收。
        let p = unsafe { libc::malloc(BIG) };
        if p.is_null() {
            return;
        }
        // SAFETY: `p` 刚分配;缩不了时原来那块还在。
        let q = unsafe { libc::realloc(p, SMALL) };
        let p = if q.is_null() { p } else { q };
        let mut g = HANDLES.lock().unwrap_or_else(PoisonError::into_inner);
        if g.len() < MOST {
            g.push(Handle(p));
        } else {
            drop(g);
            // SAFETY: 刚分配的,没给过别人。
            unsafe { libc::free(p) };
        }
    }

    pub fn trim() {
        let mut g = HANDLES.lock().unwrap_or_else(PoisonError::into_inner);
        if g.is_empty() {
            return;
        }
        // SAFETY: 只改分配器的门槛。
        unsafe { libc::mallopt(libc::M_TRIM_THRESHOLD, LEAVE) };
        for h in g.iter_mut() {
            for n in [BIG, SMALL] {
                // SAFETY: `h.0` 是 `malloc`/`realloc` 给的,只有这里用;失败时原来那块不变。
                let p = unsafe { libc::realloc(h.0, n) };
                if p.is_null() {
                    break;
                }
                h.0 = p;
            }
        }
        // SAFETY: 同上。
        unsafe { libc::mallopt(libc::M_TRIM_THRESHOLD, USUAL) };
    }
}

/// 让内核不再给这个进程用透明大页,之后起的线程也一样。官方启动时就这么做。
///
/// 系统设成 `always` 时,后台会把只剩一页在用的 2 MB 也合成整块,分配器零碎还掉的页因此可能又被占上。
pub fn no_huge_pages() -> io::Result<()> {
    let (on, no): (libc::c_ulong, libc::c_ulong) = (1, 0);
    // SAFETY: 不涉及内存参数;没用到的几个按接口要求给 0。
    cvt(unsafe { libc::prctl(libc::PR_SET_THP_DISABLE, on, no, no, no) }).map(drop)
}

/// 常驻的匿名内存,和从堆里分配出去的(含单独映射的大块),都是字节数;取不到时没有。
/// 逐个锁住各分配区、把空闲块走一遍,碎块多时不算快,别放进常做的事里。
pub fn heap_use() -> Option<(u64, u64)> {
    #[cfg(target_env = "gnu")]
    {
        // SAFETY: 没有参数,返回一份统计。
        let m = unsafe { libc::mallinfo2() };
        let t = std::fs::read_to_string("/proc/self/status").ok()?;
        let l = t.lines().find_map(|l| l.strip_prefix("RssAnon:"))?;
        let kb: u64 = l.trim().trim_end_matches("kB").trim().parse().ok()?;
        Some((kb * 1024, (m.uordblks + m.hblkhd) as u64))
    }
    #[cfg(not(target_env = "gnu"))]
    None
}

/// `get_uid`:数字直接用,否则查系统。
pub fn uid_of(name: &str) -> Option<u32> {
    if let Ok(n) = name.parse() {
        return Some(n);
    }
    let c = CString::new(name).ok()?;
    // SAFETY: 只在单线程的启动阶段调用;返回的指针立即读完,不保留。
    unsafe {
        let p = libc::getpwnam(c.as_ptr());
        p.as_ref().map(|p| p.pw_uid)
    }
}

pub fn gid_of(name: &str) -> Option<u32> {
    if let Ok(n) = name.parse() {
        return Some(n);
    }
    let c = CString::new(name).ok()?;
    // SAFETY: 同 `uid_of`。
    unsafe {
        let p = libc::getgrnam(c.as_ptr());
        p.as_ref().map(|p| p.gr_gid)
    }
}

/// 用户的主组;系统里没有这个用户时返回 `None`。
pub fn primary_gid(uid: u32) -> Option<u32> {
    // SAFETY: 同 `uid_of`。
    unsafe { libc::getpwuid(uid).as_ref().map(|p| p.pw_gid) }
}

/// 换组。附加组先清空:留着它们等于没降权。
pub fn drop_gid(gid: u32) -> io::Result<()> {
    // SAFETY: 不涉及内存;附加组传空表。
    unsafe {
        cvt(libc::setgroups(0, std::ptr::null()))?;
        cvt(libc::setresgid(gid, gid, gid)).map(drop)
    }
}

/// 换到普通用户,留下收发报文和改路由要用的权限(`sysdep/linux/syspriv.h`)。
/// 比 BIRD 多留 `SYS_NICE` 与 `IPC_LOCK`:提高关键线程优先级、锁内存用。
pub fn drop_uid(uid: u32) -> io::Result<()> {
    #[repr(C)]
    struct Hdr {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const KEEP: [u32; 6] = [10, 11, 12, 13, 14, 23];
    let caps = KEEP.iter().fold(0u32, |a, c| a | 1 << c);
    let hdr = Hdr {
        version: 0x2008_0522,
        pid: 0,
    };
    // 第二个元素是编号 32 以上的权限,全部放弃
    let set = |permitted: u32| {
        let d = [
            Data {
                effective: caps,
                permitted,
                inheritable: 0,
            },
            Data {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
        ];
        // SAFETY: 两个结构的布局与内核的 v3 接口一致,调用期间有效。
        cvt(unsafe { libc::syscall(libc::SYS_capset, &hdr, d.as_ptr()) as libc::c_int }).map(drop)
    };
    // SAFETY: 都不涉及内存访问。
    unsafe {
        cvt(libc::prctl(libc::PR_SET_KEEPCAPS, 1))?;
        cvt(libc::setresuid(uid, uid, uid))?;
    }
    // 换用户后有效权限被清空,从仍然保留的许可集里取回
    set(caps)
}

/// 转后台。父进程返回 `true`,应当立即退出。必须在起线程之前调用。
pub fn daemonize() -> io::Result<bool> {
    // SAFETY: 此时进程只有一个线程,子进程可以继续正常使用堆和标准库。
    if cvt(unsafe { libc::fork() })? > 0 {
        return Ok(true);
    }
    let null = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    // SAFETY: 不涉及内存;`null` 在调用期间有效。
    unsafe {
        libc::setsid();
        for fd in 0..3 {
            cvt(libc::dup2(null.as_raw_fd(), fd))?;
        }
    }
    Ok(false)
}

pub fn hostname() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|s| s.trim_end().to_string())
}

/// 本进程的常驻内存,字节。
pub fn rss() -> u64 {
    let t = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
    let pages: u64 = t
        .split(' ')
        .nth(1)
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    // SAFETY: 不涉及内存访问。
    pages * unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(0) as u64
}

/// 与 `strerror` 相同的文字(标准库的 `Display` 会多一个 `(os error N)`)。
pub fn strerror(e: &io::Error) -> String {
    let s = e.to_string();
    match s.rfind(" (os error ") {
        Some(i) => s.get(..i).unwrap_or(&s).to_string(),
        None => s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 别的线程释放了一大批、自己睡着不动:堆末尾那一整块由这边缩掉,不用叫醒它。
    #[cfg(target_env = "gnu")]
    #[test]
    fn heap_tops_of_other_threads_shrink() {
        use std::sync::mpsc::channel;
        const MB: u64 = 1 << 20;
        let ((told, tell), (go, wait)) = (channel(), channel::<()>());
        let t = std::thread::spawn(move || {
            hold_heap();
            // 释放一块另外映射的大块,分配器就把门槛抬上去,之后堆顶不会自己缩
            drop(vec![1u8; 30 << 20]);
            let v: Vec<Vec<u8>> = (0..150_000).map(|i| vec![1; 200 + i % 7]).collect();
            drop(v);
            told.send(()).unwrap();
            wait.recv().unwrap();
        });
        tell.recv().unwrap();
        // 只做这一步还不掉那一块,后面才说明得了问题
        // SAFETY: 不涉及内存参数。
        unsafe { libc::malloc_trim(0) };
        let used = || heap_use().unwrap().0 / MB;
        let before = used();
        trim_heap();
        let after = used();
        assert!(before > after + 20, "{before} -> {after} MB");
        go.send(()).unwrap();
        t.join().unwrap();
    }

    #[test]
    fn names_and_messages() {
        assert_eq!(uid_of("0"), Some(0));
        assert_eq!(uid_of("root"), Some(0));
        assert_eq!(gid_of("no-such-group"), None);
        let e = io::Error::from_raw_os_error(libc::ENOENT);
        assert_eq!(strerror(&e), "No such file or directory");
        assert!(hostname().is_some_and(|h| !h.is_empty()));
    }
}
