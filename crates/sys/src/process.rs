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
    // SAFETY: 不涉及内存参数,分配器自己加锁。
    unsafe {
        libc::malloc_trim(0);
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

/// 现在以哪个用户的身份访问文件。
pub fn euid() -> u32 {
    // SAFETY: 没有参数,不会失败。
    unsafe { libc::geteuid() }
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
