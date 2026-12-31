//! 模型里的内核:唤醒描述符(eventfd)、另一个套接字(控制口)、epoll。
//! 内核自己有锁,所以用一把锁表示;`epoll` 一直等而没有东西会再来,就是死锁,由 loom 报出来。

use loom::sync::{Condvar, Mutex};
use std::ffi::c_int;
use std::io;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Default)]
pub struct BTime(pub i64);
impl BTime {
    /// 时刻不走:这里不检查计时器。
    pub fn now() -> Self {
        BTime(1)
    }
}

/// 从没接上过监视线程的样子。
pub struct Alarm;
impl Alarm {
    pub fn delayed(&self, _: i64) {}
}

pub struct OwnedFd(i32);
pub trait AsRawFd {
    fn as_raw_fd(&self) -> i32;
}
impl AsRawFd for OwnedFd {
    fn as_raw_fd(&self) -> i32 {
        self.0
    }
}
/// 控制口的套接字;编号就是它登记时用的 `Token`。
pub struct Socket;
impl AsRawFd for Socket {
    fn as_raw_fd(&self) -> i32 {
        -1
    }
}
/// 这里的系统调用出错时返回负的错误号。
pub fn cvt(r: i32) -> io::Result<i32> {
    match r {
        0.. => Ok(r),
        e => Err(io::Error::from_raw_os_error(-e)),
    }
}
pub fn own(fd: i32) -> io::Result<OwnedFd> {
    Ok(OwnedFd(fd))
}

#[derive(Default)]
struct One {
    /// eventfd 的计数。
    count: u64,
    /// 控制口可读;对端复位了。
    ready: bool,
    reset: bool,
    /// 它登记在这个 epoll 上的编号,和关心什么。
    entry: Option<(u64, c_int)>,
}
struct Kernel {
    /// 每个事件循环一份:epoll 的编号是 2k,它的 eventfd 是 2k+1。
    all: Mutex<Vec<One>>,
    changed: Condvar,
}
loom::lazy_static! {
    static ref K: Kernel = Kernel { all: Mutex::new(Vec::new()), changed: Condvar::new() };
}

/// 控制口来了东西 / 读空了。`k`:第几个事件循环。
pub fn socket(k: usize, ready: bool) {
    K.all.lock().unwrap()[k].ready = ready;
    K.changed.notify_all();
}

/// 对端复位。只要登记着,关不关心都会一直报。
pub fn reset(k: usize) {
    K.all.lock().unwrap()[k].reset = true;
    K.changed.notify_all();
}

#[allow(non_camel_case_types, clippy::missing_safety_doc)]
pub mod libc {
    use super::{One, K};
    pub use std::ffi::{c_int, c_void};
    pub const EPOLL_CLOEXEC: c_int = 0;
    pub const EFD_CLOEXEC: c_int = 0;
    pub const EFD_NONBLOCK: c_int = 0;
    pub const EPOLL_CTL_ADD: c_int = 1;
    pub const EPOLL_CTL_DEL: c_int = 2;
    pub const EPOLL_CTL_MOD: c_int = 3;
    pub const EPOLLIN: c_int = 1;
    pub const EPOLLOUT: c_int = 4;
    pub const EPOLLERR: c_int = 8;
    pub const EPOLLHUP: c_int = 16;
    pub const EPOLLRDHUP: c_int = 0x2000;
    pub const ENOENT: c_int = 2;
    pub const ENOSYS: c_int = 38;
    #[derive(Clone, Copy)]
    pub struct epoll_event {
        pub events: u32,
        pub u64: u64,
    }
    #[allow(dead_code)]
    pub struct timespec {
        pub tv_sec: i64,
        pub tv_nsec: i64,
    }
    pub unsafe fn epoll_create1(_: c_int) -> c_int {
        let mut a = K.all.lock().unwrap();
        a.push(One::default());
        (a.len() as c_int - 1) * 2
    }
    /// 紧跟在 `epoll_create1` 之后调,归刚建的那个。
    pub unsafe fn eventfd(_: u32, _: c_int) -> c_int {
        (K.all.lock().unwrap().len() as c_int - 1) * 2 + 1
    }
    pub unsafe fn epoll_ctl(ep: c_int, op: c_int, fd: c_int, ev: *mut epoll_event) -> c_int {
        if fd >= 0 {
            return 0; // 唤醒描述符,一直登记着
        }
        let e = &mut K.all.lock().unwrap()[ep as usize / 2].entry;
        if op != EPOLL_CTL_ADD && e.is_none() {
            return -ENOENT;
        }
        *e = (op != EPOLL_CTL_DEL).then(|| ((*ev).u64, (*ev).events as c_int));
        0
    }
    pub unsafe fn write(fd: c_int, _: *const c_void, n: usize) -> isize {
        K.all.lock().unwrap()[fd as usize / 2].count += 1;
        K.changed.notify_all();
        n as isize
    }
    pub unsafe fn read(fd: c_int, _: *mut c_void, n: usize) -> isize {
        K.all.lock().unwrap()[fd as usize / 2].count = 0;
        n as isize
    }
    pub unsafe fn epoll_pwait2(
        ep: c_int,
        evs: *mut epoll_event,
        _: c_int,
        ts: *const timespec,
        _: *const c_void,
    ) -> c_int {
        let mut a = K.all.lock().unwrap();
        loop {
            let one = &a[ep as usize / 2];
            let mut n = 0;
            let wake = (one.count > 0).then_some((u64::MAX, EPOLLIN));
            let sock = one.entry.map(|(d, want)| {
                let read = if one.ready { want & EPOLLIN } else { 0 };
                let bad = if one.reset { EPOLLERR | EPOLLHUP } else { 0 };
                (d, read | bad)
            });
            for (d, what) in wake.into_iter().chain(sock) {
                if what != 0 {
                    *evs.add(n) = epoll_event {
                        events: what as u32,
                        u64: d,
                    };
                    n += 1;
                }
            }
            if n > 0 {
                return n as c_int;
            }
            if !ts.is_null() {
                // 有时限的,随时可能到点
                drop(a);
                loom::thread::yield_now();
                return 0;
            }
            a = K.changed.wait(a).unwrap();
        }
    }
    pub unsafe fn epoll_wait(_: c_int, _: *mut epoll_event, _: c_int, _: c_int) -> c_int {
        unreachable!("只在老内核上用")
    }
}
