//! 信号:全部线程屏蔽,由主线程的事件循环从描述符里读。

use crate::fd::{cvt, own};
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Signal {
    /// SIGHUP
    Reconfigure,
    /// SIGUSR1
    Dump,
    /// SIGTERM
    Shutdown,
}

pub struct Signals(OwnedFd);

impl Signals {
    /// 必须在起任何线程之前、`fork` 之后调用。
    ///
    /// SIGINT:BIRD 没有单独处理,默认直接终止进程,这里照旧不接。
    pub fn new() -> io::Result<Self> {
        // SAFETY: `set` 先由 `sigemptyset` 初始化再使用;SIGPIPE 设为忽略不涉及处理函数。
        unsafe {
            let mut set: libc::sigset_t = mem::zeroed();
            libc::sigemptyset(&mut set);
            for s in [libc::SIGHUP, libc::SIGUSR1, libc::SIGTERM] {
                libc::sigaddset(&mut set, s);
            }
            cvt(libc::sigprocmask(
                libc::SIG_BLOCK,
                &set,
                std::ptr::null_mut(),
            ))?;
            libc::signal(libc::SIGPIPE, libc::SIG_IGN);
            own(libc::signalfd(
                -1,
                &set,
                libc::SFD_CLOEXEC | libc::SFD_NONBLOCK,
            ))
            .map(Self)
        }
    }

    pub fn read(&self) -> Option<Signal> {
        // SAFETY: 全零是合法的 `signalfd_siginfo`;长度与缓冲区一致。
        let (n, si) = unsafe {
            let mut si: libc::signalfd_siginfo = mem::zeroed();
            let len = mem::size_of::<libc::signalfd_siginfo>();
            let n = libc::read(
                self.0.as_raw_fd(),
                (&mut si as *mut _ as *mut u8).cast(),
                len,
            );
            (n == len as isize, si)
        };
        if !n {
            return None;
        }
        match si.ssi_signo as libc::c_int {
            libc::SIGHUP => Some(Signal::Reconfigure),
            libc::SIGUSR1 => Some(Signal::Dump),
            _ => Some(Signal::Shutdown),
        }
    }
}

/// 标准库给 SIGSEGV、SIGBUS 装的处理函数:栈溢出时留一句话。
static OLD: [AtomicUsize; 2] = [const { AtomicUsize::new(0) }; 2];

/// 标准库的处理函数遇到不是栈溢出的,恢复默认动作就返回,等出错的指令再错一次。别的进程用 `kill`
/// 发来的不会再错,于是第一下没有反应,与 BIRD 不同。这里把那种挑出来,让它当场生效。
///
/// 起线程之前调一次。
pub fn die_when_told() {
    for (sig, old) in [libc::SIGSEGV, libc::SIGBUS].into_iter().zip(&OLD) {
        // SAFETY: 全零是合法的 `sigaction`;先取出原来的,标志和屏蔽字照旧(包括用备用栈),
        // 只换处理函数;签名与 `SA_SIGINFO` 要求的一致。
        unsafe {
            let mut a: libc::sigaction = mem::zeroed();
            if libc::sigaction(sig, std::ptr::null(), &mut a) != 0
                || a.sa_flags & libc::SA_SIGINFO == 0
            {
                continue;
            }
            old.store(a.sa_sigaction, Ordering::Release);
            a.sa_sigaction = fault as *const () as usize;
            libc::sigaction(sig, &a, std::ptr::null_mut());
        }
    }
}

/// 只调用信号处理函数里允许调的。
extern "C" fn fault(sig: libc::c_int, info: *mut libc::siginfo_t, ctx: *mut libc::c_void) {
    type Handler = extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void);
    let old = OLD[usize::from(sig == libc::SIGBUS)].load(Ordering::Acquire);
    // SAFETY: 内核按 `SA_SIGINFO` 给的 `info` 有效;`old` 非零时是 `die_when_told` 存下的同一签名的函数。
    unsafe {
        // 大于零是内核报的真出错
        if (*info).si_code > 0 && old != 0 {
            mem::transmute::<usize, Handler>(old)(sig, info, ctx);
        } else {
            // 处理期间这个信号被屏蔽着,返回时才送达,进程就此终止
            libc::signal(sig, libc::SIG_DFL);
            libc::raise(sig);
        }
    }
}

impl AsRawFd for Signals {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}
