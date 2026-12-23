//! 信号:全部线程屏蔽,由主线程的事件循环从描述符里读。

use crate::fd::{cvt, own};
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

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

impl AsRawFd for Signals {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }
}
