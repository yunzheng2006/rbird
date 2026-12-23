//! 文件描述符与 `sockaddr` 的小工具。

use rbird_core::IfIndex;
use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// 把系统调用的返回值变成 `io::Result`。
pub(crate) fn cvt(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

pub(crate) fn cvt_len(r: libc::ssize_t) -> io::Result<usize> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r as usize)
    }
}

/// 接管一个刚由系统调用返回的描述符。
pub(crate) fn own(fd: libc::c_int) -> io::Result<OwnedFd> {
    let fd = cvt(fd)?;
    // SAFETY: `fd` 是系统调用刚成功返回的新描述符,没有别的持有者。
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub(crate) fn setsockopt<T>(
    fd: RawFd,
    level: libc::c_int,
    name: libc::c_int,
    val: &T,
) -> io::Result<()> {
    // SAFETY: 指针和长度都来自同一个有效引用,内核只读。
    cvt(unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (val as *const T).cast(),
            mem::size_of::<T>() as libc::socklen_t,
        )
    })
    .map(drop)
}

pub(crate) fn set_int(
    fd: RawFd,
    level: libc::c_int,
    name: libc::c_int,
    v: libc::c_int,
) -> io::Result<()> {
    setsockopt(fd, level, name, &v)
}

pub(crate) fn get_int(fd: RawFd, level: libc::c_int, name: libc::c_int) -> io::Result<libc::c_int> {
    let mut v: libc::c_int = 0;
    let mut len = mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `v` 与 `len` 都是本地变量,长度与类型相符。
    cvt(unsafe {
        libc::getsockopt(
            fd,
            level,
            name,
            (&mut v as *mut libc::c_int).cast(),
            &mut len,
        )
    })?;
    Ok(v)
}

/// 地址族。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Af {
    V4,
    V6,
}

impl Af {
    pub fn of(ip: IpAddr) -> Self {
        if ip.is_ipv4() {
            Af::V4
        } else {
            Af::V6
        }
    }
    pub fn raw(self) -> libc::c_int {
        match self {
            Af::V4 => libc::AF_INET,
            Af::V6 => libc::AF_INET6,
        }
    }
    pub fn unspecified(self) -> IpAddr {
        match self {
            Af::V4 => Ipv4Addr::UNSPECIFIED.into(),
            Af::V6 => Ipv6Addr::UNSPECIFIED.into(),
        }
    }
}

pub(crate) fn is_v6_link_local(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(a) if a.segments()[0] & 0xffc0 == 0xfe80)
}

pub(crate) fn zeroed_storage() -> libc::sockaddr_storage {
    // SAFETY: `sockaddr_storage` 是纯整数结构,全零是合法值。
    unsafe { mem::zeroed() }
}

/// 填 `sockaddr`。`scope` 只对 IPv6 本地链路地址有意义(与 BIRD 的 `sockaddr_fill6` 相同)。
pub(crate) fn fill_sockaddr(
    ip: IpAddr,
    port: u16,
    scope: IfIndex,
) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut ss = zeroed_storage();
    let len = match ip {
        IpAddr::V4(a) => {
            // SAFETY: `sockaddr_storage` 的大小和对齐足够放下 `sockaddr_in`。
            let sin = unsafe {
                &mut *(&mut ss as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in>()
            };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = port.to_be();
            sin.sin_addr.s_addr = u32::from(a).to_be();
            mem::size_of::<libc::sockaddr_in>()
        }
        IpAddr::V6(a) => {
            // SAFETY: 同上,`sockaddr_in6` 也放得下。
            let sin = unsafe {
                &mut *(&mut ss as *mut libc::sockaddr_storage).cast::<libc::sockaddr_in6>()
            };
            sin.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin.sin6_port = port.to_be();
            sin.sin6_addr.s6_addr = a.octets();
            if is_v6_link_local(ip) {
                sin.sin6_scope_id = scope.0;
            }
            mem::size_of::<libc::sockaddr_in6>()
        }
    };
    (ss, len as libc::socklen_t)
}

/// 读 `sockaddr`,返回地址、端口、IPv6 的 scope。
pub(crate) fn read_sockaddr(ss: &libc::sockaddr_storage) -> Option<(IpAddr, u16, IfIndex)> {
    match ss.ss_family as libc::c_int {
        libc::AF_INET => {
            // SAFETY: 地址族已确认,且存储区足够大、已初始化。
            let s = unsafe { &*(ss as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            Some((
                Ipv4Addr::from(u32::from_be(s.sin_addr.s_addr)).into(),
                u16::from_be(s.sin_port),
                IfIndex(0),
            ))
        }
        libc::AF_INET6 => {
            // SAFETY: 同上。
            let s = unsafe { &*(ss as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>() };
            Some((
                Ipv6Addr::from(s.sin6_addr.s6_addr).into(),
                u16::from_be(s.sin6_port),
                IfIndex(s.sin6_scope_id),
            ))
        }
        _ => None,
    }
}

pub(crate) fn set_nonblocking(fd: &impl AsRawFd) -> io::Result<()> {
    // SAFETY: 只改描述符标志,不涉及内存。
    let fl = cvt(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) })?;
    // SAFETY: 同上。
    cvt(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, fl | libc::O_NONBLOCK) }).map(drop)
}
