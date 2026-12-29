//! rtnetlink:报文的拼装与解析、套接字。
//!
//! 解析只用安全的切片操作,任何输入都不会 panic;多字节整数是本机字节序。

pub mod label;
pub mod link;
pub mod route;

use crate::fd::{cvt, cvt_len, own, set_int, setsockopt};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

pub const NLMSG_ERROR: u16 = libc::NLMSG_ERROR as u16;
pub const NLMSG_DONE: u16 = libc::NLMSG_DONE as u16;
const HDR: usize = 16;

fn align(n: usize) -> usize {
    n.saturating_add(3) & !3
}

pub(crate) fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(o..)?.first_chunk().copied()?))
}
pub(crate) fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(o..)?.first_chunk().copied()?))
}

/// 一条 netlink 报文(不含头)。
#[derive(Clone, Copy, Debug)]
pub struct Msg<'a> {
    pub ty: u16,
    pub flags: u16,
    pub seq: u32,
    /// 谁发起的(套接字的端口),内核自己的是 0。
    pub pid: u32,
    pub body: &'a [u8],
}

impl Msg<'_> {
    /// `NLMSG_ERROR` 里的错误号(0 = 成功)。
    pub fn error(&self) -> Option<i32> {
        (self.ty == NLMSG_ERROR)
            .then(|| u32_at(self.body, 0).map_or(libc::EBADMSG, |e| (e as i32).wrapping_neg()))
    }
}

/// 逐条取出一个数据报里的报文;遇到长度不对的就停。
pub struct Msgs<'a>(pub &'a [u8]);

impl<'a> Iterator for Msgs<'a> {
    type Item = Msg<'a>;
    fn next(&mut self) -> Option<Msg<'a>> {
        let len = u32_at(self.0, 0)? as usize;
        let body = self.0.get(HDR..len)?;
        let m = Msg {
            ty: u16_at(self.0, 4)?,
            flags: u16_at(self.0, 6)?,
            seq: u32_at(self.0, 8)?,
            pid: u32_at(self.0, 12)?,
            body,
        };
        self.0 = self.0.get(align(len)..).unwrap_or(&[]);
        Some(m)
    }
}

/// 逐个取出属性 `(类型, 内容)`,类型已去掉嵌套等标志位。
pub struct Attrs<'a>(pub &'a [u8]);

impl<'a> Iterator for Attrs<'a> {
    type Item = (u16, &'a [u8]);
    fn next(&mut self) -> Option<Self::Item> {
        let len = u16_at(self.0, 0)? as usize;
        let ty = u16_at(self.0, 2)? & 0x3fff;
        let v = self.0.get(4..len)?;
        self.0 = self.0.get(align(len)..).unwrap_or(&[]);
        Some((ty, v))
    }
}

/// 报文缓冲区,可以连着放多条。
#[derive(Default)]
pub struct Builder {
    buf: Vec<u8>,
    start: usize,
}

impl Builder {
    pub fn with_capacity(n: usize) -> Self {
        Self {
            buf: Vec::with_capacity(n),
            start: 0,
        }
    }
    pub fn clear(&mut self) {
        self.buf.clear();
    }
    pub fn len(&self) -> usize {
        self.buf.len()
    }
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    pub fn bytes(&self) -> &[u8] {
        &self.buf
    }
    pub fn begin(&mut self, ty: u16, flags: u16, seq: u32) {
        self.start = self.buf.len();
        self.buf.extend([0; 4]);
        self.buf.extend(ty.to_ne_bytes());
        self.buf.extend(flags.to_ne_bytes());
        self.buf.extend(seq.to_ne_bytes());
        self.buf.extend([0; 4]);
    }
    pub fn raw(&mut self, b: &[u8]) {
        self.buf.extend(b);
        self.pad();
    }
    fn pad(&mut self) {
        while !self.buf.len().is_multiple_of(4) {
            self.buf.push(0);
        }
    }
    pub fn attr(&mut self, ty: u16, v: &[u8]) {
        self.buf.extend((v.len() as u16 + 4).to_ne_bytes());
        self.buf.extend(ty.to_ne_bytes());
        self.raw(v);
    }
    pub fn attr_u32(&mut self, ty: u16, v: u32) {
        self.attr(ty, &v.to_ne_bytes());
    }
    /// 开始一个嵌套属性,返回值交给 `close`。
    pub fn open(&mut self, ty: u16) -> usize {
        let at = self.buf.len();
        self.attr(ty, &[]);
        at
    }
    /// 回填从 `at` 开始的结构的 16 位长度(嵌套属性和 `rtnexthop` 都是这个布局)。
    pub fn close(&mut self, at: usize) {
        let n = (self.buf.len() - at) as u16;
        if let Some(b) = self.buf.get_mut(at..at + 2) {
            b.copy_from_slice(&n.to_ne_bytes());
        }
    }
    pub fn end(&mut self) {
        let n = (self.buf.len() - self.start) as u32;
        if let Some(b) = self.buf.get_mut(self.start..self.start + 4) {
            b.copy_from_slice(&n.to_ne_bytes());
        }
    }
}

pub struct Socket {
    fd: OwnedFd,
}

/// 内核一次最多给 32 KB(`NLMSG_GOODSIZE` 之上按读取长度分配),留一倍余量。
pub const RX_BUF: usize = 65536;

impl Socket {
    /// `groups` 是 `RTMGRP_*` 的或;0 表示不订阅通知。阻塞。
    pub fn open(groups: u32) -> io::Result<Self> {
        // SAFETY: 不涉及内存。
        let fd = own(unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        })?;
        // SAFETY: 全零是合法的 `sockaddr_nl`;长度与类型相符。
        unsafe {
            let mut sa: libc::sockaddr_nl = std::mem::zeroed();
            sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            sa.nl_groups = groups;
            cvt(libc::bind(
                fd.as_raw_fd(),
                (&sa as *const libc::sockaddr_nl).cast(),
                std::mem::size_of_val(&sa) as libc::socklen_t,
            ))?;
        }
        Ok(Self { fd })
    }

    /// 让内核按请求里的表号过滤(4.20 起)。不支持时一次扫描会给出所有表。
    pub fn set_strict(&self) -> io::Result<()> {
        set_int(
            self.fd.as_raw_fd(),
            libc::SOL_NETLINK,
            libc::NETLINK_GET_STRICT_CHK,
            1,
        )
    }
    /// 出错应答里不附带原请求,省接收缓冲。
    pub fn set_cap_ack(&self) -> io::Result<()> {
        set_int(
            self.fd.as_raw_fd(),
            libc::SOL_NETLINK,
            libc::NETLINK_CAP_ACK,
            1,
        )
    }
    /// 需要 `CAP_NET_ADMIN` 才能超过系统上限;没有时退回普通设置。
    pub fn set_rcvbuf(&self, n: usize) -> io::Result<()> {
        let v = n.min(i32::MAX as usize) as libc::c_int;
        setsockopt(
            self.fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUFFORCE,
            &v,
        )
        .or_else(|_| set_int(self.fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVBUF, v))
    }

    /// 订阅一组通知;编号大于 31 的也行。
    pub fn join(&self, group: u32) -> io::Result<()> {
        let g = group as libc::c_int;
        set_int(
            self.fd.as_raw_fd(),
            libc::SOL_NETLINK,
            libc::NETLINK_ADD_MEMBERSHIP,
            g,
        )
    }
    /// 内核给这个套接字的端口号。
    pub fn port(&self) -> io::Result<u32> {
        // SAFETY: 全零是合法的 `sockaddr_nl`,由内核填写;长度与类型相符。
        unsafe {
            let mut sa: libc::sockaddr_nl = std::mem::zeroed();
            let mut n = std::mem::size_of_val(&sa) as libc::socklen_t;
            cvt(libc::getsockname(
                self.fd.as_raw_fd(),
                (&mut sa as *mut libc::sockaddr_nl).cast(),
                &mut n,
            ))?;
            Ok(sa.nl_pid)
        }
    }

    pub fn send(&self, b: &[u8]) -> io::Result<()> {
        // SAFETY: 指针和长度来自同一个切片。
        let n = cvt_len(unsafe { libc::send(self.fd.as_raw_fd(), b.as_ptr().cast(), b.len(), 0) })?;
        if n == b.len() {
            Ok(())
        } else {
            Err(io::ErrorKind::WriteZero.into())
        }
    }

    /// 收一个数据报。不是内核发来的丢弃并继续收。
    /// 内核因缓冲区满丢了消息时返回 `ENOBUFS`,调用者要重新同步。
    pub fn recv(&self, buf: &mut [u8], wait: bool) -> io::Result<usize> {
        loop {
            // SAFETY: 全零是合法的 `sockaddr_nl` / `msghdr`;所有指针在调用期间有效。
            let (n, pid, flags) = unsafe {
                let mut sa: libc::sockaddr_nl = std::mem::zeroed();
                let mut iov = libc::iovec {
                    iov_base: buf.as_mut_ptr().cast(),
                    iov_len: buf.len(),
                };
                let mut m: libc::msghdr = std::mem::zeroed();
                m.msg_name = (&mut sa as *mut libc::sockaddr_nl).cast();
                m.msg_namelen = std::mem::size_of_val(&sa) as libc::socklen_t;
                m.msg_iov = &mut iov;
                m.msg_iovlen = 1;
                let fl = if wait { 0 } else { libc::MSG_DONTWAIT };
                let n = cvt_len(libc::recvmsg(self.fd.as_raw_fd(), &mut m, fl));
                (n, sa.nl_pid, m.msg_flags)
            };
            let n = match n {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                r => r?,
            };
            if pid != 0 {
                continue;
            }
            if flags & libc::MSG_TRUNC != 0 {
                // 有内容丢了,等同于缓冲区溢出。
                return Err(io::Error::from_raw_os_error(libc::ENOBUFS));
            }
            return Ok(n);
        }
    }

    /// 发一个 dump 请求并逐条交给 `f`。阻塞到结束。
    pub fn dump(
        &self,
        req: &Builder,
        seq: u32,
        buf: &mut [u8],
        mut f: impl FnMut(Msg<'_>),
    ) -> io::Result<()> {
        self.send(req.bytes())?;
        loop {
            let n = self.recv(buf, true)?;
            for m in Msgs(buf.get(..n).unwrap_or(&[])) {
                if m.seq != seq {
                    continue;
                }
                match m.ty {
                    NLMSG_DONE => {
                        // 结束报文里带着 dump 的返回值。
                        return match u32_at(m.body, 0).map_or(0, |e| e as i32) {
                            e if e < 0 => Err(io::Error::from_raw_os_error(-e)),
                            _ => Ok(()),
                        };
                    }
                    NLMSG_ERROR => {
                        return Err(io::Error::from_raw_os_error(
                            m.error().unwrap_or(libc::EBADMSG),
                        ))
                    }
                    _ => f(m),
                }
            }
        }
    }
}

impl AsRawFd for Socket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

#[cfg(test)]
pub(crate) mod testutil {
    /// 小型确定性随机数,模糊测试用。
    pub struct Rng(pub u64);
    impl Rng {
        pub fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        pub fn below(&mut self, n: usize) -> usize {
            (self.next() % n.max(1) as u64) as usize
        }
    }
    /// 对 `seed` 随机改字节、截断、拼接,交给 `f`;只要不 panic 就算过。
    pub fn mutate(seed: &[u8], rounds: usize, mut f: impl FnMut(&[u8])) {
        let mut r = Rng(0x9e37_79b9_7f4a_7c15 ^ seed.len() as u64);
        for _ in 0..rounds {
            let mut b = seed.to_vec();
            for _ in 0..r.below(8) {
                if b.is_empty() {
                    break;
                }
                let i = r.below(b.len());
                match r.below(4) {
                    0 => b[i] = r.next() as u8,
                    1 => b[i] = [0, 1, 0x7f, 0x80, 0xff][r.below(5)],
                    2 => b.truncate(i),
                    _ => {
                        let t = b[i..].to_vec();
                        b.extend(t);
                    }
                }
            }
            f(&b);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_then_parse() {
        let mut b = Builder::default();
        b.begin(24, 5, 9);
        b.raw(&[1, 2, 3, 4]);
        b.attr(7, b"abc");
        let n = b.open(8);
        b.attr_u32(1, 42);
        b.close(n);
        b.end();
        b.begin(25, 0, 10);
        b.end();
        let v: Vec<_> = Msgs(b.bytes()).collect();
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].ty, v[0].flags, v[0].seq), (24, 5, 9));
        let a: Vec<_> = Attrs(&v[0].body[4..]).collect();
        assert_eq!(a[0], (7, &b"abc"[..]));
        assert_eq!(Attrs(a[1].1).next(), Some((1, &42u32.to_ne_bytes()[..])));
        assert_eq!((v[1].ty, v[1].seq, v[1].body.len()), (25, 10, 0));
    }

    #[test]
    fn broken_lengths_stop_iteration() {
        assert!(Msgs(&[]).next().is_none());
        assert!(Msgs(&[0; 15]).next().is_none());
        assert!(Msgs(&[0; 64]).next().is_none());
        assert!(Msgs(&[0xff; 64]).next().is_none());
        assert!(Attrs(&[3, 0, 0, 0]).next().is_none());
        assert!(Attrs(&[9, 0, 0, 0, 1]).next().is_none());
    }
}
