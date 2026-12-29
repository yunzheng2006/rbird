//! 套接字。全部非阻塞;`WouldBlock` 原样返回,由调用者配合 `Reactor` 重试。
//! 选项的语义和默认值对照 BIRD 的 `sysdep/unix/io.c` 与 `sysdep/linux/sysio.h`。

use crate::fd::{
    cvt, cvt_len, fill_sockaddr, get_int, own, read_sockaddr, set_int, set_nonblocking, setsockopt,
    zeroed_storage, Af,
};
use rbird_core::{IfIndex, Secret};
use std::ffi::OsStr;
use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

pub use crate::fd::Af as AddrFamily;

const TCP_MD5SIG_EXT: libc::c_int = 32;
const TCP_MD5SIG_FLAG_PREFIX: u8 = 1;
const IPV6_MINHOPCOUNT: libc::c_int = 73;
const IPV6_FREEBIND: libc::c_int = 78;
const UDP_NO_CHECK6_RX: libc::c_int = 102;
const MD5_MAX: usize = 80;

/// 各类 IP 套接字共有的选项。
#[derive(Clone, Debug, Default)]
pub struct SockOpts {
    /// 绑定到接口(`SO_BINDTODEVICE`):单跳 / 本地链路会话的接口,或者 VRF 设备。
    pub bind_dev: Option<String>,
    /// 本地链路地址用的接口编号。
    pub scope: IfIndex,
    pub ttl: Option<u8>,
    /// 收包的最小 TTL(GTSM)。TCP 由内核丢弃;数据报由 `DgramSocket::recv` 丢弃。
    pub min_ttl: Option<u8>,
    /// TOS / traffic class,含低两位。
    pub tos: Option<u8>,
    /// `SO_PRIORITY`。
    pub priority: Option<i32>,
    /// 允许绑定本机还没有的地址。
    pub freebind: bool,
}

impl SockOpts {
    fn apply_tcp(&self, fd: RawFd, af: Af) -> io::Result<()> {
        self.apply(fd, af)?;
        self.min_ttl.map_or(Ok(()), |t| set_min_ttl(fd, af, t))
    }

    /// 不含 `min_ttl`:内核只对 TCP 执行它,对 UDP 和 raw 设了也返回成功,但不拦包。
    fn apply(&self, fd: RawFd, af: Af) -> io::Result<()> {
        if let Some(dev) = &self.bind_dev {
            bind_device(fd, dev)?;
        }
        if let Some(t) = self.ttl {
            set_ttl(fd, af, t)?;
        }
        if let Some(t) = self.tos {
            match af {
                Af::V4 => set_int(fd, libc::IPPROTO_IP, libc::IP_TOS, t.into())?,
                Af::V6 => set_int(fd, libc::IPPROTO_IPV6, libc::IPV6_TCLASS, t.into())?,
            }
        }
        // 设 TOS 会顺带改优先级,所以优先级必须后设。
        if let Some(p) = self.priority {
            set_int(fd, libc::SOL_SOCKET, libc::SO_PRIORITY, p)?;
        }
        if self.freebind {
            match af {
                Af::V4 => set_int(fd, libc::IPPROTO_IP, libc::IP_FREEBIND, 1)?,
                Af::V6 => set_int(fd, libc::IPPROTO_IPV6, IPV6_FREEBIND, 1)?,
            }
        }
        Ok(())
    }
}

fn bind_device(fd: RawFd, dev: &str) -> io::Result<()> {
    if dev.len() >= libc::IFNAMSIZ {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // SAFETY: 指针和长度来自同一个切片,内核按长度读,不要求结尾的 0。
    cvt(unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            dev.as_ptr().cast(),
            dev.len() as libc::socklen_t,
        )
    })
    .map(drop)
}

fn set_ttl(fd: RawFd, af: Af, ttl: u8) -> io::Result<()> {
    match af {
        Af::V4 => set_int(fd, libc::IPPROTO_IP, libc::IP_TTL, ttl.into()),
        Af::V6 => set_int(fd, libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS, ttl.into()),
    }
}

fn set_min_ttl(fd: RawFd, af: Af, ttl: u8) -> io::Result<()> {
    match af {
        Af::V4 => set_int(fd, libc::IPPROTO_IP, libc::IP_MINTTL, ttl.into()),
        Af::V6 => set_int(fd, libc::IPPROTO_IPV6, IPV6_MINHOPCOUNT, ttl.into()),
    }
}

/// 一条 TCP MD5 密钥,按对端地址(段)匹配。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Md5Key {
    pub remote: IpAddr,
    /// `None` 表示单个地址。
    pub plen: Option<u8>,
    /// 对端是本地链路地址时的接口。
    pub scope: IfIndex,
    pub password: Secret,
}

#[repr(C)]
struct TcpMd5Sig {
    addr: libc::sockaddr_storage,
    flags: u8,
    prefixlen: u8,
    keylen: u16,
    ifindex: u32,
    key: [u8; MD5_MAX],
}

/// `password` 为空表示删除。
fn set_md5(fd: RawFd, k: &Md5Key, remove: bool) -> io::Result<()> {
    let pw: &[u8] = if remove { &[] } else { k.password.expose() };
    if pw.len() > MD5_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "The password for TCP MD5 Signature is too long",
        ));
    }
    let mut s = TcpMd5Sig {
        addr: fill_sockaddr(k.remote, 0, k.scope).0,
        flags: 0,
        prefixlen: 0,
        keylen: pw.len() as u16,
        ifindex: 0,
        key: [0; MD5_MAX],
    };
    for (d, b) in s.key.iter_mut().zip(pw) {
        *d = *b;
    }
    let name = match k.plen {
        None => libc::TCP_MD5SIG,
        Some(p) => {
            s.flags = TCP_MD5SIG_FLAG_PREFIX;
            s.prefixlen = p;
            TCP_MD5SIG_EXT
        }
    };
    match setsockopt(fd, libc::IPPROTO_TCP, name, &s) {
        Err(e) if remove && e.raw_os_error() == Some(libc::ENOENT) => Ok(()),
        r => r,
    }
}

fn new_socket(af: Af, ty: libc::c_int, proto: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: 不涉及内存,返回值由 `own` 检查。
    own(unsafe {
        libc::socket(
            af.raw(),
            ty | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            proto,
        )
    })
}

fn bind(fd: RawFd, ip: IpAddr, port: u16, scope: IfIndex) -> io::Result<()> {
    let (ss, len) = fill_sockaddr(ip, port, scope);
    // SAFETY: `ss` 有效,`len` 是其中实际填写的长度。
    cvt(unsafe { libc::bind(fd, (&ss as *const libc::sockaddr_storage).cast(), len) }).map(drop)
}

fn connect(fd: RawFd, ip: IpAddr, port: u16, scope: IfIndex) -> io::Result<()> {
    let (ss, len) = fill_sockaddr(ip, port, scope);
    // SAFETY: 同 `bind`。
    cvt(unsafe { libc::connect(fd, (&ss as *const libc::sockaddr_storage).cast(), len) }).map(drop)
}

fn sock_name(
    fd: RawFd,
    f: unsafe extern "C" fn(libc::c_int, *mut libc::sockaddr, *mut libc::socklen_t) -> libc::c_int,
) -> io::Result<(IpAddr, u16, IfIndex)> {
    let mut ss = zeroed_storage();
    let mut len = mem::size_of_val(&ss) as libc::socklen_t;
    // SAFETY: 缓冲区与长度相符,`f` 是 getsockname / getpeername。
    cvt(unsafe {
        f(
            fd,
            (&mut ss as *mut libc::sockaddr_storage).cast(),
            &mut len,
        )
    })?;
    read_sockaddr(&ss).ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// 监听套接字。一个进程里相同(地址、端口、设备)的监听要共用,由使用者管理。
pub struct TcpListener {
    fd: OwnedFd,
}

impl TcpListener {
    pub fn bind(ip: IpAddr, port: u16, o: &SockOpts) -> io::Result<Self> {
        let af = Af::of(ip);
        let fd = new_socket(af, libc::SOCK_STREAM, libc::IPPROTO_TCP)?;
        o.apply_tcp(fd.as_raw_fd(), af)?;
        if af == Af::V6 {
            set_int(fd.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)?;
        }
        if port != 0 {
            set_int(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
        }
        bind(fd.as_raw_fd(), ip, port, o.scope)?;
        // SAFETY: 不涉及内存。
        cvt(unsafe { libc::listen(fd.as_raw_fd(), 128) })?;
        Ok(Self { fd })
    }
    /// 给某个对端设 MD5 密码;握手的第一个包就要签名,所以必须在监听口上设。
    pub fn add_md5(&self, k: &Md5Key) -> io::Result<()> {
        set_md5(self.fd.as_raw_fd(), k, false)
    }
    pub fn remove_md5(&self, k: &Md5Key) -> io::Result<()> {
        set_md5(self.fd.as_raw_fd(), k, true)
    }
    pub fn accept(&self) -> io::Result<TcpStream> {
        // SAFETY: 不要对端地址,指针传空。
        let fd = own(unsafe {
            libc::accept4(
                self.fd.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            )
        })?;
        TcpStream::from_fd(fd)
    }
    pub fn local(&self) -> io::Result<(IpAddr, u16)> {
        sock_name(self.fd.as_raw_fd(), libc::getsockname).map(|r| (r.0, r.1))
    }
}

impl AsRawFd for TcpListener {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// 主动连接的参数。
#[derive(Clone, Debug)]
pub struct ConnectOpts {
    pub remote: IpAddr,
    pub port: u16,
    /// 源地址;`None` 由内核选。
    pub local: Option<IpAddr>,
    pub local_port: u16,
    pub md5: Option<Secret>,
    pub opts: SockOpts,
}

pub struct TcpStream {
    fd: OwnedFd,
    af: Af,
}

impl TcpStream {
    fn from_fd(fd: OwnedFd) -> io::Result<Self> {
        let (ip, ..) = sock_name(fd.as_raw_fd(), libc::getsockname)?;
        // BGP 报文自成一体,不需要等着凑大包。
        set_int(fd.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_NODELAY, 1)?;
        Ok(Self { fd, af: Af::of(ip) })
    }

    /// 发起连接,立即返回。可写时调 `take_error`:`None` 表示连上了。
    ///
    /// 目的不可达、被拒绝等也由 `take_error` 给出或者直接返回 `Err`,两种都要处理。
    pub fn connect(c: &ConnectOpts) -> io::Result<Self> {
        let af = Af::of(c.remote);
        let fd = new_socket(af, libc::SOCK_STREAM, libc::IPPROTO_TCP)?;
        let raw = fd.as_raw_fd();
        c.opts.apply_tcp(raw, af)?;
        set_int(raw, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1)?;
        if c.local.is_some() || c.local_port != 0 {
            if c.local_port != 0 {
                set_int(raw, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
            }
            bind(
                raw,
                c.local.unwrap_or(af.unspecified()),
                c.local_port,
                c.opts.scope,
            )?;
        }
        if let Some(pw) = &c.md5 {
            set_md5(
                raw,
                &Md5Key {
                    remote: c.remote,
                    plen: None,
                    scope: c.opts.scope,
                    password: pw.clone(),
                },
                false,
            )?;
        }
        match connect(raw, c.remote, c.port, c.opts.scope) {
            Ok(()) => {}
            Err(e) if matches!(e.raw_os_error(), Some(libc::EINPROGRESS | libc::EINTR)) => {}
            Err(e) => return Err(e),
        }
        Ok(Self { fd, af })
    }

    /// 一对连着的本地套接字:给使用者的一头不阻塞,另一头阻塞,留给替它搬数据的线程。
    pub fn pair() -> io::Result<(Self, OwnedFd)> {
        let mut v = [-1; 2];
        let ty = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
        // SAFETY: `v` 放得下两个描述符。
        cvt(unsafe { libc::socketpair(libc::AF_UNIX, ty, 0, v.as_mut_ptr()) })?;
        let (fd, other) = (own(v[0])?, own(v[1])?);
        set_nonblocking(&fd)?;
        Ok((Self { fd, af: Af::V4 }, other))
    }
    pub fn into_fd(self) -> OwnedFd {
        self.fd
    }

    /// 取出并清掉挂起的错误。
    pub fn take_error(&self) -> io::Result<Option<io::Error>> {
        let e = get_int(self.fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ERROR)?;
        Ok((e != 0).then(|| io::Error::from_raw_os_error(e)))
    }
    /// 返回 0 表示对端关闭。
    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        // SAFETY: 指针和长度来自同一个可写切片。
        cvt_len(unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) })
    }
    pub fn write(&self, buf: &[u8]) -> io::Result<usize> {
        // SAFETY: 指针和长度来自同一个切片。MSG_NOSIGNAL 免得对端断开时收到 SIGPIPE。
        cvt_len(unsafe {
            libc::send(
                self.fd.as_raw_fd(),
                buf.as_ptr().cast(),
                buf.len(),
                libc::MSG_NOSIGNAL,
            )
        })
    }
    /// 接收缓冲里有没有还没读的(出错和对端关闭也算)。
    pub fn readable(&self) -> bool {
        let mut p = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: 单个本地 pollfd,不等待。
        unsafe { libc::poll(&mut p, 1, 0) > 0 }
    }
    pub fn set_ttl(&self, ttl: u8) -> io::Result<()> {
        set_ttl(self.fd.as_raw_fd(), self.af, ttl)
    }
    /// 从监听口接下来的连接要按各自会话的设置补上。
    pub fn set_min_ttl(&self, ttl: u8) -> io::Result<()> {
        set_min_ttl(self.fd.as_raw_fd(), self.af, ttl)
    }
    pub fn set_buffers(&self, rcv: usize, snd: usize) -> io::Result<()> {
        let fd = self.fd.as_raw_fd();
        set_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, rcv as libc::c_int)?;
        set_int(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, snd as libc::c_int)
    }
    /// 地址、端口、本地链路地址的接口。
    pub fn local(&self) -> io::Result<(IpAddr, u16, IfIndex)> {
        sock_name(self.fd.as_raw_fd(), libc::getsockname)
    }
    pub fn peer(&self) -> io::Result<(IpAddr, u16, IfIndex)> {
        sock_name(self.fd.as_raw_fd(), libc::getpeername)
    }
    /// 对端已经关了它(还有没读的数据也算)。问不出来当作没有。
    pub fn closed_by_peer(&self) -> bool {
        // `struct tcp_info` 的头一个字节是状态,给一个字节的地方就只填它
        let mut st = 0u8;
        let mut len = 1 as libc::socklen_t;
        // SAFETY: 缓冲和长度都在本地,内核最多写 `len` 个字节
        let r = unsafe {
            libc::getsockopt(
                self.fd.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                (&raw mut st).cast(),
                &mut len,
            )
        };
        // TCP_CLOSE、TCP_CLOSE_WAIT
        r == 0 && matches!(st, 7 | 8)
    }
}

impl AsRawFd for TcpStream {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// 收到的一个数据报。
#[derive(Clone, Copy, Debug)]
pub struct RecvInfo {
    /// 载荷在缓冲区里的位置(IPv4 raw 套接字已跳过 IP 头)。
    pub start: usize,
    pub end: usize,
    pub src: IpAddr,
    pub src_port: u16,
    /// 报文的目的地址(组播时是组地址)。没要求过为 `None`。
    pub dst: Option<IpAddr>,
    pub ifindex: IfIndex,
    pub ttl: Option<u8>,
    /// 缓冲区不够,载荷不完整。
    pub truncated: bool,
}

/// UDP 或 raw IP 套接字。
pub struct DgramSocket {
    fd: OwnedFd,
    af: Af,
    raw: bool,
    min_ttl: Option<u8>,
}

/// 数据报套接字的参数。
#[derive(Clone, Debug, Default)]
pub struct DgramOpts {
    pub common: SockOpts,
    /// 绑定的本地地址;`None` 收所有地址。
    pub bind: Option<IpAddr>,
    /// 收包时给出目的地址和接口。
    pub want_dst: bool,
    /// 收包时给出 TTL。
    pub want_ttl: bool,
    /// 接收缓冲至少这么大。
    pub rcvbuf: usize,
    /// 接受校验和为 0 的 IPv6 UDP。
    pub no_csum6: bool,
    /// 允许别的套接字绑同一个 UDP 端口。默认不许:两边都开时,别的进程也能绑上来截走报文。
    /// BIRD 只要指定了端口就开;UDP 没有 TIME_WAIT,重启用不着它。
    pub reuse_addr: bool,
    /// 允许同一用户的套接字绑同一个 UDP 端口(`SO_REUSEPORT`),别的用户不行。
    pub reuse_port: bool,
}

impl DgramSocket {
    /// `port` 为 0 时由内核选。
    pub fn udp(af: Af, port: u16, o: &DgramOpts) -> io::Result<Self> {
        let s = Self::open(af, libc::SOCK_DGRAM, libc::IPPROTO_UDP, o)?;
        let fd = s.fd.as_raw_fd();
        if af == Af::V6 {
            set_int(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)?;
            if o.no_csum6 {
                set_int(fd, libc::IPPROTO_UDP, UDP_NO_CHECK6_RX, 1)?;
            }
        }
        if o.reuse_addr {
            set_int(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
        }
        if o.reuse_port {
            set_int(fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1)?;
        }
        bind(fd, o.bind.unwrap_or(af.unspecified()), port, o.common.scope)?;
        Ok(s)
    }

    /// 源端口在 `[lo, hi]` 里挑一个能用的,从 `start` 开始轮(BFD 要求 49152 以上)。
    pub fn udp_port_range(af: Af, lo: u16, hi: u16, start: u16, o: &DgramOpts) -> io::Result<Self> {
        let n = u32::from(hi.saturating_sub(lo)) + 1;
        let mut last = io::Error::from_raw_os_error(libc::EADDRINUSE);
        let off = u32::from(start.saturating_sub(lo)) % n;
        for i in 0..n {
            let port = lo + ((off + i) % n) as u16;
            // 这里不能带 SO_REUSEADDR,否则会和别的套接字撞在同一个端口上。
            let s = Self::open(af, libc::SOCK_DGRAM, libc::IPPROTO_UDP, o)?;
            if af == Af::V6 {
                set_int(s.fd.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)?;
            }
            match bind(
                s.fd.as_raw_fd(),
                o.bind.unwrap_or(af.unspecified()),
                port,
                o.common.scope,
            ) {
                Ok(()) => return Ok(s),
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => last = e,
                Err(e) => return Err(e),
            }
        }
        Err(last)
    }

    /// raw IP 套接字,`proto` 是 IP 协议号(OSPF 是 89)。需要 `CAP_NET_RAW`。
    pub fn raw(af: Af, proto: u8, o: &DgramOpts) -> io::Result<Self> {
        let mut s = Self::open(af, libc::SOCK_RAW, proto.into(), o)?;
        s.raw = true;
        if let Some(ip) = o.bind {
            bind(s.fd.as_raw_fd(), ip, 0, o.common.scope)?;
        }
        Ok(s)
    }

    fn open(af: Af, ty: libc::c_int, proto: libc::c_int, o: &DgramOpts) -> io::Result<Self> {
        let fd = new_socket(af, ty, proto)?;
        let raw = fd.as_raw_fd();
        o.common.apply(raw, af)?;
        let want_ttl = o.want_ttl || o.common.min_ttl.is_some();
        match af {
            Af::V4 => {
                if o.want_dst {
                    set_int(raw, libc::IPPROTO_IP, libc::IP_PKTINFO, 1)?;
                }
                if want_ttl {
                    set_int(raw, libc::IPPROTO_IP, libc::IP_RECVTTL, 1)?;
                }
                set_int(
                    raw,
                    libc::IPPROTO_IP,
                    libc::IP_MTU_DISCOVER,
                    libc::IP_PMTUDISC_DONT,
                )?;
            }
            Af::V6 => {
                if o.want_dst {
                    set_int(raw, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1)?;
                }
                if want_ttl {
                    set_int(raw, libc::IPPROTO_IPV6, libc::IPV6_RECVHOPLIMIT, 1)?;
                }
                set_int(
                    raw,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_MTU_DISCOVER,
                    libc::IPV6_PMTUDISC_DONT,
                )?;
            }
        }
        let cur = get_int(raw, libc::SOL_SOCKET, libc::SO_RCVBUF)?;
        if o.rcvbuf > cur.max(0) as usize {
            set_int(
                raw,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                o.rcvbuf.min(i32::MAX as usize) as libc::c_int,
            )?;
        }
        Ok(Self {
            fd,
            af,
            raw: ty == libc::SOCK_RAW,
            min_ttl: o.common.min_ttl,
        })
    }

    /// 组播从 `ifindex` 发出,不回送给自己。
    pub fn setup_multicast(&self, ifindex: IfIndex, ttl: u8) -> io::Result<()> {
        let fd = self.fd.as_raw_fd();
        match self.af {
            Af::V4 => {
                setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_MULTICAST_IF,
                    &mreq4(Ipv4Addr::UNSPECIFIED, ifindex),
                )?;
                set_int(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, ttl.into())?;
                set_int(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_LOOP, 0)
            }
            Af::V6 => {
                let i = ifindex.0 as libc::c_int;
                set_int(fd, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_IF, i)?;
                set_int(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_MULTICAST_HOPS,
                    ttl.into(),
                )?;
                set_int(fd, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_LOOP, 0)
            }
        }
    }
    pub fn join_group(&self, group: IpAddr, ifindex: IfIndex) -> io::Result<()> {
        self.group(group, ifindex, true)
    }
    pub fn leave_group(&self, group: IpAddr, ifindex: IfIndex) -> io::Result<()> {
        self.group(group, ifindex, false)
    }
    fn group(&self, group: IpAddr, ifindex: IfIndex, join: bool) -> io::Result<()> {
        let fd = self.fd.as_raw_fd();
        match group {
            IpAddr::V4(g) => {
                let op = if join {
                    libc::IP_ADD_MEMBERSHIP
                } else {
                    libc::IP_DROP_MEMBERSHIP
                };
                setsockopt(fd, libc::IPPROTO_IP, op, &mreq4(g, ifindex))
            }
            IpAddr::V6(g) => {
                let op = if join {
                    libc::IPV6_ADD_MEMBERSHIP
                } else {
                    libc::IPV6_DROP_MEMBERSHIP
                };
                let m = libc::ipv6_mreq {
                    ipv6mr_multiaddr: libc::in6_addr {
                        s6_addr: g.octets(),
                    },
                    ipv6mr_interface: ifindex.0,
                };
                setsockopt(fd, libc::IPPROTO_IPV6, op, &m)
            }
        }
    }
    /// 让内核填写并检查 IPv6 raw 报文的校验和(OSPFv3 的偏移是 12)。
    pub fn set_ipv6_checksum(&self, offset: i32) -> io::Result<()> {
        set_int(
            self.fd.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_CHECKSUM,
            offset,
        )
    }
    /// 绑好之后再开关:内核只在别人来绑的那一刻看。
    pub fn set_reuse_port(&self, on: bool) -> io::Result<()> {
        let fd = self.fd.as_raw_fd();
        set_int(fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, on.into())
    }
    pub fn family(&self) -> Af {
        self.af
    }
    pub fn set_broadcast(&self) -> io::Result<()> {
        set_int(self.fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_BROADCAST, 1)
    }
    pub fn set_ttl(&self, ttl: u8) -> io::Result<()> {
        set_ttl(self.fd.as_raw_fd(), self.af, ttl)
    }

    /// 发一个数据报。`src` 给出时用 pktinfo 指定源地址;`ifindex` 不为 0 时指定出接口。
    /// 给了接口又绑定过地址的,`src` 必须一起给:IPv4 的 pktinfo 里空的源地址会盖掉绑定的地址,
    /// 内核改用接口主地址,接口上有多个地址时源地址就错了。
    pub fn send_to(
        &self,
        buf: &[u8],
        dst: IpAddr,
        port: u16,
        src: Option<IpAddr>,
        ifindex: IfIndex,
    ) -> io::Result<usize> {
        // raw 套接字的 sin6_port 必须为 0 或协议号。
        let port = if self.raw { 0 } else { port };
        let (mut ss, sl) = fill_sockaddr(dst, port, ifindex);
        let mut iov = libc::iovec {
            iov_base: buf.as_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let mut cbuf = CmsgBuf([0; CMSG_LEN]);
        // SAFETY: 全零是合法的 `msghdr`。
        let mut m: libc::msghdr = unsafe { mem::zeroed() };
        m.msg_name = (&mut ss as *mut libc::sockaddr_storage).cast();
        m.msg_namelen = sl;
        m.msg_iov = &mut iov;
        m.msg_iovlen = 1;
        if src.is_some() || ifindex.0 != 0 {
            m.msg_control = cbuf.0.as_mut_ptr().cast();
            match (self.af, src) {
                (Af::V4, s) => {
                    let ip = match s {
                        Some(IpAddr::V4(a)) => a,
                        _ => Ipv4Addr::UNSPECIFIED,
                    };
                    let pi = libc::in_pktinfo {
                        ipi_ifindex: ifindex.0 as libc::c_int,
                        ipi_spec_dst: in_addr(ip),
                        ipi_addr: in_addr(Ipv4Addr::UNSPECIFIED),
                    };
                    put_cmsg(&mut m, libc::IPPROTO_IP, libc::IP_PKTINFO, pi);
                }
                (Af::V6, s) => {
                    let ip = match s {
                        Some(IpAddr::V6(a)) => a,
                        _ => Ipv6Addr::UNSPECIFIED,
                    };
                    let pi = libc::in6_pktinfo {
                        ipi6_addr: libc::in6_addr {
                            s6_addr: ip.octets(),
                        },
                        ipi6_ifindex: ifindex.0,
                    };
                    put_cmsg(&mut m, libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, pi);
                }
            }
        }
        // SAFETY: `m` 里的指针都指向本函数内仍然有效的变量。
        cvt_len(unsafe { libc::sendmsg(self.fd.as_raw_fd(), &m, libc::MSG_NOSIGNAL) })
    }

    /// 收一个数据报。`InvalidData` 表示这一个被丢弃(TTL 不足或取不到、IP 头不对),
    /// 套接字没有出错,应当接着收。
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<RecvInfo> {
        let mut ss = zeroed_storage();
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut cbuf = CmsgBuf([0; CMSG_LEN]);
        // SAFETY: 全零是合法的 `msghdr`。
        let mut m: libc::msghdr = unsafe { mem::zeroed() };
        m.msg_name = (&mut ss as *mut libc::sockaddr_storage).cast();
        m.msg_namelen = mem::size_of_val(&ss) as libc::socklen_t;
        m.msg_iov = &mut iov;
        m.msg_iovlen = 1;
        m.msg_control = cbuf.0.as_mut_ptr().cast();
        m.msg_controllen = CMSG_LEN as _;
        // SAFETY: `m` 里的指针都指向仍然有效、可写的缓冲区。
        let n = cvt_len(unsafe { libc::recvmsg(self.fd.as_raw_fd(), &mut m, 0) })?;
        let n = n.min(buf.len());
        let (src, src_port, scope) =
            read_sockaddr(&ss).unwrap_or((self.af.unspecified(), 0, IfIndex(0)));
        let mut r = RecvInfo {
            start: 0,
            end: n,
            src,
            src_port,
            dst: None,
            ifindex: scope,
            ttl: None,
            truncated: m.msg_flags & libc::MSG_TRUNC != 0,
        };
        // SAFETY: 控制消息由内核写入 `cbuf`,用标准宏遍历;读取前核对类型,按未对齐读取。
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(&m);
            while !c.is_null() {
                let d = libc::CMSG_DATA(c);
                match ((*c).cmsg_level, (*c).cmsg_type) {
                    (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                        let p: libc::in_pktinfo = d.cast::<libc::in_pktinfo>().read_unaligned();
                        r.dst = Some(Ipv4Addr::from(u32::from_be(p.ipi_addr.s_addr)).into());
                        r.ifindex = IfIndex(p.ipi_ifindex as u32);
                    }
                    (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                        let p: libc::in6_pktinfo = d.cast::<libc::in6_pktinfo>().read_unaligned();
                        r.dst = Some(Ipv6Addr::from(p.ipi6_addr.s6_addr).into());
                        r.ifindex = IfIndex(p.ipi6_ifindex);
                    }
                    (libc::IPPROTO_IP, libc::IP_TTL)
                    | (libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT) => {
                        r.ttl = Some(d.cast::<libc::c_int>().read_unaligned() as u8);
                    }
                    _ => {}
                }
                c = libc::CMSG_NXTHDR(&m, c);
            }
        }
        // 取不到 TTL 也算不合格:不能证明对方在合法距离内。
        if self
            .min_ttl
            .is_some_and(|min| r.ttl.is_none_or(|t| t < min))
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if self.raw && self.af == Af::V4 {
            r.start = ip4_header_len(buf.get(..n).unwrap_or(&[]))
                .ok_or(io::Error::from(io::ErrorKind::InvalidData))?;
        }
        Ok(r)
    }
}

impl AsRawFd for DgramSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// IPv4 头长度;不是合法的 IPv4 头返回 `None`(`sk_skip_ip_header`)。
fn ip4_header_len(p: &[u8]) -> Option<usize> {
    let b = *p.first()?;
    if p.len() < 20 || b & 0xf0 != 0x40 {
        return None;
    }
    let h = usize::from(b & 0x0f) * 4;
    (20..=p.len()).contains(&h).then_some(h)
}

const CMSG_LEN: usize = 128;
#[repr(C, align(8))]
struct CmsgBuf([u8; CMSG_LEN]);

fn in_addr(a: Ipv4Addr) -> libc::in_addr {
    libc::in_addr {
        s_addr: u32::from(a).to_be(),
    }
}

fn mreq4(g: Ipv4Addr, i: IfIndex) -> libc::ip_mreqn {
    libc::ip_mreqn {
        imr_multiaddr: in_addr(g),
        imr_address: in_addr(Ipv4Addr::UNSPECIFIED),
        imr_ifindex: i.0 as libc::c_int,
    }
}

/// 写入唯一一条控制消息。`m.msg_control` 必须指向 `CmsgBuf`。
fn put_cmsg<T>(m: &mut libc::msghdr, level: libc::c_int, ty: libc::c_int, v: T) {
    let sz = mem::size_of::<T>();
    assert!(sz <= 32);
    // SAFETY: 缓冲区 128 字节、8 字节对齐,放得下 16 字节的头加不超过 32 字节的数据。
    unsafe {
        m.msg_controllen = libc::CMSG_SPACE(sz as u32) as _;
        let c = libc::CMSG_FIRSTHDR(m);
        (*c).cmsg_level = level;
        (*c).cmsg_type = ty;
        (*c).cmsg_len = libc::CMSG_LEN(sz as u32) as _;
        libc::CMSG_DATA(c).cast::<T>().write_unaligned(v);
    }
}

/// 控制口用的 Unix 域套接字。
pub struct UnixListener {
    fd: OwnedFd,
}

fn sockaddr_un(path: &Path) -> io::Result<(libc::sockaddr_un, libc::socklen_t)> {
    let p = OsStr::as_bytes(path.as_os_str());
    // SAFETY: 全零是合法的 `sockaddr_un`。
    let mut sa: libc::sockaddr_un = unsafe { mem::zeroed() };
    if p.len() >= sa.sun_path.len() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    sa.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (d, s) in sa.sun_path.iter_mut().zip(p) {
        *d = *s as libc::c_char;
    }
    let len = mem::size_of::<libc::sa_family_t>() + p.len();
    Ok((sa, len as libc::socklen_t))
}

impl UnixListener {
    pub fn bind(path: &Path) -> io::Result<Self> {
        let (sa, len) = sockaddr_un(path)?;
        // SAFETY: 不涉及内存。
        let fd = own(unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        })?;
        // SAFETY: `sa` 有效,`len` 不超过其大小。
        cvt(unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&sa as *const libc::sockaddr_un).cast(),
                len,
            )
        })?;
        // SAFETY: 不涉及内存。
        cvt(unsafe { libc::listen(fd.as_raw_fd(), 8) })?;
        Ok(Self { fd })
    }
    pub fn accept(&self) -> io::Result<UnixStream> {
        // SAFETY: 不要对端地址,指针传空。
        own(unsafe {
            libc::accept4(
                self.fd.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            )
        })
        .map(|fd| UnixStream { fd })
    }
}

impl AsRawFd for UnixListener {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

pub struct UnixStream {
    fd: OwnedFd,
}

impl UnixStream {
    /// 阻塞地连接,成功后转为非阻塞。
    pub fn connect(path: &Path) -> io::Result<Self> {
        let s = std::os::unix::net::UnixStream::connect(path)?;
        let raw = std::os::fd::IntoRawFd::into_raw_fd(s);
        // SAFETY: `into_raw_fd` 已交出所有权。
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        set_nonblocking(&fd)?;
        Ok(Self { fd })
    }
    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        // SAFETY: 指针和长度来自同一个可写切片。
        cvt_len(unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) })
    }
    pub fn write(&self, buf: &[u8]) -> io::Result<usize> {
        // SAFETY: 指针和长度来自同一个切片。
        cvt_len(unsafe {
            libc::send(
                self.fd.as_raw_fd(),
                buf.as_ptr().cast(),
                buf.len(),
                libc::MSG_NOSIGNAL,
            )
        })
    }
}

impl AsRawFd for UnixStream {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wait(fd: &impl AsRawFd, ev: i16) {
        let mut p = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: ev,
            revents: 0,
        };
        // SAFETY: 单个本地 pollfd。
        assert_eq!(unsafe { libc::poll(&mut p, 1, 2000) }, 1);
    }

    #[test]
    fn a_port_is_shared_only_while_both_sides_allow_it() {
        let on_lo = || DgramOpts {
            common: SockOpts {
                bind_dev: Some("lo".into()),
                ..Default::default()
            },
            reuse_port: true,
            ..Default::default()
        };
        let a = DgramSocket::udp(Af::V4, 0, &DgramOpts::default()).unwrap();
        let port = sock_name(a.as_raw_fd(), libc::getsockname).unwrap().1;
        assert!(DgramSocket::udp(Af::V4, port, &on_lo()).is_err());
        a.set_reuse_port(true).unwrap();
        // 只开了 SO_REUSEADDR 的挤不进来
        let mut thief = on_lo();
        (thief.reuse_port, thief.reuse_addr) = (false, true);
        assert!(DgramSocket::udp(Af::V4, port, &thief).is_err());
        let b = DgramSocket::udp(Af::V4, port, &on_lo()).unwrap();
        a.set_reuse_port(false).unwrap();
        b.set_reuse_port(false).unwrap();
        // 关掉之后两个都还开着,别人绑不上来
        assert!(DgramSocket::udp(Af::V4, port, &on_lo()).is_err());
        drop(a);
        assert!(DgramSocket::udp(Af::V4, port, &on_lo()).is_err());
    }

    #[test]
    fn tcp_connect_accept_exchange() {
        for ip in ["127.0.0.1", "::1"] {
            let ip: IpAddr = ip.parse().unwrap();
            let l = TcpListener::bind(ip, 0, &SockOpts::default()).unwrap();
            let port = l.local().unwrap().1;
            let c = TcpStream::connect(&ConnectOpts {
                remote: ip,
                port,
                local: Some(ip),
                local_port: 0,
                md5: None,
                opts: SockOpts {
                    ttl: Some(1),
                    tos: Some(0xc0),
                    ..Default::default()
                },
            })
            .unwrap();
            wait(&c, libc::POLLOUT);
            assert!(c.take_error().unwrap().is_none());
            wait(&l, libc::POLLIN);
            let s = l.accept().unwrap();
            assert_eq!(s.peer().unwrap(), c.local().unwrap());
            assert_eq!(c.write(b"hello").unwrap(), 5);
            wait(&s, libc::POLLIN);
            let mut b = [0; 16];
            assert_eq!(s.read(&mut b).unwrap(), 5);
            assert_eq!(
                s.read(&mut b).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            drop(c);
            wait(&s, libc::POLLIN);
            assert_eq!(s.read(&mut b).unwrap(), 0);
        }
    }

    #[test]
    fn udp_reports_destination_ttl_and_interface() {
        for ip in ["127.0.0.1", "::1"] {
            let ip: IpAddr = ip.parse().unwrap();
            let af = Af::of(ip);
            let o = DgramOpts {
                want_dst: true,
                want_ttl: true,
                common: SockOpts {
                    ttl: Some(255),
                    ..Default::default()
                },
                ..Default::default()
            };
            let r = DgramSocket::udp_port_range(af, 49152, 65535, 50000, &o).unwrap();
            let port = sock_name(r.as_raw_fd(), libc::getsockname).unwrap().1;
            assert!(port >= 49152);
            let s = DgramSocket::udp(af, 0, &o).unwrap();
            s.send_to(b"bfd", ip, port, Some(ip), IfIndex(0)).unwrap();
            wait(&r, libc::POLLIN);
            let mut b = [0; 64];
            let i = r.recv(&mut b).unwrap();
            assert_eq!(&b[i.start..i.end], b"bfd");
            assert_eq!((i.src, i.dst, i.ttl), (ip, Some(ip), Some(255)));
            assert!(i.ifindex.0 > 0 && !i.truncated);
            // 缓冲区不够要能看出来
            s.send_to(b"toolong", ip, port, None, IfIndex(0)).unwrap();
            wait(&r, libc::POLLIN);
            assert!(r.recv(&mut b[..3]).unwrap().truncated);
        }
    }

    #[test]
    fn secrets_never_show_up_in_debug_output() {
        let password = Secret::new("hunter2");
        let ip: IpAddr = [192, 0, 2, 1].into();
        let c = ConnectOpts {
            remote: ip,
            port: 179,
            local: None,
            local_port: 0,
            md5: Some(password.clone()),
            opts: SockOpts::default(),
        };
        let k = Md5Key {
            remote: ip,
            plen: None,
            scope: IfIndex(0),
            password: password.clone(),
        };
        let raw = format!("{:?}", password.expose());
        for t in [format!("{c:?} {k:?} {password}"), format!("{c:#?} {k:#?}")] {
            assert!(t.contains("(set)"), "{t}");
            assert!(!t.contains("hunter2") && !t.contains(&raw), "{t}");
        }
        assert_eq!(Secret::default().to_string(), "(unset)");
    }

    #[test]
    fn datagrams_below_min_ttl_are_dropped() {
        for ip in ["127.0.0.1", "::1"] {
            let ip: IpAddr = ip.parse().unwrap();
            let af = Af::of(ip);
            let with = |ttl, min_ttl| DgramOpts {
                common: SockOpts {
                    ttl,
                    min_ttl,
                    ..Default::default()
                },
                ..Default::default()
            };
            // 没有另外要求 want_ttl,也必须生效
            let r = DgramSocket::udp(af, 0, &with(None, Some(255))).unwrap();
            let port = sock_name(r.as_raw_fd(), libc::getsockname).unwrap().1;
            let mut b = [0; 16];
            for (ttl, ok) in [(254, false), (1, false), (255, true)] {
                let s = DgramSocket::udp(af, 0, &with(Some(ttl), None)).unwrap();
                s.send_to(b"x", ip, port, None, IfIndex(0)).unwrap();
                wait(&r, libc::POLLIN);
                match r.recv(&mut b) {
                    Ok(i) => assert!(ok && i.ttl == Some(255), "TTL {ttl} 被放进来了"),
                    Err(e) => assert!(!ok && e.kind() == io::ErrorKind::InvalidData, "{e}"),
                }
            }
        }
    }

    #[test]
    fn udp_port_is_exclusive_unless_asked() {
        let any = DgramSocket::udp(Af::V4, 0, &DgramOpts::default()).unwrap();
        let port = sock_name(any.as_raw_fd(), libc::getsockname).unwrap().1;
        // 对方就算开了重用也抢不走
        let thief = DgramOpts {
            bind: Some([127, 0, 0, 1].into()),
            reuse_addr: true,
            ..Default::default()
        };
        let e = DgramSocket::udp(Af::V4, port, &thief).err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::AddrInUse);
        drop(any);
        let _a = DgramSocket::udp(Af::V4, port, &thief).unwrap();
        let shared = DgramOpts {
            reuse_addr: true,
            ..Default::default()
        };
        assert!(DgramSocket::udp(Af::V4, port, &shared).is_ok());
    }

    #[test]
    fn ip_header_is_validated() {
        assert_eq!(ip4_header_len(&[]), None);
        assert_eq!(ip4_header_len(&[0x45; 19]), None);
        assert_eq!(ip4_header_len(&[0x45; 20]), Some(20));
        assert_eq!(ip4_header_len(&[0x46; 20]), None);
        assert_eq!(ip4_header_len(&[0x44; 40]), None);
        assert_eq!(ip4_header_len(&[0x65; 40]), None);
    }
}
