//! SSH 隧道:在一条已经连上的 TCP 连接上握手、核对服务器、登录、打开子系统,之后只搬数据。
//!
//! 用的是系统里的 libssh(BIRD 用的也是它),运行时才加载:没装也能启动,用到时才报错。
//!
//! 每条隧道一个线程;使用者拿到的是一对本地套接字的一头,和普通连接一样读写。
//!
//! libssh 一律用不阻塞的方式调,等在这里自己的 `poll` 上:使用者关掉它那一头,线程当场收摊;建隧道一共最多 [`SETUP`],
//! 不是每一步各算各的,对方一步一步拖着也没用;往对方写不动最多等 [`STUCK`]。

use crate::sock::TcpStream;
use std::ffi::{c_char, c_int, c_uint, c_void, CStr, CString};
use std::io;
use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicUsize, Ordering::*};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// 握手、核对、登录、开子系统,加起来最多等多久。
const SETUP: Duration = Duration::from_secs(30);
/// 有东西要往对方写,却一点也写不动,最多等多久。
const STUCK: Duration = Duration::from_secs(60);
/// 同一个使用者同时最多几条。放弃了的当场就收,平时只有一条;一家占满了也不碍别家。
const EACH: usize = 4;
/// 合起来最多几条,只防失控。
const MAX: usize = 1024;
/// 使用者不要了。
const GONE: &str = "Given up";
// libssh 的返回值
const AGAIN: c_int = -2;
const AUTH_AGAIN: c_int = 4;
/// `ssh_get_poll_flags()` 里的 `SSH_WRITE_PENDING`:有东西等着写。2 是 `SSH_READ_PENDING`,一直为真,别弄混。
const WRITE_PENDING: c_int = 8;
/// 库的报错最多留多少个字。
const MAX_TEXT: usize = 256;
static ACTIVE: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SshConfig {
    pub user: String,
    /// 私钥文件。没写就由 libssh 自己找(代理、`~/.ssh`)。
    pub private_key: Option<String>,
    /// known_hosts 格式的文件。没写就不核对服务器。
    pub known_hosts: Option<String>,
}

type Ptr = *mut c_void;

/// 用到的几个函数。签名照 libssh 0.8 以上的 `libssh.h`;它的句柄都是不透明的指针。
struct Lib {
    new: unsafe extern "C" fn() -> Ptr,
    free: unsafe extern "C" fn(Ptr),
    set: unsafe extern "C" fn(Ptr, c_uint, *const c_void) -> c_int,
    connect: unsafe extern "C" fn(Ptr) -> c_int,
    disconnect: unsafe extern "C" fn(Ptr),
    error: unsafe extern "C" fn(Ptr) -> *const c_char,
    blocking: unsafe extern "C" fn(Ptr, c_int),
    flags: unsafe extern "C" fn(Ptr) -> c_int,
    known: unsafe extern "C" fn(Ptr) -> c_int,
    key_read: unsafe extern "C" fn(*const c_char, *const c_char, Ptr, Ptr, *mut Ptr) -> c_int,
    key_free: unsafe extern "C" fn(Ptr),
    auth_key: unsafe extern "C" fn(Ptr, *const c_char, Ptr) -> c_int,
    auth_auto: unsafe extern "C" fn(Ptr, *const c_char, *const c_char) -> c_int,
    chan_new: unsafe extern "C" fn(Ptr) -> Ptr,
    chan_free: unsafe extern "C" fn(Ptr),
    chan_open: unsafe extern "C" fn(Ptr) -> c_int,
    chan_subsystem: unsafe extern "C" fn(Ptr, *const c_char) -> c_int,
    chan_read: unsafe extern "C" fn(Ptr, Ptr, u32, c_int) -> c_int,
    chan_write: unsafe extern "C" fn(Ptr, *const c_void, u32) -> c_int,
    chan_eof: unsafe extern "C" fn(Ptr) -> c_int,
}

// `enum ssh_options_e`
const HOST: c_uint = 0;
const PORT: c_uint = 1;
const FD: c_uint = 3;
const USER: c_uint = 4;
const KNOWNHOSTS: c_uint = 8;
const GLOBAL_KNOWNHOSTS: c_uint = 35;
const PROCESS_CONFIG: c_uint = 38;

const NAME: &CStr = c"libssh.so.4";
/// 0.8.0(`SSH_VERSION_INT`):从这版起有 `ssh_session_is_known_server()` 和 `PROCESS_CONFIG`。
const OLDEST: c_int = 8 << 8;

/// 按名字找一个函数。`F` 必须是照头文件写的函数指针类型,只在 [`load`] 里用。
fn symbol<F: Copy>(h: Ptr, name: &CStr) -> Result<F, String> {
    const { assert!(std::mem::size_of::<F>() == std::mem::size_of::<Ptr>()) };
    // SAFETY: 句柄有效,名字以 0 结尾。
    let p = unsafe { libc::dlsym(h, name.as_ptr()) };
    if p.is_null() {
        let n = name.to_string_lossy();
        return Err(format!("SSH support needs libssh 0.8 or newer: no {n}()"));
    }
    // SAFETY: 不是空的;`F` 是函数指针(见上),在 Linux 上与数据指针一样大。
    Ok(unsafe { std::mem::transmute_copy::<Ptr, F>(&p) })
}

fn load() -> Result<Lib, String> {
    // SAFETY: 名字以 0 结尾。加载只做一次(见 `lib`),之后不卸载,取到的函数一直有效。
    let h = unsafe { libc::dlopen(NAME.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    if h.is_null() {
        // SAFETY: 上一步失败时返回一句以 0 结尾的话,马上抄走。
        let e = unsafe { libc::dlerror() };
        return Err(format!("SSH support needs libssh: {}", text(e)));
    }
    macro_rules! get {
        ($name:literal) => {
            symbol(h, $name)?
        };
    }
    let version: unsafe extern "C" fn(c_int) -> *const c_char = get!(c"ssh_version");
    // SAFETY: 只比版本号,太旧时返回空指针。
    if unsafe { version(OLDEST) }.is_null() {
        return Err("SSH support needs libssh 0.8 or newer".into());
    }
    let init: unsafe extern "C" fn() -> c_int = get!(c"ssh_init");
    // SAFETY: 没有参数;`load` 只会有一个线程在跑。
    if unsafe { init() } != 0 {
        return Err("Cannot initialize libssh".into());
    }
    Ok(Lib {
        new: get!(c"ssh_new"),
        free: get!(c"ssh_free"),
        set: get!(c"ssh_options_set"),
        connect: get!(c"ssh_connect"),
        disconnect: get!(c"ssh_disconnect"),
        error: get!(c"ssh_get_error"),
        blocking: get!(c"ssh_set_blocking"),
        flags: get!(c"ssh_get_poll_flags"),
        known: get!(c"ssh_session_is_known_server"),
        key_read: get!(c"ssh_pki_import_privkey_file"),
        key_free: get!(c"ssh_key_free"),
        auth_key: get!(c"ssh_userauth_publickey"),
        auth_auto: get!(c"ssh_userauth_publickey_auto"),
        chan_new: get!(c"ssh_channel_new"),
        chan_free: get!(c"ssh_channel_free"),
        chan_open: get!(c"ssh_channel_open_session"),
        chan_subsystem: get!(c"ssh_channel_request_subsystem"),
        chan_read: get!(c"ssh_channel_read_nonblocking"),
        chan_write: get!(c"ssh_channel_write"),
        chan_eof: get!(c"ssh_channel_is_eof"),
    })
}

fn lib() -> Result<&'static Lib, String> {
    static LIB: OnceLock<Result<Lib, String>> = OnceLock::new();
    LIB.get_or_init(load).as_ref().map_err(Clone::clone)
}

fn text(p: *const c_char) -> String {
    if p.is_null() {
        return "unknown error".into();
    }
    // SAFETY: 不是空的;来自 libssh 或 dlerror,以 0 结尾,在下一次调用同一个库之前有效,这里马上抄走。
    let t = unsafe { CStr::from_ptr(p) }.to_string_lossy();
    // 里面可能有服务器给的话(断开的理由、版本行):不许换行,也不许没完没了
    let clean = |c: char| if c.is_control() { ' ' } else { c };
    t.chars().take(MAX_TEXT).map(clean).collect()
}

/// 一个会话和它的通道。只在一个线程里用,丢掉时连通道、套接字一起收走。
///
/// 套接字自己留一份,给 libssh 的是另一份:收下别人给的描述符之后,它有时关、有时不关(读写出错时关,
/// 核对、登录没过时不关),光靠它,每失败一次就漏一个,服务器那头也一直占着。
struct Session {
    l: &'static Lib,
    s: Ptr,
    chan: Ptr,
    tcp: OwnedFd,
    /// 给 libssh 的那一份。
    lent: RawFd,
}

/// 是不是同一个套接字。
fn same_socket(a: RawFd, b: RawFd) -> bool {
    let id = |fd| {
        // SAFETY: 全零是合法的 `stat`;描述符无效时只是返回错误。
        let mut s: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `s` 可写。
        (unsafe { libc::fstat(fd, &mut s) } == 0).then_some((s.st_dev, s.st_ino))
    };
    id(a).is_some() && id(a) == id(b)
}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: 两个句柄都由本结构独有,先放通道再放会话,之后不再用。套接字由会话关掉。
        unsafe {
            if !self.chan.is_null() {
                (self.l.chan_free)(self.chan);
            }
            (self.l.disconnect)(self.s);
            (self.l.free)(self.s);
        }
        // 会话已经没了,没人再关它。号码要是已经归了别的文件,就不是同一个套接字:`tcp` 还开着,认得出来
        if same_socket(self.lent, self.tcp.as_raw_fd()) {
            // SAFETY: 还是当初借出去的那一份,只关这一次。
            unsafe { libc::close(self.lent) };
        }
    }
}

fn cstr(s: &str) -> Result<CString, String> {
    CString::new(s).map_err(|_| "Zero byte in SSH option".into())
}

impl Session {
    fn error(&self) -> String {
        // SAFETY: 会话有效。
        text(unsafe { (self.l.error)(self.s) })
    }
    fn done(&self, r: c_int) -> Result<(), String> {
        match r {
            0 => Ok(()),
            _ => Err(self.error()),
        }
    }
    /// `v` 指着这个选项要的类型:字符串、`int`、`unsigned` 或套接字。libssh 会抄一份。
    fn set<T>(&self, opt: c_uint, v: *const T) -> Result<(), String> {
        // SAFETY: 会话有效;类型由各个调用处按 `ssh_options_set()` 的说明给。
        self.done(unsafe { (self.l.set)(self.s, opt, v.cast()) })
    }
    fn set_str(&self, opt: c_uint, v: &str) -> Result<(), String> {
        self.set(opt, cstr(v)?.as_ptr())
    }

    /// 等到对方有东西来、或者能接着写。`user` 那一头关了、过了 `end` 就报错。
    fn wait(&self, user: &OwnedFd, end: Instant) -> Result<(), String> {
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err("Timed out".into());
            }
            // SAFETY: 会话有效。
            let more = unsafe { (self.l.flags)(self.s) } & WRITE_PENDING != 0;
            let mut p = [
                libc::pollfd {
                    fd: self.tcp.as_raw_fd(),
                    events: libc::POLLIN | if more { libc::POLLOUT } else { 0 },
                    revents: 0,
                },
                // 不管读写,只等它挂断
                libc::pollfd {
                    fd: user.as_raw_fd(),
                    events: 0,
                    revents: 0,
                },
            ];
            let ms = left.as_millis().clamp(1, 60_000) as c_int;
            // SAFETY: 两个本地 pollfd,描述符都借着。
            let n = unsafe { libc::poll(p.as_mut_ptr(), 2, ms) };
            if p[1].revents != 0 {
                return Err(GONE.into());
            }
            match n {
                0 => {}
                1.. => return Ok(()),
                _ => match io::Error::last_os_error() {
                    e if e.kind() == io::ErrorKind::Interrupted => {}
                    e => return Err(e.to_string()),
                },
            }
        }
    }
    /// 反复做一步,直到它不再说"等会儿再来"。
    fn step(
        &self,
        user: &OwnedFd,
        end: Instant,
        again: c_int,
        f: impl Fn() -> c_int,
    ) -> Result<c_int, String> {
        loop {
            match f() {
                r if r == again => self.wait(user, end)?,
                r => return Ok(r),
            }
        }
    }

    fn open(
        tcp: OwnedFd,
        user: &OwnedFd,
        host: &str,
        port: u16,
        c: &SshConfig,
    ) -> Result<Self, String> {
        let end = Instant::now() + SETUP;
        let l = lib()?;
        let lent = tcp.try_clone().map_err(|e| e.to_string())?;
        // SAFETY: 没有参数,返回空指针表示失败。
        let s = unsafe { (l.new)() };
        if s.is_null() {
            return Err("Cannot create a ssh session".into());
        }
        let mut me = Self {
            l,
            s,
            chan: std::ptr::null_mut(),
            tcp,
            lent: lent.into_raw_fd(),
        };
        // 只认这里写的,不看 ~/.ssh/config:那里面能写要执行的命令
        me.set(PROCESS_CONFIG, &0i32)?;
        me.set_str(HOST, host)?;
        me.set(PORT, &c_uint::from(port))?;
        me.set_str(USER, &c.user)?;
        if let Some(f) = &c.known_hosts {
            me.set_str(KNOWNHOSTS, f)?;
            // 不然全机的 known_hosts 里有也算数
            me.set_str(GLOBAL_KNOWNHOSTS, "/dev/null")?;
        }
        me.set(FD, &me.lent)?;
        // SAFETY: 会话有效。
        unsafe { (l.blocking)(me.s, 0) };
        // SAFETY: 会话有效;不阻塞,没做完返回 `AGAIN`。以下各步相同。
        me.done(me.step(user, end, AGAIN, || unsafe { (l.connect)(me.s) })?)?;
        if let Some(f) = &c.known_hosts {
            // SAFETY: 同上。
            me.trust(unsafe { (l.known)(me.s) }, f, host, port)?;
        }
        me.login(c, user, end)?;
        // SAFETY: 会话已经登录。
        me.chan = unsafe { (l.chan_new)(me.s) };
        if me.chan.is_null() {
            return Err(me.error());
        }
        // SAFETY: 通道刚建,属于这个会话。
        me.done(me.step(user, end, AGAIN, || unsafe { (l.chan_open)(me.chan) })?)?;
        // SAFETY: 同上,名字以 0 结尾。
        let ask = || unsafe { (l.chan_subsystem)(me.chan, c"rpki-rtr".as_ptr()) };
        me.done(me.step(user, end, AGAIN, ask)?)?;
        Ok(me)
    }

    /// 只有对得上才往下走。BIRD 对"文件里没有这个服务器"只告警、照样连;那样换一把没见过的钥匙就能冒充,
    /// 所以这里拒绝。
    fn trust(&self, r: c_int, file: &str, host: &str, port: u16) -> Result<(), String> {
        let how = format!(
            "refusing to connect. To trust the server, check its key and add the output of \"ssh-keyscan -p {port} {host}\" to {file}"
        );
        // 文件不在时 libssh 也可能只说"不认识"
        let gone = !std::path::Path::new(file).exists();
        Err(match r {
            1 => return Ok(()),
            0 | -1 if gone => format!("The known host file {file} does not exist, {how}"),
            0 => format!("The public key of {host} port {port} was not found in the known host file {file}, {how}"),
            2 => "The server key has changed. Either you are under attack or the administrator changed the key.".into(),
            3 => "The server gave use a key of a different type than we have recorded. It is a possible attack.".into(),
            _ => format!("Cannot check the server key: {}", self.error()),
        })
    }

    fn login(&self, c: &SshConfig, user: &OwnedFd, end: Instant) -> Result<(), String> {
        let l = self.l;
        let null = std::ptr::null();
        let r = match &c.private_key {
            // SAFETY: 会话有效;空指针表示用已经设好的用户名、没有口令。
            None => self.step(user, end, AUTH_AGAIN, || unsafe {
                (l.auth_auto)(self.s, null, null)
            })?,
            Some(f) => {
                // 先自己打开看看:libssh 只说读不了,不说为什么
                let why = |e: io::Error| format!("Cannot read private key {f}: {e}");
                std::fs::File::open(f).map_err(why)?;
                let (mut key, path) = (std::ptr::null_mut(), cstr(f)?);
                let no = std::ptr::null_mut();
                // SAFETY: 路径以 0 结尾;不给口令也不给回调;`key` 是有效的输出位置。
                let r = unsafe { (l.key_read)(path.as_ptr(), null, no, no, &mut key) };
                if r != 0 || key.is_null() {
                    return Err(format!("Cannot parse private key {f}"));
                }
                // SAFETY: 钥匙刚读出来,到下面放掉之前一直有效。
                let r = self.step(user, end, AUTH_AGAIN, || unsafe {
                    (l.auth_key)(self.s, null, key)
                });
                // SAFETY: 用完放掉,之后不再用。
                unsafe { (l.key_free)(key) };
                r?
            }
        };
        match r {
            0 => Ok(()),
            1 | 2 => Err(format!("Access denied for user {}", c.user)),
            _ => Err(self.error()),
        }
    }

    /// 两头搬,直到有一头断了,或者往对方写不动满 `stuck`。
    fn pump(&self, pair: &OwnedFd, stuck: Duration) {
        let mut buf = vec![0u8; 16384];
        // 使用者给的、还没交给 libssh 的;没交完不再收
        let (mut out, mut at): (Vec<u8>, usize) = (vec![], 0);
        // 上次写得动、或者没东西要写的时刻
        let mut moved = Instant::now();
        loop {
            // 库里可能已经收着解好的,先取空再等
            loop {
                let len = buf.len() as u32;
                // SAFETY: 通道有效,`buf` 有 `len` 字节可写。
                let n = unsafe { (self.l.chan_read)(self.chan, buf.as_mut_ptr().cast(), len, 0) };
                match n {
                    // 使用者不收就等着,它关了马上返回
                    1.. => {
                        if !write_all(pair, buf.get(..n as usize).unwrap_or(&[])) {
                            return;
                        }
                    }
                    0 | AGAIN => break,
                    _ => return,
                }
            }
            // SAFETY: 通道有效。
            if unsafe { (self.l.chan_eof)(self.chan) } != 0 {
                return;
            }
            let rest = out.get(at..).unwrap_or(&[]);
            if !rest.is_empty() {
                let len = rest.len() as u32;
                // SAFETY: 通道有效,`rest` 有 `len` 字节。不阻塞:对方窗口满了只收下一部分。
                match unsafe { (self.l.chan_write)(self.chan, rest.as_ptr().cast(), len) } {
                    n @ 1.. => {
                        at += n as usize;
                        moved = Instant::now();
                    }
                    0 | AGAIN => {}
                    _ => return,
                }
            }
            // SAFETY: 会话有效。
            let queued = unsafe { (self.l.flags)(self.s) } & WRITE_PENDING != 0;
            let left = at < out.len();
            if !left && !queued {
                moved = Instant::now();
            }
            let Some(patience) = stuck.checked_sub(moved.elapsed()) else {
                return;
            };
            let wait = |fd, on: bool, events| libc::pollfd {
                fd,
                events: if on { events } else { 0 },
                revents: 0,
            };
            let tcp = libc::POLLIN | if queued { libc::POLLOUT } else { 0 };
            let mut p = [
                wait(self.tcp.as_raw_fd(), true, tcp),
                wait(pair.as_raw_fd(), !left && !queued, libc::POLLIN),
            ];
            let ms = match left || queued {
                true => patience.as_millis().clamp(1, 60_000) as c_int,
                false => -1,
            };
            // SAFETY: 两个本地 pollfd。套接字在本结构和 `pair` 活着时一直开着。
            if unsafe { libc::poll(p.as_mut_ptr(), 2, ms) } < 0 {
                match io::Error::last_os_error().kind() {
                    io::ErrorKind::Interrupted => continue,
                    _ => return,
                }
            }
            if p[1].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                return;
            }
            if p[1].revents == 0 {
                continue;
            }
            // SAFETY: `buf` 可写,长度相符。
            let n = unsafe { libc::read(pair.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                return;
            }
            out.clear();
            out.extend_from_slice(buf.get(..n as usize).unwrap_or(&[]));
            at = 0;
        }
    }
}

fn write_all(fd: &OwnedFd, mut d: &[u8]) -> bool {
    while !d.is_empty() {
        // SAFETY: 指针和长度来自同一个切片。
        let n = unsafe {
            let f = libc::MSG_NOSIGNAL;
            libc::send(fd.as_raw_fd(), d.as_ptr().cast(), d.len(), f)
        };
        match n {
            1.. => d = d.get(n as usize..).unwrap_or(&[]),
            _ if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
            _ => return false,
        }
    }
    true
}

struct Slot;
impl Drop for Slot {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, AcqRel);
    }
}

/// 在连上的 `tcp` 上架隧道,马上返回数据的一头。成不成由 `done` 说(在隧道的线程里调),说"成了"之前
/// 不要往里写。`host`、`port` 是配置里写的,在 known_hosts 里照它们找。
/// `owner` 是使用者自己的一份,同一个使用者每次给同一份:名额按它算,见 [`EACH`]。
pub fn tunnel(
    owner: &Arc<()>,
    tcp: TcpStream,
    host: String,
    port: u16,
    c: SshConfig,
    done: impl FnOnce(Result<(), String>) + Send + 'static,
) -> io::Result<TcpStream> {
    tunnel_with(STUCK, owner, tcp, host, port, c, done)
}

fn tunnel_with(
    stuck: Duration,
    owner: &Arc<()>,
    tcp: TcpStream,
    host: String,
    port: u16,
    c: SshConfig,
    done: impl FnOnce(Result<(), String>) + Send + 'static,
) -> io::Result<TcpStream> {
    let (ours, theirs) = TcpStream::pair()?;
    // 每个线程拿着一份,使用者自己一份
    let (mine, slot) = (owner.clone(), Slot);
    if ACTIVE.fetch_add(1, AcqRel) >= MAX || Arc::strong_count(owner) > EACH + 1 {
        drop(slot);
        return Err(io::Error::other("Too many SSH connections"));
    }
    std::thread::Builder::new()
        .name("ssh".into())
        .spawn(move || {
            let _slot = (slot, mine);
            match Session::open(tcp.into_fd(), &theirs, &host, port, &c) {
                Ok(s) => {
                    done(Ok(()));
                    s.pump(&theirs, stuck);
                }
                Err(e) => done(Err(e)),
            }
        })?;
    Ok(ours)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn library_text_is_cleaned_and_cut() {
        let s = CString::new(format!("bye\r\nfake \u{1b}[2J{}", "x".repeat(1000))).unwrap();
        let t = text(s.as_ptr());
        assert!(t.starts_with("bye  fake  [2Jxxx") && t.chars().count() == MAX_TEXT);
        assert_eq!(text(std::ptr::null()), "unknown error");
    }

    /// 没有 libssh 时说得出缺什么;有的话各个函数都找得到。
    #[test]
    fn library() {
        match lib() {
            Ok(_) => {}
            Err(e) => assert!(e.starts_with("SSH support needs libssh"), "{e}"),
        }
    }

    /// 对方不是 SSH 服务器:报错,不卡住、不崩;使用者那一头读到头。
    #[test]
    fn not_an_ssh_server() {
        use crate::sock::{ConnectOpts, SockOpts};
        use std::io::Write;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let o = ConnectOpts {
            remote: [127, 0, 0, 1].into(),
            port: l.local_addr().unwrap().port(),
            local: None,
            local_port: 0,
            md5: None,
            opts: SockOpts::default(),
        };
        let s = TcpStream::connect(&o).unwrap();
        let mut a = l.accept().unwrap().0;
        a.write_all(b"HTTP/1.0 400 Bad Request\r\n\r\n").unwrap();
        drop(a);
        let c = SshConfig {
            user: "u".into(),
            private_key: None,
            known_hosts: None,
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let end = tunnel(
            &Arc::default(),
            s,
            "127.0.0.1".into(),
            o.port,
            c,
            move |r| tx.send(r).unwrap(),
        )
        .unwrap();
        let r = rx.recv_timeout(std::time::Duration::from_secs(30)).unwrap();
        assert!(r.is_err());
        let eof = (0..200).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(5));
            matches!(end.read(&mut [0; 8]), Ok(0))
        });
        assert!(eof);
    }

    /// 一次次连不成,描述符不能越攒越多;借出去的号码被别的文件占了,不能关错。
    #[test]
    fn failures_do_not_leak_descriptors() {
        use crate::sock::{ConnectOpts, SockOpts};
        use std::io::Read;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        for _ in 0..20 {
            let o = ConnectOpts {
                remote: [127, 0, 0, 1].into(),
                port,
                local: None,
                local_port: 0,
                md5: None,
                opts: SockOpts::default(),
            };
            let s = TcpStream::connect(&o).unwrap();
            let mut a = l.accept().unwrap().0;
            let c = SshConfig {
                user: "u".into(),
                private_key: None,
                known_hosts: None,
            };
            // 版本行之后乱说一气:libssh 自己报错,不是连接断了
            use std::io::Write;
            let _ = a.write_all(b"SSH-2.0-x\r\n\x00\x00\x00\x0c\x0a\x63garbage!!!");
            let (tx, rx) = std::sync::mpsc::channel();
            let end = tunnel(&Arc::default(), s, "127.0.0.1".into(), port, c, move |r| {
                tx.send(r.is_err()).unwrap()
            })
            .unwrap();
            assert!(rx.recv_timeout(std::time::Duration::from_secs(30)).unwrap());
            // 我们这头真的关了,对方才读得到头
            a.set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut b = [0; 4096];
            while !matches!(
                a.read(&mut b).unwrap_or_else(|e| {
                    assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
                    0
                }),
                0
            ) {}
            drop(end);
        }
        let (a, b) = TcpStream::pair().unwrap();
        let c = b.try_clone().unwrap();
        assert!(same_socket(b.as_raw_fd(), c.as_raw_fd()));
        assert!(!same_socket(a.as_raw_fd(), b.as_raw_fd()) && !same_socket(-1, -1));
    }

    fn connect(l: &std::net::TcpListener) -> (TcpStream, std::net::TcpStream) {
        use crate::sock::{ConnectOpts, SockOpts};
        let o = ConnectOpts {
            remote: [127, 0, 0, 1].into(),
            port: l.local_addr().unwrap().port(),
            local: None,
            local_port: 0,
            md5: None,
            opts: SockOpts::default(),
        };
        let s = TcpStream::connect(&o).unwrap();
        (s, l.accept().unwrap().0)
    }

    /// 服务器收下连接就不吭声:使用者一放手,线程当场收摊,名额还回来;不放手的占满自己的名额,不碍别人。
    #[test]
    fn a_silent_server_cannot_hold_slots() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let go = |own: &Arc<()>| {
            let (s, a) = connect(&l);
            let c = SshConfig {
                user: "u".into(),
                private_key: None,
                known_hosts: None,
            };
            let (tx, rx) = std::sync::mpsc::channel();
            let r = tunnel(own, s, "127.0.0.1".into(), 22, c, move |r| {
                let _ = tx.send(r);
            });
            r.map(|end| (end, a, rx))
        };
        let has = lib().is_ok();
        let (own, other) = (Arc::default(), Arc::default());
        // 反复连、反复放弃:远多于名额
        for _ in 0..40 {
            let (end, a, rx) = go(&own).unwrap();
            drop(end);
            let at = Instant::now();
            let e = rx
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .unwrap_err();
            assert!(!has || e == GONE, "{e}");
            assert!(at.elapsed() < Duration::from_secs(2));
            drop(a);
            while Arc::strong_count(&own) > 1 {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        if !has {
            return;
        }
        let held: Vec<_> = (0..EACH).map(|_| go(&own).unwrap()).collect();
        assert!(go(&own).is_err(), "自己的名额满了");
        assert!(go(&other).is_ok(), "别人的还有");
        drop(held);
    }

    /// 用 libssh 自己的服务器那一面做的假服务器:收下登录,开了子系统以后再也不读。返回客户端用的私钥文件。
    struct Deaf {
        l: std::net::TcpListener,
        key: std::path::PathBuf,
        quit: Arc<std::sync::atomic::AtomicBool>,
        serving: Vec<std::thread::JoinHandle<()>>,
    }
    impl Deaf {
        fn new() -> Self {
            lib().unwrap();
            // SAFETY: `lib` 已经加载过,这里只是再拿一次句柄。
            let h = unsafe { libc::dlopen(NAME.as_ptr(), libc::RTLD_NOW) };
            type Generate = unsafe extern "C" fn(c_int, c_int, *mut Ptr) -> c_int;
            type Export =
                unsafe extern "C" fn(Ptr, *const c_char, Ptr, Ptr, *const c_char) -> c_int;
            let make: Generate = symbol(h, c"ssh_pki_generate").unwrap();
            let save: Export = symbol(h, c"ssh_pki_export_privkey_file").unwrap();
            let key = std::env::temp_dir().join(format!("rbird-ssh-{}", std::process::id()));
            let name = cstr(key.to_str().unwrap()).unwrap();
            let (mut k, null) = (std::ptr::null_mut(), std::ptr::null_mut());
            // SAFETY: 照头文件给的参数;5 是 `SSH_KEYTYPE_ED25519`。钥匙用完放掉。
            unsafe {
                assert_eq!(make(5, 0, &mut k), 0);
                assert_eq!(save(k, std::ptr::null(), null, null, name.as_ptr()), 0);
                (lib().unwrap().key_free)(k);
            }
            Self {
                l: std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
                key,
                quit: Arc::default(),
                serving: vec![],
            }
        }
        /// 连一条,等到子系统开好。
        fn open(&mut self, own: &Arc<()>, stuck: Duration) -> TcpStream {
            let (s, a) = connect(&self.l);
            let (key, quit) = (self.key.clone(), self.quit.clone());
            self.serving
                .push(std::thread::spawn(move || serve(a.into(), &key, &quit)));
            let c = SshConfig {
                user: "u".into(),
                private_key: Some(self.key.to_str().unwrap().into()),
                known_hosts: None,
            };
            let (tx, rx) = std::sync::mpsc::channel();
            let end = tunnel_with(stuck, own, s, "127.0.0.1".into(), 22, c, move |r| {
                tx.send(r).unwrap()
            })
            .unwrap();
            rx.recv_timeout(Duration::from_secs(20)).unwrap().unwrap();
            end
        }
    }
    impl Drop for Deaf {
        fn drop(&mut self) {
            self.quit.store(true, Release);
            for t in self.serving.drain(..) {
                let _ = t.join();
            }
            let _ = std::fs::remove_file(&self.key);
        }
    }

    fn serve(tcp: OwnedFd, key: &std::path::Path, quit: &std::sync::atomic::AtomicBool) {
        type One = unsafe extern "C" fn(Ptr) -> c_int;
        type Get = unsafe extern "C" fn(Ptr) -> Ptr;
        let l = lib().unwrap();
        // SAFETY: 同 `Deaf::new`。
        let h = unsafe { libc::dlopen(NAME.as_ptr(), libc::RTLD_NOW) };
        macro_rules! get {
            ($t:ty, $name:literal) => {
                symbol::<$t>(h, $name).unwrap()
            };
        }
        let bind_new = get!(unsafe extern "C" fn() -> Ptr, c"ssh_bind_new");
        let bind_set = get!(
            unsafe extern "C" fn(Ptr, c_uint, *const c_void) -> c_int,
            c"ssh_bind_options_set"
        );
        let accept = get!(
            unsafe extern "C" fn(Ptr, Ptr, c_int) -> c_int,
            c"ssh_bind_accept_fd"
        );
        let exchange = get!(One, c"ssh_handle_key_exchange");
        let next = get!(Get, c"ssh_message_get");
        let kind = get!(One, c"ssh_message_type");
        let refuse = get!(One, c"ssh_message_reply_default");
        let service = get!(One, c"ssh_message_service_reply_success");
        let login = get!(
            unsafe extern "C" fn(Ptr, c_int) -> c_int,
            c"ssh_message_auth_reply_success"
        );
        let channel = get!(Get, c"ssh_message_channel_request_open_reply_accept");
        let yes = get!(One, c"ssh_message_channel_request_reply_success");
        let msg_free = get!(unsafe extern "C" fn(Ptr), c"ssh_message_free");
        let bind_free = get!(unsafe extern "C" fn(Ptr), c"ssh_bind_free");
        let name = cstr(key.to_str().unwrap()).unwrap();
        // SAFETY: 都照 `server.h` 的签名用,句柄只在这个线程里。3 是 `SSH_BIND_OPTIONS_HOSTKEY`;
        // 报文种类 1 到 4 依次是登录、开通道、通道上的请求、要服务。
        unsafe {
            let (b, s) = (bind_new(), (l.new)());
            assert_eq!(bind_set(b, 3, name.as_ptr().cast()), 0);
            assert_eq!(accept(b, s, tcp.into_raw_fd()), 0);
            assert_eq!(exchange(s), 0);
            let mut chan = std::ptr::null_mut();
            let mut done = false;
            while !done {
                let m = next(s);
                assert!(!m.is_null(), "{}", text((l.error)(s)));
                match kind(m) {
                    1 => assert_eq!(login(m, 0), 0),
                    2 => chan = channel(m),
                    3 => done = yes(m) == 0,
                    4 => assert_eq!(service(m), 0),
                    _ => assert_eq!(refuse(m), 0),
                }
                msg_free(m);
            }
            // 从这里起一个字节也不读
            while !quit.load(Acquire) {
                std::thread::sleep(Duration::from_millis(20));
            }
            (l.chan_free)(chan);
            (l.disconnect)(s);
            (l.free)(s);
            bind_free(b);
        }
    }

    /// 服务器开了子系统就不再读:窗口写满后等满时限断开,名额还回来;另一家的隧道照旧,新的也开得了。
    #[test]
    fn a_server_that_stops_reading_is_dropped() {
        if lib().is_err() {
            return;
        }
        let stuck = Duration::from_secs(3);
        let (own, other) = (Arc::default(), Arc::default());
        let mut srv = Deaf::new();
        let quiet = srv.open(&other, stuck);
        let end = srv.open(&own, stuck);
        assert_eq!(Arc::strong_count(&own), 2);
        // 一直写,到断开为止;记下最后一次写得进的时刻
        let (buf, start) = (vec![7u8; 65536], Instant::now());
        let (mut total, mut last) = (0, start);
        let e = loop {
            assert!(start.elapsed() < Duration::from_secs(60), "{total}");
            match end.write(&buf) {
                Ok(n) => (total, last) = (total + n, Instant::now()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => break e,
            }
        };
        let took = last.elapsed();
        assert!(total > 65536, "窗口没写满就断了:{total},{e}");
        assert!(
            took > stuck.mul_f32(0.8) && took < stuck * 3,
            "{took:?} {total}"
        );
        let at = Instant::now();
        while Arc::strong_count(&own) > 1 {
            assert!(at.elapsed() < Duration::from_secs(5), "名额没还回来");
            std::thread::sleep(Duration::from_millis(5));
        }
        // 没东西要写的那条不受时限管
        assert_eq!(Arc::strong_count(&other), 2);
        assert_eq!(
            quiet.read(&mut [0; 8]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(srv.open(&own, stuck));
    }
}
