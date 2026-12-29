//! 日志:目标、格式、限速,对照 BIRD 的 `sysdep/unix/log.c`。任何线程都能写。

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// 数值与 BIRD 的 `L_*` 相同,掩码是 `1 << 级别`。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum Level {
    Debug = 1,
    Trace = 2,
    Info = 3,
    Remote = 4,
    Warn = 5,
    Err = 6,
    Auth = 7,
    Fatal = 8,
    Bug = 9,
}

impl Level {
    pub fn bit(self) -> u32 {
        1 << self as u32
    }
    fn name(self) -> &'static str {
        match self {
            Level::Debug => "DBG",
            Level::Trace => "TRACE",
            Level::Info => "INFO",
            Level::Remote => "RMT",
            Level::Warn => "WARN",
            Level::Err => "ERR",
            Level::Auth => "AUTH",
            Level::Fatal => "FATAL",
            Level::Bug => "BUG",
        }
    }
    fn syslog(self) -> libc::c_int {
        match self {
            Level::Debug | Level::Trace => libc::LOG_DEBUG,
            Level::Info => libc::LOG_INFO,
            Level::Remote | Level::Err | Level::Auth => libc::LOG_ERR,
            Level::Warn => libc::LOG_WARNING,
            Level::Fatal | Level::Bug => libc::LOG_CRIT,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Dest {
    /// 前面带 `程序名: `、没有时间,用于启动阶段和 `-d`。
    Terminal,
    /// 配置里写的 `log stderr`。
    Stderr,
    File {
        path: PathBuf,
        /// 超过大小就改名成备份再重开。
        limit: Option<(u64, PathBuf)>,
    },
    Syslog(String),
    Udp(std::net::SocketAddr),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Target {
    pub dest: Dest,
    /// `Level::bit` 的或;`log … all` 是全 1。
    pub mask: u32,
}

enum Out {
    Terminal,
    Stderr,
    File {
        path: PathBuf,
        f: Option<File>,
        pos: u64,
        limit: Option<(u64, PathBuf)>,
    },
    Syslog(std::ffi::CString),
    Udp(std::net::UdpSocket),
}

struct State {
    outs: Vec<(Out, u32)>,
    /// 时间格式(`timeformat log`)。
    fmt: String,
    hostname: String,
    prog: String,
}

type Echo = Box<dyn Fn(Level, &str) + Send + Sync>;

static STATE: Mutex<Option<State>> = Mutex::new(None);
static ECHO: OnceLock<Echo> = OnceLock::new();
/// 所有目标加上控制口 `echo` 的掩码之和;没人要的级别在格式化之前就跳过。
static WANTED: AtomicU32 = AtomicU32::new(u32::MAX);

fn open(path: &PathBuf) -> io::Result<(File, u64)> {
    let f = OpenOptions::new().append(true).create(true).open(path)?;
    let size = f.metadata().map_or(0, |m| m.size());
    Ok((f, size))
}

/// 换一组日志目标。打不开的目标被跳过,错误一并返回。
pub fn configure(
    prog: &str,
    hostname: &str,
    fmt: &str,
    targets: &[Target],
) -> Vec<(Target, io::Error)> {
    let mut errs = Vec::new();
    let mut outs = Vec::new();
    for t in targets {
        let out = match &t.dest {
            Dest::Terminal => Ok(Out::Terminal),
            Dest::Stderr => Ok(Out::Stderr),
            Dest::File { path, limit } => open(path).map(|(f, pos)| Out::File {
                path: path.clone(),
                f: Some(f),
                pos,
                limit: limit.clone(),
            }),
            Dest::Syslog(name) => std::ffi::CString::new(name.as_str())
                .map(Out::Syslog)
                .map_err(io::Error::other),
            Dest::Udp(a) => {
                let any: std::net::SocketAddr = if a.is_ipv4() {
                    ([0, 0, 0, 0], 0).into()
                } else {
                    (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
                };
                std::net::UdpSocket::bind(any).and_then(|s| {
                    s.connect(a)?;
                    s.set_nonblocking(true)?;
                    Ok(Out::Udp(s))
                })
            }
        };
        match out {
            Ok(o) => outs.push((o, t.mask)),
            Err(e) => errs.push((t.clone(), e)),
        }
    }
    let mut g = STATE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((Out::Syslog(n), _)) = outs.iter().find(|o| matches!(o.0, Out::Syslog(_))) {
        // openlog 只存指针,名字必须一直有效:这里有意留着不释放,重配置次数有限。
        let p = Box::leak(n.clone().into_boxed_c_str());
        // SAFETY: `p` 指向永不释放的 C 字符串。
        unsafe {
            libc::openlog(
                p.as_ptr(),
                libc::LOG_CONS | libc::LOG_NDELAY,
                libc::LOG_DAEMON,
            );
        }
    }
    *g = Some(State {
        outs,
        fmt: fmt.into(),
        hostname: hostname.into(),
        prog: prog.into(),
    });
    drop(g);
    set_echo_mask(ECHO_MASK.load(Ordering::Relaxed));
    errs
}

static ECHO_MASK: AtomicU32 = AtomicU32::new(0);

/// 控制口的 `echo`:每条被选中的日志调用一次。只能设一次;不得阻塞,也不得再写日志。
pub fn set_echo(f: Echo) {
    let _ = ECHO.set(f);
}

/// 所有控制口会话想要的级别之和。
pub fn set_echo_mask(mask: u32) {
    ECHO_MASK.store(mask, Ordering::Relaxed);
    let g = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let m = g
        .as_ref()
        .map_or(u32::MAX, |s| s.outs.iter().fold(0, |a, o| a | o.1));
    WANTED.store(m | mask, Ordering::Relaxed);
}

/// 有没有人要这个级别。跟踪级日志多,先问一句能省掉格式化。
pub fn wanted(l: Level) -> bool {
    WANTED.load(Ordering::Relaxed) & l.bit() != 0
}

/// 控制字符写成 `\xNN`(制表符除外):日志里常有对端给的文字(SSH 库的报错、关闭说明、报文正文),夹着换行就能
/// 伪造出一整行。只在这里做一次,各处不用自己记着。
fn one_line(s: String) -> String {
    use fmt::Write;
    let bad = |c: char| c.is_control() && c != '\t' || matches!(c, '\u{2028}' | '\u{2029}');
    if !s.contains(bad) {
        return s;
    }
    let mut o = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        match bad(c) {
            true => drop(write!(o, "\\x{:02x}", c as u32)),
            false => o.push(c),
        }
    }
    o
}

pub fn write(l: Level, args: fmt::Arguments<'_>) {
    if !wanted(l) {
        return;
    }
    let msg = one_line(args.to_string());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    {
        let mut g = STATE.lock().unwrap_or_else(|e| e.into_inner());
        match g.as_mut() {
            None => eprintln!("bird: {msg}"),
            Some(s) => s.emit(l, &msg, now.as_micros() as i64),
        }
    }
    if ECHO_MASK.load(Ordering::Relaxed) & l.bit() != 0 {
        if let Some(e) = ECHO.get() {
            e(l, &msg);
        }
    }
}

impl State {
    fn emit(&mut self, l: Level, msg: &str, now: i64) {
        for (o, mask) in &mut self.outs {
            if *mask & l.bit() == 0 {
                continue;
            }
            let line = || {
                format!(
                    "{} <{}> {msg}\n",
                    crate::log::format_time(&self.fmt, now),
                    l.name()
                )
            };
            // 日志写不出去没有别的地方可报,忽略。
            let _ = match o {
                Out::Terminal => io::stderr().write_all(format!("bird: {msg}\n").as_bytes()),
                Out::Stderr => io::stderr().write_all(line().as_bytes()),
                Out::File {
                    path,
                    f,
                    pos,
                    limit,
                } => {
                    let t = line();
                    if let Some((max, bak)) = limit {
                        if *pos + t.len() as u64 > *max {
                            *f = None;
                            if std::fs::rename(&*path, bak).is_ok()
                                || std::fs::remove_file(&*path).is_ok()
                            {
                                if let Ok((nf, p)) = open(path) {
                                    *f = Some(nf);
                                    *pos = p;
                                }
                            }
                        }
                    }
                    *pos += t.len() as u64;
                    f.as_mut().map_or(Ok(()), |f| f.write_all(t.as_bytes()))
                }
                Out::Syslog(_) => {
                    if let Ok(c) = std::ffi::CString::new(msg) {
                        // SAFETY: 格式串是常量 "%s",参数是有效的 C 字符串。
                        unsafe { libc::syslog(l.syslog(), c"%s".as_ptr(), c.as_ptr()) };
                    }
                    Ok(())
                }
                Out::Udp(s) => {
                    let t = format!(
                        "<{}>{} {} {}: {msg}\n",
                        libc::LOG_DAEMON | l.syslog(),
                        crate::log::format_time("%b %d %T.%6f", now),
                        self.hostname,
                        self.prog
                    );
                    s.send(t.as_bytes()).map(drop)
                }
            };
        }
    }
}

/// 按本地时区格式化墙上时间(微秒)。在 `strftime` 之外支持 BIRD 的 `%f` / `%3f` / `%6f`。
pub fn format_time(fmt: &str, us: i64) -> String {
    let secs = us.div_euclid(1_000_000) as libc::time_t;
    let frac = us.rem_euclid(1_000_000);
    // 先换掉 %…f,其余交给 strftime。
    let mut f = String::with_capacity(fmt.len() + 8);
    let mut it = fmt.chars().peekable();
    while let Some(c) = it.next() {
        if c != '%' {
            f.push(c);
            continue;
        }
        let digit = it.peek().and_then(|c| c.to_digit(10));
        let mut ahead = it.clone();
        if digit.is_some() {
            ahead.next();
        }
        if ahead.peek() == Some(&'f') {
            ahead.next();
            it = ahead;
            let n = digit.unwrap_or(6).clamp(1, 6) as usize;
            f.extend(format!("{frac:06}").chars().take(n));
        } else {
            f.push('%');
            if let Some(n) = it.next() {
                f.push(n);
            }
        }
    }
    let Ok(cf) = std::ffi::CString::new(f) else {
        return "<error>".into();
    };
    let mut buf = [0u8; 256];
    // SAFETY: 全零是合法的 `tm`;缓冲区长度与传入的一致;格式串以 0 结尾。
    let n = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&secs, &mut tm).is_null() {
            return "<error>".into();
        }
        libc::strftime(buf.as_mut_ptr().cast(), buf.len(), cf.as_ptr(), &tm)
    };
    String::from_utf8_lossy(buf.get(..n).unwrap_or(&[])).into_owned()
}

/// 令牌桶限速,对应 `TBF_DEFAULT_LOG_LIMITS`(每秒 1 条,突发 5 条)。
#[derive(Default)]
pub struct RateLimit(Mutex<Bucket>);

#[derive(Default)]
struct Bucket {
    last: Option<std::time::Instant>,
    tokens: f64,
    dropped: u64,
}

pub enum Limited {
    Pass,
    /// 刚开始丢:BIRD 在这里写一行 `...`。
    First,
    Drop,
}

impl RateLimit {
    pub const fn new() -> Self {
        Self(Mutex::new(Bucket {
            last: None,
            tokens: 0.0,
            dropped: 0,
        }))
    }
    pub fn hit(&self) -> Limited {
        const BURST: f64 = 5.0;
        let mut b = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let now = std::time::Instant::now();
        b.tokens = match b.last {
            None => BURST,
            Some(t) => (b.tokens + (now - t).as_secs_f64()).min(BURST),
        };
        b.last = Some(now);
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            b.dropped = 0;
            return Limited::Pass;
        }
        b.dropped += 1;
        if b.dropped == 1 {
            Limited::First
        } else {
            Limited::Drop
        }
    }
}

/// `log!(Info, "Reloading channel {}.{}", p, c)`
#[macro_export]
macro_rules! log {
    ($l:ident, $($a:tt)*) => {
        $crate::log::write($crate::log::Level::$l, format_args!($($a)*))
    };
}

/// 限速的日志,第一个参数是 `&'static RateLimit`。
#[macro_export]
macro_rules! log_rl {
    ($rl:expr, $l:ident, $($a:tt)*) => {
        match $rl.hit() {
            $crate::log::Limited::Pass => $crate::log!($l, $($a)*),
            $crate::log::Limited::First => $crate::log!($l, "..."),
            $crate::log::Limited::Drop => {}
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fraction_specifiers() {
        let t = format_time("%3f|%6f|%f|%%f", 1_000_000 * 86_400 * 400 + 12_345);
        assert_eq!(t, "012|012345|012345|%f");
    }

    #[test]
    fn foreign_text_cannot_start_a_line() {
        let s = |x: &str| one_line(x.into());
        assert_eq!(s("普通\t的 \"text\""), "普通\t的 \"text\"");
        assert_eq!(
            s("bye\r\n2026-01-01 <FATAL> x\u{1b}[2J\u{7f}\u{85}\0"),
            "bye\\x0d\\x0a2026-01-01 <FATAL> x\\x1b[2J\\x7f\\x85\\x00"
        );
    }

    #[test]
    fn writes_filters_and_rotates() {
        let d = std::env::temp_dir().join(format!("rbird-log-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (p, b) = (d.join("a.log"), d.join("a.bak"));
        let t = Target {
            dest: Dest::File {
                path: p.clone(),
                limit: Some((60, b.clone())),
            },
            mask: Level::Info.bit(),
        };
        assert!(configure("bird", "h", "%Y", &[t]).is_empty());
        crate::log!(Info, "first message of thirty bytes..");
        crate::log!(Err, "not wanted");
        crate::log!(Info, "second message goes elsewhere");
        let (new, old) = (
            std::fs::read_to_string(&p).unwrap(),
            std::fs::read_to_string(&b).unwrap(),
        );
        assert!(old.ends_with("<INFO> first message of thirty bytes..\n"));
        assert!(new.ends_with("<INFO> second message goes elsewhere\n") && !new.contains("not"));
    }

    #[test]
    fn rate_limit_marks_first_drop() {
        let r = RateLimit::new();
        for _ in 0..5 {
            assert!(matches!(r.hit(), Limited::Pass));
        }
        assert!(matches!(r.hit(), Limited::First));
        assert!(matches!(r.hit(), Limited::Drop));
    }
}
