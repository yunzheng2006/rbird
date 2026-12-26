//! 反复异常退出的判断,和保守模式什么时候结束(设计文档 5.4)。
//!
//! 启动时在状态文件里记一笔,正常退出时划掉。下次启动看到没划掉的,就是异常退出过:
//! 退出的时刻没人记得下来,就当是发现它的这次启动,守护或 systemd 总是马上拉起来的。
//! 每行一笔:`启动时刻` 是还没退出(或还没发现)的,`启动时刻 发现时刻` 是异常退出的,都是 UNIX 秒。

use rbird_core::{BTime, PressureLevel};
use rbird_sys::process::{euid, strerror};
use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::{chown, DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

/// 服务重启不清、整机重启会清。放在控制口旁边不行:那是 systemd 的 `RuntimeDirectory`,服务一停就整个删掉。
const DIR: &str = "/run/rbird";
/// 最多留多少笔,不少于 `crash-count` 能设的最大值。
const KEEP: usize = 1024;

/// 降权之前建好目录,返回这个实例的状态文件。同一台机器上可以跑几个实例,各用各的。
pub fn prepare(socket: &str, uid: Option<u32>, gid: Option<u32>) -> Result<PathBuf, String> {
    let name = socket.trim_start_matches('/').replace('/', "_");
    let dir = Path::new(DIR);
    own_dir(dir, uid, gid).map_err(|e| format!("{DIR}: {}", strerror(&e)))?;
    Ok(dir.join(format!("{name}.starts")))
}

/// 没有就建一个只有自己能进的;已经有的只看不改,不是自己的、是符号链接的不用。
fn own_dir(dir: &Path, uid: Option<u32>, gid: Option<u32>) -> io::Result<()> {
    let want = uid.unwrap_or_else(euid);
    match fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() && m.uid() == want => Ok(()),
        Ok(m) if m.is_dir() => Err(io::Error::other(format!(
            "belongs to user {}, not to user {want}",
            m.uid()
        ))),
        Ok(_) => Err(io::Error::other("not a directory")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            DirBuilder::new().mode(0o700).create(dir)?;
            chown(dir, uid, gid)
        }
        Err(e) => Err(e),
    }
}

/// 窗口内的异常退出:`(启动, 发现)`。
///
/// 跑满一个窗口才退出的不算反复崩溃。停了很久才又启动的也分不出来,同样不算。
fn recent(text: &str, now: u64, window: u64) -> Vec<(u64, u64)> {
    text.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace().map(str::parse::<u64>);
            let start = w.next()?.ok()?;
            let (seen, first) = match w.next() {
                Some(e) => (e.ok()?, false),
                None => (now, true),
            };
            // 时钟往回拨过的也丢掉
            let sane = start <= seen && seen <= now;
            let since = if first { start } else { seen };
            (sane && now - since < window).then_some((start, seen))
        })
        .collect()
}

pub struct CrashLog {
    path: Option<PathBuf>,
    /// 本次启动的时刻(UNIX 秒)。
    me: u64,
}

/// 启动时看到的。
pub struct Found {
    /// 窗口内异常退出了几次。
    pub count: usize,
    /// 状态文件用不了:不影响启动,但次数数不起来,要说。
    pub problem: Option<String>,
}

impl CrashLog {
    /// 登记本次启动。
    pub fn begin(path: Result<PathBuf, String>, now: u64, window: u64) -> (Self, Found) {
        let (path, mut problem) = match path {
            Ok(p) => (Some(p), None),
            Err(e) => (None, Some(e)),
        };
        let mut count = 0;
        if let Some(p) = &path {
            let r = read(p).and_then(|t| {
                let v = recent(&t, now, window);
                count = v.len();
                let old = v.iter().skip(v.len().saturating_sub(KEEP));
                let mut t: String = old.map(|(a, b)| format!("{a} {b}\n")).collect();
                t += &format!("{now}\n");
                write(p, &t)
            });
            problem = r
                .err()
                .map(|e| format!("{}: {}", p.display(), strerror(&e)));
        }
        (Self { path, me: now }, Found { count, problem })
    }

    /// 正常退出:把自己那笔划掉。
    pub fn clean_exit(&self) {
        let Some(p) = &self.path else {
            return;
        };
        let text = read(p).unwrap_or_default();
        let me = self.me.to_string();
        let mut v: Vec<&str> = text.lines().collect();
        if let Some(i) = v.iter().rposition(|l| l.trim() == me) {
            v.remove(i);
        }
        let _ = if v.is_empty() {
            fs::remove_file(p)
        } else {
            write(p, &v.iter().map(|l| format!("{l}\n")).collect::<String>())
        };
    }
}

fn read(p: &Path) -> io::Result<String> {
    match fs::read(p) {
        // 读不懂的字节不该让整份作废
        Ok(b) => Ok(String::from_utf8_lossy(&b).into_owned()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e),
    }
}

/// 先写临时文件再改名:写到一半被杀,记录也不会丢。
fn write(p: &Path, t: &str) -> io::Result<()> {
    let tmp = p.with_extension("new");
    fs::write(&tmp, t)?;
    fs::rename(&tmp, p)
}

/// 保守模式的状态。
pub struct Conserve {
    /// 启动时数到几次异常退出。
    pub crashes: usize,
    /// 最早什么时候结束;`None` 是没在保守。
    pub until: Option<BTime>,
}

impl Conserve {
    pub fn new(on: bool, crashes: usize, now: BTime, window_s: u32) -> Self {
        let until = BTime(now.0 + i64::from(window_s) * 1_000_000);
        Self {
            crashes,
            until: on.then_some(until),
        }
    }
    /// 能不能恢复了:跑满了窗口,而且眼下压力不高。
    pub fn over(&self, now: BTime, level: PressureLevel) -> bool {
        self.until
            .is_some_and(|t| now >= t && level < PressureLevel::High)
    }
    /// `show status load` 里的那一行。
    pub fn text(&self, now: BTime) -> String {
        let n = format!("{} unclean exits", self.crashes);
        match self.until {
            None => format!("no, {n}"),
            Some(t) => {
                let left = (t.0 - now.0).max(0);
                format!("yes, {n}, {} s left", (left + 999_999) / 1_000_000)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Tmp(PathBuf);
    impl Tmp {
        fn new(name: &str) -> Self {
            let d = std::env::temp_dir().join(format!("rbird-crash-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&d);
            fs::create_dir(&d).unwrap();
            Self(d)
        }
        fn go(&self, t: u64) -> (CrashLog, usize) {
            let (l, f) = CrashLog::begin(Ok(self.0.join("x.starts")), t, 600);
            assert_eq!(f.problem, None);
            (l, f.count)
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn exits_are_counted_by_when_they_happened() {
        // 每次跑 4 分钟就崩:三次退出在第 4、8、12 分钟
        let d = Tmp::new("loop");
        let n: Vec<_> = [0, 240, 480, 720].map(|t| d.go(10_000 + t).1).into();
        assert_eq!(n, [0, 1, 2, 3]);
        // 每次 5 分钟:头一次退出到第四次启动时正好满 10 分钟
        let d = Tmp::new("slow");
        let n: Vec<_> = [0, 300, 600, 900, 1200].map(|t| d.go(10_000 + t).1).into();
        assert_eq!(n, [0, 1, 2, 2, 2]);
        // 一起来就崩
        let d = Tmp::new("fast");
        let n: Vec<_> = [0, 0, 1, 1].map(|t| d.go(10_000 + t).1).into();
        assert_eq!(n, [0, 1, 2, 3]);
    }

    #[test]
    fn a_long_run_is_not_a_crash_loop() {
        let d = Tmp::new("long");
        let n: Vec<_> = [0, 600, 1200, 1800, 2400]
            .map(|t| d.go(10_000 + t).1)
            .into();
        assert_eq!(n, [0; 5]);
        // 差一秒就算
        assert_eq!(d.go(10_000 + 2999).1, 1);
    }

    #[test]
    fn clean_exits_do_not_count_and_leave_the_others() {
        let d = Tmp::new("clean");
        d.go(1000);
        let (l, n) = d.go(1100);
        assert_eq!(n, 1);
        l.clean_exit();
        assert_eq!(d.go(1200).1, 1, "1100 那次是正常退出,之前那次还在");
        let d = Tmp::new("clean2");
        d.go(1000).0.clean_exit();
        assert_eq!(
            fs::read_dir(&d.0).unwrap().count(),
            0,
            "没有要记的就不留文件"
        );
    }

    #[test]
    fn odd_state_files_are_survived() {
        // 只有启动时刻的(以前的写法)、坏行、时钟往回拨过的
        for (text, now, n) in [
            ("1000\n1100\n1200\n", 1300, 3),
            ("1000\n1100\n1200\n", 1650, 2),
            ("x\n\n1 2 3\n1250 y\n1200 1250\n\u{fffd}\n", 1300, 1),
            ("5000\n4000 5000\n5000 4000\n", 1300, 0),
        ] {
            let d = Tmp::new("odd");
            fs::write(d.0.join("x.starts"), text).unwrap();
            assert_eq!(d.go(now).1, n, "{text:?}");
        }
        let d = Tmp::new("bytes");
        fs::write(d.0.join("x.starts"), b"\xff\xfe\n1200\n").unwrap();
        assert_eq!(d.go(1300).1, 1);
    }

    #[test]
    fn an_unusable_file_is_reported() {
        let d = Tmp::new("bad");
        let p = d.0.join("missing/x.starts");
        let (l, f) = CrashLog::begin(Ok(p), 1, 600);
        assert_eq!(f.count, 0);
        assert!(f.problem.unwrap().contains("missing"));
        l.clean_exit();
        let (l, f) = CrashLog::begin(Err("why".into()), 1, 600);
        assert_eq!(f.problem.as_deref(), Some("why"));
        l.clean_exit();
    }

    #[test]
    fn only_a_directory_of_our_own_is_used() {
        let d = Tmp::new("dir");
        let at = d.0.join("run");
        own_dir(&at, None, None).unwrap();
        let mode = |p: &Path| fs::symlink_metadata(p).unwrap().mode() & 0o777;
        assert_eq!(mode(&at), 0o700);
        own_dir(&at, None, None).unwrap();
        let e = own_dir(&at, Some(euid() + 1), None).unwrap_err();
        assert!(e.to_string().contains("belongs to user"));
        let link = d.0.join("link");
        std::os::unix::fs::symlink(&at, &link).unwrap();
        assert!(own_dir(&link, None, None).is_err());
        fs::write(d.0.join("file"), "").unwrap();
        assert!(own_dir(&d.0.join("file"), None, None).is_err());
    }

    #[test]
    fn it_ends_after_a_window_without_high_pressure() {
        use PressureLevel::*;
        let s = |n: i64| BTime(n * 1_000_000);
        let c = Conserve::new(true, 3, s(100), 600);
        assert!(!c.over(s(699), Normal));
        assert!(c.over(s(700), Normal) && c.over(s(700), Elevated));
        assert!(!c.over(s(900), High) && !c.over(s(900), Critical));
        assert_eq!(c.text(s(688)), "yes, 3 unclean exits, 12 s left");
        assert_eq!(c.text(s(900)), "yes, 3 unclean exits, 0 s left");
        let c = Conserve::new(false, 1, s(100), 600);
        assert!(!c.over(s(9999), Normal));
        assert_eq!(c.text(s(100)), "no, 1 unclean exits");
    }
}
