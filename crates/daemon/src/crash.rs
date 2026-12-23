//! 反复异常退出的判断(设计文档 5.4)。
//!
//! 启动时在状态文件里记一笔,正常退出时划掉;划不掉的就是异常退出。

use std::path::PathBuf;

pub struct CrashLog {
    path: PathBuf,
    /// 本次启动的时刻(UNIX 秒)。
    me: u64,
}

fn recent(text: &str, now: u64, window: u64) -> Vec<u64> {
    text.lines()
        .filter_map(|l| l.trim().parse().ok())
        // 时钟往回拨过的也丢掉
        .filter(|t| *t <= now && now - *t < window)
        .collect()
}

impl CrashLog {
    /// 登记本次启动,返回窗口内有几次没有正常退出。
    /// 状态文件写不了不影响启动,只是保守模式不起作用。
    pub fn begin(path: PathBuf, now: u64, window: u64) -> (Self, usize) {
        let mut v = recent(
            &std::fs::read_to_string(&path).unwrap_or_default(),
            now,
            window,
        );
        let n = v.len();
        v.push(now);
        // 只留最近的几十笔,文件不会一直长
        let from = v.len().saturating_sub(32);
        let _ = write(&path, v.get(from..).unwrap_or(&[]));
        (Self { path, me: now }, n)
    }
    /// 正常退出:把自己那笔划掉。
    pub fn clean_exit(&self) {
        let text = std::fs::read_to_string(&self.path).unwrap_or_default();
        let mut v: Vec<u64> = text.lines().filter_map(|l| l.trim().parse().ok()).collect();
        if let Some(i) = v.iter().rposition(|t| *t == self.me) {
            v.remove(i);
        }
        let _ = if v.is_empty() {
            std::fs::remove_file(&self.path)
        } else {
            write(&self.path, &v)
        };
    }
}

fn write(p: &PathBuf, v: &[u64]) -> std::io::Result<()> {
    std::fs::write(p, v.iter().map(|t| format!("{t}\n")).collect::<String>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_unclean_exits_inside_the_window_count() {
        let p = std::env::temp_dir().join(format!("rbird-crash-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let go = |t| CrashLog::begin(p.clone(), t, 600);
        assert_eq!(go(1000).1, 0);
        assert_eq!(go(1100).1, 1);
        let (l, n) = go(1200);
        assert_eq!(n, 2);
        l.clean_exit();
        assert_eq!(go(1300).1, 2);
        assert_eq!(go(1650).1, 2, "1000 那次已经过期");
        assert_eq!(go(10).1, 0, "时钟回拨");
        let (l, _) = go(99_999);
        l.clean_exit();
        assert!(!p.exists());
    }
}
