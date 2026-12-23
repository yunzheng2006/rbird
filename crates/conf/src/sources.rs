//! 一次解析读过的全部文件,以及脱离磁盘重新解析。
//!
//! 解析器只通过 [`Files`] 读文件和展开通配:一边读一边记下实际读到的内容;
//! 给了存档就只看存档,完全不碰磁盘。

use crate::parser::glob::glob;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// 解析一份配置时读过的东西。内容可能有会话口令,`Debug` 只写文件名和字节数。
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Sources {
    /// 主文件,与传给 [`crate::parse`] 的路径相同。
    pub main: PathBuf,
    /// 主文件、每个 `include`、`/etc/iproute2/rt_*`。路径是实际打开的那个,
    /// 内容是解析器实际读到的那份;同一路径只存一份。
    pub files: Vec<(PathBuf, Arc<[u8]>)>,
    /// 每个通配展开成了哪些文件,空结果也记。
    /// 可有可无的文件(`/etc/iproute2/rt_*`)不存在时,记成展开为空的一条。
    pub globs: Vec<(PathBuf, Vec<PathBuf>)>,
}

impl Sources {
    /// 存档里某个文件的内容。
    pub fn get(&self, path: &Path) -> Option<&Arc<[u8]>> {
        self.files.iter().find(|f| f.0 == path).map(|f| &f.1)
    }

    /// 与磁盘现在的样子比较,给出内容变了、读不到了的文件,以及展开结果变了的通配。
    pub fn changed_on_disk(&self) -> Vec<PathBuf> {
        let files = self
            .files
            .iter()
            .filter(|(p, old)| std::fs::read(p).map_or(true, |now| *now != **old))
            .map(|f| &f.0);
        let globs = self
            .globs
            .iter()
            .filter(|(p, old)| glob(p).map_or(true, |now| now != *old))
            .map(|g| &g.0);
        files.chain(globs).cloned().collect()
    }
}

impl std::fmt::Debug for Sources {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let files: Vec<_> = self
            .files
            .iter()
            .map(|(p, t)| format!("{} ({} B)", p.display(), t.len()))
            .collect();
        f.debug_struct("Sources")
            .field("main", &self.main)
            .field("files", &files)
            .field("globs", &self.globs)
            .finish()
    }
}

/// 解析器读文件的唯一入口。
#[derive(Default)]
pub(crate) struct Files {
    /// 有就只从这里读。
    archive: Option<Sources>,
    pub(crate) got: Sources,
}

/// 与系统报的"没有这个文件"同样的错误,文字也一样。
fn missing() -> io::Error {
    const ENOENT: i32 = 2;
    io::Error::from_raw_os_error(ENOENT)
}

impl Files {
    /// 从磁盘读。
    pub fn disk(main: &Path) -> Self {
        Files {
            archive: None,
            got: Sources {
                main: main.into(),
                ..Sources::default()
            },
        }
    }
    /// 只从存档读。
    pub fn archive(s: &Sources) -> Self {
        Files {
            archive: Some(s.clone()),
            ..Self::disk(&s.main)
        }
    }

    /// 同一文件再次引用时给出第一次读到的内容:中途被改也不会前后不一。
    pub fn read(&mut self, path: &Path) -> io::Result<Arc<[u8]>> {
        if let Some(t) = self.got.get(path) {
            return Ok(t.clone());
        }
        let text = match &self.archive {
            Some(a) => a.get(path).cloned().ok_or_else(missing)?,
            None => std::fs::read(path)?.into(),
        };
        self.put(path, text.clone());
        Ok(text)
    }

    /// 登记内存里的文字(`parse_text`)。
    pub fn put(&mut self, path: &Path, text: Arc<[u8]>) {
        self.got.files.push((path.into(), text));
    }

    /// 可有可无的文件。不存在也要记,存档之后又出现了才查得出来。
    pub fn read_optional(&mut self, path: &Path) -> Option<Arc<[u8]>> {
        match self.read(path) {
            Ok(t) => Some(t),
            Err(e) => {
                if e.kind() == io::ErrorKind::NotFound {
                    self.got.globs.push((path.into(), Vec::new()));
                }
                None
            }
        }
    }

    pub fn glob(&mut self, patt: &Path) -> io::Result<Vec<PathBuf>> {
        let find = |s: &Sources| s.globs.iter().find(|g| g.0 == patt).map(|g| g.1.clone());
        if let Some(v) = find(&self.got) {
            return Ok(v);
        }
        let v = match &self.archive {
            Some(a) => find(a).ok_or_else(missing)?,
            None => glob(patt)?,
        };
        self.got.globs.push((patt.into(), v.clone()));
        Ok(v)
    }
}
