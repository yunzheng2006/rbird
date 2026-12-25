//! 应用过的配置版本(设计文档"配置提交与回退")。存的是内容:主文件和全部 include。
//!
//! 目录里每个版本一个文件 `<编号>`,另有 `state` 记着哪个确认过、哪个还没有。
//! 每次写都是"临时文件 → fsync → 改名 → fsync 目录",断电后要么是旧的要么是新的。
//! 内容可能有会话密码:目录 0700、文件 0600,错误信息里只有编号和原因。

use rbird_conf::Sources;
use rbird_sys::process::euid;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Meta {
    pub id: u64,
    /// Unix 秒。
    pub time: u64,
    /// 怎么来的:`configure`、`rollback to 3` 之类,一行。
    pub origin: String,
    pub digest: u64,
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct State {
    /// 最后一个确认过的版本。
    pub confirmed: Option<u64>,
    /// 应用了但没确认的。启动时它还在,就说明上次没等到确认。
    pub pending: Option<u64>,
    /// 当前版本是退回来的:这是被退掉的那个。磁盘上还是它的内容时,重启后继续用存档。
    pub rejected: Option<u64>,
    /// 始终没有确认过的版本。
    pub unconfirmed: Vec<u64>,
}

pub struct Store {
    dir: PathBuf,
    keep: usize,
}

const MAGIC: &[u8] = b"rbird-config 1\n";
/// 一个版本文件最大多少:挡住坏文件里离谱的长度。
const MAX: u64 = 1 << 30;

fn bad(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m)
}

/// 目录和里面的东西都得是 `uid` 自己的,而且不是符号链接。不对就报错,什么都不改:
/// 可能是换用户之前留下的,也可能是别人放的,都不该由这里改属主或盖掉。
fn check(dir: &Path, uid: u32) -> io::Result<()> {
    let one = |p: &Path, m: &fs::Metadata| {
        let why = if m.file_type().is_symlink() {
            "is a symbolic link".into()
        } else if m.uid() != uid {
            format!("belongs to user {}, not to user {uid}", m.uid())
        } else {
            return Ok(());
        };
        Err(io::Error::other(format!("{} {why}", p.display())))
    };
    one(dir, &fs::symlink_metadata(dir)?)?;
    for e in fs::read_dir(dir)? {
        let e = e?;
        // 不跟随符号链接
        match e.metadata() {
            Ok(m) => one(&e.path(), &m)?,
            Err(x) if x.kind() == io::ErrorKind::NotFound => {}
            Err(x) => return Err(x),
        }
    }
    Ok(())
}

impl Store {
    pub fn open(dir: impl Into<PathBuf>, keep: usize) -> io::Result<Self> {
        let dir = dir.into();
        match fs::symlink_metadata(&dir) {
            // 先看清楚再动手:`create` 会跟着符号链接走
            Ok(_) => check(&dir, euid())?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                DirBuilder::new().recursive(true).mode(0o700).create(&dir)?
            }
            Err(e) => return Err(e),
        }
        let m = fs::metadata(&dir)?;
        if m.mode() & 0o077 != 0 {
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        }
        let s = Self {
            dir,
            keep: keep.max(2),
        };
        s.sweep()?;
        Ok(s)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// 清掉上次写到一半留下的临时文件:里面是配置原文,不清就要等到下次写同名的才盖掉。
    fn sweep(&self) -> io::Result<()> {
        for e in fs::read_dir(&self.dir)? {
            let e = e?;
            let n = e.file_name();
            let n = n.to_str().and_then(|n| n.strip_prefix('.'));
            if n.and_then(|n| n.strip_suffix(".new"))
                .is_some_and(|n| n == "state" || n.parse::<u64>().is_ok())
            {
                fs::remove_file(e.path())?;
            }
        }
        Ok(())
    }

    fn write(&self, name: &str, body: &[u8]) -> io::Result<()> {
        // 每次都看:运行途中也可能有人往里放东西
        check(&self.dir, euid())?;
        let tmp = self.dir.join(format!(".{name}.new"));
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        // 上次写到一半留下的临时文件,权限可能不同
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
        f.write_all(body)?;
        f.sync_all()?;
        fs::rename(&tmp, self.dir.join(name))?;
        File::open(&self.dir)?.sync_all()
    }

    pub fn ids(&self) -> io::Result<Vec<u64>> {
        let mut v = Vec::new();
        for e in fs::read_dir(&self.dir)? {
            v.extend(e?.file_name().to_str().and_then(|n| n.parse::<u64>().ok()));
        }
        v.sort_unstable();
        Ok(v)
    }

    /// 从旧到新。读不懂的版本跳过。
    pub fn list(&self) -> io::Result<Vec<Meta>> {
        let v = self.ids()?;
        Ok(v.into_iter()
            .filter_map(|id| Some(self.load(id).ok()?.0))
            .collect())
    }

    /// 存一个新版本,还没有改变哪个算确认过。
    pub fn add(&self, s: &Sources, time: u64, origin: &str) -> io::Result<u64> {
        let last = self.ids()?.last().copied().unwrap_or(0);
        let id = last
            .checked_add(1)
            .ok_or_else(|| bad("too many versions"))?;
        let body = encode(s, time, origin);
        self.write(&id.to_string(), &body)?;
        Ok(id)
    }

    pub fn load(&self, id: u64) -> io::Result<(Meta, Sources)> {
        let mut f = File::open(self.dir.join(id.to_string()))?;
        if f.metadata()?.len() > MAX {
            return Err(bad("version file too large"));
        }
        let mut b = Vec::new();
        f.read_to_end(&mut b)?;
        decode(id, &b).ok_or_else(|| bad("version file is damaged"))
    }

    /// 没有记录是正常的(第一次运行);读不懂要报错,不能当成"都确认过"。
    pub fn state(&self) -> io::Result<State> {
        let t = match fs::read_to_string(self.dir.join("state")) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(State::default()),
            Err(e) => return Err(e),
        };
        let mut s = State::default();
        for l in t.lines() {
            let (k, v) = l.split_once(' ').ok_or_else(|| bad("bad state file"))?;
            let v = v.parse().map_err(|_| bad("bad state file"))?;
            match k {
                "confirmed" => s.confirmed = Some(v),
                "pending" => s.pending = Some(v),
                "rejected" => s.rejected = Some(v),
                "unconfirmed" => s.unconfirmed.push(v),
                _ => return Err(bad("bad state file")),
            }
        }
        Ok(s)
    }

    pub fn set_state(&self, s: &State) -> io::Result<()> {
        let mut t = String::new();
        let one = [
            ("confirmed", s.confirmed),
            ("pending", s.pending),
            ("rejected", s.rejected),
        ];
        let one = one.iter().filter_map(|(k, v)| Some((*k, (*v)?)));
        let many = s.unconfirmed.iter().map(|v| ("unconfirmed", *v));
        for (k, v) in one.chain(many) {
            t += &format!("{k} {v}\n");
        }
        self.write("state", t.as_bytes())?;
        // 清旧的不影响结果,失败了下次再清
        let _ = self.prune(s);
        Ok(())
    }

    fn prune(&self, s: &State) -> io::Result<()> {
        let v = self.ids()?;
        let old = v.len().saturating_sub(self.keep);
        for id in v.into_iter().take(old) {
            if ![s.confirmed, s.pending, s.rejected].contains(&Some(id)) {
                fs::remove_file(self.dir.join(id.to_string()))?;
            }
        }
        Ok(())
    }
}

/// FNV-1a。只用来发现写坏的文件和给人看的摘要,不防故意伪造(目录只有自己能写)。
fn fnv(b: &[u8]) -> u64 {
    b.iter().fold(0xcbf2_9ce4_8422_2325, |h, c| {
        (h ^ u64::from(*c)).wrapping_mul(0x100_0000_01b3)
    })
}

fn put(o: &mut Vec<u8>, b: &[u8]) {
    o.extend((b.len() as u64).to_be_bytes());
    o.extend(b);
}

/// 只含内容的部分,摘要按它算:同样的内容,时间来源不同摘要也相同。
fn content(s: &Sources) -> Vec<u8> {
    let mut o = Vec::new();
    put(&mut o, s.main.as_os_str().as_bytes());
    o.extend((s.files.len() as u64).to_be_bytes());
    for (p, b) in &s.files {
        put(&mut o, p.as_os_str().as_bytes());
        put(&mut o, b);
    }
    o.extend((s.globs.len() as u64).to_be_bytes());
    for (p, v) in &s.globs {
        put(&mut o, p.as_os_str().as_bytes());
        o.extend((v.len() as u64).to_be_bytes());
        for f in v {
            put(&mut o, f.as_os_str().as_bytes());
        }
    }
    o
}

fn encode(s: &Sources, time: u64, origin: &str) -> Vec<u8> {
    let c = content(s);
    let mut o = MAGIC.to_vec();
    o.extend(time.to_be_bytes());
    put(&mut o, origin.as_bytes());
    o.extend(fnv(&c).to_be_bytes());
    o.extend(c);
    let sum = fnv(&o);
    o.extend(sum.to_be_bytes());
    o
}

struct Rd<'a>(&'a [u8]);
impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.u64()?;
        self.take(usize::try_from(n).ok()?)
    }
    fn path(&mut self) -> Option<PathBuf> {
        Some(std::ffi::OsString::from_vec(self.bytes()?.to_vec()).into())
    }
}

fn decode(id: u64, b: &[u8]) -> Option<(Meta, Sources)> {
    let (body, sum) = b.split_at_checked(b.len().checked_sub(8)?)?;
    if fnv(body).to_be_bytes() != sum {
        return None;
    }
    let mut r = Rd(body.strip_prefix(MAGIC)?);
    let time = r.u64()?;
    let origin = String::from_utf8(r.bytes()?.to_vec()).ok()?;
    let digest = r.u64()?;
    let mut s = Sources {
        main: r.path()?,
        ..Default::default()
    };
    // 个数来自文件:不拿它预留内存,读不满就失败
    for _ in 0..r.u64()? {
        s.files.push((r.path()?, r.bytes()?.into()));
    }
    for _ in 0..r.u64()? {
        let p = r.path()?;
        let mut v = Vec::new();
        for _ in 0..r.u64()? {
            v.push(r.path()?);
        }
        s.globs.push((p, v));
    }
    let m = Meta {
        id,
        time,
        origin,
        digest,
    };
    r.0.is_empty().then_some((m, s))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rbird-ver-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }
    fn src(t: &str) -> Sources {
        Sources {
            main: "/etc/x.conf".into(),
            files: vec![
                ("/etc/x.conf".into(), t.as_bytes().into()),
                ("/etc/y.conf".into(), b"\0\xff".as_slice().into()),
            ],
            globs: vec![("/etc/*.conf".into(), vec!["/etc/y.conf".into()])],
        }
    }

    #[test]
    fn round_trip_and_permissions() {
        let d = dir("rt");
        let s = Store::open(&d, 5).unwrap();
        let id = s.add(&src("a"), 7, "configure").unwrap();
        let (m, back) = s.load(id).unwrap();
        assert_eq!((back, m.time, &*m.origin), (src("a"), 7, "configure"));
        s.set_state(&State {
            confirmed: Some(id),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(fs::metadata(&d).unwrap().mode() & 0o777, 0o700);
        for f in [id.to_string(), "state".into()] {
            let m = fs::metadata(d.join(f)).unwrap();
            assert_eq!(m.mode() & 0o777, 0o600);
        }
        let _ = fs::remove_dir_all(&d);
    }

    /// 属主不对、是符号链接的都拒绝,而且原样留着。
    #[test]
    fn what_is_not_ours_is_refused_and_left_alone() {
        let d = dir("owner");
        let s = Store::open(&d, 5).unwrap();
        s.add(&src("a"), 7, "configure").unwrap();
        assert!(check(&d, euid()).is_ok());
        let e = check(&d, euid() + 1).unwrap_err().to_string();
        assert!(e.contains("belongs to user"), "{e}");

        // 里面有符号链接:不写,也不动它指向的文件
        let out = dir("owner-out");
        fs::write(&out, "keep").unwrap();
        std::os::unix::fs::symlink(&out, d.join(".2.new")).unwrap();
        assert!(s.add(&src("b"), 8, "configure").is_err());
        assert!(Store::open(&d, 5).is_err());
        assert_eq!(fs::read_to_string(&out).unwrap(), "keep");
        assert!(d.join(".2.new").is_symlink());
        assert_eq!(s.ids().unwrap(), [1]);

        // 目录本身是符号链接,指向的目录权限也不许改
        let (real, link) = (dir("owner-real"), dir("owner-link"));
        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(Store::open(&link, 5).is_err());
        assert_eq!(fs::metadata(&real).unwrap().mode() & 0o777, 0o755);
        for x in [&d, &real] {
            let _ = fs::remove_dir_all(x);
        }
        for x in [&out, &link] {
            let _ = fs::remove_file(x);
        }
    }

    #[test]
    fn half_written_files_are_swept_at_start() {
        let d = dir("sweep");
        let s = Store::open(&d, 5).unwrap();
        s.add(&src("a"), 7, "configure").unwrap();
        for f in [".3.new", ".state.new", ".other.new", "3.new"] {
            fs::write(d.join(f), "secret").unwrap();
        }
        Store::open(&d, 5).unwrap();
        for (f, there) in [
            (".3.new", false),
            (".state.new", false),
            (".other.new", true),
            ("3.new", true),
            ("1", true),
        ] {
            assert_eq!(d.join(f).exists(), there, "{f}");
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn keeps_the_confirmed_version_when_pruning() {
        let d = dir("prune");
        let s = Store::open(&d, 3).unwrap();
        let first = s.add(&src("a"), 0, "configure").unwrap();
        let mut last = first;
        for i in 0..10 {
            last = s.add(&src(&i.to_string()), i, "configure").unwrap();
            let st = State {
                confirmed: Some(first),
                pending: Some(last),
                rejected: Some(last - 1),
                unconfirmed: vec![last - 1, last],
            };
            s.set_state(&st).unwrap();
            assert_eq!(s.state().unwrap(), st);
        }
        let ids: Vec<_> = s.list().unwrap().iter().map(|m| m.id).collect();
        assert_eq!(ids, [first, last - 2, last - 1, last]);
        let _ = fs::remove_dir_all(&d);
    }

    /// 任何一处写坏、截断都要认出来,而且不 panic。
    #[test]
    fn damage_is_detected() {
        let b = encode(&src("hello"), 1, "x");
        assert!(decode(1, &b).is_some());
        for i in 0..b.len() {
            assert!(decode(1, &b[..i]).is_none());
            let mut c = b.clone();
            c[i] ^= 0x41;
            assert!(decode(1, &c).is_none(), "第 {i} 字节");
        }
        // 校验和对得上、长度却离谱
        let mut c = MAGIC.to_vec();
        c.extend([0xff; 64]);
        let sum = fnv(&c);
        c.extend(sum.to_be_bytes());
        assert!(decode(1, &c).is_none());
    }

    #[test]
    fn a_broken_state_file_is_an_error() {
        let d = dir("state");
        let s = Store::open(&d, 3).unwrap();
        assert_eq!(s.state().unwrap(), State::default());
        fs::write(d.join("state"), "pending x\n").unwrap();
        assert!(s.state().is_err());
        let _ = fs::remove_dir_all(&d);
    }
}
