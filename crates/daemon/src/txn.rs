//! 配置提交与回退(设计文档第 6 节):计划、版本记录、谁确认过、启动时用哪一份。
//! 应用配置和倒计时在 `core`,命令在 `commands`。

use crate::limits::Limits;
use crate::versions::{Meta, State, Store};
use rbird_conf::{Config, Sources};
use rbird_sys::{log, process};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// 最多留几份没提交的计划:每份都拿着整份配置。
const MAX_PLANS: usize = 3;
/// 两段式提交不写时限时的默认值,秒。
pub const DEFAULT_CONFIRM: u32 = 300;

pub struct Plan {
    pub id: u64,
    pub cfg: Arc<Config>,
    pub soft: bool,
    /// 计划时运行的是第几次应用的配置。
    base: u64,
}

pub struct Txn {
    store: Result<Store, String>,
    state: State,
    /// 正在运行的版本;存档写不进时没有。
    current: Option<u64>,
    /// 存成 `current` 的内容;这次运行里没存过就没有。和 `current` 一起换。
    stored: Option<Sources>,
    /// 每应用一次加一。
    applied: u64,
    plans: Vec<Plan>,
    next_plan: u64,
    /// 正在倒计时的两段式提交。
    waiting: Option<u64>,
    pub strict: bool,
    pub plan_time: i64,
    /// 应答里要不要说明与磁盘不一致:用过新命令,或者启动时用的是存档。
    explain: bool,
}

/// 存档里的版本,从旧到新。
#[derive(Default)]
pub struct History {
    pub good: Vec<(Meta, bool, bool)>,
    pub bad: Vec<(u64, String)>,
}

/// 启动时用哪一份配置。
pub struct Boot {
    pub cfg: Config,
    /// 用的是存档的原因,或者该用却用不了;平常读磁盘时没有。
    pub why: Option<String>,
}

fn now() -> u64 {
    let d = SystemTime::now().duration_since(UNIX_EPOCH);
    d.unwrap_or_default().as_secs()
}

impl Txn {
    pub fn new(l: &Limits, socket: &str) -> Self {
        // 同一台机器上可以跑几个实例,各用各的
        let dir = l.state_dir.clone().unwrap_or_else(|| {
            let name = socket.trim_start_matches('/').replace('/', "_");
            format!("/var/lib/rbird/{name}")
        });
        let store = Store::open(&dir, l.history)
            .and_then(|s| Ok((s.state()?, s)))
            .map_err(|e| format!("{dir}: {}", process::strerror(&e)));
        let (state, store) = match store {
            Ok((st, s)) => (st, Ok(s)),
            Err(e) => (State::default(), Err(e)),
        };
        Self {
            store,
            state,
            current: None,
            stored: None,
            applied: 0,
            plans: Vec::new(),
            next_plan: 1,
            waiting: None,
            strict: l.strict,
            plan_time: l.plan_time,
            explain: false,
        }
    }

    /// 选启动用的配置。只有两种情况不读磁盘:上次有没确认的提交;当前版本是退回来的,
    /// 而磁盘上仍是被退掉的那份。
    pub fn boot(&mut self, path: &str) -> Result<Boot, String> {
        let disk = || {
            let cfg = rbird_conf::parse(path).map_err(|e| e.to_string())?;
            Ok(Boot { cfg, why: None })
        };
        let Ok(store) = &self.store else {
            return disk();
        };
        let (drop, why) = match (self.state.pending, self.state.rejected) {
            (Some(p), _) => (
                p,
                format!(
                    "Configuration version {p} was unconfirmed when the previous process ended"
                ),
            ),
            (None, Some(r)) => {
                // 被退掉的可能是 `configure "别的文件"`,那与启动要读的文件无关
                let same = store.load(r).is_ok_and(|v| {
                    v.1.main.as_os_str() == path && v.1.changed_on_disk().is_empty()
                });
                if !same {
                    return disk();
                }
                (
                    r,
                    format!("{path} still holds version {r}, which was rolled back"),
                )
            }
            _ => return disk(),
        };
        let load = |id: u64| {
            let (_, s) = store.load(id).map_err(|e| process::strerror(&e))?;
            rbird_conf::parse_sources(&s, None).map_err(|e| e.to_string())
        };
        let r = match self.state.confirmed {
            Some(c) => load(c).map(|cfg| (c, cfg)),
            None => Err("no confirmed version".into()),
        };
        match r {
            Ok((c, cfg)) => {
                self.current = Some(c);
                self.explain = true;
                self.state.pending = None;
                self.state.rejected = Some(drop);
                self.save();
                Ok(Boot {
                    cfg,
                    why: Some(format!(
                        "{why}, starting with confirmed version {c}. Running configuration differs from {path}, use `configure` to load the file"
                    )),
                })
            }
            // 这时日志还没按配置打开,交给调用的人等打开后再写,不然只进标准错误
            Err(e) => Ok(Boot {
                why: Some(format!(
                    "{why}, but the confirmed version cannot be used: {e}. Reading {path}"
                )),
                ..disk()?
            }),
        }
    }

    /// 启动后登记读自磁盘的那份。
    pub fn started(&mut self, cfg: &Config) {
        if self.current.is_none() {
            self.state.pending = None;
            self.state.rejected = None;
            // 启动时不为存不进去报错:只用原有命令的人可能根本没给这个目录
            let _ = self.record(&cfg.sources, "startup", true);
        }
    }

    fn save(&mut self) {
        if let Ok(s) = &self.store {
            if let Err(e) = s.set_state(&self.state) {
                log!(
                    Err,
                    "Cannot store configuration state: {}",
                    process::strerror(&e)
                );
            }
        }
    }

    /// 应用之前登记一个版本。
    pub fn record(&mut self, s: &Sources, origin: &str, confirmed: bool) -> Result<(), String> {
        self.store_version(s, origin, confirmed, None)
    }

    /// `rejected`:这是退回,被退掉的是它。状态一次写完:分两次写,夹在中间崩溃就会忘掉
    /// 磁盘上那份是坏的。
    fn store_version(
        &mut self,
        s: &Sources,
        origin: &str,
        confirmed: bool,
        rejected: Option<u64>,
    ) -> Result<(), String> {
        let store = self.store.as_ref().map_err(|e| e.clone())?;
        let text = |e: std::io::Error| process::strerror(&e);
        // 内容和当前确认过的一样,就不再占一份:上层可能定时重新 `configure`
        let same = self
            .current
            .filter(|c| confirmed && self.state.confirmed == Some(*c));
        // 明知不同就不必读旧的;看着相同仍要从盘上读回来核对,确认那一份真的在
        let same = same
            .filter(|_| self.stored.as_ref().is_none_or(|v| v == s))
            .filter(|c| store.load(*c).is_ok_and(|v| v.1 == *s));
        let mut st = self.state.clone();
        let id = match same {
            Some(c) => c,
            None => store.add(s, now(), origin).map_err(text)?,
        };
        st.rejected = rejected.filter(|r| *r != id);
        // 上一个没等到确认就被换掉了
        st.pending = None;
        if confirmed {
            st.confirmed = Some(id);
        } else {
            st.pending = Some(id);
            st.unconfirmed.push(id);
        }
        store.set_state(&st).map_err(text)?;
        let have = store.ids().map_err(text)?;
        st.unconfirmed.retain(|u| have.contains(u));
        self.state = st;
        self.current = Some(id);
        self.stored = Some(s.clone());
        Ok(())
    }

    /// 两段式提交之前:正在运行的那份若没存进去过(存档曾经写不了),先补上。
    pub fn ensure_base(&mut self, running: &Sources) -> Result<(), String> {
        match self.current {
            Some(_) => Ok(()),
            None => self.record(running, "running", true),
        }
    }

    /// 应用了一份配置(不管存没存进去)。
    pub fn applied(&mut self, waiting: Option<u64>) {
        self.applied += 1;
        self.waiting = waiting;
    }

    /// 存不进去却照样应用了:旧的记录不再说明现在跑的是什么。
    pub fn lost_track(&mut self) {
        self.current = None;
        self.stored = None;
    }

    /// 倒计时中的提交确认了。
    pub fn confirmed(&mut self) {
        self.waiting = None;
        if let Some(p) = self.state.pending.take() {
            self.state.confirmed = Some(p);
            self.state.unconfirmed.retain(|u| *u != p);
            self.save();
        }
    }

    /// 退回到了 `s`(自动或手工)。
    pub fn rolled_back(&mut self, s: &Sources, origin: &str) {
        if let Err(e) = self.store_version(s, origin, true, self.current) {
            log!(Err, "Cannot store configuration version: {e}");
            self.lost_track();
        }
        self.applied(None);
    }

    pub fn waiting(&self) -> Option<u64> {
        self.waiting
    }

    pub fn use_new_commands(&mut self) {
        self.explain = true;
    }

    /// 应答里要加的那一行。
    pub fn note(&self, cfg: &Config) -> Option<String> {
        self.explain.then(|| differs(cfg)).flatten()
    }

    pub fn add_plan(&mut self, cfg: Arc<Config>, soft: bool) -> u64 {
        let id = self.next_plan;
        self.next_plan += 1;
        if self.plans.len() >= MAX_PLANS {
            self.plans.remove(0);
        }
        self.plans.push(Plan {
            id,
            cfg,
            soft,
            base: self.applied,
        });
        id
    }

    /// 取出计划准备应用。内容变过、别人先提交过都不行:应用的一定是看过的那一份。
    pub fn take_plan(&mut self, id: &str) -> Result<Plan, String> {
        let at = self.plans.iter().position(|p| p.id.to_string() == id);
        let Some(at) = at else {
            return Err(format!("No such plan: {id}"));
        };
        if self.plans[at].base != self.applied {
            self.plans.remove(at);
            return Err(format!(
                "Running configuration has changed since plan {id}, plan again"
            ));
        }
        let changed = self.plans[at].cfg.sources.changed_on_disk();
        if let Some(f) = changed.first() {
            self.plans.remove(at);
            return Err(format!(
                "{} has changed since plan {id}, plan again",
                f.display()
            ));
        }
        self.store
            .as_ref()
            .map_err(|e| format!("Configuration versions cannot be stored, not applying: {e}"))?;
        Ok(self.plans.remove(at))
    }

    /// 能用的版本,连同确认过没有、是不是当前的;和不能用的版本连同原因。
    pub fn history(&self) -> Result<History, String> {
        let s = self.store.as_ref().map_err(|e| e.clone())?;
        let mut h = History::default();
        for (id, m) in s.list().map_err(|e| process::strerror(&e))? {
            match m {
                Ok(m) => {
                    let ok = !self.state.unconfirmed.contains(&id);
                    h.good.push((m, ok, self.current == Some(id)));
                }
                Err(e) => h.bad.push((id, process::strerror(&e))),
            }
        }
        Ok(h)
    }

    /// 找要退回的版本。不指定时是内容与现在不同的、最近一个确认过的。
    pub fn target(&self, want: Option<&str>, cfg: &Config) -> Result<(u64, Sources), String> {
        let s = self.store.as_ref().map_err(|e| e.clone())?;
        let load = |id| s.load(id).map(|v| v.1).map_err(|e| process::strerror(&e));
        let all = self.history()?;
        if let Some(w) = want {
            if let Some((_, e)) = all.bad.iter().find(|b| b.0.to_string() == w) {
                return Err(format!("Version {w} cannot be used: {e}"));
            }
            let Some((m, ok, _)) = all.good.iter().find(|h| h.0.id.to_string() == w) else {
                return Err(format!("No such version: {w}"));
            };
            if !ok {
                return Err(format!("Version {w} was never confirmed"));
            }
            return Ok((m.id, load(m.id)?));
        }
        for (id, e) in &all.bad {
            log!(Err, "Configuration version {id} cannot be used: {e}");
        }
        for (m, ok, _) in all.good.iter().rev() {
            if !ok {
                continue;
            }
            // 坏掉的跳过,再往前找
            match load(m.id) {
                Ok(v) if v != cfg.sources => return Ok((m.id, v)),
                Ok(_) => {}
                Err(e) => log!(Err, "Configuration version {}: {e}", m.id),
            }
        }
        Err("No earlier confirmed version".into())
    }
}

/// 运行的配置和磁盘上的文件不一样时的说明。
pub fn differs(cfg: &Config) -> Option<String> {
    let v = cfg.sources.changed_on_disk();
    let main = cfg.sources.main.display();
    v.first().map(|f| {
        if *f == cfg.sources.main {
            format!("Running configuration differs from {main}")
        } else {
            format!(
                "Running configuration differs from {main} ({})",
                f.display()
            )
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    struct Env {
        dir: PathBuf,
        l: Limits,
    }
    impl Env {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("rbird-txn-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let l = Limits {
                state_dir: Some(dir.join("state").display().to_string()),
                history: 4,
                ..Limits::default()
            };
            Self { dir, l }
        }
        fn path(&self) -> String {
            self.dir.join("b.conf").display().to_string()
        }
        fn write(&self, n: u32) {
            let t = format!("router id 192.0.2.{n};\nprotocol device {{}}\n");
            fs::write(self.path(), t).unwrap();
        }
        fn txn(&self) -> Txn {
            Txn::new(&self.l, "/x")
        }
        /// 起一次进程,返回路由器号最后一段和是不是用了存档。
        fn boot(&self) -> (Txn, u32, bool) {
            let mut t = self.txn();
            let b = t.boot(&self.path()).unwrap();
            t.started(&b.cfg);
            let archive = b.why.is_some_and(|w| w.contains("starting with"));
            (t, b.cfg.router_id.unwrap().0 & 255, archive)
        }
        fn cfg(&self, n: u32) -> Arc<Config> {
            self.write(n);
            Arc::new(rbird_conf::parse(self.path()).unwrap())
        }
    }
    impl Drop for Env {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn an_unconfirmed_commit_is_dropped_on_restart() {
        let e = Env::new("pending");
        e.write(1);
        let (mut t, ..) = e.boot();
        let c = e.cfg(2);
        t.record(&c.sources, "commit", false).unwrap();
        // 磁盘上是没确认的那份、又被改成第三份、文件没了,都用确认过的
        assert_eq!((e.boot().1, e.boot().2), (1, true));
        let (mut t, ..) = e.boot();
        t.record(&e.cfg(2).sources, "commit", false).unwrap();
        e.write(3);
        assert_eq!(e.boot().1, 1);
        // 没有未确认的提交了,磁盘又不是被退掉的那份:读磁盘
        let (_, n, archive) = e.boot();
        assert_eq!((n, archive), (3, false));
    }

    #[test]
    fn a_confirmed_or_direct_configure_survives_restarts() {
        let e = Env::new("confirmed");
        e.write(1);
        let (mut t, ..) = e.boot();
        t.record(&e.cfg(2).sources, "commit", false).unwrap();
        t.confirmed();
        for _ in 0..3 {
            let (_, n, archive) = e.boot();
            assert_eq!((n, archive), (2, false));
        }
    }

    #[test]
    fn after_a_rollback_the_rejected_file_is_not_loaded() {
        let e = Env::new("rejected");
        let c1 = e.cfg(1);
        let (mut t, ..) = e.boot();
        t.record(&e.cfg(2).sources, "commit", false).unwrap();
        t.rolled_back(&c1.sources, "timeout");
        for _ in 0..2 {
            let (_, n, archive) = e.boot();
            assert_eq!((n, archive), (1, true));
        }
        e.write(3);
        let (_, n, archive) = e.boot();
        assert_eq!((n, archive), (3, false));
    }

    #[test]
    fn rollback_walks_to_the_last_different_confirmed_version() {
        let e = Env::new("target");
        e.write(1);
        let (mut t, ..) = e.boot();
        let (c2, c3) = (e.cfg(2), e.cfg(3));
        for c in [&c2, &c3] {
            t.record(&c.sources, "commit", false).unwrap();
            t.confirmed();
        }
        let c4 = e.cfg(4);
        t.record(&c4.sources, "commit", false).unwrap();
        let (_, s) = t.target(None, &c4).unwrap();
        assert!(s == c3.sources, "没确认的不算,退到上一个确认过的");
        t.rolled_back(&s, "rollback");
        let (_, s) = t.target(None, &c3).unwrap();
        assert!(s == c2.sources);
        t.rolled_back(&s, "rollback");
        assert!(t.target(None, &c2).unwrap().1 == c3.sources, "可以再退回来");
        assert!(t.target(Some("999"), &c2).is_err());
        let h = t.history().unwrap().good;
        assert!(h.len() <= 4 && h.last().unwrap().2);
    }

    /// 升级前存下的版本:启动认得,一字不改的 `configure` 不重复存,换了新配置以后还能退回去。
    #[test]
    fn rolls_back_to_a_version_stored_before_the_upgrade() {
        let e = Env::new("old");
        let c1 = e.cfg(1);
        let (mut t, ..) = e.boot();
        assert_eq!(t.current, Some(1));
        let f = e.dir.join("state/1");
        let old = crate::versions::encode_old(&c1.sources, 5, "startup");
        assert_ne!(fs::read(&f).unwrap(), old);
        fs::write(&f, &old).unwrap();
        t.record(&c1.sources, "configure", true).unwrap();
        assert_eq!(t.current, Some(1));
        assert_eq!(fs::read(&f).unwrap(), old, "旧文件原样留着");
        let c2 = e.cfg(2);
        t.record(&c2.sources, "commit", false).unwrap();
        t.confirmed();
        let (id, s) = t.target(None, &c2).unwrap();
        assert!(id == 1 && s == c1.sources);
        t.rolled_back(&s, "rollback");
        // 磁盘上还是被退掉的那份,重启用存档
        assert_eq!((e.boot().1, e.boot().2), (1, true));
    }

    /// 换回较早的程序:不认识的格式不碰、照常启动,列得出来也说得清为什么退不回去。
    #[test]
    fn versions_from_a_newer_program_are_kept_and_reported() {
        let e = Env::new("newer");
        let c1 = e.cfg(1);
        let (mut t, ..) = e.boot();
        t.record(&e.cfg(2).sources, "commit", true).unwrap();
        let f = e.dir.join("state/2");
        let newer = b"rbird-config 9\nwhatever".to_vec();
        fs::write(&f, &newer).unwrap();
        let (t, n, archive) = e.boot();
        assert_eq!((n, archive), (2, false), "按磁盘上的跑");
        assert_eq!(fs::read(&f).unwrap(), newer);
        let h = t.history().unwrap();
        assert_eq!(h.bad.len(), 1);
        assert!(h.bad[0].0 == 2 && h.bad[0].1.contains("another version"));
        let why = t.target(Some("2"), &c1).err().unwrap();
        assert!(why.contains("another version"), "{why}");
        let (id, s) = t.target(None, &e.cfg(2)).unwrap();
        assert!(id == 1 && s == c1.sources, "跳过它,退到更早的");
    }

    /// 盘上那份没了或坏了,再来一份相同的配置要重新存,不能只凭内存里记得。
    #[test]
    fn stores_again_when_the_file_is_gone_or_damaged() {
        let e = Env::new("gone");
        let c1 = e.cfg(1);
        let (mut t, ..) = e.boot();
        t.record(&c1.sources, "configure", true).unwrap();
        for bad in [None, Some("x")] {
            let was = t.current.unwrap();
            let f = e.dir.join(format!("state/{was}"));
            match bad {
                None => fs::remove_file(&f).unwrap(),
                Some(b) => fs::write(&f, b).unwrap(),
            }
            t.record(&c1.sources, "configure", true).unwrap();
            let (_, s) = t.store.as_ref().unwrap().load(t.current.unwrap()).unwrap();
            assert!(s == c1.sources);
        }
    }

    #[test]
    fn a_plan_is_bound_to_what_was_seen() {
        let e = Env::new("plan");
        e.write(1);
        let (mut t, ..) = e.boot();
        let p = t.add_plan(e.cfg(2), false).to_string();
        e.write(3);
        assert!(t.take_plan(&p).is_err(), "文件变了");
        let p = t.add_plan(e.cfg(2), false).to_string();
        t.applied(None);
        assert!(t.take_plan(&p).is_err(), "别人先提交了");
        let p = t.add_plan(e.cfg(2), false).to_string();
        // 改过又改回来:内容没变
        e.write(3);
        e.write(2);
        assert!(t.take_plan(&p).is_ok());
        assert!(t.take_plan(&p).is_err(), "只能用一次");
    }

    #[test]
    fn repeating_the_same_configuration_does_not_fill_the_history() {
        let e = Env::new("same");
        e.write(1);
        let (mut t, ..) = e.boot();
        let c = e.cfg(2);
        for _ in 0..5 {
            t.record(&c.sources, "configure", true).unwrap();
        }
        assert_eq!(t.history().unwrap().good.len(), 2);
    }

    /// 存档一度写不了:恢复后提交新的,退路要是当时真正在跑的那份。
    #[test]
    fn the_way_back_is_what_was_really_running() {
        let e = Env::new("base");
        e.write(1);
        let (mut t, ..) = e.boot();
        let c2 = e.cfg(2);
        // 2 应用了却没存进去
        t.lost_track();
        t.ensure_base(&c2.sources).unwrap();
        t.record(&e.cfg(3).sources, "commit", false).unwrap();
        let (_, n, archive) = e.boot();
        assert_eq!((n, archive), (2, true));
    }

    #[test]
    fn a_rejected_other_file_does_not_hide_the_main_one() {
        let e = Env::new("other");
        let c1 = e.cfg(1);
        let (mut t, ..) = e.boot();
        let other = e.dir.join("o.conf");
        fs::write(&other, "router id 192.0.2.9;\nprotocol device {}\n").unwrap();
        let o = rbird_conf::parse(&other).unwrap();
        t.record(&o.sources, "configure", false).unwrap();
        t.rolled_back(&c1.sources, "timeout");
        e.write(4);
        let (_, n, archive) = e.boot();
        assert_eq!((n, archive), (4, false));
    }

    #[test]
    fn without_a_store_commits_are_refused() {
        let mut e = Env::new("nostore");
        fs::write(e.dir.join("file"), "").unwrap();
        e.l.state_dir = Some(e.dir.join("file/sub").display().to_string());
        e.write(1);
        let (mut t, n, _) = e.boot();
        assert_eq!(n, 1);
        let p = t.add_plan(e.cfg(2), false).to_string();
        assert!(t.take_plan(&p).is_err());
        assert!(t.record(&e.cfg(2).sources, "configure", true).is_err());
    }
}
