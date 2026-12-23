//! 控制口命令的执行,字样对照 `nest/cmds.c`、`nest/proto.c`、`nest/iface.c`、`sysdep/unix/main.c`。

use crate::bgp::BgpMsg;
use crate::clients::CLIENT_BASE;
use crate::core::{filter, Daemon, Outcome, Reconf, T_CLI, T_PLAN, T_SETTLE, T_UNDO, T_WAIT};
use crate::listen::TOKEN_BASE;
use crate::ospfd::OspfShow;
use crate::proto::*;
use crate::route::{pick, view, Line, RouteShow, Step, TableJob};
use crate::settled::{self, Progress};
use rbird_cli::command::{
    Command, ExportMode as Ex, Reload, ShowRoute, SymClass, SymTab, TableArg, Which,
};
use rbird_cli::fmt::{pattern_match, secs, size};
use rbird_cli::session::Input;
use rbird_cli::VERSION;
use rbird_conf::{Config, Symbol, TimeFormat};
use rbird_core::*;
use rbird_rib::{ChannelStats, Query, Store, Totals};
use rbird_sys::{log, Token};
use std::collections::{HashSet, VecDeque};
use std::sync::mpsc::channel;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// 一轮里给一个连接输出多少个前缀。
const NETS_PER_TURN: usize = 128;

/// `tm_format_time`:以前的时刻按墙上时间显示;太久以前的换第二种格式。
pub fn show_time(f: &TimeFormat, t: BTime) -> String {
    let ago = BTime::now().0 - t.0;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as i64;
    let old = !f.limit.is_zero() && ago as i128 >= f.limit.as_micros() as i128;
    let fmt = match &f.fmt2 {
        Some(b) if old => b,
        _ => &f.fmt1,
    };
    rbird_sys::log::format_time(fmt, now - ago)
}

fn class(s: &Symbol) -> SymClass {
    match s {
        Symbol::Proto(_) => SymClass::Proto,
        Symbol::Template(_) => SymClass::Template,
        Symbol::Table(_) => SymClass::Table,
        Symbol::Filter(_) => SymClass::Filter,
        Symbol::Function(_) => SymClass::Function,
        Symbol::Const(_) => SymClass::Constant,
        _ => SymClass::Other,
    }
}

struct Syms<'a>(&'a Config);
impl SymTab for Syms<'_> {
    fn class(&self, name: &str) -> Option<SymClass> {
        self.0.symbols.get(name).map(class)
    }
    fn net_const(&self, name: &str) -> Option<(Net, bool)> {
        use rbird_conf::lang::net::FNet;
        use rbird_conf::lang::value::Value;
        match self.0.constant(name)? {
            Value::Ip(ip) => Some((Net::host(rbird_conf::lang::net::from_v6(*ip)), true)),
            Value::Net(n) => match &**n {
                FNet::Core(n) => Some((*n, false)),
                _ => None,
            },
            _ => None,
        }
    }
    fn is_keyword(&self, w: &str) -> bool {
        rbird_conf::is_keyword(w)
    }
    fn filter_len(&self, text: &str) -> Result<usize, String> {
        rbird_conf::cli::parse_filter(self.0, text)
            .map(|f| f.used)
            .map_err(|e| e.msg)
    }
}

/// 命令的应答:中间行和最后一行。没有最后一行表示还没完(分批输出)。
#[derive(Default)]
struct Out {
    lines: Vec<Line>,
    last: Option<Line>,
}
impl Out {
    fn more(&mut self, c: u16, s: impl Into<String>) {
        self.lines.push(Line(c, s.into()));
    }
    fn end(&mut self, c: u16, s: impl Into<String>) {
        self.last = Some(Line(c, s.into()));
    }
}

impl Daemon {
    pub fn client_io(&mut self, t: Token, readable: bool, _writable: bool) {
        if t.0 >= CLIENT_BASE {
            if readable {
                self.clients.read(t.0);
            }
        } else if t.0 >= crate::clients::LISTEN_BASE {
            self.clients.accept(&self.r, t);
        } else if t.0 >= TOKEN_BASE {
            let v = self.listeners.accept(t);
            self.offer(v);
        }
    }

    /// 进来的连接交给会话线程认领。
    pub fn offer(&self, v: Vec<crate::listen::Arrival>) {
        for a in v {
            let m = BgpMsg::Offer { a, asked: 0 };
            // 队满就丢掉,对端会重连
            let _ = self.bgp.workers[0].try_send(rbird_sys::Lane::Data, m);
        }
    }

    /// 每轮事件之后:执行收到的命令、继续没输出完的、把应答写出去。
    pub fn serve_clients(&mut self) {
        let ids: Vec<u64> = self.clients.list.keys().copied().collect();
        let mut again = false;
        for id in ids {
            if !self.clients.flush(&self.r, id) {
                continue;
            }
            self.continue_route(id);
            while let Some(i) = self
                .clients
                .list
                .get_mut(&id)
                .and_then(|c| c.s.next_command())
            {
                self.execute(id, i);
                self.drain();
                if !self.clients.flush(&self.r, id) {
                    break;
                }
            }
            self.clients.flush(&self.r, id);
            again |= self
                .clients
                .list
                .get(&id)
                .is_some_and(|c| c.cont.is_some() && c.s.has_room());
        }
        if again {
            // 还有要输出的:处理完别的事件马上回来
            self.after(T_CLI, 0);
        }
    }

    fn write(&mut self, id: u64, o: Out) {
        let Some(c) = self.clients.list.get_mut(&id) else {
            return;
        };
        for l in &o.lines {
            c.s.more(l.0, &l.1);
        }
        if let Some(l) = &o.last {
            c.s.reply(l.0, &l.1);
        }
    }

    fn execute(&mut self, id: u64, i: Input) {
        let mut o = Out::default();
        match i {
            Input::TooLong => o.end(9000, "Command too long"),
            Input::Line(l) => {
                if self.cfg.cli_debug > 1 {
                    log!(Trace, "CLI: {l}");
                }
                let cfg = self.cfg.clone();
                match rbird_cli::parse(&l, &Syms(&cfg)) {
                    Err(e) => o.end(9001, e),
                    Ok(c) => {
                        let locked = self.clients.list.get(&id).is_some_and(|c| c.s.restricted);
                        if locked && c.is_restricted() {
                            o.end(8007, "Access denied");
                        } else {
                            self.command(id, c, &mut o);
                        }
                    }
                }
            }
        }
        self.write(id, o);
    }

    /// BIRD 是同步的:`configure`、`disable` 答完,马上 `show route` 看到的就是新结果。
    /// 这里主线程的改动要分片去做,查询又走加急道会越过它们,所以改动之后的第一次查询
    /// 先等一等。等待在别的线程里,主线程照常工作;分片忙不过来时最多等两秒。
    fn hold(&mut self, id: u64, c: Command) {
        self.held.push((id, c));
        if let Some(c) = self.clients.list.get_mut(&id) {
            c.s.busy = true;
        }
        let (rib, n, mb) = (self.rib.clone(), self.changed, self.r.mailbox());
        let r = std::thread::Builder::new()
            .name("settle".into())
            .spawn(move || {
                rib.settle();
                let _ = mb.send_wait(rbird_sys::Lane::Control, crate::msg::Msg::Settled(n));
            });
        self.after(T_SETTLE, if r.is_ok() { 2_000_000 } else { 0 });
    }

    pub fn release_held(&mut self) {
        for (id, c) in std::mem::take(&mut self.held) {
            if let Some(x) = self.clients.list.get_mut(&id) {
                x.s.busy = false;
                let mut o = Out::default();
                self.query(id, c, &mut o);
                self.write(id, o);
            }
        }
    }

    fn command(&mut self, id: u64, c: Command, o: &mut Out) {
        let reads = matches!(
            c,
            Command::ShowRoute(_) | Command::ShowProtocols { all: true, .. }
        );
        if reads && self.settled != self.changed {
            return self.hold(id, c);
        }
        self.query(id, c, o);
    }

    fn query(&mut self, id: u64, c: Command, o: &mut Out) {
        match c {
            Command::ShowStatus => self.show_status(id, o),
            Command::ShowMemory => self.show_memory(o),
            Command::ShowLoad => self.show_load(o),
            Command::ShowKernel { wait: None } => self.show_kernel(o),
            Command::ShowKernel { wait: Some(n) } => self.wait_kernel(id, n, o),
            Command::ShowProtocols { which, all } => self.show_protocols(id, &which, all, o),
            Command::ShowInterfaces { summary } => self.show_interfaces(summary, o),
            Command::ShowRoute(r) => match self.start_route(*r) {
                Ok(s) => {
                    if let Some(c) = self.clients.list.get_mut(&id) {
                        c.cont = Some(Box::new(s));
                        c.s.busy = true;
                    }
                    self.continue_route(id);
                }
                Err(e) => o.end(9001, e),
            },
            Command::ShowSymbols { class: want, name } => {
                if let Some(n) = name {
                    if let Some(s) = self.cfg.symbols.get(n.as_str()) {
                        o.end(1010, format!("{n:<8}\t{}", s.class_name()));
                    }
                    return;
                }
                for (n, s) in rbird_conf::cli::symbols(&self.cfg) {
                    if want.is_none_or(|w| w == class(s)) {
                        o.more(1010, format!("{n:<8}\t{}", s.class_name()));
                    }
                }
                o.end(0, "");
            }
            Command::ShowStatic(p) => self.show_static(p, o),
            Command::ShowOspf(p) => self.show_ospf(p, OspfShow::Summary, o),
            Command::ShowOspfNeighbors(p, i) => self.show_ospf(p, OspfShow::Neighbors(i), o),
            Command::ShowOspfInterface(p, i) => self.show_ospf(p, OspfShow::Interface(i), o),
            Command::ShowOspfState { proto, state, all } => {
                self.show_ospf(proto, OspfShow::State { state, all }, o)
            }
            Command::ShowOspfLsadb(q) => {
                self.show_ospf(q.proto.clone(), OspfShow::Lsadb(q), o);
            }
            Command::ShowBfd(q) => {
                let ids = match self.running(q.proto.as_deref(), "BFD", true) {
                    Ok(v) => v,
                    Err(e) => return o.end(9001, e),
                };
                let cfg = self.cfg.clone();
                let f = self.tf(id, &cfg.timeformat.protocol).clone();
                for (n, p) in ids.into_iter().enumerate() {
                    if n > 0 {
                        o.more(1020, "");
                    }
                    let name = self.protos.iter().find(|x| x.id == p);
                    let name = name.map_or("?".into(), |x| x.name.clone());
                    let v = self
                        .hub
                        .show(p, &name, &q, &self.ifaces, |t| show_time(&f, t));
                    for (c, l) in v {
                        o.more(c, l);
                    }
                }
                o.end(0, "");
            }
            Command::Configure {
                soft,
                file,
                timeout,
            } => {
                if self.txn.strict {
                    return o.end(
                        8011,
                        "Refused in strict mode, use `configure plan` and `configure commit`",
                    );
                }
                self.forget_old();
                let Some(new) = self.load(file.as_deref(), o) else {
                    return;
                };
                let how = if soft { Reconf::Soft } else { Reconf::Hard };
                self.apply_reply(id, new, how, timeout, "configure", None, o);
            }
            Command::ConfigurePlan { soft, file } => {
                self.txn.use_new_commands();
                let Some(new) = self.load(file.as_deref(), o) else {
                    return;
                };
                let plan = self.txn.add_plan(new.clone(), soft);
                o.more(28, format!("Plan {plan}"));
                let w = self.plan_impact(id, plan, &new, soft);
                self.planning.push(w);
                let t = self.txn.plan_time + 2_000_000;
                self.after(T_PLAN, t);
                if let Some(c) = self.clients.list.get_mut(&id) {
                    c.s.busy = true;
                }
            }
            Command::ConfigureCommit { plan, timeout } => {
                self.txn.use_new_commands();
                let t = timeout.unwrap_or(crate::txn::DEFAULT_CONFIRM);
                if t == 0 {
                    return o.end(8011, "Timeout must be at least 1 second");
                }
                if let Some(m) = self.unconfirmed() {
                    return o.end(8011, format!("{m}, confirm it or roll back first"));
                }
                let p = match self.txn.take_plan(&plan) {
                    Ok(p) => p,
                    Err(e) => return o.end(8011, e),
                };
                let how = if p.soft { Reconf::Soft } else { Reconf::Hard };
                let origin = format!("commit of plan {plan}");
                self.apply_reply(id, p.cfg, how, Some(t), &origin, Some(p.id), o);
            }
            Command::ConfigureRollback(want) => {
                self.txn.use_new_commands();
                self.rollback(want.as_deref(), o);
            }
            Command::ConfigureHistory => match self.txn.history() {
                Err(e) => o.end(
                    8011,
                    format!("Configuration versions are not available: {e}"),
                ),
                Ok(v) => {
                    for (m, ok, cur) in v {
                        let t = std::time::Duration::from_secs(m.time).as_micros() as i64;
                        let f = &self.tf(id, &self.cfg.timeformat.base).fmt1;
                        o.more(
                            29,
                            format!(
                                "{:<5} {} {:016x} {:<11}{} {}",
                                m.id,
                                rbird_sys::log::format_time(f, t),
                                m.digest,
                                if ok { "confirmed" } else { "unconfirmed" },
                                if cur { " current" } else { "" },
                                m.origin
                            ),
                        );
                    }
                    o.end(0, "");
                }
            },
            Command::ConfigureCheck(f) => {
                if self.load(f.as_deref(), o).is_some() {
                    o.end(20, "Configuration OK");
                }
            }
            Command::ConfigureConfirm(plan) => {
                if let Some(want) = plan {
                    let now = self.txn.waiting().map(|w| w.to_string());
                    if now.as_ref() != Some(&want) {
                        return o.end(
                            8011,
                            match now {
                                Some(n) => {
                                    format!("Plan {n} is waiting for confirmation, not {want}")
                                }
                                None => format!("Plan {want} is not waiting for confirmation"),
                            },
                        );
                    }
                }
                let (c, m) = self.confirm().message();
                o.end(c, m);
            }
            Command::ConfigureUndo => {
                o.more(21, "Undo requested");
                let (c, m) = self.undo().message();
                o.end(c, m);
            }
            Command::ConfigureStatus => {
                use crate::core::Outcome as O;
                let (c, m) = match self.status() {
                    O::Progress => (4, "Reconfiguration in progress"),
                    O::Queued => (5, "Reconfiguration in progress, next one enqueued"),
                    O::Shutdown => (6, "Shutdown in progress"),
                    _ => (3, "Daemon is up and running"),
                };
                o.more(c, m);
                if let Some(t) = self.r.timers.deadline(T_UNDO) {
                    let left = secs((t.0 - BTime::now().0).max(0));
                    o.more(22, format!("Configuration unconfirmed, undo in {left} s"));
                }
                if let Some(n) = self.txn.note(&self.cfg) {
                    o.more(26, n);
                }
                o.end(0, "");
            }
            Command::Down => {
                o.end(7, "Shutdown requested");
                self.shutdown(false);
            }
            Command::GracefulRestart => {
                o.end(25, "Graceful restart requested");
                self.shutdown(true);
            }
            Command::Enable(w, m) => self.each(&w, o, |d, p, o| d.enable(p, m.clone(), o)),
            Command::Disable(w, m) => self.each(&w, o, |d, p, o| d.disable(p, m.clone(), o)),
            Command::Restart(w, m) => self.each(&w, o, |d, p, o| d.cmd_restart(p, m.clone(), o)),
            Command::Reload(dir, w) => self.each(&w, o, |d, p, o| d.cmd_reload(p, dir, o)),
            Command::Debug(w, mask) => self.each(&w, o, |d, id, _| d.set_debug(id, mask)),
            Command::DebugChannel(p, ch, mask) => self.debug_channel(&p, &ch, mask, o),
            // 没有 MRT 功能;掩码为 0 时等于什么都不做,其余明确报错
            Command::Mrtdump(_, 0) => o.end(0, ""),
            Command::Mrtdump(..) => o.end(8010, "MRT dump is not supported"),
            Command::Echo { mask, size } => {
                if let Some(c) = self.clients.list.get_mut(&id) {
                    c.s.set_echo(mask, size);
                }
                self.clients.update_echo();
                o.end(0, "");
            }
            Command::Restrict => {
                if let Some(c) = self.clients.list.get_mut(&id) {
                    c.s.restricted = true;
                }
                o.end(16, "Access restricted");
            }
            Command::TimeFormat(f) => {
                if let Some(c) = self.clients.list.get_mut(&id) {
                    c.tf = Some(TimeFormat {
                        fmt1: f.fmt1,
                        fmt2: f.fmt2,
                        limit: Duration::from_secs(f.limit.max(0) as u64),
                    });
                }
                o.end(0, "");
            }
            Command::Eval(t) => match rbird_conf::cli::eval(&self.cfg, &t) {
                Ok(s) => o.end(23, s),
                // 具体原因官方只写进日志
                Err(e) if e.msg.starts_with("runtime error") => {
                    let why = e.msg.rsplit_once(" (").map_or(&*e.msg, |x| x.1);
                    log!(Err, "filters, {}", why.trim_end_matches(')'));
                    o.end(8008, "runtime error");
                }
                Err(e) => o.end(9001, e.msg),
            },
            Command::Unsupported(n) => o.end(8010, format!("Command '{n}' is not supported")),
        }
    }

    /// 有提交在等确认时的说明。
    fn unconfirmed(&self) -> Option<String> {
        let t = self.r.timers.deadline(T_UNDO)?;
        let left = secs((t.0 - BTime::now().0).max(0));
        let who = match self.txn.waiting() {
            Some(p) => format!("Plan {p}"),
            None => "Another configuration".into(),
        };
        Some(format!(
            "{who} is waiting for confirmation, undo in {left} s"
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_reply(
        &mut self,
        id: u64,
        new: Arc<Config>,
        how: Reconf,
        timeout: Option<u32>,
        origin: &str,
        plan: Option<u64>,
        o: &mut Out,
    ) {
        let r = match self.apply(new, how, timeout, origin, plan) {
            Ok(r) => r,
            Err(e) => return o.end(8011, e),
        };
        if let Some(t) = timeout.filter(|_| r != Outcome::Shutdown) {
            self.clients.wants_undo(id);
            o.more(22, format!("Undo scheduled in {t} s"));
        }
        let (c, m) = r.message();
        o.end(c, m);
    }

    /// 一键回退。不要求确认:出事时越快越好;存不进新记录也照样退。
    fn rollback(&mut self, want: Option<&str>, o: &mut Out) {
        let cfg = self.cfg.clone();
        let found = self.txn.target(want, &cfg).and_then(|(v, s)| {
            let c = rbird_conf::parse_sources(&s, Some(&cfg)).map_err(|e| e.to_string())?;
            crate::core::check_supported(&c)?;
            Ok((v, Arc::new(c)))
        });
        let (v, new) = match found {
            Ok(x) => x,
            Err(e) if want.is_none() && self.r.timers.deadline(T_UNDO).is_some() => {
                // 存档用不了,但倒计时中的旧配置还在内存里
                log!(Err, "Configuration versions: {e}, using the one in memory");
                let (c, m) = self.undo().message();
                return o.end(c, m);
            }
            Err(e) => {
                log!(Err, "Rollback failed: {e}");
                return o.end(8011, e);
            }
        };
        o.more(30, format!("Rolling back to version {v}"));
        log!(Warn, "Rolling back to configuration version {v}");
        // 先应用再记录,理由同 `undo`
        let r = self.commit(new.clone(), Reconf::Hard, None);
        self.txn
            .rolled_back(&new.sources, &format!("rollback to {v}"));
        if let Some(d) = crate::txn::differs(&new) {
            log!(Warn, "{d}");
            o.more(26, d);
        }
        let (c, m) = r.message();
        o.end(c, m);
    }

    /// 试算有结果了(或等不到),给出 `configure plan` 的应答。
    pub fn plan_done(&mut self, plan: u64, r: Option<Vec<rbird_rib::TrialResult>>) {
        let Some(at) = self.planning.iter().position(|w| w.plan == plan) else {
            return;
        };
        let w = self.planning.remove(at);
        let client = w.client;
        let mut o = Out::default();
        for l in w.finish(r) {
            o.more(28, l);
        }
        o.end(0, "");
        self.write(client, o);
        if let Some(c) = self.clients.list.get_mut(&client) {
            c.s.busy = false;
        }
    }

    /// 读配置并给出应答;失败时最后一行是 8002。
    fn load(&mut self, file: Option<&str>, o: &mut Out) -> Option<Arc<Config>> {
        let name = file.unwrap_or(&self.args.config).to_string();
        o.more(2, format!("Reading configuration from {name}"));
        match self.read_config(file) {
            Ok(c) => Some(c),
            Err(e) => {
                // 文件打不开时 BIRD 只说 `文件: 原因`
                let e = match e.strip_prefix("Unable to open configuration file ") {
                    Some(r) => r.to_string(),
                    None => e,
                };
                o.end(8002, e);
                None
            }
        }
    }

    // ---- show ----

    fn tf<'a>(&'a self, id: u64, f: &'a TimeFormat) -> &'a TimeFormat {
        self.clients
            .list
            .get(&id)
            .and_then(|c| c.tf.as_ref())
            .unwrap_or(f)
    }

    fn show_status(&self, id: u64, o: &mut Out) {
        let f = self.tf(id, &self.cfg.timeformat.base);
        o.more(1000, format!("BIRD {VERSION}"));
        o.more(1011, format!("Router ID is {}", self.router_id));
        o.more(1011, format!("Hostname is {}", self.hostname));
        o.more(
            1011,
            format!("Current server time is {}", show_time(f, BTime::now())),
        );
        o.more(1011, format!("Last reboot on {}", show_time(f, self.boot)));
        o.more(
            1011,
            format!("Last reconfiguration on {}", show_time(f, self.load)),
        );
        if let Some((n, left, wait)) = self.gr_status() {
            o.more(24, "Graceful restart recovery in progress");
            o.more(24, format!("  Waiting for {n} channels to recover"));
            o.more(24, format!("  Wait timer is {}/{wait}", secs(left)));
        }
        if let Some(n) = self.txn.note(&self.cfg) {
            o.more(1011, n);
        }
        let m = if self.shutting_down {
            "Shutdown in progress"
        } else if self.configuring {
            "Reconfiguration in progress"
        } else {
            "Daemon is up and running"
        };
        o.end(13, m);
    }

    /// 过载级别与原因、各处用量、哪些会话受限制(设计文档 5.3)。
    fn show_load(&self, o: &mut Out) {
        let mut row = |n: &str, v: String| o.more(30, format!("{n:<18}{v}"));
        match crate::overload::last() {
            Some(r) => {
                let s = &r.sample;
                row(
                    "Memory level:",
                    format!("{} ({})", r.mem.0.as_str(), r.mem.1.as_str()),
                );
                row(
                    "CPU level:",
                    format!("{} ({})", r.cpu.0.as_str(), r.cpu.1.as_str()),
                );
                row(
                    "Memory:",
                    format!("{} of {}", size(s.used).trim(), size(s.limit).trim()),
                );
                if s.cg_limit != 0 {
                    row(
                        "Control group:",
                        format!("{} of {}", size(s.cg_used).trim(), size(s.cg_limit).trim()),
                    );
                }
                row("Memory stall:", format!("{} / 1000", s.mem_some));
                row("CPU stall:", format!("{} / 1000", s.cpu_some));
                row("Swapping:", format!("{} pages/s", s.swap_rate));
                row("Queue delay:", format!("{} ms", s.queue_delay / 1000));
            }
            None => row("Memory level:", "not measured yet".into()),
        }
        row("Route updates:", format!("{} waiting", self.rib.backlog()));
        let mut acc = self.limits_pressure().accounts();
        acc.sort();
        for (n, v) in acc {
            row("Usage:", format!("{} {n}", size(v as u64).trim()));
        }
        for (what, list) in [
            ("No new routes:", &self.overload.closed),
            ("Routes dropped:", &self.overload.shed),
        ] {
            for c in list {
                if let Some((p, c)) = self.find_channel(*c) {
                    row(what, format!("{}.{c}", p.name));
                }
            }
        }
        for p in &self.protos {
            for c in p.chans.iter().filter(|c| c.degraded) {
                if let Some((_, n)) = self.find_channel(c.id) {
                    row("Incomplete:", format!("{}.{n}", p.name));
                }
            }
        }
        o.end(0, "");
    }

    /// 各内核协议现在还欠多少。
    fn kernel_progress(&self) -> Vec<(ProtoId, Progress)> {
        let (tx, rx) = std::sync::mpsc::channel();
        let m = crate::krt::KrtMsg::Progress(tx);
        let _ = self.krt.send_wait(rbird_sys::Lane::Control, m);
        rx.recv().unwrap_or_default()
    }

    fn show_kernel(&self, o: &mut Out) {
        let v = self.kernel_progress();
        for p in &self.protos {
            let rbird_conf::ProtoKind::Kernel(k) = &p.conf.kind else {
                continue;
            };
            let head = format!("{:<10} table {:<10}", p.name, k.table_id);
            let line = match v.iter().find(|x| x.0 == p.id).map(|x| x.1) {
                Some(x) => {
                    let s = if x.pending == 0 { "synced" } else { "behind" };
                    format!("{head} {s:<7} pending {} failed {}", x.pending, x.failed)
                }
                None => format!("{head} down"),
            };
            o.more(31, line);
        }
        o.end(0, "");
    }

    /// 等到收到命令之前已收下的变化都写进内核。见 `settled.rs`。
    fn wait_kernel(&mut self, id: u64, secs: u32, o: &mut Out) {
        let n = self.clients.list.values().filter(|c| c.wait.is_some());
        if n.count() >= settled::MAX_WAITS {
            return o.end(8014, "Too many clients are waiting for the kernel");
        }
        let us = match secs {
            0 => settled::GLANCE,
            n => i64::from(n) * 1_000_000,
        };
        if let Some(c) = self.clients.list.get_mut(&id) {
            c.s.busy = true;
            c.wait = Some(settled::Wait::new(id, BTime(BTime::now().0 + us)));
        }
        self.start_waits();
    }

    /// 重配置做完了就开始等;没做完的只看有没有到时。
    pub fn start_waits(&mut self) {
        let now = BTime::now();
        let ready = !self.configuring;
        let (mut late, mut next) = (Vec::new(), None::<BTime>);
        for (id, c) in &mut self.clients.list {
            let Some(w) = c.wait.as_mut().filter(|w| w.queued) else {
                continue;
            };
            if now >= w.deadline {
                late.push(*id);
            } else if ready {
                w.queued = false;
                let p = settled::Parts {
                    main: self.r.mailbox(),
                    bgp: self.bgp.workers.clone(),
                    ospf: self.ospf.clone(),
                    rpki: self.rpki.clone(),
                    krt: self.krt.clone(),
                    rib: self.rib.clone(),
                };
                if settled::spawn(p, w).is_err() {
                    late.push(*id);
                }
            } else {
                next = Some(next.map_or(w.deadline, |n| n.min(w.deadline)));
            }
        }
        if let Some(t) = next {
            self.after(T_WAIT, t.0 - now.0);
        }
        for id in late {
            self.kernel_waited(id, None);
        }
    }

    pub fn kernel_waited(&mut self, id: u64, r: Option<Vec<(ProtoId, Progress)>>) {
        let done = r.is_some();
        // 没等到:给出现在还欠多少
        let v = r.unwrap_or_else(|| self.kernel_progress());
        let backlog = if done { 0 } else { self.rib.backlog() };
        let Some(c) = self.clients.list.get_mut(&id) else {
            return;
        };
        if c.wait.take().is_none() {
            return;
        }
        c.s.busy = false;
        let sum = |f: fn(&Progress) -> usize| v.iter().map(|x| f(&x.1)).sum::<usize>();
        let (pending, failed) = (sum(|p| p.pending) + backlog, sum(|p| p.failed));
        let mut o = Out::default();
        match (done, failed) {
            (true, 0) => o.end(32, "Kernel routes are up to date"),
            (true, n) => o.end(8013, format!("Kernel refused some routes, failed {n}")),
            // 没走完就是没走完,数出来是 0 也不能当作写完
            (false, 0) => o.end(
                8012,
                format!("Kernel routes are not up to date, pending {pending}"),
            ),
            (false, n) => o.end(
                8012,
                format!("Kernel routes are not up to date, pending {pending}, failed {n}"),
            ),
        }
        self.write(id, o);
    }

    fn show_memory(&self, o: &mut Out) {
        // 分类和 BIRD 一样,数字来自各模块的记账;"开销"一栏没有对应的东西,记 0
        let acc = self.limits_pressure().accounts();
        let sum = |f: &dyn Fn(&str) -> bool| {
            acc.iter()
                .filter(|a| f(&a.0))
                .map(|a| a.1 as u64)
                .sum::<u64>()
        };
        let tables = sum(&|n| n.starts_with("rib"));
        let attrs = sum(&|n| !n.starts_with("rib"));
        let rss = rbird_sys::process::rss();
        o.more(1018, "BIRD memory usage");
        o.more(1018, format!("{:<17} Effective    Overhead", ""));
        let mut row =
            |n: &str, v: u64, w: u64| o.more(1018, format!("{n:<17} {}   {}", size(v), size(w)));
        row("Routing tables:", tables, 0);
        row("Route attributes:", attrs, 0);
        row("Protocols:", 0, 0);
        row("Current config:", 0, 0);
        row("Standby memory:", 0, 0);
        row("Total:", tables + attrs, rss.saturating_sub(tables + attrs));
        o.more(1018, "");
        for (n, v) in [
            ("Active pages:", rss),
            ("Kept free pages:", 0),
            ("Cold free pages:", 0),
        ] {
            o.more(1018, format!("{n:<17} {}", size(v)));
        }
        o.end(0, "");
    }

    fn show_interfaces(&self, summary: bool, o: &mut Out) {
        if summary {
            o.more(
                2005,
                format!(
                    "{:<10} {:<6} {:<18} {}",
                    "Interface", "State", "IPv4 address", "IPv6 address"
                ),
            );
        }
        for i in self.ifaces.iter() {
            let f = &i.flags;
            let up = if f.up { "up" } else { "down" };
            if summary {
                let a = |a: Option<&IfaceAddr>| {
                    a.map_or(String::new(), |a| format!("{}/{}", a.ip, a.plen))
                };
                o.more(
                    1005,
                    format!(
                        "{:<10} {up:<6} {:<18} {}",
                        i.name,
                        a(i.addr4()),
                        a(i.addr6())
                    ),
                );
                continue;
            }
            let master = match (&i.master_name, i.master.0) {
                (_, 0) => String::new(),
                (Some(n), _) => format!(" master={n}"),
                (None, n) => format!(" master=#{n}"),
            };
            o.more(
                1001,
                format!("{} {up} (index={}{master})", i.name, i.index.0),
            );
            let on = |b: bool, s: &'static str| if b { s } else { "" };
            let ud = |b: bool| if b { "Up" } else { "Down" };
            o.more(
                1004,
                format!(
                    "\t{}{}{} Admin{} Link{}{}{} MTU={}",
                    if f.multiaccess { "MultiAccess" } else { "PtP" },
                    on(f.broadcast, " Broadcast"),
                    on(f.multicast, " Multicast"),
                    ud(f.admin_up),
                    ud(f.link_up),
                    on(f.loopback, " Loopback"),
                    on(f.ignore, " Ignored"),
                    i.mtu
                ),
            );
            let (v4, v6): (Vec<_>, Vec<_>) = i.addrs.iter().partition(|a| a.ip.is_ipv4());
            for a in v4.into_iter().chain(v6) {
                let kind = if a.primary {
                    "Preferred, "
                } else if a.secondary {
                    "Secondary, "
                } else {
                    ""
                };
                let opp = a.peer.map_or(String::new(), |p| format!("opposite {p}, "));
                o.more(
                    1003,
                    format!(
                        "\t{}/{} ({kind}{opp}scope {})",
                        a.ip,
                        a.plen,
                        a.scope.as_str()
                    ),
                );
            }
        }
        o.end(0, "");
    }

    /// 不写名字时列出全部在跑的,之间空一行。
    fn show_static(&mut self, name: Option<String>, o: &mut Out) {
        let mut hit = Vec::new();
        for p in &self.protos {
            if let Driver::Static(s) = &p.driver {
                let want = match &name {
                    Some(n) => *p.name == **n,
                    None => p.state != ProtoState::Down,
                };
                if want {
                    hit.push(s);
                }
            }
        }
        if hit.is_empty() {
            return match name {
                Some(n) => o.end(9001, format!("{n}: Not a Static protocol")),
                None => o.end(9001, "There is no Static protocol running"),
            };
        }
        for (i, s) in hit.into_iter().enumerate() {
            if i > 0 {
                o.more(1009, "");
            }
            s.show(&mut |l| o.more(1009, l));
        }
        o.end(0, "");
    }

    /// 命令里写了名字就是它,没写就是这一类里在跑的。`many` 为假时只能有一个。
    fn running(&self, name: Option<&str>, class: &str, many: bool) -> Result<Vec<ProtoId>, String> {
        if let Some(n) = name {
            let p = self.protos.iter().find(|p| *p.name == *n);
            return match p {
                Some(p) if p.conf.type_name() == class => Ok(vec![p.id]),
                _ => Err(format!("{n}: Not a {class} protocol")),
            };
        }
        let v = self.ids(|p| p.conf.type_name() == class && p.state != ProtoState::Down);
        match v.len() {
            0 => Err(format!("There is no {class} protocol running")),
            1 => Ok(v),
            _ if many => Ok(v),
            _ => Err(format!("There are multiple {class} protocols running")),
        }
    }

    fn show_ospf(&mut self, name: Option<String>, what: OspfShow, o: &mut Out) {
        let many = matches!(
            what,
            OspfShow::Summary | OspfShow::Neighbors(_) | OspfShow::Interface(_)
        );
        let ids = match self.running(name.as_deref(), "OSPF", many) {
            Ok(v) => v,
            Err(e) => return o.end(9001, e),
        };
        for (n, p) in ids.into_iter().enumerate() {
            if n > 0 {
                o.more(what.code(), "");
            }
            let name = self.protos.iter().find(|x| x.id == p);
            let name = name.map_or("?".into(), |x| x.name.clone());
            for (c, l) in crate::ospfd::show(&self.ospf, p, &name, what.clone()) {
                o.more(c, l);
            }
        }
        o.end(0, "");
    }

    fn select(&self, w: &Which) -> Vec<ProtoId> {
        self.ids(|p| match w {
            Which::Name(n) => *p.name == **n,
            Which::Pattern(t) => pattern_match(t, &p.name),
            Which::All => true,
        })
    }

    /// `proto_apply_cmd`
    fn each(&mut self, w: &Which, o: &mut Out, mut f: impl FnMut(&mut Self, ProtoId, &mut Out)) {
        let ids = self.select(w);
        if ids.is_empty() {
            return match w {
                Which::Name(n) => o.end(9002, format!("{n} does not exist")),
                _ => o.end(8003, "No protocols match"),
            };
        }
        for id in ids {
            f(self, id, o);
            self.drain();
        }
        o.end(0, "");
    }

    fn show_protocols(&mut self, client: u64, w: &Which, all: bool, o: &mut Out) {
        let ids = self.select(w);
        if ids.is_empty() {
            return match w {
                Which::Name(n) => o.end(9002, format!("{n} does not exist")),
                _ => o.end(8003, "No protocols match"),
            };
        }
        let mut status = self.bgp_status(&ids);
        for (id, s) in &mut status {
            // 正在停:会话线程那边已经收拾完了,主线程还没收到它的报告
            let p = self.protos.iter().find(|p| p.id == *id);
            if s.is_empty() && p.is_some_and(|p| p.state == ProtoState::Stop) {
                *s = format!("{:<14}", "Idle");
            }
        }
        let cfg = self.cfg.clone();
        let f = self.tf(client, &cfg.timeformat.protocol).clone();
        o.more(
            2002,
            format!(
                "{:<10} {:<10} {:<10} {:<6} {:<12}  {}",
                "Name", "Proto", "Table", "State", "Since", "Info"
            ),
        );
        for id in ids {
            let Some(p) = self.protos.iter().find(|p| p.id == id) else {
                continue;
            };
            let table = |t| {
                cfg.table(t)
                    .or_else(|| p.conf.all.table(t))
                    .map_or("?".into(), |t| t.name.to_string())
            };
            let main = match p.driver {
                Driver::Static(_) | Driver::Kernel(_) | Driver::Ospf => {
                    p.conf.main_channel().map(|c| table(c.table))
                }
                _ => None,
            };
            let info = match (&p.driver, &p.conf.kind) {
                (Driver::Pipe, rbird_conf::ProtoKind::Pipe(k)) => {
                    format!("{} <=> {}", table(p.conf.channels[0].table), table(k.peer))
                }
                (Driver::Bgp | Driver::Ospf | Driver::Rpki, _) => status
                    .iter()
                    .find(|s| s.0 == id)
                    .map_or(String::new(), |s| s.1.clone()),
                _ => String::new(),
            };
            o.more(
                1002,
                format!(
                    "{:<10} {:<10} {:<10} {:<6} {:<12}  {info}",
                    p.name,
                    p.conf.type_name(),
                    main.unwrap_or("---".into()),
                    p.state_name(),
                    show_time(&f, p.since),
                ),
            );
            if all {
                self.show_details(p, &table, o);
            }
        }
        o.end(0, "");
    }

    /// 向会话线程要 info 栏。线程忙到一秒内答不上就空着,不拖住控制口。
    fn bgp_status(&self, ids: &[ProtoId]) -> Vec<(ProtoId, String)> {
        let (tx, rx) = channel();
        let n = self.bgp.workers.len();
        let mut sent = 0;
        for w in 0..n {
            let v: Vec<_> = self
                .protos
                .iter()
                .filter(|p| {
                    matches!(p.driver, Driver::Bgp)
                        && self.bgp.thread_of(p.id) == Some(w)
                        && ids.contains(&p.id)
                })
                .map(|p| p.id)
                .collect();
            if !v.is_empty() {
                let m = BgpMsg::Status(v, tx.clone());
                sent += usize::from(
                    self.bgp.workers[w]
                        .send_wait(rbird_sys::Lane::Control, m)
                        .is_ok(),
                );
            }
        }
        let of = |want: fn(&Driver) -> bool| -> Vec<ProtoId> {
            self.ids(|p| want(&p.driver) && ids.contains(&p.id))
        };
        let v = of(|d| matches!(d, Driver::Ospf));
        if !v.is_empty() {
            let m = crate::ospfd::OspfMsg::Status(v, tx.clone());
            sent += usize::from(self.ospf.send_wait(rbird_sys::Lane::Control, m).is_ok());
        }
        let v = of(|d| matches!(d, Driver::Rpki));
        if !v.is_empty() {
            let m = crate::rpkid::RpkiMsg::Status(v, tx.clone());
            sent += usize::from(self.rpki.send_wait(rbird_sys::Lane::Control, m).is_ok());
        }
        let end = std::time::Instant::now() + Duration::from_secs(1);
        let mut out = Vec::new();
        for _ in 0..sent {
            let left = end.saturating_duration_since(std::time::Instant::now());
            match rx.recv_timeout(left) {
                Ok(v) => out.extend(v),
                Err(_) => break,
            }
        }
        out
    }

    fn show_details(&self, p: &Proto, table: &dyn Fn(TableId) -> String, o: &mut Out) {
        if let Some(d) = &p.conf.description {
            o.more(1006, format!("  Description:    {d}"));
        }
        if let Some(m) = &p.message {
            o.more(1006, format!("  Message:        {m}"));
        }
        if let Some(r) = p.conf.router_id {
            o.more(1006, format!("  Router ID:      {r}"));
        }
        match &p.conf.vrf {
            rbird_conf::Vrf::NotSet => {}
            rbird_conf::Vrf::Default => o.more(1006, "  VRF:            default"),
            rbird_conf::Vrf::Iface(n) => o.more(1006, format!("  VRF:            {n}")),
        }
        let mut bgp = None;
        if matches!(p.driver, Driver::Bgp) {
            let (tx, rx) = channel();
            self.bgp.send(p.id, BgpMsg::Info(p.id, tx));
            bgp = rx.recv_timeout(Duration::from_secs(1)).ok().map(|x| x.0);
            if let Some(i) = &bgp {
                rbird_bgp::show::show_proto(i, &mut |c, t| o.more(c, t));
            }
        }
        if matches!(p.driver, Driver::Rpki) {
            self.show_rpki(p, table, o);
            return o.more(1006, "");
        }
        if let (Driver::Pipe, rbird_conf::ProtoKind::Pipe(k)) = (&p.driver, &p.conf.kind) {
            self.show_pipe(p, k.peer, table, o);
        } else {
            for (i, c) in p.conf.channels.iter().enumerate() {
                self.show_channel(p, c, table, o);
                if let Some(b) = bgp.as_ref().and_then(|b| b.channels.get(i)) {
                    rbird_bgp::show::show_channel(b, table, &mut |c, t| o.more(c, t));
                }
            }
        }
        o.more(1006, "");
    }

    fn show_rpki(&self, p: &Proto, table: &dyn Fn(TableId) -> String, o: &mut Out) {
        let (tx, rx) = channel();
        let m = crate::rpkid::RpkiMsg::Show(p.id, tx);
        let _ = self.rpki.send_wait(rbird_sys::Lane::Control, m);
        let v = rx.recv_timeout(Duration::from_secs(1)).unwrap_or_default();
        // 协议停着时什么都不显示
        if v.is_empty() {
            return;
        }
        for (c, l) in v {
            o.more(c, l);
        }
        for (t, name) in [(NetType::Roa4, "roa4"), (NetType::Roa6, "roa6")] {
            match p.conf.channels.iter().find(|c| c.net_type == t) {
                Some(c) => self.show_channel(p, c, table, o),
                None => o.more(1006, format!("  No {name} channel")),
            }
        }
        o.more(1006, "  No aspa channel");
    }

    /// `channel_show_info`
    fn show_channel(
        &self,
        p: &Proto,
        c: &rbird_conf::ChannelConfig,
        table: &dyn Fn(TableId) -> String,
        o: &mut Out,
    ) {
        let st = p.chans.iter().find(|x| x.id == c.id);
        let state = st.map_or(ChannelState::Down, |x| x.state);
        o.more(1006, format!("  Channel {}", c.name));
        o.more(1006, format!("    State:          {}", state.as_str()));
        o.more(1006, format!("    Table:          {}", table(c.table)));
        o.more(1006, format!("    Preference:     {}", c.preference));
        o.more(
            1006,
            format!(
                "    Input filter:   {}",
                filter(&p.conf.all, c.in_filter).name()
            ),
        );
        o.more(
            1006,
            format!(
                "    Output filter:  {}",
                filter(&p.conf.all, c.out_filter).name()
            ),
        );
        if self.gr_status().is_some() {
            let l = if st.is_some_and(|x| x.gr_lock) {
                " pending"
            } else {
                ""
            };
            o.more(1006, format!("    GR recovery:   {l}"));
        }
        let hit = match self.rib.limit_state(c.id) {
            Some(h) => h,
            None => st.map_or_else(Default::default, |x| (x.hit[0], x.hit[1], x.hit[2])),
        };
        limit(o, "Receive limit:", &c.rx_limit, hit.0);
        limit(o, "Import limit:", &c.in_limit, hit.1);
        limit(o, "Export limit:", &c.out_limit, hit.2);
        if state != ChannelState::Down {
            stats(
                o,
                &self.rib.channel_stats(c.id).unwrap_or_default(),
                c.in_keep_filtered,
            );
        }
    }

    /// `pipe_show_proto_info`
    fn show_pipe(&self, p: &Proto, peer: TableId, table: &dyn Fn(TableId) -> String, o: &mut Out) {
        let c = &p.conf.channels[0];
        let st = if p.state == ProtoState::Up {
            "up"
        } else {
            "down"
        };
        o.more(1006, "  Channel main");
        o.more(1006, format!("    Table:          {}", table(c.table)));
        o.more(1006, format!("    Peer table:     {}", table(peer)));
        o.more(1006, format!("    Import state:   {st}"));
        o.more(1006, format!("    Export state:   {st}"));
        o.more(
            1006,
            format!(
                "    Import filter:  {}",
                filter(&p.conf.all, c.in_filter).name()
            ),
        );
        o.more(
            1006,
            format!(
                "    Export filter:  {}",
                filter(&p.conf.all, c.out_filter).name()
            ),
        );
        let of = |i: usize| {
            p.chans
                .get(i)
                .and_then(|c| self.rib.limit_state(c.id))
                .unwrap_or_default()
        };
        limit(o, "Import limit:", &c.in_limit, of(0).1);
        limit(o, "Export limit:", &c.out_limit, of(1).1);
        if p.state == ProtoState::Down {
            return;
        }
        let s = |i: usize| {
            p.chans
                .get(i)
                .and_then(|c| self.rib.channel_stats(c.id))
                .unwrap_or_default()
        };
        let (a, b) = (s(0), s(1));
        o.more(
            1006,
            format!(
                "  Routes:         {} imported, {} exported",
                a.imp_routes, b.imp_routes
            ),
        );
        o.more(
            1006,
            "  Route change stats:     received   rejected   filtered    ignored   accepted",
        );
        for (dir, x, y) in [("Import", &b, &a), ("Export", &a, &b)] {
            o.more(
                1006,
                format!(
                    "    {dir} updates:     {:>10} {:>10} {:>10} {:>10} {:>10}",
                    x.exp_updates_received,
                    x.exp_updates_rejected.wrapping_add(y.imp_updates_invalid),
                    x.exp_updates_filtered,
                    y.imp_updates_ignored,
                    y.imp_updates_accepted
                ),
            );
            o.more(
                1006,
                format!(
                    "    {dir} withdraws:   {:>10} {:>10}        --- {:>10} {:>10}",
                    x.exp_withdraws_received,
                    y.imp_withdraws_invalid,
                    y.imp_withdraws_ignored,
                    y.imp_withdraws_accepted
                ),
            );
        }
    }

    // ---- 协议控制 ----

    fn disable(&mut self, id: ProtoId, msg: Option<String>, o: &mut Out) {
        let Some(p) = self.proto(id) else { return };
        let n = p.name.clone();
        if p.disabled {
            return o.more(8, format!("{n}: already disabled"));
        }
        log!(Info, "Disabling protocol {n}");
        p.disabled = true;
        p.down = Some(Down::CmdDisable);
        p.message = msg.filter(|m| !m.is_empty());
        self.rethink(id);
        o.more(9, format!("{n}: disabled"));
    }

    fn enable(&mut self, id: ProtoId, msg: Option<String>, o: &mut Out) {
        let Some(p) = self.proto(id) else { return };
        let n = p.name.clone();
        if !p.disabled {
            return o.more(10, format!("{n}: already enabled"));
        }
        log!(Info, "Enabling protocol {n}");
        p.disabled = false;
        p.message = msg.filter(|m| !m.is_empty());
        self.rethink(id);
        o.more(11, format!("{n}: enabled"));
    }

    fn cmd_restart(&mut self, id: ProtoId, msg: Option<String>, o: &mut Out) {
        let Some(p) = self.proto(id) else { return };
        let n = p.name.clone();
        if p.disabled {
            return o.more(8, format!("{n}: already disabled"));
        }
        log!(Info, "Restarting protocol {n}");
        p.message = msg.filter(|m| !m.is_empty());
        self.restart(id, Down::CmdRestart);
        o.more(12, format!("{n}: restarted"));
    }

    fn cmd_reload(&mut self, id: ProtoId, dir: Reload, o: &mut Out) {
        let Some(p) = self.proto(id) else { return };
        let n = p.name.clone();
        if p.disabled {
            return o.more(8, format!("{n}: already disabled"));
        }
        // 没起来的协议没有路由,BIRD 什么都不说
        if p.state != ProtoState::Up {
            return;
        }
        let stuck = |c: &Chan| c.state == ChannelState::Up && !c.reloadable;
        if dir != Reload::Out && p.chans.iter().any(stuck) {
            return o.more(8006, format!("{n}: reload failed"));
        }
        log!(Info, "Reloading protocol {n}");
        let what = vec![(dir != Reload::Out, dir != Reload::In); p.conf.channels.len()];
        self.reload(id, &what);
        o.more(15, format!("{n}: reloading"));
    }

    fn debug_channel(&mut self, p: &str, ch: &str, mask: u32, o: &mut Out) {
        let Some(c) = self
            .protos
            .iter()
            .find(|x| *x.name == *p)
            .and_then(|x| x.conf.channel(ch))
        else {
            return o.end(9001, format!("Channel {p}.{ch} not found"));
        };
        let (id, mask) = (c.id, mask | self.debug_of(p));
        self.trace_channel(id, mask);
        o.end(0, "");
    }

    fn debug_of(&self, name: &str) -> u32 {
        let p = self.protos.iter().find(|p| *p.name == *name);
        p.map_or(0, |p| p.debug)
    }

    fn trace_channel(&self, c: ChannelId, mask: u32) {
        if let Some(old) = self.rib.channel_config(c) {
            let mut n = (*old).clone();
            n.trace_routes = mask & rbird_conf::debug::ROUTES != 0;
            n.trace_filters = mask & rbird_conf::debug::FILTERS != 0;
            // 只换跟踪标志,不会引起重载
            let _ = self.rib.reconfigure_channel(n);
        }
    }

    fn set_debug(&mut self, id: ProtoId, mask: u32) {
        let Some(p) = self.proto(id) else { return };
        p.debug = mask;
        match p.driver {
            Driver::Bgp => self.bgp.send(id, BgpMsg::Debug(id, mask)),
            Driver::Kernel(_) => {
                let m = crate::krt::KrtMsg::Debug(id, mask);
                let _ = self.krt.send_wait(rbird_sys::Lane::Control, m);
            }
            _ => self.debug_remote(id, mask),
        }
        let Some(p) = self.protos.iter().find(|p| p.id == id) else {
            return;
        };
        for c in &p.chans {
            let own = p.conf.channels.iter().find(|x| x.id == c.id);
            self.trace_channel(c.id, mask | own.map_or(0, |x| x.debug));
        }
    }

    // ---- show route ----

    fn start_route(&self, a: ShowRoute) -> Result<RouteShow, String> {
        let cfg = &self.cfg;
        if a.filtered && (a.export.is_some() || a.primary) {
            return Err("Incompatible show route options".into());
        }
        let live = |n: &str| {
            self.protos
                .iter()
                .find(|p| *p.name == *n)
                .ok_or_else(|| format!("{n} is not a protocol"))
        };
        let filter = match &a.filter {
            None => None,
            Some(t) => {
                let f = rbird_conf::cli::parse_filter(cfg, t).map_err(|e| e.msg)?;
                Some(rbird_filter::compile_program(&f.program, f.id))
            }
        };
        let show = a.protocol.as_deref().map(live).transpose()?;
        let export = match &a.export {
            None => None,
            Some((m, p, c)) => {
                let p = live(p)?;
                if let Some(c) = c {
                    if !p.conf.channels.iter().any(|x| x.name == c) {
                        return Err(format!("Channel {}.{c} not found", p.name));
                    }
                }
                Some((*m, p, c.clone()))
            }
        };

        // (表,导出通道,是不是指名的)
        let mut tables: Vec<(TableId, Option<ChannelId>)> = Vec::new();
        // 通道自己的 import / export table
        let mut stores: Vec<(TableId, Store, &str)> = Vec::new();
        // 指名某张表时,对不上要报错而不是跳过(RSD_TDB_NMN)
        let (mut named, mut explicit) = (false, false);
        for t in &a.tables {
            match t {
                TableArg::Name(n) => {
                    let t = cfg.table_by_name(n).ok_or("Table name required")?;
                    tables.push((t.id, None));
                    (named, explicit) = (true, true);
                }
                TableArg::All => {
                    // 新定义的在后;BIRD 的链表次序就是定义次序
                    tables.extend(cfg.tables.iter().map(|t| (t.id, None)));
                    explicit = true;
                }
                TableArg::Import(p, c) | TableArg::Export(p, c) => {
                    let x = live(p)?;
                    if !x.conf.channels.iter().any(|x| x.name == c) {
                        return Err(format!("Channel {p}.{c} not found"));
                    }
                    let import = matches!(t, TableArg::Import(..));
                    let hit = x.conf.channels.iter().find(|x| x.name == c);
                    // 会话没起来就没有这张表
                    let cfg = hit.and_then(|c| self.rib.channel_config(c.id));
                    let on = |c: &Arc<rbird_rib::ChannelConfig>| match import {
                        true => c.import_table,
                        false => c.export_table,
                    };
                    let Some(cfg) = cfg.filter(on) else {
                        let d = if import { "import" } else { "export" };
                        return Err(format!("No {d} table in channel {p}.{c}"));
                    };
                    let (store, name) = match import {
                        true => (Store::Import(cfg.id), "import"),
                        false => (Store::Export(cfg.id), "export"),
                    };
                    stores.push((cfg.table, store, name));
                    explicit = true;
                }
            }
        }
        let up = |p: &Proto, id: ChannelId| {
            p.chans
                .iter()
                .any(|c| c.id == id && c.state == ChannelState::Up)
        };
        if tables.is_empty() && stores.is_empty() {
            if let Some((_, p, c)) = &export {
                for x in &p.conf.channels {
                    let hit = match c {
                        Some(n) => x.name == n,
                        // 只有正在导出的通道
                        None => {
                            up(p, x.id)
                                && !matches!(p.driver, Driver::Static(_) | Driver::Direct(_))
                        }
                    };
                    if hit {
                        tables.push((x.table, Some(x.id)));
                    }
                }
            } else if let Some(p) = show {
                tables.extend(p.conf.channels.iter().map(|c| (c.table, None)));
                if let rbird_conf::ProtoKind::Pipe(k) = &p.conf.kind {
                    tables.push((k.peer, None));
                }
            } else {
                // 每种类型的第一张表,按类型编号排
                let mut seen = HashSet::new();
                let mut v: Vec<_> = cfg
                    .tables
                    .iter()
                    .filter(|t| seen.insert(t.net_type as u8))
                    .collect();
                v.sort_by_key(|t| t.net_type as u8);
                tables.extend(v.iter().map(|t| (t.id, None)));
            }
        }
        if let Some((_, p, c)) = &export {
            let mut keep = Vec::new();
            for (t, ch) in tables {
                let ch = ch.or_else(|| {
                    let hit = |x: &&rbird_conf::ChannelConfig| {
                        x.table == t && c.as_ref().is_none_or(|n| x.name == n)
                    };
                    p.conf.channels.iter().find(hit).map(|x| x.id)
                });
                match ch {
                    Some(_) => keep.push((t, ch)),
                    None if named => {
                        let n = cfg.table(t).map_or("?".into(), |t| t.name.to_string());
                        return Err(format!("No export channel for table {n}"));
                    }
                    None => {}
                }
            }
            tables = keep;
        }
        if let Some(n) = &a.addr {
            let mut keep = Vec::new();
            for (t, ch) in tables {
                let Some(tc) = cfg.table(t) else { continue };
                if tc.net_type == n.net_type() {
                    keep.push((t, ch));
                } else if named {
                    return Err(format!(
                        "Incompatible type of prefix/ip for table {}",
                        tc.name
                    ));
                }
            }
            tables = keep;
        }
        if tables.is_empty() && stores.is_empty() {
            return Err("No valid tables".into());
        }

        let single = a.addr.is_some() && a.addr_mode != rbird_cli::command::AddrMode::In;
        let mode: Option<Ex> = export.as_ref().map(|e| e.0);
        let mut jobs: VecDeque<TableJob> = tables
            .into_iter()
            .filter_map(|(t, ch)| {
                let tc = cfg.table(t)?;
                let mut q = Query::all(t);
                q.pick = pick(a.addr, a.addr_mode);
                q.proto = show.map(|p| p.id);
                q.primary = a.primary;
                q.filtered = a.filtered;
                q.export = ch.zip(mode).map(|(c, m)| (c, view(m)));
                q.filter = filter.clone();
                q.router_id = self.router_id;
                q.bird_order = true;
                let sync = self.sync.get(&t).and_then(|(p, s)| {
                    let p = self.protos.iter().find(|x| x.id == *p)?;
                    Some((p.conf.main_channel()?.id, s.clone()))
                });
                Some(TableJob {
                    name: tc.name.clone(),
                    q,
                    sync,
                })
            })
            .collect();
        for (t, store, name) in stores {
            let mut q = Query::all(t);
            q.store = store;
            q.pick = pick(a.addr, a.addr_mode);
            q.proto = show.map(|p| p.id);
            q.primary = a.primary;
            q.filtered = a.filtered;
            q.filter = filter.clone();
            q.router_id = self.router_id;
            q.bird_order = true;
            jobs.push_back(TableJob {
                name: name.into(),
                q,
                sync: None,
            });
        }
        Ok(RouteShow {
            rib: self.rib.clone(),
            cfg: cfg.clone(),
            jobs,
            cur: None,
            verbose: a.verbose,
            stats: a.stats,
            count: a.count,
            explicit,
            single,
            last_table: false,
            header_done: false,
            total: Totals::default(),
            tables: 0,
            ifaces: self
                .ifaces
                .iter()
                .map(|i| (i.index, i.name.clone()))
                .collect(),
            names: self.protos.iter().map(|p| (p.id, p.name.clone())).collect(),
        })
    }

    /// 接着输出一批 `show route`;输出够一轮就回去处理别的事件。
    fn continue_route(&mut self, id: u64) {
        let Some(c) = self.clients.list.get_mut(&id).filter(|c| c.s.has_room()) else {
            return;
        };
        let Some(mut s) = c.cont.take() else { return };
        let f = c.tf.as_ref().unwrap_or(&self.cfg.timeformat.route);
        let mut lines = Vec::new();
        let mut last = Line(0, String::new());
        let step = if Arc::ptr_eq(&s.cfg, &self.cfg) {
            s.step(NETS_PER_TURN, &|t| show_time(f, t), &mut lines, &mut last)
        } else {
            last = Line(8004, "Stopped due to reconfiguration".into());
            Step::Done
        };
        let done = matches!(step, Step::Done);
        if done && s.gap(&last) {
            lines.push(Line(1007, String::new()));
        }
        for l in &lines {
            c.s.more(l.0, &l.1);
        }
        if done {
            c.s.reply(last.0, &last.1);
            c.s.busy = false;
        } else {
            c.cont = Some(s);
            self.clients.flush(&self.r, id);
        }
    }
}

fn limit(o: &mut Out, name: &str, l: &rbird_conf::Limit, hit: bool) {
    use rbird_conf::LimitAction as A;
    let act = match l.action {
        A::None => return,
        A::Warn => "warn",
        A::Block => "block",
        A::Restart => "restart",
        A::Disable => "disable",
    };
    let h = if hit { " [HIT]" } else { "" };
    o.more(1006, format!("    {name:<16}{}{h}", l.limit as i32));
    o.more(1006, format!("      Action:       {act}"));
}

/// `channel_show_stats`
fn stats(o: &mut Out, s: &ChannelStats, keep: bool) {
    let filt = if keep {
        format!(" {} filtered,", s.filt_routes)
    } else {
        String::new()
    };
    o.more(
        1006,
        format!(
            "    Routes:         {} imported,{filt} {} exported, {} preferred",
            s.imp_routes, s.exp_routes, s.pref_routes
        ),
    );
    o.more(
        1006,
        "    Route change stats:     received   rejected   filtered    ignored   accepted",
    );
    let n = |v: u32| format!("{v:>10}");
    let gap = "       ---".to_string();
    let mut row =
        |name: &str, v: [String; 5]| o.more(1006, format!("      {name:<20}{}", v.join(" ")));
    row(
        "Import updates:",
        [
            n(s.imp_updates_received),
            n(s.imp_updates_invalid),
            n(s.imp_updates_filtered),
            n(s.imp_updates_ignored),
            n(s.imp_updates_accepted),
        ],
    );
    row(
        "Import withdraws:",
        [
            n(s.imp_withdraws_received),
            n(s.imp_withdraws_invalid),
            gap.clone(),
            n(s.imp_withdraws_ignored),
            n(s.imp_withdraws_accepted),
        ],
    );
    row(
        "Export updates:",
        [
            n(s.exp_updates_received),
            n(s.exp_updates_rejected),
            n(s.exp_updates_filtered),
            gap.clone(),
            n(s.exp_updates_accepted),
        ],
    );
    row(
        "Export withdraws:",
        [
            n(s.exp_withdraws_received),
            gap.clone(),
            gap.clone(),
            gap,
            n(s.exp_withdraws_accepted),
        ],
    );
}
