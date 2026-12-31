//! 控制口命令的执行,字样对照 `nest/cmds.c`、`nest/proto.c`、`nest/iface.c`、`sysdep/unix/main.c`。

use crate::bgp::BgpMsg;
use crate::clients::CLIENT_BASE;
use crate::core::{
    filter, Daemon, Outcome, Reconf, T_ACCEPT, T_KERNEL, T_PLAN, T_QUERY, T_SETTLE, T_UNDO, T_WAIT,
};
use crate::listen::TOKEN_BASE;
use crate::ospfd::OspfShow;
use crate::proto::*;
use crate::route::{pick, view, Line, Queued, Room, RouteShow, Slot, Stream, TableJob, STALLED};
use crate::settled::{self, Progress};
use rbird_cli::command::{
    Command, ExportMode as Ex, MplsSym, Reload, ShowRoute, SymClass, SymTab, TableArg, Which,
};
use rbird_cli::fmt::{pattern_match, secs, size};
use rbird_cli::session::Input;
use rbird_cli::{COMMIT, OWN_VERSION, VERSION};
use rbird_conf::{Config, Symbol, TimeFormat};
use rbird_core::*;
use rbird_rib::{ChannelStats, Fence, Query, Store, Totals};
use rbird_sys::{log, Token};
use std::collections::{HashSet, VecDeque};
use std::sync::mpsc::channel;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// 等内核线程回答多久(微秒)。
const KERNEL_ANSWER: i64 = 500_000;

/// 改动还没处理完,先等着的命令。
pub struct Held {
    c: Command,
    at: BTime,
    /// 等第几次改动处理完。
    pub change: u64,
}

impl Held {
    /// 分片忙不过来:看状态的等将近一秒就照答,查路由的等两秒。
    fn due(&self) -> i64 {
        let route = matches!(self.c, Command::ShowRoute(_));
        self.at.0 + if route { 2_000_000 } else { 900_000 }
    }
}

/// 等改动处理完的线程,全程序最多一个。
///
/// 分片一直不动时它也一直等着,每改一次、查一次就另起一个的话会越积越多。所以有一个在等时,后来的只记下
/// 最新的那次:晚的等到了,早的一定也做完了,中间的不必各等一遍。
pub struct Waiter<F = Fence> {
    busy: bool,
    /// 等到第几次为止已经有着落。
    upto: u64,
    next: Option<(u64, F)>,
}
impl<F> Default for Waiter<F> {
    fn default() -> Self {
        Self {
            busy: false,
            upto: 0,
            next: None,
        }
    }
}
impl<F> Waiter<F> {
    /// 要等第 `n` 次改动。返回现在就该起线程去等的;正有一个在等,或者已经有人等这一次,就没有。
    fn ask(&mut self, n: u64, fence: impl FnOnce() -> F) -> Option<(u64, F)> {
        if self.upto >= n {
            return None;
        }
        self.upto = n;
        // 栅栏现在就设,不等前一个回来再设:之后才来的更新不该算在里面
        let x = (n, fence());
        if self.busy {
            self.next = Some(x);
            return None;
        }
        self.busy = true;
        Some(x)
    }
    /// 在等的那个回来了。返回接着该等的。
    pub fn done(&mut self) -> Option<(u64, F)> {
        let x = self.next.take();
        self.busy = x.is_some();
        x
    }
    /// 线程起不来:没有人在等了,下次再试。
    fn failed(&mut self) {
        *self = Self::default();
    }
}

/// 等着知道内核还欠多少。
pub struct KernelAsk {
    seq: u64,
    until: BTime,
    /// 是 `wait` 到时没等到,不是单纯查看。
    late: bool,
}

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

/// 配置里的符号,加上途中生成的会话(动态邻居):它们的名字也能用在命令里。
struct Syms<'a>(&'a Config, &'a [Proto]);
/// 途中生成、还没要删的会话叫这个名字的。
fn spawned<'a>(l: &'a [Proto], name: &str) -> Option<&'a Proto> {
    l.iter()
        .find(|p| *p.name == *name && p.conf.child.is_some() && p.reconfiguring.is_none())
}
impl SymTab for Syms<'_> {
    fn mpls_domains(&self) -> usize {
        self.0.mpls_domains.len()
    }
    fn mpls(&self, name: &str) -> Option<MplsSym> {
        match self.0.symbols.get(name)? {
            Symbol::MplsDomain(d) => Some(MplsSym::Domain(*d as usize)),
            Symbol::MplsRange(d, r) => Some(MplsSym::Range(*d as usize, *r as usize)),
            _ => None,
        }
    }
    fn class(&self, name: &str) -> Option<SymClass> {
        let s = self.0.symbols.get(name).map(class);
        s.or_else(|| spawned(self.1, name).map(|_| SymClass::Proto))
    }
    fn net_const(&self, name: &str) -> Option<(Net, bool)> {
        use rbird_conf::lang::net::FNet;
        use rbird_conf::lang::value::Value;
        match self.0.constant(name)? {
            Value::Ip(ip) => Some((Net::host(rbird_conf::lang::net::from_v6(*ip)), true)),
            Value::Net(n) => match &**n {
                FNet::Core(n) => Some((*n, false)),
                FNet::Flow(f) => Some(((**f).clone().into_net()?.0, false)),
                _ => None,
            },
            _ => None,
        }
    }
    fn is_keyword(&self, w: &str) -> bool {
        rbird_conf::is_keyword(w)
    }
    /// 占不占着都行:表里有的由表占着;编号不重用,没人用的规则放手以后也查不到别的头上。
    fn flow(&self, text: &str) -> Result<(Net, usize), String> {
        let (f, used) = rbird_conf::cli::parse_flow(self.0, text).map_err(|e| e.msg)?;
        let (net, _) = f.into_net().ok_or("Too many flowspec rules")?;
        Ok((net, used))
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
            if !self.clients.accept(&self.r, t) {
                self.after(T_ACCEPT, 1_000_000);
            }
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
        loop {
            let mut ran = false;
            let ids: Vec<u64> = self.clients.list.keys().copied().collect();
            for id in ids {
                while let Some(i) = self.clients.advance(&self.r, id) {
                    let from = BTime::now();
                    let what = self.execute(id, i);
                    self.drain();
                    self.took(from, what);
                    ran = true;
                }
            }
            // 一条命令可能让前面已经看过的连接也有了要送的
            if !ran {
                return;
            }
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

    /// 返回固定的命令名([`Command::name`]),收到的原文不往外传。
    fn execute(&mut self, id: u64, i: Input) -> &'static str {
        const INVALID: &str = "invalid command";
        let mut o = Out::default();
        let mut what = INVALID;
        match i {
            Input::TooLong => o.end(9000, "Command too long"),
            Input::Line(l) => {
                let cfg = self.cfg.clone();
                let c = rbird_cli::parse(&l, &Syms(&cfg, &self.protos));
                what = c.as_ref().map_or(INVALID, Command::name);
                // 日志能经 `echo` 转给别的客户端,只读的也行,所以也只写命令名
                if self.cfg.cli_debug > 1 {
                    log!(Trace, "CLI: {what}");
                }
                match c {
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
        what
    }

    /// BIRD 是同步的:`configure`、`disable` 答完,马上 `show route` 看到的就是新结果。
    /// 这里主线程的改动要分片去做,查询又走加急道会越过它们,所以改动之后的第一次查询
    /// 先等一等,等到那些改动都进了表。等待在别的线程里,主线程照常工作;最多等两秒。
    fn hold(&mut self, id: u64, c: Command) {
        let change = self.changed;
        if let Some(x) = self.clients.list.get_mut(&id) {
            x.s.busy = true;
            x.held = Some(Held {
                c,
                at: BTime::now(),
                change,
            });
        }
        // 只等此刻之前提交的和它们引出的后果。不能等分片全闲下来:会话一重开就要给它完整下发
        // 整张表(`export none` 也要走一遍来计数),与查什么无关,却要多等一两秒
        let rib = self.rib.clone();
        if let Some(x) = self.waiter.ask(change, || rib.fence()) {
            self.wait_for(x);
        }
        self.settle_timer();
    }

    /// 起线程去等,等到了送回 [`Msg::Settled`](crate::msg::Msg::Settled)。
    pub fn wait_for(&mut self, (change, fence): (u64, Fence)) {
        let mb = self.r.mailbox();
        let r = std::thread::Builder::new()
            .name("settle".into())
            .spawn(move || {
                while !fence.wait(std::time::Duration::from_secs(10)) {}
                let m = crate::msg::Msg::Settled(change);
                let _ = mb.send_wait(rbird_sys::Lane::Control, m);
            });
        if r.is_err() {
            self.waiter.failed();
            self.release_held(|h| h.change <= change);
        }
    }

    fn settle_timer(&mut self) {
        let held = self.clients.list.values().filter_map(|c| c.held.as_ref());
        if let Some(t) = held.map(Held::due).min() {
            self.after(T_SETTLE, (t - BTime::now().0).max(0));
        }
    }

    pub fn settle_late(&mut self) {
        let now = BTime::now().0;
        self.release_held(|h| h.due() <= now);
        self.settle_timer();
    }

    pub fn release_held(&mut self, which: impl Fn(&Held) -> bool) {
        let mut go: Vec<_> = self
            .clients
            .list
            .iter_mut()
            .filter_map(|(id, x)| {
                let h = x.held.take_if(|h| which(h))?;
                x.s.busy = false;
                Some((h.at, *id, h.c))
            })
            .collect();
        go.sort_by_key(|h| (h.0, h.1));
        for (_, id, c) in go {
            let mut o = Out::default();
            self.query(id, c, &mut o);
            self.write(id, o);
        }
    }

    fn command(&mut self, id: u64, c: Command, o: &mut Out) {
        let reads = matches!(
            c,
            // eval 里的 roa_check 查的也是表,而且快照由后台线程发布
            Command::ShowRoute(_) | Command::ShowProtocols { all: true, .. } | Command::Eval(_)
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
            Command::ShowKernel { wait: None } => self.ask_kernel(id, false),
            Command::ShowKernel { wait: Some(n) } => self.wait_kernel(id, n, o),
            Command::ShowProtocols { which, all } => self.show_protocols(id, &which, all, o),
            Command::ShowInterfaces { summary } => self.show_interfaces(summary, o),
            Command::ShowRoute(q) => {
                self.query += 1;
                if let Some(c) = self.clients.list.get_mut(&id) {
                    c.s.busy = true;
                    c.queued = Some(Queued { seq: self.query, q });
                }
                self.start_queries();
            }
            Command::ShowSymbols { class: want, name } => {
                if let Some(n) = name {
                    if let Some(s) = self.cfg.symbols.get(n.as_str()) {
                        o.end(1010, format!("{n:<8}\t{}", s.class_name()));
                    } else if spawned(&self.protos, &n).is_some() {
                        o.end(1010, format!("{n:<8}\tprotocol"));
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
            Command::ShowMplsRanges(only) => {
                for l in self.domains.show(only) {
                    o.more(1026, l);
                }
                o.end(0, "");
            }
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
                if let Some(e) = self.txn.refused() {
                    return o.end(8011, e);
                }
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
                if let Some(e) = self.txn.refused() {
                    return o.end(8011, e);
                }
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
                if let Some(e) = self.txn.refused() {
                    return o.end(8011, e);
                }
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
            Command::Mrtdump(w, mask) => self.each(&w, o, |d, id, _| {
                if let Some(p) = d.proto(id) {
                    p.mrtdump = mask;
                }
                d.retap(id);
            }),
            Command::MrtDump(a) => self.mrt_dump(id, &a, o),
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
            Command::Eval(t) => {
                match rbird_conf::cli::eval(&self.cfg, &t, || self.rib.filter_env()) {
                    Ok(s) => o.end(23, s),
                    // 具体原因官方只写进日志
                    Err(e) if e.msg.starts_with("runtime error") => {
                        let why = e.msg.rsplit_once(" (").map_or(&*e.msg, |x| x.1);
                        log!(Err, "filters, {}", why.trim_end_matches(')'));
                        o.end(8008, "runtime error");
                    }
                    Err(e) => o.end(9001, e.msg),
                }
            }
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
        o.more(1000, format!("rbird {OWN_VERSION} ({COMMIT})"));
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
        // 手工打开了才会有;没打开时与 BIRD 一字不差
        if self.overload.may_lose() {
            let v = self.missing();
            let n: u64 = v.iter().map(|x| u64::from(x.1)).sum();
            let part = |c| {
                self.rib
                    .channel_stats(c)
                    .is_some_and(|s| s.missing_partial > 0)
            };
            let part = v.iter().any(|x| part(x.0));
            let least = if part { "at least " } else { "" };
            let unsure = self.all_unsure().len();
            o.more(
                1011,
                match n {
                    0 if unsure > 0 => format!(
                        "Routes were sent again in {unsure} channels, completeness is NOT CONFIRMED"
                    ),
                    0 => crate::core::MAY_LOSE.to_string(),
                    n => format!(
                        "Routing tables are INCOMPLETE: {least}{n} routes missing in {} channels",
                        v.len()
                    ),
                },
            );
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
    fn show_load(&mut self, o: &mut Out) {
        let stall = std::mem::take(&mut self.stall);
        crate::overload::refresh(self.limits_pressure());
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
        row(
            "Longest stall:",
            match stall.0 {
                0 => "none since last asked".into(),
                us => format!("{} ms ({}) since last asked", us / 1000, stall.1),
            },
        );
        row(
            "Kernel backlog:",
            match self.backlog.age(BTime::now()) {
                None => "none".into(),
                Some(us) => format!("{} routes, oldest {} ms", self.backlog.pending(), us / 1000),
            },
        );
        let p = &crate::ospfd::PENDING;
        let get = |v: &std::sync::atomic::AtomicUsize| v.load(std::sync::atomic::Ordering::Relaxed);
        row(
            "OSPF pending:",
            format!(
                "peak {} bytes, {} for one neighbor; {} LSAs dropped, {} repeated; replies peak {} bytes",
                get(&p.peak),
                get(&p.neigh_peak),
                p.dropped.load(std::sync::atomic::Ordering::Relaxed),
                p.repeated.load(std::sync::atomic::Ordering::Relaxed),
                get(&p.reply_peak)
            ),
        );
        let waiting = self.clients.list.values().filter(|c| c.queued.is_some());
        row(
            "Queries:",
            format!(
                "{} running, {} waiting",
                self.running.total(),
                waiting.count()
            ),
        );
        if self.recheck_waiting() {
            let kept = size(self.rib.recheck_bytes() as u64);
            row(
                "ROA recheck:",
                format!("waiting, about {} kept", kept.trim()),
            );
        }
        row("Route updates:", format!("{} waiting", self.rib.backlog()));
        // 三样都问真正用到它们的地方,不在这里另算
        row("Conservative:", self.conserve.text(BTime::now()));
        let read = crate::overload::reading(self.limits_pressure(), false).0;
        row("Read size:", format!("{} KB", read >> 10));
        let (slow, batches) = self.rib.pacing();
        row("Feed pace:", format!("1/{slow}"));
        row("Feed batches:", batches.to_string());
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
        for (c, k) in self.missing() {
            if let Some((p, n)) = self.find_channel(c) {
                let k = self.missing_text(c, k);
                row("Incomplete:", format!("{}.{n}, {k} routes missing", p.name));
            }
        }
        for c in self.all_unsure() {
            if let Some((p, n)) = self.find_channel(c) {
                row(
                    "Not confirmed:",
                    format!("{}.{n}, sent again without an end mark", p.name),
                );
            }
        }
        o.end(0, "");
    }

    /// 问内核线程现在还欠多少。它可能正等着别的进程放开内核锁,所以主线程不等:
    /// 半秒没回答就用上一次的数,并照实写出落后。
    fn ask_kernel(&mut self, id: u64, late: bool) {
        self.kernel_seq += 1;
        let until = BTime(BTime::now().0 + KERNEL_ANSWER);
        if let Some(c) = self.clients.list.get_mut(&id) {
            c.s.busy = true;
            c.ask = Some(KernelAsk {
                seq: self.kernel_seq,
                until,
                late,
            });
        }
        let m = crate::krt::KrtMsg::Progress(self.kernel_seq);
        match self.krt.try_send(rbird_sys::Lane::Control, m) {
            Ok(()) => self.kernel_timer(),
            Err(_) => self.after(T_KERNEL, 0),
        }
    }

    /// 定到最早该答的那一个;后来的不能把前面的往后推。
    fn kernel_timer(&mut self) {
        let asks = self.clients.list.values().filter_map(|c| c.ask.as_ref());
        if let Some(t) = asks.map(|a| a.until.0).min() {
            self.after(T_KERNEL, (t - BTime::now().0).max(0));
        }
    }

    pub fn kernel_progress(&mut self, seq: u64, v: Vec<(ProtoId, Progress)>) {
        self.kernel_last = v;
        self.answer_kernel(|a| a.seq <= seq, false);
    }

    pub fn kernel_silent(&mut self) {
        let now = BTime::now();
        self.answer_kernel(|a| a.until <= now, true);
        self.kernel_timer();
    }

    /// `stuck`:内核线程没有回答,数是旧的。
    fn answer_kernel(&mut self, which: impl Fn(&KernelAsk) -> bool, stuck: bool) {
        let go: Vec<_> = self
            .clients
            .list
            .iter_mut()
            .filter_map(|(id, c)| {
                let a = c.ask.take_if(|a| which(a))?;
                c.s.busy = false;
                Some((*id, a.late))
            })
            .collect();
        let mut v = self.kernel_last.clone();
        if stuck {
            let age = self.backlog.age(BTime::now()).unwrap_or(KERNEL_ANSWER);
            for (_, p) in &mut v {
                // 卡着的时候又来了多少不知道,至少不能说写完了
                p.pending = p.pending.max(1);
                p.oldest = p.oldest.max(age);
            }
        }
        for (id, late) in go {
            let mut o = Out::default();
            match late {
                true => self.kernel_late(&v, &mut o),
                false => self.show_kernel(&v, &mut o),
            }
            self.write(id, o);
        }
    }

    fn show_kernel(&self, v: &[(ProtoId, Progress)], o: &mut Out) {
        for p in &self.protos {
            let rbird_conf::ProtoKind::Kernel(k) = &p.conf.kind else {
                continue;
            };
            let head = format!("{:<10} table {:<10}", p.name, k.table_id);
            let line = match v.iter().find(|x| x.0 == p.id).map(|x| x.1) {
                Some(x) if p.state == ProtoState::Up => {
                    let s = if x.pending == 0 { "synced" } else { "behind" };
                    let wait = match x.pending {
                        0 => String::new(),
                        _ => format!(" oldest {} ms", x.oldest / 1000),
                    };
                    let (n, f) = (x.pending, x.failed);
                    format!("{head} {s:<7} pending {n} failed {f}{wait}")
                }
                // 起来了却不在名单里:刚起来,上一次的数里还没有它
                None if p.state == ProtoState::Up => {
                    format!("{head} behind  pending 1 failed 0 oldest 0 ms")
                }
                _ => format!("{head} down"),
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
        let Some(c) = self.clients.list.get_mut(&id) else {
            return;
        };
        if c.wait.take().is_none() {
            return;
        }
        let Some(v) = r else {
            // 没等到:去问现在还欠多少
            return self.ask_kernel(id, true);
        };
        c.s.busy = false;
        let mut o = Out::default();
        match v.iter().map(|x| x.1.failed).sum::<usize>() {
            0 => o.end(32, "Kernel routes are up to date"),
            n => o.end(8013, format!("Kernel refused some routes, failed {n}")),
        }
        self.write(id, o);
    }

    /// 到时没写完。没走完就是没走完,数出来是 0 也不能当作写完。
    fn kernel_late(&self, v: &[(ProtoId, Progress)], o: &mut Out) {
        let sum = |f: fn(&Progress) -> usize| v.iter().map(|x| f(&x.1)).sum::<usize>();
        let pending = (sum(|p| p.pending) + self.rib.backlog()).max(1);
        let failed = match sum(|p| p.failed) {
            0 => String::new(),
            n => format!(", failed {n}"),
        };
        o.end(
            8012,
            format!("Kernel routes are not up to date, pending {pending}{failed}"),
        );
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
        for (t, name) in [
            (NetType::Roa4, "roa4"),
            (NetType::Roa6, "roa6"),
            (NetType::Aspa, "aspa"),
        ] {
            match p.conf.channels.iter().find(|c| c.net_type == t) {
                Some(c) => self.show_channel(p, c, table, o),
                None => o.more(1006, format!("  No {name} channel")),
            }
        }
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
        let lost = self.rib.channel_stats(c.id).map_or(0, |s| s.missing_routes);
        if lost > 0 {
            let lost = self.missing_text(c.id, lost);
            o.more(
                1006,
                format!("    Missing routes: {lost} (refused or dropped under memory pressure)"),
            );
        }
        let recheck = self.rib.recheck_report(c.id).unwrap_or_default();
        if !recheck.waiting && recheck.missed() > 0 {
            // 一直留着:这些可能判错了,要等对端重发
            o.more(
                1006,
                format!("    ROA recheck:    done, {} not checked", recheck.missed()),
            );
        }
        if let Some(r) = Some(recheck).filter(|r| r.waiting) {
            let (kept, lost) = (r.kept[0] + r.kept[1], r.lost[0] + r.lost[1]);
            o.more(
                1006,
                format!("    ROA recheck:    waiting for the first full load, {kept} kept, {lost} not kept"),
            );
        }
        if self.unsure(c.id) {
            o.more(
                1006,
                "    Missing routes: 0 (sent again without an end mark, NOT CONFIRMED)",
            );
        }
        limit(o, "Receive limit:", &c.rx_limit, hit.0);
        limit(o, "Import limit:", &c.in_limit, hit.1);
        if self.rib.export_unchecked(c.id) {
            limit_as(o, "Export limit:", &c.out_limit, " [NOT CHECKED YET]");
        } else {
            limit(o, "Export limit:", &c.out_limit, hit.2);
        }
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
                // 停了之后路由表里没有这个通道了,官方还显示停之前到没到过
                .map(|c| {
                    let (hit, id) = (c.hit, c.id);
                    let down = (hit[0], hit[1], hit[2]);
                    self.rib.limit_state(id).unwrap_or(down)
                })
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
        self.hits.void(id);
        let Some(p) = self.proto(id) else { return };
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
        self.hits.void(id);
        let Some(p) = self.proto(id) else { return };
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
        self.hits.void(id);
        let Some(p) = self.proto(id) else { return };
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
        let (import, export) = (dir != Reload::Out, dir != Reload::In);
        let pipe = matches!(p.driver, Driver::Pipe);
        let what = vec![(import, export); p.conf.channels.len()];
        self.cmd_requests(id, import, export);
        if !pipe {
            self.reload(id, &what);
        }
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
            // 只换跟踪标志,不会引起重载,也不复位上限
            let _ = self.rib.reconfigure_channel(n, false);
        }
    }

    /// 会话要不要旁听:没有 `mrtdump` 文件时听了也没处写。
    pub fn retap(&self, id: ProtoId) {
        let p = self.protos.iter().find(|p| p.id == id);
        if let Some(p) = p.filter(|p| matches!(p.driver, Driver::Bgp)) {
            self.bgp.send(id, BgpMsg::Tap(id, self.tap_mask(p.mrtdump)));
        }
    }
    pub fn tap_mask(&self, mask: u32) -> u32 {
        if self.cfg.mrtdump_file.is_some() {
            mask
        } else {
            0
        }
    }

    /// 写文件要的对端表:没停的 BGP 会话。
    fn mrt_peers(&self) -> Vec<crate::mrt::Peer> {
        let live = |p: &&Proto| matches!(p.driver, Driver::Bgp) && p.state != ProtoState::Down;
        let list: Vec<_> = self.protos.iter().filter(live).collect();
        let mut asked = Vec::new();
        for p in &list {
            let (tx, rx) = channel();
            self.bgp.send(p.id, BgpMsg::Info(p.id, tx));
            asked.push((p.id, rx));
        }
        let info = |(id, rx): (
            ProtoId,
            std::sync::mpsc::Receiver<(rbird_bgp::BgpInfo, String)>,
        )| {
            let i = rx.recv_timeout(Duration::from_secs(1)).ok()?.0;
            Some(crate::mrt::Peer {
                proto: id,
                id: i.up.as_ref().map_or(RouterId(0), |u| u.neighbor_id),
                asn: i.neighbor_as,
                ip: match i.neighbor {
                    rbird_bgp::NeighborInfo::Address(a, _) => Some(a),
                    rbird_bgp::NeighborInfo::Range(_) => None,
                },
            })
        };
        asked.into_iter().filter_map(info).collect()
    }

    fn mrt_dump(&mut self, id: u64, a: &rbird_cli::command::MrtDump, o: &mut Out) {
        let cfg = self.cfg.clone();
        let tables = match (&a.table, &a.pattern) {
            (Some(n), _) => match cfg.table_by_name(n) {
                Some(t) => rbird_conf::MrtTables::One(t.id),
                None => return o.end(9001, "Table name required"),
            },
            (None, Some(p)) => rbird_conf::MrtTables::Match(p.clone()),
            (None, None) => return o.end(9001, "Table not specified"),
        };
        let Some(filename) = a.to.clone() else {
            return o.end(9001, "File not specified");
        };
        let filter = match &a.filter {
            None => None,
            Some(t) => match rbird_conf::cli::parse_filter(&cfg, t) {
                Ok(f) => Some(rbird_filter::compile_program(&f.program, f.id)),
                Err(e) => return o.end(9001, e.msg),
            },
        };
        let cancel: Arc<std::sync::atomic::AtomicBool> = Arc::default();
        let d = crate::mrt::Dump {
            rib: self.rib.clone(),
            tables: crate::mrt::pick(&cfg, &tables),
            filter,
            filename,
            always_add_path: false,
            peers: self.mrt_peers(),
            router_id: self.router_id,
            cancel: cancel.clone(),
        };
        match d.spawn(crate::mrt::Who::Client(id), self.r.mailbox()) {
            Err(e) => o.end(8009, format!("Cannot start a thread: {e}")),
            Ok(()) => {
                if let Some(c) = self.clients.list.get_mut(&id) {
                    c.s.busy = true;
                    c.dump = Some(crate::clients::Stop(cancel));
                }
            }
        }
    }

    pub fn mrt_done(&mut self, who: crate::mrt::Who, errors: Vec<String>) {
        match who {
            crate::mrt::Who::Client(id) => {
                let Some(c) = self.clients.list.get_mut(&id) else {
                    return;
                };
                c.dump = None;
                c.s.busy = false;
                let mut o = Out::default();
                for e in errors {
                    o.more(8009, e);
                }
                o.end(0, "");
                self.write(id, o);
            }
            crate::mrt::Who::Proto(id, _) => {
                let Some(p) = self.proto(id) else { return };
                if let Driver::Mrt(run) = &mut p.driver {
                    *run = None;
                }
                if p.debug & rbird_conf::debug::EVENTS != 0 {
                    log!(Trace, "{}: RIB table dump done", p.name);
                }
                if p.state == ProtoState::Stop {
                    self.set_state(id, ProtoState::Down);
                }
            }
        }
    }

    /// `protocol mrt` 到点了。
    pub fn mrt_timer(&mut self, id: ProtoId) {
        let Some(p) = self.protos.iter().find(|p| p.id == id) else {
            return;
        };
        let (rbird_conf::ProtoKind::Mrt(k), ProtoState::Up) = (&p.conf.kind, p.state) else {
            return;
        };
        let period = i64::from(k.period) * 1_000_000;
        self.r
            .timers
            .set(crate::core::mrt_timer(id), BTime(BTime::now().0 + period));
        if matches!(p.driver, Driver::Mrt(Some(_))) {
            log!(
                Warn,
                "{}: Earlier RIB table dump still not finished, skipping next one",
                p.name
            );
            return;
        }
        if p.debug & rbird_conf::debug::EVENTS != 0 {
            log!(Trace, "{}: RIB table dump started", p.name);
        }
        let filter = match crate::core::filter(&p.conf.all, k.filter) {
            rbird_rib::FilterSpec::Accept => None,
            rbird_rib::FilterSpec::Filter(f) => Some(f),
            rbird_rib::FilterSpec::Reject => {
                Some(rbird_filter::compile(&p.conf.all, k.filter) as Arc<dyn RouteFilter>)
            }
        };
        let cancel: Arc<std::sync::atomic::AtomicBool> = Arc::default();
        let d = crate::mrt::Dump {
            rib: self.rib.clone(),
            tables: crate::mrt::pick(&self.cfg, &k.tables),
            filter,
            filename: k.filename.clone(),
            always_add_path: k.always_add_path,
            peers: self.mrt_peers(),
            router_id: self.router_id,
            cancel: cancel.clone(),
        };
        let who = crate::mrt::Who::Proto(id, p.name.clone());
        match d.spawn(who, self.r.mailbox()) {
            Err(e) => log!(Err, "{}: Cannot start a thread: {e}", p.name),
            Ok(()) => {
                if let Some(p) = self.proto(id) {
                    p.driver = Driver::Mrt(Some(cancel));
                }
            }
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
                    (named, explicit) = (false, true);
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
        if a.indirect {
            (named, explicit) = (false, false);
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

        let single = single(&a);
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

    /// 有空位就开始排着的查询,先来的先。
    pub fn start_queries(&mut self) {
        // 每种名额各看各的:单个前缀的不等翻大表的,主控制口的不等受限口的
        for single in [true, false] {
            for restricted in [false, true] {
                self.start_kind(Slot { single, restricted });
            }
        }
    }

    fn start_kind(&mut self, slot: Slot) {
        loop {
            let first = self
                .clients
                .list
                .iter()
                .filter_map(|(id, c)| Some((c.queued.as_ref()?, c.s.restricted, *id)))
                .filter(|(q, r, _)| single(&q.q) == slot.single && *r == slot.restricted)
                .map(|(q, _, id)| (q.seq, id))
                .min();
            let Some((_, id)) = first else { return };
            let room = self.running.room(slot);
            if room != Room::Yes {
                // 名额全被不收输出的占着时,不能让排队的永远等下去
                self.clients
                    .evict_stalled(&self.r, slot, room, &self.running, STALLED);
                self.after(T_QUERY, 1_000_000);
                return;
            }
            let Some(c) = self.clients.list.get_mut(&id) else {
                return;
            };
            let Some(q) = c.queued.take() else { return };
            let f = c.tf.as_ref().unwrap_or(&self.cfg.timeformat.route).clone();
            let r = match self.start_route(*q.q) {
                Err(e) => Err((9001, e)),
                Ok(s) => {
                    let main = self.r.mailbox();
                    Stream::spawn(s, id, q.seq, slot, main, move |t| show_time(&f, t))
                        .map_err(|e| (8009, format!("Cannot start the query: {e}")))
                }
            };
            let Some(c) = self.clients.list.get_mut(&id) else {
                return;
            };
            match r {
                Ok(s) => {
                    c.cont = Some(s);
                    self.running.take(slot);
                }
                Err((code, e)) => {
                    c.s.busy = false;
                    c.s.reply(code, &e);
                }
            }
        }
    }

    pub fn query_ended(&mut self, s: Slot) {
        self.running.give(s);
        self.start_queries();
    }

    pub fn rows(&mut self, id: u64, query: u64, lines: Vec<Line>, last: Option<Line>) {
        let Some(c) = self.clients.list.get_mut(&id) else {
            return;
        };
        let Some(s) = c.cont.as_mut().filter(|s| s.query == query) else {
            return;
        };
        let stale = !Arc::ptr_eq(&s.cfg, &self.cfg);
        let last = match stale {
            true => Some(Line(8004, "Stopped due to reconfiguration".into())),
            false => {
                for l in &lines {
                    c.s.more(l.0, &l.1);
                }
                last
            }
        };
        match last {
            Some(l) => {
                c.cont = None;
                c.s.busy = false;
                c.s.reply(l.0, &l.1);
            }
            None => {
                s.owed += 1;
                s.blocked = s.blocked.or(Some(BTime::now()));
                // 查询还没完,不会有下一条命令
                let _ = self.clients.advance(&self.r, id);
            }
        }
    }
}

/// 只看一个前缀的。
fn single(a: &ShowRoute) -> bool {
    a.addr.is_some() && a.addr_mode != rbird_cli::command::AddrMode::In
}

fn limit(o: &mut Out, name: &str, l: &rbird_conf::Limit, hit: bool) {
    limit_as(o, name, l, if hit { " [HIT]" } else { "" });
}

fn limit_as(o: &mut Out, name: &str, l: &rbird_conf::Limit, h: &str) {
    use rbird_conf::LimitAction as A;
    let act = match l.action {
        A::None => return,
        A::Warn => "warn",
        A::Block => "block",
        A::Restart => "restart",
        A::Disable => "disable",
    };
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

#[cfg(test)]
mod tests {
    use super::Waiter;

    /// 前一个还没回来时不管又改了几次,都不再起线程;回来以后只接着等最新的那次。
    #[test]
    fn at_most_one_waits_at_a_time() {
        let mut w = Waiter::<u64>::default();
        assert_eq!(w.ask(1, || 10), Some((1, 10)));
        assert_eq!(w.ask(1, || panic!("已经有人等这一次")), None);
        for n in 2..1000 {
            assert_eq!(w.ask(n, || n * 10), None);
            assert_eq!(w.ask(n, || panic!("已经有人等这一次")), None);
        }
        assert_eq!(w.done(), Some((999, 9990)));
        // 又在等了:还是不起新的
        assert_eq!(w.ask(1000, || 1), None);
        assert_eq!(w.done(), Some((1000, 1)));
        assert_eq!(w.done(), None);
        assert_eq!(w.ask(1000, || panic!("等过了")), None);
        assert_eq!(w.ask(1001, || 2), Some((1001, 2)));
        // 线程没起来:同一次改动下回还要能再试
        w.failed();
        assert_eq!(w.ask(1001, || 3), Some((1001, 3)));
    }
}
