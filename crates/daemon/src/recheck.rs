//! 起动后首次 ROA 收齐时,在本机把之前判过的路由重判一次。怎么留、怎么重判在路由表那边(`rbird_rib` 的
//! `recheck.rs`),这里管几时重判、几时不再等。
//!
//! 内存放不下、没留住的重判不了:等 ROA 收齐、本机重判完,再请对端整张重发一遍([`Resync`]),一次只请一个通道。
//!
//! 只认起动时配置里就有的来源,每张表各算各的;通道用到几张表的,等这几张都定了才重判。

use crate::bgp::BgpMsg;
use crate::core::{filter, session_index, Daemon, T_RECHECK};
use crate::msg::Msg;
use rbird_bgp::{ResendRefused, Resent};
use rbird_conf::{Config, ProtoKind};
use rbird_core::*;
use rbird_rib::RecheckReport;
use rbird_sys::log::Level;
use rbird_sys::{log, Lane};
use std::time::Duration;

const SECOND: i64 = 1_000_000;
/// 从起动算,这么久还有路由在等没收齐的表,就写告警;之后每隔 [`AGAIN`] 再提醒一次。照样留着等,一条也不先撤:
/// 过滤器可以写成"甲表判无效、乙表又没判有效才拒",乙表没收齐时照它撤,该留的也撤了,之后还放不回来。
/// 一张表有几个来源的也要全部收齐:后一个才放行的路由,先撤了同样放不回来。
/// 内存不够时另有办法提前收掉。
const LONG: i64 = 300 * SECOND;
const AGAIN: i64 = 3600 * SECOND;
/// 平滑重启恢复时,别的都好了,为重判最多再等这么久。
const RECOVERY: i64 = 10 * SECOND;

/// 一张首次还没收齐的 ROA 表。
struct Filling {
    table: TableId,
    name: String,
    /// 往里灌的,和收齐了没有。
    sources: Vec<(ProtoId, bool)>,
    /// 不再等了,正等着已经收下的都生效。
    ending: bool,
}

/// 请了这么久还请不成(对端上一遍一直不说发完了),就出声并硬请。
const STUCK: i64 = 600 * SECOND;
/// 会话说收完了,路由表那边最多再等这么久;还没还清就是这一遍不算数。
const SETTLE: i64 = 60 * SECOND;

/// 收齐以后还有没重判的通道,排着队请对端重发。整张重收要占处理器和内存,一次只做一个。
///
/// 收齐之前不排:那时重收,还是拿不全的 ROA 判。还欠几条以路由表那边记的为准,这里不清:只有对端标明头尾、
/// 在收齐之后整张发过一遍,那边才会清零。
#[derive(Debug, Default)]
pub struct Resync {
    queue: Vec<Waiting>,
    now: Option<Asked>,
    /// 收齐后的结果已经写过日志的。
    told: Vec<ChannelId>,
}

/// 排着队的。
#[derive(Debug)]
struct Waiting {
    c: ChannelId,
    /// 去请过、对端上一遍还没发完的,从几时起这样。
    busy: Option<i64>,
    /// 这之前不请。请过、没还清的隔一阵再来,免得一直在整表重收。
    after: i64,
}

/// 正在重收的。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Asked {
    c: ChannelId,
    /// 同 [`Waiting::busy`]。
    since: Option<i64>,
    /// 会话那边收完的时刻;等路由表那边也处理到。
    done: Option<i64>,
}

impl Resync {
    fn ask(&mut self, c: ChannelId, busy: Option<i64>, after: i64) {
        let has = self.queue.iter().any(|x| x.c == c) || self.now.is_some_and(|n| n.c == c);
        if !has {
            self.queue.push(Waiting { c, busy, after });
        }
    }
    fn busy(&self) -> bool {
        !self.queue.is_empty() || self.now.is_some()
    }
    /// 该轮到谁,要不要硬请。`free`:现在做得起;`owes`:还欠不欠,不欠的去掉;`up`:会话在不在,
    /// 不在的接着排,回来了再说。
    fn next(
        &mut self,
        now: i64,
        free: bool,
        owes: impl Fn(ChannelId) -> bool,
        up: impl Fn(ChannelId) -> bool,
    ) -> Option<(ChannelId, bool)> {
        self.queue.retain(|x| owes(x.c));
        // 断过的从头算:新会话的头一遍刚开始
        self.queue
            .iter_mut()
            .filter(|x| !up(x.c))
            .for_each(|x| x.busy = None);
        if !free || self.now.is_some() {
            return None;
        }
        let i = (self.queue.iter()).position(|x| up(x.c) && now >= x.after)?;
        let Waiting { c, busy: since, .. } = self.queue.remove(i);
        self.now = Some(Asked {
            c,
            since,
            done: None,
        });
        Some((c, since.is_some_and(|t| now - t >= STUCK)))
    }
}

#[derive(Default)]
pub struct Recheck {
    pub resync: Resync,
    since: BTime,
    tables: Vec<Filling>,
    /// 收齐了、还没看清掉过几条 ROA 的来源,见 [`Daemon::report_swept`]。
    loaded: Vec<ProtoId>,
    /// 上次告警说还有路由在等的时刻。
    warned: Option<i64>,
    /// 平滑重启恢复为它最多等到几时;头一次问才定。
    held: Option<i64>,
}

impl Recheck {
    /// 哪几张表收齐了,该判了。`alive`:这个来源还在不在(配置里删掉、停用了的不用再等)。
    fn ready(&mut self, alive: impl Fn(ProtoId) -> bool) -> Vec<TableId> {
        let mut out = Vec::new();
        for f in self.tables.iter_mut().filter(|f| !f.ending) {
            f.sources.retain(|s| s.1 || alive(s.0));
            if f.sources.iter().all(|s| s.1) {
                f.ending = true;
                out.push(f.table);
            }
        }
        out
    }

    /// 平滑重启恢复只差重判了,还等不等:从头一次问起最多等 [`RECOVERY`]。只管恢复几时结束,不会因此去判。
    fn hold(&mut self, now: i64) -> bool {
        now < *self.held.get_or_insert(now + RECOVERY)
    }
}

/// BGP 通道的导入过滤器要等哪几张 ROA 表;会自动重判的(开了 `import table`)、不许重判的(`rpki reload off`)不算。
///
/// 常见的写法是一个函数里按 v4、v6 分别查两张表,两边的通道都调它。拿路由自己的前缀去查另一族的表,永远是
/// "未知",不用等;拿别的前缀去查的照等。
pub fn tables(c: &Config, ch: &rbird_conf::ChannelConfig) -> Vec<TableId> {
    let on = ch.rpki_reload && ch.bgp.as_ref().is_some_and(|b| !b.import_table);
    match on {
        true => {
            let ty = |t: TableId| c.tables.iter().find(|x| x.id == t).map(|x| x.net_type);
            let own = ty(ch.table);
            let elsewhere = c.program.roa_elsewhere(ch.in_filter);
            let other = |t: TableId| {
                matches!(
                    (own, ty(t)),
                    (Some(NetType::Ip4), Some(NetType::Roa6))
                        | (Some(NetType::Ip6), Some(NetType::Roa4))
                )
            };
            let mut v = filter(c, ch.in_filter).roa_tables().to_vec();
            v.retain(|t| elsewhere.contains(t) || !other(*t));
            v
        }
        false => Vec::new(),
    }
}

impl Daemon {
    /// 要在建 BGP 会话之前调。
    pub fn recheck_boot(&mut self, c: &Config) {
        let bgp = |p: &&rbird_conf::ProtoConfig| matches!(p.kind, ProtoKind::Bgp(_));
        let used = c.protos.iter().filter(bgp).flat_map(|p| &p.channels);
        let used: Vec<TableId> = used.flat_map(|ch| tables(c, ch)).collect();
        self.recheck.since = BTime::now();
        for t in c.tables.iter().filter(|t| used.contains(&t.id)) {
            let feeds = |p: &&rbird_conf::ProtoConfig| {
                matches!(p.kind, ProtoKind::Rpki(_))
                    && !p.disabled
                    && p.channels.iter().any(|ch| ch.table == t.id)
            };
            let sources: Vec<_> = (c.protos.iter().filter(feeds))
                .map(|p| (p.id, false))
                .collect();
            if sources.is_empty() {
                continue;
            }
            self.rib.set_roa_filling(t.id, true);
            self.recheck.tables.push(Filling {
                table: t.id,
                name: t.name.to_string(),
                sources,
                ending: false,
            });
        }
        if !self.recheck.tables.is_empty() {
            self.after(T_RECHECK, SECOND);
        }
    }

    /// 某个来源头一次收齐,而且都已经往路由表送完了。
    pub fn roa_loaded(&mut self, id: ProtoId) {
        let mine = |f: &Filling| f.sources.iter().any(|s| s.0 == id);
        if self.recheck.tables.iter().any(mine) {
            self.recheck.loaded.push(id);
        }
        for f in &mut self.recheck.tables {
            for s in f.sources.iter_mut().filter(|s| s.0 == id) {
                s.1 = true;
            }
        }
        self.recheck_step();
    }

    /// 等着的时候每秒看一次。
    pub fn recheck_step(&mut self) {
        let now = BTime::now().0;
        let on: Vec<_> = (self.protos.iter())
            .filter(|p| !p.disabled)
            .map(|p| p.id)
            .collect();
        let ready = self.recheck.ready(|id| on.contains(&id));
        self.warn_waiting(now);
        for t in ready {
            self.roa_settle(t);
        }
        // 内存紧张时要提前重判一部分,没有新路由的会话自己不会醒
        let (memory, _) = self.limits_pressure().parts();
        if memory >= PressureLevel::High && self.rib.recheck_bytes() > 0 {
            self.bgp.broadcast(|| BgpMsg::Recheck);
        }
        self.resync_step(memory);
        if self.recheck_waiting() || self.recheck.resync.busy() {
            self.after(T_RECHECK, SECOND);
        }
        // 可能一条都不用重判,也可能恢复等它等到头了
        self.gr_check();
    }

    /// 起动很久了还有路由在等:哪个通道、几条、等哪张表、那张表的来源怎么样。
    fn warn_waiting(&mut self, now: i64) {
        let quiet = match self.recheck.warned {
            Some(t) => now - t < AGAIN,
            None => now - self.recheck.since.0 < LONG,
        };
        if quiet {
            return;
        }
        for p in &self.protos {
            for c in &p.conf.channels {
                let Some((left, lost)) = self.rib.recheck_report(c.id).and_then(|r| unjudged(&r))
                else {
                    continue;
                };
                let need = tables(&p.conf.all, c);
                let wait: Vec<_> = (self.recheck.tables.iter())
                    .filter(|f| need.contains(&f.table) && !f.ending)
                    .map(|f| {
                        let of = |s: &(ProtoId, bool)| {
                            let p = self.protos.iter().find(|p| p.id == s.0 && !s.1)?;
                            Some(format!("{} is {}", p.name, p.state.as_str()))
                        };
                        let from: Vec<_> = f.sources.iter().filter_map(of).collect();
                        format!("{} ({})", f.name, from.join(", "))
                    })
                    .collect();
                if wait.is_empty() {
                    continue;
                }
                self.recheck.warned = Some(now);
                log!(
                    Warn,
                    "{}.{}: {left} routes are still waiting to be checked again, no complete ROA set in {}. Fix that source or disable it, or run \"reload in {}\" to have the peer send them again{}",
                    p.name,
                    c.name,
                    wait.join(", "),
                    p.name,
                    match lost {
                        0 => String::new(),
                        n => format!(
                            ". {n} of them were not kept, only that can have them checked"
                        ),
                    }
                );
            }
        }
    }

    /// 等收下的都生效。在别的线程里等,主线程照常工作。
    fn roa_settle(&mut self, t: TableId) {
        let (rib, main) = (self.rib.clone(), self.r.mailbox());
        let wait = move || {
            if !rib.fence().wait(Duration::from_secs(10)) {
                log!(
                    Warn,
                    "The first ROAs are still being processed, routes are checked again now"
                );
            }
            let _ = main.send_wait(Lane::Control, Msg::RoaSettled(t));
        };
        let th = std::thread::Builder::new().name("recheck".into());
        if let Err(e) = th.spawn(wait) {
            log!(Err, "Cannot start a thread: {e}");
            self.roa_settled(t);
        }
    }

    pub fn roa_settled(&mut self, t: TableId) {
        self.recheck.tables.retain(|f| f.table != t);
        self.rib.set_roa_filling(t, false);
        self.report_swept();
        let left = |t: &TableId| self.recheck.tables.iter().any(|f| f.table == *t);
        let mut ids = Vec::new();
        // 要等 ROA、现在等齐了的,和各自的名字
        let mut full = Vec::new();
        for p in &self.protos {
            for c in &p.conf.channels {
                let need = tables(&p.conf.all, c);
                if !need.iter().any(left) {
                    ids.push(c.id);
                    if !need.is_empty() && !p.disabled {
                        full.push((c.id, format!("{}.{}", p.name, c.name)));
                    }
                }
            }
        }
        let r = self.rib.recheck_now(|c| ids.contains(&c));
        if r.any {
            self.bgp.broadcast(|| BgpMsg::Recheck);
        }
        for (c, name) in full {
            if self.recheck.resync.told.contains(&c) {
                continue;
            }
            self.recheck.resync.told.push(c);
            // 要重判的做完了会报。一条都不用重判的也说一声,不然分不清是没有还是漏了;会话可能还没建立
            let r = self.rib.recheck_report(c).unwrap_or_default();
            if !r.waiting && r.done + r.missed() == 0 {
                log!(
                    Info,
                    "{name}: No routes to check again after the first ROA load"
                );
            }
        }
        for c in r.early {
            // 做完那时已经报过一次;之后又收下的,现在才数得全
            self.report_recheck(c, true);
            self.ask_resync(c);
        }
        self.after(T_RECHECK, SECOND);
    }

    /// 头一次收齐之前换过服务器、或者断开重来过:先前那半份里有、后来没有再说起的 ROA,收齐时清掉了。
    /// 靠它们判成有效的路由当时没有留(以为首次灌表只加不减),不会重判。说不出是哪几条,只能照实报,由人决定
    /// 要不要请对端重发:全表重发在小机器上太重,不自动做。
    fn report_swept(&mut self) {
        let left = |id: &ProtoId| {
            let mine = |f: &Filling| f.sources.iter().any(|s| s.0 == *id);
            self.recheck.tables.iter().any(mine)
        };
        let (wait, done): (Vec<_>, Vec<_>) = std::mem::take(&mut self.recheck.loaded)
            .into_iter()
            .partition(left);
        self.recheck.loaded = wait;
        for p in self.protos.iter().filter(|p| done.contains(&p.id)) {
            let count = |ty: NetType| -> u32 {
                let of = |c: &&rbird_conf::ChannelConfig| {
                    self.rib.table(c.table).is_some_and(|t| t.net_type == ty)
                };
                let c = p.conf.channels.iter().filter(of);
                c.map(|c| self.rib.swept(c.id)).sum()
            };
            let (v4, v6) = (count(NetType::Roa4), count(NetType::Roa6));
            if v4 + v6 > 0 {
                log!(
                    Warn,
                    "{}: {v4} IPv4 and {v6} IPv6 ROAs received before the first complete load were dropped by it. Routes accepted as valid because of them were not checked again and may still be there; \"reload in\" on each upstream session removes them",
                    p.name
                );
            }
        }
    }

    /// 一个通道重判完了。
    pub fn rechecked(&mut self, id: ChannelId) {
        self.report_recheck(id, false);
        self.ask_resync(id);
        self.gr_check();
    }

    /// `late`:内存危急时已经提前做完、报过了,这次只补说没重判的。
    fn report_recheck(&self, id: ChannelId, late: bool) {
        let Some(r) = self.rib.recheck_report(id) else {
            return;
        };
        let of = |p: &crate::proto::Proto| {
            let c = p.conf.channels.iter().find(|c| c.id == id)?;
            Some(format!("{}.{}", p.name, c.name))
        };
        let missed = r.missed();
        if late && missed == 0 {
            return;
        }
        if let Some(name) = self.protos.iter().find_map(of) {
            let level = if missed > 0 { Level::Warn } else { Level::Info };
            if late {
                log!(
                    Warn,
                    "{name}: Memory was too low to keep routes until the first ROA load, {missed} not checked again"
                );
                return;
            }
            rbird_sys::log::write(
                level,
                format_args!(
                    "{name}: Checked {} routes again after the first ROA load: {} now rejected, {} now accepted, {missed} not checked",
                    r.done, r.changed[0], r.changed[1]
                ),
            );
        }
    }

    fn channel_name(&self, id: ChannelId) -> Option<String> {
        self.find_channel(id)
            .map(|(p, c)| format!("{}.{c}", p.name))
    }

    /// 有没重判的就排队。内存危急时提前做完的,那时 ROA 还没收齐,不排;收齐时会再来一次。
    fn ask_resync(&mut self, id: ChannelId) {
        let wait = |t: &TableId| self.recheck.tables.iter().any(|f| f.table == *t);
        let full = |p: &crate::proto::Proto| {
            let c = p.conf.channels.iter().find(|c| c.id == id)?;
            Some(!tables(&p.conf.all, c).iter().any(wait))
        };
        let missed = self.rib.recheck_report(id).map_or(0, |r| r.missed());
        if missed > 0 && self.protos.iter().find_map(full) == Some(true) {
            self.recheck.resync.ask(id, None, 0);
            self.after(T_RECHECK, SECOND);
        }
    }

    fn owed(&self, c: ChannelId) -> u32 {
        self.rib.recheck_report(c).map_or(0, |r| r.missed())
    }

    /// 每秒看一次:内存不高、没有别的整张重收在做、平滑重启恢复也结束了,才请下一个。
    fn resync_step(&mut self, memory: PressureLevel) {
        let now = BTime::now().0;
        // 通道让重配置去掉了,不会再有结果
        let rib = &self.rib;
        let exists = |n: &Asked| rib.recheck_report(n.c).is_some();
        self.recheck.resync.now = self.recheck.resync.now.filter(exists);
        if let Some(Asked {
            c, done: Some(at), ..
        }) = self.recheck.resync.now
        {
            // 收下的还排着队,路由表那边处理到结尾才清零
            let owed = self.owed(c);
            if owed > 0 && now - at < SETTLE {
                return;
            }
            self.recheck.resync.now = None;
            self.report_resent(c, owed, "were not confirmed by it", true);
            self.recheck.resync.ask(c, None, now + AGAIN);
        }
        let free = memory < PressureLevel::High && !self.overload.taking() && !self.gr_recovering();
        let at = |c: ChannelId| {
            self.protos.iter().find_map(|p| {
                let up = |x: &crate::proto::Chan| x.id == c && x.state == ChannelState::Up;
                p.chans.iter().any(up).then_some(())?;
                Some((p.id, session_index(p, c)?))
            })
        };
        let owes = |c| rib.recheck_report(c).is_some_and(|r| r.missed() > 0);
        let up = |c| at(c).is_some();
        let Some((c, force)) = self.recheck.resync.next(now, free, owes, up) else {
            return;
        };
        let Some((id, i)) = at(c) else {
            return;
        };
        if force {
            log!(
                Warn,
                "{}: The peer has still not finished sending its routes, {} are not checked yet. Asking it to send them again anyway",
                self.channel_name(c).unwrap_or_default(),
                self.owed(c)
            );
        }
        self.bgp.send(id, BgpMsg::Resend(id, i, force));
    }

    /// 一个通道重收过了:不欠了,或者为什么还欠着。
    fn report_resent(&self, c: ChannelId, owed: u32, why: &str, again: bool) {
        let name = self.channel_name(c).unwrap_or_default();
        let proto = name.split('.').next().unwrap_or_default();
        match owed {
            0 => log!(
                Info,
                "{name}: All routes were sent again and checked against the full ROA set"
            ),
            n => log!(
                Warn,
                "{name}: The peer was asked to send its routes again, but {n} routes not checked after the first ROA load {why}. Run \"reload in {proto}\" to try again{}",
                if again {
                    ", or wait: it will be asked again in an hour"
                } else {
                    ""
                }
            ),
        }
    }

    /// 请对端重发的结果。
    pub fn resent(&mut self, c: ChannelId, r: Result<Resent, ResendRefused>) {
        let now = BTime::now().0;
        self.after(T_RECHECK, SECOND);
        let Some(asked) = self.recheck.resync.now.filter(|n| n.c == c) else {
            return;
        };
        let why = match r {
            Ok(Resent::Done) => {
                self.recheck.resync.now = Some(Asked {
                    done: Some(now),
                    ..asked
                });
                return;
            }
            Ok(Resent::Unmarked) => {
                "may not have been among them, the peer does not mark where they end: NOT CONFIRMED"
            }
            Ok(Resent::Mixed) => "cannot be told from an earlier refresh it never finished",
            Ok(Resent::Timeout) => "were not all received in time",
            Err(ResendRefused::NoRefresh) => {
                self.recheck.resync.now = None;
                log!(
                    Warn,
                    "{}: The peer cannot send its routes again (no route refresh), {} not checked after the first ROA load stay as they are until the session restarts",
                    self.channel_name(c).unwrap_or_default(),
                    self.owed(c)
                );
                return;
            }
            // 这一遍没做成,还欠着:排回去。断了的会话回来后整张发过,路由表那边会清零,轮到时就不用请了
            Ok(Resent::Closed | Resent::Shed) | Err(ResendRefused::NotEstablished) => {
                self.recheck.resync.now = None;
                self.recheck.resync.ask(c, None, 0);
                return;
            }
            // 接着等,等的时刻不重新算;硬请过的从头算,免得每秒请一次
            Err(ResendRefused::Busy) => {
                let since = asked.since.filter(|t| now - t < STUCK).unwrap_or(now);
                self.recheck.resync.now = None;
                self.recheck.resync.ask(c, Some(since), 0);
                return;
            }
        };
        self.recheck.resync.now = None;
        // 不标头尾的再请也确认不了
        let again = r != Ok(Resent::Unmarked);
        self.report_resent(c, self.owed(c), why, again);
        if again {
            self.recheck.resync.ask(c, None, now + AGAIN);
        }
    }

    pub fn recheck_waiting(&self) -> bool {
        !self.recheck.tables.is_empty() || self.rib.rechecking()
    }

    /// 平滑重启恢复可以结束了,只差重判:恢复期里内核一条都不写,等它做完,判错的就不会写进去。返回真是要等。
    /// 不动恢复自己的时限:重判之后还要等路由表处理完(`gr_check()`),时限改短了会来不及。
    pub fn hold_recovery(&mut self) -> bool {
        let writes_later = |p: &crate::proto::Proto| matches!(&p.conf.kind, ProtoKind::Kernel(k) if k.graceful_restart);
        self.recheck_waiting()
            && self.protos.iter().any(writes_later)
            && self.recheck.hold(BTime::now().0)
    }
}

/// 还在等的通道:一共几条没判,其中几条因为内存紧没留住。没有的为 `None`。
fn unjudged(r: &RecheckReport) -> Option<(u32, u32)> {
    let lost = r.lost[0] + r.lost[1];
    let all = r.kept[0] + r.kept[1] + lost;
    (r.waiting && all > 0).then_some((all, lost))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 内存放不下、一条都没留住的也在等,一样要告警;等完了的、没有路由的不用。
    #[test]
    fn routes_not_kept_are_waiting_too() {
        let r = |on, kept, lost| {
            unjudged(&RecheckReport {
                waiting: on,
                kept,
                lost,
                ..Default::default()
            })
        };
        assert_eq!(r(true, [2, 1], [0, 0]), Some((3, 0)));
        assert_eq!(r(true, [0, 0], [200, 100]), Some((300, 300)));
        assert_eq!(r(true, [5, 0], [0, 7]), Some((12, 7)));
        assert_eq!(r(true, [0, 0], [0, 0]), None);
        assert_eq!(r(false, [0, 0], [200, 100]), None);
    }

    /// 一次只请一个,做不起时不请;不欠的去掉;断着的接着排,不许悄悄没了;很久请不成的硬请一次。
    #[test]
    fn channels_are_asked_one_at_a_time() {
        let c = ChannelId;
        let all = |_| true;
        let mut r = Resync::default();
        assert!(!r.busy() && r.next(0, true, all, all).is_none());
        for i in [1, 2, 2, 3, 4] {
            r.ask(c(i), None, 0);
        }
        // 内存高、别处在整张重收、平滑重启没恢复完
        assert_eq!(r.next(1, false, all, all), None);
        assert_eq!(r.next(1, true, all, all), Some((c(1), false)));
        r.ask(c(1), None, 0);
        for _ in 0..9 {
            assert_eq!(r.next(1, true, all, all), None, "前一个还没收完");
        }
        r.now = None;
        // 2 不欠了,3 断着
        let owes = |x| x != c(2);
        assert_eq!(r.next(1, true, owes, |x| x != c(3)), Some((c(4), false)));
        r.now = None;
        assert_eq!(r.next(1, true, all, |_| false), None);
        assert!(r.busy(), "断着的还排着");
        // 等内存、等别处再久也不算请不成
        assert_eq!(r.next(9 * STUCK, true, all, all), Some((c(3), false)));
        // 对端上一遍一直不说发完了
        for (at, force) in [(STUCK - 1, false), (STUCK, true)] {
            r.now = None;
            r.ask(c(3), Some(0), 0);
            assert_eq!(r.next(at, true, all, all), Some((c(3), force)));
        }
        // 中间断过的重新算
        r.now = None;
        r.ask(c(3), Some(0), 0);
        assert_eq!(r.next(STUCK, true, all, |_| false), None);
        assert_eq!(r.next(STUCK, true, all, all), Some((c(3), false)));
        // 没还清的隔一阵再请,不是不请了;不挡着别的
        r.now = None;
        r.ask(c(3), None, AGAIN);
        r.ask(c(6), None, 0);
        assert_eq!(r.next(AGAIN - 1, true, all, all), Some((c(6), false)));
        r.now = None;
        assert_eq!(r.next(AGAIN - 1, true, all, all), None);
        assert_eq!(r.next(AGAIN, true, all, all), Some((c(3), false)));
        r.now = None;
        r.ask(c(5), None, 0);
        assert_eq!(r.next(1, false, |_| false, all), None);
        assert!(!r.busy());
    }

    fn waiting(t: u32, sources: &[u32]) -> Filling {
        Filling {
            table: TableId(t),
            name: format!("t{t}"),
            sources: sources.iter().map(|p| (ProtoId(*p), false)).collect(),
            ending: false,
        }
    }

    /// 一张表的来源都收齐才判;停用了的不等。判过的不再判。
    #[test]
    fn every_source_has_to_be_complete() {
        let mut r = Recheck {
            tables: vec![waiting(1, &[1, 2]), waiting(2, &[1])],
            ..Default::default()
        };
        assert_eq!(r.ready(|_| true), []);
        r.tables[0].sources[0].1 = true;
        r.tables[1].sources[0].1 = true;
        assert_eq!(r.ready(|_| true), [TableId(2)]);
        assert_eq!(r.ready(|_| true), []);
        // 第二个来源停用了
        assert_eq!(r.ready(|p| p != ProtoId(2)), [TableId(1)]);
        assert_eq!(r.ready(|_| true), []);
        // 收齐过的停用了,不影响还在等的
        r.tables = vec![waiting(3, &[1, 2])];
        r.tables[0].sources[0].1 = true;
        assert_eq!(r.ready(|p| p != ProtoId(1)), []);
        r.tables[0].sources[1].1 = true;
        assert_eq!(r.ready(|_| true), [TableId(3)]);
    }

    /// 平滑重启恢复最多为它多等 10 秒,只等一次;等到了时候也不会因此去判。
    #[test]
    fn ending_the_recovery_does_not_judge() {
        let mut r = Recheck {
            tables: vec![waiting(1, &[1])],
            ..Default::default()
        };
        assert!(r.hold(5 * SECOND) && r.hold(14 * SECOND));
        assert!(!r.hold(15 * SECOND) && !r.hold(16 * SECOND));
        assert_eq!(r.ready(|_| true), []);
        assert!(!r.tables[0].ending);
    }

    /// v4、v6 通道共用一个过滤器时各等各的;拿写死的前缀去查的、认不出来的照等。
    #[test]
    fn only_tables_that_can_change_the_answer_are_waited_for() {
        let one = |check: &str| {
            let text = format!(
                "router id 192.0.2.1;
                roa4 table r4; roa6 table r6; roa4 table s4;
                protocol device {{ }}
                function deep() -> bool {{ {check} }}
                filter f {{ if deep() then reject; accept; }}
                protocol bgp b {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501;
                    ipv4 {{ import filter f; export none; }}; ipv6 {{ import filter f; export none; }}; }}"
            );
            let c = rbird_conf::parse_text("t", text.as_str(), None).unwrap();
            let name = |t: TableId| {
                c.tables
                    .iter()
                    .find(|x| x.id == t)
                    .unwrap()
                    .name
                    .to_string()
            };
            let b = c.protos.iter().find(|p| &*p.name == "b").unwrap();
            let of = |k: usize| -> Vec<String> {
                tables(&c, &b.channels[k]).into_iter().map(name).collect()
            };
            (of(0).join(" "), of(1).join(" "))
        };
        let want = |a: &str, b: &str| (a.to_string(), b.to_string());
        let own = "case net.type { NET_IP4: return roa_check(r4, net, bgp_path.last) = ROA_INVALID;
            NET_IP6: return roa_check(r6, net, bgp_path.last) = ROA_INVALID; } return false;";
        assert_eq!(one(own), want("r4", "r6"));
        let two = "return roa_check(r4) = ROA_INVALID && roa_check(s4) != ROA_VALID;";
        assert_eq!(one(two), want("r4 s4", ""));
        let fixed = "return roa_check(r6, 2001:db8::/32, 64501) = ROA_VALID && roa_check(r4) = ROA_INVALID;";
        assert_eq!(one(fixed), want("r6 r4", "r6"));
        // 同一张表两种查法都有
        let both =
            "return roa_check(r6) = ROA_INVALID || roa_check(r6, 2001:db8::/32, 1) = ROA_VALID;";
        assert_eq!(one(both), want("r6", "r6"));
        let var = "prefix p; p = net; return roa_check(r6, p, 1) = ROA_INVALID;";
        assert_eq!(one(var), want("r6", "r6"));
    }
}
