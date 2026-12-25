//! 起动后首次 ROA 收齐时,在本机把之前判过的路由重判一次。怎么留、怎么重判在路由表那边(`rbird_rib` 的
//! `recheck.rs`),这里管几时重判、几时不再等。
//!
//! 只认起动时配置里就有的来源,每张表各算各的;通道用到几张表的,等这几张都定了才重判。

use crate::bgp::BgpMsg;
use crate::core::{filter, Daemon, T_RECHECK};
use crate::msg::Msg;
use rbird_conf::{Config, ProtoKind};
use rbird_core::*;
use rbird_sys::log::Level;
use rbird_sys::{log, Lane};
use std::time::Duration;

const SECOND: i64 = 1_000_000;
/// 有一个来源收齐了,别的最多再等这么久:冗余的来源多半给一样的,不为连不上的一直占着内存。
const OTHERS: i64 = 10 * SECOND;
/// 从起动算,最多等这么久。
const LONGEST: i64 = 300 * SECOND;
/// 平滑重启恢复时,别的都好了,为重判最多再等这么久。
const RECOVERY: i64 = 10 * SECOND;

/// 一张首次还没收齐的 ROA 表。
struct Filling {
    table: TableId,
    name: String,
    /// 往里灌的,和收齐了没有。
    sources: Vec<(ProtoId, bool)>,
    /// 头一个收齐的时刻。
    first: Option<BTime>,
    /// 不再等了,正等着已经收下的都生效。
    ending: bool,
}

#[derive(Default)]
pub struct Recheck {
    since: BTime,
    tables: Vec<Filling>,
    /// 平滑重启恢复已经为它多等过一次。
    held: bool,
}

/// BGP 通道导入过滤器用到的 ROA 表;会自动重判的(开了 `import table`)、不许重判的(`rpki reload off`)不算。
pub fn tables(c: &Config, ch: &rbird_conf::ChannelConfig) -> Vec<TableId> {
    let on = ch.rpki_reload && ch.bgp.as_ref().is_some_and(|b| !b.import_table);
    match on {
        true => filter(c, ch.in_filter).roa_tables().to_vec(),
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
                first: None,
                ending: false,
            });
        }
        if !self.recheck.tables.is_empty() {
            self.after(T_RECHECK, SECOND);
        }
    }

    /// 某个来源头一次收齐,而且都已经往路由表送完了。
    pub fn roa_loaded(&mut self, id: ProtoId) {
        for f in &mut self.recheck.tables {
            for s in f.sources.iter_mut().filter(|s| s.0 == id) {
                s.1 = true;
                f.first.get_or_insert_with(BTime::now);
            }
        }
        self.recheck_step();
    }

    /// 等着的时候每秒看一次。
    pub fn recheck_step(&mut self) {
        let (now, since) = (BTime::now().0, self.recheck.since.0);
        let mut ready = Vec::new();
        let mut tables = std::mem::take(&mut self.recheck.tables);
        for f in tables.iter_mut().filter(|f| !f.ending) {
            // 配置里删掉、停用了的不用再等
            f.sources
                .retain(|s| s.1 || self.protos.iter().any(|p| p.id == s.0 && !p.disabled));
            let missing: Vec<&str> = (self.protos.iter())
                .filter(|p| f.sources.contains(&(p.id, false)))
                .map(|p| &*p.name)
                .collect();
            let missing = missing.join(", ");
            let name = &f.name;
            if missing.is_empty() {
            } else if f.first.is_some_and(|t| now - t.0 >= OTHERS) {
                log!(
                    Info,
                    "{name}: Not waiting for more ROAs from {missing} before checking routes again"
                );
            } else if now - since >= LONGEST {
                log!(
                    Warn,
                    "{name}: ROAs from {missing} are still incomplete after {} seconds, checking routes again with those received so far",
                    LONGEST / SECOND
                );
            } else {
                continue;
            }
            f.ending = true;
            ready.push(f.table);
        }
        self.recheck.tables = tables;
        for t in ready {
            self.roa_settle(t);
        }
        // 内存紧张时要提前重判一部分,没有新路由的会话自己不会醒
        let (memory, _) = self.limits_pressure().parts();
        if memory >= PressureLevel::High && self.rib.recheck_bytes() > 0 {
            self.bgp.broadcast(|| BgpMsg::Recheck);
        }
        match self.recheck_waiting() {
            true => self.after(T_RECHECK, SECOND),
            // 可能一条都不用重判
            false => self.gr_check(),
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
        let left = |t: &TableId| self.recheck.tables.iter().any(|f| f.table == *t);
        let mut ids = Vec::new();
        for p in &self.protos {
            for c in &p.conf.channels {
                if !tables(&p.conf.all, c).iter().any(left) {
                    ids.push(c.id);
                }
            }
        }
        let r = self.rib.recheck_now(|c| ids.contains(&c));
        if r.any {
            self.bgp.broadcast(|| BgpMsg::Recheck);
        }
        for c in r.early {
            // 做完那时已经报过一次;之后又收下的,现在才数得全
            self.report_recheck(c, true);
        }
        self.after(T_RECHECK, SECOND);
    }

    /// 一个通道重判完了。
    pub fn rechecked(&mut self, id: ChannelId) {
        self.report_recheck(id, false);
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
        if let Some(name) = self
            .protos
            .iter()
            .find_map(of)
            .filter(|_| r.done + missed > 0)
        {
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

    pub fn recheck_waiting(&self) -> bool {
        !self.recheck.tables.is_empty() || self.rib.rechecking()
    }

    /// 平滑重启恢复可以结束了,只差重判:恢复期里内核一条都不写,等它做完,判错的就不会写进去。返回真是要等。
    pub fn hold_recovery(&mut self, left: i64) -> bool {
        let writes_later = |p: &crate::proto::Proto| matches!(&p.conf.kind, ProtoKind::Kernel(k) if k.graceful_restart);
        if !self.recheck_waiting() || !self.protos.iter().any(writes_later) {
            return false;
        }
        if !std::mem::replace(&mut self.recheck.held, true) {
            // 到时不管做没做完
            self.after(crate::core::T_GR, left.min(RECOVERY));
        }
        true
    }
}
