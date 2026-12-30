//! 计划的影响列表(设计文档 6.1):应用这份配置会动到什么。只看不改。

use crate::core::{filter, needs_restart, Daemon};
use crate::msg::Msg;
use crate::proto::*;
use rbird_conf::diff::{filter_same, proto_diff, ProtoDiff};
use rbird_conf::{Config, ProtoKind, Symbol};
use rbird_core::*;
use rbird_rib::{Trial, TrialResult};
use rbird_sys::{log, Lane};
use std::sync::Arc;

/// 等试算结果的那条 `configure plan`。
pub struct Waiting {
    pub client: u64,
    pub plan: u64,
    lines: Vec<String>,
    /// 试算的通道和显示用的名字。
    names: Vec<(ChannelId, String)>,
}

/// 自己往路由表里放路由的协议。
fn is_local(k: &ProtoKind) -> bool {
    match k {
        ProtoKind::Bgp(_) | ProtoKind::Device(_) => false,
        ProtoKind::Kernel(k) => k.learn != rbird_conf::KrtLearn::None,
        _ => true,
    }
}

impl Waiting {
    /// 补上试算结果。`None`:等不到结果。
    pub fn finish(self, r: Option<Vec<TrialResult>>) -> Vec<String> {
        let r = r.unwrap_or_default();
        let mut v = self.lines;
        for (id, name) in self.names {
            v.push(match r.iter().find(|x| x.channel == id) {
                Some(x) => {
                    let mut s = format!("{name}: +{} -{}", x.added, x.withdrawn);
                    if x.changed > 0 {
                        s += &format!(" ({} changed)", x.changed);
                    }
                    if !x.complete {
                        s += ", not finished";
                    }
                    s
                }
                // 没算完不等于没有变化
                None => format!("{name}: not finished"),
            });
        }
        v
    }
}

impl Daemon {
    /// 列出影响并开始试算;算完由 `Msg::Trial` 送回。
    pub fn plan_impact(&self, client: u64, plan: u64, new: &Arc<Config>, soft: bool) -> Waiting {
        let old = &self.cfg;
        let mut lines = Vec::new();
        for (name, s) in rbird_conf::cli::symbols(new) {
            let Symbol::Filter(n) = s else { continue };
            match old.symbols.get(name) {
                Some(Symbol::Filter(o)) if filter_same(new, *n, old, *o) => {}
                Some(Symbol::Filter(_)) => lines.push(format!("filter {name}: changed")),
                _ => lines.push(format!("filter {name}: added")),
            }
        }
        for (name, s) in rbird_conf::cli::symbols(old) {
            let gone = !matches!(new.symbols.get(name), Some(Symbol::Filter(_)));
            if matches!(s, Symbol::Filter(_)) && gone {
                lines.push(format!("filter {name}: removed"));
            }
        }
        let mut jobs = Vec::new();
        let mut names = Vec::new();
        // 本地路由增减了:它们对宣告的影响不在试算里
        let mut local = false;
        // 动态邻居生成的会话跟着生成它的协议走
        let children: Vec<Conf> = self
            .protos
            .iter()
            .filter_map(|p| self.child_conf(new, p))
            .collect();
        let news = (0..new.protos.len())
            .map(|i| Conf::new(new, i))
            .chain(children)
            .collect::<Vec<_>>();
        for p in &self.protos {
            if !news.iter().any(|n| n.name == p.name) {
                lines.push(format!("{}: removed", p.name));
                local |= is_local(&p.conf.kind);
            }
        }
        for n in &news {
            let is_local = is_local(&n.kind);
            let Some(p) = self.protos.iter().find(|p| p.name == n.name) else {
                lines.push(format!("{}: added", n.name));
                local |= is_local;
                continue;
            };
            let diff = match proto_diff(&p.conf.all, &p.conf, new, n) {
                // 开关拿现在实际开没开的比,中间可能用命令改过
                _ if p.disabled != n.disabled => None,
                ProtoDiff::Same => continue,
                ProtoDiff::Restart => None,
                ProtoDiff::Reconfigure { channels } => {
                    let imports: Vec<_> = channels.iter().map(|c| c.reload_in).collect();
                    let stuck = !soft && needs_restart(&p.chans, &imports);
                    (!stuck).then_some(channels)
                }
            };
            local |= is_local;
            let Some(channels) = diff else {
                let how = match (p.disabled, n.disabled) {
                    _ if n.child.is_some() => "removed",
                    (false, true) => "disabled",
                    (true, false) => "enabled",
                    (true, true) => "changed, stays disabled",
                    _ => "restart",
                };
                lines.push(format!("{}: {how}", n.name));
                continue;
            };
            lines.push(format!("{}: changed", n.name));
            if !matches!(p.driver, Driver::Bgp) {
                continue;
            }
            for (c, d) in n.channels.iter().zip(channels) {
                let name = format!("{}.{}", n.name, c.name);
                if d.reload_in {
                    lines.push(format!("{name}: import filter: not counted"));
                }
                if !d.reload_out {
                    continue;
                }
                let up = p
                    .chans
                    .iter()
                    .any(|x| x.id == c.id && x.state == ChannelState::Up);
                match self.rib.channel_config(c.id).filter(|_| up) {
                    None => lines.push(format!("{name}: session down")),
                    Some(now) => {
                        // 导出方式和协议规则是会话协商出来的,沿用,只换过滤器
                        let mut cfg = (*now).clone();
                        cfg.out_filter = filter(new, c.out_filter);
                        jobs.push(Trial {
                            channel: c.id,
                            new: cfg,
                        });
                        names.push((c.id, name));
                    }
                }
            }
        }
        if local && !names.is_empty() {
            lines.push(
                "Announcement changes below do not count routes of added, removed or changed protocols"
                    .into(),
            );
        }
        if lines.is_empty() {
            lines.push("No changes".into());
        }
        let mb = self.r.mailbox();
        let end = BTime(BTime::now().0 + self.txn.plan_time);
        let done = Box::new(move |r| {
            // 可能就在主线程里被调用,不能等;放不进去时由超时兜底
            if mb.try_send(Lane::Control, Msg::Trial(plan, r)).is_err() {
                log!(Err, "Cannot deliver the result of plan {plan}");
            }
        });
        self.rib.trial_export(jobs, end, done);
        Waiting {
            client,
            plan,
            lines,
            names,
        }
    }
}
