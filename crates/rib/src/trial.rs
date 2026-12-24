//! 试算:换一套出方向规则,现有宣告会怎么变。只读,不碰表、统计和已宣告的记录。

use crate::api::*;
use crate::channel::ChannelShared;
use crate::env::RibEnv;
use crate::export::{OutRules, OutVerdict};
use crate::query::{NetView, Pick, Scan, ScanReply, Store};
use crate::rib::Inner;
use crate::shard::Urgent;
use crate::sync::lock;
use rbird_core::*;
use std::collections::BTreeMap;
use std::sync::mpsc::channel;
use std::sync::Arc;

/// 一个通道的试算请求。`new` 从 `Rib::channel_config` 复制一份再改。
#[derive(Clone)]
pub struct Trial {
    pub channel: ChannelId,
    pub new: ChannelConfig,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum TrialKind {
    Withdrawn,
    Changed,
    Added,
}

#[derive(Clone, Debug)]
pub struct TrialResult {
    pub channel: ChannelId,
    /// 现在实际宣告着多少条。
    pub now: u64,
    pub added: u64,
    pub withdrawn: u64,
    /// 前后都宣告,但属性不同。
    pub changed: u64,
    /// 最多 [`SAMPLES`] 条,撤销的优先,其次是变化的。
    pub sample: Vec<(Net, TrialKind)>,
    /// 全部前缀都算过了。到期限、压力大、通道不在、正在退出时为假,数字只是已算到的部分。
    pub complete: bool,
}

pub const SAMPLES: usize = 20;

impl TrialResult {
    pub(crate) fn empty(channel: ChannelId) -> Self {
        Self {
            channel,
            now: 0,
            added: 0,
            withdrawn: 0,
            changed: 0,
            sample: Vec::new(),
            complete: false,
        }
    }
    fn note(&mut self, net: Net, kind: TrialKind) {
        *match kind {
            TrialKind::Added => &mut self.added,
            TrialKind::Withdrawn => &mut self.withdrawn,
            TrialKind::Changed => &mut self.changed,
        } += 1;
        let i = self.sample.partition_point(|x| x.1 <= kind);
        if i < SAMPLES {
            self.sample.insert(i, (net, kind));
            self.sample.truncate(SAMPLES);
        }
    }
}

/// 一套规则算出来的宣告:来源 → 属性。`Any` 模式按来源分,其余模式键都是 0。
type Out = BTreeMap<u32, Arc<RouteAttrs>>;

fn outcome(cfg: &ChannelConfig, env: &RibEnv, n: &NetView) -> Out {
    let rules = OutRules {
        cfg,
        env,
        silent: true,
    };
    let mut out = Out::new();
    for (i, f) in n.routes.iter().enumerate() {
        let mut r = f.route.clone();
        let pass = rules.run(&mut r);
        match (cfg.mode, pass) {
            (ExportMode::Any, OutVerdict::Pass) => {
                out.insert(r.src.global, r.attrs);
            }
            (ExportMode::Any, _) => {}
            (ExportMode::Accepted, OutVerdict::Pass) => {
                out.insert(0, r.attrs);
                break;
            }
            (ExportMode::Accepted, _) => {}
            // 其余两种只看最优的一条
            (mode, pass) => {
                if let OutVerdict::Pass = pass {
                    if let ExportMode::Merged(limit) = mode {
                        let rest = n.routes[i + 1..].iter().filter(|x| x.mergable);
                        rules.merge(&mut r, rest.map(|x| x.route.clone()), limit);
                    }
                    out.insert(0, r.attrs);
                }
                break;
            }
        }
    }
    out
}

/// 扩展属性的 `FRESH` 之类只在过滤途中有意义,比较前去掉。
fn same(a: &RouteAttrs, b: &RouteAttrs) -> bool {
    let clean = |a: &RouteAttrs| {
        let mut a = a.clone();
        a.ext.normalize();
        a
    };
    a == b || clean(a) == clean(b)
}

fn one_net(
    res: &mut TrialResult,
    ch: &ChannelShared,
    old: &ChannelConfig,
    t: &Trial,
    env: &RibEnv,
    n: &NetView,
) {
    // 实际宣告着哪些,以记录为准
    let had: Vec<u32> = {
        let g = lock(&ch.sent);
        match old.mode {
            ExportMode::Any => g
                .sources(old.mode, n.shard, n.id)
                .iter()
                .map(|s| s.global)
                .collect(),
            ExportMode::Accepted => g
                .sources(old.mode, n.shard, n.id)
                .iter()
                .map(|_| 0)
                .collect(),
            _ if g.single(n.shard, n.id) => vec![0],
            _ => Vec::new(),
        }
    };
    let new = outcome(&t.new, env, n);
    // 宣告出去的属性没有存;用现在的规则重算一遍当作"现在的样子"
    let cur = if had.is_empty() {
        Out::new()
    } else {
        outcome(old, env, n)
    };
    res.now += had.len() as u64;
    for k in &had {
        match (cur.get(k), new.get(k)) {
            (_, None) => res.note(n.net, TrialKind::Withdrawn),
            (Some(a), Some(b)) if same(a, b) => {}
            _ => res.note(n.net, TrialKind::Changed),
        }
    }
    for _ in new.keys().filter(|k| !had.contains(k)) {
        res.note(n.net, TrialKind::Added);
    }
}

fn one_channel(rib: &Arc<Inner>, t: &Trial, deadline: BTime) -> TrialResult {
    let mut res = TrialResult::empty(t.channel);
    let env = RibEnv::new(rib.clone());
    for shard in 0..rib.shards.len() {
        let mut at = 0;
        loop {
            // 每批都重看:通道可能中途关了
            let Some(ch) = rib.channel(t.channel) else {
                return res;
            };
            if BTime::now() >= deadline || rib.pressure.level() >= PressureLevel::High {
                return res;
            }
            let old = ch.cfg();
            let (to, rx) = channel();
            rib.shards[shard].push_urgent(Urgent::Scan(Scan {
                table: old.table,
                pick: Pick::Within(None),
                at,
                max: 256,
                proto: None,
                primary: false,
                filtered: false,
                count_only: false,
                store: Store::Table,
                base: false,
                to,
            }));
            // 正在退出时对方不会答复,通道断开
            let Ok(ScanReply { nets, next, .. }) = rx.recv() else {
                return res;
            };
            for n in &nets {
                one_net(&mut res, &ch, &old, t, &env, n);
            }
            match next {
                Some(n) => at = n,
                None => break,
            }
        }
    }
    res.complete = true;
    res
}

pub(crate) fn run(rib: &Arc<Inner>, jobs: &[Trial], deadline: BTime) -> Vec<TrialResult> {
    jobs.iter().map(|t| one_channel(rib, t, deadline)).collect()
}
