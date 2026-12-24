//! 动态邻居(`neighbor range`):有新的对端连进来就照原协议生成一个会话(`bgp_spawn`)。
//!
//! 与官方相同:生成的会话不会因为断开而消失,它自己会重连;重配置时照新的配置原地换,换不了就删掉,
//! 对端重连时再生成。编号从 [`rbird_conf::SPAWNED_IDS`] 起,与配置里的协议分开。

use crate::core::Daemon;
use crate::listen::Arrival;
use crate::proto::{Conf, Proto};
use rbird_conf::{Config, ProtoKind, SPAWNED_IDS};
use rbird_core::{ChannelId, ProtoId, ProtoState};
use rbird_sys::log;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

#[derive(Default)]
pub struct Children {
    /// 最多生成多少个。
    pub max: usize,
    /// 每个协议上次用到的序号;重配置后从头数。
    pub counters: HashMap<Arc<str>, u32>,
    /// 到了上限,已经写过日志。
    full: bool,
}

impl Children {
    pub fn new(max: usize) -> Self {
        Self {
            max,
            ..Default::default()
        }
    }
}

/// 没用过的最小号。
fn free(used: &HashSet<u32>) -> impl Iterator<Item = u32> + '_ {
    (SPAWNED_IDS..).filter(|i| !used.contains(i))
}

impl Daemon {
    /// 这个生成的会话在 `new` 里该是什么样;不是生成的、原协议没有了,为 `None`。
    pub fn child_conf(&self, new: &Arc<Config>, p: &Proto) -> Option<Conf> {
        let child = p.conf.child.as_ref()?;
        // 新配置里有了同名的协议,让给它
        if new.symbols.contains_key(&*p.name) {
            return None;
        }
        let at = new.protos.iter().position(|n| n.name == child.parent)?;
        let parent = Conf::new(new, at);
        // 多出来的通道没有编号可用:反正有增减就换不了,只能删掉重来
        let odd = || ChannelId(u32::MAX);
        Some(parent.spawn(p.id, p.name.clone(), child.remote, &p.conf.channels, odd))
    }

    fn child_name(&mut self, parent: &Arc<str>, stem: &str, digits: usize) -> Arc<str> {
        let mut n = self.children.counters.get(parent).copied().unwrap_or(0);
        let name = loop {
            n += 1;
            let name = format!("{stem}{n:0digits$}");
            let taken = self.cfg.symbols.contains_key(name.as_str())
                || self.protos.iter().any(|p| *p.name == *name);
            if !taken {
                break name;
            }
        };
        self.children.counters.insert(parent.clone(), n);
        name.into()
    }

    /// `parent` 收下了一条没见过的对端的连接。
    pub fn spawn_child(&mut self, parent: ProtoId, a: Box<Arrival>) {
        let remote = a.what.remote;
        let Some(p) = self.protos.iter().find(|p| p.id == parent) else {
            return;
        };
        // 通知在路上时原协议可能已经停了、换了
        let ProtoKind::Bgp(b) = &p.conf.kind else {
            return;
        };
        let running = matches!(p.state, ProtoState::Start | ProtoState::Up);
        if !running || p.reconfiguring.is_some() || b.remote_range.is_none() || self.shutting_down {
            return;
        }
        let kids = || self.protos.iter().filter(|p| p.conf.child.is_some());
        // 同一个对端接连来了两条:头一条已经生成了会话,这条丢掉,对端会重连
        let twin = |k: &Proto| {
            k.conf.remote() == Some(remote)
                && k.conf.child.as_ref().is_some_and(|c| c.parent == p.name)
        };
        if kids().any(twin) {
            return;
        }
        if kids().count() >= self.children.max {
            if !self.children.full {
                let n = self.children.max;
                log!(
                    Warn,
                    "{}: Connection from {remote} refused, already {n} dynamic neighbors (dynamic-neighbors in rbird.limits)",
                    p.name
                );
            }
            self.children.full = true;
            return;
        }
        let protos: HashSet<u32> = self.protos.iter().map(|p| p.id.0).collect();
        let chans: HashSet<u32> = self
            .protos
            .iter()
            .flat_map(|p| &p.chans)
            .map(|c| c.id.0)
            .collect();
        let conf = p.conf.clone();
        let (parent, stem, digits) = (
            p.name.clone(),
            b.dynamic_name.clone(),
            b.dynamic_name_digits as usize,
        );
        self.children.full = false;
        let name = self.child_name(&parent, &stem, digits);
        let Some(id) = free(&protos).next().map(ProtoId) else {
            return;
        };
        let mut ids = free(&chans).map(ChannelId);
        let conf = conf.spawn(id, name, remote, &[], || {
            ids.next().unwrap_or(ChannelId(u32::MAX))
        });
        let mut child = self.build(conf);
        child.arrival = Some(a);
        self.protos.push(child);
        self.rethink(id);
        self.drain();
    }
}
