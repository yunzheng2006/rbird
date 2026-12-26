//! 通道的共享状态:参数、统计、上限。

use crate::api::*;
use crate::export::Exported;
use crate::recheck::Recheck;
use crate::sync::Mutex;
use rbird_core::*;
use std::sync::atomic::{AtomicU32, AtomicU8, Ordering::*};
use std::sync::{Arc, PoisonError, RwLock};

const INITIAL: u8 = 0;
const ACTIVE: u8 = 1;
const BLOCKED: u8 = 2;

/// 一项上限的共享状态。计数跨分片,必须原子。
#[derive(Debug, Default)]
pub(crate) struct LimitCell {
    pub count: AtomicU32,
    state: AtomicU8,
}

impl LimitCell {
    pub fn blocked(&self) -> bool {
        self.state.load(Relaxed) == BLOCKED
    }
    pub fn hit(&self) -> bool {
        self.state.load(Relaxed) != INITIAL
    }
    pub fn reset(&self) {
        self.state.store(INITIAL, Relaxed)
    }

    /// 已有 `count` 条,又要加一条(`channel_notify_limit()`)。返回真表示挡住。
    /// `notify` 在需要通知外面时调:状态第一次变化,或者 `warn` 动作每次正好顶到上限。
    pub fn check(&self, l: Limit, count: u32, notify: impl FnOnce()) -> bool {
        if count >= l.max {
            let next = if l.action == LimitAction::Warn {
                ACTIVE
            } else {
                BLOCKED
            };
            let old = self.state.swap(next, Relaxed);
            if old == BLOCKED && next != BLOCKED {
                // 重配置前已挡住的,保持到重置
                self.state.store(BLOCKED, Relaxed);
            } else if old == INITIAL || (next == ACTIVE && count == l.max) {
                notify();
            }
        }
        self.blocked()
    }
}

pub(crate) struct ChannelShared {
    pub id: ChannelId,
    pub proto: ProtoId,
    pub class: ProtoClass,
    /// 导出订阅的编号。
    pub sub: u32,
    cfg: RwLock<Arc<ChannelConfig>>,
    /// 每次改配置加一,各线程据此刷新自己手里的那份。
    pub version: AtomicU32,
    /// 前 N 个归各分片,后两个归导入方和导出方。
    pub stats: Box<[StatCell]>,
    pub import: LimitCell,
    pub receive: LimitCell,
    pub export: LimitCell,
    pub intake: IntakeCell,
    pub recheck: Recheck,
    /// 标旧以后没有再说起、清掉了的,一共几条。
    pub swept: AtomicU32,
    /// 宣告过什么。归导出方写,`show route exported` 读。
    pub sent: Arc<Mutex<Exported>>,
    /// 这个通道的路由和属性大约占多少内存。
    pub mem: Arc<MemAccount>,
}

impl ChannelShared {
    pub fn new(
        cfg: ChannelConfig,
        class: ProtoClass,
        sub: u32,
        shards: usize,
        mem: Arc<MemAccount>,
    ) -> Self {
        Self {
            id: cfg.id,
            proto: cfg.proto,
            class,
            sub,
            cfg: RwLock::new(Arc::new(cfg)),
            version: AtomicU32::new(0),
            stats: (0..shards + 2).map(|_| StatCell::default()).collect(),
            import: LimitCell::default(),
            receive: LimitCell::default(),
            export: LimitCell::default(),
            intake: IntakeCell::default(),
            recheck: Recheck::default(),
            swept: AtomicU32::new(0),
            sent: Arc::new(Mutex::new(Exported::default())),
            mem,
        }
    }
    pub fn cfg(&self) -> Arc<ChannelConfig> {
        self.cfg
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
    pub fn set_cfg(&self, c: ChannelConfig) {
        *self.cfg.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(c);
        self.version.fetch_add(1, Release);
    }
    /// 导入方的统计格。几个导入线程可能共用,所以要用真正的原子加。
    pub fn imp(&self) -> &StatCell {
        &self.stats[self.stats.len() - 2]
    }
    /// 导出方的统计格,只有一个写者。
    pub fn exp(&self) -> &StatCell {
        &self.stats[self.stats.len() - 1]
    }
    pub fn stats(&self) -> ChannelStats {
        let mut s = ChannelStats::default();
        for c in &self.stats {
            c.add_to(&mut s);
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn limit_states() {
        let n = Cell::new(0);
        let hit = || n.set(n.get() + 1);
        let c = LimitCell::default();
        let warn = Limit {
            max: 2,
            action: LimitAction::Warn,
        };
        assert!(!c.check(warn, 1, hit) && !c.hit());
        assert!(!c.check(warn, 2, hit) && c.hit());
        assert!(!c.check(warn, 3, hit));
        assert_eq!(n.get(), 1);
        // 每次正好顶到上限都提醒
        assert!(!c.check(warn, 2, hit));
        assert_eq!(n.get(), 2);
        let block = Limit {
            max: 2,
            action: LimitAction::Block,
        };
        c.reset();
        assert!(c.check(block, 2, hit) && c.check(block, 2, hit));
        assert_eq!(n.get(), 3);
        // 挡住之后,条数降下来也一直挡着,直到重置
        assert!(c.check(block, 0, hit));
        c.reset();
        assert!(!c.check(block, 0, hit));
    }
}
