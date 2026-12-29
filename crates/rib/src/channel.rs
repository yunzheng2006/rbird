//! 通道的共享状态:参数、统计、上限。

use crate::api::*;
use crate::export::Exported;
use crate::recheck::Recheck;
use crate::sync::Mutex;
use rbird_core::*;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::*};
use std::sync::{Arc, PoisonError, RwLock};

// `LimitCell::word`:高 32 位是上限,往下是动作(0 表示没设)和状态
const INITIAL: u64 = 0;
const ACTIVE: u64 = 1;
const BLOCKED: u64 = 2;
const STATE: u64 = 3;

fn pack(l: Option<Limit>) -> u64 {
    l.map_or(0, |l| {
        let action = match l.action {
            LimitAction::Warn => 1,
            LimitAction::Block => 2,
            LimitAction::Restart => 3,
            LimitAction::Disable => 4,
        };
        u64::from(l.max) << 32 | action << 2
    })
}

fn unpack(w: u64) -> Option<Limit> {
    let action = match w >> 2 & 7 {
        1 => LimitAction::Warn,
        2 => LimitAction::Block,
        3 => LimitAction::Restart,
        4 => LimitAction::Disable,
        _ => return None,
    };
    Some(Limit {
        max: (w >> 32) as u32,
        action,
    })
}

/// 一项上限:条数、上限本身和状态。条数跨分片,必须原子;上限和状态在同一个字里。
/// 导出的条数由导出方自己数,不用这里的。
#[derive(Debug, Default)]
pub(crate) struct LimitCell {
    pub count: AtomicU32,
    word: AtomicU64,
}

/// 刚数进去的一条:之前有几条,数之前到过上限没有。
#[derive(Clone, Copy)]
pub(crate) struct Added {
    n: u32,
    quiet: bool,
}

impl LimitCell {
    fn new(l: Option<Limit>) -> Self {
        Self {
            count: AtomicU32::new(0),
            word: AtomicU64::new(pack(l)),
        }
    }
    pub fn limit(&self) -> Option<Limit> {
        unpack(self.word.load(Relaxed))
    }
    pub fn hit(&self) -> bool {
        self.word.load(Relaxed) & STATE != INITIAL
    }
    pub fn reset(&self) {
        self.word.fetch_and(!STATE, Relaxed);
    }

    /// 数进一条。
    pub fn add(&self) -> Added {
        // 先看状态再数,次序不能反,见 `check_added`
        let quiet = self.word.load(Acquire) & STATE == INITIAL;
        let n = self.count.fetch_add(1, Relaxed);
        Added { n, quiet }
    }
    /// 数进去的这一条过不过,同 [`check`](Self::check)。
    ///
    /// 几个分片一起数,正好顶到上限的那条可能比后数的判得晚:后数的已经改了状态、通知过,它再通知一次就重了。
    /// 数之前状态还没变的,是同一次顶到上限,只由改状态的那一个通知。状态已经变过才数的,是降下去又顶到,照旧通知。
    pub fn check_added(&self, a: Added, notify: impl FnOnce(Limit)) -> bool {
        self.judge(a.n, a.quiet, notify)
    }
    /// 已有 `count` 条,又要加一条(`channel_notify_limit()`)。返回真表示挡住。
    /// `notify` 在需要通知外面时调:状态第一次变化,或者 `warn` 动作每次正好顶到上限。
    pub fn check(&self, count: u32, notify: impl FnOnce(Limit)) -> bool {
        self.judge(count, false, notify)
    }
    fn judge(&self, count: u32, quiet: bool, notify: impl FnOnce(Limit)) -> bool {
        let mut w = self.word.load(Relaxed);
        loop {
            if w & STATE == BLOCKED {
                return true;
            }
            let Some(l) = unpack(w).filter(|l| count >= l.max) else {
                return false;
            };
            let next = match l.action {
                LimitAction::Warn => ACTIVE,
                _ => BLOCKED,
            };
            let new = w & !STATE | next;
            match self.word.compare_exchange_weak(w, new, Release, Relaxed) {
                Ok(_) => {
                    if w & STATE == INITIAL || (count == l.max && !quiet) {
                        notify(l);
                    }
                    return next == BLOCKED;
                }
                Err(x) => w = x,
            }
        }
    }
}

/// 一个通道的三种上限。换一次配置新建一份,状态和条数都从头来。
///
/// 各分片做完手上的才轮到换参数,有先有后。还没换的照旧的那份数、照旧的那份判;轮到时把自己现有的
/// 条数加进新的那份,之后都算新的。于是同一次换配置里,先发的增删算换之前的,后发的算换之后的,
/// 与官方一件一件做的次序相同。合用一份的话:拿旧上限的分片会把刚复位的又标成挡住;换得快的分片
/// 会把别的分片还没删完的也数进来,拿去和新上限比。两种都会一直挡下去。
/// 换到一半时新的那份只会少数、不会多数,少数的由最后一个换完的分片核一遍补上。
#[derive(Debug)]
pub(crate) struct LimitSet {
    pub receive: LimitCell,
    pub import: LimitCell,
    pub export: LimitCell,
    /// 导出上限核过了没有:换的时候撤销可能还排着没发,要等排着的发完才数得准(`shard::Mark::bar`)。
    /// 在那之前导出方照旧的那份挡。
    pub checked: AtomicBool,
}

impl LimitSet {
    fn new(l: &Limits) -> Arc<Self> {
        Arc::new(Self {
            receive: LimitCell::new(l.receive),
            import: LimitCell::new(l.import),
            export: LimitCell::new(l.export),
            checked: AtomicBool::new(true),
        })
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
    /// 现行的上限。
    limits: RwLock<Arc<LimitSet>>,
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
            limits: RwLock::new(LimitSet::new(&cfg.limits)),
            cfg: RwLock::new(Arc::new(cfg)),
            version: AtomicU32::new(0),
            stats: (0..shards + 2).map(|_| StatCell::default()).collect(),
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
    pub fn limits(&self) -> Arc<LimitSet> {
        self.limits
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
    /// 换上限,状态从头算。
    pub fn set_limits(&self, l: &Limits) -> Arc<LimitSet> {
        let new = LimitSet::new(l);
        *self.limits.write().unwrap_or_else(PoisonError::into_inner) = new.clone();
        new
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
        let hit = |_| n.set(n.get() + 1);
        let lim = |max, action| Some(Limit { max, action });
        let c = LimitCell::new(lim(2, LimitAction::Warn));
        assert!(!c.check(1, hit) && !c.hit());
        assert!(!c.check(2, hit) && c.hit());
        assert!(!c.check(3, hit));
        assert_eq!(n.get(), 1);
        // 每次正好顶到上限都提醒
        assert!(!c.check(2, hit));
        assert_eq!(n.get(), 2);
        let c = LimitCell::new(lim(2, LimitAction::Block));
        assert!(c.check(2, hit) && c.check(2, hit));
        assert_eq!(n.get(), 3);
        // 挡住之后,条数降下来也一直挡着,直到重置;重置不动上限本身
        assert!(c.check(0, hit));
        c.reset();
        assert!(!c.check(1, hit) && c.check(2, hit));
        assert_eq!(n.get(), 4);
        // 没设上限的怎么都不挡
        let c = LimitCell::new(None);
        assert!(!c.check(u32::MAX, hit) && !c.hit());
        assert_eq!(n.get(), 4);
    }

    /// 两个分片同时顶到上限,后数的先判:只通知一次。降下去再顶到,照样再通知。
    #[test]
    fn crossing_the_limit_together_warns_once() {
        for late_first in [false, true] {
            let n = Cell::new(0);
            let hit = |_| n.set(n.get() + 1);
            let max = 2;
            let action = LimitAction::Warn;
            let c = LimitCell::new(Some(Limit { max, action }));
            for _ in 0..2 {
                assert!(!c.check_added(c.add(), hit));
            }
            assert_eq!(n.get(), 0);
            let (at, over) = (c.add(), c.add());
            let order = if late_first { [over, at] } else { [at, over] };
            for a in order {
                assert!(!c.check_added(a, hit));
            }
            assert_eq!(n.get(), 1, "{late_first}");
            c.count.fetch_sub(2, Relaxed);
            assert!(!c.check_added(c.add(), hit));
            assert_eq!(n.get(), 2);
        }
    }

    #[test]
    fn limit_word() {
        use LimitAction::*;
        for action in [Warn, Block, Restart, Disable] {
            for max in [0, 1, u32::MAX] {
                let l = Some(Limit { max, action });
                assert_eq!(unpack(pack(l) | BLOCKED), l);
            }
        }
        assert_eq!(unpack(pack(None)), None);
    }
}
