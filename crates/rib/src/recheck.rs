//! 首次 ROA 收齐后,在本机把收齐之前判过的路由重判一次。
//!
//! 路由收到就过滤,不等 ROA:ROA 来得晚,无效的已经放行,只见到一半 ROA 的有效路由又被拒了。没开
//! `import table` 的通道不会自动重判(和 BIRD 相同),判错的就一直错着。所以起动后 ROA 还没收齐时,把
//! "再问一次答案可能不同"的路由照过滤前的样子留一份,收齐后重过一遍过滤器,之后全部释放。
//!
//! 留的那份借用 `import table` 的存法(见 `shard.rs` 的 `Raw`),但只是一部分:没留的照常在主表里。上限、
//! 统计都当没开 `import table`。

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering::*};

/// 一条大约占多少字节,连同过滤前另存的属性。按真实全表量的:138 万条多占约 125 MB。
pub(crate) const COST: usize = 90;

const OFF: u8 = 0;
/// 放行的、被拒的都留。
const ALL: u8 = 1;
/// 只留被拒的:它们少,而且主表里什么都没有,不留就救不回来。
const REJECTED: u8 = 2;
/// 不再留新的,正在做最后一次重判。
const ENDING: u8 = 3;
/// 重判过了,分片正在释放。
const FREEING: u8 = 4;

/// 一个通道的。计数按 [放行的, 被拒的] 分。
#[derive(Debug, Default)]
pub(crate) struct Recheck {
    state: AtomicU8,
    /// 该做最后一次重判了。
    pub due: AtomicBool,
    /// 现在留着多少条。
    pub kept: [AtomicU32; 2],
    /// 该留、因为内存没留到收齐的。
    pub lost: [AtomicU32; 2],
    /// 重判过多少条;其中改判的:放行改拒、被拒改放行。
    pub done: AtomicU32,
    pub changed: [AtomicU32; 2],
    /// 重判以前就不算数了的:取出来之后对端又更新或撤销了,或者是上一轮刷新的旧路由。
    pub void: AtomicU32,
    /// 没重判就释放了的。
    pub dropped: AtomicU32,
}

impl Recheck {
    pub fn start(&self) {
        self.state.store(ALL, Relaxed);
    }
    pub fn on(&self) -> bool {
        self.state.load(Relaxed) != OFF
    }
    /// 还在留。
    pub fn open(&self) -> bool {
        matches!(self.state.load(Relaxed), ALL | REJECTED)
    }
    pub fn keeps(&self, rejected: bool) -> bool {
        match self.state.load(Relaxed) {
            ALL => true,
            REJECTED => rejected,
            _ => false,
        }
    }
    pub fn takes_accepted(&self) -> bool {
        self.state.load(Relaxed) == ALL
    }
    pub fn only_rejected(&self) {
        self.state.store(REJECTED, Relaxed);
    }
    pub fn end(&self) {
        self.state.store(ENDING, Relaxed);
    }
    /// 最后一次重判还没做完。会话可能做到一半断了,由下一个会话接着做。
    pub fn unfinished(&self) -> bool {
        !matches!(self.state.load(Relaxed), OFF | FREEING)
    }
    pub fn freeing(&self) {
        self.state.store(FREEING, Relaxed);
    }
    /// 全放完了。
    pub fn off(&self) {
        self.state.store(OFF, Relaxed);
    }
    pub fn report(&self) -> RecheckReport {
        let n = |c: &AtomicU32| c.load(Relaxed);
        let two = |c: &[AtomicU32; 2]| [n(&c[0]), n(&c[1])];
        RecheckReport {
            waiting: self.on(),
            kept: two(&self.kept),
            lost: two(&self.lost),
            done: n(&self.done),
            changed: two(&self.changed),
            void: n(&self.void),
            dropped: n(&self.dropped),
        }
    }
}

/// 见 [`Rib::recheck_report`](crate::Rib::recheck_report)。两个数的按 [放行的, 被拒的] 分。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct RecheckReport {
    /// 还没做完。
    pub waiting: bool,
    pub kept: [u32; 2],
    /// 该留、因为内存没留到收齐,所以结论可能不对的。
    pub lost: [u32; 2],
    pub done: u32,
    /// 改判的:放行改拒、被拒改放行。
    pub changed: [u32; 2],
    /// 轮到时已经不算数的:对端又更新过,按新收到的判。
    pub void: u32,
    /// 换了过滤器之类,没重判就释放了的。
    pub dropped: u32,
}
