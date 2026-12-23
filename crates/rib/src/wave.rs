//! 栅栏:等"调用之前提交的更新,连同它们引出的全部后果"都做完。
//!
//! 每件在途的活——排着的消息、没做完的后台工作、等着答复的下一跳——都拿着起因那一代
//! ([`Wave`])的引用;由它引出的活接着拿同一代的。最后一个引用没了,这一代就做完了。
//! 所以不必猜来回几遍才够,递归的层数、成不成环都不影响。
//!
//! 设栅栏就是换代:之后提交的归新的一代,拖不住旧的。旧活与新活并成一件时两代都拿着,而并起来
//! 的活都是有界的(见 `Shard::add_job`、`Shard::nhu_start`),所以更新源源不断也一定会做完。

use smallvec::SmallVec;
use std::sync::{Arc, Condvar, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

#[derive(Default)]
struct Done {
    yes: std::sync::Mutex<bool>,
    cv: Condvar,
}

/// 一代。没有别的内容,只看还有没有人拿着。
pub(crate) struct Wave(Arc<Done>);

impl Drop for Wave {
    fn drop(&mut self) {
        *self.0.yes.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.0.cv.notify_all();
    }
}

/// 一件活的起因。通常只有一代;几件并成一件时可能有几代。
#[derive(Clone, Default)]
pub(crate) struct Waves(SmallVec<[Arc<Wave>; 1]>);

impl Waves {
    pub fn merge(&mut self, o: &Waves) {
        for w in &o.0 {
            if !self.0.iter().any(|x| Arc::ptr_eq(x, w)) {
                self.0.push(w.clone());
            }
        }
    }
    pub fn clear(&mut self) {
        self.0.clear();
    }
    /// `o` 里的每一代这里都有。
    pub fn includes(&self, o: &Waves) -> bool {
        o.0.iter().all(|w| self.0.iter().any(|x| Arc::ptr_eq(x, w)))
    }
}

/// 带着起因的消息。
pub(crate) struct Tagged<M> {
    pub m: M,
    pub waves: Waves,
}
/// 不会引出别的活的消息(查询、停止订阅之类)不用带。
impl<M> From<M> for Tagged<M> {
    fn from(m: M) -> Self {
        Self {
            m,
            waves: Waves::default(),
        }
    }
}

pub(crate) struct Clock {
    cur: RwLock<Arc<Wave>>,
    /// 换下来、还没做完的。
    old: Mutex<Vec<Arc<Done>>>,
}

impl Default for Clock {
    fn default() -> Self {
        Self {
            cur: RwLock::new(Arc::new(Wave(Arc::default()))),
            old: Mutex::default(),
        }
    }
}

impl Clock {
    pub fn now(&self) -> Waves {
        let w = self.cur.read().unwrap_or_else(PoisonError::into_inner);
        Waves(SmallVec::from_elem(w.clone(), 1))
    }

    /// 换代。返回要等的:这一代和之前还没做完的。
    pub fn turn(&self) -> Pending {
        // 两个人同时设栅栏:各自换一代,都拿着锁,谁也不会漏掉对方换下来的
        let mut old = self.old.lock().unwrap_or_else(PoisonError::into_inner);
        old.retain(|d| !is_done(d));
        let next = Arc::new(Wave(Arc::default()));
        let last = {
            let mut c = self.cur.write().unwrap_or_else(PoisonError::into_inner);
            std::mem::replace(&mut *c, next)
        };
        old.push(last.0.clone());
        Pending(old.clone())
    }
}

fn is_done(d: &Done) -> bool {
    *d.yes.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) struct Pending(Vec<Arc<Done>>);

impl Pending {
    pub fn wait(&self, end: Instant) -> bool {
        for d in &self.0 {
            let mut g = d.yes.lock().unwrap_or_else(PoisonError::into_inner);
            while !*g {
                let left = end.saturating_duration_since(Instant::now());
                if left == Duration::ZERO {
                    return false;
                }
                g = match d.cv.wait_timeout(g, left) {
                    Ok((g, _)) => g,
                    Err(e) => e.into_inner().0,
                };
            }
        }
        true
    }
}
