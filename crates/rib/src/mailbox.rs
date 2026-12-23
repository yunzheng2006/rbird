//! 分片的收件箱:一条有上限的主道(路由更新、对通道的操作,严格先进先出),一条加急道
//! (下一跳变化、查询),每次先取加急的。
//!
//! 次序保证:加急消息先入队、主道消息后入队时,一定先处理加急的。下一跳解析靠这一点
//! 做到"路由用到某个下一跳之前,分片已经知道它"。

use crate::sync::{lock, Condvar, Mutex};
use std::collections::VecDeque;
use std::sync::Arc;

pub type Waker = Arc<dyn Fn() + Send + Sync>;

struct Inner<U, M> {
    urgent: VecDeque<U>,
    main: VecDeque<(usize, M)>,
    /// 主道里排着的条数。
    load: usize,
    /// 被拒收、等着有空位的生产者。同一个只登记一次。
    waiting: Vec<(u64, Waker)>,
    closed: bool,
    sleeping: bool,
}

pub(crate) struct Mailbox<U, M> {
    inner: Mutex<Inner<U, M>>,
    cv: Condvar,
    limit: usize,
}

/// 一次取出的消息。缓冲区重复使用。
pub(crate) struct Taken<U, M> {
    pub urgent: Vec<U>,
    pub main: Vec<M>,
}
impl<U, M> Default for Taken<U, M> {
    fn default() -> Self {
        Self {
            urgent: Vec::new(),
            main: Vec::new(),
        }
    }
}

impl<U, M> Mailbox<U, M> {
    pub fn new(limit: usize) -> Self {
        Self {
            inner: Mutex::new(Inner {
                urgent: VecDeque::new(),
                main: VecDeque::new(),
                load: 0,
                waiting: Vec::new(),
                closed: false,
                sleeping: false,
            }),
            cv: Condvar::new(),
            limit: limit.max(1),
        }
    }

    /// 放进主道。满了退回消息,并记下 `who`,有空位时叫醒它(只叫一次)。
    /// 空队列总是收,所以比上限还大的一批也不会永远进不来。
    pub fn try_push(
        &self,
        cost: usize,
        m: impl Into<M>,
        who: Option<(u64, &Waker)>,
    ) -> Result<(), M> {
        let m = m.into();
        let mut g = lock(&self.inner);
        if g.closed {
            return Ok(());
        }
        if g.load > 0 && g.load + cost > self.limit {
            if let Some((id, w)) = who {
                if !g.waiting.iter().any(|x| x.0 == id) {
                    g.waiting.push((id, w.clone()));
                }
            }
            return Err(m);
        }
        g.load += cost;
        g.main.push_back((cost, m));
        self.wake(g);
        Ok(())
    }

    /// 控制消息:与主道保序,但不受上限约束(数量只与配置操作次数有关)。
    pub fn push_control(&self, m: impl Into<M>) {
        let m = m.into();
        let mut g = lock(&self.inner);
        if g.closed {
            return;
        }
        g.main.push_back((0, m));
        self.wake(g);
    }

    /// 返回假:已经关闭,消息丢掉了。
    pub fn push_urgent(&self, u: impl Into<U>) -> bool {
        let u = u.into();
        let mut g = lock(&self.inner);
        if g.closed {
            return false;
        }
        g.urgent.push_back(u);
        self.wake(g);
        true
    }

    fn wake(&self, mut g: crate::sync::MutexGuard<'_, Inner<U, M>>) {
        let s = std::mem::take(&mut g.sleeping);
        drop(g);
        if s {
            self.cv.notify_one();
        }
    }

    /// 关闭后 `take` 不再等待,已经在里面的仍能取完;之后放进来的直接丢掉——
    /// 消息里带着的答复通道随之断开,提问的一方不会一直等。
    pub fn close(&self) {
        let mut g = lock(&self.inner);
        g.closed = true;
        g.sleeping = false;
        drop(g);
        self.cv.notify_all();
    }

    /// 取消息:全部加急的,加上主道里总条数约 `max` 的若干批。
    /// `wait` 为真时没有消息就睡下。返回假表示已关闭且取空。
    pub fn take(&self, out: &mut Taken<U, M>, max: usize, wait: bool) -> bool {
        let mut g = lock(&self.inner);
        while wait && !g.closed && g.urgent.is_empty() && g.main.is_empty() {
            g.sleeping = true;
            g = match self.cv.wait(g) {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
        }
        self.collect(g, out, max)
    }

    /// loom 没有时间:只为编译通过。
    #[cfg(loom)]
    pub fn take_timeout(&self, out: &mut Taken<U, M>, max: usize, _: std::time::Duration) -> bool {
        self.take(out, max, true)
    }
    /// 同 [`take`](Self::take),但最多等 `d`。
    #[cfg(not(loom))]
    pub fn take_timeout(&self, out: &mut Taken<U, M>, max: usize, d: std::time::Duration) -> bool {
        let mut g = lock(&self.inner);
        if !g.closed && g.urgent.is_empty() && g.main.is_empty() {
            g.sleeping = true;
            g = match self.cv.wait_timeout(g, d) {
                Ok((g, _)) => g,
                Err(e) => e.into_inner().0,
            };
            g.sleeping = false;
        }
        self.collect(g, out, max)
    }

    fn collect(
        &self,
        mut g: crate::sync::MutexGuard<'_, Inner<U, M>>,
        out: &mut Taken<U, M>,
        max: usize,
    ) -> bool {
        out.urgent.extend(g.urgent.drain(..));
        let mut n = 0;
        while n < max {
            let Some((c, m)) = g.main.pop_front() else {
                break;
            };
            g.load -= c;
            n += c.max(1);
            out.main.push(m);
        }
        let more = !(g.closed && out.urgent.is_empty() && out.main.is_empty());
        let wake = if g.load <= self.limit / 2 {
            std::mem::take(&mut g.waiting)
        } else {
            Vec::new()
        };
        drop(g);
        for (_, w) in wake {
            w();
        }
        more
    }

    pub fn load(&self) -> usize {
        lock(&self.inner).load
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    #[test]
    fn urgent_first_and_bounded() {
        let mb = Mailbox::<u8, u8>::new(4);
        let woken = Arc::new(AtomicUsize::new(0));
        let w: Waker = {
            let n = woken.clone();
            Arc::new(move || {
                n.fetch_add(1, SeqCst);
            })
        };
        assert!(mb.try_push(3, 1u8, None).is_ok());
        assert_eq!(mb.try_push(3, 2u8, Some((9, &w))), Err(2));
        assert_eq!(mb.try_push(3, 2u8, Some((9, &w))), Err(2));
        mb.push_control(3u8);
        mb.push_urgent(7u8);
        let mut t = Taken::default();
        assert!(mb.take(&mut t, 100, true));
        assert_eq!((t.urgent, t.main), (vec![7], vec![1, 3]));
        assert_eq!(woken.load(SeqCst), 1);
        // 空的时候再大也收
        assert!(mb.try_push(99, 5u8, None).is_ok());
        mb.close();
        let mut t = Taken::default();
        assert!(mb.take(&mut t, 100, true));
        t.main.clear();
        assert!(!mb.take(&mut t, 100, true));
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;

    /// 不丢唤醒、不丢消息、同一生产者的消息有序;加急的先于其后入队的主道消息。
    #[test]
    fn delivers_in_order() {
        loom::model(|| {
            let mb = loom::sync::Arc::new(Mailbox::<u8, u8>::new(1));
            let p = mb.clone();
            let t = loom::thread::spawn(move || {
                p.push_urgent(10u8);
                // 单个生产者、上限 1:第二条可能被拒,控制消息不会
                let first = p.try_push(1, 1u8, None).is_ok();
                p.push_control(2u8);
                assert!(first);
            });
            let (mut u, mut m) = (vec![], vec![]);
            while m.len() < 2 {
                let mut t = Taken::default();
                assert!(mb.take(&mut t, 1, true));
                if !t.main.is_empty() {
                    assert!(!u.is_empty() || !t.urgent.is_empty());
                }
                u.extend(t.urgent);
                m.extend(t.main);
            }
            assert_eq!((u, m), (vec![10], vec![1, 2]));
            t.join().unwrap();
        });
    }

    /// 被拒的生产者一定会被叫醒,重试后能进去。
    #[test]
    fn rejected_producer_is_woken() {
        loom::model(|| {
            let mb = loom::sync::Arc::new(Mailbox::<u8, u8>::new(1));
            let flag =
                loom::sync::Arc::new((loom::sync::Mutex::new(false), loom::sync::Condvar::new()));
            let (p, f) = (mb.clone(), flag.clone());
            let t = loom::thread::spawn(move || {
                let g = f.clone();
                let w: Waker = Arc::new(move || {
                    *g.0.lock().unwrap() = true;
                    g.1.notify_one();
                });
                assert!(p.try_push(1, 1u8, None).is_ok());
                let mut m = 2u8;
                while let Err(back) = p.try_push(1, m, Some((1, &w))) {
                    m = back;
                    let mut ok = f.0.lock().unwrap();
                    while !*ok {
                        ok = f.1.wait(ok).unwrap();
                    }
                    *ok = false;
                }
            });
            let mut m = vec![];
            while m.len() < 2 {
                let mut t = Taken::default();
                mb.take(&mut t, 1, true);
                m.extend(t.main);
            }
            assert_eq!(m, [1, 2]);
            t.join().unwrap();
        });
    }
}
