//! 谁来跑分片。平时是分片自己的线程;零散更新到来而分片正闲着时,由投递的线程当场跑一步,
//! 省掉叫醒分片、分片再叫醒它的两次线程切换——每秒几十条更新时,这比处理更新本身还贵。
//!
//! 次序靠两条保证:取消息和处理它们在同一次持锁内完成;当场跑的只取排在队里的全部,
//! 从不越过先到的。拿不到锁、活多、有加急或控制消息时一律交给分片线程。

use crate::mailbox::{Mailbox, Taken};
use crate::shard::{Next, Shard};
use crate::sync::{lock, try_lock, Mutex};
use crate::wave::Tagged;
use crate::{Rib, Tuning};
use rbird_core::BTime;
use std::sync::Arc;
use std::time::Duration;

type Msg = Tagged<crate::shard::Msg>;
type Urgent = Tagged<crate::shard::Urgent>;

/// 分片要做的事,`Shard` 之外只有测试用的替身。
pub(crate) trait Step<U, M> {
    /// 能不能当场处理:只有更新可以。对整个通道的操作也只按一条计,却可能要做很久。
    fn small(m: &M) -> bool;
    fn step(&mut self, buf: &mut Taken<U, M>) -> Next;
    /// 攒了些要收拾的,而分片线程可能正睡着没定时:零散更新一直由投递的线程当场处理时,没人会去叫它。
    fn nudge(&mut self) -> bool {
        false
    }
    /// 分片线程闲下来时收拾一下,返回隔多久再来;`None` 表示有事再叫醒。
    fn rest(&mut self) -> Option<Duration> {
        None
    }
}
impl Step<Urgent, Msg> for Shard {
    fn small(m: &Msg) -> bool {
        matches!(m.m, crate::shard::Msg::Updates { .. })
    }
    fn step(&mut self, buf: &mut Taken<Urgent, Msg>) -> Next {
        Shard::step(self, buf)
    }
    fn rest(&mut self) -> Option<Duration> {
        Shard::rest(self, BTime::now())
    }
    fn nudge(&mut self) -> bool {
        Shard::nudge(self)
    }
}

struct Core<S, U, M> {
    /// 退出时由分片线程拿走释放:几个分片的表各自并行释放。
    shard: Option<S>,
    next: Next,
    buf: Taken<U, M>,
}

pub(crate) struct Driver<S, U, M> {
    core: Mutex<Core<S, U, M>>,
    mb: Arc<Mailbox<U, M>>,
}

pub(crate) type ShardDriver = Driver<Shard, Urgent, Msg>;

impl<S: Step<U, M>, U, M> Driver<S, U, M> {
    pub fn new(shard: S, mb: Arc<Mailbox<U, M>>) -> Self {
        Self {
            core: Mutex::new(Core {
                shard: Some(shard),
                next: Next::Idle,
                buf: Taken::default(),
            }),
            mb,
        }
    }

    /// 分片线程的主循环,邮箱关闭且取空后返回。
    pub fn run(&self) {
        let mut next = Next::Idle;
        let mut rest = None;
        loop {
            // 睡着时不能拿着锁
            match next {
                Next::Busy => {}
                // 定时醒来只为收拾。`core.next` 仍是 `Idle`,所以这期间零散更新照样当场处理
                Next::Idle => match rest {
                    Some(d) => self.mb.wait_timeout(d),
                    None => self.mb.wait(),
                },
                Next::Sleep(d) => self.mb.wait_timeout(d),
            }
            let mut g = lock(&self.core);
            let c = &mut *g;
            let alive = self.mb.take(&mut c.buf, 1024, false);
            let Some(s) = c.shard.as_mut().filter(|_| alive) else {
                let s = c.shard.take();
                drop(g);
                drop(s);
                return;
            };
            // 醒来之前活可能已经被当场做完了
            if c.next != Next::Idle || !c.buf.is_empty() {
                c.next = s.step(&mut c.buf);
            }
            next = c.next;
            rest = match next {
                Next::Idle => s.rest(),
                _ => None,
            };
        }
    }

    /// 刚安静投递过零散更新的线程调:能当场处理就处理,否则叫醒分片线程。从不等锁。
    pub fn help(&self, few: usize) {
        let more = match try_lock(&self.core) {
            // 占着锁的可能是另一个帮忙的,它不会再看一眼
            None => true,
            Some(mut g) => {
                let c = &mut *g;
                if let (Next::Idle, Some(s)) = (c.next, c.shard.as_mut()) {
                    if self.mb.take_few(&mut c.buf, few, S::small) {
                        c.next = s.step(&mut c.buf);
                    }
                }
                let nudge = c.shard.as_mut().is_some_and(S::nudge);
                let more = nudge || c.next != Next::Idle || !self.mb.is_empty();
                // loom 只在加锁前切换线程。看过队列、还没放锁的这个空当里,别人投递后会拿不到
                // 锁,要让它走到
                #[cfg(loom)]
                self.mb.load();
                more
            }
        };
        if more {
            self.mb.kick();
        }
    }
}

/// 安静投递过、还没人去处理的分片。丢弃时没处理的会叫醒分片线程,所以不会有更新滞留。
pub struct Owed {
    drivers: Vec<Arc<ShardDriver>>,
    list: Vec<usize>,
    /// 欠着的条数。
    items: usize,
    few: usize,
}

impl Owed {
    pub(crate) fn new(drivers: Vec<Arc<ShardDriver>>, t: &Tuning) -> Self {
        Self {
            drivers,
            list: Vec::new(),
            items: 0,
            few: t.direct,
        }
    }

    /// 再欠 `n` 条还算不算零散。
    pub(crate) fn fits(&self, n: usize) -> bool {
        self.items + n <= self.few
    }

    pub(crate) fn add(&mut self, shard: usize, n: usize) {
        self.items += n;
        if !self.list.contains(&shard) {
            self.list.push(shard);
        }
    }

    /// 当场处理。选路、pipe 的过滤器、`RibHooks` 都会在本线程上跑,所以调用时不得拿着
    /// 它们会用到的锁。
    pub fn settle(&mut self) {
        self.items = 0;
        for s in self.list.drain(..) {
            self.drivers[s].help(self.few);
        }
    }

    /// 不当场处理,交给分片线程。
    pub fn hand_over(&mut self) {
        self.items = 0;
        for s in self.list.drain(..) {
            self.drivers[s].mb.kick();
        }
    }
}

impl Drop for Owed {
    fn drop(&mut self) {
        self.hand_over();
    }
}

impl Rib {
    /// 给会话线程用,每个线程一份。配合 [`Importer::flush_direct`](crate::Importer::flush_direct)。
    pub fn owed(&self) -> Owed {
        Owed::new(self.drivers().to_vec(), &self.inner().tuning)
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::thread::spawn;

    /// 记下处理过的消息;`busy` 次之后才算闲。
    struct Log(Arc<Mutex<Vec<u32>>>, u32);
    impl Step<u32, u32> for Log {
        fn small(m: &u32) -> bool {
            *m < 100
        }
        fn step(&mut self, b: &mut Taken<u32, u32>) -> Next {
            let mut g = lock(&self.0);
            g.extend(b.urgent.drain(..));
            g.extend(b.main.drain(..));
            if self.1 > 0 {
                self.1 -= 1;
                Next::Busy
            } else {
                Next::Idle
            }
        }
    }

    type D = Arc<Driver<Log, u32, u32>>;

    fn check(busy: u32, senders: Vec<fn(&D)>, ok: fn(&[u32])) {
        let mut b = loom::model::Builder::new();
        b.preemption_bound = Some(2);
        let senders = std::sync::Arc::new(senders);
        b.check(move || {
            let log = Arc::new(Mutex::new(Vec::new()));
            let d: D = Arc::new(Driver::new(
                Log(log.clone(), busy),
                Arc::new(Mailbox::new(8)),
            ));
            let main = {
                let d = d.clone();
                spawn(move || d.run())
            };
            let v: Vec<_> = (0..senders.len())
                .map(|i| {
                    let (d, s) = (d.clone(), senders.clone());
                    spawn(move || s[i](&d))
                })
                .collect();
            v.into_iter().for_each(|t| t.join().unwrap());
            // 不关邮箱也得处理完:漏叫一次,这里就永远等不到
            while lock(&log).len() < 3 {
                loom::thread::yield_now();
            }
            ok(&lock(&log));
            d.mb.close();
            main.join().unwrap();
        });
    }

    fn quiet(d: &D, m: u32) {
        let _ = d.mb.try_push_quiet(1, m, None);
    }

    fn in_order(l: &[u32]) {
        let a: Vec<_> = l.iter().filter(|x| **x < 10).copied().collect();
        assert!(a.is_sorted(), "{l:?}");
        assert_eq!(l.len(), 3);
    }

    /// 一个线程先安静投递再当场跑,另一个照常投递:不漏、不乱、不停在半路。
    #[test]
    fn helping_races_with_a_loud_sender() {
        check(
            1,
            vec![
                |d| {
                    quiet(d, 1);
                    d.help(4);
                    quiet(d, 2);
                    d.help(4);
                },
                |d| {
                    let _ = d.mb.try_push(1, 11u32, None);
                },
            ],
            in_order,
        );
    }

    /// 两个线程抢着跑同一个分片。
    #[test]
    fn two_helpers_share_a_shard() {
        check(
            0,
            vec![
                |d| {
                    quiet(d, 1);
                    d.help(4);
                    quiet(d, 2);
                    d.help(4);
                },
                |d| {
                    quiet(d, 11);
                    d.help(4);
                },
            ],
            in_order,
        );
    }

    /// 有加急的在前面,就不当场跑。
    #[test]
    fn urgent_work_is_left_to_the_shard() {
        check(
            0,
            vec![|d| {
                d.mb.push_urgent(10u32);
                quiet(d, 1);
                d.help(4);
                quiet(d, 2);
                d.mb.kick();
            }],
            |l| assert_eq!(l, [10, 1, 2]),
        );
    }

    /// 对整个通道的操作排在前面,也不当场跑。
    #[test]
    fn channel_operations_are_left_to_the_shard() {
        check(
            0,
            vec![|d| {
                let _ = d.mb.try_push(1, 100u32, None);
                quiet(d, 1);
                d.help(4);
                quiet(d, 2);
                d.help(4);
            }],
            |l| assert_eq!(l, [100, 1, 2]),
        );
    }
}
