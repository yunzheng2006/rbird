//! 分片的收件箱:一条有上限的主道(路由更新、对通道的操作,严格先进先出;条数、字节各有上限),一条加急道
//! (下一跳变化、查询),每次先取加急的。
//!
//! 次序保证:加急消息先入队、主道消息后入队时,一定先处理加急的。下一跳解析靠这一点
//! 做到"路由用到某个下一跳之前,分片已经知道它"。

use crate::sync::{lock, Condvar, Mutex, MutexGuard};
use std::collections::VecDeque;
use std::sync::Arc;

pub type Waker = Arc<dyn Fn() + Send + Sync>;

/// 一条消息占多少位置。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) struct Cost {
    pub items: usize,
    /// 连同它带着的属性。
    pub bytes: usize,
}
/// 只论条数。
impl From<usize> for Cost {
    fn from(items: usize) -> Self {
        Self { items, bytes: 0 }
    }
}

/// 取空以后队列的容量最多留这么多条:积压过一次就一直占着,要到重启才还。平时远到不了,不会一收一放。
const KEEP: usize = 1024;

struct Inner<U, M> {
    urgent: VecDeque<U>,
    /// 加急道队头是有史以来第几条,从 0 数。
    first: u64,
    main: VecDeque<(Cost, M)>,
    /// 主道里排着的条数。
    load: usize,
    /// 主道里排着的字节数。
    bytes: usize,
    /// 被拒收、等着有空位的生产者。同一个只登记一次。
    waiting: Vec<(u64, Waker)>,
    closed: bool,
    sleeping: bool,
    /// 没有新消息也要醒一次,见 [`Mailbox::kick`]。
    kicked: bool,
}

pub(crate) struct Mailbox<U, M> {
    inner: Mutex<Inner<U, M>>,
    cv: Condvar,
    limit: usize,
    /// 字节数的上限。一份属性有多大由对端说了算,只限条数的话能攒下上百兆。
    max_bytes: usize,
}

/// 一次取出的消息。缓冲区重复使用。
pub(crate) struct Taken<U, M> {
    pub urgent: Vec<U>,
    pub main: Vec<M>,
}
impl<U, M> Taken<U, M> {
    pub fn is_empty(&self) -> bool {
        self.urgent.is_empty() && self.main.is_empty()
    }
}
impl<U, M> Default for Taken<U, M> {
    fn default() -> Self {
        Self {
            urgent: Vec::new(),
            main: Vec::new(),
        }
    }
}

impl<U, M> Inner<U, M> {
    fn add(&mut self, cost: Cost, m: M) {
        self.load += cost.items;
        self.bytes += cost.bytes;
        self.main.push_back((cost, m));
    }
    fn idle(&self) -> bool {
        !self.closed && !self.kicked && self.urgent.is_empty() && self.main.is_empty()
    }
}

impl<U, M> Mailbox<U, M> {
    /// 只限条数。
    pub fn new(limit: usize) -> Self {
        Self::bounded(limit, usize::MAX)
    }
    pub fn bounded(limit: usize, max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new(Inner {
                urgent: VecDeque::new(),
                first: 0,
                main: VecDeque::new(),
                load: 0,
                bytes: 0,
                waiting: Vec::new(),
                closed: false,
                sleeping: false,
                kicked: false,
            }),
            cv: Condvar::new(),
            limit: limit.max(1),
            max_bytes,
        }
    }

    /// 放进主道。满了退回消息,并记下 `who`,有空位时叫醒它(只叫一次)。
    /// 空队列总是收,所以比上限还大的一批也不会永远进不来。
    pub fn try_push(
        &self,
        cost: impl Into<Cost>,
        m: impl Into<M>,
        who: Option<(u64, &Waker)>,
    ) -> Result<(), M> {
        let g = self.put(cost.into(), m.into(), who)?;
        self.wake(g);
        Ok(())
    }

    /// 同 [`try_push`](Self::try_push),但不叫醒对方。调用者之后必须自己把它处理掉,
    /// 或者 [`kick`](Self::kick)。
    pub fn try_push_quiet(
        &self,
        cost: impl Into<Cost>,
        m: impl Into<M>,
        who: Option<(u64, &Waker)>,
    ) -> Result<(), M> {
        self.put(cost.into(), m.into(), who).map(drop)
    }

    fn put(
        &self,
        cost: Cost,
        m: M,
        who: Option<(u64, &Waker)>,
    ) -> Result<MutexGuard<'_, Inner<U, M>>, M> {
        let mut g = lock(&self.inner);
        if g.closed {
            return Ok(g);
        }
        let over =
            g.load + cost.items > self.limit || g.bytes.saturating_add(cost.bytes) > self.max_bytes;
        if g.load > 0 && over {
            if let Some((id, w)) = who {
                if !g.waiting.iter().any(|x| x.0 == id) {
                    g.waiting.push((id, w.clone()));
                }
            }
            // 排着的可能全是安静投递的,还没叫过人;不叫就永远腾不出位置
            self.wake(g);
            return Err(m);
        }
        g.add(cost, m);
        Ok(g)
    }

    /// 不管满没满都放进主道,照样占位置:后来的要等它。只给没有机会再送一次的用。
    pub fn push_over(&self, cost: Cost, m: impl Into<M>) {
        let m = m.into();
        let mut g = lock(&self.inner);
        if g.closed {
            return;
        }
        g.add(cost, m);
        self.wake(g);
    }

    /// 让收方醒一次,自己看看有什么要做。它正忙着也算数:忙完不会直接睡下。
    pub fn kick(&self) {
        let mut g = lock(&self.inner);
        g.kicked = true;
        self.wake(g);
    }

    /// 控制消息:与主道保序,但不受上限约束,收方卡住时会一直攒。
    ///
    /// 不只来自配置操作:会话起落(平滑重启的重连不等分片做完)、等内核写完的命令放的标记也走这里。
    /// 对端能反复触发的,要在来处合并或者一问一答,不能直接往里放。
    pub fn push_control(&self, m: impl Into<M>) {
        let m = m.into();
        let mut g = lock(&self.inner);
        if g.closed {
            return;
        }
        g.add(Cost::default(), m);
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

    /// 放一条能和前面合并的加急消息。`at` 是上一条同类的是第几条:还没取走就用 `merge` 并进去,位置不动;
    /// 取走了(或没给)就照常放。返回现在是第几条。
    pub fn push_urgent_merged(
        &self,
        at: Option<u64>,
        u: impl Into<U>,
        merge: impl FnOnce(&mut U, U),
    ) -> u64 {
        let u = u.into();
        let mut g = lock(&self.inner);
        if g.closed {
            return u64::MAX;
        }
        let first = g.first;
        if let Some(at) = at {
            let i = at.checked_sub(first).map(|i| i as usize);
            if let Some(old) = i.and_then(|i| g.urgent.get_mut(i)) {
                // 还排着就说明已经叫过了
                merge(old, u);
                return at;
            }
        }
        let n = first + g.urgent.len() as u64;
        g.urgent.push_back(u);
        self.wake(g);
        n
    }

    fn wake(&self, mut g: MutexGuard<'_, Inner<U, M>>) {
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

    /// 等到有消息、被 [`kick`](Self::kick) 或关闭;只等,不取。
    pub fn wait(&self) {
        let mut g = lock(&self.inner);
        while g.idle() {
            g.sleeping = true;
            g = match self.cv.wait(g) {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
        }
        g.kicked = false;
    }

    /// 同 [`wait`](Self::wait),但最多等 `d`。loom 没有时间,只为编译通过。
    pub fn wait_timeout(&self, _d: std::time::Duration) {
        #[cfg(loom)]
        self.wait();
        #[cfg(not(loom))]
        {
            let mut g = lock(&self.inner);
            if g.idle() {
                g.sleeping = true;
                g = match self.cv.wait_timeout(g, _d) {
                    Ok((g, _)) => g,
                    Err(e) => e.into_inner().0,
                };
                g.sleeping = false;
            }
            g.kicked = false;
        }
    }

    /// 排着的只有几条,合计不超过 `max`,而且每条都是 `ok` 认可的,就全部取走,返回真;
    /// 有加急的、别的种类的,或者太多,就一条不动。
    pub fn take_few(&self, out: &mut Taken<U, M>, max: usize, ok: impl Fn(&M) -> bool) -> bool {
        let g = lock(&self.inner);
        let few = !g.closed
            && g.urgent.is_empty()
            && !g.main.is_empty()
            && g.load <= max
            && g.bytes <= self.bite()
            && g.main.iter().all(|m| ok(&m.1));
        few && self.collect(g, out, max)
    }

    pub fn is_empty(&self) -> bool {
        let g = lock(&self.inner);
        g.urgent.is_empty() && g.main.is_empty()
    }

    /// 一次最多取走多少字节。取走的不再占位置,而对方马上又会放满:一次全取走,手里和队里就是两份上限。
    fn bite(&self) -> usize {
        self.max_bytes / 8
    }

    /// 取消息:全部加急的,加上主道里总条数约 `max`、合计不太大的若干批。
    /// `wait` 为真时没有消息就睡下。返回假表示已关闭且取空。
    pub fn take(&self, out: &mut Taken<U, M>, max: usize, wait: bool) -> bool {
        let mut g = lock(&self.inner);
        while wait && g.idle() {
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
        mut g: MutexGuard<'_, Inner<U, M>>,
        out: &mut Taken<U, M>,
        max: usize,
    ) -> bool {
        // 这几样都放开锁以后再释放
        let roomy = out.urgent.is_empty() && out.urgent.capacity() > KEEP;
        let old = roomy.then(|| std::mem::take(&mut out.urgent));
        g.first += g.urgent.len() as u64;
        out.urgent.extend(g.urgent.drain(..));
        let (mut n, mut bytes) = (0, 0);
        while n < max && bytes <= self.bite() {
            let Some((c, m)) = g.main.pop_front() else {
                break;
            };
            g.load -= c.items;
            g.bytes -= c.bytes;
            n += c.items.max(1);
            bytes += c.bytes;
            out.main.push(m);
        }
        let more = !(g.closed && out.urgent.is_empty() && out.main.is_empty());
        let urgent = (g.urgent.capacity() > KEEP).then(|| std::mem::take(&mut g.urgent));
        let idle = g.main.is_empty() && g.main.capacity() > KEEP;
        let main = idle.then(|| std::mem::take(&mut g.main));
        let wake = if g.load <= self.limit / 2 && g.bytes <= self.max_bytes / 2 {
            std::mem::take(&mut g.waiting)
        } else {
            Vec::new()
        };
        drop(g);
        drop((old, urgent, main));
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
        assert!(mb.try_push(3usize, 1u8, None).is_ok());
        assert_eq!(mb.try_push(3usize, 2u8, Some((9, &w))), Err(2));
        assert_eq!(mb.try_push(3usize, 2u8, Some((9, &w))), Err(2));
        mb.push_control(3u8);
        mb.push_urgent(7u8);
        let mut t = Taken::default();
        assert!(mb.take(&mut t, 100, true));
        assert_eq!((t.urgent, t.main), (vec![7], vec![1, 3]));
        assert_eq!(woken.load(SeqCst), 1);
        // 空的时候再大也收
        assert!(mb.try_push(99usize, 5u8, None).is_ok());
        mb.close();
        let mut t = Taken::default();
        assert!(mb.take(&mut t, 100, true));
        t.main.clear();
        assert!(!mb.take(&mut t, 100, true));
    }

    /// 条数远没到,字节到了也不收;取走一截、降到一半以下才叫醒。空的时候再大也收。
    #[test]
    fn bounded_by_bytes_too() {
        let mb = Mailbox::<u8, u8>::bounded(1000, 1000);
        let woken = Arc::new(AtomicUsize::new(0));
        let w: Waker = {
            let n = woken.clone();
            Arc::new(move || {
                n.fetch_add(1, SeqCst);
            })
        };
        let big = |bytes| Cost { items: 1, bytes };
        assert!(mb.try_push(big(5000), 0u8, None).is_ok());
        let mut t = Taken::default();
        mb.take(&mut t, 100, false);
        for k in 1..=5 {
            assert!(mb.try_push(big(200), k, None).is_ok());
        }
        assert_eq!(mb.try_push(big(1), 6u8, Some((1, &w))), Err(6));
        // 太大的不当场处理,一条也不动
        assert!(!mb.take_few(&mut Taken::default(), 100, |_| true));
        // 一次只取走八分之一上下,不然手里和队里各有一份上限
        mb.take(&mut t, 100, false);
        assert_eq!(t.main, [0, 1]);
        mb.take(&mut t, 100, false);
        assert_eq!((t.main.len(), woken.load(SeqCst)), (3, 0));
        mb.take(&mut t, 100, false);
        assert_eq!((t.main.len(), woken.load(SeqCst)), (4, 1));
        // 硬塞进来的也占位置
        mb.push_over(big(700), 7u8);
        assert_eq!(mb.try_push(big(1), 8u8, None), Err(8));
        while mb.load() > 0 {
            mb.take(&mut t, 100, false);
        }
        assert_eq!(t.main, [0, 1, 2, 3, 4, 5, 7]);
        assert_eq!(lock(&mb.inner).bytes, 0);
        assert!(mb.try_push(big(1), 8u8, None).is_ok());
    }

    /// 积压过去以后,多占的要还:控制消息、加急的都不受上限约束,收方卡住一阵就能攒下几万条。
    #[test]
    fn a_past_backlog_is_given_back() {
        let mb = Mailbox::<[u64; 20], [u64; 20]>::new(8);
        for k in 0..60_000 {
            mb.push_control([k; 20]);
            mb.push_urgent([k; 20]);
        }
        let mut t = Taken::default();
        let mut n = 0;
        while !mb.is_empty() {
            mb.take(&mut t, 1024, false);
            for m in t.main.drain(..) {
                assert_eq!(m[0], n);
                n += 1;
            }
            t.urgent.clear();
        }
        assert_eq!(n, 60_000);
        mb.push_control([0; 20]);
        mb.take(&mut t, 1024, false);
        let g = lock(&mb.inner);
        let kept = [g.main.capacity(), g.urgent.capacity(), t.urgent.capacity()];
        assert!(kept.iter().all(|c| *c <= KEEP), "{kept:?}");
    }

    /// 还排着的并进去、位置不动;取走了的另放一条;关了以后不再放。
    #[test]
    fn urgent_messages_merge_until_taken() {
        let mb = Mailbox::<(u8, u32), u8>::new(4);
        let add = |o: &mut (u8, u32), n: (u8, u32)| o.1 += n.1;
        let mut t = Taken::default();
        for round in 0..3u32 {
            let a = mb.push_urgent_merged(None, (1u8, 1u32), add);
            assert_eq!(a, u64::from(round) * 6);
            mb.push_urgent((9u8, 0u32));
            let b = mb.push_urgent_merged(None, (2u8, 1u32), add);
            for _ in 0..1000 {
                assert_eq!(mb.push_urgent_merged(Some(a), (1u8, 1u32), add), a);
                assert_eq!(mb.push_urgent_merged(Some(b), (2u8, 2u32), add), b);
            }
            mb.take(&mut t, 1, false);
            assert_eq!(t.urgent, [(1, 1001), (9, 0), (2, 2001)]);
            t.urgent.clear();
            // 编号是旧的:不能并到别的头上
            let c = mb.push_urgent_merged(Some(b), (2u8, 5u32), add);
            assert!(c > b);
            mb.take(&mut t, 1, false);
            assert_eq!(t.urgent, [(2, 5)]);
            t.urgent.clear();
            mb.push_urgent((0u8, 0u32));
            mb.push_urgent((0u8, 0u32));
            mb.take(&mut t, 1, false);
            t.urgent.clear();
        }
        mb.close();
        let n = mb.push_urgent_merged(None, (1u8, 1u32), add);
        mb.push_urgent_merged(Some(n), (1u8, 1u32), add);
        assert!(mb.is_empty());
    }

    /// 被拒过的登记了等待,之后哪怕又送成功了,也要等到那次叫醒。
    ///
    /// 会话线程的重放先看是不是堵着,后面又会送别的;送成功就取消登记的话,重放再也没人叫。
    #[test]
    fn a_later_success_does_not_cancel_the_wake() {
        let mb = Mailbox::<u8, u8>::new(4);
        let woken = Arc::new(AtomicUsize::new(0));
        let w: Waker = {
            let n = woken.clone();
            Arc::new(move || {
                n.fetch_add(1, SeqCst);
            })
        };
        let mut t = Taken::default();
        for k in 0..4 {
            assert!(mb.try_push(1usize, k, None).is_ok());
        }
        assert!(mb.try_push(2usize, 9u8, Some((1, &w))).is_err());
        // 只腾出一点,还没到叫醒的界线;这时又送成功一条小的
        mb.take(&mut t, 1, true);
        assert!(mb.try_push(1usize, 5u8, Some((1, &w))).is_ok());
        assert_eq!(woken.load(SeqCst), 0);
        mb.take(&mut t, 100, true);
        assert_eq!(woken.load(SeqCst), 1);
        assert_eq!(t.main, [0, 1, 2, 3, 5]);
        mb.take(&mut t, 100, false);
        assert_eq!(woken.load(SeqCst), 1, "只叫一次");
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
                let first = p.try_push(1usize, 1u8, None).is_ok();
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
                assert!(p.try_push(1usize, 1u8, None).is_ok());
                let mut m = 2u8;
                while let Err(back) = p.try_push(1usize, m, Some((1, &w))) {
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

    /// 被拒、登记了等待,之后不管哪一步又送成功,都恰好被叫醒一次。
    #[test]
    fn a_later_success_does_not_cancel_the_wake() {
        use loom::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        loom::model(|| {
            let mb = loom::sync::Arc::new(Mailbox::<u8, u8>::new(2));
            let woken = loom::sync::Arc::new(AtomicUsize::new(0));
            assert!(mb.try_push(1usize, 1u8, None).is_ok());
            assert!(mb.try_push(1usize, 2u8, None).is_ok());
            let (p, n) = (mb.clone(), woken.clone());
            let t = loom::thread::spawn(move || {
                let w: Waker = Arc::new(move || {
                    n.fetch_add(1, SeqCst);
                });
                let refused = p.try_push(2usize, 3u8, Some((1, &w))).is_err();
                // 腾出位置没有都有可能:送成功了也不取消上面的登记
                let _ = p.try_push(1usize, 4u8, Some((1, &w)));
                refused
            });
            let mut m = vec![];
            for _ in 0..2 {
                let mut t = Taken::default();
                mb.take(&mut t, 1, false);
                m.extend(t.main);
            }
            let refused = t.join().unwrap();
            // 取空:登记过的到这时一定都叫到了
            while mb.load() > 0 {
                let mut t = Taken::default();
                mb.take(&mut t, 9, false);
                m.extend(t.main);
            }
            let n = woken.load(SeqCst);
            // 第二次投递也可能被拒、另登记一次
            assert!(if refused { n >= 1 } else { n <= 1 }, "{refused} {n}");
            assert_eq!(m[..2], [1, 2]);
        });
    }
}
