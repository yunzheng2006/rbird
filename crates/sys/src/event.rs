//! 单线程事件循环:描述符就绪、计时到点、别的线程发来的消息,统一从 `poll` 取。
//!
//! 每个工作线程自己有一个 `Reactor`,互不共享;别的线程只拿得到 `Mailbox`。

use crate::fd::{cvt, own};
use crate::hash::FastHasher;
use rbird_core::pressure::Alarm;
use rbird_core::time::BTime;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::hash::BuildHasherDefault;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, TryLockError};

/// 描述符的标识,由使用者自己编号。`u64::MAX` 保留。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Token(pub u64);

/// 计时器的标识,由使用者自己编号;同一编号再设一次等于改时间。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct TimerId(pub u64);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Interest {
    pub read: bool,
    pub write: bool,
}

impl Interest {
    pub const NONE: Self = Self {
        read: false,
        write: false,
    };
    pub const READ: Self = Self {
        read: true,
        write: false,
    };
    pub const WRITE: Self = Self {
        read: false,
        write: true,
    };
    pub const BOTH: Self = Self {
        read: true,
        write: true,
    };
}

#[derive(Debug)]
pub enum Event<M> {
    /// 出错和对端关闭都算可读,让调用者从 `read` 的返回值得知原因。
    Io {
        token: Token,
        readable: bool,
        writable: bool,
    },
    Timer(TimerId),
    /// 别的线程用 `Mailbox::set_flag` 置了位。
    Flag(u32),
    Msg(M),
}

/// 消息分两条队,`Control` 总是先处理。
///
/// 会互相影响次序的消息必须走同一条:同一前缀的更新与撤销都走 `Data`,
/// `Control` 只放个数天然有限的东西(协议启停、接口变化、命令)。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lane {
    Control,
    Data,
}

/// 没投出去的消息原样还给调用者。
#[derive(Debug, PartialEq, Eq)]
pub enum SendError<M> {
    /// 队满:该合并的合并,该停读的停读;等 `Mailbox::has_room` 再试。
    Full(M),
    /// 对方线程已经退出。
    Closed(M),
}

struct Queues<M> {
    /// 连同进队时刻,用来量排队时延。
    control: VecDeque<(BTime, M)>,
    data: VecDeque<(BTime, M)>,
}

struct Shared<M> {
    queues: Mutex<Queues<M>>,
    /// 队列腾出位置时唤醒 `send_wait`。
    room: Condvar,
    /// 每条队的上限。
    cap: usize,
    flags: Box<[AtomicU64]>,
    /// `flags` 里哪些字可能有事,一位对应一个字:标志位按最多的通道数预留,
    /// 每次醒来全扫一遍比处理一条更新还贵。
    dirty: Box<[AtomicU64]>,
    gauge: Arc<QueueGauge>,
    wake: OwnedFd,
    /// 不必写唤醒描述符:写过了,或者对方醒着。只在对方睡下前那一刻放开,见 `Reactor::poll`,
    /// 所以处理事件时自己给自己置位、别的线程再来投递,都不花系统调用。
    signalled: AtomicBool,
    closed: AtomicBool,
}

/// 一个线程的排队情况,压力监视线程无锁读取。
#[derive(Default)]
pub struct QueueGauge {
    len: AtomicUsize,
    /// 队头消息的进队时刻(微秒);0 表示队空。
    head_since: AtomicI64,
    /// 上次读取以来处理过的消息里最长的等待(微秒)。
    max_wait: AtomicI64,
    /// 排得太久时叫醒监视线程。
    alarm: OnceLock<Arc<Alarm>>,
}

impl QueueGauge {
    pub fn len(&self) -> usize {
        self.len.load(Ordering::Acquire)
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn watch(&self, a: Arc<Alarm>) {
        let _ = self.alarm.set(a);
    }
    fn delayed(&self, us: i64) {
        if let Some(a) = self.alarm.get() {
            a.delayed(us);
        }
    }
    /// 排队时延:已处理的最长等待与队头已等的时间,取大的。读一次就把前者清零。
    pub fn take_delay(&self, now: BTime) -> i64 {
        let done = self.max_wait.swap(0, Ordering::Relaxed);
        let head = self.head_since.load(Ordering::Relaxed);
        let cur = if head == 0 { 0 } else { now.0 - head };
        done.max(cur)
    }
}

/// 往另一个线程的事件循环投递消息。可以随便克隆。
///
/// 队列有上限。**工作线程之间只准用 `try_send`**:互相等对方腾位置会死锁。
pub struct Mailbox<M>(Arc<Shared<M>>);

impl<M> Clone for Mailbox<M> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<M> Mailbox<M> {
    pub fn try_send(&self, lane: Lane, m: M) -> Result<(), SendError<M>> {
        self.push(lock(&self.0.queues), lane, m)
    }

    /// 队满就等。只给不被对方等待的线程用(主线程、监视线程)。
    pub fn send_wait(&self, lane: Lane, m: M) -> Result<(), SendError<M>> {
        let mut q = lock(&self.0.queues);
        while self.0.lane(&mut q, lane).len() >= self.0.cap && !self.is_closed() {
            q = self.0.room.wait(q).unwrap_or_else(|e| e.into_inner());
        }
        self.push(q, lane, m)
    }

    fn push(&self, mut q: MutexGuard<'_, Queues<M>>, lane: Lane, m: M) -> Result<(), SendError<M>> {
        if self.is_closed() {
            return Err(SendError::Closed(m));
        }
        let l = self.0.lane(&mut q, lane);
        if l.len() >= self.0.cap {
            return Err(SendError::Full(m));
        }
        let now = BTime::now();
        l.push_back((now, m));
        let head = self.0.publish(&q);
        drop(q);
        // 对方卡住了自己报不出来,由还在投递的一方看
        self.0.gauge.delayed(now.0 - head.unwrap_or(now.0));
        self.wake();
        Ok(())
    }

    /// 置一个标志位,对方收到 `Event::Flag(i)`;重复置位合并成一次。
    /// 不加锁、不分配内存、不会失败:BFD 报告状态变化只用这个。越界的编号忽略。
    pub fn set_flag(&self, i: u32) {
        let at = i as usize / 64;
        if let (Some(w), Some(d)) = (self.0.flags.get(at), self.0.dirty.get(at / 64)) {
            // 次序不能换:本字、汇总位、`signalled`。对方反过来看,见 `take_flags` 和 `busy`
            w.fetch_or(1 << (i % 64), Ordering::SeqCst);
            d.fetch_or(1 << (at % 64), Ordering::SeqCst);
            self.wake();
        }
    }

    pub fn has_room(&self, lane: Lane) -> bool {
        self.0.lane(&mut lock(&self.0.queues), lane).len() < self.0.cap
    }
    pub fn is_closed(&self) -> bool {
        self.0.closed.load(Ordering::Acquire)
    }
    pub fn gauge(&self) -> Arc<QueueGauge> {
        self.0.gauge.clone()
    }
    fn wake(&self) {
        if !self.0.signalled.swap(true, Ordering::SeqCst) {
            let one: u64 = 1;
            // SAFETY: 写 8 字节本地变量;eventfd 满了会返回 EAGAIN,此时对方必然会醒。
            unsafe {
                libc::write(self.0.wake.as_raw_fd(), (&one as *const u64).cast(), 8);
            }
        }
    }
}

impl<M> Shared<M> {
    /// 有标志位或消息等着取。
    ///
    /// 睡下之前先放开 `signalled` 再看这里:投递的一方若没被看到,它随后必然看到 `signalled`
    /// 已放开,会写唤醒描述符。两边都是"先写自己的、再读对方的",所以全用 `SeqCst`。
    fn busy(&self) -> bool {
        self.flagged() || !self.gauge.is_empty()
    }
    fn flagged(&self) -> bool {
        self.dirty.iter().any(|d| d.load(Ordering::SeqCst) != 0)
    }
    /// 取走置了的标志位。取的时候又来的,这里没看到也不会丢:睡下之前 `busy` 会看到。
    fn take_flags(&self, mut f: impl FnMut(u32)) {
        for (k, d) in self.dirty.iter().enumerate() {
            if d.load(Ordering::SeqCst) == 0 {
                continue;
            }
            let mut words = d.swap(0, Ordering::SeqCst);
            while words != 0 {
                let at = k * 64 + words.trailing_zeros() as usize;
                words &= words - 1;
                let Some(w) = self.flags.get(at) else {
                    continue;
                };
                let mut bits = w.swap(0, Ordering::SeqCst);
                while bits != 0 {
                    f(at as u32 * 64 + bits.trailing_zeros());
                    bits &= bits - 1;
                }
            }
        }
    }
    fn lane<'a>(&self, q: &'a mut Queues<M>, lane: Lane) -> &'a mut VecDeque<(BTime, M)> {
        match lane {
            Lane::Control => &mut q.control,
            Lane::Data => &mut q.data,
        }
    }
    /// 返回队头是什么时候进队的。
    fn publish(&self, q: &Queues<M>) -> Option<i64> {
        let head = [q.control.front(), q.data.front()]
            .into_iter()
            .flatten()
            .map(|e| e.0 .0.max(1))
            .min();
        self.gauge
            .head_since
            .store(head.unwrap_or(0), Ordering::Relaxed);
        self.gauge
            .len
            .store(q.control.len() + q.data.len(), Ordering::Release);
        head
    }
}

/// 线程 panic 会让整个进程退出(发布版 `panic = "abort"`),所以中毒的锁直接接着用。
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// 计时器集合。也可以脱离 `Reactor` 单独用(协议的纯逻辑测试)。
#[derive(Default)]
pub struct Timers {
    /// 只按编号存取,从不遍历;到点的先后全由 `by_time` 定。
    by_id: HashMap<TimerId, BTime, BuildHasherDefault<FastHasher>>,
    by_time: BTreeSet<(BTime, TimerId)>,
}

impl Timers {
    pub fn set(&mut self, id: TimerId, at: BTime) {
        self.cancel(id);
        self.by_id.insert(id, at);
        self.by_time.insert((at, id));
    }
    pub fn cancel(&mut self, id: TimerId) {
        if let Some(t) = self.by_id.remove(&id) {
            self.by_time.remove(&(t, id));
        }
    }
    pub fn deadline(&self, id: TimerId) -> Option<BTime> {
        self.by_id.get(&id).copied()
    }
    pub fn next(&self) -> Option<BTime> {
        self.by_time.first().map(|e| e.0)
    }
    pub fn pop_expired(&mut self, now: BTime) -> Option<TimerId> {
        let &(t, id) = self.by_time.first()?;
        if t > now {
            return None;
        }
        self.cancel(id);
        Some(id)
    }
}

pub struct Reactor<M> {
    epoll: OwnedFd,
    shared: Arc<Shared<M>>,
    /// 上一轮队列正被发送方占着,没取成。
    retry: bool,
    pub timers: Timers,
    stall: i64,
}

const WAKE: u64 = u64::MAX;
/// 一轮最多取多少条消息,免得消息洪水饿死计时器和套接字。
const MSG_BATCH: usize = 256;
/// 队列没取成时隔多久再试,微秒。必须真的睡:占着锁的普通线程可能正等着
/// 用本线程的 CPU,实时线程原地空转会让它永远放不了锁。
const RETRY_US: i64 = 500;

/// 事件循环的大小,建立时定死。
#[derive(Clone, Copy, Debug)]
pub struct ReactorSize {
    /// 每条消息队列的上限。
    pub queue: usize,
    /// 标志位个数。
    pub flags: usize,
    /// 队列内存在建立时就分配好(BFD、OSPF 线程用)。
    pub preallocate: bool,
}

impl Default for ReactorSize {
    fn default() -> Self {
        Self {
            queue: 4096,
            flags: 0,
            preallocate: false,
        }
    }
}

impl<M> Reactor<M> {
    pub fn new(size: ReactorSize) -> io::Result<(Self, Mailbox<M>)> {
        // SAFETY: 不涉及内存,返回值由 `own` 检查。
        let epoll = own(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) })?;
        // SAFETY: 同上。
        let wake = own(unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) })?;
        let prealloc = if size.preallocate { size.queue } else { 0 };
        let words = size.flags.div_ceil(64);
        let zeros = |n: usize| (0..n).map(|_| AtomicU64::new(0)).collect();
        let shared = Arc::new(Shared {
            queues: Mutex::new(Queues {
                control: VecDeque::with_capacity(prealloc),
                data: VecDeque::with_capacity(prealloc),
            }),
            room: Condvar::new(),
            cap: size.queue.max(1),
            flags: zeros(words),
            dirty: zeros(words.div_ceil(64)),
            gauge: Arc::default(),
            wake,
            signalled: AtomicBool::new(false),
            closed: AtomicBool::new(false),
        });
        let r = Self {
            epoll,
            shared: shared.clone(),
            retry: false,
            timers: Timers::default(),
            stall: 0,
        };
        r.ctl(
            libc::EPOLL_CTL_ADD,
            shared.wake.as_raw_fd(),
            WAKE,
            Interest::READ,
        )?;
        Ok((r, Mailbox(shared)))
    }

    pub fn mailbox(&self) -> Mailbox<M> {
        Mailbox(self.shared.clone())
    }

    fn ctl(&self, op: libc::c_int, fd: libc::c_int, data: u64, i: Interest) -> io::Result<()> {
        let mut events = 0;
        if i.read {
            events |= libc::EPOLLIN | libc::EPOLLRDHUP;
        }
        if i.write {
            events |= libc::EPOLLOUT;
        }
        let mut ev = libc::epoll_event {
            events: events as u32,
            u64: data,
        };
        // SAFETY: `ev` 在调用期间有效,内核只读。
        cvt(unsafe { libc::epoll_ctl(self.epoll.as_raw_fd(), op, fd, &mut ev) }).map(drop)
    }

    /// 水平触发。描述符关闭时内核会自动移除登记。
    ///
    /// 读写都不关心的一律不登记:登记着的话,什么都没要内核也照样报出错和挂断,而且一直报。停读时
    /// 对端复位连接,使用者又不去读,就会一直空转。等再关心时重新登记,那时马上就会报出来。
    pub fn register(&self, fd: &impl AsRawFd, token: Token, i: Interest) -> io::Result<()> {
        if i == Interest::NONE {
            return Ok(());
        }
        self.ctl(libc::EPOLL_CTL_ADD, fd.as_raw_fd(), token.0, i)
    }
    pub fn modify(&self, fd: &impl AsRawFd, token: Token, i: Interest) -> io::Result<()> {
        if i == Interest::NONE {
            return self.deregister(fd);
        }
        match self.ctl(libc::EPOLL_CTL_MOD, fd.as_raw_fd(), token.0, i) {
            // 先前什么都不关心,没有登记着
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                self.ctl(libc::EPOLL_CTL_ADD, fd.as_raw_fd(), token.0, i)
            }
            r => r,
        }
    }
    /// 本来就没登记着也算成功。
    pub fn deregister(&self, fd: &impl AsRawFd) -> io::Result<()> {
        match self.ctl(libc::EPOLL_CTL_DEL, fd.as_raw_fd(), 0, Interest::READ) {
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(()),
            r => r,
        }
    }

    /// 最近一次 `poll` 醒得比最早一个计时器的到点时刻晚了多少(微秒);没晚或没有计时器是 0。
    /// 进程被停、整机被抢占、本线程自己处理太久都算,分不出是哪种。每次 `poll` 重算,不累加。
    /// 计时器设得远时会少算,最多少算到那个计时器的到点时刻为止。
    pub fn stall(&self) -> i64 {
        self.stall
    }

    /// 等到至少有一件事发生(或被信号打断),把事件追加到 `out`。
    /// 顺序:到点的计时器、描述符、标志位、消息(`Control` 在前)。
    pub fn poll(&mut self, out: &mut Vec<Event<M>>) -> io::Result<()> {
        let timer = self
            .timers
            .next()
            .map(|t| t.0.saturating_sub(BTime::now().0).max(0));
        // 上轮没取成的,下面最多睡 0.5 毫秒,这期间也要能叫醒
        if self.retry || !self.shared.busy() {
            // 要用读改写:读到投递方写的值,才保证看得到它在那之前放进队列的东西
            self.shared.signalled.swap(false, Ordering::SeqCst);
        }
        let wait = if self.shared.flagged() {
            Some(0)
        } else if self.retry {
            Some(timer.map_or(RETRY_US, |t| t.min(RETRY_US)))
        } else if !self.shared.gauge.is_empty() {
            Some(0)
        } else {
            timer
        };
        let mut evs = [libc::epoll_event { events: 0, u64: 0 }; 64];
        let n = self.wait(&mut evs, wait);
        // 从这里到下次睡下之前都不用别人叫。也用读改写:普通的写会截断投递方那边的次序,
        // 下次放开时就不保证看得到它放进队列的东西
        self.shared.signalled.swap(true, Ordering::SeqCst);
        let n = match n {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => 0,
            Err(e) => return Err(e),
        };

        let now = BTime::now();
        self.stall = self.timers.next().map_or(0, |t| (now.0 - t.0).max(0));
        while let Some(id) = self.timers.pop_expired(now) {
            out.push(Event::Timer(id));
        }
        for ev in evs.iter().take(n) {
            let (events, data) = (ev.events as libc::c_int, ev.u64);
            if data == WAKE {
                let mut b = 0u64;
                // SAFETY: 读 8 字节到本地变量。
                unsafe {
                    libc::read(self.shared.wake.as_raw_fd(), (&mut b as *mut u64).cast(), 8);
                }
                continue;
            }
            let bad = events & (libc::EPOLLERR | libc::EPOLLHUP) != 0;
            out.push(Event::Io {
                token: Token(data),
                readable: bad || events & (libc::EPOLLIN | libc::EPOLLRDHUP) != 0,
                writable: bad || events & libc::EPOLLOUT != 0,
            });
        }
        self.shared.take_flags(|i| out.push(Event::Flag(i)));
        // 不等锁:发送方可能是低优先级线程,拿着锁被抢占时 BFD、OSPF 线程不能陪着等。
        let mut q = match self.shared.queues.try_lock() {
            Ok(q) => q,
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
            Err(TryLockError::WouldBlock) => {
                self.retry = true;
                return Ok(());
            }
        };
        self.retry = false;
        let c = q.control.len().min(MSG_BATCH);
        let d = q.data.len().min(MSG_BATCH - c);
        let mut oldest = now.0;
        let Queues { control, data } = &mut *q;
        out.extend(control.drain(..c).chain(data.drain(..d)).map(|(t, m)| {
            oldest = oldest.min(t.0);
            Event::Msg(m)
        }));
        self.shared.publish(&q);
        drop(q);
        if c + d > 0 {
            let g = &self.shared.gauge;
            g.max_wait.fetch_max(now.0 - oldest, Ordering::Relaxed);
            g.delayed(now.0 - oldest);
            self.shared.room.notify_all();
        }
        Ok(())
    }

    /// `wait` 是微秒;`None` 表示一直等。
    fn wait(&self, evs: &mut [libc::epoll_event], wait: Option<i64>) -> io::Result<usize> {
        let ts = wait.map(|us| libc::timespec {
            tv_sec: us / 1_000_000,
            tv_nsec: (us % 1_000_000) * 1000,
        });
        let p = ts.as_ref().map_or(std::ptr::null(), |t| t as *const _);
        // SAFETY: 缓冲区长度与传入的个数一致,超时指针为空或指向本地变量。
        let r = unsafe {
            libc::epoll_pwait2(
                self.epoll.as_raw_fd(),
                evs.as_mut_ptr(),
                evs.len() as libc::c_int,
                p,
                std::ptr::null(),
            )
        };
        match cvt(r) {
            // 5.11 之前的内核没有 epoll_pwait2:退回毫秒精度,向上取整免得空转。
            Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => {
                let ms = wait.map_or(-1, |us| us.saturating_add(999) / 1000);
                // SAFETY: 同上。
                cvt(unsafe {
                    libc::epoll_wait(
                        self.epoll.as_raw_fd(),
                        evs.as_mut_ptr(),
                        evs.len() as libc::c_int,
                        ms.min(i32::MAX as i64) as libc::c_int,
                    )
                })
                .map(|n| n as usize)
            }
            r => r.map(|n| n as usize),
        }
    }
}

impl<M> Drop for Reactor<M> {
    fn drop(&mut self) {
        self.shared.closed.store(true, Ordering::Release);
        let mut q = lock(&self.shared.queues);
        q.control.clear();
        q.data.clear();
        self.shared.publish(&q);
        drop(q);
        self.shared.room.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 发送方拿着队列锁不放时,计时器照常到点,锁一放消息就到。
    #[test]
    fn a_held_queue_lock_does_not_delay_timers() {
        let (mut r, mb) = Reactor::<u8>::new(ReactorSize::default()).unwrap();
        mb.try_send(Lane::Data, 7).unwrap();
        let shared = r.shared.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let _q = lock(&shared.queues);
            tx.send(()).unwrap();
            let _ = wait.recv();
        });
        rx.recv().unwrap();
        r.timers.set(TimerId(1), BTime(BTime::now().0 + 5_000));
        let mut out = Vec::new();
        while out.is_empty() {
            // 等锁的话这里永远回不来
            r.poll(&mut out).unwrap();
        }
        assert!(matches!(out[..], [Event::Timer(TimerId(1))]));
        go.send(()).unwrap();
        holder.join().unwrap();
        out.clear();
        while out.is_empty() {
            r.poll(&mut out).unwrap();
        }
        assert!(matches!(out[..], [Event::Msg(7)]));
    }

    #[test]
    fn timers_fire_in_order_and_can_be_moved() {
        let mut t = Timers::default();
        t.set(TimerId(1), BTime(30));
        t.set(TimerId(2), BTime(10));
        t.set(TimerId(1), BTime(5));
        t.set(TimerId(3), BTime(7));
        t.cancel(TimerId(3));
        assert_eq!(t.next(), Some(BTime(5)));
        assert_eq!(t.pop_expired(BTime(9)), Some(TimerId(1)));
        assert_eq!(t.pop_expired(BTime(9)), None);
        assert_eq!(t.pop_expired(BTime(10)), Some(TimerId(2)));
        assert_eq!(t.next(), None);
    }

    #[test]
    fn messages_wake_and_keep_order() {
        let (mut r, mb) = Reactor::<u32>::new(ReactorSize {
            queue: 16,
            ..Default::default()
        })
        .unwrap();
        let h = std::thread::spawn(move || {
            for i in 0..5000 {
                mb.send_wait(Lane::Data, i).unwrap();
            }
        });
        let mut got = Vec::new();
        while got.len() < 5000 {
            let mut ev = Vec::new();
            r.poll(&mut ev).unwrap();
            got.extend(ev.into_iter().filter_map(|e| match e {
                Event::Msg(m) => Some(m),
                _ => None,
            }));
        }
        h.join().unwrap();
        assert!(got.iter().copied().eq(0..5000));
    }

    #[test]
    fn timer_wakes_with_sub_millisecond_precision() {
        let (mut r, _mb) = Reactor::<()>::new(ReactorSize::default()).unwrap();
        let start = BTime::now();
        r.timers.set(TimerId(7), BTime(start.0 + 1500));
        let mut ev = Vec::new();
        while ev.is_empty() {
            r.poll(&mut ev).unwrap();
        }
        assert!(matches!(ev[0], Event::Timer(TimerId(7))));
        assert!(BTime::now().0 - start.0 >= 1500);
    }

    #[test]
    fn send_after_reactor_is_gone_returns_message() {
        let (r, mb) = Reactor::<u8>::new(ReactorSize::default()).unwrap();
        drop(r);
        assert_eq!(mb.try_send(Lane::Data, 3), Err(SendError::Closed(3)));
        assert_eq!(mb.send_wait(Lane::Data, 3), Err(SendError::Closed(3)));
    }

    #[test]
    fn queue_is_bounded_and_control_goes_first() {
        let (mut r, mb) = Reactor::<u8>::new(ReactorSize {
            queue: 2,
            flags: 70,
            preallocate: true,
        })
        .unwrap();
        for i in 0..2 {
            mb.try_send(Lane::Data, i).unwrap();
        }
        assert_eq!(mb.try_send(Lane::Data, 9), Err(SendError::Full(9)));
        assert!(!mb.has_room(Lane::Data));
        mb.try_send(Lane::Control, 7).unwrap();
        mb.set_flag(69);
        mb.set_flag(69);
        mb.set_flag(1000);
        assert!(mb.gauge().take_delay(BTime(BTime::now().0 + 50_000)) >= 50_000);
        let mut ev = Vec::new();
        r.poll(&mut ev).unwrap();
        assert!(matches!(
            ev[..],
            [Event::Flag(69), Event::Msg(7), Event::Msg(0), Event::Msg(1)]
        ));
        assert!(mb.has_room(Lane::Data) && mb.gauge().is_empty());
    }

    #[test]
    fn stall_is_how_late_the_first_timer_is() {
        let (mut r, mb) = Reactor::<()>::new(ReactorSize {
            flags: 1,
            ..Default::default()
        })
        .unwrap();
        let mut ev = Vec::new();
        let ms = |n: i64| BTime(BTime::now().0 + n * 1000);
        // 没有计时器,晚多久都不算
        mb.set_flag(0);
        std::thread::sleep(std::time::Duration::from_millis(20));
        r.poll(&mut ev).unwrap();
        assert_eq!(r.stall(), 0);
        // 别的事叫醒的,还没到点
        r.timers.set(TimerId(1), ms(60_000));
        mb.set_flag(0);
        r.poll(&mut ev).unwrap();
        assert_eq!(r.stall(), 0);
        // 处理事件时耽误了:按最早的一个算,不管它还在不在取走的事件里
        r.timers.set(TimerId(2), ms(0));
        r.timers.set(TimerId(3), ms(20));
        std::thread::sleep(std::time::Duration::from_millis(50));
        r.poll(&mut ev).unwrap();
        assert!(r.stall() >= 50_000, "{}", r.stall());
        // 不累加
        mb.set_flag(0);
        r.poll(&mut ev).unwrap();
        assert_eq!(r.stall(), 0);
    }

    /// 多个线程同时置位、对方边取边睡:一个都不能漏,也不能睡过去。
    #[test]
    fn flags_are_never_lost() {
        const N: usize = 20_000;
        let (mut r, mb) = Reactor::<()>::new(ReactorSize {
            queue: 1,
            flags: N,
            preallocate: false,
        })
        .unwrap();
        let count: Arc<Vec<AtomicU64>> = Arc::new((0..N).map(|_| AtomicU64::new(0)).collect());
        let ts: Vec<_> = (0..4u64)
            .map(|t| {
                let (mb, count) = (mb.clone(), count.clone());
                std::thread::spawn(move || {
                    let mut x = t * 2 + 1;
                    for k in 0..100_000 {
                        x = x
                            .wrapping_mul(6364136223846793005)
                            .wrapping_add(1442695040888963407);
                        // 一半挤在少数几个上
                        let i = (x >> 33) as usize % if k % 2 == 0 { 3 } else { N };
                        count[i].fetch_add(1, Ordering::SeqCst);
                        mb.set_flag(i as u32);
                        if k % 64 == 0 {
                            std::thread::yield_now();
                        }
                    }
                })
            })
            .collect();
        let mut seen = vec![0; N];
        let total = |s: &[u64]| s.iter().sum::<u64>();
        let mut ev = Vec::new();
        // 漏了一次唤醒就会一直睡,靠定时器醒来判失败
        while total(&seen) < 400_000 {
            r.timers.set(TimerId(1), BTime(BTime::now().0 + 10_000_000));
            r.poll(&mut ev).unwrap();
            for e in ev.drain(..) {
                match e {
                    Event::Flag(i) => seen[i as usize] = count[i as usize].load(Ordering::SeqCst),
                    _ => panic!("还差 {} 次", 400_000 - total(&seen)),
                }
            }
        }
        ts.into_iter().for_each(|t| t.join().unwrap());
        assert!((0..N).all(|i| seen[i] == count[i].load(Ordering::SeqCst)));
    }

    /// 醒着的时候不管谁来叫都不写唤醒描述符,下一轮照样取得到。
    #[test]
    fn no_syscall_while_awake() {
        let (mut r, mb) = Reactor::<u8>::new(ReactorSize {
            queue: 8,
            flags: 100,
            preallocate: false,
        })
        .unwrap();
        let written = |r: &Reactor<u8>| {
            let mut b = 0u64;
            let to = (&mut b as *mut u64).cast();
            // SAFETY: 读 8 字节到本地变量。
            unsafe { libc::read(r.shared.wake.as_raw_fd(), to, 8) == 8 }
        };
        let mut ev = vec![];
        r.timers.set(TimerId(1), BTime(0));
        r.poll(&mut ev).unwrap();
        ev.clear();
        for _ in 0..3 {
            mb.set_flag(70);
            let m = mb.clone();
            std::thread::spawn(move || m.try_send(Lane::Data, 5).unwrap())
                .join()
                .unwrap();
            assert!(!written(&r));
            r.poll(&mut ev).unwrap();
            let n = ev.drain(..).map(|e| match e {
                Event::Flag(i) => i,
                Event::Msg(m) => m as u32,
                _ => panic!(),
            });
            assert_eq!(n.collect::<Vec<_>>(), [70, 5]);
        }
    }

    /// 停读期间对端复位:不能一直报,不然收发线程空转;恢复读的时候马上报出来。
    #[test]
    fn a_reset_while_paused_is_told_only_after_resuming() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        let (mut r, _mb) = Reactor::<()>::new(ReactorSize::default()).unwrap();
        // 开头就停着的(`register` 时什么都不关心)、中途停的
        for from_start in [false, true] {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let peer = TcpStream::connect(l.local_addr().unwrap()).unwrap();
            let (mut s, _) = l.accept().unwrap();
            s.set_nonblocking(true).unwrap();
            if from_start {
                r.register(&s, Token(5), Interest::NONE).unwrap();
            } else {
                r.register(&s, Token(5), Interest::READ).unwrap();
                r.modify(&s, Token(5), Interest::NONE).unwrap();
            }
            // 对方还有没读的就关掉,内核发的是 RST
            s.write_all(b"x").unwrap();
            assert_eq!(peer.peek(&mut [0; 1]).unwrap(), 1);
            drop(peer);
            let mut ev = vec![];
            r.timers.set(TimerId(1), BTime(BTime::now().0 + 50_000));
            while ev.is_empty() {
                r.poll(&mut ev).unwrap();
            }
            assert!(matches!(ev[..], [Event::Timer(TimerId(1))]), "{ev:?}");
            ev.clear();
            r.modify(&s, Token(5), Interest::READ).unwrap();
            r.timers.set(TimerId(1), BTime(BTime::now().0 + 5_000_000));
            while ev.is_empty() {
                r.poll(&mut ev).unwrap();
            }
            let told: Event<()> = Event::Io {
                token: Token(5),
                readable: true,
                writable: true,
            };
            assert_eq!(format!("{:?}", ev[0]), format!("{told:?}"));
            let e = s.read(&mut [0; 8]).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(libc::ECONNRESET));
            // 没登记着的再停、再撤都不算错
            r.modify(&s, Token(5), Interest::NONE).unwrap();
            r.modify(&s, Token(5), Interest::NONE).unwrap();
            r.deregister(&s).unwrap();
            r.timers.cancel(TimerId(1));
        }
    }

    /// 消息同理:对方边取边睡,不能有一条留在队里没人叫。
    #[test]
    fn messages_are_never_stranded() {
        let (mut r, mb) = Reactor::<u32>::new(ReactorSize {
            queue: 64,
            ..Default::default()
        })
        .unwrap();
        const N: u32 = 100_000;
        let ts = [0, 1].map(|t| {
            let mb = mb.clone();
            std::thread::spawn(move || {
                for k in 0..N {
                    mb.send_wait(Lane::Data, k).unwrap();
                    // 让对方常常睡下
                    if k % 8 == t {
                        std::thread::yield_now();
                    }
                }
            })
        });
        let (mut ev, mut n) = (vec![], 0);
        while n < 2 * N {
            r.timers.set(TimerId(1), BTime(BTime::now().0 + 10_000_000));
            r.poll(&mut ev).unwrap();
            for e in ev.drain(..) {
                assert!(matches!(e, Event::Msg(_)), "睡过去了,收到 {n} 条");
                n += 1;
            }
        }
        ts.into_iter().for_each(|t| t.join().unwrap());
    }
}
