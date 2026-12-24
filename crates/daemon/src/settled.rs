//! `show status kernel [wait [timeout N]]`:内核路由写完了没有。
//!
//! 等待在临时线程里逐段做,主线程和别的客户端照常工作。每一段都只等"收到命令之前已经收下的":
//!
//! 1. 主线程队列里排在前面的(接口变化);
//! 2. 会话线程手里攒着的更新、OSPF 已排上或正在算的那一轮、从内核学来的;
//! 3. 路由表:连同多级 pipe、递归下一跳引出的后果(`Rib::fence`);
//! 4. ROA 变化引起的重载由主线程发起,所以主线程、2、3 再来一遍。路由变化不会反过来改 ROA,两遍就够;
//! 5. 内核线程:标记之前排进导出队列的都取走,并且写完、有了结果。
//!
//! 哪一段没等到都答"没写完",不猜。

use crate::bgp::BgpMsg;
use crate::krt::KrtMsg;
use crate::msg::Msg;
use crate::ospfd::OspfMsg;
use crate::rpkid::RpkiMsg;
use rbird_core::{BTime, ProtoId};
use rbird_rib::Rib;
use rbird_sys::{Lane, Mailbox};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::time::Duration;

/// 同时最多几个客户端在等:每个占一个线程。
pub const MAX_WAITS: usize = 16;
/// `timeout 0` 是看一眼;各段总要走一趟,给它这么久(微秒)。
pub const GLANCE: i64 = 200_000;

/// 一个内核协议还欠多少。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Progress {
    /// 已进路由表、内核还没确认的。
    pub pending: usize,
    /// 内核拒绝的。
    pub failed: usize,
    /// 最久的一条等了多久(微秒);没有欠的为 0。
    pub oldest: i64,
}

/// 内核写入落后多少。内核线程每轮更新一次;它可能卡在内核里等锁,所以另记这一轮从什么时候开始。
#[derive(Default)]
pub struct Backlog {
    /// 还没写的里最早的一条是什么时候排进来的;0 是没有。
    since: AtomicI64,
    /// 正在处理的这一轮什么时候开始;0 是空闲。
    turn: AtomicI64,
    pending: AtomicUsize,
}

/// 一轮这么久以内不算卡住(微秒)。
const TURN: i64 = 100_000;

impl Backlog {
    pub fn begin(&self, now: BTime) {
        self.turn.store(now.0, Relaxed);
    }
    pub fn end(&self, since: Option<BTime>, pending: usize) {
        self.since.store(since.map_or(0, |t| t.0), Relaxed);
        self.pending.store(pending, Relaxed);
        self.turn.store(0, Relaxed);
    }
    pub fn pending(&self) -> usize {
        self.pending.load(Relaxed)
    }
    /// 最久的一条等了多久(微秒)。
    pub fn age(&self, now: BTime) -> Option<i64> {
        let (since, turn) = (self.since.load(Relaxed), self.turn.load(Relaxed));
        let stuck = turn != 0 && now.0 - turn > TURN;
        match (since, stuck) {
            (0, false) => None,
            (0, true) => Some(now.0 - turn),
            (s, _) => Some((now.0 - s).max(0)),
        }
    }
}

/// 客户端手里的等待;客户端断开时丢掉它,线程随即退出。
pub struct Wait {
    pub id: u64,
    pub deadline: BTime,
    /// 重配置还没做完,没有开始。
    pub queued: bool,
    cancel: Arc<AtomicBool>,
}

impl Wait {
    pub fn new(id: u64, deadline: BTime) -> Self {
        Self {
            id,
            deadline,
            queued: true,
            cancel: Arc::default(),
        }
    }
}

impl Drop for Wait {
    fn drop(&mut self) {
        self.cancel.store(true, Relaxed);
    }
}

#[derive(Clone)]
pub struct Parts {
    pub main: Mailbox<Msg>,
    pub bgp: Vec<Mailbox<BgpMsg>>,
    pub ospf: Mailbox<OspfMsg>,
    pub rpki: Mailbox<RpkiMsg>,
    pub krt: Mailbox<KrtMsg>,
    pub rib: Arc<Rib>,
}

struct Waiter {
    p: Parts,
    deadline: BTime,
    cancel: Arc<AtomicBool>,
}

/// 起等待线程,结果由 `Msg::KernelWaited` 报回:全部写完时是各协议的结果,没等到是 `None`。
pub fn spawn(p: Parts, w: &Wait) -> std::io::Result<()> {
    let id = w.id;
    let w = Waiter {
        p,
        deadline: w.deadline,
        cancel: w.cancel.clone(),
    };
    std::thread::Builder::new()
        .name("kernel-wait".into())
        .spawn(move || {
            let r = w.run();
            if !w.cancel.load(Relaxed) {
                let _ = w.p.main.send_wait(Lane::Control, Msg::KernelWaited(id, r));
            }
        })
        .map(drop)
}

/// 平滑重启放开之后、写内核之前:等已经排上的 OSPF 重算做完,连同它引出的下一跳重算。
/// 只看"排上的做完没有",`limit`(微秒)是上限。结果由 `Msg::GrSettled` 报回。
pub fn before_kernel(p: Parts, limit: i64) -> std::io::Result<()> {
    let w = Waiter {
        p,
        deadline: BTime(BTime::now().0 + limit),
        cancel: Arc::default(),
    };
    std::thread::Builder::new()
        .name("gr-settle".into())
        .spawn(move || {
            let ok = w.routes().is_some();
            let _ = w.p.main.send_wait(Lane::Control, Msg::GrSettled(ok));
        })
        .map(drop)
}

impl Waiter {
    fn routes(&self) -> Option<()> {
        self.ask(|tx| {
            let m = OspfMsg::Sync(tx);
            self.p.ospf.send_wait(Lane::Control, m).is_ok()
        })?;
        self.fence()
    }

    fn run(&self) -> Option<Vec<(ProtoId, Progress)>> {
        for _ in 0..2 {
            self.ask(|tx| self.p.main.send_wait(Lane::Control, Msg::Mark(tx)).is_ok())?;
            self.sources()?;
            self.fence()?;
        }
        self.ask(|tx| {
            self.p
                .krt
                .send_wait(Lane::Control, KrtMsg::Sync(tx))
                .is_ok()
        })?
        .pop()
    }

    fn left(&self) -> Option<Duration> {
        if self.cancel.load(Relaxed) {
            return None;
        }
        let us = self.deadline.0 - BTime::now().0;
        (us > 0).then(|| Duration::from_micros(us as u64))
    }

    /// 发问并等全部答复。
    fn ask<T>(&self, send: impl Fn(Sender<T>) -> bool) -> Option<Vec<T>> {
        let (tx, rx) = channel();
        send(tx).then_some(())?;
        self.collect(&rx)
    }

    /// 收到各处都放开发送端为止。
    fn collect<T>(&self, rx: &Receiver<T>) -> Option<Vec<T>> {
        let mut v = Vec::new();
        loop {
            // 切成小段,客户端断开了能及时停
            let t = self.left()?.min(Duration::from_millis(100));
            match rx.recv_timeout(t) {
                Ok(x) => v.push(x),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Some(v),
            }
        }
    }

    /// 各来源把手里的都送进路由表。
    fn sources(&self) -> Option<()> {
        let n = self.p.bgp.len() + 2;
        let v = self.ask(|tx| {
            let c = Lane::Control;
            self.p
                .bgp
                .iter()
                .all(|b| b.send_wait(c, BgpMsg::Sync(tx.clone())).is_ok())
                && self.p.ospf.send_wait(c, OspfMsg::Sync(tx.clone())).is_ok()
                && self.p.krt.send_wait(c, KrtMsg::Learned(tx)).is_ok()
        })?;
        // RPKI 线程收下就送完,问一句就知道前面的都处理过了
        self.ask(|tx| {
            self.p
                .rpki
                .send_wait(Lane::Control, RpkiMsg::Status(Vec::new(), tx))
                .is_ok()
        })?;
        (v.len() == n).then_some(())
    }

    fn fence(&self) -> Option<()> {
        let f = self.p.rib.fence();
        loop {
            if f.wait(self.left()?.min(Duration::from_millis(100))) {
                return Some(());
            }
        }
    }
}
