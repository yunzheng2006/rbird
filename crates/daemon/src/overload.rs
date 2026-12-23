//! 过载时做什么(设计文档 5.2、5.3)。监视线程只管量和判级;动作由主线程按 [`Control`] 的
//! 要求做。读取限速在会话线程里直接看 `Pressure`,不经过这里。

use crate::limits::Limits;
use crate::msg::Msg;
use rbird_core::pressure::PressureLevel as Level;
use rbird_core::{BTime, ChannelId, Pressure};
use rbird_sys::event::QueueGauge;
use rbird_sys::pressure::{judge_cpu, judge_memory, Hysteresis, Reason, Sample, Sampler};
use rbird_sys::thread::{spawn, Class};
use rbird_sys::{log, Lane, Mailbox};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

const PERIOD: Duration = Duration::from_millis(200);

/// 监视线程的结论,级别变了才报。
#[derive(Clone, Copy, Debug)]
pub struct Report {
    pub mem: (Level, Reason),
    pub cpu: (Level, Reason),
    pub sample: Sample,
}

/// 最近一次采样,给 `show status load` 看。级别没变时不通知主线程,所以单独放一份。
static LAST: Mutex<Option<Report>> = Mutex::new(None);

pub fn last() -> Option<Report> {
    *LAST.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn monitor(
    l: &Limits,
    p: Arc<Pressure>,
    gauges: Vec<Arc<QueueGauge>>,
    main: Mailbox<Msg>,
    backlog: Arc<crate::settled::Backlog>,
) -> std::io::Result<()> {
    let lag = l.kernel_lag;
    let (memory, share, th) = (l.memory, l.ram_share, l.thresholds);
    let warn = |w: &str| log!(Warn, "{w}");
    spawn("pressure", Class::Normal, l.sched, warn, move || {
        let mut s = Sampler::new(memory, share);
        let (mut mem, mut cpu) = (Hysteresis::default(), Hysteresis::default());
        let mut unsent = false;
        let mut trim = Trim::default();
        let mut next = lag;
        while !main.is_closed() {
            std::thread::sleep(PERIOD);
            if trim.due(p.accounts().iter().map(|a| a.1).sum()) {
                let t = BTime::now();
                rbird_sys::process::trim_heap();
                let ms = (BTime::now().0 - t.0) / 1000;
                if ms > 100 {
                    // 期间要分配内存的线程都可能被挡住
                    log!(Warn, "Returning unused memory took {ms} ms");
                }
            }
            let now = BTime::now();
            next = kernel_lag(&backlog, now, lag, next);
            let queues = gauges.iter().map(|g| g.take_delay(now)).max();
            let delay = queues.unwrap_or(0).max(p.take_max_delay().into());
            let x = s.sample(now, delay);
            let changed = mem.update(now, judge_memory(&x, &th), th.hold)
                | cpu.update(now, judge_cpu(&x, &th), th.hold);
            if changed {
                p.set(mem.level, cpu.level);
            }
            let r = Report {
                mem: (mem.level, mem.reason),
                cpu: (cpu.level, cpu.reason),
                sample: x,
            };
            *LAST.lock().unwrap_or_else(PoisonError::into_inner) = Some(r);
            if changed || unsent {
                // 主线程也堵着时下一轮再报
                unsent = main.try_send(Lane::Control, Msg::Pressure(r)).is_err();
            }
        }
    })
    .map(drop)
}

/// 内核写入落后太久就告警。它不算过载(多半是别的进程占着内核锁),但也不能没人知道。
/// 返回下一次告警的界线。
fn kernel_lag(b: &crate::settled::Backlog, now: BTime, lag: i64, next: i64) -> i64 {
    match b.age(now) {
        Some(us) if us >= next => {
            log!(
                Warn,
                "Kernel routes are behind: {} routes waiting, oldest for {} s",
                b.pending().max(1),
                us / 1_000_000
            );
            us.saturating_mul(2)
        }
        None if next > lag => {
            log!(Info, "Kernel routes have caught up");
            lag
        }
        // 换了一批欠账:从头计
        Some(us) if us < lag => lag,
        _ => next,
    }
}

/// 什么时候该把空闲内存还给系统:路由表比最高时少了一截,而且已经不再往下掉。
#[derive(Default)]
struct Trim {
    top: usize,
    last: usize,
}

impl Trim {
    fn due(&mut self, used: usize) -> bool {
        let settled = used >= self.last;
        self.last = used;
        self.top = self.top.max(used);
        let yes = settled && self.top - used > (self.top / 8).max(8 << 20);
        if yes {
            self.top = used;
        }
        yes
    }
}

/// 连续丢弃之间、逐个恢复之间至少隔多久。
const SHED_GAP: i64 = 5_000_000;
const REOPEN_GAP: i64 = 5_000_000;
const REOPEN_MAX: i64 = 300_000_000;
/// 恢复后这么久没有再到危急,冷却时间回到最短。
const FORGET: i64 = 600_000_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Act {
    /// 不收新前缀;已有前缀的更新、撤销照常。
    Close(ChannelId),
    /// 丢掉另有去路的路由。
    Shed(ChannelId),
    /// 放开并请对端重发。
    Reopen(ChannelId),
}

/// 哪些 eBGP 通道被限制、下一步对谁做什么。
#[derive(Debug, Default)]
pub struct Control {
    allow_shed: bool,
    /// 停收新前缀的,按停收的先后。
    pub closed: Vec<ChannelId>,
    pub shed: Vec<ChannelId>,
    /// 正在向对端取回的那一个;取完才轮到下一个。
    recovering: Option<ChannelId>,
    next: i64,
    /// 短时间内反复到危急的次数。
    flaps: u32,
    critical: bool,
    calmed: i64,
}

impl Control {
    pub fn new(allow_shed: bool) -> Self {
        Self {
            allow_shed,
            ..Self::default()
        }
    }

    /// 还有事要做,过一会儿再调 [`step`](Self::step)。
    pub fn busy(&self) -> bool {
        self.critical || !self.closed.is_empty() || self.recovering.is_some()
    }

    /// 通道关了:限制跟着没了,重新打开时另算。
    pub fn gone(&mut self, c: ChannelId) {
        self.closed.retain(|x| *x != c);
        self.shed.retain(|x| *x != c);
        self.recovered(c);
    }

    /// 路由补齐了。
    pub fn recovered(&mut self, c: ChannelId) {
        if self.recovering == Some(c) {
            self.recovering = None;
        }
    }

    /// 危急时新开的通道,会话线程打开时就已经限制住了,这里记下来以便之后放开。
    pub fn opened_closed(&mut self, c: ChannelId) {
        if !self.closed.contains(&c) {
            self.closed.push(c);
        }
    }

    /// `ebgp`:现在开着、会话没有拒绝过限制的 eBGP 通道,占内存多的在前。
    /// 对端不支持刷新的会拒绝:拒收或丢掉的路由再也要不回来,那种会话只限速。
    pub fn step(&mut self, now: BTime, mem: Level, ebgp: &[ChannelId]) -> Vec<Act> {
        let now = now.0;
        let mut out = Vec::new();
        if mem == Level::Critical {
            if !self.critical {
                self.critical = true;
                let recent = self.calmed != 0 && now - self.calmed < FORGET;
                self.flaps = if recent { self.flaps + 1 } else { 0 };
                // 先看停收新前缀够不够
                self.next = now + SHED_GAP;
            }
            // 正在取回的也要停下
            self.recovering = None;
            for c in ebgp {
                if !self.closed.contains(c) {
                    self.closed.push(*c);
                    out.push(Act::Close(*c));
                }
            }
            if self.allow_shed && now >= self.next {
                if let Some(c) = ebgp.iter().find(|c| !self.shed.contains(c)) {
                    self.shed.push(*c);
                    self.next = now + SHED_GAP;
                    out.push(Act::Shed(*c));
                }
            }
            return out;
        }
        if self.critical {
            self.critical = false;
            self.calmed = now;
            self.next = now + self.gap();
        }
        // 高位时维持现状;回到偏高以下才一个一个放开,占内存少的先来
        if mem < Level::High && now >= self.next && self.recovering.is_none() {
            let pick = ebgp.iter().rev().find(|c| self.closed.contains(c)).copied();
            if let Some(c) = pick {
                self.closed.retain(|x| *x != c);
                self.shed.retain(|x| *x != c);
                self.next = now + self.gap();
                self.calmed = now;
                self.recovering = Some(c);
                out.push(Act::Reopen(c));
            }
        }
        out
    }

    fn gap(&self) -> i64 {
        (REOPEN_GAP << self.flaps.min(10)).min(REOPEN_MAX)
    }
}

/// 一轮里最多从一个会话读多少,读完先照顾别的会话。
pub fn read_turn(level: Level) -> usize {
    match level {
        Level::Normal => 256 << 10,
        Level::Elevated => 64 << 10,
        _ => 16 << 10,
    }
}

/// 会话的读取速率(字节每秒),`None` 不限。累计由会话的令牌桶做,低于它的保底速率时按保底算。
/// iBGP 不减速:骨干路由最后才让。
pub fn read_rate(level: Level, internal: bool) -> Option<u32> {
    match level {
        _ if internal => None,
        Level::Normal | Level::Elevated => None,
        Level::High => Some(512 << 10),
        Level::Critical => Some(64 << 10),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const S: i64 = 1_000_000;
    fn ids(v: &[u16]) -> Vec<ChannelId> {
        v.iter().map(|i| ChannelId(*i as _)).collect()
    }

    #[test]
    fn trims_once_after_a_big_drop() {
        const M: usize = 1 << 20;
        let mut t = Trim::default();
        let mut run = |v: &[usize]| v.iter().map(|x| t.due(x * M)).collect::<Vec<_>>();
        // 涨的时候、还在掉的时候都不动,掉稳了归还一次
        assert_eq!(
            run(&[0, 100, 400, 300, 200, 200, 200]),
            [false, false, false, false, false, true, false]
        );
        // 小的起伏不管
        assert_eq!(run(&[190, 190, 195]), [false; 3]);
        assert_eq!(run(&[0, 0, 0]), [false, true, false]);
    }

    #[test]
    fn sheds_only_when_allowed_and_one_at_a_time() {
        let ch = ids(&[1, 2]);
        let mut c = Control::new(false);
        let at = |s: i64| BTime(s * S);
        assert_eq!(
            c.step(at(1), Level::Critical, &ch),
            [Act::Close(ch[0]), Act::Close(ch[1])]
        );
        for t in 2..100 {
            assert!(c.step(at(t), Level::Critical, &ch).is_empty());
        }
        let mut c = Control::new(true);
        c.step(at(1), Level::Critical, &ch);
        assert!(c.step(at(5), Level::Critical, &ch).is_empty());
        assert_eq!(c.step(at(6), Level::Critical, &ch), [Act::Shed(ch[0])]);
        assert!(c.step(at(7), Level::Critical, &ch).is_empty());
        assert_eq!(c.step(at(11), Level::Critical, &ch), [Act::Shed(ch[1])]);
    }

    #[test]
    fn reopens_gradually_and_slower_after_flapping() {
        let ch = ids(&[1, 2]);
        let mut c = Control::new(false);
        let at = |s: i64| BTime(s * S);
        c.step(at(1), Level::Critical, &ch);
        assert!(c.step(at(2), Level::High, &ch).is_empty());
        assert!(c.step(at(20), Level::High, &ch).is_empty(), "高位不放开");
        assert_eq!(c.step(at(21), Level::Elevated, &ch), [Act::Reopen(ch[1])]);
        assert!(c.step(at(22), Level::Normal, &ch).is_empty());
        assert!(
            c.step(at(60), Level::Normal, &ch).is_empty(),
            "前一个还没取完"
        );
        c.recovered(ch[1]);
        assert_eq!(c.step(at(61), Level::Normal, &ch), [Act::Reopen(ch[0])]);
        assert!(c.busy());
        c.recovered(ch[0]);
        assert!(!c.busy());
        // 很快又到危急:冷却加倍
        c.step(at(70), Level::Critical, &ch);
        assert!(c.step(at(71), Level::Normal, &ch).is_empty());
        assert!(c.step(at(77), Level::Normal, &ch).is_empty());
        assert_eq!(c.step(at(81), Level::Normal, &ch), [Act::Reopen(ch[1])]);
    }

    /// 断开重连后,限制要重新上,也要重新放开。
    #[test]
    fn a_reopened_channel_is_limited_again() {
        let ch = ids(&[1]);
        let mut c = Control::new(true);
        let at = |s: i64| BTime(s * S);
        assert_eq!(c.step(at(1), Level::Critical, &ch), [Act::Close(ch[0])]);
        assert_eq!(c.step(at(6), Level::Critical, &ch), [Act::Shed(ch[0])]);
        c.gone(ch[0]);
        assert!(c.closed.is_empty() && c.shed.is_empty());
        assert_eq!(
            c.step(at(12), Level::Critical, &ch),
            [Act::Close(ch[0]), Act::Shed(ch[0])]
        );
        // 会话线程打开时已经限制住的:不重复动作,但记得放开
        c.gone(ch[0]);
        c.opened_closed(ch[0]);
        assert!(c.step(at(13), Level::Critical, &ch).is_empty());
        c.step(at(14), Level::Normal, &ch);
        assert_eq!(c.step(at(30), Level::Normal, &ch), [Act::Reopen(ch[0])]);
        c.recovered(ch[0]);
        assert!(!c.busy());
    }

    /// 会话暂时不在名单里(比如平滑重启中)不等于限制没了。
    #[test]
    fn a_channel_missing_from_the_list_stays_recorded() {
        let ch = ids(&[1]);
        let mut c = Control::new(false);
        c.step(BTime(S), Level::Critical, &ch);
        assert!(c.step(BTime(20 * S), Level::Normal, &[]).is_empty());
        assert!(c.step(BTime(40 * S), Level::Normal, &[]).is_empty());
        assert_eq!(
            c.step(BTime(60 * S), Level::Normal, &ch),
            [Act::Reopen(ch[0])]
        );
    }

    #[test]
    fn only_external_sessions_are_slowed() {
        for l in [Level::Elevated, Level::High, Level::Critical] {
            assert_eq!(read_rate(l, true), None);
        }
        assert_eq!(read_rate(Level::Elevated, false), None);
        assert!(read_rate(Level::High, false) > read_rate(Level::Critical, false));
    }
}
