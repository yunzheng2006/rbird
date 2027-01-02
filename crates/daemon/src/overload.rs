//! 过载时做什么(设计文档 5.2、5.3)。监视线程只管量和判级;动作由主线程按 [`Control`] 的
//! 要求做。读取限速在会话线程里直接看 `Pressure`,不经过这里。

use crate::limits::Limits;
use crate::msg::Msg;
use rbird_core::pressure::PressureLevel as Level;
use rbird_core::{BTime, ChannelId, Pressure};
use rbird_sys::event::QueueGauge;
use rbird_sys::pressure::{
    judge_cpu, judge_memory, Bell, CpuWait, Frozen, Hysteresis, Pace, Reason, Sample, Sampler,
    Woke, PERIOD, TICK,
};
use rbird_sys::thread::{spawn, Class};
use rbird_sys::{log, Lane, Mailbox};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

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

/// 级别日志里写哪一份用量:判级取进程和控制组里占比高的,日志也写那一份。只写进程的话,
/// 同组别的程序把上限占满时会写成"危急,400 MB 里用了 9 MB"。
pub fn usage(s: &Sample) -> String {
    // 比 用量/上限 谁大,交叉相乘;没有上限时 cg_limit 是 0
    let times = |a: u64, b: u64| u128::from(a) * u128::from(b);
    if s.cg_limit > 0 && times(s.cg_used, s.limit) > times(s.used, s.cg_limit) {
        let (used, limit) = (s.cg_used >> 20, s.cg_limit >> 20);
        format!("{used} of {limit} MB used by the control group")
    } else {
        format!("{} of {} MB used", s.used >> 20, s.limit >> 20)
    }
}

/// 一共能用多少内存(字节):配置的、控制组的、物理内存的一部分,取最小。
pub fn usable(l: &Limits) -> u64 {
    let s = Sampler::new(l.memory, l.ram_share).sample(BTime::now(), 0);
    s.limit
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
    let mut bell = Bell::new(&th)?;
    let alarm = p.alarm().clone();
    // 到"偏高"的四分之一就叫:真到界线时监视线程已经醒着
    let early = (th.queue_delay[0] / 4).clamp(1, u32::MAX.into()) as u32;
    alarm.connect(early, Box::new(bell.waker()));
    for g in &gauges {
        g.watch(alarm.clone());
    }
    let warn = |w: &str| log!(Warn, "{w}");
    spawn("pressure", Class::Normal, l.sched, warn, move || {
        let mut s = Sampler::new(memory, share);
        let (mut mem, mut cpu) = (Hysteresis::default(), Hysteresis::default());
        let mut unsent = false;
        let mut trim = Trim::default();
        let mut next = lag;
        let (mut pace, mut frozen) = (Pace::default(), Frozen::default());
        let mut stall = false;
        let mut starved = CpuWait::new();
        // 队列里现在的时延,看过就清零
        let delays = |now| {
            let queues = gauges.iter().map(|g| g.take_delay(now)).max();
            queues.unwrap_or(0).max(p.take_max_delay().into())
        };
        while !main.is_closed() {
            let now = BTime::now();
            next = kernel_lag(&backlog, now, lag, next);
            let settling = trim.settling(p.accounts().iter().map(|a| a.1).sum());
            if settling == Some(true) {
                let t = BTime::now();
                rbird_sys::process::trim_heap();
                let ms = (BTime::now().0 - t.0) / 1000;
                if ms > 100 {
                    // 期间要分配内存的线程都可能被挡住
                    log!(Warn, "Returning unused memory took {ms} ms");
                }
            }
            starved.since();
            let mut x = s.sample(now, frozen.fix(now, delays(now)));
            if std::mem::take(&mut stall) {
                // 睡了很久,按整段时间平均会看不出来;内核已经量过,到了界线
                x.mem_some = x.mem_some.max(th.mem_some);
            }
            let changed = mem.update(now, judge_memory(&x, &th), th.hold)
                | cpu.update(now, judge_cpu(&x, &th), th.hold);
            if changed {
                p.set(mem.level, cpu.level);
            }
            p.set_now(judge_memory(&x, &th).0, judge_cpu(&x, &th).0);
            let r = Report {
                mem: (mem.level, mem.reason),
                cpu: (cpu.level, cpu.reason),
                sample: x,
            };
            *LAST.lock().unwrap_or_else(PoisonError::into_inner) = Some(r);
            TAKEN.fetch_add(1, Relaxed);
            if changed || unsent {
                // 主线程也堵着时下一轮再报
                unsent = main.try_send(Lane::Control, Msg::Pressure(r)).is_err();
            }
            let open = unsent || settling.is_some();
            pace.took(now, mem.level.max(cpu.level), open, &x, &th);
            alarm.take_moved(pace.step());

            let Some(nap) = pace.nap(now, bell.told()) else {
                let from = BTime::now();
                std::thread::sleep(Duration::from_micros(PERIOD as u64));
                let now = BTime::now();
                frozen.woke(now, PERIOD, now.0 - from.0, || starved.since());
                continue;
            };
            // 内核写入落后到了界线要准时告警
            let due = backlog.age(now).map_or(nap, |a| (next - a).max(PERIOD));
            let nap = nap.min(due);
            alarm.arm();
            // 睡下之前再看一遍:叫人只在睡下之后有用
            let d = delays(BTime::now());
            if d >= early.into() || alarm.has_moved() {
                // 刚取走的要还回去,不然下一轮看不到
                p.report_delay(d.clamp(0, u32::MAX.into()) as u32);
                pace.stir(now);
                continue;
            }
            // 分成小段睡:停住过没有,只能从自己醒晚了看出来,一觉太长就看不准
            let mut from = BTime::now();
            let end = from.0 + nap;
            loop {
                let plan = (end - from.0).min(TICK);
                let why = bell.wait(plan);
                let now = BTime::now();
                frozen.woke(now, plan, now.0 - from.0, || starved.since());
                stall = why == Woke::Stall && bell.own;
                if why != Woke::Timeout {
                    // 排队的时延原样留着,醒来第一轮就判
                    pace.stir(now);
                    break;
                }
                if now.0 >= end {
                    break;
                }
                from = now;
            }
        }
    })
    .map(drop)
}

/// 取过几次数。
static TAKEN: AtomicU64 = AtomicU64::new(0);

/// 要最新的数:监视线程睡着就叫醒它,最多等 20 毫秒。醒着时最多旧 200 毫秒,不等。
pub fn refresh(p: &Pressure) {
    let n = TAKEN.load(Relaxed);
    if p.alarm().ring() {
        for _ in 0..20 {
            std::thread::sleep(Duration::from_millis(1));
            if TAKEN.load(Relaxed) != n {
                break;
            }
        }
    }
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
    /// `Some(真)` 现在就还;`Some(假)` 少了一截、还在往下掉,过一会儿再看。
    fn settling(&mut self, used: usize) -> Option<bool> {
        let fell = self.top.max(used) - used > (self.top / 8).max(8 << 20);
        let due = self.due(used);
        (due || fell).then_some(due)
    }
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

/// 哪些 eBGP 通道被限制、下一步对谁做什么。拒收和丢弃都要手工打开;没打开时什么都不做,只靠放慢读取。
#[derive(Debug, Default)]
pub struct Control {
    allow_refuse: bool,
    allow_shed: bool,
    /// 停收新前缀的,按停收的先后。
    pub closed: Vec<ChannelId>,
    pub shed: Vec<ChannelId>,
    /// 正在向对端取回的那一个;取完才轮到下一个。
    recovering: Option<ChannelId>,
    /// 说是取回完了、还没核对缺不缺的,和核对的时刻。
    check: Vec<(ChannelId, i64)>,
    next: i64,
    /// 短时间内反复到危急的次数。
    flaps: u32,
    critical: bool,
    calmed: i64,
}

/// 取回完了到核对之间等多久:最后一批可能还排在路由表那边。
const CHECK_GAP: i64 = 2_000_000;

impl Control {
    pub fn new(allow_refuse: bool, allow_shed: bool) -> Self {
        Self {
            allow_refuse: allow_refuse || allow_shed,
            allow_shed,
            ..Self::default()
        }
    }

    /// 表可能不完整:有人打开了拒收或丢弃。
    pub fn may_lose(&self) -> bool {
        self.allow_refuse
    }

    /// 还有事要做,过一会儿再调 [`step`](Self::step)。
    pub fn busy(&self) -> bool {
        self.critical
            || !self.closed.is_empty()
            || self.recovering.is_some()
            || !self.check.is_empty()
    }

    /// 正在向某个会话取回,或者还在危急:别的整张重收先等着。
    pub fn taking(&self) -> bool {
        self.critical || self.recovering.is_some()
    }

    /// 通道关了:限制跟着没了,重新打开时另算。
    pub fn gone(&mut self, c: ChannelId) {
        self.closed.retain(|x| *x != c);
        self.shed.retain(|x| *x != c);
        self.check.retain(|x| x.0 != c);
        if self.recovering == Some(c) {
            self.recovering = None;
        }
    }

    /// 会话说取回完了。真补齐没有,过一会儿看缺的条数。
    pub fn recovered(&mut self, now: BTime, c: ChannelId) {
        if self.recovering == Some(c) {
            self.recovering = None;
        }
        if !self.closed.contains(&c) && !self.check.iter().any(|x| x.0 == c) {
            self.check.push((c, now.0 + CHECK_GAP));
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
    /// `missing`:某个通道现在还缺几条。
    pub fn step(
        &mut self,
        now: BTime,
        mem: Level,
        ebgp: &[ChannelId],
        missing: impl Fn(ChannelId) -> u32,
    ) -> Vec<Act> {
        let now = now.0;
        let mut out = Vec::new();
        if !self.allow_refuse {
            return out;
        }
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
            self.check.clear();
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
        // 取回过了还缺的,排回去再取;直到补齐
        let closed = &mut self.closed;
        self.check.retain(|(c, at)| {
            if now < *at {
                return true;
            }
            if missing(*c) > 0 && !closed.contains(c) {
                closed.push(*c);
            }
            false
        });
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

/// 有路由因内存压力没进表时写日志:一出现就写,之后每翻一倍再写,补齐了也写。
#[derive(Debug, Default)]
pub struct Losses(Vec<(ChannelId, u32)>);

impl Losses {
    /// 现在缺着的通道和条数;返回要写日志的(0 是补齐了)。
    pub fn update(&mut self, now: &[(ChannelId, u32)]) -> Vec<(ChannelId, u32)> {
        let mut say = Vec::new();
        self.0.retain(|(c, _)| {
            let still = now.iter().any(|x| x.0 == *c);
            if !still {
                say.push((*c, 0));
            }
            still
        });
        for (c, n) in now {
            match self.0.iter_mut().find(|x| x.0 == *c) {
                Some(x) if *n >= x.1.saturating_mul(2) => x.1 = *n,
                Some(_) => continue,
                None => self.0.push((*c, *n)),
            }
            say.push((*c, *n));
        }
        say
    }
    pub fn any(&self) -> bool {
        !self.0.is_empty()
    }
}

/// 一轮里最多从一个会话读多少,读完先照顾别的会话。
fn read_turn(level: Level) -> usize {
    match level {
        Level::Normal => 256 << 10,
        Level::Elevated => 64 << 10,
        _ => 16 << 10,
    }
}

/// 现在该怎么读一个会话:一轮读多少;每秒最多读多少(`None` 不限)。
/// 限速只看内存:CPU 紧张时每轮少读一点,早些换别的会话,但不限速。
pub fn reading(p: &Pressure, internal: bool) -> (usize, Option<u32>) {
    let (mem, cpu) = p.now();
    (read_turn(p.sizing(mem.max(cpu))), read_rate(mem, internal))
}

/// 会话的读取速率(字节每秒),`None` 不限。`level` 只看内存:CPU 紧张时少读一点就换别的会话,不限速。
/// 累计由会话的令牌桶做,低于它的保底速率时按保底算。
/// iBGP 不减速:骨干路由最后才让。
///
/// 同机别的程序占着内存时可能长时间停在危急,所以危急时也要跟得上平常的变化:一条更新约 100 字节,
/// 256 KB 是每秒两千多条。全是新路由时每秒多占几百 KB,有时间腾。
fn read_rate(level: Level, internal: bool) -> Option<u32> {
    match level {
        _ if internal => None,
        Level::Normal | Level::Elevated => None,
        Level::High => Some(1 << 20),
        Level::Critical => Some(256 << 10),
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
    fn the_level_line_shows_the_usage_that_set_the_level() {
        let mb = |used: u64, limit: u64, cg_used: u64, cg_limit: u64| {
            usage(&Sample {
                limit: limit << 20,
                used: used << 20,
                cg_used: cg_used << 20,
                cg_limit: cg_limit << 20,
                ..Sample::default()
            })
        };
        // 同组别的程序占满了上限
        assert_eq!(
            mb(9, 400, 390, 400),
            "390 of 400 MB used by the control group"
        );
        // 进程自己的占比更高、一样高,或控制组没有上限
        assert_eq!(mb(300, 320, 310, 400), "300 of 320 MB used");
        assert_eq!(mb(300, 400, 300, 400), "300 of 400 MB used");
        assert_eq!(mb(300, 400, 0, 0), "300 of 400 MB used");
        assert_eq!(mb(300, 400, 900, 0), "300 of 400 MB used");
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
        let mut c = Control::new(true, false);
        let at = |s: i64| BTime(s * S);
        assert_eq!(
            c.step(at(1), Level::Critical, &ch, |_| 0),
            [Act::Close(ch[0]), Act::Close(ch[1])]
        );
        for t in 2..100 {
            assert!(c.step(at(t), Level::Critical, &ch, |_| 0).is_empty());
        }
        let mut c = Control::new(true, true);
        c.step(at(1), Level::Critical, &ch, |_| 0);
        assert!(c.step(at(5), Level::Critical, &ch, |_| 0).is_empty());
        assert_eq!(
            c.step(at(6), Level::Critical, &ch, |_| 0),
            [Act::Shed(ch[0])]
        );
        assert!(c.step(at(7), Level::Critical, &ch, |_| 0).is_empty());
        assert_eq!(
            c.step(at(11), Level::Critical, &ch, |_| 0),
            [Act::Shed(ch[1])]
        );
    }

    #[test]
    fn reopens_gradually_and_slower_after_flapping() {
        let ch = ids(&[1, 2]);
        let mut c = Control::new(true, false);
        let at = |s: i64| BTime(s * S);
        c.step(at(1), Level::Critical, &ch, |_| 0);
        assert!(c.step(at(2), Level::High, &ch, |_| 0).is_empty());
        assert!(
            c.step(at(20), Level::High, &ch, |_| 0).is_empty(),
            "高位不放开"
        );
        assert_eq!(
            c.step(at(21), Level::Elevated, &ch, |_| 0),
            [Act::Reopen(ch[1])]
        );
        assert!(c.step(at(22), Level::Normal, &ch, |_| 0).is_empty());
        assert!(
            c.step(at(60), Level::Normal, &ch, |_| 0).is_empty(),
            "前一个还没取完"
        );
        c.recovered(at(60), ch[1]);
        assert_eq!(
            c.step(at(61), Level::Normal, &ch, |_| 0),
            [Act::Reopen(ch[0])]
        );
        assert!(c.busy());
        c.recovered(at(61), ch[0]);
        assert!(c.busy(), "还没核对");
        assert!(c.step(at(64), Level::Normal, &ch, |_| 0).is_empty());
        assert!(!c.busy());
        // 很快又到危急:冷却加倍
        c.step(at(70), Level::Critical, &ch, |_| 0);
        assert!(c.step(at(71), Level::Normal, &ch, |_| 0).is_empty());
        assert!(c.step(at(77), Level::Normal, &ch, |_| 0).is_empty());
        assert_eq!(
            c.step(at(81), Level::Normal, &ch, |_| 0),
            [Act::Reopen(ch[1])]
        );
    }

    /// 断开重连后,限制要重新上,也要重新放开。
    #[test]
    fn a_reopened_channel_is_limited_again() {
        let ch = ids(&[1]);
        let mut c = Control::new(true, true);
        let at = |s: i64| BTime(s * S);
        assert_eq!(
            c.step(at(1), Level::Critical, &ch, |_| 0),
            [Act::Close(ch[0])]
        );
        assert_eq!(
            c.step(at(6), Level::Critical, &ch, |_| 0),
            [Act::Shed(ch[0])]
        );
        c.gone(ch[0]);
        assert!(c.closed.is_empty() && c.shed.is_empty());
        assert_eq!(
            c.step(at(12), Level::Critical, &ch, |_| 0),
            [Act::Close(ch[0]), Act::Shed(ch[0])]
        );
        // 会话线程打开时已经限制住的:不重复动作,但记得放开
        c.gone(ch[0]);
        c.opened_closed(ch[0]);
        assert!(c.step(at(13), Level::Critical, &ch, |_| 0).is_empty());
        c.step(at(14), Level::Normal, &ch, |_| 0);
        assert_eq!(
            c.step(at(30), Level::Normal, &ch, |_| 0),
            [Act::Reopen(ch[0])]
        );
        c.recovered(at(30), ch[0]);
        c.step(at(33), Level::Normal, &ch, |_| 0);
        assert!(!c.busy());
    }

    /// 缺省:到了危急也什么都不拒、不丢。
    #[test]
    fn nothing_is_refused_unless_asked() {
        let ch = ids(&[1, 2]);
        let mut c = Control::new(false, false);
        for t in 1..200 {
            let a = c.step(BTime(t * S), Level::Critical, &ch, |_| 0);
            assert!(a.is_empty() && !c.busy() && !c.may_lose());
        }
        assert!(Control::new(true, false).may_lose() && Control::new(false, true).may_lose());
    }

    /// 取回一遍之后还缺:接着再取,直到一条不缺。
    #[test]
    fn asks_again_until_nothing_is_missing() {
        let ch = ids(&[1]);
        let mut c = Control::new(true, false);
        let at = |s: i64| BTime(s * S);
        c.step(at(1), Level::Critical, &ch, |_| 0);
        let mut left = 3;
        let mut asked = 0;
        for t in 2..600 {
            for a in c.step(at(t), Level::Normal, &ch, |_| left) {
                assert_eq!(a, Act::Reopen(ch[0]));
                asked += 1;
                left -= 1;
                c.recovered(at(t), ch[0]);
            }
            if !c.busy() {
                break;
            }
        }
        assert_eq!((asked, left), (3, 0));
        assert!(!c.busy());
    }

    #[test]
    fn losses_are_logged_when_they_appear_double_and_end() {
        let [a, b] = [ChannelId(1), ChannelId(2)];
        let mut l = Losses::default();
        assert!(l.update(&[]).is_empty() && !l.any());
        assert_eq!(l.update(&[(a, 5)]), [(a, 5)]);
        assert!(l.update(&[(a, 9)]).is_empty());
        assert_eq!(l.update(&[(a, 10), (b, 1)]), [(a, 10), (b, 1)]);
        assert_eq!(l.update(&[(b, 1)]), [(a, 0)]);
        assert_eq!(l.update(&[]), [(b, 0)]);
        assert!(!l.any());
    }

    /// 会话暂时不在名单里(比如平滑重启中)不等于限制没了。
    #[test]
    fn a_channel_missing_from_the_list_stays_recorded() {
        let ch = ids(&[1]);
        let mut c = Control::new(true, false);
        c.step(BTime(S), Level::Critical, &ch, |_| 0);
        assert!(c.step(BTime(20 * S), Level::Normal, &[], |_| 0).is_empty());
        assert!(c.step(BTime(40 * S), Level::Normal, &[], |_| 0).is_empty());
        assert_eq!(
            c.step(BTime(60 * S), Level::Normal, &ch, |_| 0),
            [Act::Reopen(ch[0])]
        );
    }

    #[test]
    fn a_busy_cpu_does_not_slow_reading() {
        let p = Pressure::default();
        let calm = reading(&p, false);
        assert_eq!(calm.1, None);
        for cpu in [Level::Elevated, Level::High, Level::Critical] {
            p.set_now(Level::Normal, cpu);
            let r = reading(&p, false);
            assert_eq!(r.1, None, "CPU {cpu:?}、内存正常时不限速");
            assert!(r.0 < calm.0, "只是每轮少读一点");
        }
        p.set_now(Level::High, Level::Normal);
        assert!(reading(&p, false).1.is_some());
        // 压力一过马上恢复
        p.set_now(Level::Normal, Level::Normal);
        assert_eq!(reading(&p, false), calm);
    }

    /// 保守模式只收小批量:不限速,真实级别更高时照真实的来。
    #[test]
    fn conservative_mode_reads_less_at_a_time_but_never_slower() {
        let p = Pressure::default();
        assert_eq!(reading(&p, false), (256 << 10, None));
        p.set_floor(Level::Elevated);
        assert_eq!(reading(&p, false), (64 << 10, None));
        p.set_now(Level::High, Level::Normal);
        assert_eq!(reading(&p, false), (16 << 10, Some(1 << 20)));
        p.set_now(Level::Normal, Level::Normal);
        p.set_floor(Level::Normal);
        assert_eq!(reading(&p, false), (256 << 10, None));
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
