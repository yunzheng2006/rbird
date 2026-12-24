//! 过载时做什么(设计文档 5.2、5.3)。监视线程只管量和判级;动作由主线程按 [`Control`] 的
//! 要求做。读取限速在会话线程里直接看 `Pressure`,不经过这里。

use crate::limits::Limits;
use crate::msg::Msg;
use rbird_core::pressure::PressureLevel as Level;
use rbird_core::{BTime, ChannelId, Pressure};
use rbird_sys::event::QueueGauge;
use rbird_sys::pressure::{
    judge_cpu, judge_memory, Hysteresis, Reason, Sample, Sampler, Thresholds, MIN_LIMIT,
};
use rbird_sys::thread::{spawn, Class};
use rbird_sys::{log, Lane, Mailbox};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

const PERIOD: Duration = Duration::from_millis(200);

/// 监视线程的结论,级别变了才报。
#[derive(Clone, Copy, Debug)]
pub struct Report {
    pub mem: (Level, Reason),
    pub cpu: (Level, Reason),
    pub sample: Sample,
    /// 占用平稳而放宽到的合计速率(字节每秒);0 是没放宽。
    pub eased: u32,
    /// 起来以后放开、收回过多少次。一直涨说明在来回跳。
    pub flips: u32,
}

/// 最近一次采样,给 `show status load` 看。级别没变时不通知主线程,所以单独放一份。
static LAST: Mutex<Option<Report>> = Mutex::new(None);

/// 刚腾出过一大块不归路由表记账的内存(换了配置),下一轮看看要不要还给系统。
static TIDY: AtomicBool = AtomicBool::new(false);
/// 空着的不到这么多就留着,免得每次换配置都把分配器锁一遍。
const IDLE_HEAP: usize = 8 << 20;
pub fn tidy() {
    TIDY.store(true, Relaxed);
}

pub fn last() -> Option<Report> {
    *LAST.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn monitor(
    l: &Limits,
    p: Arc<Pressure>,
    gauges: Vec<Arc<QueueGauge>>,
    main: Mailbox<Msg>,
    backlog: Arc<crate::settled::Backlog>,
    meter: Meter,
) -> std::io::Result<()> {
    let lag = l.kernel_lag;
    let (memory, share, th) = (l.memory, l.ram_share, l.thresholds);
    let warn = |w: &str| log!(Warn, "{w}");
    spawn("pressure", Class::Normal, l.sched, warn, move || {
        let mut s = Sampler::new(memory, share);
        let (mut mem, mut cpu) = (Hysteresis::default(), Hysteresis::default());
        let mut unsent = false;
        let mut ease = Ease::default();
        let mut small = false;
        let mut slow = Slow::default();
        let mut trim = Trim::default();
        let mut next = lag;
        while !main.is_closed() {
            std::thread::sleep(PERIOD);
            let tidy = TIDY.swap(false, Relaxed) && rbird_sys::process::heap_idle() > IDLE_HEAP;
            if trim.due(p.accounts().iter().map(|a| a.1).sum()) || tidy {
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
            let strained = x.mem_some > 50 || x.swap_rate > 0;
            let hard = hard_rooms(&x, &th);
            let eased = ease.step(now, room(&x), strained);
            meter.eased.store(eased, Relaxed);
            let least = hard.iter().flatten().map(|(r, g)| strict(*r, *g)).min();
            let least = least.unwrap_or(STRICT);
            meter.cut.store(STRICT - least, Relaxed);
            if !small && x.limit > 0 && x.limit < MIN_LIMIT {
                small = true;
                log!(
                    Warn,
                    "Memory limit {} MB is below the supported minimum of {} MB",
                    x.limit >> 20,
                    MIN_LIMIT >> 20
                );
            }
            let changed = mem.update(now, judge_memory(&x, &th), th.hold)
                | cpu.update(now, judge_cpu(&x, &th), th.hold);
            if changed {
                p.set(mem.level, cpu.level);
            }
            let level = judge_memory(&x, &th).0;
            p.set_now(level, judge_cpu(&x, &th).0);
            let rate = match level {
                Level::Critical => Some(eased.max(least)),
                Level::High => Some(FAST),
                _ => None,
            };
            if let Some(r) = slow.step(now, rate.filter(|_| meter.count() > 0)) {
                log!(
                    Warn,
                    "Low memory: reading from external peers at no more than {} kB/s; receiving all routes may take \
                     longer than peers wait after a restart (usually 120 s), they may withdraw our routes",
                    r >> 10
                );
            }
            let r = Report {
                mem: (mem.level, mem.reason),
                cpu: (cpu.level, cpu.reason),
                sample: x,
                eased,
                flips: ease.flips,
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

/// 限速要各会话线程和监视线程共用的几个数。
#[derive(Clone, Default)]
pub struct Meter {
    /// 还想多收、被限住了的 eBGP 会话,全部会话线程合计。
    hungry: Arc<AtomicU32>,
    /// 也在收、但没被限住的那些:有几个,合计每秒收多少字节。
    lights: Arc<AtomicU32>,
    light: Arc<AtomicU64>,
    /// 占用平稳时放宽到合计每秒多少字节;0 是没放宽。监视线程写。
    eased: Arc<AtomicU32>,
    /// 离上限太近时,比 [`STRICT`] 还要少多少(见 [`strict`])。监视线程写。
    cut: Arc<AtomicU32>,
}

/// 限速期间收过东西的一个会话;丢掉就不算了。
///
/// 每 [`Seat::TURN`] 结一次账:这段时间里被限住过的,和别的被限住的平分;没被限住的按它实际收的记,
/// 剩下的归别人(怎么分见 [`Split::rate`])。不能一读空就当它不收了:收得快的会话常常读空一下,几个会话轮流读空,各自都以为只有
/// 自己在收,就各拿一整份。
pub struct Seat {
    m: Meter,
    hungry: bool,
    light: u64,
    /// 这段时间里收了多少、被限住过没有。
    got: u64,
    held: bool,
}

impl Meter {
    pub fn seat(&self) -> Seat {
        self.lights.fetch_add(1, Relaxed);
        Seat {
            m: self.clone(),
            hungry: false,
            light: 0,
            got: 0,
            held: false,
        }
    }
    /// 被限住的有几个。
    pub fn count(&self) -> u32 {
        self.hungry.load(Relaxed)
    }
    /// 此刻几个会话怎么分,`me` 是问的那个;它还没开始收就当新来的算上。
    fn split(&self, me: Option<&Seat>) -> Split {
        Split {
            hungry: self.count(),
            lights: self.lights.load(Relaxed) + u32::from(me.is_none()),
            light: self.light.load(Relaxed),
            me: me.map_or(Some(0), |x| (!x.hungry).then_some(x.light)),
        }
    }
}

/// 被限住的几个,没被限住的几个、合计每秒收多少,和问的这个收多少(`None` 是它被限住了)。
#[derive(Clone, Copy)]
struct Split {
    hungry: u32,
    lights: u32,
    light: u64,
    me: Option<u64>,
}

impl Split {
    /// 合计 `all` 里批给它多少。各会话批到的加起来不超过 `all`:光让每个会话用"别人剩下的",
    /// 几个没被限住的会各自以为剩下的都归自己,一起涨起来就超了。
    ///
    /// 没被限住的先留下它现在收的,合起来不超过按人头该得的;剩下的主要归被限住的平分,留八分之一给
    /// 没被限住的涨。涨过了就会被限住,马上变成平分。
    fn rate(&self, all: u32) -> u32 {
        let (all, h, n) = (
            u64::from(all),
            u64::from(self.hungry),
            u64::from(self.lights),
        );
        let used = self.light.min(all * n / (n + h).max(1));
        let spare = all - used;
        let v = match self.me {
            None if n == 0 => spare / h.max(1),
            None => spare * 7 / 8 / h.max(1),
            Some(own) => {
                let own = u128::from(own.min(self.light)) * u128::from(used)
                    / u128::from(self.light.max(1));
                own as u64 + if h == 0 { spare } else { spare / 8 } / n.max(1)
            }
        };
        v.min(all) as u32
    }
}

impl Seat {
    pub const TURN: i64 = 500_000;

    pub fn took(&mut self, n: usize) {
        self.got += n as u64;
    }
    /// 额度用完了,还有得收。
    pub fn hold(&mut self) {
        self.held = true;
        self.turn_into(true, 0);
    }
    /// 到时结账。返回 false 是这段时间什么也没收,不用再算它。`waiting`:此刻正被限着。
    pub fn settle(&mut self, waiting: bool) -> bool {
        let (got, held) = (
            std::mem::take(&mut self.got),
            std::mem::take(&mut self.held),
        );
        if held || waiting {
            self.turn_into(true, 0);
        } else {
            // 如实记,不能按哪一级的总额截:截低了,这部分会再批给别人
            self.turn_into(false, got.saturating_mul(1_000_000) / Self::TURN as u64);
        }
        held || waiting || got > 0
    }
    fn turn_into(&mut self, hungry: bool, light: u64) {
        if hungry != self.hungry {
            let (to, from) = if hungry {
                (&self.m.hungry, &self.m.lights)
            } else {
                (&self.m.lights, &self.m.hungry)
            };
            to.fetch_add(1, Relaxed);
            from.fetch_sub(1, Relaxed);
        }
        // 先加后减,别人不会看到减成负的
        self.m.light.fetch_add(light, Relaxed);
        self.m.light.fetch_sub(self.light, Relaxed);
        (self.hungry, self.light) = (hungry, light);
    }
}
impl Drop for Seat {
    fn drop(&mut self) {
        self.turn_into(false, 0);
        self.m.lights.fetch_sub(1, Relaxed);
    }
}

/// 现在该怎么读一个会话:一轮读多少;每秒最多读多少(`None` 不限)。`me`:它自己那一份账。
/// 限速只看内存:CPU 紧张时每轮少读一点,早些换别的会话,但不限速。
pub fn reading(p: &Pressure, internal: bool, m: &Meter, me: Option<&Seat>) -> (usize, Option<u32>) {
    let (mem, cpu) = p.now();
    let rate = if internal {
        None
    } else {
        let cut = m.cut.load(Relaxed);
        read_rate(mem, m.eased.load(Relaxed), cut).map(|all| m.split(me).rate(all))
    };
    (read_turn(mem.max(cpu)), rate)
}

/// 全部 eBGP 会话合计的读取速率(字节每秒),`None` 不限。`level` 只看内存。
///
/// 会话再多,合计也不超过一个数:各限各的话,上百个会话一起灌,读得和没限一样快。各会话怎么分见
/// [`Split::rate`]。每会话的令牌桶另有保底,低于它按保底算。
///
/// 合计的数按"重启后五路全表(约 300 MB)在 100 秒内收齐"定:再慢,对端平滑重启的等待时间(常见 120 秒)
/// 就过了,会真的撤掉我们的路由。放慢只是拖延,省不下最后要占的内存,所以占用平稳了就放宽(见 [`Ease`])。
fn read_rate(level: Level, eased: u32, cut: u32) -> Option<u32> {
    let all = match level {
        Level::Normal | Level::Elevated => return None,
        Level::High => FAST,
        Level::Critical => STRICT.saturating_sub(cut),
    };
    Some(eased.max(all))
}
/// "高"时合计每秒读多少。
const FAST: u32 = 32 << 20;
/// "危急"时合计每秒读多少。
const STRICT: u32 = 4 << 20;
/// 离上限再近也不低于这个数:平时的变化(每秒几十条到几百条)仍跟得上。
const LEAST: u32 = 256 << 10;

/// "危急"时合计该读多快:离上限不到 `gap` 以后,剩得越少越慢。在途数据占多少内存大致跟着
/// 读入速率走,到了这里不再放慢,最后一点余量就是被它吃掉的。
fn strict(room: u64, gap: u64) -> u32 {
    if room >= gap {
        return STRICT;
    }
    let v = u128::from(STRICT) * u128::from(room) / u128::from(gap);
    (v as u32).max(LEAST)
}

/// 慢到重启后收不齐就要说:对端平滑重启一般只等 120 秒,过了就真的撤掉我们的路由。
/// 该收多少事先不知道,所以两头都看:速率低到五路全表(约 300 MB)收不完,马上说;速率够,但已经连着
/// 限了一分钟,也说。
#[derive(Default)]
struct Slow {
    since: Option<BTime>,
    said: bool,
    /// 上次还在限的时刻;断断续续的算同一回。
    last: BTime,
}
const TOO_SLOW: u32 = 2_600_000;
const TOO_LONG: i64 = 60_000_000;
const APART: i64 = 600_000_000;
const PAUSE: i64 = 2_000_000;

impl Slow {
    /// `rate`:正被限速的合计速率;没有会话在等就是 `None`。返回要写进日志的速率。
    fn step(&mut self, now: BTime, rate: Option<u32>) -> Option<u32> {
        let Some(r) = rate else {
            // 令牌刚够的那一刻没人在等,不算停
            if now.0 - self.last.0 > PAUSE {
                self.since = None;
            }
            return None;
        };
        if now.0 - self.last.0 > APART {
            self.said = false;
        }
        self.last = now;
        let since = *self.since.get_or_insert(now);
        if self.said || r >= TOO_SLOW && now.0 - since.0 < TOO_LONG {
            return None;
        }
        self.said = true;
        Some(r)
    }
}

/// 限速只该在内存还在涨时管用:一台稳定运行时就贴着危急线的机器,不能永远慢。
///
/// 看的是离上限还有多少([`room`]),别的程序占去的也算。连着 [`CALM`] 没怎么变少、也没有回收和换页,
/// 就算平稳,合计速率每秒翻一倍往上放。放到多快跟着余量走:两次采样之间最多吃掉余量的四分之一,
/// 所以余量很小时等于不放。平稳以后又少了 [`FELL`],立刻收回到最严,重新等平稳。
#[derive(Default)]
pub struct Ease {
    /// 最近 [`CALM`] 里的余量和采样时刻,旧的在前。间隔不固定:监视线程会被提前叫醒,也会抢不到 CPU。
    past: VecDeque<(BTime, u64)>,
    /// 判为平稳时的余量;之后变多了就跟着抬高。
    calm: Option<u64>,
    all: u64,
    /// 上次翻倍的时刻。
    doubled: BTime,
    /// 真的比最严时快,和切换过几次。
    fast: bool,
    pub flips: u32,
}
const CALM: i64 = 3_000_000;
/// 隔这么久没采样,中间涨没涨就不知道了,从头看起。
const BLIND: i64 = 1_000_000;
/// 这么久里少掉的不超过这么多,算平稳。
const STEADY: u64 = 1 << 20;
const FELL: u64 = 4 << 20;
/// 一秒至少几次采样(限速管用时)。
const HZ: u64 = 5;
/// 收 1 字节报文最多占多少内存:一条 UPDATE 塞满前缀、共用一份属性时,线上每个 /24 只有 4 字节,
/// 存下来要几十字节。普通全表约 1 倍,按最坏的算。
const SWELL: u64 = 16;

impl Ease {
    /// 每次采样调一次。`strained`:正在回收内存或换页。返回放宽后的合计速率,0 是不放宽。
    pub fn step(&mut self, now: BTime, room: u64, strained: bool) -> u32 {
        let v = self.rate(now, room, strained);
        // 放开了也不比最严快的不算:余量在分界附近来回时,快慢是连着变的
        let fast = v > STRICT;
        self.flips += u32::from(fast != self.fast);
        self.fast = fast;
        v
    }
    fn rate(&mut self, now: BTime, room: u64, strained: bool) -> u32 {
        if self.past.back().is_some_and(|x| now.0 - x.0 .0 > BLIND) {
            self.past.clear();
            self.calm = None;
        }
        self.past.push_back((now, room));
        // 留着的第一条要正好盖住整段
        while self.past.get(1).is_some_and(|x| now.0 - x.0 .0 >= CALM) {
            self.past.pop_front();
        }
        match self.calm {
            Some(at) if strained || room + FELL < at => {
                self.calm = None;
                self.past.clear();
                self.past.push_back((now, room));
            }
            Some(at) => self.calm = Some(at.max(room)),
            None if strained => {
                self.past.clear();
                self.past.push_back((now, room));
            }
            None => {
                // 这段时间里从高处最多往下掉了多少。只比一头一尾的话,来回跳时会碰巧相等
                let (mut top, mut fell) = (0, 0);
                for (_, x) in &self.past {
                    top = top.max(*x);
                    fell = fell.max(top - x);
                }
                let whole = self.past.front().is_some_and(|x| now.0 - x.0 .0 >= CALM);
                if whole && fell <= STEADY {
                    self.calm = Some(room);
                    (self.all, self.doubled) = (STRICT.into(), now);
                }
            }
        }
        if self.calm.is_none() {
            return 0;
        }
        if now.0 - self.doubled.0 >= 1_000_000 {
            self.all = self.all.saturating_mul(2);
            self.doubled = now;
        }
        self.all = self.all.min(room / 4 * HZ / SWELL);
        self.all.min(u32::MAX.into()) as u32
    }
}
/// 离会被杀还有多少,和各该留多少:余量最少的那级控制组,和整机可用的。配置里的上限、物理内存的几成
/// 只是自己划的线,超了不会怎样:按它们越收越慢的话,线划低了,重启后收全表要几十分钟,对端早就撤了
/// 我们的路由。
fn hard_rooms(s: &Sample, t: &Thresholds) -> [Option<(u64, u64)>; 2] {
    let left = s.cg_limit.saturating_sub(s.cg_used);
    [
        (s.cg_limit > 0).then(|| (left, t.gap(s.cg_limit))),
        (s.ram > 0).then(|| (s.avail, t.host_gap(s.ram))),
    ]
}

/// 离上限还有多少:进程自己的、控制组的和整机的,取最少的。
fn room(s: &Sample) -> u64 {
    let own = s.limit.saturating_sub(s.used);
    let own = if s.ram > 0 { own.min(s.avail) } else { own };
    match s.cg_limit {
        0 => own,
        l => own.min(l.saturating_sub(s.cg_used)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const S: i64 = 1_000_000;
    /// `n` 个都被限住,每个分到多少。
    fn even(all: Option<u32>, n: u32) -> Option<u32> {
        let one = Split {
            hungry: n,
            lights: 0,
            light: 0,
            me: None,
        };
        all.map(|x| one.rate(x))
    }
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
        let (p, m) = (Pressure::default(), Meter::default());
        let calm = reading(&p, false, &m, None);
        assert_eq!(calm.1, None);
        for cpu in [Level::Elevated, Level::High, Level::Critical] {
            p.set_now(Level::Normal, cpu);
            let r = reading(&p, false, &m, None);
            assert_eq!(r.1, None, "CPU {cpu:?}、内存正常时不限速");
            assert!(r.0 < calm.0, "只是每轮少读一点");
        }
        p.set_now(Level::High, Level::Normal);
        assert!(reading(&p, false, &m, None).1.is_some());
        // 压力一过马上恢复
        p.set_now(Level::Normal, Level::Normal);
        assert_eq!(reading(&p, false, &m, None), calm);
    }

    #[test]
    fn only_external_sessions_are_slowed() {
        let (p, m) = (Pressure::default(), Meter::default());
        for l in [Level::Elevated, Level::High, Level::Critical] {
            p.set_now(l, Level::Normal);
            assert_eq!(reading(&p, true, &m, None).1, None);
        }
        assert_eq!(read_rate(Level::Elevated, 0, 0), None);
        assert!(read_rate(Level::High, 0, 0) > read_rate(Level::Critical, 0, 0));
    }

    /// 不管几个会话在分,合计都不超过一个数;走一个,别的马上多分。
    #[test]
    fn the_limit_is_shared() {
        for (l, all) in [(Level::High, 32 << 20), (Level::Critical, 4 << 20)] {
            for n in [1, 5, 20, 300] {
                let each = u64::from(even(read_rate(l, 0, 0), n).unwrap());
                assert!(each > 0 && each * u64::from(n) <= all);
            }
            // 五路全表 300 MB,100 秒内收得完
            let five = u64::from(even(read_rate(l, 0, 0), 5).unwrap()) * 5;
            assert!(300_000_000 / five < 100);
        }
        // 没人争就全归它
        assert_eq!(read_rate(Level::Critical, 0, 0), Some(STRICT));
    }

    /// 被限住的平分没被限住的剩下的;暂时读空不算退出。
    #[test]
    fn spare_goes_to_whoever_wants_more() {
        let (p, m) = (Pressure::default(), Meter::default());
        p.set_now(Level::Critical, Level::Normal);
        let rate = |s: &Seat| reading(&p, false, &m, Some(s)).1.unwrap();
        let (mut a, mut b) = (m.seat(), m.seat());
        a.hold();
        // 另一个还没怎么收:几乎全归它
        assert_eq!(rate(&a), STRICT / 8 * 7);
        // 新来的一被限住,旧的马上让一半
        b.hold();
        assert_eq!((rate(&a), rate(&b)), (STRICT / 2, STRICT / 2));
        // 这段时间里被限住过,结账时手上正好读空:还算在分
        b.took(1000);
        assert!(a.settle(true) && b.settle(false));
        assert_eq!((rate(&a), rate(&b)), (STRICT / 2, STRICT / 2));
        // 之后一整段没被限住:只扣它收的
        b.took(100_000);
        assert!(a.settle(true) && b.settle(false));
        assert!(rate(&a) > STRICT / 5 * 4 && rate(&b) > 200_000);
        // 一整段什么也没收:不算了
        assert!(!b.settle(false));
        drop(b);
        assert_eq!(rate(&a), STRICT);
        drop(a);
        let left = (m.count(), m.lights.load(Relaxed), m.light.load(Relaxed));
        assert_eq!(left, (0, 0, 0));
    }

    /// 几个会话都收得比 4 MB/秒快、又都没被限住:批出去的合计仍不超过"高"的总额。
    #[test]
    fn fast_sessions_are_counted_in_full() {
        const MIB: u64 = 1 << 20;
        let (p, m) = (Pressure::default(), Meter::default());
        p.set_now(Level::High, Level::Normal);
        let rate = |s: &Seat| u64::from(reading(&p, false, &m, Some(s)).1.unwrap());
        for each in [5, 6, 8, 20, 5000] {
            let mut v: Vec<_> = (0..4).map(|_| m.seat()).collect();
            for s in &mut v {
                s.took((each * MIB / 2) as usize);
                assert!(s.settle(false));
            }
            assert!(v.iter().all(|s| s.light >= each * MIB - 1), "如实记账");
            let sum: u64 = v.iter().map(rate).sum();
            assert!(
                sum <= FAST.into(),
                "各收 {each} MB/秒时批了 {} MB/秒",
                sum / MIB
            );
            // 用得住的时候不会被压下来
            assert!(each * 4 > 32 || v.iter().all(|s| rate(s) >= each * MIB));
            // 又来一个被限住的:马上有份,合计还是不超
            let mut late = m.seat();
            late.hold();
            let got = rate(&late);
            assert!(
                got >= u64::from(FAST) / 5 * 7 / 8 - 1 && sum_with(&v, &rate) + got <= FAST.into()
            );
        }
        fn sum_with(v: &[Seat], rate: &dyn Fn(&Seat) -> u64) -> u64 {
            v.iter().map(rate).sum()
        }
    }

    /// 多少个、谁被限住、各收多少都随便:批出去的合计不超过总额,被限住的都有份。
    #[test]
    fn grants_never_exceed_the_total() {
        let mut x = 1u64;
        let mut next = |n: u64| {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (x >> 33) % n
        };
        for _ in 0..20_000 {
            let all = [LEAST, STRICT, FAST, u32::MAX][next(4) as usize];
            let m = Meter::default();
            let mut v: Vec<_> = (0..=next(40)).map(|_| m.seat()).collect();
            for s in &mut v {
                match next(3) {
                    0 => s.hold(),
                    1 => s.took(next(1 << 14) as usize),
                    _ => s.took(next(1 << 32) as usize),
                }
                s.settle(false);
            }
            let sum: u64 = v
                .iter()
                .map(|s| u64::from(m.split(Some(s)).rate(all)))
                .sum();
            assert!(sum <= all.into());
            let fair = u64::from(all) / v.len() as u64;
            let least = v
                .iter()
                .filter(|s| s.hungry)
                .map(|s| m.split(Some(s)).rate(all))
                .min();
            assert!(least.is_none_or(|r| u64::from(r) + 2 >= fair * 7 / 8));
        }
    }

    const MB: u64 = 1 << 20;

    /// 每 0.2 秒采一次。
    #[derive(Default)]
    struct Paced {
        ease: Ease,
        now: i64,
    }
    impl Paced {
        fn step(&mut self, room: u64, strained: bool) -> u32 {
            self.after(200, room, strained)
        }
        fn after(&mut self, ms: i64, room: u64, strained: bool) -> u32 {
            self.now += ms * 1000;
            self.ease.step(BTime(self.now), room, strained)
        }
    }

    /// 按过去的时间算,不按采样次数:被连着叫醒不会提前放,隔久了没看就从头等。
    #[test]
    fn easing_follows_the_clock() {
        let room = 2000 * MB;
        // 每 5 毫秒叫醒一次:3 秒之前一次都不放,之后每秒最多翻一倍
        let mut e = Paced::default();
        assert!((0..590).all(|_| e.after(5, room, false) == 0));
        let v: Vec<u32> = (0..210).map(|_| e.after(5, room, false)).collect();
        assert!(v.iter().any(|x| *x > 0) && v.iter().all(|x| *x <= 2 * STRICT));
        // 放开以后有 2 秒没采样:当作没看见,收回,再等满 3 秒
        let mut e = Paced::default();
        (0..60).for_each(|_| {
            e.step(room, false);
        });
        assert!(e.step(room, false) > STRICT);
        assert_eq!(e.after(2000, room, false), 0);
        assert!((0..14).all(|_| e.step(room, false) == 0));
        assert!((0..3).map(|_| e.step(room, false)).last() > Some(0));
        // 抢不到 CPU、间隔拉长到 0.8 秒:照样 3 秒左右放
        let mut e = Paced::default();
        assert!((0..4).all(|_| e.after(800, room, false) == 0));
        assert!((0..2).map(|_| e.after(800, room, false)).last() > Some(0));
    }

    /// 还在涨就一直最严;平稳几秒才放,逐步放;又涨或者开始回收,立刻收回。
    #[test]
    fn eases_only_while_memory_is_steady() {
        let mut e = Paced::default();
        let mut room = 2000 * MB;
        for _ in 0..100 {
            room -= MB / 2;
            assert_eq!(e.step(room, false), 0, "还在涨");
        }
        let mut seen = Vec::new();
        for k in 0..60 {
            // 平时的来回波动不算涨
            seen.push(e.step(room - k % 3 * MB / 4, false));
        }
        let first = seen.iter().position(|x| *x > 0).unwrap();
        assert!((10..=20).contains(&first), "等了 {first} 次");
        assert!(seen[first] <= STRICT && seen.windows(2).all(|w| w[1] / 2 <= w[0].max(STRICT)));
        let last = u64::from(*seen.last().unwrap());
        assert!(last > 100 * MB && last <= room / 4 * HZ / SWELL, "{last}");
        // 小动静不收回,大的收回,之后要重新等
        assert!(e.step(room - 3 * MB, false) > 0);
        assert_eq!(e.step(room - 6 * MB, false), 0);
        assert!((0..10).all(|_| e.step(room - 6 * MB, false) == 0));
        let again = (0..20).map(|_| e.step(room - 6 * MB, false)).last();
        assert!(again > Some(0));
        assert_eq!(e.step(room - 6 * MB, true), 0, "开始回收内存了");
    }

    /// 余量在分界(约 51 MB)附近来回:快慢连着变,不跳;大起大落也要隔几秒才切换一次。
    #[test]
    fn hovering_at_the_margin_does_not_flap() {
        let mut e = Paced::default();
        let small: Vec<u32> = (0..3000u64)
            .map(|k| e.step(51 * MB + k * 7919 % (3 * MB), false))
            .collect();
        let on = &small[20..];
        assert!(on.windows(2).all(|w| w[0].abs_diff(w[1]) < STRICT / 8));
        assert!(on.iter().all(|v| v.abs_diff(STRICT) < STRICT / 8));
        // 每次采样都在 45 与 60 之间跳十分钟:等不到平稳,一次都不放
        let mut e = Paced::default();
        (0..3000).for_each(|k| assert_eq!(e.step((45 + k % 2 * 15) * MB, false), 0));
        assert_eq!(e.ease.flips, 0);
        // 半分钟高、半分钟低,差得多:一个来回最多切换两次
        let mut e = Paced::default();
        for k in 0..3000u64 {
            e.step(if k / 150 % 2 == 0 { 200 * MB } else { 100 * MB }, false);
        }
        assert!(e.ease.flips <= 2 * 20 + 1, "{}", e.ease.flips);
    }

    /// 余量小时放不开:哪怕对端发的都是塞满前缀的,两次采样之间也吃不掉四分之一。
    #[test]
    fn a_small_margin_keeps_it_strict() {
        let mut e = Paced::default();
        let v = (0..200).map(|_| e.step(40 * MB, false)).max().unwrap();
        assert!(v < STRICT);
        assert_eq!(
            read_rate(Level::Critical, v, 0),
            read_rate(Level::Critical, 0, 0)
        );
    }

    /// 离上限不到预留的数以后越近越慢,但总有保底;还远时和原来一样。
    #[test]
    fn strict_gets_slower_near_the_limit() {
        let gap = 16 * MB;
        assert_eq!((strict(gap, gap), strict(400 * MB, gap)), (STRICT, STRICT));
        assert_eq!(strict(gap / 2, gap), STRICT / 2);
        assert_eq!((strict(0, gap), strict(1, gap)), (LEAST, LEAST));
        // 不知道上限时余量算 0、预留也是 0:照原来的
        assert_eq!(strict(0, 0), STRICT);
        // 只认会被杀的那两条线
        let t = Thresholds::default();
        let s = Sample {
            limit: 4 * MB,
            used: 40 * MB,
            ..Default::default()
        };
        assert_eq!((room(&s), hard_rooms(&s, &t)), (0, [None; 2]));
        let s = Sample {
            cg_limit: 80 * MB,
            cg_used: 75 * MB,
            avail: 40 * MB,
            ram: 2048 * MB,
            ..s
        };
        assert_eq!(
            hard_rooms(&s, &t),
            [Some((5 * MB, 16 * MB)), Some((40 * MB, 64 * MB))]
        );
        let one =
            |room| even(read_rate(Level::Critical, 0, STRICT - strict(room, gap)), 5).unwrap();
        assert!(one(2 * MB) < one(8 * MB) && one(8 * MB) < one(gap));
        // "高"不受影响
        assert_eq!(
            even(read_rate(Level::High, 0, STRICT - LEAST), 5),
            even(read_rate(Level::High, 0, 0), 5)
        );
    }

    #[test]
    fn a_slow_resync_is_announced_once() {
        let mut s = Slow::default();
        let at = |x: i64| BTime(1_000 * S + x * S);
        // 够快:限满一分钟才说
        assert_eq!(s.step(at(0), Some(STRICT)), None);
        assert_eq!(s.step(at(59), Some(STRICT)), None);
        assert_eq!(s.step(at(60), Some(STRICT)), Some(STRICT));
        assert_eq!(s.step(at(200), Some(LEAST)), None, "一回只说一次");
        // 歇了十分钟以上算新的一回;慢得一定收不完的马上说
        assert_eq!(s.step(at(500), None), None);
        assert_eq!(s.step(at(900), Some(LEAST)), Some(LEAST));
        // 断断续续的不反复说,也不把几段加在一起
        let mut s = Slow::default();
        for k in 0..100 {
            assert_eq!(s.step(at(k * 60), Some(STRICT)), None);
            assert_eq!(s.step(at(k * 60 + 30), None), None);
        }
    }
}
