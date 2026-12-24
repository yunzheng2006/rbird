//! 什么时候把堆里空着的内存还给系统。由监视线程调,只有这一处判断。
//!
//! 看的是"占着却没在用"的:常驻的匿名内存减去分配出去的。分配器自己报的空闲数不行:整页还给系统之后
//! 那些块仍算空闲,照它判会反复去还。
//!
//! 数一遍、还一次都要逐个锁住各分配区,这期间要分配内存的线程会被挡一下,所以:
//! - 平静了才看:记账连着 [`QUIET`] 没大动,没有排队,CPU 不紧;
//! - 上次看过之后有过大动静(灌表、断线重连、换配置)才值得看,没有就隔很久才看;
//! - 两次至少隔 [`GAP`]。还了却拿不回多少,下次就再晚一倍,最多一小时;数了不值得还的也晚一倍,最多十分钟。
//!   拿得回多少就按原来的间隔:隔一阵断线重连一次的,每次都会空出来,那是该还的。
//!
//! 内存偏高时不等"有过大动静",也最多隔五分钟:也许就是空着的太多才显得高,读取还因此放慢着。

use rbird_core::BTime;
use rbird_sys::log;
use rbird_sys::process::{heap_use, trim_heap};
use std::sync::{Mutex, PoisonError};

const SEC: i64 = 1_000_000;
const QUIET: i64 = 5 * SEC;
const GAP: i64 = 60 * SEC;
const MOST: i64 = 3600 * SEC;
const IDLE_MOST: i64 = 600 * SEC;
const TIGHT_MOST: i64 = 300 * SEC;
/// 没有大动静时也隔这么久看一眼:有的内存不记在路由表账上。
const SELDOM: i64 = 1800 * SEC;
/// 记账动这么多算大动静;平静时上下不超过它的八分之一。
const STIR: u64 = 8 << 20;
/// 空着不到这么多就留着。
const FLOOR: u64 = 8 << 20;

/// 这一刻的样子。
#[derive(Clone, Copy)]
pub struct Now {
    /// 路由表记账合计。
    pub booked: u64,
    /// 有排队,或者 CPU 紧。
    pub busy: bool,
    /// 内存偏高以上。
    pub tight: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Say {
    /// 不用管。
    No,
    /// 正等着平静,别睡太久。
    Wait,
    /// 现在数一遍,值得就还,然后调 [`Reclaim::done`]。
    Look,
}

pub struct Reclaim {
    /// 上一次的记账,和从看过之后一共动了多少。
    last: u64,
    moved: u64,
    /// 平静从何时开始,那时的记账。
    calm: Option<(BTime, u64)>,
    looked: BTime,
    gap: i64,
    /// 从这里往上算才是新空出来的。还过之后是剩着还不回去的(各线程的栈、碎在页里的);
    /// 也可以是负的:分配了还没碰过的不占常驻,见过多低就从多低算起。那些以后被碰到,看着像空出来了,会白还一次;还过就重记,不会反复。
    kept: i64,
}

impl Default for Reclaim {
    fn default() -> Self {
        Self {
            last: 0,
            moved: 0,
            calm: None,
            looked: BTime(i64::MIN / 2),
            gap: GAP,
            kept: 0,
        }
    }
}

impl Reclaim {
    /// 有不记在路由表账上的一大块腾出来了(换了配置)。
    pub fn stir(&mut self) {
        self.moved = self.moved.max(STIR);
    }

    pub fn step(&mut self, now: BTime, x: Now) -> Say {
        self.moved = self.moved.saturating_add(x.booked.abs_diff(self.last));
        self.last = x.booked;
        let since = now.0.saturating_sub(self.looked.0);
        let gap = self.gap.min(if x.tight { TIGHT_MOST } else { MOST });
        let due = self.moved >= STIR || x.tight || since >= SELDOM.max(gap);
        if x.busy || self.calm.is_some_and(|c| c.1.abs_diff(x.booked) > STIR / 8) {
            self.calm = None;
        }
        let calm = self.calm.get_or_insert((now, x.booked)).0;
        if !due || since < gap {
            return Say::No;
        }
        if x.busy || now.0 - calm.0 < QUIET {
            return Say::Wait;
        }
        Say::Look
    }

    pub fn kept(&self) -> i64 {
        self.kept
    }
    /// 没数出来:当什么都没变。
    pub fn unknown(&self) -> Seen {
        Seen {
            left: self.kept,
            back: None,
        }
    }

    /// 看过了。
    pub fn done(&mut self, now: BTime, l: Seen) {
        self.looked = now;
        self.moved = 0;
        self.gap = match l.back {
            // 碎在各页里、整页腾不出来的还不回去,再试也一样
            Some((spare, got)) if got < (spare / 4).max(FLOOR / 2) => (self.gap * 2).min(MOST),
            Some(_) => GAP,
            None => self.gap.max((self.gap * 2).min(IDLE_MOST)),
        };
        // 没去还也要跟着往下调:表又长大,把那些碎块填上了,之后再空出来的就是新的
        self.kept = match l.back {
            Some(_) => l.left,
            None => self.kept.min(l.left),
        };
    }
}

/// 看了一次的结果。
#[derive(Clone, Copy, Debug)]
pub struct Seen {
    /// 现在占着的比分配出去的多多少,可能是负的;还了的话是还过之后的。
    pub left: i64,
    /// 还了的话:新空出来的有多少、实际拿回多少。
    pub back: Option<(u64, u64)>,
}

/// 还过几次、一共拿回多少、最久的一次(微秒),给 `show status load`。
#[derive(Clone, Copy, Default)]
pub struct Tally {
    pub times: u32,
    pub bytes: u64,
    pub longest: i64,
    /// 数一遍最久的一次。
    pub look: i64,
}
static TALLY: Mutex<Tally> = Mutex::new(Tally {
    times: 0,
    bytes: 0,
    longest: 0,
    look: 0,
});
pub fn tally() -> Tally {
    *TALLY.lock().unwrap_or_else(PoisonError::into_inner)
}

/// 数一遍,值得就还。
pub fn look(tight: bool, kept: i64) -> Option<Seen> {
    let t0 = BTime::now();
    let (resident, live) = heap_use()?;
    let t1 = BTime::now();
    let mut seen = Seen {
        left: resident as i64 - live as i64,
        back: None,
    };
    let spare = worth(resident, live, kept, tight);
    if let Some(spare) = spare {
        trim_heap();
        let took = BTime::now().0 - t1.0;
        let (r, l) = heap_use()?;
        let got = resident.saturating_sub(r);
        seen = Seen {
            left: r as i64 - l as i64,
            back: Some((spare, got)),
        };
        let mut t = TALLY.lock().unwrap_or_else(PoisonError::into_inner);
        t.times += 1;
        t.bytes += got;
        t.longest = t.longest.max(took);
        if took > 100_000 {
            // 期间要分配内存的线程都可能被挡住
            log!(Warn, "Returning unused memory took {} ms", took / 1000);
        }
    }
    let mut t = TALLY.lock().unwrap_or_else(PoisonError::into_inner);
    t.look = t.look.max(t1.0 - t0.0);
    Some(seen)
}

/// 占着 `resident`、用着 `live`,差的那些比上次剩下的多出来多少,值不值得去还。
/// 内存已经偏高时有一块就还。
fn worth(resident: u64, live: u64, kept: i64, tight: bool) -> Option<u64> {
    let spare = (resident as i64 - live as i64 - kept).max(0) as u64;
    let share = if tight { 0 } else { resident / 8 };
    (spare > FLOOR.max(share)).then_some(spare)
}

#[cfg(test)]
mod tests {
    use super::*;
    const MB: u64 = 1 << 20;
    const M: i64 = 1 << 20;

    /// 每 0.2 秒一步,记账由 `f`(秒)给;返回哪几秒去看了。每次看都拿回 `got`(空着的占 `spare`)。
    fn run(r: &mut Reclaim, secs: i64, spare: u64, got: u64, f: impl Fn(i64) -> Now) -> Vec<i64> {
        let mut at = Vec::new();
        for k in 0..secs * 5 {
            let now = BTime(k * SEC / 5);
            if r.step(now, f(k / 5)) == Say::Look {
                at.push(k / 5);
                let left = (spare - got) as i64;
                let back = Some((spare, got));
                r.done(now, Seen { left, back });
            }
        }
        at
    }
    fn still(mb: u64) -> Now {
        Now {
            booked: mb * MB,
            busy: false,
            tight: false,
        }
    }

    #[test]
    fn looks_once_after_things_settle() {
        // 灌表 20 秒,之后一直没动静
        let f = |s: i64| still(10 * s.min(20) as u64);
        let mut r = Reclaim::default();
        let at = run(&mut r, 1700, 80 * MB, 70 * MB, f);
        assert_eq!(at.len(), 1, "{at:?}");
        assert!((24..=27).contains(&at[0]), "{at:?}");
        // 有排队、CPU 紧时不看
        let mut r = Reclaim::default();
        let busy = |s: i64| Now {
            busy: s < 60,
            ..f(s)
        };
        let at = run(&mut r, 100, 80 * MB, 70 * MB, busy);
        assert!(at.len() == 1 && at[0] >= 64, "{at:?}");
    }

    /// 每 15 分钟断线重连一次,每次都空出一大块:次次都还,间隔不拉长。
    #[test]
    fn keeps_returning_after_every_reconnect() {
        let f = |s: i64| {
            still(if s % 900 < 30 {
                100 + 3 * (s % 900) as u64
            } else {
                200
            })
        };
        let mut r = Reclaim::default();
        let at = run(&mut r, 9000, 80 * MB, 60 * MB, f);
        assert_eq!(at.len(), 10, "{at:?}");
    }

    /// 还不回多少的,越来越少去试;不停地变也不会每隔几秒来一次。
    #[test]
    fn backs_off_when_little_comes_back() {
        let f = |s: i64| still(if s % 20 < 2 { 100 } else { 200 });
        let count = |got| run(&mut Reclaim::default(), 7200, 80 * MB, got, f).len();
        let (few, many) = (count(MB), count(60 * MB));
        assert!(few <= 8, "{few}");
        assert!((60..=120).contains(&many), "{many}");
    }

    #[test]
    fn looks_first_when_memory_is_tight() {
        let mut r = Reclaim::default();
        let f = |s: i64| Now {
            tight: s >= 200,
            ..still(50)
        };
        // 起来时记账从 0 到 50 MB 算一次大动静
        let at = run(&mut r, 300, 80 * MB, 60 * MB, f);
        assert_eq!(at.len(), 3, "{at:?}");
        assert!((200..=201).contains(&at[1]), "{at:?}");
    }

    #[test]
    fn small_leftovers_are_kept() {
        assert_eq!(worth(36 * MB, 18 * MB, 0, false), Some(18 * MB));
        assert_eq!(worth(20 * MB, 12 * MB, 0, false), None);
        assert_eq!(worth(217 * MB, 165 * MB, 0, false), Some(52 * MB));
        assert_eq!(worth(260 * MB, 230 * MB, 0, false), None);
        assert_eq!(worth(260 * MB, 210 * MB, 0, true), Some(50 * MB));
        assert_eq!(worth(260 * MB, 180 * MB, 0, false), Some(80 * MB));
        // 上次就还不回去的不再算
        assert_eq!(worth(260 * MB, 180 * MB, 60 * M, true), Some(20 * MB));
        assert_eq!(worth(260 * MB, 180 * MB, 75 * M, true), None);
        // 分配了没碰过的有 11 MB:常驻只多出 22,实际空着 33
        assert_eq!(worth(230 * MB, 208 * MB, 0, false), None);
        assert_eq!(worth(230 * MB, 208 * MB, -11 * M, false), Some(33 * MB));
    }

    /// 真的分配、释放一大片小块再还:数出来的和拿回的对得上。
    #[cfg(target_env = "gnu")]
    #[test]
    fn small_blocks_really_go_back() {
        let v: Vec<Vec<u8>> = (0..200_000).map(|i| vec![1; 200 + i % 7]).collect();
        // 占住末尾,免得堆顶直接缩回去
        let end = vec![1u8; 300];
        drop(v);
        let (r, l) = heap_use().unwrap();
        assert!(r - l > 30 * MB, "{r} {l}");
        let b = look(true, 0).unwrap();
        assert!(b.back.unwrap().1 > 25 * MB, "{b:?}");
        let again = look(true, b.left).unwrap();
        assert!(again.back.is_none(), "还过了不该再算空着:{again:?}");
        assert!(tally().times >= 1 && end[0] == 1);
    }

    /// 到了该看的时候,却是被叫醒的:平静从头数,不当场就还。
    #[test]
    fn being_woken_restarts_the_calm() {
        let mut r = Reclaim::default();
        assert_eq!(run(&mut r, 100, 80 * MB, 60 * MB, |_| still(200)).len(), 1);
        // 睡了半个多小时,记账一直没动
        let late = |s: i64| BTime((2000 + s) * SEC);
        let woken = Now {
            busy: true,
            tight: true,
            ..still(200)
        };
        assert_eq!(r.step(late(0), woken), Say::Wait);
        assert_eq!(r.step(late(4), still(200)), Say::Wait);
        assert_eq!(r.step(late(5), still(200)), Say::Look);
    }

    /// 还不回去的后来被填上了,再空出来的要重新算。
    #[test]
    fn what_was_kept_can_shrink() {
        let mut r = Reclaim::default();
        let at = |s: i64| BTime(s * SEC);
        let back = Some((90 * MB, 30 * MB));
        r.done(at(0), Seen { left: 60 * M, back });
        assert_eq!(r.kept(), 60 * M);
        assert_eq!(worth(300 * MB, 240 * MB, r.kept(), false), None);
        // 表长大,空着的只剩 5 MB
        let filled = Seen {
            left: 5 * M,
            back: None,
        };
        r.done(at(100), filled);
        assert_eq!(r.kept(), 5 * M);
        assert!(worth(300 * MB, 240 * MB, r.kept(), false).is_some());
        // 之后空得再多,没还过就不往上调
        r.done(
            at(200),
            Seen {
                left: 40 * M,
                back: None,
            },
        );
        assert_eq!(r.kept(), 5 * M);
    }

    /// 数了不值得还的越数越少,但最多十分钟;内存偏高时最多五分钟。
    #[test]
    fn looking_in_vain_gets_rarer() {
        let count = |tight: bool| {
            let mut r = Reclaim::default();
            let (mut n, mut last) = (0, 0);
            for s in 0..7200 {
                let x = Now {
                    tight,
                    ..still(if s % 20 < 2 { 100 } else { 200 })
                };
                if r.step(BTime(s * SEC), x) == Say::Look {
                    r.done(
                        BTime(s * SEC),
                        Seen {
                            left: M,
                            back: None,
                        },
                    );
                    assert!(s - last < if tight { 330 } else { 630 });
                    (n, last) = (n + 1, s);
                }
            }
            n
        };
        let (loose, tight) = (count(false), count(true));
        assert!((10..=16).contains(&loose), "{loose}");
        assert!((22..=28).contains(&tight), "{tight}");
    }
}
