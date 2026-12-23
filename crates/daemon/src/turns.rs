//! 什么时候让会话线程当场写内核,什么时候交给写入线程。
//!
//! 当场写省掉一次叫醒,但写多久会话就停多久。所以:
//! - 单次占用超过上限,就分开一段时间;一分钟内再犯,时间翻倍,最长约一分钟。
//!   分开期间写入线程也写得慢,说明内核锁还被别人占着,接着分开,不拿会话去试。
//! - 一秒里写内核超过 [`BUSY`],就分开 [`APART`];之后要降到 [`CALM`] 以下才合回来,
//!   免得在界线上来回切。

use rbird_core::BTime;

const SECOND: i64 = 1_000_000;
/// 占用的上下两条线,千分之几。
const BUSY: i64 = 100;
const CALM: i64 = 50;
const APART: i64 = 3 * SECOND;
/// 第一次超过上限时分开多久,最多翻倍几次。
const FIRST: i64 = SECOND;
const DOUBLE: u32 = 6;

pub struct Turns {
    /// 单次占用的上限(微秒);0 是从不当场写。
    limit: i64,
    /// 到什么时候为止分开。
    apart: BTime,
    /// 上次超过上限,以及连着几次。
    slow: Option<BTime>,
    again: u32,
    /// 正在统计的这一秒从什么时候起,写内核用了多少微秒。
    from: BTime,
    spent: i64,
}

impl Turns {
    pub fn new(limit: i64) -> Self {
        Self {
            limit,
            apart: BTime(0),
            slow: None,
            again: 0,
            from: BTime(0),
            spent: 0,
        }
    }

    pub fn may(&self, now: BTime) -> bool {
        self.limit > 0 && now >= self.apart
    }

    /// 当场写了一次,占了会话线程 `us`。
    pub fn took(&mut self, now: BTime, us: i64) {
        if us <= self.limit {
            return;
        }
        let soon = self
            .slow
            .is_some_and(|t| now.0 - t.0 < 60 * SECOND + (FIRST << self.again));
        self.again = if soon {
            (self.again + 1).min(DOUBLE)
        } else {
            0
        };
        self.slow = Some(now);
        self.part(now, FIRST << self.again);
    }

    /// 不管谁写的,写内核用了 `us`。
    pub fn load(&mut self, now: BTime, us: i64) {
        if now < self.apart && us > self.limit {
            self.part(now, FIRST);
        }
        let past = now.0 - self.from.0;
        if past >= SECOND {
            if now < self.apart && self.spent * 1000 / past > CALM {
                self.part(now, APART);
            }
            self.from = now;
            self.spent = 0;
        }
        self.spent += us;
        if self.spent * 1000 > BUSY * SECOND {
            self.part(now, APART);
        }
    }

    fn part(&mut self, now: BTime, us: i64) {
        self.apart = self.apart.max(BTime(now.0 + us));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: i64 = 1_000 * SECOND;

    #[test]
    fn off_means_never() {
        assert!(!Turns::new(0).may(BTime(T0)));
        assert!(Turns::new(1).may(BTime(T0)));
    }

    #[test]
    fn a_slow_write_parts_for_longer_each_time() {
        let mut t = Turns::new(5000);
        t.took(BTime(T0), 5000);
        assert!(t.may(BTime(T0)));
        let mut now = T0;
        for k in [0, 1, 2, 3, 4, 5, 6, 6] {
            t.took(BTime(now), 5001);
            let long = SECOND << k;
            assert!(!t.may(BTime(now + long - 1)));
            now += long;
            assert!(t.may(BTime(now)));
        }
        // 太平了很久,从头算
        now += 200 * SECOND;
        t.took(BTime(now), 9000);
        assert!(t.may(BTime(now + SECOND)));
    }

    /// 分开期间写入线程写得慢,就一直分着,不翻倍。
    #[test]
    fn slow_writes_on_the_other_thread_keep_them_apart() {
        let mut t = Turns::new(5000);
        // 没分开时写入线程偶尔写得慢,不算会话的账
        t.load(BTime(T0), 6000);
        assert!(t.may(BTime(T0)));
        t.took(BTime(T0), 6000);
        for k in 1..=20 {
            t.load(BTime(T0 + k * SECOND / 2), 6000);
        }
        let last = T0 + 10 * SECOND;
        assert!(!t.may(BTime(last + SECOND - 1)));
        assert!(t.may(BTime(last + SECOND)));
    }

    /// 每 10 毫秒写一次,占 `share`(千分之几),跑 `secs` 秒。返回当场写的次数和来回切了几次。
    fn drive(t: &mut Turns, now: &mut i64, share: i64, secs: i64) -> (usize, usize) {
        let (mut n, mut flips, mut was) = (0, 0, t.may(BTime(*now)));
        for _ in 0..secs * 100 {
            *now += 10_000;
            t.load(BTime(*now), share * 10);
            let may = t.may(BTime(*now));
            n += usize::from(may);
            flips += usize::from(may != was);
            was = may;
        }
        (n, flips)
    }

    #[test]
    fn load_between_the_lines_does_not_flap() {
        let mut t = Turns::new(5000);
        let mut now = T0;
        assert_eq!(drive(&mut t, &mut now, 70, 60), (6000, 0));
        // 忙起来:一秒内就分开,一直分着
        assert_eq!(drive(&mut t, &mut now, 200, 60).1, 1);
        // 回到两条线之间:仍然分着
        assert_eq!(drive(&mut t, &mut now, 70, 60), (0, 0));
        // 真的闲了才合回来
        assert_eq!(drive(&mut t, &mut now, 30, 60).1, 1);
        assert!(t.may(BTime(now)));
    }
}
