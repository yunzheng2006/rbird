//! 碰到路由条数上限要停的协议。
//!
//! 会话线程报"起来了",路由分片报"到上限了",两条消息谁先到主线程不定;官方在同一个线程里,没有
//! 这个先后。对端一建立就灌进来很多路由时最容易反过来,而上限正是防这个的,所以先到的要记着,
//! 等听说它起来了再办。
//!
//! 断线也可能抢在前面:对端灌超了马上自己断开,会话线程的"断了"先到,分片的"到上限了"后到。这时
//! 要重启的可以算了,反正会重新来;要停用的必须真停用,否则它自动重连、再灌一遍,没完没了。官方
//! 只在"超限"和"断开"挤在同一次收包里时才会漏掉停用,这里一律停用,更严。
//!
//! 哪一次会话的:分片清完一次会话才报"清完了",和它的上限通知走同一个队列,所以下一次开始
//! ([`Hits::begin`])之前收到的都是上一次的,之后收到的都是这一次的。人已经插手(重新启用、重启、
//! 换配置)的,上一次剩下的通知一律作废([`Hits::void`])。

use crate::proto::Down;
use rbird_core::{BTime, ProtoId, ProtoState};
use std::collections::HashSet;

#[derive(Default)]
pub struct Hits {
    due: Vec<(BTime, ProtoId, Down)>,
    early: Vec<(ProtoId, Down)>,
    /// 人已经插手,到下一次开始之前的通知都不算。
    void: HashSet<ProtoId>,
}

/// 停完还要再起。
pub fn restarts(why: &Down) -> bool {
    matches!(
        why,
        Down::RxLimit { restart: true }
            | Down::InLimit { restart: true }
            | Down::OutLimit { restart: true }
    )
}

impl Hits {
    /// 协议开始新的一次。
    pub fn begin(&mut self, id: ProtoId) {
        self.void.remove(&id);
        self.drop_all(id);
    }

    /// 人已经对它做了决定,这一次剩下的通知不能再改它。
    pub fn void(&mut self, id: ProtoId) {
        self.void.insert(id);
        self.drop_all(id);
    }

    /// 协议删掉了。
    pub fn forget(&mut self, id: ProtoId) {
        self.void.remove(&id);
        self.drop_all(id);
    }

    fn drop_all(&mut self, id: ProtoId) {
        self.due.retain(|x| x.1 != id);
        self.early.retain(|x| x.0 != id);
    }

    /// 到上限了,动作是重启或停用。返回要马上停用的原因:它已经自己断了,没有别的机会了。
    #[must_use]
    pub fn hit(&mut self, now: BTime, id: ProtoId, state: ProtoState, why: Down) -> Option<Down> {
        if self.void.contains(&id) {
            return None;
        }
        match state {
            ProtoState::Up => self.plan(now, id, why),
            ProtoState::Start => self.early.push((id, why)),
            _ if restarts(&why) => {}
            _ => return Some(why),
        }
        None
    }

    /// 协议换了状态。返回值同 [`Hits::hit`]。
    #[must_use]
    pub fn state(&mut self, now: BTime, id: ProtoId, s: ProtoState) -> Option<Down> {
        match s {
            ProtoState::Up => {
                let all = std::mem::take(&mut self.early);
                let (mine, rest) = all.into_iter().partition(|x| x.0 == id);
                self.early = rest;
                for (id, why) in mine {
                    self.plan(now, id, why);
                }
                None
            }
            ProtoState::Down => {
                let due = self.due.iter().map(|x| (x.1, x.2));
                let off = due
                    .chain(self.early.iter().copied())
                    .find(|x| x.0 == id && !restarts(&x.1));
                self.drop_all(id);
                off.map(|x| x.1)
            }
            _ => None,
        }
    }

    fn plan(&mut self, now: BTime, id: ProtoId, why: Down) {
        // 与 BIRD 相同:重启缓 250 毫秒,停用马上做
        let gap = if restarts(&why) { 250_000 } else { 0 };
        let at = BTime(now.0 + gap);
        // 同一个协议只停一次;要停用的不会被后来的重启盖掉(`proto_schedule_down`)
        match self.due.iter_mut().find(|x| x.1 == id) {
            Some(x) if restarts(&x.2) => *x = (x.0.min(at), id, why),
            Some(_) => {}
            None => self.due.push((at, id, why)),
        }
    }

    /// 下一个什么时候该办。
    pub fn next(&self) -> Option<BTime> {
        self.due.iter().map(|x| x.0).min()
    }

    /// 取走到点的,先到的在前。
    pub fn take(&mut self, now: BTime) -> Vec<(ProtoId, Down)> {
        let all = std::mem::take(&mut self.due);
        let (go, rest) = all.into_iter().partition(|x| x.0 <= now);
        self.due = rest;
        go.into_iter().map(|(_, id, why)| (id, why)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ProtoState as S;

    const P: ProtoId = ProtoId(1);
    const Q: ProtoId = ProtoId(2);

    fn all() -> Vec<Down> {
        let of = |restart| {
            [
                Down::RxLimit { restart },
                Down::InLimit { restart },
                Down::OutLimit { restart },
            ]
        };
        [of(true), of(false)].concat()
    }

    fn stops() -> Vec<Down> {
        all().into_iter().filter(|w| !restarts(w)).collect()
    }

    /// 上限先到、"起来了"后到:照样要停。三种上限、两种动作都一样。
    #[test]
    fn a_hit_before_up_still_stops_the_protocol() {
        for why in all() {
            let mut h = Hits::default();
            let gap = if restarts(&why) { 250_000 } else { 0 };
            assert_eq!(h.hit(BTime(5), P, S::Start, why), None);
            assert!(h.next().is_none(), "还没起来,不能停");
            assert_eq!(h.state(BTime(10), Q, S::Up), None);
            assert!(h.next().is_none(), "别人起来了不算");
            assert_eq!(h.state(BTime(20), P, S::Up), None);
            assert_eq!(h.next(), Some(BTime(20 + gap)));
            assert_eq!(h.take(BTime(20 + gap)).len(), 1);
            // 只办一次
            assert_eq!(h.state(BTime(30), P, S::Up), None);
            assert!(h.next().is_none());
        }
    }

    /// 等着停用时会话先断了:停用要当场生效,重启可以算了。
    #[test]
    fn going_down_first_does_not_cancel_a_shutdown() {
        for state in [S::Up, S::Start] {
            for why in all() {
                let mut h = Hits::default();
                assert_eq!(h.hit(BTime(5), P, state, why), None);
                assert_eq!(h.state(BTime(5), Q, S::Down), None);
                let want = (!restarts(&why)).then_some(why);
                assert_eq!(h.state(BTime(6), P, S::Down), want);
                // 只办一次,也不留给下一次
                assert!(h.next().is_none());
                h.begin(P);
                assert_eq!(h.state(BTime(7), P, S::Up), None);
                assert!(h.next().is_none());
            }
        }
    }

    /// 断线后上限才到。
    #[test]
    fn a_shutdown_reported_after_going_down_still_counts() {
        for state in [S::Stop, S::Down] {
            for why in all() {
                let mut h = Hits::default();
                h.begin(P);
                assert_eq!(h.state(BTime(1), P, S::Up), None);
                assert_eq!(h.state(BTime(2), P, S::Down), None);
                let want = (!restarts(&why)).then_some(why);
                assert_eq!(h.hit(BTime(3), P, state, why), want);
                assert!(h.next().is_none());
            }
        }
    }

    /// 人重新启用之后,上一次的通知才到:不能把新的停掉。新的自己超限照常停。
    #[test]
    fn late_hits_do_not_touch_the_next_run() {
        for why in stops() {
            let mut h = Hits::default();
            h.begin(P);
            assert_eq!(h.hit(BTime(1), P, S::Up, why), None);
            h.void(P);
            assert!(h.next().is_none(), "已经排上的也作废");
            for state in [S::Up, S::Stop, S::Down] {
                assert_eq!(h.hit(BTime(2), P, state, why), None);
                assert!(h.next().is_none());
            }
            h.begin(P);
            assert_eq!(h.hit(BTime(3), P, S::Up, why), None);
            assert_eq!(h.take(BTime(3)), [(P, why)]);
        }
    }

    #[test]
    fn one_protocol_is_stopped_once() {
        let (stop, again) = (
            Down::InLimit { restart: false },
            Down::RxLimit { restart: true },
        );
        for (a, b) in [(stop, again), (again, stop)] {
            let mut h = Hits::default();
            assert_eq!(h.hit(BTime(0), P, S::Up, a), None);
            assert_eq!(h.hit(BTime(0), P, S::Up, b), None);
            assert_eq!(h.next(), Some(BTime(0)));
            assert_eq!(h.take(BTime(0)), [(P, stop)]);
            assert!(h.next().is_none());
        }
        let mut h = Hits::default();
        assert_eq!(h.hit(BTime(0), P, S::Up, again), None);
        assert_eq!(h.state(BTime(1), P, S::Down), None);
        assert!(h.next().is_none());
    }

    #[test]
    fn a_later_restart_does_not_delay_a_shutdown() {
        let mut h = Hits::default();
        assert_eq!(
            h.hit(BTime(0), P, S::Up, Down::InLimit { restart: false }),
            None
        );
        assert_eq!(
            h.hit(BTime(0), Q, S::Up, Down::InLimit { restart: true }),
            None
        );
        assert_eq!(h.next(), Some(BTime(0)));
        assert!(matches!(h.take(BTime(0))[..], [(P, _)]));
        assert_eq!(h.next(), Some(BTime(250_000)));
    }
}
