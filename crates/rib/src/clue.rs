//! 各订阅、各 pipe 的过滤器要看的线索([`RouteFilter::clues`])合在一张表里编号。
//!
//! 几十个会话的过滤器看的多是同样几个团体、同样几个集合。一条变化每条线索至多查一次,各订阅
//! 只要看自己关心的那几位中没中。
use rbird_core::*;

/// 编得下这么多条;再多的过滤器照老办法,每条都送过去。
const MOST: usize = 128;

/// 一个过滤器关心哪几位。空的是什么都不收。
pub(crate) type Want = u128;

#[derive(Default)]
pub(crate) struct Clues {
    list: Vec<Option<Clue>>,
    /// 哪几位要在集合里查,比看团体贵,放在后面。
    sets: Want,
}

impl Clues {
    /// 编上号。`live`:现在还有人用的位,其余的可以换给别人。放不下时为 `None`。
    pub fn add(&mut self, v: Vec<Clue>, live: Want) -> Option<Want> {
        for (i, x) in self.list.iter_mut().enumerate() {
            if live >> i & 1 == 0 {
                *x = None;
                self.sets &= !(1 << i);
            }
        }
        let mut want = 0;
        for c in v {
            let same = |x: &Option<Clue>| x.as_ref().is_some_and(|x| x.same(&c));
            let i = match self.list.iter().position(same) {
                Some(i) => i,
                None => {
                    let i = match self.list.iter().position(Option::is_none) {
                        Some(i) => i,
                        None if self.list.len() < MOST => {
                            self.list.push(None);
                            self.list.len() - 1
                        }
                        None => return None,
                    };
                    self.sets |= (matches!(c, Clue::Set(_)) as Want) << i;
                    self.list[i] = Some(c);
                    i
                }
            };
            want |= 1 << i;
        }
        Some(want)
    }
}

/// 一条路由查过哪几条线索、中了哪几条。各订阅接着往下查,不重复。
#[derive(Default)]
pub(crate) struct Seen {
    known: Want,
    yes: Want,
}

impl Seen {
    /// 要的里面中了哪怕一条。
    pub fn any(&mut self, t: &Clues, want: Want, net: &Net, ext: &ExtAttrs) -> bool {
        for part in [want & !t.sets, want & t.sets] {
            if self.yes & part != 0 {
                return true;
            }
            let mut left = part & !self.known;
            while left != 0 {
                let i = left.trailing_zeros();
                left &= left - 1;
                self.known |= 1 << i;
                // 编了号的一定在
                let hit = t.list[i as usize].as_ref().is_none_or(|c| c.hits(net, ext));
                if hit {
                    self.yes |= 1 << i;
                    return true;
                }
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lc(n: u32) -> Clue {
        Clue::Large(AttrCode::BGP_LARGE_COMMUNITY, [64496, 1, n])
    }

    /// 相同的共用一位;没人用的让出来,还有人用的不动;放不下就说放不下。
    #[test]
    fn numbers_are_shared_and_reused() {
        let mut t = Clues::default();
        let a = t.add(vec![lc(1), lc(2)], 0).unwrap();
        let b = t.add(vec![lc(2), lc(3)], a).unwrap();
        assert_eq!(
            (a.count_ones(), b.count_ones(), (a & b).count_ones()),
            (2, 2, 1)
        );
        assert_eq!(t.add(vec![], a | b), Some(0));
        // a 不要了:只有 1 让出来
        let c = t.add(vec![lc(4)], b).unwrap();
        assert_eq!((c & b, c & a), (0, c));
        assert_eq!(t.list.len(), 3);
        let many = (0..MOST as u32).map(|k| lc(100 + k)).collect();
        assert_eq!(t.add(many, b), None);
        let net = Net::Ip4(Prefix4::masked([192, 0, 2, 0].into(), 24).unwrap());
        let mut e = ExtAttrs::default();
        let l = AttrRef::Lclist(&[[64496, 1, 3]]);
        e.put(AttrCode::BGP_LARGE_COMMUNITY, AttrFlags::NONE, l);
        let mut s = Seen::default();
        assert!(s.any(&t, b, &net, &e) && s.any(&t, b, &net, &e));
        assert!(!s.any(&t, 0, &net, &e));
    }
}
