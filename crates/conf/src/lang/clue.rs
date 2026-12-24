//! 出方向过滤器的线索:路由至少要中其中一条,才可能被收下。
//!
//! 现网的出方向过滤器只收带某几个团体、或落在某几个前缀集合里的路由,全表里绝大多数一条都不沾,
//! 最后一定是拒绝。路由表线程凭线索就能认出这些,不必把每条变化都送到每个会话、再各跑一遍过滤器。
//!
//! 做法:假设线索全不成立,其余的判断一律当作真假都可能,把能走到的路全走一遍。每条路都到
//! `reject`,途中没有别的动作(改属性、打印、查 ROA、可能出错的运算),才算数。于是其余条件怎么变
//! (下一跳、度量、ROA)都影响不到结论。拿不准就说没有线索可用:只是慢一点;错了会少宣告路由。

use super::inst::{EaKind, Sa, UnOp};
use super::net::FNet;
use super::program::{Op, Unit};
use super::trie::Trie;
use super::value::Value;
use rbird_core::{AttrCode, Clue, ClueSet, Net, Verdict};
use smallvec::SmallVec;
use std::collections::HashSet;
use std::sync::Arc;

/// 走这么多步还没走完就放弃。
const MAX_STEPS: usize = 20_000;
/// 线索比这还多,查一遍就不划算了。
const MAX_CLUES: usize = 24;

impl ClueSet for Trie {
    fn has(&self, n: &Net) -> bool {
        self.matches(&FNet::Core(*n))
    }
}

/// 栈上和槽里的值,只区分到够用。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Abs {
    Yes,
    No,
    Bool,
    Other,
}

fn clue(u: &Unit, op: &Op) -> Option<Clue> {
    let konst = |i: u32| u.consts.get(i as usize);
    Some(match *op {
        Op::EaIn(e, i) => {
            let c = AttrCode(e.code);
            match (konst(i)?, e.kind) {
                (Value::Pair(x), EaKind::Clist) => Clue::Community(c, *x),
                (Value::Ec(x), EaKind::Eclist) => Clue::Ext(c, *x),
                (Value::Lc(x), EaKind::Lclist) => Clue::Large(c, *x),
                _ => return None,
            }
        }
        Op::NetIn(i) => match konst(i)? {
            Value::PrefixSet(t) => Clue::Set(t.arc()?),
            _ => return None,
        },
        Op::NetEq(i) => match konst(i)? {
            Value::Net(n) => match &**n {
                FNet::Core(n) => Clue::Net(*n),
                _ => return None,
            },
            _ => return None,
        },
        _ => return None,
    })
}

/// 必要的线索。空的表示无论如何都拒绝;`None` 是说不准。
pub(super) fn find(u: &Unit) -> Option<Vec<Clue>> {
    let at: Vec<Option<Clue>> = u.code.iter().map(|op| clue(u, op)).collect();
    let mut all: Vec<Clue> = Vec::new();
    for c in at.iter().flatten() {
        if !all.iter().any(|x| x.same(c)) {
            all.push(c.clone());
        }
    }
    // 每条指令是第几条线索
    let which = |c: &Option<Clue>| c.as_ref().and_then(|c| all.iter().position(|x| x.same(c)));
    let which: Vec<Option<usize>> = at.iter().map(which).collect();
    let mut keep = vec![true; all.len()];
    let holds = |keep: &[bool]| rejects(u, &|pc| which[pc].is_some_and(|i| keep[i]));
    if !holds(&keep) {
        return None;
    }
    // 去掉它也照样必拒的,就不是必要的
    for i in 0..keep.len() {
        keep[i] = false;
        keep[i] = !holds(&keep);
    }
    let v: Vec<Clue> = all
        .iter()
        .zip(&keep)
        .filter(|x| *x.1)
        .map(|x| x.0.clone())
        .collect();
    (v.len() <= MAX_CLUES).then_some(v)
}

/// `no(pc)`:第 `pc` 条是当作不成立的线索。
fn rejects(u: &Unit, no: &dyn Fn(usize) -> bool) -> bool {
    type State = (usize, SmallVec<[Abs; 8]>, SmallVec<[Abs; 8]>);
    let slots = smallvec::smallvec![Abs::Other; u.slots as usize];
    let mut todo: Vec<State> = vec![(0, SmallVec::new(), slots)];
    let mut seen: HashSet<State> = HashSet::new();
    let mut steps = 0;
    while let Some(st) = todo.pop() {
        steps += 1;
        if steps > MAX_STEPS {
            return false;
        }
        if !seen.insert(st.clone()) {
            continue;
        }
        let (pc, mut s, mut slots) = st;
        let Some(op) = u.code.get(pc) else {
            return false;
        };
        // 栈顶的布尔值能往哪几边走;不是布尔值会出错
        let ways = |v: Option<Abs>| match v {
            Some(Abs::Yes) => Some((true, false)),
            Some(Abs::No) => Some((false, true)),
            Some(Abs::Bool) => Some((true, true)),
            _ => None,
        };
        let next = pc + 1;
        match *op {
            Op::Die(Verdict::Reject) => continue,
            Op::Const(i) => s.push(match u.consts.get(i as usize) {
                Some(Value::Bool(true)) => Abs::Yes,
                Some(Value::Bool(false)) => Abs::No,
                _ => Abs::Other,
            }),
            Op::Pop => {
                if s.pop().is_none() {
                    return false;
                }
            }
            Op::VarGet(i) => match slots.get(i as usize) {
                Some(v) => s.push(*v),
                None => return false,
            },
            Op::Store(i) => match (s.pop(), slots.get_mut(i as usize)) {
                (Some(v), Some(x)) => *x = v,
                _ => return false,
            },
            Op::NetIn(_) | Op::NetEq(_) | Op::LenCmp(..) | Op::EaIn(..) | Op::EaMatch(..) => {
                let plain = match *op {
                    Op::NetIn(i) => matches!(u.consts.get(i as usize), Some(Value::PrefixSet(_))),
                    Op::EaIn(..) => clue(u, op).is_some(),
                    Op::EaMatch(e, i) => {
                        let c = u.consts.get(i as usize);
                        e.kind == EaKind::Path && matches!(c, Some(Value::PathMask(_)))
                    }
                    _ => true,
                };
                if !plain {
                    return false;
                }
                s.push(if no(pc) { Abs::No } else { Abs::Bool });
            }
            Op::EqC(_) | Op::NeqC(_) => {
                if s.pop().is_none() {
                    return false;
                }
                s.push(Abs::Bool);
            }
            Op::SaGet(Sa::Source | Sa::Scope | Sa::Dest | Sa::Preference | Sa::From) => {
                s.push(Abs::Other)
            }
            Op::NetKind | Op::NetLen | Op::EaGet(_) => s.push(Abs::Other),
            Op::Un(UnOp::Not) => match s.pop() {
                Some(Abs::Yes) => s.push(Abs::No),
                Some(Abs::No) => s.push(Abs::Yes),
                Some(Abs::Bool) => s.push(Abs::Bool),
                _ => return false,
            },
            Op::Jump(t) => {
                todo.push((t as usize, s, slots));
                continue;
            }
            Op::AndJump(t) | Op::OrJump(t) => {
                let and = matches!(op, Op::AndJump(_));
                let Some((yes, not)) = ways(s.last().copied()) else {
                    return false;
                };
                let (go_on, leave) = if and { (yes, not) } else { (not, yes) };
                if leave {
                    let mut s = s.clone();
                    if let Some(v) = s.last_mut() {
                        *v = if and { Abs::No } else { Abs::Yes };
                    }
                    todo.push((t as usize, s, slots.clone()));
                }
                if go_on {
                    s.pop();
                    todo.push((next, s, slots));
                }
                continue;
            }
            Op::Br(..) | Op::JumpIfNot(_) => {
                let (a, b) = match *op {
                    Op::Br(a, b) => (a as usize, b as usize),
                    Op::JumpIfNot(t) => (next, t as usize),
                    _ => return false,
                };
                let Some((yes, not)) = ways(s.pop()) else {
                    return false;
                };
                if yes {
                    todo.push((a, s.clone(), slots.clone()));
                }
                if not {
                    todo.push((b, s, slots));
                }
                continue;
            }
            Op::Case(i) => {
                let Some(t) = u.cases.get(i as usize).filter(|_| s.pop().is_some()) else {
                    return false;
                };
                for x in t.target.iter().chain([&t.other]) {
                    todo.push((*x as usize, s.clone(), slots.clone()));
                }
                continue;
            }
            _ => return false,
        }
        todo.push((next, s, slots));
    }
    true
}

/// [`Trie`] 在配置里是共用的一份,这里也拿着那一份:几十个过滤器用的是同一个集合,按地址就认得出。
trait Shared {
    fn arc(&self) -> Option<Arc<dyn ClueSet>>;
}
impl Shared for super::value::R<'static, Trie> {
    fn arc(&self) -> Option<Arc<dyn ClueSet>> {
        match self {
            Self::O(a) => Some(a.clone()),
            Self::B(a) => Some((*a).clone()),
            Self::S(_) => None,
        }
    }
}
