//! 沿用上一次的执行结果。
//!
//! 过滤器的结果只取决于:程序、路由的属性、来源协议,以及执行中关于前缀的每个提问的答案
//! (前缀集合、长度、类型、ROA)。前三样相同时,如果把上次的提问逐个重问一遍、答案全同,
//! 执行过程就必然一步不差,结果也相同。同一个报文里的几条到几百条路由共用一份属性,
//! 大多落在这种情况。
//!
//! 有副作用或答案会自己变的(打印、出错、问接口和邻居、动态会话名)一律不沿用。

use super::net::{FNet, NetKind};
use super::program::{Cmp, Program};
use super::trie::Trie;
use super::value::{Value, R};
use rbird_core::{FilterId, ProtoId, RoaResult, Route, RouteAttrs, TableId, Verdict};
use smallvec::SmallVec;
use std::cell::Cell;
use std::sync::Arc;

/// 提问超过这么多就不记了:重问一遍已经不便宜。
pub(super) const MAX_TRACE: usize = 24;
/// 每个线程留多少个结果。每个最多占住进、出两份属性。
const SLOTS: usize = 64;
/// 太大的属性不留,免得白占内存。
const MAX_BYTES: usize = 2048;

/// 一个取决于前缀的提问和当时的答案,压成三个字:每问一次都要在已有的里找重复,按枚举比太贵。
/// 第一个字从低到高:问的是什么、比较的种类、答案。集合用"代码下标、常量下标"指明。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Query([u32; 3]);
pub(super) type Trace = SmallVec<[Query; 12]>;

const IN: u32 = 0;
const EQ: u32 = 1;
const KIND: u32 = 2;
const LEN: u32 = 3;
const CMP: u32 = 4;
const ROA: u32 = 5;

/// 提问的几种写法。
impl Query {
    pub fn within(unit: u32, konst: u32, yes: bool) -> Self {
        Query([IN | u32::from(yes) << 16, unit, konst])
    }
    pub fn eq(unit: u32, konst: u32, yes: bool) -> Self {
        Query([EQ | u32::from(yes) << 16, unit, konst])
    }
    pub fn kind(k: NetKind) -> Self {
        Query([KIND, k as u32, 0])
    }
    pub fn len(n: u32) -> Self {
        Query([LEN, n, 0])
    }
    pub fn cmp(c: Cmp, k: u32, yes: bool) -> Self {
        Query([CMP | (c as u32) << 8 | u32::from(yes) << 16, k, 0])
    }
    pub fn roa(t: TableId, asn: u32, r: RoaResult) -> Self {
        Query([ROA | (r as u32) << 16, t.0, asn])
    }
}

impl Query {
    /// 对这条路由重问,答案是不是还一样。
    #[inline]
    pub fn holds(&self, host: &super::exec::Host<'_>, net: &FNet, seen: &Seen) -> bool {
        let konst = |u: u32, i: u32| {
            let u = host.prog.units.get(u as usize)?;
            u.consts.get(i as usize)
        };
        let [w, a, b] = self.0;
        let yes = w >> 16 != 0;
        match w & 255 {
            IN => match konst(a, b) {
                Some(Value::PrefixSet(t)) => seen.within(t, net, false).0 == yes,
                _ => false,
            },
            EQ => konst(a, b).is_some_and(|c| Value::Net(R::S(net)).same(c) == yes),
            KIND => net.kind() as u32 == a,
            LEN => net.plen() == a,
            CMP => {
                let c = CMPS.get((w >> 8 & 255) as usize);
                c.is_some_and(|c| c.test(net.plen(), a) == yes)
            }
            _ => match net {
                FNet::Core(n) => {
                    super::exec::roa(host, TableId(a), n, b).is_ok_and(|x| x as u32 == w >> 16)
                }
                _ => false,
            },
        }
    }
}
/// 次序同 [`Cmp`]。
const CMPS: [Cmp; 6] = [Cmp::Lt, Cmp::Le, Cmp::Gt, Cmp::Ge, Cmp::Eq, Cmp::Ne];

/// 这条路由在不在某个集合里,问过就记下:一个过滤器常把同几个集合问几遍,每次都从树根走起。
///
/// 只在一次执行里有效,执行前造、执行完就没了,所以不会跨到下一条变化、下一份配置;集合在这期间不会动。
/// ROA 会自己变,不在这里记。
pub(super) struct Seen {
    /// 集合的地址,最低位是答案,次低位是这个提问记过没有;0 是没有。
    sets: [Cell<usize>; Self::SETS],
}

impl Seen {
    const SETS: usize = 8;

    pub const fn new() -> Self {
        Seen {
            sets: [const { Cell::new(0) }; Self::SETS],
        }
    }
    /// 给出答案,和这次执行里是不是头一回问(`note` 为假时不算问过)。`net` 必须一直是同一个。
    #[inline]
    pub fn within(&self, t: &Trie, net: &FNet, note: bool) -> (bool, bool) {
        const { assert!(align_of::<Trie>() > 3) };
        let at = std::ptr::from_ref(t) as usize;
        let Some(c) = self.sets.get((at >> 5) % Self::SETS) else {
            return (t.matches(net), true);
        };
        let v = c.get();
        let v = if v & !3 == at {
            v
        } else {
            at | usize::from(t.matches(net))
        };
        c.set(v | usize::from(note) << 1);
        (v & 1 != 0, v & 2 == 0)
    }
}

/// 一次执行的结果。盒子一直留在格子里就地改写:连同提问有两三百字节,每次造一份新的再搬进去,
/// 比执行本身便宜不了多少。
pub(super) struct Entry {
    /// 0 是空的:程序的号从 1 起。
    prog: u64,
    id: FilterId,
    proto: ProtoId,
    /// 按内存地址认。自己拿着一份,地址就不会被别的属性占用。
    input: Option<Arc<RouteAttrs>>,
    pub trace: Trace,
    verdict: Verdict,
    out: Option<Arc<RouteAttrs>>,
}

impl Default for Entry {
    fn default() -> Self {
        Entry {
            prog: 0,
            id: FilterId(0),
            proto: ProtoId(0),
            input: None,
            trace: Trace::new(),
            verdict: Verdict::Error,
            out: None,
        }
    }
}

thread_local! {
    static MEMO: [Cell<Option<Box<Entry>>>; SLOTS] = const { [const { Cell::new(None) }; SLOTS] };
}

fn slot(prog: &Program, id: FilterId, input: &Arc<RouteAttrs>) -> usize {
    let a = Arc::as_ptr(input) as usize as u64 >> 4;
    let h = (a ^ (id.0 as u64) << 40 ^ prog.uid.0 << 20).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (h >> 32) as usize % SLOTS
}

/// 有能沿用的结果就用上,没有就调 `run` 从头执行,把结果记进这一格。
///
/// `run` 往给它的盒子里记提问;它返回 `false` 表示结果不能给别的路由用。
#[inline]
pub(super) fn with(
    prog: &Program,
    id: FilterId,
    route: &mut Route,
    ask: impl FnMut(&Query) -> bool,
    run: impl FnOnce(&Route, &mut Trace) -> (Verdict, Option<Arc<RouteAttrs>>, bool),
) -> Verdict {
    MEMO.with(|m| {
        let cell = &m[slot(prog, id, &route.attrs)];
        // 取出来再用(只搬一个指针):问 ROA 会调外面的代码,不能占着
        let mut e = cell.take().unwrap_or_default();
        let hit = (e.prog, e.id, e.proto) == (prog.uid.0, id, route.src.proto)
            && e.input
                .as_ref()
                .is_some_and(|x| Arc::ptr_eq(x, &route.attrs))
            && e.trace.iter().all(ask);
        if hit {
            #[cfg(feature = "eval-count")]
            super::eval_count::count_memo_hit();
            if let Some(a) = &e.out {
                route.attrs = a.clone();
            }
            let v = e.verdict;
            cell.set(Some(e));
            return v;
        }
        #[cfg(feature = "eval-count")]
        super::eval_count::count_eval();
        e.trace.clear();
        let (verdict, out, whole) = run(route, &mut e.trace);
        let big = |a: &RouteAttrs| a.ext.heap_bytes() > MAX_BYTES;
        if whole && !big(&route.attrs) && !out.as_ref().is_some_and(|a| big(a)) {
            e.prog = prog.uid.0;
            (e.id, e.proto, e.verdict) = (id, route.src.proto, verdict);
            e.out = out.clone();
            e.input = Some(match out {
                Some(a) => std::mem::replace(&mut route.attrs, a),
                None => route.attrs.clone(),
            });
        } else {
            // 提问已经盖掉了,原来的结果也不能再用;占着的属性一起放掉
            e.prog = 0;
            (e.input, e.out) = (None, None);
            if let Some(a) = out {
                route.attrs = a;
            }
        }
        cell.set(Some(e));
        verdict
    })
}
