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

/// 一个取决于前缀的提问和当时的答案。集合用"代码下标、常量下标"指明。
#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Query {
    In(u32, u32, bool),
    Eq(u32, u32, bool),
    Kind(NetKind),
    Len(u32),
    Cmp(Cmp, u32, bool),
    Roa(TableId, u32, RoaResult),
}
pub(super) type Trace = SmallVec<[Query; 12]>;

impl Query {
    /// 对这条路由重问,答案是不是还一样。
    #[inline]
    pub fn holds(&self, host: &super::exec::Host<'_>, net: &FNet) -> bool {
        let konst = |u: u32, i: u32| {
            let u = host.prog.units.get(u as usize)?;
            u.consts.get(i as usize)
        };
        match *self {
            Query::In(u, i, yes) => match konst(u, i) {
                Some(Value::PrefixSet(t)) => t.matches(net) == yes,
                _ => false,
            },
            Query::Eq(u, i, yes) => {
                konst(u, i).is_some_and(|c| Value::Net(R::S(net)).same(c) == yes)
            }
            Query::Kind(k) => net.kind() == k,
            Query::Len(n) => net.plen() == n,
            Query::Cmp(c, k, yes) => c.test(net.plen(), k) == yes,
            Query::Roa(t, asn, r) => match net {
                FNet::Core(n) => super::exec::roa(host, t, n, asn).is_ok_and(|x| x == r),
                _ => false,
            },
        }
    }
}

struct Entry {
    prog: u64,
    id: FilterId,
    proto: ProtoId,
    /// 按内存地址认。自己拿着一份,地址就不会被别的属性占用。
    input: Arc<RouteAttrs>,
    trace: Trace,
    verdict: Verdict,
    out: Option<Arc<RouteAttrs>>,
}

thread_local! {
    static MEMO: [Cell<Option<Box<Entry>>>; SLOTS] = const { [const { Cell::new(None) }; SLOTS] };
}

fn slot(prog: &Program, id: FilterId, input: &Arc<RouteAttrs>) -> usize {
    let a = Arc::as_ptr(input) as usize as u64 >> 4;
    let h = (a ^ (id.0 as u64) << 40 ^ prog.uid.0 << 20).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (h >> 32) as usize % SLOTS
}

/// 有能沿用的结果就用上,给出判定。
#[inline]
pub(super) fn reuse(
    prog: &Program,
    id: FilterId,
    route: &mut Route,
    ask: impl FnMut(&Query) -> bool,
) -> Option<Verdict> {
    MEMO.with(|m| {
        let cell = &m[slot(prog, id, &route.attrs)];
        // 取出来再问:问 ROA 会调外面的代码,不能占着
        let e = cell.take()?;
        let hit = Arc::ptr_eq(&e.input, &route.attrs)
            && (e.prog, e.id, e.proto) == (prog.uid.0, id, route.src.proto)
            && e.trace.iter().all(ask);
        let v = hit.then(|| {
            if let Some(a) = &e.out {
                route.attrs = a.clone();
            }
            e.verdict
        });
        cell.set(Some(e));
        v
    })
}

pub(super) fn keep(
    prog: &Program,
    id: FilterId,
    route: &Route,
    trace: Trace,
    verdict: Verdict,
    out: Option<Arc<RouteAttrs>>,
) {
    let big = |a: &RouteAttrs| a.ext.heap_bytes() > MAX_BYTES;
    if big(&route.attrs) || out.as_ref().is_some_and(|a| big(a)) {
        return;
    }
    let new = Entry {
        prog: prog.uid.0,
        id,
        proto: route.src.proto,
        input: route.attrs.clone(),
        trace,
        verdict,
        out,
    };
    MEMO.with(|m| {
        let cell = &m[slot(prog, id, &route.attrs)];
        // 盒子留着反复用
        let e = match cell.take() {
            Some(mut e) => {
                *e = new;
                e
            }
            None => Box::new(new),
        };
        cell.set(Some(e));
    })
}
