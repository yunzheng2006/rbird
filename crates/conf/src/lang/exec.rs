//! 执行字节码。对应 `filter/filter.c` 的 `interpret()`。
//!
//! 执行期间不改 `Route`:读到的列表直接借用路由里的那份,改动先记在旁边,
//! 接受之后才拼成新的属性。

use super::env::{LogClass, Sink};
use super::inst::{BinOp, Ea, EaKind, Inst, Sa, UnOp};
use super::memo::{self, Query, Seen, Trace};
use super::net::{from_v6, opt_ip, to_v6, FNet, NetKind};
use super::ops::{self, MAX_LIST};
use super::program::{build_mask, Op, Program, Unit};
use super::value::{FType, Value, R};
use rbird_bgp_types::{aspath, attr};
use rbird_core::{
    AspaTable, AttrCode, AttrFlags, AttrRef, Dest, EcSlice, FilterEnv, FilterId, IfIndex, Label,
    Net, NetType, NextHop, ProtoClass, ProtoId, RoaResult, Route, RouteAttrs, RouterId, Scope,
    TableId, Verdict,
};
use smallvec::{smallvec, SmallVec};
use std::cell::Cell;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;

/// 调用深度上限。BIRD 的执行栈是 4096 层且不检查(约 1360 层递归还能用,2000 层就段错误),
/// 所以在它那里能跑的配置在这里都能跑。
pub const MAX_CALLS: usize = 4096;
/// 值栈上限(BIRD 是 4096,同样不检查)。
pub const MAX_STACK: usize = 8192;
/// 一次执行的工作量上限:每条指令算 1,一次处理整条列表的操作
/// (`~`、`add`、`delete`、`filter`、`print` 等)再按走过的元素数加。
/// `case` 和前缀集合是二分或查树,与集合大小几乎无关,只算一条指令。
///
/// BIRD 没有这个限制,只会一直算下去,期间整个进程不响应。取值依据见 `docs/modules/conf.md`:
/// 失控的过滤器半秒左右停下;没有循环的正常配置,静态上界([`Program::worst_steps`])离它还远。
pub const MAX_STEPS: usize = 20_000_000;

/// 把一个元素写成文字,相当于看几十个元素的功夫。
pub(super) const FORMAT_COST: usize = 16;

/// 前置只是整块复制,比逐个看元素便宜。
pub(super) const COPY_DISCOUNT: usize = 16;

/// MPLS 隐式空标签。
const MPLS_NULL: u32 = 3;
const MPLS_MAX: u32 = 0x10_0000;

/// 运行时需要的只读环境。
#[derive(Clone, Copy)]
pub struct Host<'a> {
    pub prog: &'a Program,
    pub env: Option<&'a dyn FilterEnv>,
    pub sink: &'a dyn Sink,
    /// `false` 时不打印也不记运行时错误(BIRD 的 `FF_SILENT`)。
    pub verbose: bool,
}

/// 解析期求值的环境。
pub struct Eval<'a> {
    pub prog: &'a Program,
    pub sink: &'a dyn Sink,
    pub env: Option<&'a dyn FilterEnv>,
}

impl Eval<'_> {
    pub fn eval(&self, i: Inst) -> Result<Value<'static>, String> {
        let u = Unit::expr(i);
        self.run(&u)
    }
    /// 执行一个无参数的函数。
    #[doc(hidden)]
    pub fn run(&self, u: &Unit) -> Result<Value<'static>, String> {
        let host = Host {
            prog: self.prog,
            env: self.env,
            sink: self.sink,
            verbose: true,
        };
        let mut st = State::new(host, None);
        match st.go(u, Vec::new()) {
            Ok(End::Value(v)) => Ok(v.into_owned()),
            Ok(End::Verdict(_)) => {
                Err("Runtime error while evaluating expression: route verdict not expected".into())
            }
            Err((line, e)) => {
                self.sink
                    .log(LogClass::Err, &format!("filters, line {line}: {e}"));
                Err(format!(
                    "Runtime error while evaluating expression; see log for details (line {line}: {e})"
                ))
            }
        }
    }
}

/// 对一条路由执行过滤器。改了属性就换成新的一份,`Reject` / `Error` 时也一样
/// (`import keep filtered` 要存改过的属性);不要的由调用方丢弃。
///
/// 同一个报文里的路由共用一份属性,过滤器对它们大多得出同样的结果。所以记下执行中所有
/// 取决于前缀的提问和答案,下一条属性相同(同一块内存)的路由只重问一遍;答案全同,
/// 执行过程就必然相同,直接沿用结果,连改过的属性也共用。见 [`super::memo`]。
pub fn run(host: Host<'_>, id: FilterId, route: &mut Route) -> Verdict {
    let net = FNet::of(route.net);
    let seen = Seen::new();
    let ask = |q: &Query| q.holds(&host, &net, &seen);
    memo::with(host.prog, id, route, ask, |route, trace| {
        run_once(host, id, route, &net, &seen, trace)
    })
}

/// 不管有没有可沿用的结果,都从头执行。提问记进 `trace`;返回的 `false` 表示结果不能给别的路由用。
fn run_once(
    host: Host<'_>,
    id: FilterId,
    route: &Route,
    net: &FNet,
    seen: &Seen,
    trace: &mut Trace,
) -> (Verdict, Option<Arc<RouteAttrs>>, bool) {
    let Some((f, unit)) = host.prog.filter(id) else {
        return (Verdict::Error, None, false);
    };
    let mut st = State::new(host, Some((route, net)));
    st.at = f.unit;
    st.trace = Some(trace);
    st.seen = Some(seen);
    // 有只管这个地址族的版本就用它;用了哪一份取决于前缀,要记下
    let special = match net.kind() {
        NetKind::Ip4 => unit.by_kind[0].as_deref(),
        NetKind::Ip6 => unit.by_kind[1].as_deref(),
        _ => None,
    };
    let unit = special.unwrap_or(unit);
    if special.is_some() {
        st.asked(Query::kind(net.kind()));
    }
    let stack = STACK.take();
    let (end, stack) = st.go_with(unit, stack);
    let verdict = match end {
        Ok(End::Verdict(v)) => v,
        Ok(End::Value(_)) if f.is_cmds => Verdict::Accept,
        Ok(End::Value(_)) => {
            st.err(format!(
                "Filter {} did not return accept nor reject. Make up your mind",
                unit.name.as_deref().unwrap_or("(unnamed)")
            ));
            Verdict::Error
        }
        Err((line, e)) => {
            st.err(format!("filters, line {line}: {e}"));
            Verdict::Error
        }
    };
    // 拒绝、出错时也留下此前的改动:`import keep filtered` 存的就是改过的,BIRD 显示的也是
    let changes = st.changes(route);
    // 出错要逐条记日志
    let whole = st.trace.is_some() && verdict != Verdict::Error;
    drop(st);
    recycle(stack);
    let verdict = if f.is_cmds { Verdict::Accept } else { verdict };
    (verdict, changes, whole)
}

thread_local! {
    /// 值栈在同一线程里反复用,省掉每条路由一次分配。
    static STACK: Cell<Vec<Value<'static>>> = const { Cell::new(Vec::new()) };
}

fn recycle(mut v: Vec<Value<'_>>) {
    v.clear();
    // 太大的不留
    if v.capacity() <= 256 {
        // 空的 Vec 原地换一个生命周期,标准库会复用原来的内存
        STACK.set(v.into_iter().map(|_| Value::Void).collect());
    }
}

enum End<'a> {
    Verdict(Verdict),
    /// 代码走到了末尾或返回了值。
    Value(Value<'a>),
}

type RunErr = (u32, String);

struct State<'a> {
    host: Host<'a>,
    route: Option<(&'a Route, &'a FNet)>,
    /// 改过的扩展属性;`None` 表示删掉。
    eas: SmallVec<[(Ea, Slot<'a>); 4]>,
    pref: Option<u32>,
    from: Option<Ipv6Addr>,
    dest: Option<Dest>,
    /// 改过 `gw` / `dest` / `ifname`:不再是递归下一跳。
    unlink: bool,
    scope: Option<Scope>,
    /// 改过标签:递归路由自带的标签也要跟着换。
    relabel: bool,
    /// 上一次在路由里查的属性。过滤器常常连着几十次查同一个。
    last: Cell<Option<(u16, Option<AttrRef<'a>>)>>,
    steps: usize,
    out: String,
    /// 正在执行的代码在 `Program::units` 里的下标。
    at: u32,
    /// 取决于前缀的提问;做了别的事(打印、问接口、把 `net` 整个拿走)就变成 `None`。
    trace: Option<&'a mut Trace>,
    /// 这个前缀已经问过的集合。
    seen: Option<&'a Seen>,
}

/// 改过的扩展属性。团体列表多半要连着改几次,摊开放着就地改,用到整个列表时才变回值。
enum Slot<'a> {
    Unset,
    Val(Value<'a>),
    Clist(SmallVec<[u32; 16]>),
    Eclist(SmallVec<[u64; 8]>),
    Lclist(SmallVec<[[u32; 3]; 12]>),
}
impl Slot<'_> {
    /// 借出当前值;`None` 表示已删除。
    #[inline]
    fn view(&self) -> Option<Value<'_>> {
        Some(match self {
            Slot::Unset => return None,
            Slot::Val(v) => v.borrow(),
            Slot::Clist(l) => Value::Clist(R::S(l)),
            Slot::Eclist(l) => Value::Eclist(R::S(l)),
            Slot::Lclist(l) => Value::Lclist(R::S(l)),
        })
    }
}

/// 条件的结果:后面紧跟着分支就直接去,不进栈。
macro_rules! test {
    ($me:expr, $u:expr, $pc:expr, $s:expr, $v:expr) => {{
        let v: bool = $v;
        if let Some(Op::Br(a, b)) = $u.code.get(*$pc) {
            $me.steps += 1;
            *$pc = if v { *a } else { *b } as usize;
        } else {
            $s.push(Value::Bool(v));
        }
    }};
}

macro_rules! pop {
    ($s:expr) => {
        match $s.pop() {
            Some(v) => v,
            None => return Err("Stack underflow".to_string()),
        }
    };
}

fn type_err<T>(op: &str, want: &str, got: &Value<'_>) -> Result<T, String> {
    Err(format!(
        "Argument 1 of {op} must be of type {want}, got type {}",
        got.ty().name()
    ))
}

impl<'a> State<'a> {
    fn new(host: Host<'a>, route: Option<(&'a Route, &'a FNet)>) -> Self {
        State {
            host,
            route,
            eas: SmallVec::new(),
            pref: None,
            from: None,
            dest: None,
            unlink: false,
            scope: None,
            relabel: false,
            last: Cell::new(None),
            steps: 0,
            out: String::new(),
            at: 0,
            trace: None,
            seen: None,
        }
    }

    fn err(&self, msg: String) {
        if self.host.verbose {
            self.host.sink.log(LogClass::Err, &msg);
        }
    }

    fn go(&mut self, u: &'a Unit, stack: Vec<Value<'a>>) -> Result<End<'a>, RunErr> {
        self.go_with(u, stack).0
    }

    /// 跑完把栈还回来。
    fn go_with(
        &mut self,
        u: &'a Unit,
        mut stack: Vec<Value<'a>>,
    ) -> (Result<End<'a>, RunErr>, Vec<Value<'a>>) {
        let mut pc = 0;
        let mut unit = u;
        let r = self.interpret(&mut unit, &mut pc, &mut stack);
        let r = r.map_err(|e| {
            let at = pc.saturating_sub(1);
            (unit.lines.get(at).copied().unwrap_or(0), e)
        });
        (r, stack)
    }

    fn interpret(
        &mut self,
        unit: &mut &'a Unit,
        pc: &mut usize,
        s: &mut Vec<Value<'a>>,
    ) -> Result<End<'a>, String> {
        // (调用者, 它的下标, 返回地址, 帧底)
        let mut calls: SmallVec<[(&'a Unit, u32, usize, usize); 4]> = SmallVec::new();
        let mut base = 0usize;
        s.resize(unit.slots as usize, Value::Void);

        while let Some(op) = unit.code.get(*pc) {
            *pc += 1;
            // 只在循环、调用和列表操作处检查上限:没有这些的代码本来就走得完
            self.steps += 1;
            let u: &'a Unit = unit;
            match *op {
                Op::Const(i) => s.push(u.consts[i as usize].borrow()),
                Op::Pop => {
                    pop!(s);
                }
                Op::VarGet(v) => {
                    let x = s[base + v as usize].clone();
                    s.push(x);
                }
                Op::VarSet(v, t) => {
                    let x = pop!(s);
                    if x.ty() != t {
                        return type_err("VAR_SET", t.name(), &x);
                    }
                    s[base + v as usize] = x;
                }
                Op::Store(v) => s[base + v as usize] = pop!(s),
                Op::VarInit0(v, t) => s[base + v as usize] = Value::empty(t),
                Op::Bin(op) => {
                    let b = pop!(s);
                    let a = pop!(s);
                    let copy = op == BinOp::PathPrepend;
                    self.charge(work(&a, &b) / if copy { COPY_DISCOUNT } else { 1 })?;
                    s.push(ops::bin(op, &a, &b)?);
                }
                Op::Un(op) => {
                    let a = pop!(s);
                    let cost = if op == UnOp::Format { FORMAT_COST } else { 1 };
                    self.charge(weight(&a) * cost)?;
                    s.push(ops::un(op, &a)?);
                }
                Op::EqC(i) => {
                    let v = pop!(s);
                    self.charge(weight(&v))?;
                    test!(self, u, pc, s, v.same(&u.consts[i as usize]));
                }
                Op::NeqC(i) => {
                    let v = pop!(s);
                    self.charge(weight(&v))?;
                    test!(self, u, pc, s, !v.same(&u.consts[i as usize]));
                }
                Op::MatchC(i) => {
                    let (v, c) = (pop!(s), &u.consts[i as usize]);
                    self.charge(work(&v, c))?;
                    match v.in_range(c) {
                        Some(r) => test!(self, u, pc, s, r),
                        None => return Err("~ applied on unknown type pair".into()),
                    }
                }
                Op::InC(i) => {
                    let (v, c) = (pop!(s), &u.consts[i as usize]);
                    self.charge(work(c, &v))?;
                    match c.in_range(&v) {
                        Some(r) => test!(self, u, pc, s, r),
                        None => return Err("~ applied on unknown type pair".into()),
                    }
                }
                Op::NetIn(i) => {
                    let (_, n) = self.rte()?;
                    let Value::PrefixSet(t) = &u.consts[i as usize] else {
                        return Err("~ applied on unknown type pair".into());
                    };
                    let (yes, first) = match self.seen {
                        Some(x) => x.within(t, n, true),
                        None => (t.matches(n), true),
                    };
                    // 问过的不用再到记录里找一遍
                    if first {
                        self.asked(Query::within(self.at, i, yes));
                    }
                    test!(self, u, pc, s, yes);
                }
                Op::NetEq(i) => {
                    let (_, n) = self.rte()?;
                    let yes = Value::Net(R::S(n)).same(&u.consts[i as usize]);
                    self.asked(Query::eq(self.at, i, yes));
                    test!(self, u, pc, s, yes);
                }
                Op::NetKind => {
                    let k = self.rte()?.1.kind();
                    self.asked(Query::kind(k));
                    s.push(Value::Enum(FType::EnumNetType, k as u32));
                }
                Op::NetLen => {
                    let n = self.rte()?.1.plen();
                    self.asked(Query::len(n));
                    s.push(Value::Int(n));
                }
                Op::LenCmp(c, k) => {
                    let yes = c.test(self.rte()?.1.plen(), k);
                    self.asked(Query::cmp(c, k, yes));
                    test!(self, u, pc, s, yes);
                }
                Op::EaIn(e, i) => {
                    let c = &u.consts[i as usize];
                    // 最常见的一种:查有没有某个大团体
                    if let (Value::Lc(x), EaKind::Lclist) = (c, e.kind) {
                        if let Some(l) = self.lclist(&e)? {
                            let (n, r) = (l.len(), has_lc(l, x));
                            self.charge(n)?;
                            test!(self, u, pc, s, r);
                            continue;
                        }
                    }
                    let v = self.ea_view(&e)?;
                    let (n, r) = (work(c, &v), c.in_range(&v));
                    self.charge(n)?;
                    match r {
                        Some(r) => test!(self, u, pc, s, r),
                        None => return Err("~ applied on unknown type pair".into()),
                    }
                }
                Op::EaMatch(e, i) => {
                    let c = &u.consts[i as usize];
                    let v = self.ea_view(&e)?;
                    let (n, r) = (work(&v, c), v.in_range(c));
                    self.charge(n)?;
                    match r {
                        Some(r) => test!(self, u, pc, s, r),
                        None => return Err("~ applied on unknown type pair".into()),
                    }
                }
                Op::EaEdit(op, e) => {
                    let b = pop!(s);
                    self.ea_edit(op, e, &b)?;
                }
                Op::Lc => {
                    let (c, b, a) = (pop!(s), pop!(s), pop!(s));
                    match (a, b, c) {
                        (Value::Int(a), Value::Int(b), Value::Int(c)) => {
                            s.push(Value::Lc([a, b, c]))
                        }
                        _ => return Err("Arguments of LC_CONSTRUCT must be of type int".into()),
                    }
                }
                Op::PathMask(i) => {
                    let t = &u.masks[i as usize];
                    let n = t.iter().filter(|x| x.is_none()).count();
                    let at = s.len().checked_sub(n).ok_or("Stack underflow")?;
                    let m = build_mask(t, s[at..].iter())?;
                    s.truncate(at);
                    s.push(Value::PathMask(R::O(Arc::new(m))));
                }
                Op::AndJump(t) | Op::OrJump(t) => {
                    let and = matches!(op, Op::AndJump(_));
                    match s.last() {
                        Some(Value::Bool(b)) if *b == and => {
                            s.pop();
                        }
                        Some(Value::Bool(_)) => *pc = t as usize,
                        Some(v) => return type_err(if and { "AND" } else { "OR" }, "bool", v),
                        None => return Err("Stack underflow".into()),
                    }
                }
                Op::Jump(t) => *pc = t as usize,
                Op::Br(a, b) => match pop!(s) {
                    Value::Bool(v) => *pc = if v { a } else { b } as usize,
                    v => return type_err("CONDITION", "bool", &v),
                },
                Op::EaAdd(e, i) => self.ea_add(e, &u.consts[i as usize])?,
                Op::JumpIfNot(t) => match pop!(s) {
                    Value::Bool(true) => {}
                    Value::Bool(false) => *pc = t as usize,
                    v => return type_err("CONDITION", "bool", &v),
                },
                Op::SaGet(a) => {
                    let v = self.sa_get(a)?;
                    s.push(v);
                }
                Op::SaSet(a) => {
                    let v = pop!(s);
                    if v.ty() != a.ty() {
                        return type_err("RTA_SET", a.ty().name(), &v);
                    }
                    self.sa_set(a, v)?;
                }
                Op::EaGet(e) => {
                    let v = self.ea_get(&e)?;
                    s.push(v);
                }
                Op::EaSet(e) => {
                    let v = pop!(s);
                    if v.ty() != e.ty {
                        return type_err("EA_SET", e.ty.name(), &v);
                    }
                    self.ea_set(e, v)?;
                }
                Op::EaUnset(e) => {
                    self.rte()?;
                    self.ea_store(e, Slot::Unset);
                }
                Op::Call(f) => {
                    self.charge(0)?;
                    let next = &self.host.prog.units[f as usize];
                    if calls.len() >= MAX_CALLS || s.len() + next.slots as usize > MAX_STACK {
                        return Err("Too deep recursion".into());
                    }
                    calls.push((u, self.at, *pc, base));
                    self.at = f;
                    base = s
                        .len()
                        .checked_sub(next.args.len())
                        .ok_or("Stack underflow")?;
                    s.resize(base + next.slots as usize, Value::Void);
                    *unit = next;
                    *pc = 0;
                }
                Op::Return => {
                    let v = pop!(s);
                    let Some((c, i, at, b)) = calls.pop() else {
                        return Ok(End::Value(v));
                    };
                    s.truncate(base);
                    s.push(v);
                    *unit = c;
                    self.at = i;
                    *pc = at;
                    base = b;
                }
                Op::Die(v) => return Ok(End::Verdict(v)),
                Op::Case(i) => {
                    let t = &u.cases[i as usize];
                    let v = pop!(s);
                    *pc = t.set.find(&v).map_or(t.other, |k| t.target[k]) as usize;
                }
                Op::ForInit(v) => {
                    let at = base + v as usize;
                    s[at] = pop!(s);
                    s[at + 1] = Value::Rd(0);
                }
                Op::ForNext(v) => {
                    self.charge(0)?;
                    let at = base + v as usize;
                    // 游标放在第二个槽里:列表是下标,路径见 `path_step`
                    let Value::Rd(cur) = s[at + 1] else {
                        return Err("Broken loop state".into());
                    };
                    let i = cur as usize;
                    let next = match &s[at] {
                        Value::Path(p) => path_step(p, cur).map(|(a, c)| (Value::Int(a), c)),
                        Value::Clist(l) => l.get(i).map(|x| (Value::Pair(*x), cur + 1)),
                        Value::Eclist(l) => l.get(i).map(|x| (Value::Ec(*x), cur + 1)),
                        Value::Lclist(l) => l.get(i).map(|x| (Value::Lc(*x), cur + 1)),
                        v => return type_err("FOR_NEXT", "bgppath", v),
                    };
                    if let Some((x, cur)) = next {
                        s[at + 1] = Value::Rd(cur);
                        s[at + 2] = x;
                        *pc += 1;
                    }
                }
                Op::Print => {
                    self.trace = None;
                    let v = pop!(s);
                    self.charge(weight(&v) * FORMAT_COST)?;
                    if self.host.verbose && self.out.len() < MAX_LIST {
                        self.out.push_str(&v.format());
                    }
                }
                Op::Flush => {
                    self.trace = None;
                    if self.host.verbose {
                        self.host.sink.log(LogClass::Info, &self.out);
                    }
                    self.out.clear();
                }
                Op::RoaImplicit(t) => {
                    let (r, _) = self.rte()?;
                    let e = Ea {
                        code: attr::code(attr::AS_PATH).0,
                        kind: EaKind::Path,
                        ty: FType::Path,
                    };
                    let asn = match self.ea_lookup(&e) {
                        Some(v @ Value::Path(_)) => {
                            self.charge(weight(&v))?;
                            match &v {
                                Value::Path(p) => aspath::last(p).unwrap_or(0),
                                _ => 0,
                            }
                        }
                        _ => return Err("Missing AS_PATH attribute".into()),
                    };
                    let v = self.roa_net(t, &r.net, asn)?;
                    s.push(v);
                }
                Op::RoaNet(t) => {
                    let asn = pop!(s);
                    let (r, _) = self.rte()?;
                    let Value::Int(asn) = asn else {
                        return Err(format!(
                            "Argument 2 of ROA_CHECK_EXPLICIT must be of type int, got type {}",
                            asn.ty().name()
                        ));
                    };
                    let v = self.roa_net(t, &r.net, asn)?;
                    s.push(v);
                }
                Op::Roa(t) => {
                    self.trace = None;
                    let asn = pop!(s);
                    let net = pop!(s);
                    let v = match (&net, &asn) {
                        (Value::Net(n), Value::Int(a)) => match &**n {
                            FNet::Core(n) => self.roa(t, n, *a)?,
                            _ => Value::Enum(FType::EnumRoa, 0),
                        },
                        (Value::Net(_), v) => {
                            return Err(format!(
                                "Argument 2 of ROA_CHECK_EXPLICIT must be of type int, got type {}",
                                v.ty().name()
                            ))
                        }
                        (v, _) => return type_err("ROA_CHECK_EXPLICIT", "prefix", v),
                    };
                    s.push(v);
                }
                Op::Aspa(t) => {
                    self.trace = None;
                    let up = pop!(s);
                    let path = pop!(s);
                    let (Value::Path(p), Value::Bool(up)) = (&path, &up) else {
                        return type_err("ASPA_CHECK_EXPLICIT", "bgppath", &path);
                    };
                    if !self.host.prog.aspa.contains(&t) {
                        return Err("Table type must be ASPA".into());
                    }
                    let env = self.host.env.ok_or("Filter environment not available")?;
                    let room = MAX_STEPS.saturating_sub(self.steps);
                    let mut used = 0;
                    let v =
                        env.with_aspa(t, &mut |table| aspa_check(p, *up, table, room, &mut used));
                    self.charge(used)?;
                    s.push(Value::Enum(FType::EnumAspa, v as u32));
                }
                Op::Assert(i) => {
                    self.trace = None;
                    let ok = matches!(pop!(s), Value::Bool(true));
                    let line = u.lines[*pc - 1];
                    let text = u.consts[i as usize].format();
                    if !self.host.sink.assertion(ok, line, &text) {
                        return Err("No bt_assert hook registered, can't assert".into());
                    }
                }
            }
        }
        Ok(End::Value(Value::Void))
    }

    /// 记工作量,超过上限按运行时错误结束。
    #[inline]
    fn charge(&mut self, n: usize) -> Result<(), String> {
        self.steps += n;
        if self.steps > MAX_STEPS {
            return Err("Filter runs too long".into());
        }
        Ok(())
    }

    #[inline]
    fn rte(&self) -> Result<(&'a Route, &'a FNet), String> {
        self.route.ok_or_else(|| "No route to access".to_string())
    }
    fn env(&self) -> Result<&'a dyn FilterEnv, String> {
        self.host
            .env
            .ok_or_else(|| "Filter environment not available".to_string())
    }

    fn roa(&self, t: TableId, n: &Net, asn: u32) -> Result<Value<'a>, String> {
        let r = roa(&self.host, t, n, asn)?;
        Ok(Value::Enum(FType::EnumRoa, r as u32))
    }

    fn dynamic_name(&mut self, id: ProtoId) -> Result<Option<Arc<str>>, String> {
        self.trace = None;
        Ok(self.env()?.proto_name(id))
    }
    fn cur_dest(&self) -> Option<&Dest> {
        self.dest
            .as_ref()
            .or(self.route.map(|(r, _)| &r.attrs.dest))
    }
    fn hop(&self) -> Option<&NextHop> {
        match self.cur_dest()? {
            Dest::Unicast(v) => v.first(),
            _ => None,
        }
    }

    fn sa_get(&mut self, a: Sa) -> Result<Value<'a>, String> {
        let (r, net) = self.rte()?;
        let opt = |ip: Option<IpAddr>| ip.map_or(Ipv6Addr::UNSPECIFIED, to_v6);
        Ok(match a {
            Sa::Net => {
                self.trace = None;
                Value::Net(R::S(net))
            }
            Sa::Source => Value::Enum(FType::EnumRts, r.attrs.source as u32),
            Sa::Proto => {
                let id = r.src.proto;
                match self.host.prog.proto_name(id) {
                    Some(n) => Value::Str(R::B(n)),
                    // 接口名、动态会话名会变,不能沿用
                    None => match self.dynamic_name(id)? {
                        Some(n) => Value::Str(R::O(n)),
                        None => return Err("Unknown protocol of route".into()),
                    },
                }
            }
            Sa::From => Value::Ip(self.from.unwrap_or_else(|| opt(r.attrs.from))),
            Sa::Gw => Value::Ip(opt(self.hop().and_then(|h| h.gw))),
            Sa::Scope => Value::Enum(FType::EnumScope, self.scope.unwrap_or(r.attrs.scope) as u32),
            Sa::Dest => {
                let d = match self.cur_dest() {
                    None | Some(Dest::None) => 0,
                    Some(Dest::Unicast(_)) => 1,
                    Some(Dest::Blackhole) => 2,
                    Some(Dest::Unreachable) => 3,
                    Some(Dest::Prohibit) => 4,
                };
                Value::Enum(FType::EnumRtd, d)
            }
            Sa::Ifname => {
                self.trace = None;
                let i = self.hop().map_or(IfIndex(0), |h| h.iface);
                let n = if i.0 == 0 { None } else { self.env()?.iface(i) };
                Value::str(n.as_ref().map_or("", |i| &i.name))
            }
            Sa::Ifindex => Value::Int(self.hop().map_or(0, |h| h.iface.0)),
            Sa::Weight => Value::Int(self.hop().map_or(0, |h| h.weight as u32) + 1),
            Sa::Preference => Value::Int(self.pref.unwrap_or(r.attrs.preference as u32)),
            Sa::GwMpls => {
                let l = self.hop().and_then(|h| h.labels.first());
                Value::Int(l.map_or(MPLS_NULL, |l| l.0))
            }
            Sa::GwMplsStack => {
                let l = self.hop().map(|h| h.labels.iter().map(|l| l.0).collect());
                Value::Clist(R::O(l.unwrap_or_else(|| Arc::from([]))))
            }
            Sa::Onlink => Value::Bool(self.hop().is_some_and(|h| h.onlink)),
        })
    }

    fn hops_mut(&mut self) -> Option<&mut rbird_core::NextHops> {
        let base = self.route.map(|(r, _)| &r.attrs.dest);
        match self
            .dest
            .get_or_insert_with(|| base.cloned().unwrap_or(Dest::None))
        {
            Dest::Unicast(v) => Some(v),
            _ => None,
        }
    }
    fn set_hop(&mut self, gw: Option<IpAddr>, iface: IfIndex, onlink: bool) {
        self.unlink = true;
        self.dest = Some(Dest::Unicast(smallvec![NextHop {
            gw,
            iface,
            onlink,
            weight: self.hop().map_or(0, |h| h.weight),
            labels: SmallVec::new(),
        }]));
    }

    fn sa_set(&mut self, a: Sa, v: Value<'a>) -> Result<(), String> {
        self.rte()?;
        match (a, v) {
            (Sa::From, Value::Ip(ip)) => self.from = Some(ip),
            (Sa::Gw, Value::Ip(ip)) => {
                self.trace = None;
                let (onlink, cur) = self
                    .hop()
                    .map_or((false, IfIndex(0)), |h| (h.onlink, h.iface));
                let ll = ip.is_unicast_link_local();
                let hint = (ll || onlink).then_some(cur).filter(|i| i.0 != 0);
                let addr = from_v6(ip);
                let found = self
                    .env()?
                    .neighbor(addr, hint, onlink)
                    .ok_or("Invalid gw address")?;
                self.set_hop(opt_ip(ip), found, onlink);
            }
            (Sa::Scope, Value::Enum(_, x)) => {
                self.scope = Some(match x {
                    0 => Scope::Host,
                    1 => Scope::Link,
                    2 => Scope::Site,
                    3 => Scope::Organization,
                    4 => Scope::Universe,
                    _ => Scope::Undefined,
                })
            }
            (Sa::Dest, Value::Enum(_, x)) => {
                self.dest =
                    Some(match x {
                        2 => Dest::Blackhole,
                        3 => Dest::Unreachable,
                        4 => Dest::Prohibit,
                        _ => return Err(
                            "Destination can be changed only to blackhole, unreachable or prohibit"
                                .into(),
                        ),
                    });
                self.unlink = true;
            }
            (Sa::Ifname, Value::Str(n)) => {
                self.trace = None;
                let i = self
                    .env()?
                    .iface_by_name(&n)
                    .ok_or("Invalid iface name")?
                    .index;
                let onlink = self.hop().is_some_and(|h| h.onlink);
                self.set_hop(None, i, onlink);
            }
            (Sa::GwMpls, Value::Int(l)) => {
                if l >= MPLS_MAX {
                    return Err("Invalid MPLS label".into());
                }
                self.relabel = true;
                if let Some(h) = self.hops_mut().and_then(|v| v.first_mut()) {
                    h.labels.clear();
                    if l != MPLS_NULL {
                        h.labels.push(Label(l));
                    }
                }
            }
            (Sa::GwMplsStack, Value::Clist(l)) => {
                if l.len() > 8 {
                    return Err(format!("Too many MPLS labels in stack ({})", l.len()));
                }
                if let Some(x) = l
                    .iter()
                    .take_while(|x| **x != MPLS_NULL)
                    .find(|x| **x >= MPLS_MAX)
                {
                    return Err(format!("Invalid MPLS label ({x})"));
                }
                self.relabel = true;
                if let Some(h) = self.hops_mut().and_then(|v| v.first_mut()) {
                    h.labels = l
                        .iter()
                        .take_while(|x| **x != MPLS_NULL)
                        .map(|x| Label(*x))
                        .collect();
                }
            }
            (Sa::Weight, Value::Int(w)) => {
                if !(1..=256).contains(&w) {
                    return Err("Setting weight value out of bounds".into());
                }
                let Some(v) = self.hops_mut() else {
                    return Err("Setting weight needs regular nexthop ".into());
                };
                for h in v {
                    h.weight = (w - 1) as u8;
                }
            }
            (Sa::Preference, Value::Int(p)) => self.pref = Some(p),
            (Sa::Onlink, Value::Bool(b)) => {
                if let Some(h) = self.hops_mut().and_then(|v| v.first_mut()) {
                    h.onlink = b;
                }
            }
            _ => return Err("Read-only attribute".into()),
        }
        Ok(())
    }

    /// 当前值;没有这个属性时是 `None`。
    #[inline]
    fn ea_lookup(&self, e: &Ea) -> Option<Value<'a>> {
        if !self.eas.is_empty() {
            if let Some((_, v)) = self.eas.iter().find(|x| x.0.code == e.code) {
                return match (v, e.kind) {
                    (Slot::Val(Value::Int(x)), EaKind::Bit(b)) => {
                        Some(Value::Bool(x >> b & 1 != 0))
                    }
                    (Slot::Val(v), _) => Some(v.clone()),
                    // 摊开的列表在 `ea_get` 里先变回值
                    _ => None,
                };
            }
        }
        Some(match self.attr(e.code)? {
            AttrRef::U32(x) | AttrRef::Bitfield(x) => match e.kind {
                EaKind::Bit(b) => Value::Bool(x >> b & 1 != 0),
                _ if e.ty.is_enum() => Value::Enum(e.ty, x),
                _ => Value::Int(x),
            },
            AttrRef::Ip(a) | AttrRef::NextHop(a, _) => Value::Ip(to_v6(a)),
            AttrRef::RouterId(x) => Value::Quad(x.0),
            AttrRef::AsPath(p) => Value::Path(R::S(p)),
            AttrRef::Clist(l) => Value::Clist(R::S(l)),
            AttrRef::Eclist(l) => Value::Eclist(R::O(l.iter().collect())),
            AttrRef::Lclist(l) => Value::Lclist(R::S(l)),
            AttrRef::Str(s) => Value::Str(R::S(s)),
            AttrRef::Opaque(_) if e.ty == FType::EnumEmpty => Value::Enum(FType::EnumEmpty, 0),
            AttrRef::Opaque(b) => Value::Bytes(R::S(b)),
        })
    }
    #[inline]
    fn ea_get(&mut self, e: &Ea) -> Result<Value<'a>, String> {
        self.rte()?;
        if let Some((_, v)) = self.eas.iter_mut().find(|x| x.0.code == e.code) {
            let whole = match v {
                Slot::Clist(l) => Value::Clist(R::O(l[..].into())),
                Slot::Eclist(l) => Value::Eclist(R::O(l[..].into())),
                Slot::Lclist(l) => Value::Lclist(R::O(l[..].into())),
                _ => Value::Void,
            };
            if !matches!(whole, Value::Void) {
                *v = Slot::Val(whole);
            }
        }
        Ok(self.ea_lookup(e).unwrap_or_else(|| Value::empty(e.ty)))
    }
    fn ea_store(&mut self, e: Ea, v: Slot<'a>) {
        match self.eas.iter_mut().find(|x| x.0.code == e.code) {
            Some(x) => *x = (e, v),
            None => self.eas.push((e, v)),
        }
    }
    /// 依次加入 `all` 里的每一个,已经有的跳过。与逐个 `add` 结果相同。
    fn ea_add(&mut self, e: Ea, all: &'a Value<'static>) -> Result<(), String> {
        fn more<T: Copy + PartialEq, A: smallvec::Array<Item = T>>(l: &mut SmallVec<A>, m: &[T]) {
            for x in m {
                if !l.contains(x) {
                    l.push(*x);
                }
            }
        }
        // 先保证是摊开的。加第一个用一般的办法:原来就有它时不会摊开,那就都用一般的办法
        let n = match all {
            Value::Lclist(m) => m.len(),
            Value::Clist(m) => m.len(),
            _ => 0,
        };
        for i in 0..n {
            let one = match all {
                Value::Lclist(m) => Value::Lc(m[i]),
                Value::Clist(m) => Value::Pair(m[i]),
                _ => break,
            };
            let slot = self.eas.iter_mut().find(|x| x.0.code == e.code);
            let len = match (slot.map(|x| &mut x.1), all) {
                (Some(Slot::Lclist(l)), Value::Lclist(m)) if l.len() < MAX_LIST / 32 => {
                    more(l, &m[i..]);
                    l.len()
                }
                (Some(Slot::Clist(l)), Value::Clist(m)) if l.len() < MAX_LIST / 32 => {
                    more(l, &m[i..]);
                    l.len()
                }
                _ => {
                    self.ea_edit(BinOp::ListAdd, e, &one)?;
                    continue;
                }
            };
            return self.charge(len * (n - i));
        }
        Ok(())
    }

    /// 大团体列表的当前内容。`None`:没有这个属性,或者存成了别的样子。
    #[inline]
    fn lclist(&self, e: &Ea) -> Result<Option<&[[u32; 3]]>, String> {
        self.rte()?;
        if let Some((_, v)) = self.eas.iter().find(|x| x.0.code == e.code) {
            return Ok(match v {
                Slot::Lclist(l) => Some(l),
                Slot::Val(Value::Lclist(l)) => Some(l),
                _ => None,
            });
        }
        Ok(match self.attr(e.code) {
            Some(AttrRef::Lclist(l)) => Some(l),
            _ => None,
        })
    }
    /// 路由原有的属性,记住上一次查的。
    #[inline]
    fn attr(&self, code: u16) -> Option<AttrRef<'a>> {
        let (r, _) = self.route?;
        match self.last.get() {
            Some((c, v)) if c == code => v,
            _ => {
                let v = r.attrs.get(AttrCode(code));
                self.last.set(Some((code, v)));
                v
            }
        }
    }

    /// 只看一眼当前值,不搬动。
    #[inline]
    fn ea_view(&self, e: &Ea) -> Result<Value<'_>, String> {
        self.rte()?;
        let v = match self.eas.iter().find(|x| x.0.code == e.code) {
            Some((_, Slot::Val(_))) => self.ea_lookup(e),
            Some((_, l)) => l.view(),
            None => self.ea_lookup(e),
        };
        Ok(v.unwrap_or_else(|| Value::empty(e.ty)))
    }

    /// `属性.add / delete / filter (b)`。常见的几种就地改,其余照一般的算法来。
    /// 与 `ops::bin` 的结果必须一样,包括"没有变化时还是原来那个空列表"(影响 `defined`)。
    fn ea_edit(&mut self, op: BinOp, e: Ea, b: &Value<'a>) -> Result<(), String> {
        // 列表已经摊开时直接加在后面
        if let (BinOp::ListAdd, Value::Lc(x)) = (op, b) {
            if let Some((_, Slot::Lclist(l))) = self.eas.iter_mut().find(|x| x.0.code == e.code) {
                if l.len() < MAX_LIST / 24 {
                    if !l.contains(x) {
                        l.push(*x);
                    }
                    let n = l.len();
                    return self.charge(n);
                }
            }
        }
        let v = self.ea_view(&e)?;
        let n = work(&v, b);
        // 已经摊开的不会是"原来那个空列表"
        let next = match (v, b) {
            (Value::Clist(l), Value::Pair(x)) => edit(op, &l, x).map(|x| x.map(Slot::Clist)),
            (Value::Eclist(l), Value::Ec(x)) => edit(op, &l, x).map(|x| x.map(Slot::Eclist)),
            (Value::Lclist(l), Value::Lc(x)) => edit(op, &l, x).map(|x| x.map(Slot::Lclist)),
            (Value::Clist(l), Value::Set(s)) if op != BinOp::ListAdd => s
                .clist_element()
                .map(|q| pick(op, &l, |x| s.find_community(q, *x)).map(Slot::Clist)),
            (Value::Eclist(l), Value::Set(s)) if op != BinOp::ListAdd && s.is_ec() => {
                Some(pick(op, &l, |x| s.find_ec(*x)).map(Slot::Eclist))
            }
            (Value::Lclist(l), Value::Set(s)) if op != BinOp::ListAdd && s.is_lc() => {
                Some(pick(op, &l, |x| s.find_lc(x)).map(Slot::Lclist))
            }
            _ => None,
        };
        self.charge(n)?;
        match next {
            Some(Some(new)) => self.ea_store(e, new),
            // 没有变化也算赋过值;已经在 `eas` 里的不用动
            Some(None) => {
                if !self
                    .eas
                    .iter()
                    .any(|x| x.0.code == e.code && !matches!(x.1, Slot::Unset))
                {
                    let v = self.ea_get(&e)?;
                    self.ea_store(e, Slot::Val(v));
                }
            }
            None => {
                let a = self.ea_get(&e)?;
                let v = ops::bin(op, &a, b)?;
                self.ea_set(e, v)?;
            }
        }
        Ok(())
    }

    /// 记一个取决于前缀的提问。
    #[inline]
    fn asked(&mut self, q: Query) {
        if let Some(t) = &mut self.trace {
            if t.contains(&q) {
                return;
            }
            if t.len() < memo::MAX_TRACE {
                t.push(q);
            } else {
                self.trace = None;
            }
        }
    }
    fn roa_net(&mut self, t: TableId, n: &Net, asn: u32) -> Result<Value<'a>, String> {
        let r = roa(&self.host, t, n, asn)?;
        self.asked(Query::roa(t, asn, r));
        Ok(Value::Enum(FType::EnumRoa, r as u32))
    }
    fn ea_set(&mut self, e: Ea, v: Value<'a>) -> Result<(), String> {
        self.rte()?;
        let v = match (e.kind, v) {
            (EaKind::Bit(b), Value::Bool(on)) => {
                // 位图整个存成整数,只改其中一位
                let whole = Ea {
                    kind: EaKind::Int,
                    ty: FType::Int,
                    ..e
                };
                let old = match self.ea_lookup(&whole) {
                    Some(Value::Int(x)) => x,
                    _ => 0,
                };
                Value::Int(if on { old | 1 << b } else { old & !(1 << b) })
            }
            (_, v) => v,
        };
        self.ea_store(e, Slot::Val(v));
        Ok(())
    }

    /// 把记下的改动拼成新的属性。没改就返回 `None`,路由继续共用原来那份。
    fn changes(&mut self, route: &Route) -> Option<Arc<RouteAttrs>> {
        let touched = !self.eas.is_empty()
            || self.from.is_some()
            || self.dest.is_some()
            || self.pref.is_some()
            || self.scope.is_some();
        if !touched {
            return None;
        }
        // 路由自己还拿着一份,所以这里一定是复制;直接复制到堆上,不经过栈
        let mut new = route.attrs.clone();
        let a = Arc::make_mut(&mut new);
        if let Some(ip) = self.from {
            a.from = opt_ip(ip);
        }
        if let Some(d) = self.dest.take() {
            a.dest = d;
        }
        if self.unlink {
            a.recursive = None;
        } else if let (true, Some(r)) = (self.relabel, &a.recursive) {
            let mut r = (**r).clone();
            r.labels = match &a.dest {
                Dest::Unicast(v) => v.first().map(|h| h.labels.clone()).unwrap_or_default(),
                _ => SmallVec::new(),
            };
            a.recursive = Some(Arc::new(r));
        }
        if let Some(p) = self.pref {
            a.preference = p as u16;
        }
        if let Some(s) = self.scope {
            a.scope = s;
        }
        if self.eas.is_empty() {
            return Some(new);
        }
        let now: SmallVec<[Option<Value<'_>>; 4]> = self.eas.iter().map(|x| x.1.view()).collect();
        let edits: SmallVec<[_; 4]> = self
            .eas
            .iter()
            .zip(&now)
            .map(|((e, _), v)| {
                let code = AttrCode(e.code);
                let v = v.as_ref().and_then(|v| to_attr(e, v));
                (code, wire_flags(code), v)
            })
            .collect();
        if edits.iter().any(|e| e.0.is_mpls()) {
            edit_labels(a, &edits);
            return Some(new);
        }
        a.ext = route.attrs.ext.edit(&edits);
        Some(new)
    }
}

/// 改的里面有标签。标签不在扩展属性块里;别的没改就不动那一块,几千条标签不同的路由才能一直共用它。
#[cold]
fn edit_labels(a: &mut RouteAttrs, edits: &[(AttrCode, AttrFlags, Option<AttrRef<'_>>)]) {
    let (own, rest): (SmallVec<[_; 4]>, SmallVec<[_; 4]>) =
        edits.iter().copied().partition(|e| e.0.is_mpls());
    for (code, flags, v) in own {
        match v {
            Some(v) => a.put(code, flags, v),
            None => a.unset(code),
        }
    }
    if !rest.is_empty() {
        a.ext = a.ext.edit(&rest);
    }
}

/// 列表里有没有这个大团体。同一家的团体第一段都一样,先一次比后两段。
#[inline]
fn has_lc(l: &[[u32; 3]], x: &[u32; 3]) -> bool {
    let tail = |y: &[u32; 3]| u64::from(y[2]) << 32 | u64::from(y[1]);
    let t = tail(x);
    l.iter().any(|y| tail(y) == t && y[0] == x[0])
}

/// `roa_check(表, 前缀, ASN)`
pub(super) fn roa(host: &Host<'_>, t: TableId, n: &Net, asn: u32) -> Result<RoaResult, String> {
    let want = match n.net_type() {
        NetType::Ip4 => Some(false),
        _ => Some(true),
    };
    Ok(match host.prog.roa_v6.get(t.index()).copied().flatten() {
        None => return Err("Table type must be either ROA4 or ROA6".into()),
        // 地址族对不上:一律 unknown;VPN 等前缀在 BIRD 里也落到这里
        v6 if v6 != want || !matches!(n, Net::Ip4(_) | Net::Ip6(_)) => RoaResult::Unknown,
        _ => host
            .env
            .ok_or("Filter environment not available")?
            .roa_check(t, n, asn),
    })
}

/// 加或删一个元素。外层 `None`:不归这里管(超长之类,要报错);内层 `None`:没有变化。
#[inline]
fn edit<T: Copy + PartialEq, A: smallvec::Array<Item = T>>(
    op: BinOp,
    l: &[T],
    x: &T,
) -> Option<Option<SmallVec<A>>> {
    let has = l.contains(x);
    match op {
        BinOp::ListAdd if has => Some(None),
        BinOp::ListAdd if std::mem::size_of_val(l) >= MAX_LIST / 2 => None,
        BinOp::ListAdd => {
            let mut v = SmallVec::with_capacity(l.len() + 1);
            v.extend_from_slice(l);
            v.push(*x);
            Some(Some(v))
        }
        BinOp::ListDelete if !has => Some(None),
        BinOp::ListDelete => Some(Some(l.iter().copied().filter(|y| y != x).collect())),
        // `filter` 不接受单个元素,让一般的算法去报错
        _ => None,
    }
}
/// 按集合筛。`None`:全都留下。
#[inline]
fn pick<T: Copy, A: smallvec::Array<Item = T>>(
    op: BinOp,
    l: &[T],
    hit: impl Fn(&T) -> bool,
) -> Option<SmallVec<A>> {
    let keep = op == BinOp::ListFilter;
    let first = l.iter().position(|x| hit(x) != keep)?;
    let mut v = SmallVec::with_capacity(l.len());
    v.extend_from_slice(&l[..first]);
    v.extend(l[first..].iter().copied().filter(|x| hit(x) == keep));
    Some(v)
}

/// BGP 属性的线路标志(`dynamic_attr` 里的 `$$.flags`);自定义的按可选可传递。
fn wire_flags(c: AttrCode) -> AttrFlags {
    if c.is_custom() || c.class_id() != ProtoClass::Bgp as u8 {
        return AttrFlags::NONE;
    }
    AttrFlags(attr::known(c.id()).map_or(attr::OPTIONAL | attr::TRANSITIVE, |k| k.1) as u16)
}

fn to_attr<'v>(e: &Ea, v: &'v Value<'_>) -> Option<AttrRef<'v>> {
    Some(match v {
        Value::Int(x) if matches!(e.kind, EaKind::Bit(_)) => AttrRef::Bitfield(*x),
        Value::Int(x) | Value::Enum(_, x) | Value::Pair(x) => AttrRef::U32(*x),
        Value::Quad(x) => AttrRef::RouterId(RouterId(*x)),
        Value::Ip(a) if e.code == AttrCode::BGP_NEXT_HOP.0 => AttrRef::NextHop(from_v6(*a), None),
        Value::Ip(a) => AttrRef::Ip(from_v6(*a)),
        Value::Path(l) => AttrRef::AsPath(l),
        Value::Clist(l) => AttrRef::Clist(l),
        Value::Eclist(l) => AttrRef::Eclist(EcSlice::Plain(l)),
        Value::Lclist(l) => AttrRef::Lclist(l),
        Value::Bytes(b) => AttrRef::Opaque(b),
        Value::Str(s) => AttrRef::Str(s),
        _ => return None,
    })
}

/// 走一遍这个值要看多少个元素;标量和集合(二分查找)为 0。
#[inline]
fn weight(v: &Value<'_>) -> usize {
    match v {
        Value::Path(p) => p.len() / 4,
        Value::Clist(l) => l.len(),
        Value::Eclist(l) => l.len(),
        Value::Lclist(l) => l.len(),
        Value::Str(s) => s.len() / 16,
        Value::Bytes(b) => b.len() / 16,
        _ => 0,
    }
}
/// 两个操作数的工作量:列表对列表(并、交、差)是乘积,路径对掩码也是。
#[inline]
fn work(a: &Value<'_>, b: &Value<'_>) -> usize {
    match (a, b) {
        (Value::Path(_), Value::PathMask(m)) => weight(a).saturating_mul(m.len()),
        _ => match (weight(a), weight(b)) {
            (0, n) | (n, 0) => n,
            (n, m) => n.saturating_mul(m),
        },
    }
}

/// 从游标处取路径的下一个 ASN,常数时间。游标高 32 位是字节偏移,低 32 位是本段还剩几个。
fn path_step(p: &[u8], cur: u64) -> Option<(u32, u64)> {
    let (mut at, mut left) = ((cur >> 32) as usize, cur as u32);
    while left == 0 {
        // 段头:类型、个数。坏段当作路径到此为止,与 aspath::segments 相同
        let [kind, n] = *p.get(at..at + 2)? else {
            return None;
        };
        let len = n as usize * 4;
        if !(aspath::SET..=aspath::CONFED_SET).contains(&kind) || p.len() < at + 2 + len {
            return None;
        }
        at += 2;
        left = n as u32;
    }
    let a = p.get(at..at + 4)?.try_into().ok()?;
    Some((
        u32::from_be_bytes(a),
        ((at + 4) as u64) << 32 | (left - 1) as u64,
    ))
}

/// 查一个 AS 有没有登记,相当于看这么多个元素。
pub(super) const ASPA_COST: usize = 16;

/// `aspa_check()`。`used` 是花掉的工作量,超过 `room` 就提前停下,结果作废。
fn aspa_check(
    path: &[u8],
    upstream: bool,
    table: &dyn AspaTable,
    room: usize,
    used: &mut usize,
) -> RoaResult {
    use RoaResult::*;
    *used += path.len() / 4;
    if aspath::contains_confed(path) || aspath::contains_set(path) {
        return Invalid;
    }
    let mut asns: SmallVec<[u32; 16]> = aspath::asns(path).collect();
    asns.dedup();
    if asns.is_empty() {
        return Invalid;
    }
    let (mut max_up, mut min_up, mut max_down, mut min_down) = (0, 0, 0, 0);
    for (i, a) in asns.iter().enumerate() {
        let near = |j: Option<usize>| j.and_then(|j| asns.get(j));
        let (left, right) = (near(i.checked_sub(1)), near(Some(i + 1)));
        if *used > room {
            return Invalid;
        }
        *used += ASPA_COST;
        let (mut up, mut down) = (false, false);
        let found = table.providers(*a, &mut |p| {
            *used += 1 + p.len().checked_ilog2().unwrap_or(0) as usize;
            up |= left.is_some_and(|x| p.binary_search(x).is_ok());
            down |= right.is_some_and(|x| p.binary_search(x).is_ok());
        });
        if upstream {
            if !found {
                min_up = i;
            } else if i > 0 && !up {
                return Invalid;
            }
        } else if !found {
            if max_down == i {
                max_down = i + 1;
            }
            min_up = i;
        } else {
            if down {
                if max_down == i {
                    max_down = i + 1;
                }
                if min_down == i {
                    min_down = i + 1;
                }
            }
            if !up {
                min_up = i;
                max_up = i;
            }
        }
    }
    let slack = !upstream as usize;
    if min_up <= min_down + slack {
        Valid
    } else if max_up <= max_down + slack {
        Unknown
    } else {
        Invalid
    }
}

/// 给别的模块查协议名用。
pub fn proto_name(p: &Program, id: ProtoId) -> Option<&str> {
    p.proto_name(id).map(|n| &**n)
}
