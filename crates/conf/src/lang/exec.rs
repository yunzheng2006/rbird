//! 执行字节码。对应 `filter/filter.c` 的 `interpret()`。
//!
//! 执行期间不改 `Route`:读到的列表直接借用路由里的那份,改动先记在旁边,
//! 接受之后才拼成新的属性。

use super::env::{LogClass, Sink};
use super::inst::{BinOp, Ea, EaKind, Inst, Sa, UnOp};
use super::net::{from_v6, opt_ip, to_v6, FNet};
use super::ops::{self, MAX_LIST};
use super::program::{build_mask, Op, Program, Unit};
use super::value::{FType, Value, R};
use rbird_bgp_types::{aspath, attr};
use rbird_core::{
    AttrCode, AttrFlags, AttrRef, Dest, EcSlice, FilterEnv, FilterId, IfIndex, Label, Net, NetType,
    NextHop, ProtoClass, ProtoId, RoaResult, Route, RouteAttrs, RouterId, Scope, Verdict,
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

/// 对一条路由执行过滤器。改了属性就给出新的一份;`Reject` / `Error` 时没有。
pub fn run(host: Host<'_>, id: FilterId, route: &Route) -> (Verdict, Option<RouteAttrs>) {
    let Some((f, unit)) = host.prog.filter(id) else {
        return (Verdict::Error, None);
    };
    let net = FNet::Core(route.net);
    let mut st = State::new(host, Some((route, &net)));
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
    let keep = verdict == Verdict::Accept || f.is_cmds;
    let changes = if keep { st.changes(route) } else { None };
    drop(st);
    recycle(stack);
    (if f.is_cmds { Verdict::Accept } else { verdict }, changes)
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
    eas: SmallVec<[(Ea, Option<Value<'a>>); 4]>,
    pref: Option<u32>,
    from: Option<Ipv6Addr>,
    dest: Option<Dest>,
    /// 改过 `gw` / `dest` / `ifname`:不再是递归下一跳。
    unlink: bool,
    scope: Option<Scope>,
    /// 改过标签:递归路由自带的标签也要跟着换。
    relabel: bool,
    steps: usize,
    out: String,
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
            steps: 0,
            out: String::new(),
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
        // (调用者, 返回地址, 调用者的帧底)
        let mut calls: SmallVec<[(&'a Unit, usize, usize); 4]> = SmallVec::new();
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
                    s.push(Value::Bool(v.same(&u.consts[i as usize])));
                }
                Op::NeqC(i) => {
                    let v = pop!(s);
                    self.charge(weight(&v))?;
                    s.push(Value::Bool(!v.same(&u.consts[i as usize])));
                }
                Op::MatchC(i) => {
                    let (v, c) = (pop!(s), &u.consts[i as usize]);
                    self.charge(work(&v, c))?;
                    match v.in_range(c) {
                        Some(r) => s.push(Value::Bool(r)),
                        None => return Err("~ applied on unknown type pair".into()),
                    }
                }
                Op::InC(i) => {
                    let (v, c) = (pop!(s), &u.consts[i as usize]);
                    self.charge(work(c, &v))?;
                    match c.in_range(&v) {
                        Some(r) => s.push(Value::Bool(r)),
                        None => return Err("~ applied on unknown type pair".into()),
                    }
                }
                Op::NetIn(i) => {
                    let (_, n) = self.rte()?;
                    let Value::PrefixSet(t) = &u.consts[i as usize] else {
                        return Err("~ applied on unknown type pair".into());
                    };
                    s.push(Value::Bool(t.matches(n)));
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
                    self.ea_store(e, None);
                }
                Op::Call(f) => {
                    self.charge(0)?;
                    let next = &self.host.prog.units[f as usize];
                    if calls.len() >= MAX_CALLS || s.len() + next.slots as usize > MAX_STACK {
                        return Err("Too deep recursion".into());
                    }
                    calls.push((u, *pc, base));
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
                    let Some((c, at, b)) = calls.pop() else {
                        return Ok(End::Value(v));
                    };
                    s.truncate(base);
                    s.push(v);
                    *unit = c;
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
                    let v = pop!(s);
                    self.charge(weight(&v) * FORMAT_COST)?;
                    if self.host.verbose && self.out.len() < MAX_LIST {
                        self.out.push_str(&v.format());
                    }
                }
                Op::Flush => {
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
                    let v = self.roa(t, &r.net, asn)?;
                    s.push(v);
                }
                Op::Roa(t) => {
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
                    let up = pop!(s);
                    let path = pop!(s);
                    let (Value::Path(p), Value::Bool(up)) = (&path, &up) else {
                        return type_err("ASPA_CHECK_EXPLICIT", "bgppath", &path);
                    };
                    let sink = self.host.sink;
                    let v = aspa_check(p, *up, |a| sink.aspa_providers(t, a));
                    s.push(Value::Enum(FType::EnumAspa, v));
                }
                Op::Assert(i) => {
                    let ok = matches!(pop!(s), Value::Bool(true));
                    let line = u.lines[*pc - 1];
                    self.host
                        .sink
                        .assertion(ok, line, &u.consts[i as usize].format());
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

    fn roa(&self, t: rbird_core::TableId, n: &Net, asn: u32) -> Result<Value<'a>, String> {
        let want = match n.net_type() {
            NetType::Ip4 => Some(false),
            _ => Some(true),
        };
        let r = match self.host.prog.roa_v6.get(t.index()).copied().flatten() {
            None => return Err("Table type must be either ROA4 or ROA6".into()),
            // 地址族对不上:一律 unknown;VPN 等前缀在 BIRD 里也落到这里
            v6 if v6 != want || !matches!(n, Net::Ip4(_) | Net::Ip6(_)) => RoaResult::Unknown,
            _ => self.env()?.roa_check(t, n, asn),
        };
        Ok(Value::Enum(FType::EnumRoa, r as u32))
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

    fn sa_get(&self, a: Sa) -> Result<Value<'a>, String> {
        let (r, net) = self.rte()?;
        let opt = |ip: Option<IpAddr>| ip.map_or(Ipv6Addr::UNSPECIFIED, to_v6);
        Ok(match a {
            Sa::Net => {
                // 路由的前缀就在调用者栈上,借不出 Arc,复制一份
                Value::net(net.clone())
            }
            Sa::Source => Value::Enum(FType::EnumRts, r.attrs.source as u32),
            Sa::Proto => {
                let id = r.src.proto;
                match self.host.prog.proto_name(id) {
                    Some(n) => Value::Str(R::B(n)),
                    None => match self.env()?.proto_name(id) {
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
                    (Some(Value::Int(x)), EaKind::Bit(b)) => Some(Value::Bool(x >> b & 1 != 0)),
                    (v, _) => v.clone(),
                };
            }
        }
        let (r, _) = self.route?;
        Some(match r.attrs.get(AttrCode(e.code))? {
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
    fn ea_get(&self, e: &Ea) -> Result<Value<'a>, String> {
        self.rte()?;
        Ok(self.ea_lookup(e).unwrap_or_else(|| Value::empty(e.ty)))
    }
    fn ea_store(&mut self, e: Ea, v: Option<Value<'a>>) {
        match self.eas.iter_mut().find(|x| x.0.code == e.code) {
            Some(x) => *x = (e, v),
            None => self.eas.push((e, v)),
        }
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
        self.ea_store(e, Some(v));
        Ok(())
    }

    /// 把记下的改动拼成新的属性。没改就返回 `None`,路由继续共用原来那份。
    fn changes(&mut self, route: &Route) -> Option<RouteAttrs> {
        let touched = !self.eas.is_empty()
            || self.from.is_some()
            || self.dest.is_some()
            || self.pref.is_some()
            || self.scope.is_some();
        if !touched {
            return None;
        }
        let mut a = RouteAttrs::clone(&route.attrs);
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
        for (e, v) in self.eas.drain(..) {
            let code = AttrCode(e.code);
            match v.as_ref().and_then(|v| to_attr(&e, v)) {
                Some(v) => a.ext.set(code, wire_flags(code), v),
                None => a.unset(code),
            }
        }
        Some(a)
    }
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

/// `aspa_check()`。返回 `ASPA_UNKNOWN` / `VALID` / `INVALID`(0 / 1 / 2)。
fn aspa_check(path: &[u8], upstream: bool, get: impl Fn(u32) -> Option<Vec<u32>>) -> u32 {
    const INVALID: u32 = 2;
    if aspath::contains_confed(path) || aspath::contains_set(path) {
        return INVALID;
    }
    let mut asns: Vec<u32> = aspath::asns(path).collect();
    asns.dedup();
    if asns.is_empty() {
        return INVALID;
    }
    let (mut max_up, mut min_up, mut max_down, mut min_down) = (0, 0, 0, 0);
    for (i, a) in asns.iter().enumerate() {
        let prov = get(*a);
        let has = |j: Option<usize>| {
            j.and_then(|j| asns.get(j))
                .is_some_and(|x| prov.as_ref().is_some_and(|p| p.contains(x)))
        };
        let (up, down) = (has(i.checked_sub(1)), has(Some(i + 1)));
        if upstream {
            if prov.is_none() {
                min_up = i;
            } else if i > 0 && !up {
                return INVALID;
            }
        } else if prov.is_none() {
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
        1
    } else if max_up <= max_down + slack {
        0
    } else {
        INVALID
    }
}

/// 给别的模块查协议名用。
pub fn proto_name(p: &Program, id: ProtoId) -> Option<&str> {
    p.proto_name(id).map(|n| &**n)
}
