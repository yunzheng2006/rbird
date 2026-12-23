//! 语法树节点与它们的构造函数。构造时做静态类型检查、常量提升和常量折叠,
//! 与 BIRD 由 `filter/decl.m4` 生成的 `f_new_inst_*()` 一致;报错字样也一致。

use super::exec;
use super::ops;
use super::set::{find_linear, Set};
use super::trie::Trie;
use super::value::{FType, PathMask, Value, R};
use rbird_bgp_types::aspath::MaskItem;
use rbird_core::{TableId, Verdict};
use std::sync::Arc;

pub type Res<T> = Result<T, String>;
pub type Block = Vec<Inst>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Eq,
    Neq,
    Lt,
    Lte,
    Match,
    NotMatch,
    Pair,
    /// 扩展团体构造,带子类型。
    Ec(u16),
    IpMask,
    PathPrepend,
    PathDelete,
    PathFilter,
    ListAdd,
    ListDelete,
    ListFilter,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UnOp {
    Not,
    Defined,
    FromHex,
    Format,
    NetType,
    IsV4,
    Len,
    Src,
    Dst,
    MaxLen,
    NetAsn,
    NetIp,
    NetRd,
    First,
    Last,
    LastNonaggregated,
    PairAsn,
    PairData,
    LcAsn,
    LcData1,
    LcData2,
    Min,
    Max,
    Empty,
}

/// 路由自身的字段(`SA_*`)。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sa {
    From,
    Gw,
    Net,
    Proto,
    Source,
    Scope,
    Dest,
    Ifname,
    Ifindex,
    Weight,
    Preference,
    GwMpls,
    GwMplsStack,
    Onlink,
}

impl Sa {
    pub fn ty(self) -> FType {
        match self {
            Sa::From | Sa::Gw => FType::Ip,
            Sa::Net => FType::Net,
            Sa::Proto | Sa::Ifname => FType::String,
            Sa::Source => FType::EnumRts,
            Sa::Scope => FType::EnumScope,
            Sa::Dest => FType::EnumRtd,
            Sa::Ifindex | Sa::Weight | Sa::Preference | Sa::GwMpls => FType::Int,
            Sa::GwMplsStack => FType::Clist,
            Sa::Onlink => FType::Bool,
        }
    }
    pub fn readonly(self) -> bool {
        matches!(self, Sa::Net | Sa::Proto | Sa::Source | Sa::Ifindex)
    }
}

/// 扩展属性的存放类型(`EAF_TYPE_*`)。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EaKind {
    Int,
    Opaque,
    Ip,
    RouterId,
    Path,
    /// 位图里的一位。
    Bit(u8),
    Clist,
    Eclist,
    Lclist,
    String,
}

/// 扩展属性(`struct f_dynamic_attr`)。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ea {
    pub code: u16,
    pub kind: EaKind,
    pub ty: FType,
}

#[derive(Clone, Debug)]
pub enum PmElem {
    Item(MaskItem<Arc<Set>>),
    Expr(Inst),
}

#[derive(Clone, Debug)]
pub struct Inst {
    pub ty: FType,
    pub line: u32,
    pub k: K,
}

#[derive(Clone, Debug)]
pub enum K {
    Const(Value<'static>),
    VarGet(u8),
    VarSet(u8, FType, Box<Inst>),
    VarInit0(u8, FType),
    Bin(BinOp, Box<(Inst, Inst)>),
    Un(UnOp, Box<Inst>),
    /// `a && b || c …`:同级左结合,摊平成一串。布尔值为真表示 `&&`。
    Logic(Box<Inst>, Vec<(bool, Inst)>),
    Lc(Box<[Inst; 3]>),
    PathMask(Vec<PmElem>),
    SaGet(Sa),
    SaSet(Sa, Box<Inst>),
    EaGet(Ea),
    EaSet(Ea, Box<Inst>),
    EaUnset(Ea),
    Call(u32, Vec<Inst>),
    Drop(Box<Inst>),
    Block(Block),
    If(Box<Inst>, Block, Block),
    Case(Box<Case>),
    For {
        /// 三个相邻的槽:列表、位置、循环变量。
        slot: u8,
        list: Box<Inst>,
        body: Block,
    },
    Return(Box<Inst>),
    Die(Verdict),
    Print(Box<Inst>),
    Flush,
    RoaImplicit(TableId),
    Roa(TableId, Box<(Inst, Inst)>),
    Aspa(TableId, Box<(Inst, Inst)>),
    Assert(Box<Inst>, Arc<str>),
}

#[derive(Clone, Debug)]
pub struct Case {
    pub val: Inst,
    /// 每项的区间与分支序号,写法次序。
    pub items: Vec<(Value<'static>, Value<'static>)>,
    pub branch: Vec<u32>,
    pub blocks: Vec<Block>,
    pub other: Option<u32>,
}

impl Inst {
    pub fn new(line: u32, ty: FType, k: K) -> Inst {
        Inst { ty, line, k }
    }
    pub fn constant(line: u32, v: Value<'static>) -> Inst {
        Inst::new(line, v.ty(), K::Const(v))
    }
    pub fn as_const(&self) -> Option<&Value<'static>> {
        match &self.k {
            K::Const(v) => Some(v),
            _ => None,
        }
    }
    /// 常量提升(`f_const_promotion`):IPv4 常量当 quad,空集合当前缀集合。
    fn promote(&mut self, want: FType) -> bool {
        let new = match self.as_const() {
            Some(v @ Value::Ip(_)) if want == FType::Quad => v.as_ip4().map(Value::Quad),
            Some(Value::Set(s)) if s.is_empty() && want == FType::PrefixSet => {
                Some(Value::PrefixSet(R::O(Arc::new(Trie::default()))))
            }
            _ => None,
        };
        let Some(v) = new else { return false };
        self.ty = v.ty();
        self.k = K::Const(v);
        true
    }
    /// 参数类型检查(`ARG_TYPE_STATIC`)。
    fn want(mut self, n: u32, op: &str, t: FType) -> Res<Inst> {
        if self.ty != FType::Void && self.ty != t && !self.promote(t) {
            return Err(format!(
                "Argument {n} of {op} must be of type {}, got type {}",
                t.name(),
                self.ty.name()
            ));
        }
        Ok(self)
    }
}

fn pre(line: u32, e: String) -> String {
    format!("filter preevaluation, line {line}: {e}")
}

fn bin(line: u32, op: BinOp, ty: FType, a: Inst, b: Inst) -> Res<Inst> {
    if let (Some(x), Some(y)) = (a.as_const(), b.as_const()) {
        let v = ops::bin(op, x, y).map_err(|e| pre(line, e))?;
        return Ok(Inst::constant(line, v.into_owned()));
    }
    Ok(Inst::new(line, ty, K::Bin(op, Box::new((a, b)))))
}
fn un(line: u32, op: UnOp, ty: FType, a: Inst) -> Res<Inst> {
    if let Some(x) = a.as_const() {
        let v = ops::un(op, x).map_err(|e| pre(line, e))?;
        return Ok(Inst::constant(line, v.into_owned()));
    }
    Ok(Inst::new(line, ty, K::Un(op, Box::new(a))))
}

fn name(op: BinOp) -> &'static str {
    match op {
        BinOp::Add => "ADD",
        BinOp::Sub => "SUBTRACT",
        BinOp::Mul => "MULTIPLY",
        BinOp::Div => "DIVIDE",
        BinOp::Lt => "LT",
        BinOp::Lte => "LTE",
        _ => "?",
    }
}

pub fn arith(line: u32, op: BinOp, a: Inst, b: Inst) -> Res<Inst> {
    let a = a.want(1, name(op), FType::Int)?;
    let b = b.want(2, name(op), FType::Int)?;
    bin(line, op, FType::Int, a, b)
}

/// `=`、`!=`:类型不同也能比,结果为不等。
pub fn equal(line: u32, op: BinOp, mut a: Inst, mut b: Inst) -> Res<Inst> {
    if a.ty != FType::Void && b.ty != FType::Void && a.ty != b.ty && !b.promote(a.ty) {
        a.promote(b.ty);
    }
    bin(line, op, FType::Bool, a, b)
}

pub fn order(line: u32, op: BinOp, mut a: Inst, mut b: Inst) -> Res<Inst> {
    if a.ty != FType::Void
        && b.ty != FType::Void
        && a.ty != b.ty
        && !b.promote(a.ty)
        && !a.promote(b.ty)
    {
        return Err(format!(
            "Arguments 1 and 2 of {} must be of the same type",
            name(op)
        ));
    }
    bin(line, op, FType::Bool, a, b)
}

pub fn matches(line: u32, op: BinOp, a: Inst, b: Inst) -> Res<Inst> {
    bin(line, op, FType::Bool, a, b)
}

pub fn not(line: u32, a: Inst) -> Res<Inst> {
    un(line, UnOp::Not, FType::Bool, a.want(1, "NOT", FType::Bool)?)
}
pub fn defined(line: u32, a: Inst) -> Res<Inst> {
    un(line, UnOp::Defined, FType::Bool, a)
}
pub fn from_hex(line: u32, a: Inst) -> Res<Inst> {
    let a = a.want(1, "FROM_HEX", FType::String)?;
    un(line, UnOp::FromHex, FType::Bytes, a)
}
pub fn format(line: u32, a: Inst) -> Res<Inst> {
    un(line, UnOp::Format, FType::String, a)
}

/// `a && b` / `a || b`。左边是常量时当场决定。
pub fn logic(line: u32, and: bool, a: Inst, b: Inst) -> Res<Inst> {
    let op = if and { "AND" } else { "OR" };
    let a = a.want(1, op, FType::Bool)?;
    let b = b.want(2, op, FType::Bool)?;
    match a.as_const() {
        Some(Value::Bool(x)) => return Ok(if *x == and { b } else { a }),
        Some(v) => {
            return Err(pre(
                line,
                format!("Argument 1 of {op} got {}", v.ty().name()),
            ));
        }
        None => {}
    }
    Ok(match a.k {
        K::Logic(first, mut rest) => {
            rest.push((and, b));
            Inst::new(line, FType::Bool, K::Logic(first, rest))
        }
        _ => Inst::new(line, FType::Bool, K::Logic(Box::new(a), vec![(and, b)])),
    })
}

pub fn pair(line: u32, a: Inst, b: Inst) -> Res<Inst> {
    let a = a.want(1, "PAIR_CONSTRUCT", FType::Int)?;
    let b = b.want(2, "PAIR_CONSTRUCT", FType::Int)?;
    bin(line, BinOp::Pair, FType::Pair, a, b)
}
pub fn ec(line: u32, kind: u16, a: Inst, b: Inst) -> Res<Inst> {
    let b = b.want(2, "EC_CONSTRUCT", FType::Int)?;
    bin(line, BinOp::Ec(kind), FType::Ec, a, b)
}
pub fn lc(line: u32, a: Inst, b: Inst, c: Inst) -> Res<Inst> {
    let a = a.want(1, "LC_CONSTRUCT", FType::Int)?;
    let b = b.want(2, "LC_CONSTRUCT", FType::Int)?;
    let c = c.want(3, "LC_CONSTRUCT", FType::Int)?;
    if let (Some(Value::Int(x)), Some(Value::Int(y)), Some(Value::Int(z))) =
        (a.as_const(), b.as_const(), c.as_const())
    {
        return Ok(Inst::constant(line, Value::Lc([*x, *y, *z])));
    }
    Ok(Inst::new(line, FType::Lc, K::Lc(Box::new([a, b, c]))))
}

/// 路径掩码里的表达式项换成掩码项。
pub fn mask_item(v: &Value<'_>) -> Res<MaskItem<Arc<Set>>> {
    match v {
        Value::Int(a) => Ok(MaskItem::Asn(*a)),
        Value::Set(s) if s.is_int() => Ok(MaskItem::Set(match s {
            R::B(a) => (*a).clone(),
            R::S(a) => Arc::new((*a).clone()),
            R::O(a) => a.clone(),
        })),
        Value::Set(_) => Err("Only integer sets allowed in path mask".into()),
        _ => Err("Error resolving path mask template: value not an integer".into()),
    }
}

/// `+` 写在后面,匹配时要放到前一项之前。
pub fn mask_push(m: &mut PathMask, it: MaskItem<Arc<Set>>) -> Res<()> {
    if matches!(it, MaskItem::Loop) {
        let Some(last) = m.pop() else {
            return Err("Path mask iterator '+' cannot be first".into());
        };
        m.push(it);
        m.push(last);
    } else {
        m.push(it);
    }
    Ok(())
}

pub fn path_mask(line: u32, elems: Vec<PmElem>) -> Res<Inst> {
    let mut m = PathMask::new();
    for e in &elems {
        let it = match e {
            PmElem::Item(i) => i.clone(),
            PmElem::Expr(x) => match x.as_const() {
                Some(v) => mask_item(v).map_err(|e| pre(line, e))?,
                None => return Ok(Inst::new(line, FType::PathMask, K::PathMask(elems))),
            },
        };
        mask_push(&mut m, it).map_err(|e| pre(line, e))?;
    }
    Ok(Inst::constant(line, Value::PathMask(R::O(Arc::new(m)))))
}

pub fn var_set(line: u32, op: &str, slot: u8, ty: FType, v: Inst) -> Res<Inst> {
    let v = v.want(1, op, ty)?;
    Ok(Inst::new(
        line,
        FType::Void,
        K::VarSet(slot, ty, Box::new(v)),
    ))
}
pub fn sa_get(line: u32, sa: Sa) -> Inst {
    Inst::new(line, sa.ty(), K::SaGet(sa))
}
pub fn sa_set(line: u32, sa: Sa, v: Inst) -> Res<Inst> {
    let v = v.want(1, "RTA_SET", sa.ty())?;
    Ok(Inst::new(line, FType::Void, K::SaSet(sa, Box::new(v))))
}
pub fn ea_get(line: u32, ea: Ea) -> Inst {
    Inst::new(line, ea.ty, K::EaGet(ea))
}
pub fn ea_set(line: u32, ea: Ea, v: Inst) -> Res<Inst> {
    let v = v.want(1, "EA_SET", ea.ty)?;
    if ea.ty == FType::EnumEmpty {
        return Err("Setting opaque attribute is not allowed".into());
    }
    Ok(Inst::new(line, FType::Void, K::EaSet(ea, Box::new(v))))
}

/// 函数原型,调用时用。
pub struct Proto<'a> {
    pub id: u32,
    pub name: &'a str,
    pub args: &'a [FType],
    pub ret: FType,
}

pub fn call(line: u32, f: &Proto<'_>, mut args: Vec<Inst>) -> Res<Inst> {
    if args.len() != f.args.len() {
        return Err(format!(
            "Function '{}' expects {} arguments, got {} arguments",
            f.name,
            f.args.len(),
            args.len()
        ));
    }
    for (i, (a, t)) in args.iter_mut().zip(f.args).enumerate() {
        if a.ty != FType::Void && a.ty != *t && !a.promote(*t) {
            return Err(format!(
                "Argument {} of '{}' must be {}, got {}",
                i + 1,
                f.name,
                t.name(),
                a.ty.name()
            ));
        }
    }
    Ok(Inst::new(line, f.ret, K::Call(f.id, args)))
}

pub fn cond(line: u32, c: Inst, a: Block, b: Block) -> Res<Inst> {
    let c = c.want(1, "CONDITION", FType::Bool)?;
    let k = match c.as_const() {
        Some(Value::Bool(x)) => K::Block(if *x { a } else { b }),
        _ => K::If(Box::new(c), a, b),
    };
    Ok(Inst::new(line, FType::Void, k))
}

pub fn case(line: u32, mut c: Case) -> Inst {
    let k = match c.val.as_const() {
        Some(v) => {
            let hit = find_linear(&c.items, v).map(|i| c.branch[i]).or(c.other);
            K::Block(hit.map_or(Vec::new(), |i| std::mem::take(&mut c.blocks[i as usize])))
        }
        None => K::Case(Box::new(c)),
    };
    Inst::new(line, FType::Void, k)
}

/// `for` 的静态检查(`f_for_cycle`)。
pub fn for_check(list: &Inst, var: &str, var_ty: FType) -> Res<()> {
    if list.ty == FType::Void {
        return Err("Cannot infer type of FOR expression, please assign it to a variable".into());
    }
    let Some(el) = list.ty.element() else {
        return Err(format!(
            "Type {} is not iterable, can't be used in FOR",
            list.ty.name()
        ));
    };
    if el != var_ty {
        return Err(format!(
            "Loop variable '{var}' in FOR must be of type {}, got {}",
            el.name(),
            var_ty.name()
        ));
    }
    Ok(())
}

pub fn roa(line: u32, t: TableId, net: Inst, asn: Inst) -> Res<Inst> {
    let a = net.want(1, "ROA_CHECK_EXPLICIT", FType::Net)?;
    let b = asn.want(2, "ROA_CHECK_EXPLICIT", FType::Int)?;
    Ok(Inst::new(line, FType::EnumRoa, K::Roa(t, Box::new((a, b)))))
}
pub fn aspa(line: u32, t: TableId, path: Inst, up: Inst) -> Res<Inst> {
    let a = path.want(1, "ASPA_CHECK_EXPLICIT", FType::Path)?;
    let b = up.want(2, "ASPA_CHECK_EXPLICIT", FType::Bool)?;
    Ok(Inst::new(
        line,
        FType::EnumAspa,
        K::Aspa(t, Box::new((a, b))),
    ))
}
pub fn assert(line: u32, a: Inst, text: &str) -> Res<Inst> {
    let a = a.want(1, "ASSERT", FType::Bool)?;
    Ok(Inst::new(
        line,
        FType::Void,
        K::Assert(Box::new(a), text.into()),
    ))
}

#[derive(Clone, Copy)]
pub enum Method {
    Un(UnOp, FType),
    Bin(BinOp, FType, FType),
}

/// 某类型某名字的方法,次序同 BIRD(后登记的在前),报错时按这个次序列出期望类型。
pub fn methods(t: FType, name: &str) -> Vec<Method> {
    use FType as T;
    use Method::{Bin, Un};
    let list = |v: &[(BinOp, FType)]| v.iter().map(|(o, a)| Bin(*o, *a, t)).collect();
    let el = t.element();
    match (t, name) {
        (T::Net, "type") => vec![Un(UnOp::NetType, T::EnumNetType)],
        (T::Net, "src") => vec![Un(UnOp::Src, T::Net)],
        (T::Net, "dst") => vec![Un(UnOp::Dst, T::Net)],
        (T::Net, "maxlen") => vec![Un(UnOp::MaxLen, T::Int)],
        (T::Net, "asn") => vec![Un(UnOp::NetAsn, T::Int)],
        (T::Net, "ip") => vec![Un(UnOp::NetIp, T::Ip)],
        (T::Net, "rd") => vec![Un(UnOp::NetRd, T::Rd)],
        (T::Net, "len") => vec![Un(UnOp::Len, T::Int)],
        (T::Ip, "is_v4") => vec![Un(UnOp::IsV4, T::Bool)],
        (T::Ip, "mask") => vec![Bin(BinOp::IpMask, T::Int, T::Ip)],
        (T::Path, "first") => vec![Un(UnOp::First, T::Int)],
        (T::Path, "last") => vec![Un(UnOp::Last, T::Int)],
        (T::Path, "last_nonaggregated") => vec![Un(UnOp::LastNonaggregated, T::Int)],
        (T::Pair, "asn") => vec![Un(UnOp::PairAsn, T::Int)],
        (T::Pair, "data") => vec![Un(UnOp::PairData, T::Int)],
        (T::Lc, "asn") => vec![Un(UnOp::LcAsn, T::Int)],
        (T::Lc, "data1") => vec![Un(UnOp::LcData1, T::Int)],
        (T::Lc, "data2") => vec![Un(UnOp::LcData2, T::Int)],
        (T::Path | T::Clist | T::Eclist | T::Lclist, "empty") => vec![Un(UnOp::Empty, t)],
        (T::Path | T::Clist | T::Eclist | T::Lclist, "len") => vec![Un(UnOp::Len, T::Int)],
        (T::Clist | T::Eclist | T::Lclist, "min") => vec![Un(UnOp::Min, el.unwrap_or(t))],
        (T::Clist | T::Eclist | T::Lclist, "max") => vec![Un(UnOp::Max, el.unwrap_or(t))],
        (T::Path, "prepend") => list(&[(BinOp::PathPrepend, T::Int)]),
        (T::Path, "delete") => list(&[(BinOp::PathDelete, T::Set), (BinOp::PathDelete, T::Int)]),
        (T::Path, "filter") => list(&[(BinOp::PathFilter, T::Set)]),
        (T::Clist, "add" | "delete") => {
            let (op, set) = if name == "add" {
                (BinOp::ListAdd, false)
            } else {
                (BinOp::ListDelete, true)
            };
            [T::Set, T::Clist, T::Quad, T::Ip, T::Int, T::Pair]
                .into_iter()
                .filter(|a| set || *a != T::Set)
                .map(|a| Bin(op, a, t))
                .collect()
        }
        (T::Eclist | T::Lclist, "add") => {
            list(&[(BinOp::ListAdd, t), (BinOp::ListAdd, el.unwrap_or(t))])
        }
        (T::Eclist | T::Lclist, "delete") => list(&[
            (BinOp::ListDelete, T::Set),
            (BinOp::ListDelete, t),
            (BinOp::ListDelete, el.unwrap_or(t)),
        ]),
        (T::Clist | T::Eclist | T::Lclist, "filter") => {
            list(&[(BinOp::ListFilter, T::Set), (BinOp::ListFilter, t)])
        }
        _ => vec![],
    }
}

/// `f_dispatch_method()`。`skip` 为 1 表示 `x.m(…)` 写法(报错时参数从 1 数起)。
pub fn dispatch(
    line: u32,
    mname: &str,
    ms: &[Method],
    obj: Inst,
    mut args: Vec<Inst>,
    skip: usize,
) -> Res<Inst> {
    for m in ms {
        match (m, args.len()) {
            (Method::Un(op, t), 0) => return un(line, *op, *t, obj),
            (Method::Bin(op, want, t), 1) if args[0].ty == *want || args[0].promote(*want) => {
                return bin(line, *op, *t, obj, args.remove(0));
            }
            _ => {}
        }
    }
    // 只有两种情况:参数个数不对,或者唯一的参数类型不对
    let wants: Vec<&str> = ms
        .iter()
        .filter_map(|m| match m {
            Method::Bin(_, w, _) if args.len() <= 1 => Some(w.name()),
            _ => None,
        })
        .collect();
    let (pos, want, got) = if wants.is_empty() {
        let used = matches!(ms.first(), Some(Method::Bin(..))) as usize;
        (1 + used, "none".to_string(), args.get(used).map(|a| a.ty))
    } else {
        (1, wants.join(" / "), args.first().map(|a| a.ty))
    };
    let pos = pos + 1 - skip;
    match got {
        Some(FType::Void) => Err(format!(
            "Cannot infer type of argument {pos} of '{mname}', please assign it to a variable"
        )),
        got => Err(format!(
            "Argument {pos} of '{mname}' expected {want}, got {}",
            got.map_or("none", |t| t.name())
        )),
    }
}

/// 解析期求值(`cf_eval`)。
pub fn eval(env: &exec::Eval<'_>, i: Inst) -> Res<Value<'static>> {
    match i.k {
        K::Const(v) => Ok(v),
        _ => env.eval(i),
    }
}
