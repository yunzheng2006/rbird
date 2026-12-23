//! 字节码。每个函数、过滤器编译成一段 [`Unit`],在 [`super::exec`] 里用自己的栈执行,
//! 不占线程栈,所以递归深度可控。

use super::inst::{mask_item, mask_push, BinOp, Block, Case, Ea, Inst, PmElem, Sa, UnOp, K};
use super::set::Set;
use super::value::{FType, PathMask, Value};
use rbird_core::{FilterId, ProtoId, TableId, Verdict};
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Op {
    Const(u32),
    Pop,
    VarGet(u8),
    /// 检查类型后存入。
    VarSet(u8, FType),
    VarInit0(u8, FType),
    Bin(BinOp),
    Un(UnOp),
    /// 右边是常量的比较与匹配。
    EqC(u32),
    NeqC(u32),
    MatchC(u32),
    /// `常量 ~ 栈顶`
    InC(u32),
    /// `net ~ 前缀集合常量`
    NetIn(u32),
    Lc,
    PathMask(u32),
    /// 栈顶为假就跳走并留下它,否则弹掉(`&&`);`OrJump` 相反。
    AndJump(u32),
    OrJump(u32),
    Jump(u32),
    /// 弹出布尔值,为假时跳。
    JumpIfNot(u32),
    SaGet(Sa),
    SaSet(Sa),
    EaGet(Ea),
    EaSet(Ea),
    EaUnset(Ea),
    Call(u32),
    Return,
    Die(Verdict),
    Case(u32),
    ForInit(u8),
    /// 还有元素就取出来并跳过下一条指令。
    ForNext(u8),
    Print,
    Flush,
    RoaImplicit(TableId),
    Roa(TableId),
    Aspa(TableId),
    Assert(u32),
}

#[derive(PartialEq, Debug)]
pub(super) struct CaseTable {
    pub set: Set,
    pub target: Box<[u32]>,
    pub other: u32,
}

/// 一段代码。
#[derive(Default)]
pub struct Unit {
    /// 函数或过滤器的名字;匿名的为 `None`。
    pub name: Option<Arc<str>>,
    pub args: Vec<FType>,
    /// 返回类型;推不出来时是 `Void`。
    pub ret: FType,
    pub(super) code: Box<[Op]>,
    /// 每条指令的行号。
    pub(super) lines: Box<[u32]>,
    pub(super) consts: Box<[Value<'static>]>,
    pub(super) cases: Box<[CaseTable]>,
    pub(super) masks: Box<[Vec<Option<super::MaskPart>>]>,
    /// 参数加局部变量要多少个槽。
    pub(super) slots: u32,
}

#[derive(Clone, Copy)]
pub struct Filter {
    /// [`Program::units`] 的下标。
    pub(super) unit: u32,
    /// 静态路由后面的语句:走完就算成功,结果不影响改动。
    pub is_cmds: bool,
}

/// 一份配置里的全部代码,建好后只读,多线程共用。
#[derive(Default, Clone)]
pub struct Program {
    pub units: Vec<Arc<Unit>>,
    pub filters: Vec<Filter>,
    pub(crate) proto_names: Vec<Option<Arc<str>>>,
    pub(crate) table_names: Vec<Option<Arc<str>>>,
    /// ROA 表的地址族(按表编号),`true` 为 IPv6。
    pub(crate) roa_v6: Vec<Option<bool>>,
}

/// 保留的前两个编号是 ACCEPT 与 REJECT。
const RESERVED: u32 = 2;

impl Program {
    pub(crate) fn add_filter(&mut self, unit: Unit, is_cmds: bool) -> FilterId {
        self.units.push(Arc::new(unit));
        self.filters.push(Filter {
            unit: self.units.len() as u32 - 1,
            is_cmds,
        });
        FilterId(self.filters.len() as u32 - 1 + RESERVED)
    }
    pub fn filter(&self, id: FilterId) -> Option<(&Filter, &Unit)> {
        let f = self.filters.get(id.0.checked_sub(RESERVED)? as usize)?;
        Some((f, &**self.units.get(f.unit as usize)?))
    }
    pub(super) fn proto_name(&self, id: ProtoId) -> Option<&Arc<str>> {
        self.proto_names.get(id.index())?.as_ref()
    }
    fn table_name(&self, t: TableId) -> Option<&Arc<str>> {
        self.table_names.get(t.index())?.as_ref()
    }

    /// 两段代码是否等价。引用别的函数、表按名字比;被调函数的变化会传上来。
    /// `seen` 记录正在比的函数对,防止递归函数绕圈。
    fn unit_same(&self, a: u32, o: &Program, b: u32, seen: &mut Vec<(u32, u32)>) -> bool {
        if seen.contains(&(a, b)) {
            return true;
        }
        let (Some(x), Some(y)) = (self.units.get(a as usize), o.units.get(b as usize)) else {
            return false;
        };
        if x.name != y.name || !x.same_shape(y) {
            return false;
        }
        seen.push((a, b));
        x.code.iter().zip(y.code.iter()).all(|(p, q)| match (p, q) {
            (Op::Call(f), Op::Call(g)) => self.unit_same(*f, o, *g, seen),
            (Op::RoaImplicit(t), Op::RoaImplicit(u))
            | (Op::Roa(t), Op::Roa(u))
            | (Op::Aspa(t), Op::Aspa(u)) => self.table_name(*t) == o.table_name(*u),
            _ => p == q,
        })
    }

    /// `filter_same()`:重配置时两个过滤器等价就不用重载路由。
    pub fn filter_same(&self, a: FilterId, o: &Program, b: FilterId) -> bool {
        if a.0 < RESERVED || b.0 < RESERVED {
            return a == b;
        }
        match (self.filter(a), o.filter(b)) {
            (Some((f, _)), Some((g, _))) => {
                f.is_cmds == g.is_cmds && self.unit_same(f.unit, o, g.unit, &mut Vec::new())
            }
            _ => false,
        }
    }
    /// 比较两个函数的内容,不看名字(`bt_test_same`)。
    #[doc(hidden)]
    pub fn body_same(&self, a: u32, b: u32) -> bool {
        match (self.units.get(a as usize), self.units.get(b as usize)) {
            (Some(x), Some(y)) => x.same_shape(y) && x.code == y.code,
            _ => false,
        }
    }

    /// 一条路由最多要算多少工作量(见 `exec::MAX_STEPS`),每个列表都按占满 `n` 字节的
    /// 报文估。只会偏高:所有分支都当作会走到,类型不明的操作数都当作最长的列表。
    /// 有循环、递归时给不出,返回 `None`。用来核对执行上限不会误伤正在用的配置。
    #[doc(hidden)]
    pub fn worst_steps(&self, id: FilterId, n: u64) -> Option<u64> {
        let (f, _) = self.filter(id)?;
        self.worst_unit(f.unit, n, &mut vec![None; self.units.len()])
    }
    /// `memo`:`None` 没算过,`Some(None)` 正在算(再遇到就是递归)或给不出。
    fn worst_unit(&self, at: u32, n: u64, memo: &mut Vec<Option<Option<u64>>>) -> Option<u64> {
        if let Some(v) = memo[at as usize] {
            return v;
        }
        memo[at as usize] = Some(None);
        let u = &self.units[at as usize];
        let mut sum = 0u64;
        let mut prev = None;
        for op in &u.code {
            // 刚压栈的操作数确定是标量
            let scalar = match prev.replace(op) {
                Some(Op::SaGet(_) | Op::Un(_) | Op::Lc) => true,
                Some(Op::EaGet(e)) => matches!(e.ty, FType::Int | FType::Ip),
                Some(Op::Const(i)) => matches!(
                    u.consts[*i as usize],
                    Value::Int(_) | Value::Ip(_) | Value::Pair(_) | Value::Enum(..)
                ),
                _ => false,
            };
            sum += 1 + match op {
                Op::ForInit(_) => return None,
                Op::Call(g) => self.worst_unit(*g, n, memo)?,
                Op::EqC(i) | Op::NeqC(i) | Op::MatchC(i) | Op::InC(i) => {
                    // 一个元素:ASN、团体 4 字节,扩展团体 8 字节,大团体 12 字节
                    match &u.consts[*i as usize] {
                        Value::PathMask(m) => n / 4 * m.len() as u64,
                        Value::PrefixSet(_) => 0,
                        Value::Lclist(_) => n / 12,
                        Value::Eclist(_) => n / 8,
                        Value::Set(_) | Value::Path(_) | Value::Clist(_) => n / 4,
                        // 标量 ~ 列表
                        Value::Lc(_) if matches!(op, Op::InC(_)) => n / 12,
                        Value::Ec(_) if matches!(op, Op::InC(_)) => n / 8,
                        _ if matches!(op, Op::InC(_)) => n / 4,
                        _ => 0,
                    }
                }
                Op::Bin(BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Pair) => 0,
                Op::Print => n / 4 * super::exec::FORMAT_COST as u64,
                Op::Un(UnOp::Not | UnOp::NetType) => 0,
                Op::Un(_) if scalar => 0,
                // 两边类型必须相同,右边是标量左边就是
                Op::Bin(BinOp::Lt | BinOp::Lte | BinOp::Eq | BinOp::Neq) if scalar => 0,
                Op::Bin(BinOp::PathPrepend) => n / 4 / super::exec::COPY_DISCOUNT as u64,
                Op::Un(UnOp::Format) => n / 4 * super::exec::FORMAT_COST as u64,
                Op::Bin(_) | Op::Un(_) | Op::RoaImplicit(_) | Op::Aspa(_) => n / 4,
                _ => 0,
            };
        }
        memo[at as usize] = Some(Some(sum));
        Some(sum)
    }

    /// 过滤器(含它调用的函数)用到的 ROA 表,供 `rpki reload` 订阅。
    pub fn roa_tables(&self, id: FilterId) -> Vec<TableId> {
        let mut out = Vec::new();
        let Some((f, _)) = self.filter(id) else {
            return out;
        };
        let mut todo = vec![f.unit];
        let mut seen = vec![false; self.units.len()];
        while let Some(u) = todo.pop() {
            if std::mem::replace(&mut seen[u as usize], true) {
                continue;
            }
            for op in &self.units[u as usize].code {
                match op {
                    Op::Call(g) => todo.push(*g),
                    Op::RoaImplicit(t) | Op::Roa(t) | Op::Aspa(t) if !out.contains(t) => {
                        out.push(*t)
                    }
                    _ => {}
                }
            }
        }
        out
    }
}

impl Unit {
    /// 除了函数调用与表引用以外全部相同。
    fn same_shape(&self, o: &Unit) -> bool {
        self.args == o.args
            && self.slots == o.slots
            && self.code.len() == o.code.len()
            && self.consts == o.consts
            && self.cases == o.cases
            && self.masks == o.masks
    }

    /// 只有原型、还没有代码的函数:先登记,函数体里才能递归调用。
    pub(crate) fn stub(name: Arc<str>, args: Vec<FType>, ret: FType) -> Unit {
        Unit {
            name: Some(name),
            args,
            ret,
            ..Unit::default()
        }
    }

    pub(crate) fn compile(
        name: Option<Arc<str>>,
        args: Vec<FType>,
        ret: FType,
        slots: u32,
        is_filter: bool,
        body: Block,
    ) -> Unit {
        let mut g = Gen::default();
        g.block(body);
        if !is_filter {
            // 函数走到末尾:返回未定义值
            let c = g.konst(Value::Void);
            g.emit(Op::Const(c));
            g.emit(Op::Return);
        }
        Unit {
            name,
            args,
            ret,
            code: g.code.into(),
            lines: g.lines.into(),
            consts: g.consts.into(),
            cases: g.cases.into(),
            masks: g.masks.into(),
            slots,
        }
    }
    /// 编译单个表达式,结果留在栈上返回。
    pub(super) fn expr(i: Inst) -> Unit {
        let ret = i.ty;
        let mut g = Gen::default();
        g.inst(i);
        g.emit(Op::Return);
        Unit {
            ret,
            code: g.code.into(),
            lines: g.lines.into(),
            consts: g.consts.into(),
            cases: g.cases.into(),
            masks: g.masks.into(),
            ..Unit::default()
        }
    }
}

#[derive(Default)]
struct Gen {
    code: Vec<Op>,
    lines: Vec<u32>,
    line: u32,
    consts: Vec<Value<'static>>,
    cases: Vec<CaseTable>,
    masks: Vec<Vec<Option<super::MaskPart>>>,
}

impl Gen {
    fn emit(&mut self, op: Op) -> usize {
        self.code.push(op);
        self.lines.push(self.line);
        self.code.len() - 1
    }
    fn here(&self) -> u32 {
        self.code.len() as u32
    }
    /// 把第 `at` 条跳转的目标改成当前位置。
    fn patch(&mut self, at: usize) {
        let to = self.here();
        match &mut self.code[at] {
            Op::Jump(t) | Op::JumpIfNot(t) | Op::AndJump(t) | Op::OrJump(t) => *t = to,
            _ => {}
        }
    }
    fn konst(&mut self, v: Value<'static>) -> u32 {
        // 短常量合并,省得同一个团体存几十份
        let small = !matches!(v, Value::Set(_) | Value::PrefixSet(_));
        if small {
            if let Some(i) = self.consts.iter().position(|x| x.identical(&v)) {
                return i as u32;
            }
        }
        self.consts.push(v);
        self.consts.len() as u32 - 1
    }
    fn block(&mut self, b: Block) {
        for i in b {
            self.inst(i);
        }
    }

    fn bin(&mut self, op: BinOp, a: Inst, b: Inst) {
        let line = self.line;
        match (op, a.k, b.k) {
            (BinOp::Match, K::SaGet(Sa::Net), K::Const(v @ Value::PrefixSet(_))) => {
                let c = self.konst(v);
                self.emit(Op::NetIn(c));
            }
            (BinOp::Eq | BinOp::Neq | BinOp::Match, ak, K::Const(v)) => {
                self.inst(Inst { k: ak, ..a });
                self.line = line;
                let c = self.konst(v);
                self.emit(match op {
                    BinOp::Eq => Op::EqC(c),
                    BinOp::Neq => Op::NeqC(c),
                    _ => Op::MatchC(c),
                });
            }
            (BinOp::Match, K::Const(v), bk) => {
                self.inst(Inst { k: bk, ..b });
                self.line = line;
                let c = self.konst(v);
                self.emit(Op::InC(c));
            }
            (op, ak, bk) => {
                self.inst(Inst { k: ak, ..a });
                self.inst(Inst { k: bk, ..b });
                self.line = line;
                self.emit(Op::Bin(op));
            }
        }
    }

    fn case(&mut self, c: Case) {
        let line = self.line;
        self.inst(c.val);
        self.line = line;
        let at = self.cases.len();
        self.cases.push(CaseTable {
            set: Set::default(),
            target: Box::new([]),
            other: 0,
        });
        self.emit(Op::Case(at as u32));
        let mut start = Vec::with_capacity(c.blocks.len());
        let mut ends = Vec::with_capacity(c.blocks.len());
        for b in c.blocks {
            start.push(self.here());
            self.block(b);
            ends.push(self.emit(Op::Jump(0)));
        }
        let end = self.here();
        for e in ends {
            self.patch(e);
        }
        let (set, order) = Set::build(c.items);
        let of = |b: u32| start.get(b as usize).copied().unwrap_or(end);
        self.cases[at] = CaseTable {
            set,
            target: order.iter().map(|i| of(c.branch[*i as usize])).collect(),
            other: c.other.map_or(end, of),
        };
    }

    fn mask(&mut self, elems: Vec<PmElem>) {
        let mut parts = Vec::with_capacity(elems.len());
        for e in elems {
            match e {
                PmElem::Item(i) => parts.push(Some(i)),
                PmElem::Expr(x) => match x.as_const().map(mask_item) {
                    Some(Ok(i)) => parts.push(Some(i)),
                    _ => {
                        self.inst(x);
                        parts.push(None);
                    }
                },
            }
        }
        self.masks.push(parts);
    }

    fn inst(&mut self, i: Inst) {
        let line = i.line;
        self.line = line;
        match i.k {
            K::Const(v) => {
                let c = self.konst(v);
                self.emit(Op::Const(c));
            }
            K::VarGet(s) => {
                self.emit(Op::VarGet(s));
            }
            K::VarSet(s, t, v) => {
                self.inst(*v);
                self.line = line;
                self.emit(Op::VarSet(s, t));
            }
            K::VarInit0(s, t) => {
                self.emit(Op::VarInit0(s, t));
            }
            K::Bin(op, ab) => self.bin(op, ab.0, ab.1),
            K::Un(op, a) => {
                self.inst(*a);
                self.line = line;
                self.emit(Op::Un(op));
            }
            K::Logic(first, rest) => {
                self.inst(*first);
                // 每一步都是"左边整体的结果"决定要不要算下一项
                let mut skip = Vec::new();
                for (and, x) in rest {
                    self.line = line;
                    let at = self.emit(if and { Op::AndJump(0) } else { Op::OrJump(0) });
                    skip.push(at);
                    self.inst(x);
                    // 跳过这一项,接着看后面的运算
                    self.patch(at);
                }
                self.thread(&skip);
            }
            K::Lc(v) => {
                for x in *v {
                    self.inst(x);
                }
                self.line = line;
                self.emit(Op::Lc);
            }
            K::PathMask(e) => {
                self.mask(e);
                self.line = line;
                self.emit(Op::PathMask(self.masks.len() as u32 - 1));
            }
            K::SaGet(s) => {
                self.emit(Op::SaGet(s));
            }
            K::SaSet(s, v) => {
                self.inst(*v);
                self.line = line;
                self.emit(Op::SaSet(s));
            }
            K::EaGet(e) => {
                self.emit(Op::EaGet(e));
            }
            K::EaSet(e, v) => {
                self.inst(*v);
                self.line = line;
                self.emit(Op::EaSet(e));
            }
            K::EaUnset(e) => {
                self.emit(Op::EaUnset(e));
            }
            K::Call(f, args) => {
                for a in args {
                    self.inst(a);
                }
                self.line = line;
                self.emit(Op::Call(f));
            }
            K::Drop(v) => {
                self.inst(*v);
                self.line = line;
                self.emit(Op::Pop);
            }
            K::Block(b) => self.block(b),
            K::If(c, a, b) => {
                self.inst(*c);
                self.line = line;
                let j = self.emit(Op::JumpIfNot(0));
                self.block(a);
                if b.is_empty() {
                    self.patch(j);
                } else {
                    let e = self.emit(Op::Jump(0));
                    self.patch(j);
                    self.block(b);
                    self.patch(e);
                }
            }
            K::Case(c) => self.case(*c),
            K::For { slot, list, body } => {
                self.inst(*list);
                self.line = line;
                self.emit(Op::ForInit(slot));
                let top = self.here();
                self.emit(Op::ForNext(slot));
                let out = self.emit(Op::Jump(0));
                self.block(body);
                self.emit(Op::Jump(top));
                self.patch(out);
            }
            K::Return(v) => {
                self.inst(*v);
                self.line = line;
                self.emit(Op::Return);
            }
            K::Die(v) => {
                self.emit(Op::Die(v));
            }
            K::Print(v) => {
                self.inst(*v);
                self.line = line;
                self.emit(Op::Print);
            }
            K::Flush => {
                self.emit(Op::Flush);
            }
            K::RoaImplicit(t) => {
                self.emit(Op::RoaImplicit(t));
            }
            K::Roa(t, ab) => {
                self.inst(ab.0);
                self.inst(ab.1);
                self.line = line;
                self.emit(Op::Roa(t));
            }
            K::Aspa(t, ab) => {
                self.inst(ab.0);
                self.inst(ab.1);
                self.line = line;
                self.emit(Op::Aspa(t));
            }
            K::Assert(v, text) => {
                self.inst(*v);
                self.line = line;
                let c = self.konst(Value::Str(super::value::R::O(text)));
                self.emit(Op::Assert(c));
            }
        }
    }

    /// 跳转落在同类跳转上时直接跳到最终目标:`a || b || c` 中 `a` 为真就一步跳到末尾。
    fn thread(&mut self, jumps: &[usize]) {
        for &at in jumps.iter().rev() {
            let (or, to) = match self.code[at] {
                Op::OrJump(t) => (true, t),
                Op::AndJump(t) => (false, t),
                _ => continue,
            };
            let next = match self.code.get(to as usize) {
                Some(Op::OrJump(t)) if or => *t,
                Some(Op::AndJump(t)) if !or => *t,
                // 类别相反:值留在栈上,下一条必然不跳,落到它后面并弹掉;保持原样
                _ => to,
            };
            self.code[at] = if or {
                Op::OrJump(next)
            } else {
                Op::AndJump(next)
            };
        }
    }
}

/// 把模板和栈上的值合成路径掩码。
pub(super) fn build_mask<'v>(
    t: &[Option<super::MaskPart>],
    mut vals: impl Iterator<Item = &'v Value<'v>>,
) -> Result<PathMask, String> {
    let mut m = PathMask::with_capacity(t.len());
    for p in t {
        let it = match p {
            Some(i) => i.clone(),
            None => match vals.next() {
                Some(v) => mask_item(v)?,
                None => return Err("Stack underflow".into()),
            },
        };
        mask_push(&mut m, it)?;
    }
    Ok(m)
}
