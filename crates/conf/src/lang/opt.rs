//! 解析完之后对字节码的整理:小函数内联,常量参数顺势算掉。
//!
//! 真实配置里满是 `function tagged(int n) -> bool { return (X, 1, n) ~ bgp_large_community; }`
//! 这样的一行函数,每条路由要调几十次。内联后省掉调用,参数是常量时整段只剩一条指令。
//!
//! 只做不改变结果的事:出错的行号照旧(行号跟着指令走),会出错的运算不提前算;
//! 重配置比较仍按被调函数的名字和内容来(`Unit::inlined`)。唯一的差别是执行的指令变少。

use super::inst::{BinOp, UnOp};
use super::ops;
use super::program::{CaseTable, Op, Program, Unit};
use super::value::Value;
use std::sync::Arc;

/// 被内联的函数最多多少条指令,调用者最多长到多少条。
const MAX_CALLEE: usize = 320;
const MAX_CODE: usize = 6000;
/// 槽号是一个字节,留些余量。
const MAX_SLOTS: u32 = 240;

/// 整理全部代码。函数总是先于用到它的地方定义,所以按次序来,被调的已经整理过。
pub(super) fn run(p: &mut Program) {
    for i in 0..p.units.len() {
        let mut e = Edit::new(&p.units[i]);
        let inlined = e.inline(p, i);
        let folded = e.fold();
        if inlined || folded {
            p.units[i] = Arc::new(e.finish(&p.units[i]));
        }
    }
}

struct Edit {
    code: Vec<Op>,
    lines: Vec<u32>,
    consts: Vec<Value<'static>>,
    cases: Vec<CaseTable>,
    masks: Vec<Vec<Option<super::MaskPart>>>,
    slots: u32,
    inlined: Vec<u32>,
}

/// 跳转目标。
fn target(op: &mut Op) -> Option<&mut u32> {
    match op {
        Op::AndJump(t) | Op::OrJump(t) | Op::Jump(t) | Op::JumpIfNot(t) => Some(t),
        _ => None,
    }
}

impl Edit {
    fn new(u: &Unit) -> Self {
        Edit {
            code: u.code.to_vec(),
            lines: u.lines.to_vec(),
            consts: u.consts.to_vec(),
            cases: u.cases.to_vec(),
            masks: u.masks.to_vec(),
            slots: u.slots,
            inlined: u.inlined.to_vec(),
        }
    }
    fn finish(self, old: &Unit) -> Unit {
        Unit {
            name: old.name.clone(),
            args: old.args.clone(),
            ret: old.ret,
            code: self.code.into(),
            lines: self.lines.into(),
            consts: self.consts.into(),
            cases: self.cases.into(),
            masks: self.masks.into(),
            slots: self.slots,
            inlined: self.inlined.into(),
        }
    }
    fn konst(&mut self, v: &Value<'static>) -> u32 {
        let big = matches!(v, Value::Set(_) | Value::PrefixSet(_));
        let same = |x: &Value<'static>| match (x, v) {
            // 大集合只认同一块内存,不逐项比
            (Value::Set(a), Value::Set(b)) => std::ptr::eq(&**a, &**b),
            (Value::PrefixSet(a), Value::PrefixSet(b)) => std::ptr::eq(&**a, &**b),
            _ => !big && x.identical(v) && x.is_undefined() == v.is_undefined(),
        };
        if let Some(i) = self.consts.iter().position(same) {
            return i as u32;
        }
        self.consts.push(v.clone());
        self.consts.len() as u32 - 1
    }

    /// 能内联的函数:不循环、不再调别的函数(能内联的都已经内联进去了)、栈上不留东西。
    fn fits(&self, u: &Unit) -> bool {
        u.code.len() <= MAX_CALLEE
            && self.code.len() + u.code.len() <= MAX_CODE
            && self.slots + u.slots <= MAX_SLOTS
            && matches!(u.code.last(), Some(Op::Return))
            && !u
                .code
                .iter()
                .any(|o| matches!(o, Op::Call(_) | Op::ForInit(_) | Op::Assert(_)))
    }

    fn inline(&mut self, p: &Program, me: usize) -> bool {
        // 每次都接在原有的槽后面;前后两次调用不会同时在用,可以共用同一段
        let base = self.slots;
        let mut most = 0;
        let (mut code, mut lines) = (Vec::new(), Vec::new());
        // 原来第 i 条现在从哪里开始
        let mut moved = Vec::with_capacity(self.code.len() + 1);
        let mut own_jumps = Vec::new();
        let old = std::mem::take(&mut self.code);
        let mut grown = old.len();
        for (at, op) in old.iter().enumerate() {
            moved.push(code.len() as u32);
            let callee = match op {
                Op::Call(f) if (*f as usize) < me => Some((*f, p.units[*f as usize].clone())),
                _ => None,
            };
            let ok = callee.filter(|(_, u)| self.fits(u) && grown + u.code.len() <= MAX_CODE);
            let Some((f, u)) = ok else {
                let mut op = *op;
                if target(&mut op).is_some() {
                    own_jumps.push(code.len());
                }
                code.push(op);
                lines.push(self.lines[at]);
                continue;
            };
            grown += u.code.len();
            most = most.max(u.slots);
            if !self.inlined.contains(&f) {
                self.inlined.push(f);
            }
            // 参数从栈上放进槽里,最后一个在栈顶
            for (i, _) in u.args.iter().enumerate().rev() {
                code.push(Op::Store((base + i as u32) as u8));
                lines.push(self.lines[at]);
            }
            let start = code.len() as u32;
            let end = start + u.code.len() as u32 - 1;
            let consts: Vec<u32> = u.consts.iter().map(|c| self.konst(c)).collect();
            let c = |i: u32| consts[i as usize];
            let v = |s: u8| (base + s as u32) as u8;
            let (cases, masks) = (self.cases.len() as u32, self.masks.len() as u32);
            for t in &u.cases {
                self.cases.push(CaseTable {
                    set: t.set.clone(),
                    // 负数留给下面区分:内联进来的目标已经是新位置
                    target: t.target.iter().map(|x| NEW | (start + x)).collect(),
                    other: NEW | (start + t.other),
                });
            }
            self.masks.extend(u.masks.iter().cloned());
            // 最后那条返回不用跳,结果已经在栈顶
            for (i, op) in u.code[..u.code.len() - 1].iter().enumerate() {
                let op = match *op {
                    Op::Const(i) => Op::Const(c(i)),
                    Op::VarGet(s) => Op::VarGet(v(s)),
                    Op::VarSet(s, t) => Op::VarSet(v(s), t),
                    Op::VarInit0(s, t) => Op::VarInit0(v(s), t),
                    Op::Store(s) => Op::Store(v(s)),
                    Op::EqC(i) => Op::EqC(c(i)),
                    Op::NeqC(i) => Op::NeqC(c(i)),
                    Op::MatchC(i) => Op::MatchC(c(i)),
                    Op::InC(i) => Op::InC(c(i)),
                    Op::NetIn(i) => Op::NetIn(c(i)),
                    Op::NetEq(i) => Op::NetEq(c(i)),
                    Op::EaIn(e, i) => Op::EaIn(e, c(i)),
                    Op::EaMatch(e, i) => Op::EaMatch(e, c(i)),
                    Op::PathMask(i) => Op::PathMask(masks + i),
                    Op::Case(i) => Op::Case(cases + i),
                    Op::AndJump(t) => Op::AndJump(start + t),
                    Op::OrJump(t) => Op::OrJump(start + t),
                    Op::Jump(t) => Op::Jump(start + t),
                    Op::JumpIfNot(t) => Op::JumpIfNot(start + t),
                    Op::Return => Op::Jump(end),
                    op => op,
                };
                code.push(op);
                lines.push(u.lines[i]);
            }
        }
        moved.push(code.len() as u32);
        for j in own_jumps {
            if let Some(t) = target(&mut code[j]) {
                *t = moved[*t as usize];
            }
        }
        for t in &mut self.cases {
            let fix = |x: &mut u32| {
                *x = if *x & NEW != 0 {
                    *x & !NEW
                } else {
                    moved[*x as usize]
                }
            };
            t.target.iter_mut().for_each(fix);
            fix(&mut t.other);
        }
        let changed = most > 0 || code.len() != old.len();
        self.code = code;
        self.lines = lines;
        self.slots = base + most;
        changed
    }

    /// 反复折叠到没有可做的为止。
    fn fold(&mut self) -> bool {
        let mut any = false;
        while self.fold_once() {
            any = true;
        }
        any
    }

    fn fold_once(&mut self) -> bool {
        let n = self.code.len();
        let mut entry = vec![false; n + 1];
        for op in &mut self.code {
            if let Some(t) = target(op) {
                entry[*t as usize] = true;
            }
        }
        for t in &self.cases {
            for x in t.target.iter().chain([&t.other]) {
                entry[*x as usize] = true;
            }
        }
        let mut dead = vec![false; n];
        let mut changed = false;
        // 参数槽被几次内联共用,按"最近一次存"来看:从存的地方往后,直到下一次存同一个槽
        for i in 1..n {
            let Op::Store(s) = self.code[i] else { continue };
            let (Op::Const(c), false) = (self.code[i - 1], entry[i]) else {
                continue;
            };
            let next = (i + 1..n)
                .find(|&j| {
                    matches!(self.code[j], Op::Store(x) | Op::VarSet(x, _) | Op::VarInit0(x, _) if x == s)
                })
                .unwrap_or(n);
            // 函数体里自己又给参数赋值的不动
            if matches!(self.code.get(next), Some(Op::VarSet(..) | Op::VarInit0(..))) {
                continue;
            }
            for op in &mut self.code[i + 1..next] {
                if matches!(op, Op::VarGet(x) if *x == s) {
                    *op = Op::Const(c);
                }
            }
            (dead[i - 1], dead[i]) = (true, true);
            changed = true;
        }
        if !changed {
            changed = self.peephole(&entry, &mut dead);
        }
        if changed {
            self.sweep(&dead);
        }
        changed
    }

    /// 相邻几条都是常量运算的算掉。中间有别的入口的不动。
    fn peephole(&mut self, entry: &[bool], dead: &mut [bool]) -> bool {
        let mut changed = false;
        let n = self.code.len();
        let mut i = 0;
        while i < n {
            // 从 i 开始连续 k 条之间没有入口
            let free = |k: usize| i + k <= n && !entry[i + 1..i + k].iter().any(|e| *e);
            let val = |c: u32| self.consts[c as usize].clone();
            let at = |k: usize| self.code.get(i + k).copied();
            // (结果, 用掉几条):结果放在最后一条的位置,行号随之
            let found = match (at(0), at(1), at(2), at(3)) {
                (Some(Op::Const(a)), Some(Op::Const(b)), Some(Op::Const(c)), Some(Op::Lc))
                    if free(4) =>
                {
                    match (val(a), val(b), val(c)) {
                        (Value::Int(a), Value::Int(b), Value::Int(c)) => {
                            Some((Op::Const(self.konst(&Value::Lc([a, b, c]))), 4))
                        }
                        _ => None,
                    }
                }
                (Some(Op::Const(a)), Some(Op::EaGet(e)), Some(Op::Bin(BinOp::Match)), _)
                    if free(3) =>
                {
                    Some((Op::EaIn(e, a), 3))
                }
                (Some(Op::Const(a)), Some(Op::Const(b)), Some(Op::Bin(op)), _) if free(3) => {
                    // 会出错的留到执行时再出错
                    let v = ops::bin(op, &val(a), &val(b)).ok();
                    v.map(|v| (Op::Const(self.konst(&v.into_owned())), 3))
                }
                (Some(Op::Const(a)), Some(Op::EqC(b)), ..) if free(2) => {
                    let v = Value::Bool(val(a).same(&val(b)));
                    Some((Op::Const(self.konst(&v)), 2))
                }
                (Some(Op::Const(a)), Some(Op::NeqC(b)), ..) if free(2) => {
                    let v = Value::Bool(!val(a).same(&val(b)));
                    Some((Op::Const(self.konst(&v)), 2))
                }
                (Some(Op::Const(a)), Some(Op::Un(UnOp::Not)), ..) if free(2) => match val(a) {
                    Value::Bool(x) => Some((Op::Const(self.konst(&Value::Bool(!x))), 2)),
                    _ => None,
                },
                (Some(Op::Const(a)), Some(Op::JumpIfNot(t)), ..) if free(2) => match val(a) {
                    Value::Bool(false) => Some((Op::Jump(t), 2)),
                    // 不跳:跳到下一条,由下面一条规则去掉
                    Value::Bool(true) => Some((Op::Jump(i as u32 + 2), 2)),
                    _ => None,
                },
                (Some(Op::Const(_)), Some(Op::Pop), ..) if free(2) => {
                    Some((Op::Jump(i as u32 + 2), 2))
                }
                (Some(Op::Jump(t)), ..)
                    if t as usize == i + 1
                        && !(i > 0 && matches!(self.code[i - 1], Op::ForNext(_))) =>
                {
                    dead[i] = true;
                    changed = true;
                    None
                }
                _ => None,
            };
            match found {
                Some((op, k)) => {
                    dead[i..i + k - 1].fill(true);
                    self.code[i + k - 1] = op;
                    changed = true;
                    i += k;
                }
                None => i += 1,
            }
        }
        changed
    }

    /// 去掉标了的指令,跳转跟着改。跳到被去掉的指令上的,落到它后面第一条留下的。
    fn sweep(&mut self, dead: &[bool]) {
        let mut to = Vec::with_capacity(dead.len() + 1);
        let mut k = 0u32;
        for d in dead {
            to.push(k);
            k += !d as u32;
        }
        to.push(k);
        let mut keep = dead.iter().map(|d| !d);
        self.code.retain(|_| keep.next().unwrap_or(true));
        let mut keep = dead.iter().map(|d| !d);
        self.lines.retain(|_| keep.next().unwrap_or(true));
        for op in &mut self.code {
            if let Some(t) = target(op) {
                *t = to[*t as usize];
            }
        }
        for t in &mut self.cases {
            for x in t.target.iter_mut().chain([&mut t.other]) {
                *x = to[*x as usize];
            }
        }
    }
}

/// 标记"已经是新位置"的跳转目标。
const NEW: u32 = 1 << 31;
