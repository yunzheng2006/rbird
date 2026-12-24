//! 解析器:手写递归下降,边解析边做语义检查,次序与 BIRD 的语法动作一致
//! (很多检查依赖"解析到这里时"已经定义了什么)。
//!
//! 语法以 BIRD 2.17.5 的 `conf/confbase.Y`、`nest/config.Y`、`filter/config.Y`
//! 和各协议的 `config.Y` 为准。

mod bgp;
mod filter;
pub(crate) mod glob;
pub(crate) mod keywords;
pub(crate) mod lex;
mod ospf;
mod proto;
mod top;
pub use top::custom_attr_name;

use crate::cli::CliFilter;
use crate::config::*;
use crate::lang::env::{LogClass, Sink};
use crate::lang::exec::Eval;
use crate::lang::inst::{self, Ea, Inst};
use crate::lang::net::NetKind;
use crate::lang::program::{Program, Unit};
use crate::lang::value::{FType, Value};
use crate::sources::{Files, Sources};
use crate::{Config, ConfigError};
use lex::{Lexer, Tok};
use rbird_core::{FilterId, ProtoId, TableId};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

/// 符号的含义。`Debug` 不输出常量的内容(可能是口令)。
#[derive(Clone)]
pub enum Symbol {
    Proto(ProtoId),
    /// 模板没有编号,值是模板表里的序号。
    Template(u32),
    /// `Program::units` 的下标。
    Function(u32),
    Filter(FilterId),
    Table(TableId),
    Attr(Ea),
    Const(Value<'static>),
    /// 类型与槽号,只在过滤器内部出现。
    Var(FType, u8),
    MplsDomain(u32),
    MplsRange(u32, u32),
}

impl std::fmt::Debug for Symbol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Symbol::Const(v) => write!(f, "constant({})", v.ty().name()),
            s => f.write_str(s.class_name()),
        }
    }
}

/// 源码位置。
#[derive(Clone, Debug)]
pub struct Pos {
    pub file: Rc<str>,
    pub line: u32,
    pub col: u32,
}

impl Pos {
    pub fn err(&self, msg: impl Into<String>) -> ConfigError {
        ConfigError {
            file: self.file.to_string(),
            line: self.line,
            col: self.col,
            msg: msg.into(),
        }
    }
}

/// 系统错误的文字,去掉标准库附加的 `(os error N)`。
pub fn os_error(e: &std::io::Error) -> String {
    let s = e.to_string();
    match s.find(" (os error") {
        Some(i) => s[..i].to_string(),
        None => s,
    }
}

type PResult<T> = Result<T, ConfigError>;

/// 语句与表达式最多套多少层。解析在自己的大栈线程里做,这个深度是安全的。
const MAX_NEST: u32 = 3000;
/// 解析线程的栈。只是保留地址空间,用多少占多少。
const STACK: usize = 256 << 20;

#[derive(Default)]
struct Scope {
    names: HashMap<Arc<str>, Symbol>,
    slots: u32,
    /// 与外层共用同一个栈帧(`{ … }` 与 `for`);函数和过滤器自己的作用域不是。
    block: bool,
}

/// 正在解析的函数。
struct CurFn {
    unit: u32,
    name: Arc<str>,
}

/// 收集解析期求值时 `print` 的输出和运行时错误。
#[derive(Default)]
struct Messages(std::sync::Mutex<Vec<String>>);
impl Sink for Messages {
    fn log(&self, _: LogClass, msg: &str) {
        if let Ok(mut v) = self.0.lock() {
            v.push(msg.to_string());
        }
    }
}

pub(crate) struct Parser<'c> {
    lex: Lexer,
    tok: Option<Tok>,
    scopes: Vec<Scope>,
    prog: Program,
    msgs: Messages,
    cur_fn: Option<CurFn>,
    /// 当前语句开头的位置。
    stmt: Option<Pos>,
    /// 正在解析的函数 / 过滤器里给扩展属性赋值的地方,解析完归到那段代码名下。
    assigned: Vec<(rbird_core::AttrCode, Pos)>,
    /// 当前函数 / 过滤器用到的最大槽数。
    max_slots: u32,
    depth: u32,
    prev: Option<&'c Config>,
    /// 放行路由表不支持的类型,只给测试用。
    lenient: bool,
    /// 解析完不整理字节码,只给测试用。
    plain: bool,
    cfg: Config,
    /// 每张表的真实类型(测试时可能是 core 没有的)。
    kinds: HashMap<TableId, NetKind>,
    def_tables: HashMap<NetKind, TableId>,
    /// 本协议块里路由表不支持的静态路由(测试用)。
    pending_nets: Vec<(crate::lang::net::FNet, Vec<u32>)>,
    templates: Vec<proto::Raw>,
    raws: Vec<proto::Raw>,
    counters: HashMap<&'static str, u32>,
    /// 占用内核表的协议名(`krt_attached`)。
    krt_attached: HashMap<TableId, Arc<str>>,
    has_device: bool,
    defaults: Defaults,
    warnings: RefCell<Vec<Warning>>,
    used: [HashSet<u32>; 3],
}

/// 解析到当前位置时的默认调试标志。
#[derive(Default)]
struct Defaults {
    proto_debug: u32,
    channel_debug: u32,
    table_debug: u32,
    mrtdump: u32,
}

fn iso(fmt: &str) -> TimeFormat {
    TimeFormat {
        fmt1: fmt.into(),
        fmt2: None,
        limit: Duration::ZERO,
    }
}
fn iso_short(fmt: &str) -> TimeFormat {
    TimeFormat {
        fmt1: fmt.into(),
        fmt2: Some("%F".into()),
        limit: Duration::from_secs(20 * 3600),
    }
}

fn empty_config(file: &str) -> Config {
    Config {
        file_name: file.into(),
        router_id: None,
        router_id_from: None,
        hostname: None,
        gr_wait: 240,
        tables: Vec::new(),
        protos: Vec::new(),
        logs: Vec::new(),
        clis: Vec::new(),
        timeformat: TimeFormats {
            route: iso_short("%T.%3f"),
            protocol: iso_short("%T.%3f"),
            base: iso("%F %T.%3f"),
            log: iso("%F %T.%3f"),
        },
        mrtdump_file: None,
        cli_debug: 0,
        latency_debug: false,
        latency_limit: Duration::from_secs(1),
        watchdog_warning: Duration::from_secs(5),
        watchdog_timeout: 0,
        mpls_domains: Vec::new(),
        program: Arc::default(),
        warnings: Vec::new(),
        messages: Vec::new(),
        symbols: Arc::default(),
        symbol_order: Vec::new(),
        sources: Sources::default(),
        ids: Ids::default(),
        tests: Default::default(),
    }
}

/// 在大栈线程里跑,免得嵌套深的配置撑爆调用者的栈。
fn big_stack<T: Send>(f: impl FnOnce() -> T + Send) -> std::io::Result<T> {
    std::thread::scope(|s| {
        let t = std::thread::Builder::new()
            .name("config".into())
            .stack_size(STACK)
            .spawn_scoped(s, f)?;
        t.join()
            .map_err(|_| std::io::Error::other("configuration parser crashed"))
    })
}

fn plain_err(msg: String) -> ConfigError {
    ConfigError {
        file: String::new(),
        line: 0,
        col: 0,
        msg,
    }
}

pub fn parse_file(path: &Path, prev: Option<&Config>, lenient: bool) -> PResult<Config> {
    parse_main(Files::disk(path), prev, lenient)
}

pub fn parse_sources(s: &Sources, prev: Option<&Config>) -> PResult<Config> {
    parse_main(Files::archive(s), prev, false)
}

fn parse_main(mut files: Files, prev: Option<&Config>, lenient: bool) -> PResult<Config> {
    let path = files.got.main.clone();
    let name = path.to_string_lossy().into_owned();
    let text = files.read(&path).map_err(|e| {
        plain_err(format!(
            "Unable to open configuration file {name}: {}",
            os_error(&e)
        ))
    })?;
    run(&name, text, files, prev, lenient)
}

pub fn parse_text(
    name: &str,
    text: Vec<u8>,
    prev: Option<&Config>,
    lenient: bool,
) -> PResult<Config> {
    let path = Path::new(name);
    let text: Arc<[u8]> = text.into();
    let mut files = Files::disk(path);
    files.put(path, text.clone());
    run(name, text, files, prev, lenient)
}

pub fn parse_plain(name: &str, text: &str) -> PResult<Config> {
    let files = Files::disk(Path::new(name));
    big_stack(|| {
        let mut p = Parser::new(name, text.as_bytes().into(), files, None, false);
        p.plain = true;
        p.config()
    })
    .unwrap_or_else(|e| Err(plain_err(e.to_string())))
}

fn run(
    name: &str,
    text: Arc<[u8]>,
    files: Files,
    prev: Option<&Config>,
    lenient: bool,
) -> PResult<Config> {
    big_stack(|| Parser::new(name, text, files, prev, lenient).config())
        .unwrap_or_else(|e| Err(plain_err(e.to_string())))
}

impl<'c> Parser<'c> {
    fn new(
        name: &str,
        text: Arc<[u8]>,
        files: Files,
        prev: Option<&'c Config>,
        lenient: bool,
    ) -> Self {
        let used = prev.map_or_else(Default::default, |p| {
            [&p.ids.protos, &p.ids.channels, &p.ids.tables]
                .map(|m| m.values().copied().collect::<HashSet<u32>>())
        });
        Parser {
            lex: Lexer::new(name, text, files),
            tok: None,
            scopes: vec![Scope::default()],
            prog: Program::default(),
            msgs: Messages::default(),
            cur_fn: None,
            stmt: None,
            assigned: Vec::new(),
            max_slots: 0,
            depth: 0,
            prev,
            lenient,
            plain: false,
            cfg: empty_config(name),
            kinds: HashMap::new(),
            def_tables: HashMap::new(),
            pending_nets: Vec::new(),
            templates: Vec::new(),
            raws: Vec::new(),
            counters: HashMap::new(),
            krt_attached: HashMap::new(),
            has_device: false,
            defaults: Defaults::default(),
            warnings: RefCell::new(Vec::new()),
            used,
        }
    }

    // ---- 记号 ----

    fn err<T>(&self, msg: impl Into<String>) -> PResult<T> {
        Err(self.lex.pos.err(msg))
    }
    fn warn(&self, msg: impl Into<String>) {
        let p = &self.lex.pos;
        self.warnings.borrow_mut().push(Warning {
            file: p.file.to_string(),
            line: p.line,
            col: p.col,
            msg: msg.into(),
        });
    }
    /// 接受但不起作用的选项:必须说一声,不能让人以为生效了。
    /// 只用于不影响路由的;默默不起作用会误导人的要报错。
    fn no_effect(&self, name: &str) {
        self.warn(format!("Option '{name}' is accepted but has no effect"));
    }
    /// 给构造函数的错误补上位置。
    fn at<T>(&self, r: Result<T, String>) -> PResult<T> {
        r.map_err(|e| self.lex.pos.err(e))
    }
    fn line(&self) -> u32 {
        self.lex.pos.line
    }

    fn peek(&mut self) -> PResult<&Tok> {
        if self.tok.is_none() {
            self.tok = Some(self.lex.next()?);
        }
        Ok(self.tok.as_ref().unwrap_or(&Tok::End))
    }
    /// `syntax error`:只报记号的种类,不带内容。
    fn syntax<T>(&mut self) -> PResult<T> {
        let name = match self.peek()?.clone() {
            Tok::Word(w) => match self.lookup(&w) {
                Some(_) => "CF_SYM_KNOWN".to_string(),
                None if filter::enum_token(&w).is_some() => "ENUM_TOKEN".into(),
                None if is_exclusive(&w) || keywords::KEYWORDS.binary_search(&&*w).is_ok() => {
                    w.to_uppercase()
                }
                None => "CF_SYM_UNDEFINED".into(),
            },
            t => t.name(),
        };
        self.err(format!("syntax error, unexpected {name}"))
    }
    fn is_ch(&mut self, c: u8) -> PResult<bool> {
        Ok(*self.peek()? == Tok::Ch(c))
    }
    fn accept_ch(&mut self, c: u8) -> PResult<bool> {
        self.accept(&Tok::Ch(c))
    }
    fn accept(&mut self, t: &Tok) -> PResult<bool> {
        if self.peek()? == t {
            self.tok = None;
            return Ok(true);
        }
        Ok(false)
    }
    fn expect_ch(&mut self, c: u8) -> PResult<()> {
        self.expect(&Tok::Ch(c))
    }
    fn expect(&mut self, t: &Tok) -> PResult<()> {
        if self.accept(t)? {
            Ok(())
        } else {
            self.syntax()
        }
    }

    /// 下一个记号若是单词就给出来(不吃掉)。
    fn peek_word(&mut self) -> PResult<Option<Rc<str>>> {
        Ok(match self.peek()? {
            Tok::Word(w) => Some(w.clone()),
            _ => None,
        })
    }
    /// 是不是某个关键字。被用户符号遮住的关键字不算。
    fn is_kw(&mut self, k: &str) -> PResult<bool> {
        let Tok::Word(w) = self.peek()? else {
            return Ok(false);
        };
        if &**w != k {
            return Ok(false);
        }
        Ok(self.lookup(k).is_none())
    }
    fn kw(&mut self, k: &str) -> PResult<bool> {
        if self.is_kw(k)? {
            self.tok = None;
            return Ok(true);
        }
        Ok(false)
    }
    fn expect_kw(&mut self, k: &str) -> PResult<()> {
        if self.kw(k)? {
            Ok(())
        } else {
            self.syntax()
        }
    }
    /// 依次要求几个关键字。
    fn kws(&mut self, ks: &[&str]) -> PResult<()> {
        ks.iter().try_for_each(|k| self.expect_kw(k))
    }
    /// 没被遮住的关键字(不吃掉),用于 `match`。
    fn peek_kw(&mut self) -> PResult<Option<Rc<str>>> {
        let w = self.peek_word()?;
        Ok(w.filter(|w| self.lookup(w).is_none()))
    }

    fn nest<T>(&mut self, f: impl FnOnce(&mut Self) -> PResult<T>) -> PResult<T> {
        self.depth += 1;
        if self.depth > MAX_NEST {
            return self.err("Configuration is nested too deep");
        }
        let r = f(self);
        self.depth -= 1;
        r
    }

    // ---- 符号 ----

    fn lookup(&self, name: &str) -> Option<&Symbol> {
        self.scopes.iter().rev().find_map(|s| s.names.get(name))
    }
    /// 在当前作用域定义。
    fn define(&mut self, name: &str, s: Symbol) -> PResult<()> {
        let root = self.scopes.len() == 1;
        let taken = self
            .scopes
            .last()
            .is_some_and(|x| x.names.contains_key(name));
        if taken {
            return self.err(format!("Symbol '{name}' already defined"));
        }
        let name: Arc<str> = name.into();
        if let Some(x) = self.scopes.last_mut() {
            x.names.insert(name.clone(), s);
        }
        if root {
            self.cfg.symbol_order.push(name);
        }
        Ok(())
    }
    fn set_symbol(&mut self, name: &str, s: Symbol) {
        for x in self.scopes.iter_mut().rev() {
            if let Some(v) = x.names.get_mut(name) {
                *v = s;
                return;
            }
        }
    }
    /// `symbol`:要定义的名字,关键字也行。
    fn symbol(&mut self) -> PResult<Rc<str>> {
        let Some(w) = self.peek_word()? else {
            return self.syntax();
        };
        if self.lookup(&w).is_none() && (filter::enum_token(&w).is_some() || is_exclusive(&w)) {
            return self.syntax();
        }
        self.tok = None;
        Ok(w)
    }
    /// `symbol_known`(不吃掉)。
    fn peek_known(&mut self) -> PResult<Option<(Rc<str>, Symbol)>> {
        let Some(w) = self.peek_word()? else {
            return Ok(None);
        };
        Ok(self.lookup(&w).cloned().map(|s| (w, s)))
    }
    fn known(&mut self) -> PResult<(Rc<str>, Symbol)> {
        match self.peek_known()? {
            Some(x) => {
                self.tok = None;
                Ok(x)
            }
            None => self.syntax(),
        }
    }
    /// 自动取名(`bgp1`、`static2`……)。
    fn default_name(&mut self, stem: &'static str) -> Rc<str> {
        loop {
            let n = self.counters.entry(stem).or_default();
            *n += 1;
            let name = format!("{stem}{n}");
            if self.lookup(&name).is_none() {
                return name.into();
            }
        }
    }

    /// 编号:旧配置里同名的沿用,新的取没用过的最小号。`which`:0 协议、1 通道、2 表。
    fn alloc_id(&mut self, which: usize, name: &str) -> u32 {
        fn map(i: &Ids, which: usize) -> &HashMap<Arc<str>, u32> {
            [&i.protos, &i.channels, &i.tables][which]
        }
        let old = self
            .prev
            .and_then(|p| map(&p.ids, which).get(name).copied());
        let used = &mut self.used[which];
        let id = old.unwrap_or_else(|| {
            let mut i = map(&self.cfg.ids, which).len() as u32;
            while used.contains(&i) {
                i += 1;
            }
            i
        });
        used.insert(id);
        let ids = &mut self.cfg.ids;
        [&mut ids.protos, &mut ids.channels, &mut ids.tables][which].insert(name.into(), id);
        id
    }

    // ---- 求值 ----

    fn eval(&self, i: Inst) -> PResult<Value<'static>> {
        let env = Eval {
            prog: &self.prog,
            sink: &self.msgs,
            env: None,
        };
        self.at(inst::eval(&env, i))
    }
    fn eval_int(&self, i: Inst) -> PResult<u32> {
        match self.eval(i)? {
            Value::Int(x) => Ok(x),
            _ => self.err("Expression of type int expected"),
        }
    }

    /// `expr`:数字、数字常量,或括号里的表达式。别的写法 BIRD 不接受。
    fn expr(&mut self) -> PResult<u32> {
        match self.peek()? {
            Tok::Num(n) => {
                let n = *n;
                self.tok = None;
                Ok(n)
            }
            Tok::Ch(b'(') => {
                self.tok = None;
                let t = self.term()?;
                self.expect_ch(b')')?;
                self.eval_int(t)
            }
            _ => match self.known()?.1 {
                Symbol::Const(Value::Int(x)) => Ok(x),
                _ => self.err("Number constant expected"),
            },
        }
    }
    fn at_expr(&mut self) -> PResult<bool> {
        Ok(match self.peek()? {
            Tok::Num(_) | Tok::Ch(b'(') => true,
            _ => self.peek_known()?.is_some(),
        })
    }
    /// `bool`:什么都不写表示真。
    fn bool(&mut self) -> PResult<bool> {
        if self.at_expr()? {
            return Ok(self.expr()? != 0);
        }
        for (k, v) in [("on", true), ("yes", true), ("off", false), ("no", false)] {
            if self.kw(k)? {
                return Ok(v);
            }
        }
        Ok(true)
    }
    /// 带范围检查的 `expr`。
    fn expr_in(&mut self, lo: u32, hi: u32, msg: &str) -> PResult<u32> {
        let v = self.expr()?;
        if v < lo || v > hi {
            return self.err(msg);
        }
        Ok(v)
    }
    /// `expr s` / `ms` / `us`。
    fn time(&mut self) -> PResult<Duration> {
        let v = self.expr()? as u64;
        if self.kw("s")? {
            Ok(Duration::from_secs(v))
        } else if self.kw("ms")? {
            Ok(Duration::from_millis(v))
        } else if self.kw("us")? {
            Ok(Duration::from_micros(v))
        } else {
            self.syntax()
        }
    }
    /// 字面字符串。
    fn text_lit(&mut self) -> PResult<Arc<str>> {
        match self.peek()? {
            Tok::Text(t) => {
                let t = t.clone();
                self.tok = None;
                Ok(t)
            }
            _ => self.syntax(),
        }
    }
    /// 字符串或字符串常量。
    fn text(&mut self) -> PResult<Arc<str>> {
        if let Tok::Text(_) = self.peek()? {
            return self.text_lit();
        }
        match self.known()?.1 {
            Symbol::Const(Value::Str(s)) => Ok(s.into_arc()),
            _ => self.err("String constant expected"),
        }
    }

    fn finish_program(&mut self) {
        let put = |v: &mut Vec<Option<Arc<str>>>, i: usize, n: &Arc<str>| {
            if v.len() <= i {
                v.resize(i + 1, None);
            }
            v[i] = Some(n.clone());
        };
        for (n, i) in &self.cfg.ids.protos {
            put(&mut self.prog.proto_names, *i as usize, n);
        }
        for (n, i) in &self.cfg.ids.tables {
            put(&mut self.prog.table_names, *i as usize, n);
        }
        self.prog.roa_v6 = vec![None; self.prog.table_names.len()];
        for (t, k) in &self.kinds {
            self.prog.roa_v6[t.index()] = match k {
                NetKind::Roa4 => Some(false),
                NetKind::Roa6 => Some(true),
                _ => None,
            };
        }
        if !self.plain {
            self.prog.optimize();
        }
        self.cfg.program = Arc::new(std::mem::take(&mut self.prog));
    }
}

/// 只在特定位置起作用、不能拿来当名字的关键字(`CF_KEYWORDS_EXCLUSIVE`)。
fn is_exclusive(w: &str) -> bool {
    matches!(w, "in" | "ng" | "v2" | "v3")
}

/// 在现有配置的符号表上解析一段文字。
fn cli_parser<'c>(cfg: &'c Config, text: &str) -> Parser<'c> {
    // 空的存档:控制口送来的片段不许读文件
    let files = Files::archive(&Sources::default());
    let mut p = Parser::new("CLI", text.as_bytes().into(), files, None, false);
    p.scopes[0].names = (*cfg.symbols).clone();
    p.scopes.push(Scope::default());
    p.prog = (*cfg.program).clone();
    p.kinds = cfg
        .tables
        .iter()
        .map(|t| (t.id, NetKind::from_core(t.net_type)))
        .collect();
    p
}

pub fn parse_cli_filter(cfg: &Config, text: &str) -> PResult<CliFilter> {
    big_stack(|| {
        let mut p = cli_parser(cfg, text);
        let id = if p.is_kw("where")? {
            p.where_filter()?
        } else {
            p.expect_kw("filter")?;
            p.filter_ref()?
        };
        p.peek()?;
        let used = p.lex.span.0;
        Ok(CliFilter {
            program: Arc::new(p.prog),
            id,
            used,
        })
    })
    .unwrap_or_else(|e| Err(plain_err(e.to_string())))
}

pub fn eval_cli(cfg: &Config, text: &str) -> PResult<String> {
    big_stack(|| {
        let mut p = cli_parser(cfg, text);
        let t = p.term()?;
        p.expect(&Tok::End)?;
        let env = Eval {
            prog: &p.prog,
            sink: &p.msgs,
            env: None,
        };
        match inst::eval(&env, t) {
            Ok(v) => Ok(v.format()),
            Err(e) => Err(plain_err(format!("runtime error: {e}"))),
        }
    })
    .unwrap_or_else(|e| Err(plain_err(e.to_string())))
}

impl Parser<'_> {
    /// 占位的函数:先登记原型,函数体里才能递归调用。
    fn reserve_unit(&mut self, name: &str, args: Vec<FType>, ret: FType) -> u32 {
        self.prog
            .units
            .push(Arc::new(Unit::stub(name.into(), args, ret)));
        self.prog.units.len() as u32 - 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 前缀集的快速读取关掉与不关,整份配置解析出来的集合一样;写错了,报的话和位置也一样。
    #[test]
    fn prefix_sets_parse_the_same_either_way() {
        let good = [
            "10.0.0.0/8",
            "10.1.2.0/24+",
            "10.1.0.0/16-",
            "192.0.2.1/32",
            "0.0.0.0/0",
            "10.1.4.0/22{22,24}",
            "10.1.4.0/22{ 22 , 24 }",
            "010.0.0.0/8",
            "10.0.0.0/08",
            "198.51.100.0/24 +",
            "10.1.4.0/22{0,32}",
        ];
        let good6 = [
            "2001:db8::/32+",
            "2001:db8:1::/48{48,64}",
            "::/0",
            "2001:DB8::/33-",
            "2001:db8:0:0:0:0:0:0/32",
            "::ffff:192.0.2.0/128",
            "ff00::/8{8,128}",
        ];
        let bad = [
            "10.0.0.1/8",
            "10.0.0.0/33",
            "256.0.0.0/8",
            "10.0.0/8",
            "10.0.0.0/8{24,20}",
            "10.0.0.0/8{8,33}",
            "10.0.0.0/8{8}",
            "2001:db8::1/32",
            "2001:db8::/129",
            "2001:db8::/32{32,129}",
            "10.0.0.0",
            "7",
            "",
            "10.0.0.0/8 max 24",
            "10.0.0.0/8++",
            "10.0.0.0/8{8,9999}",
            "x",
            "10.0.0.0/",
            "\"a\"",
            "@",
            "2001:db8:::/32",
            "10.0.0.0/99999999999",
        ];
        let seps = [
            ",",
            ", ",
            ",\n",
            " ,\n\t",
            ", # 注释, 10.0.0.0/8,\n",
            ", /* a,\n b */ ",
            ",\r\n",
            ",\ninclude \"more\";\n",
            ",\n\n  ",
        ];
        let mut seed = 11u64;
        let mut rnd = |n: usize| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as usize % n
        };
        let (mut ok, mut wrong, mut differ) = (0, 0, 0);
        let mut last: Option<Arc<Program>> = None;
        for round in 0..20_000 {
            let set = if round % 3 == 0 { &good6[..] } else { &good };
            let mut t = String::from("router id 192.0.2.1;\nprotocol device {}\ndefine A = [ ");
            for i in 0..1 + rnd(8) {
                if i > 0 {
                    t += seps[rnd(seps.len())];
                }
                t += match rnd(24) {
                    0 => bad[rnd(bad.len())],
                    1 => good[rnd(good.len())],
                    _ => set[rnd(set.len())],
                };
            }
            t +=
                [" ];\n", "];\n", "\n];\n", ", ];\n", ""][if rnd(9) > 0 { rnd(3) } else { rnd(5) }];
            t += "filter f { if net ~ A then accept; reject; }\n";
            t += ["", "", "oops;\n"][rnd(3)];
            let more = [
                "10.9.0.0/16, 10.8.0.0/16+,\n",
                "2001:db8:9::/48,",
                "10.9.0.1/16,\n",
            ][rnd(3)];
            let run = |slow| {
                let mut files = Files::disk(Path::new("t"));
                files.put(Path::new("./more"), more.as_bytes().into());
                let mut p = Parser::new("t", t.as_bytes().into(), files, None, false);
                p.lex.no_plain = slow;
                p.config().map(|c| c.program)
            };
            let f = rbird_core::FilterId(2);
            match (run(false), run(true)) {
                (Ok(a), Ok(b)) => {
                    assert!(a.filter_same(f, &b, f), "{t}");
                    // 比较本身要分得出不同的集合
                    differ += usize::from(last.is_some_and(|l| !a.filter_same(f, &l, f)));
                    last = Some(a);
                    ok += 1;
                }
                (Err(a), Err(b)) => {
                    assert_eq!(a, b, "{t}");
                    assert!(a.line > 0);
                    wrong += 1;
                }
                (a, b) => panic!("{:?} / {:?}: {t}", a.err(), b.err()),
            }
        }
        assert!(
            ok > 3_000 && wrong > 3_000 && differ > ok * 9 / 10,
            "{ok} 份对,{wrong} 份错,{differ}"
        );
    }
}
