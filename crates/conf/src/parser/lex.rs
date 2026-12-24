//! 词法分析。规则与 `conf/cf-lex.l` 逐条对应:取最长匹配,等长时取靠前的规则。
//!
//! 单词不在这里区分关键字和符号:BIRD 按当时的作用域决定,由解析器在用到时再查。

use super::Pos;
use crate::lang::net::Px;
use crate::sources::Files;
use crate::ConfigError;
use rbird_core::{Net, Prefix4, Prefix6};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

#[derive(Clone, PartialEq, Debug)]
pub enum Tok {
    Num(u32),
    Ip4(Ipv4Addr),
    Ip6(Ipv6Addr),
    Rd(u64),
    Text(Arc<str>),
    Bytes(Arc<[u8]>),
    /// 单词,含单引号里的。
    Word(Rc<str>),
    /// `else:`
    ElseCol,
    /// 单个字符的符号。
    Ch(u8),
    DotDot,
    Neq,
    Nma,
    Leq,
    Geq,
    And,
    Or,
    /// `->`
    Imp,
    /// `[=`
    Po,
    /// `=]`
    Pc,
    End,
}

impl Tok {
    /// BIRD 报错里的记号名。只报种类,不带内容(字符串可能是口令)。
    pub fn name(&self) -> String {
        match self {
            Tok::Num(_) => "NUM",
            Tok::Ip4(_) => "IP4",
            Tok::Ip6(_) => "IP6",
            Tok::Rd(_) => "VPN_RD",
            Tok::Text(_) => "TEXT",
            Tok::Bytes(_) => "BYTETEXT",
            Tok::Word(_) => "CF_SYM_UNDEFINED",
            Tok::ElseCol => "ELSECOL",
            Tok::Ch(c) => return format!("'{}'", *c as char),
            Tok::DotDot => "DDOT",
            Tok::Neq => "NEQ",
            Tok::Nma => "NMA",
            Tok::Leq => "LEQ",
            Tok::Geq => "GEQ",
            Tok::And => "AND",
            Tok::Or => "OR",
            Tok::Imp => "IMP",
            Tok::Po => "PO",
            Tok::Pc => "PC",
            Tok::End => "END",
        }
        .into()
    }
}

/// 包含文件最多套几层(主文件算一层)。
const MAX_DEPTH: usize = 8;
/// 符号名长度上限。
pub const SYM_MAX_LEN: usize = 64;

struct Source {
    name: Rc<str>,
    /// 每个记号都要借一次,外面再包一层是为了不动原子计数。
    text: Rc<Arc<[u8]>>,
    at: usize,
    line: u32,
    /// 当前行的起点。
    bol: usize,
    depth: usize,
}

pub struct Lexer {
    /// 正在读的在最后。
    stack: Vec<Source>,
    /// 通配包含时排在后面的文件,倒序;先读完当前的再读它们。
    /// 数字是"处理到 `stack` 剩这么多层时取用"。
    queue: Vec<(usize, PathBuf, usize)>,
    pub(crate) files: Files,
    /// 最近一个记号的位置,报错用。
    pub pos: Pos,
    /// 最近一个记号的起止(相对当前文件),`bt_assert` 取原文用。
    pub span: (usize, usize),
    /// 只走完整的规则,给对照用例用。
    #[cfg(test)]
    pub no_plain: bool,
}

type LexResult<T> = Result<T, ConfigError>;

fn is_digit(c: u8) -> bool {
    c.is_ascii_digit()
}
fn is_hex(c: u8) -> bool {
    c.is_ascii_hexdigit()
}
fn is_alnum(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}
fn run(s: &[u8], f: impl Fn(u8) -> bool) -> usize {
    s.iter().take_while(|c| f(**c)).count()
}
fn str(s: &[u8]) -> &str {
    std::str::from_utf8(s).unwrap_or("")
}

/// `d+.d+.d+.d+`
fn len_ip4(s: &[u8]) -> Option<usize> {
    let mut i = 0;
    for k in 0..4 {
        if k > 0 {
            (s.get(i) == Some(&b'.')).then_some(())?;
            i += 1;
        }
        let n = run(&s[i..], is_digit);
        (n > 0).then_some(())?;
        i += n;
    }
    Some(i)
}
/// `d+(:d+){n}`
fn len_colon(s: &[u8], n: usize) -> Option<usize> {
    let mut i = run(s, is_digit);
    (i > 0).then_some(())?;
    for _ in 0..n {
        (s.get(i) == Some(&b':')).then_some(())?;
        let d = run(&s[i + 1..], is_digit);
        (d > 0).then_some(())?;
        i += 1 + d;
    }
    Some(i)
}
/// 十六进制字节串:32 个以上连续数字、16 组以上冒号分隔,或 `hex:` 开头。
fn len_bytes(s: &[u8]) -> Option<usize> {
    let pairs = |s: &[u8]| run(s, is_hex) & !1;
    let groups = |s: &[u8]| {
        let two = |s: &[u8]| s.len() >= 2 && is_hex(s[0]) && is_hex(s[1]);
        if !two(s) {
            return (0, 0);
        }
        let (mut i, mut n) = (2, 1);
        while s.get(i) == Some(&b':') && two(&s[i + 1..]) {
            i += 3;
            n += 1;
        }
        (i, n)
    };
    if let Some(r) = s.strip_prefix(b"hex:") {
        return Some(4 + pairs(r).max(groups(r).0));
    }
    let p = pairs(s);
    let (g, n) = groups(s);
    match (p >= 32, n >= 16) {
        (false, false) => None,
        (a, b) => Some((if a { p } else { 0 }).max(if b { g } else { 0 })),
    }
}
/// `(X*:: | (X*:){3,})(X* | d.d.d.d)`
fn len_ip6(s: &[u8]) -> Option<usize> {
    let (mut i, mut n) = (0, 0);
    let mut head = None;
    loop {
        let h = run(&s[i..], is_hex);
        if s.get(i + h) != Some(&b':') {
            break;
        }
        i += h + 1;
        n += 1;
        if n >= 3 || n == 2 && h == 0 {
            head = Some(i);
        }
    }
    let i = head?;
    let tail = &s[i..];
    Some(i + run(tail, is_hex).max(len_ip4(tail).unwrap_or(0)))
}

/// `ip4_pton()`:每段不超过 255,允许前导零。
fn parse_ip4(s: &str) -> Option<Ipv4Addr> {
    let mut v = 0u32;
    for p in s.split('.') {
        v = v << 8 | p.parse::<u64>().ok().filter(|x| *x <= 255)? as u32;
    }
    Some(v.into())
}
/// `ip6_pton()`。与标准库的差别:内嵌的 IPv4 部分允许前导零。
fn parse_ip6(s: &str) -> Option<Ipv6Addr> {
    match s.rsplit_once(':') {
        Some((h, t)) if t.contains('.') => {
            let v = u32::from(parse_ip4(t)?);
            format!("{h}:{:x}:{:x}", v >> 16, v & 0xffff).parse().ok()
        }
        _ => s.parse().ok(),
    }
}

/// 不超过 `max` 的数,最多三位;返回它和后面的内容。
fn small(s: &[u8], max: u32) -> Option<(u32, &[u8])> {
    let n = run(s, is_digit);
    if !(1..=3).contains(&n) {
        return None;
    }
    let (d, rest) = s.split_at(n);
    let v = d.iter().fold(0, |v, c| v * 10 + u32::from(c - b'0'));
    (v <= max).then_some((v, rest))
}

/// 开头是不是一条紧凑写法的前缀模式,连同结尾的逗号;给出前缀、长度范围和占的字节数。
fn prefix_item(s: &[u8]) -> Option<(Px, u32, u32, usize)> {
    let head = &s[..s.len().min(40)];
    let n = head.iter().position(|c| *c == b'/')?;
    let (a, r) = (&s[..n], &s[n + 1..]);
    let (p, len, max, r) = if a.contains(&b':') {
        // 没有 `::` 的还可能是别的记号
        if !a.windows(2).any(|w| w == b"::") || run(a, |c| is_hex(c) || c == b':') != n {
            return None;
        }
        let (len, r) = small(r, 128)?;
        (
            Px::V6(Prefix6::new(parse_ip6(str(a))?, len as u8)?),
            len,
            128,
            r,
        )
    } else {
        let (mut v, mut a) = (0, a);
        for k in 0..4 {
            let (x, rest) = small(a, 255)?;
            // 前导零交给完整的规则
            if a[0] == b'0' && a.len() - rest.len() > 1 {
                return None;
            }
            v = v << 8 | x;
            a = if k < 3 {
                rest.strip_prefix(b".")?
            } else {
                rest
            };
        }
        if !a.is_empty() {
            return None;
        }
        let (len, r) = small(r, 32)?;
        (Px::V4(Prefix4::new(v.into(), len as u8)?), len, 32, r)
    };
    let (lo, hi, r) = match r.first()? {
        b'+' => (len, max, &r[1..]),
        b'-' => (0, len, &r[1..]),
        b'{' => {
            let (lo, r) = small(&r[1..], max)?;
            let (hi, r) = small(r.strip_prefix(b",")?, max)?;
            (lo, hi, r.strip_prefix(b"}")?)
        }
        _ => (len, len, r),
    };
    let r = r.strip_prefix(b",")?;
    (lo <= hi).then_some((p, lo, hi, s.len() - r.len()))
}

fn parse_rd(s: &str) -> Result<u64, String> {
    let num = |s: &str| s.parse::<u64>().unwrap_or(u64::MAX);
    let val = |s: &str, bits: u32| {
        let v = num(s);
        if v >> bits != 0 {
            Err("Number out of range".to_string())
        } else {
            Ok(v)
        }
    };
    let parts: Vec<&str> = s.split(':').collect();
    match parts[..] {
        [a, b] if a.contains('.') => {
            let ip = parse_ip4(a)
                .ok_or_else(|| format!("Invalid IPv4 address {a} in Route Distinguisher"))?;
            Ok(1 << 48 | (u32::from(ip) as u64) << 16 | val(b, 16)?)
        }
        [a, b] => match num(a) {
            a if a >> 32 != 0 => Err("ASN out of range".into()),
            a if a >> 16 != 0 => Ok(2 << 48 | a << 16 | val(b, 16)?),
            a => Ok(a << 32 | val(b, 32)?),
        },
        [t, a, b] => {
            let (len1, len2) = if t == "0" { (16, 32) } else { (32, 16) };
            let a = num(a);
            if a >> len1 != 0 {
                return Err("ASN out of range".into());
            }
            Ok((num(t) << 48) | a << len2 | val(b, len2)?)
        }
        _ => Err("Number out of range".into()),
    }
}

impl Lexer {
    /// 从内存里的一段文字开始;`name` 只用于报错和相对路径。
    pub fn new(name: &str, text: Arc<[u8]>, files: Files) -> Lexer {
        let name: Rc<str> = name.into();
        Lexer {
            pos: Pos {
                file: name.clone(),
                line: 1,
                col: 0,
            },
            stack: vec![Source {
                name,
                text: text.into(),
                at: 0,
                line: 1,
                bol: 0,
                depth: 1,
            }],
            queue: Vec::new(),
            files,
            span: (0, 0),
            #[cfg(test)]
            no_plain: false,
        }
    }

    /// 当前读到哪(控制口片段用)。
    pub fn text(&self, from: usize, to: usize) -> String {
        let s = self.stack.last().map(|s| &s.text[..]).unwrap_or(&[]);
        String::from_utf8_lossy(s.get(from..to).unwrap_or(&[])).into_owned()
    }

    fn err<T>(&self, msg: impl Into<String>) -> LexResult<T> {
        Err(self.pos.err(msg))
    }

    /// 记下 `at` 处的位置。
    fn mark(&mut self, at: usize) {
        if let Some(s) = self.stack.last() {
            self.pos = Pos {
                file: s.name.clone(),
                line: s.line,
                col: (at.saturating_sub(s.bol)) as u32 + 1,
            };
        }
    }

    fn open(&mut self, path: PathBuf, depth: usize) -> LexResult<()> {
        let text = match self.files.read(&path) {
            Ok(t) => t,
            Err(e) => {
                return self.err(format!(
                    "Unable to open included file {}: {}",
                    path.display(),
                    super::os_error(&e)
                ))
            }
        };
        self.stack.push(Source {
            name: path.to_string_lossy().into(),
            text: text.into(),
            at: 0,
            line: 1,
            bol: 0,
            depth,
        });
        Ok(())
    }

    fn include(&mut self, arg: &str) -> LexResult<()> {
        let Some(cur) = self.stack.last() else {
            return Ok(());
        };
        let depth = cur.depth + 1;
        if depth > MAX_DEPTH {
            return self.err("Max include depth reached");
        }
        let dir = Path::new(&*cur.name).parent().unwrap_or(Path::new(""));
        let dir = if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        };
        // 绝对路径会替换掉前面的目录
        let patt = dir.join(arg);
        if !arg.contains(['*', '?', '[']) {
            return self.open(patt, depth);
        }
        let files = match self.files.glob(&patt) {
            Ok(f) => f,
            Err(e) => {
                return self.err(format!(
                    "Unable to match pattern {}: {}",
                    patt.display(),
                    super::os_error(&e)
                ))
            }
        };
        let level = self.stack.len();
        for f in files.into_iter().rev() {
            self.queue.push((level, f, depth));
        }
        self.next_queued()
    }

    /// 当前文件读完后,有排队的就接着读。
    fn next_queued(&mut self) -> LexResult<()> {
        if self.queue.last().is_some_and(|q| q.0 == self.stack.len()) {
            if let Some((_, f, d)) = self.queue.pop() {
                return self.open(f, d);
            }
        }
        Ok(())
    }

    /// 读下一个记号。
    pub fn next(&mut self) -> LexResult<Tok> {
        if let Some(t) = self.plain() {
            return Ok(t);
        }
        loop {
            let Some(s) = self.stack.last_mut() else {
                return Ok(Tok::End);
            };
            let text = s.text.clone();
            let at = s.at;
            let rest = &text[at..];
            let Some(&c) = rest.first() else {
                if self.stack.len() == 1 {
                    // 主文件读完:BIRD 把位置报成第 1 行第 0 列
                    self.pos.file = self.stack[0].name.clone();
                    (self.pos.line, self.pos.col) = (1, 0);
                    self.span = (at, at);
                    return Ok(Tok::End);
                }
                self.stack.pop();
                self.next_queued()?;
                continue;
            };
            match c {
                b'\n' => {
                    s.at += 1;
                    s.line += 1;
                    s.bol = s.at;
                    continue;
                }
                b'#' => {
                    s.at += run(rest, |c| c != b'\n');
                    continue;
                }
                b'/' if rest.get(1) == Some(&b'*') => {
                    self.comment()?;
                    continue;
                }
                _ => {}
            }
            if at == s.bol {
                let w = run(rest, |c| c == b' ' || c == b'\t');
                if let Some(r) = rest[w..].strip_prefix(b"include") {
                    let w2 = run(r, |c| c == b' ' || c == b'\t');
                    if r.get(w2) == Some(&b'"') {
                        self.include_stmt(at + w + 7 + w2 + 1)?;
                        continue;
                    }
                }
            }
            if c == b' ' || c == b'\t' {
                s.at += run(rest, |c| c == b' ' || c == b'\t');
                continue;
            }
            self.mark(at);
            let (tok, len) = self.token(rest)?;
            self.span = (at, at + len);
            if let Some(s) = self.stack.last_mut() {
                s.at = at + len;
            }
            return Ok(tok);
        }
    }

    /// 大集合里反复出现的几种:空格后的数字、IPv4 地址和不会与后文连成别的记号的标点。
    /// 有一点拿不准就返回 `None`,什么也不动,由完整的规则去认(包括报错)。
    fn plain(&mut self) -> Option<Tok> {
        #[cfg(test)]
        if self.no_plain {
            return None;
        }
        let s = self.stack.last_mut()?;
        // 行首可能是 include
        if s.at == s.bol {
            return None;
        }
        let b = &s.text[..];
        let at = s.at + run(b.get(s.at..)?, |c| c == b' ');
        let (tok, len) = match *b.get(at)? {
            c @ (b',' | b';' | b'{' | b'}' | b']' | b'+') => (Tok::Ch(c), 1),
            b'/' if b.get(at + 1).is_some_and(|c| is_digit(*c)) => (Tok::Ch(b'/'), 1),
            b'0'..=b'9' => {
                let mut v = [0u32; 4];
                let (mut k, mut i, mut from) = (0, at, at);
                loop {
                    match b.get(i) {
                        // 九位以内不会溢出
                        Some(c) if is_digit(*c) && i - from < 9 => {
                            v[k] = v[k] * 10 + u32::from(c - b'0');
                            i += 1;
                        }
                        Some(b'.') if k < 3 && i > from => {
                            k += 1;
                            i += 1;
                            from = i;
                        }
                        Some(b' ' | b'\n' | b'/' | b',' | b';' | b'{' | b'}' | b']' | b'+')
                            if i > from =>
                        {
                            break
                        }
                        _ => return None,
                    }
                }
                let t = match k {
                    0 => Tok::Num(v[0]),
                    // 前导零、超过 255 的交给完整的规则
                    3 if i - at <= 15 && v.iter().all(|x| *x < 256) => {
                        let zero = |w: &[u8]| w.len() > 1 && w[0] == b'0';
                        if b[at..i].split(|c| *c == b'.').any(zero) {
                            return None;
                        }
                        Tok::Ip4(std::net::Ipv4Addr::from(v.map(|x| x as u8)))
                    }
                    _ => return None,
                };
                (t, i - at)
            }
            _ => return None,
        };
        s.at = at + len;
        if !Rc::ptr_eq(&self.pos.file, &s.name) {
            self.pos.file = s.name.clone();
        }
        self.pos.line = s.line;
        self.pos.col = (at - s.bol) as u32 + 1;
        self.span = (at, at + len);
        Some(tok)
    }

    /// 前缀集里接连的紧凑写法:`地址/长度`,可带 `+`、`-`、`{低,高}`,以逗号结尾,前面只有空白。
    /// 每认出一条交给 `add`,它不收(返回 `false`)就停在这一条之前。有一点拿不准也停下,
    /// 由完整的规则接着认(包括报错)。只能在没有预读记号时用。
    pub fn prefixes(&mut self, mut add: impl FnMut(Px, u32, u32) -> bool) {
        #[cfg(test)]
        if self.no_plain {
            return;
        }
        let Some(s) = self.stack.last_mut() else {
            return;
        };
        let (mut at, mut line, mut bol) = (s.at, s.line, s.bol);
        loop {
            while let Some(c @ (b' ' | b'\t' | b'\n')) = s.text.get(at) {
                at += 1;
                if *c == b'\n' {
                    line += 1;
                    bol = at;
                }
            }
            let Some((p, lo, hi, n)) = s.text.get(at..).and_then(prefix_item) else {
                return;
            };
            if !add(p, lo, hi) {
                return;
            }
            at += n;
            (s.at, s.line, s.bol) = (at, line, bol);
        }
    }

    fn comment(&mut self) -> LexResult<()> {
        let Some(s) = self.stack.last_mut() else {
            return Ok(());
        };
        let text = s.text.clone();
        let mut i = s.at + 2;
        loop {
            match text.get(i..) {
                Some([b'*', b'/', ..]) => {
                    s.at = i + 2;
                    return Ok(());
                }
                Some([b'/', b'*', ..]) => {
                    self.mark(i);
                    return self.err("Comment nesting not supported");
                }
                Some([b'\n', ..]) => {
                    s.line += 1;
                    s.bol = i + 1;
                    i += 1;
                }
                Some([_, ..]) => i += 1,
                _ => {
                    self.mark(i);
                    return self.err("Unterminated comment");
                }
            }
        }
    }

    /// `start` 指向引号后的第一个字符。
    fn include_stmt(&mut self, start: usize) -> LexResult<()> {
        self.mark(start);
        let Some(s) = self.stack.last_mut() else {
            return Ok(());
        };
        let text = s.text.clone();
        let rest = &text[start..];
        let n = run(rest, |c| c != b'"' && c != b'\n');
        if n == 0 && rest.first() == Some(&b'"') {
            return self.err("Include with empty argument");
        }
        if rest.get(n) != Some(&b'"') {
            return self.err("Unterminated include");
        }
        let w = run(&rest[n + 1..], |c| c == b' ' || c == b'\t');
        if rest.get(n + 1 + w) != Some(&b';') {
            return self.err("Unterminated include");
        }
        s.at = start + n + 1 + w + 1;
        let arg = String::from_utf8_lossy(&rest[..n]).into_owned();
        self.include(&arg)
    }

    fn token(&mut self, s: &[u8]) -> LexResult<(Tok, usize)> {
        let c = s[0];
        match c {
            b'"' => {
                let n = run(&s[1..], |c| c != b'"' && c != b'\n');
                // 引号里的内容 BIRD 分几次匹配,位置落在最后一次:收尾的引号,没收尾就是断开处
                self.pos.col += n as u32 + 1;
                if s.get(1 + n) != Some(&b'"') {
                    return self.err("Unterminated string");
                }
                let t = String::from_utf8_lossy(&s[1..1 + n]);
                return Ok((Tok::Text(t.as_ref().into()), n + 2));
            }
            b'\'' => {
                let n = run(&s[1..], |c| is_alnum(c) || b"-.:".contains(&c));
                self.pos.col += n as u32 + 1;
                return match s.get(1 + n) {
                    Some(b'\'') => self.word(&s[1..1 + n]).map(|t| (t, n + 2)),
                    None | Some(b'\n') => self.err("Unterminated symbol"),
                    _ => self.err("Invalid character in apostrophed symbol"),
                };
            }
            _ => {}
        }
        if is_alnum(c) || c == b':' {
            if let Some(r) = self.lexeme(s)? {
                return Ok(r);
            }
        }
        let two = |t| Ok((t, 2));
        match (c, s.get(1)) {
            (b'.', Some(b'.')) => two(Tok::DotDot),
            (b'!', Some(b'=')) => two(Tok::Neq),
            (b'!', Some(b'~')) => two(Tok::Nma),
            (b'<', Some(b'=')) => two(Tok::Leq),
            (b'>', Some(b'=')) => two(Tok::Geq),
            (b'&', Some(b'&')) => two(Tok::And),
            (b'|', Some(b'|')) => two(Tok::Or),
            (b'-', Some(b'>')) => two(Tok::Imp),
            (b'[', Some(b'=')) => two(Tok::Po),
            (b'=', Some(b']')) => two(Tok::Pc),
            _ if b"={}:;,.()+*/%<>~[]?!|-".contains(&c) => Ok((Tok::Ch(c), 1)),
            _ => self.err("Unknown character"),
        }
    }

    fn word(&mut self, s: &[u8]) -> LexResult<Tok> {
        if s.len() > SYM_MAX_LEN {
            return self.err("Symbol too long");
        }
        Ok(Tok::Word(str(s).into()))
    }

    /// 数字、地址、单词一类:各条规则都试,取最长的。
    fn lexeme(&mut self, s: &[u8]) -> LexResult<Option<(Tok, usize)>> {
        #[derive(Clone, Copy)]
        enum K {
            Rd,
            Ip4,
            Bytes,
            Ip6,
            Hex,
            Num,
            Else,
            Word,
        }
        let c = s[0];
        let digit = is_digit(c);
        let rd3 = matches!(c, b'0' | b'2') && s.get(1) == Some(&b':');
        if digit {
            // 大集合里全是地址和数字。后面紧跟的字符排除了别的规则能匹配得更长时,不用逐条试
            let ends = |n: usize| s.get(n).is_none_or(|c| b" \t\n/,;+-{})]=".contains(c));
            let n = run(s, is_digit);
            if ends(n) && n < 32 {
                return match str(&s[..n]).parse() {
                    Ok(v) => Ok(Some((Tok::Num(v), n))),
                    Err(_) => self.err("Number out of range"),
                };
            }
            if s.get(n) == Some(&b'.') {
                if let Some(n) = len_ip4(s).filter(|n| ends(*n)) {
                    return match parse_ip4(str(&s[..n])) {
                        Some(a) => Ok(Some((Tok::Ip4(a), n))),
                        None => self.err(format!("Invalid IPv4 address {}", str(&s[..n]))),
                    };
                }
            }
        }
        let ip4 = if digit { len_ip4(s) } else { None };
        let ip_rd = ip4.and_then(|n| {
            let d = (s.get(n) == Some(&b':')).then(|| run(&s[n + 1..], is_digit))?;
            (d > 0).then_some(n + 1 + d)
        });
        let hex = s
            .strip_prefix(b"0x")
            .map(|r| run(r, is_hex))
            .filter(|n| *n > 0)
            .map(|n| n + 2);
        let mut best: Option<(K, usize)> = None;
        // 次序与 cf-lex.l 一致
        for (k, n) in [
            (K::Rd, if digit { len_colon(s, 1) } else { None }),
            (K::Rd, if rd3 { len_colon(s, 2) } else { None }),
            (K::Rd, ip_rd),
            (K::Ip4, ip4),
            (K::Bytes, len_bytes(s)),
            (K::Ip6, len_ip6(s)),
            (K::Hex, hex),
            (K::Num, digit.then(|| run(s, is_digit))),
            (K::Else, s.starts_with(b"else:").then_some(5)),
            (K::Word, (is_alnum(c) && !digit).then(|| run(s, is_alnum))),
        ] {
            if let Some(n) = n {
                if best.is_none_or(|b| n > b.1) {
                    best = Some((k, n));
                }
            }
        }
        let Some((k, n)) = best else { return Ok(None) };
        let t = str(&s[..n]);
        let tok = match k {
            K::Rd => match parse_rd(t) {
                Ok(v) => Tok::Rd(v),
                Err(e) => return self.err(e),
            },
            K::Ip4 => match parse_ip4(t) {
                Some(a) => Tok::Ip4(a),
                None => return self.err(format!("Invalid IPv4 address {t}")),
            },
            K::Ip6 => match parse_ip6(t) {
                Some(a) => Tok::Ip6(a),
                None => return self.err(format!("Invalid IPv6 address {t}")),
            },
            K::Bytes => {
                let h = t.strip_prefix("hex:").unwrap_or(t);
                match crate::lang::ops::parse_hex(h) {
                    Some(v) => Tok::Bytes(v.into()),
                    None => return self.err("Invalid hex string"),
                }
            }
            K::Hex | K::Num => {
                let v = match k {
                    K::Hex => u32::from_str_radix(&t[2..], 16),
                    _ => t.parse::<u32>(),
                };
                match v {
                    Ok(v) => Tok::Num(v),
                    Err(_) => return self.err("Number out of range"),
                }
            }
            K::Else => Tok::ElseCol,
            K::Word => self.word(&s[..n])?,
        };
        Ok(Some((tok, n)))
    }
}

/// 单个地址当作 /32 或 /128。
pub fn host_net(ip: std::net::IpAddr) -> Net {
    use rbird_core::{Prefix4, Prefix6};
    match ip {
        std::net::IpAddr::V4(a) => Net::Ip4(Prefix4::masked(a, 32).expect("32 合法")),
        std::net::IpAddr::V6(a) => Net::Ip6(Prefix6::masked(a, 128).expect("128 合法")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 直路与完整的规则逐个记号相同:内容、位置、起止、报错都算。
    #[test]
    fn the_plain_path_agrees_with_the_full_rules() {
        let parts = [
            " ",
            " ",
            " ",
            "\n",
            "\t",
            ",",
            ";",
            "{",
            "}",
            "]",
            "[",
            "[=",
            "=]",
            "+",
            "-",
            "/",
            "/*x*/",
            "#c\n",
            ".",
            "..",
            "0",
            "7",
            "00",
            "24",
            "032",
            "255",
            "256",
            "4294967295",
            "4294967296",
            "99999999999",
            "0x1f",
            "10.0.0.0",
            "1.2.3",
            "1.2.3.4.5",
            "01.2.3.4",
            "300.1.1.1",
            "192.0.2.1",
            "192.0.2.1:7",
            "1:2",
            "2:3:4",
            "2001:db8::1",
            "::",
            "abc",
            "a1",
            "9z",
            "else:",
            "'q-1'",
            "\"s\"",
            "ab:cd:ef",
            "->",
            "%",
            "!",
        ];
        let mut seed = 1u64;
        let mut rnd = |n: usize| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as usize % n
        };
        for _ in 0..60_000 {
            let text: String = (0..1 + rnd(9)).map(|_| parts[rnd(parts.len())]).collect();
            let run = |slow: bool| {
                let mut l = Lexer::new("t", text.as_bytes().into(), Files::default());
                l.no_plain = slow;
                let mut out = Vec::new();
                loop {
                    let t = l.next();
                    let end = !matches!(&t, Ok(t) if *t != Tok::End);
                    let t = t.map_err(|e| e.to_string());
                    out.push((t, l.pos.file.clone(), l.pos.line, l.pos.col, l.span));
                    if end {
                        return out;
                    }
                }
            };
            assert_eq!(run(false), run(true), "{text:?}");
        }
    }

    /// 紧凑写法一次认一条,和逐个记号认出来的一样,停下时的位置也一样。
    #[test]
    fn compact_prefixes_read_the_same() {
        let parts = [
            "10.0.0.0/8",
            "10.1.2.0/24",
            "192.0.2.1/32",
            "0.0.0.0/0",
            "10.0.0.1/8",
            "010.0.0.0/8",
            "10.0.0/8",
            "256.0.0.0/8",
            "10.0.0.0/33",
            "10.0.0.0/08",
            "10.0.0.0/0008",
            "2001:db8::/32",
            "2001:db8::1/32",
            "::/0",
            "::ffff:192.0.2.0/128",
            "2001:db8:1:2:3:4:5:6/128",
            "1:2/8",
            "ab:cd::/128",
            "2001:DB8::/129",
            "::",
            "+",
            "-",
            "{24,28}",
            "{ 24 , 28 }",
            "{28,24}",
            "{8,33}",
            "{8,129}",
            "{0,8}",
            "->",
            "..",
            ",",
            ",",
            ",",
            ",",
            ",",
            ",",
            ", ",
            ",\n",
            ",\n\t",
            " ",
            "\r",
            "\n",
            "\ninclude",
            "#x\n",
            "/*",
            "*/",
            "]",
            "]",
            "X",
            "/",
            "/8",
        ];
        let mut seed = 7u64;
        let mut rnd = |n: usize| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as usize % n
        };
        // 逐个记号认一条;不是就给 `None`
        fn one(l: &mut Lexer) -> Option<(Px, u32, u32)> {
            let num = |l: &mut Lexer| match l.next() {
                Ok(Tok::Num(n)) => Some(n),
                _ => None,
            };
            let ch = |l: &mut Lexer, c| (l.next().ok()? == Tok::Ch(c)).then_some(());
            let a = l.next().ok()?;
            ch(l, b'/')?;
            let n = num(l)?;
            let (p, max) = match a {
                Tok::Ip4(a) => (Px::V4(Prefix4::new(a, n.try_into().ok()?)?), 32),
                Tok::Ip6(a) => (Px::V6(Prefix6::new(a, n.try_into().ok()?)?), 128),
                _ => return None,
            };
            let t = l.next().ok()?;
            let (lo, hi) = match t {
                Tok::Ch(b',') => return Some((p, n, n)),
                Tok::Ch(b'+') => (n, max),
                Tok::Ch(b'-') => (0, n),
                Tok::Ch(b'{') => {
                    let lo = num(l)?;
                    ch(l, b',')?;
                    let hi = num(l)?;
                    ch(l, b'}')?;
                    (lo, hi)
                }
                _ => return None,
            };
            ch(l, b',')?;
            (lo <= hi && hi <= max).then_some((p, lo, hi))
        }
        let mut seen = 0;
        for _ in 0..200_000 {
            let text: String = (0..1 + rnd(14)).map(|_| parts[rnd(parts.len())]).collect();
            let new = |slow| {
                let mut l = Lexer::new("t", text.as_bytes().into(), Files::default());
                l.no_plain = slow;
                l
            };
            let (mut fast, mut slow) = (new(false), new(true));
            let mut got = Vec::new();
            fast.prefixes(|p, lo, hi| {
                got.push((p, lo, hi));
                true
            });
            for g in &got {
                assert_eq!(Some(*g), one(&mut slow), "{text:?}");
            }
            seen += got.len();
            loop {
                let (a, b) = (fast.next(), slow.next());
                let end = !matches!(&a, Ok(t) if *t != Tok::End);
                let show = |t: LexResult<Tok>| t.map_err(|e| e.to_string());
                // 出错时 `span` 停在上一个记号,没人看
                let at = |l: &Lexer| (l.pos.line, l.pos.col, (!end).then_some(l.span));
                assert_eq!(show(a), show(b), "{text:?}");
                assert_eq!(at(&fast), at(&slow), "{text:?}");
                if end {
                    break;
                }
            }
        }
        assert!(seen > 5_000, "只认出 {seen} 条");
    }
}
