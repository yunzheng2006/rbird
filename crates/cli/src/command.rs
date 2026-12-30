//! 命令解析,语法取自 BIRD 的 `nest/config.Y`、`sysdep/unix/config.Y` 与各协议的 `config.Y`。
//!
//! 出错文字照 bison 的样子拼(`syntax error, unexpected …, expecting …`)。
//! 内部记号名不追求每一处都相同,但有没有错、应答编号必须一致。

use rbird_core::{Net, Prefix4, Prefix6};
use std::net::IpAddr;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SymClass {
    Proto,
    Template,
    Table,
    Filter,
    Function,
    Constant,
    Other,
}

/// 名字指的标签域或标签段,用下标说。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MplsSym {
    Domain(usize),
    /// 哪个域的哪一段。
    Range(usize, usize),
}

/// 解析时要查的当前配置。
pub trait SymTab {
    /// 有几个标签域。
    fn mpls_domains(&self) -> usize {
        0
    }
    fn mpls(&self, _name: &str) -> Option<MplsSym> {
        None
    }
    fn class(&self, name: &str) -> Option<SymClass>;
    /// 值是地址(按主机前缀)或前缀的常量。第二项表示是不是单个地址。
    fn net_const(&self, name: &str) -> Option<(Net, bool)>;
    /// `where …` / `filter …` 片段:检查并返回用掉的字节数,或错误文字。
    fn filter_len(&self, text: &str) -> Result<usize, String>;
    /// `flow4 { … }` 一类片段:前缀和用掉的字节数。
    fn flow(&self, _text: &str) -> Result<(Net, usize), String> {
        Err("syntax error".into())
    }
    /// 是不是配置语言的关键字。只影响报错里的记号名:控制口和配置共用一套词法。
    fn is_keyword(&self, _word: &str) -> bool {
        false
    }
}

/// 协议的选择方式(`proto_patt`)。
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Which {
    Name(String),
    Pattern(String),
    All,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reload {
    Both,
    In,
    Out,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExportMode {
    Preexport,
    Export,
    Noexport,
    Exported,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum AddrMode {
    #[default]
    Equal,
    For,
    In,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum TableArg {
    Name(String),
    All,
    /// `import table 协议.通道`
    Import(String, String),
    /// `export table 协议.通道`
    Export(String, String),
}

/// `show route` 的参数(`struct rt_show_data`)。
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct ShowRoute {
    pub addr: Option<Net>,
    pub addr_mode: AddrMode,
    pub tables: Vec<TableArg>,
    /// `table` 后面又写了 `export X`、`protocol X`:空表不列,对不上的表跳过。官方是写在最后的说了算。
    pub indirect: bool,
    /// `where …` 或 `filter …` 的原文。
    pub filter: Option<String>,
    pub verbose: bool,
    pub primary: bool,
    pub filtered: bool,
    /// 协议名,以及可选的通道名。
    pub export: Option<(ExportMode, String, Option<String>)>,
    pub protocol: Option<String>,
    pub stats: bool,
    pub count: bool,
}

/// `mrt dump`。
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct MrtDump {
    /// 指名的表优先于通配符。
    pub table: Option<String>,
    pub pattern: Option<String>,
    /// `where …` 或 `filter …` 的原文。
    pub filter: Option<String>,
    pub to: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct ShowBfd {
    pub proto: Option<String>,
    pub address: Option<Net>,
    pub iface: Option<String>,
    pub all: bool,
    pub ipv4: bool,
    pub ipv6: bool,
    pub direct: bool,
    pub multihop: bool,
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct ShowLsadb {
    pub scope: Option<LsaScope>,
    pub ty: Option<u32>,
    pub lsid: Option<u32>,
    pub router: Option<LsaRouter>,
    pub proto: Option<String>,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LsaScope {
    Global,
    Area(u32),
    Link,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LsaRouter {
    Own,
    Id(u32),
}

/// 时间格式:第一种格式、多久以前改用第二种(秒)、第二种格式。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TimeFormat {
    pub fmt1: String,
    pub limit: i64,
    pub fmt2: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Command {
    ShowStatus,
    ShowMemory,
    /// rbird 自己的命令都挂在 `show status` 下:官方 birdc 对 `show 新词` 会在本地拒绝,
    /// `show status 任意词` 才会原样发过来。
    ///
    /// 过载级别、各处用量、受限制的会话。
    ShowLoad,
    /// 内核路由写完了没有。`wait` 是最多等多少秒,`None` 只看现状。
    ShowKernel {
        wait: Option<u32>,
    },
    ShowProtocols {
        which: Which,
        all: bool,
    },
    ShowInterfaces {
        summary: bool,
    },
    ShowRoute(Box<ShowRoute>),
    /// 按类别,或按一个名字。
    ShowSymbols {
        class: Option<SymClass>,
        name: Option<String>,
    },
    ShowStatic(Option<String>),
    /// 只看哪个域、域里的哪一段(下标);`None` 是全部。
    ShowMplsRanges(Option<(usize, Option<usize>)>),
    ShowOspf(Option<String>),
    ShowOspfNeighbors(Option<String>, Option<String>),
    ShowOspfInterface(Option<String>, Option<String>),
    /// `state` 为假是 topology。
    ShowOspfState {
        proto: Option<String>,
        state: bool,
        all: bool,
    },
    ShowOspfLsadb(ShowLsadb),
    ShowBfd(ShowBfd),
    Configure {
        soft: bool,
        file: Option<String>,
        timeout: Option<u32>,
    },
    ConfigureCheck(Option<String>),
    /// 不应用,只列影响。
    ConfigurePlan {
        soft: bool,
        file: Option<String>,
    },
    ConfigureCommit {
        plan: String,
        timeout: Option<u32>,
    },
    ConfigureRollback(Option<String>),
    ConfigureHistory,
    /// 可以带计划编号。
    ConfigureConfirm(Option<String>),
    ConfigureUndo,
    ConfigureStatus,
    Down,
    GracefulRestart,
    Enable(Which, Option<String>),
    Disable(Which, Option<String>),
    Restart(Which, Option<String>),
    Reload(Reload, Which),
    Debug(Which, u32),
    DebugChannel(String, String, u32),
    Mrtdump(Which, u32),
    MrtDump(MrtDump),
    Echo {
        mask: u32,
        size: usize,
    },
    Restrict,
    TimeFormat(TimeFormat),
    Eval(String),
    /// BIRD 有、这里没做的。
    Unsupported(String),
}

impl Command {
    /// 固定的命令名,记日志、统计用。别的客户端看得到,所以不带参数,更不能带收到的原文:
    /// 原文里可能有终端控制字符,参数也可能是只有管理会话才该看到的。
    pub fn name(&self) -> &'static str {
        use Command::*;
        match self {
            ShowStatus => "show status",
            ShowMemory => "show memory",
            ShowLoad => "show status load",
            ShowKernel { .. } => "show status kernel",
            ShowProtocols { .. } => "show protocols",
            ShowInterfaces { .. } => "show interfaces",
            ShowRoute(_) => "show route",
            ShowSymbols { .. } => "show symbols",
            ShowStatic(_) => "show static",
            ShowMplsRanges(_) => "show mpls ranges",
            ShowOspf(_) => "show ospf",
            ShowOspfNeighbors(..) => "show ospf neighbors",
            ShowOspfInterface(..) => "show ospf interface",
            ShowOspfState { state: true, .. } => "show ospf state",
            ShowOspfState { .. } => "show ospf topology",
            ShowOspfLsadb(_) => "show ospf lsadb",
            ShowBfd(_) => "show bfd sessions",
            Configure { .. } => "configure",
            ConfigureCheck(_) => "configure check",
            ConfigurePlan { .. } => "configure plan",
            ConfigureCommit { .. } => "configure commit",
            ConfigureRollback(_) => "configure rollback",
            ConfigureHistory => "configure history",
            ConfigureConfirm(_) => "configure confirm",
            ConfigureUndo => "configure undo",
            ConfigureStatus => "configure status",
            Down => "down",
            GracefulRestart => "graceful restart",
            Enable(..) => "enable",
            Disable(..) => "disable",
            Restart(..) => "restart",
            Reload(..) => "reload",
            Debug(..) | DebugChannel(..) => "debug",
            Mrtdump(..) => "mrtdump",
            MrtDump(_) => "mrt dump",
            Echo { .. } => "echo",
            Restrict => "restrict",
            TimeFormat(_) => "timeformat",
            Eval(_) => "eval",
            Unsupported(_) => "unsupported command",
        }
    }

    /// 受限模式(`birdc -r`)下拒绝的命令。
    pub fn is_restricted(&self) -> bool {
        use Command::*;
        matches!(
            self,
            Configure { .. }
                | ConfigureCheck(_)
                | ConfigurePlan { .. }
                | ConfigureCommit { .. }
                | ConfigureRollback(_)
                | ConfigureHistory
                | ConfigureConfirm(_)
                | ConfigureUndo
                | Down
                | GracefulRestart
                | Enable(..)
                | Disable(..)
                | Restart(..)
                | Reload(..)
                | Debug(..)
                | DebugChannel(..)
                | Mrtdump(..)
                | MrtDump(_)
                | Unsupported(_)
        )
    }
}

/// 解除自动回退的缺省时限(`UNIX_DEFAULT_CONFIGURE_TIMEOUT`)。
/// `proto_patt` 能接受的词,按官方出错信息里的次序。
const PATT: &[&str] = &["CF_SYM_KNOWN", "TEXT", "ALL"];
const DEFAULT_TIMEOUT: u32 = 300;

#[derive(Clone, PartialEq, Debug)]
enum Tok<'a> {
    Word(&'a str),
    /// 单引号括起来的,一定是符号,不当关键字。
    Quoted(&'a str),
    Text(&'a str),
    Num(u64),
    Ip(IpAddr),
    Char(char),
    End,
}

struct P<'a> {
    text: &'a str,
    pos: usize,
    st: &'a dyn SymTab,
}

type R<T> = Result<T, String>;

/// 解析一行命令。错误文字直接作 `9001` 的应答。
pub fn parse(line: &str, st: &dyn SymTab) -> R<Command> {
    let mut p = P {
        text: line,
        pos: 0,
        st,
    };
    let c = p.command()?;
    p.end()?;
    Ok(c)
}

impl<'a> P<'a> {
    fn rest(&self) -> &'a str {
        self.text.get(self.pos..).unwrap_or("")
    }

    /// 看下一个记号,返回它和它结束的位置。
    fn scan(&self) -> R<(Tok<'a>, usize)> {
        let r = self.rest();
        let s = r.trim_start_matches([' ', '\t']);
        let at = self.pos + (r.len() - s.len());
        let Some(c) = s.chars().next() else {
            return Ok((Tok::End, at));
        };
        if c == '#' {
            return Ok((Tok::End, self.text.len()));
        }
        if c == '"' || c == '\'' {
            let body = s.get(1..).unwrap_or("");
            let Some(n) = body.find(c) else {
                return Err(if c == '"' {
                    "Unterminated string".into()
                } else {
                    "Unterminated symbol".into()
                });
            };
            let t = body.get(..n).unwrap_or("");
            let t = match c {
                '"' => Tok::Text(t),
                _ if self.st.class(t).is_some() => Tok::Quoted(t),
                // 单引号里不是已定义的名字:BIRD 接着按关键字找,与不加引号一样
                _ => Tok::Word(t),
            };
            return Ok((t, at + n + 2));
        }
        // 地址要先于单词和数字:`2001:db8::`、`fe80::1`、`192.0.2.1`
        let n = s
            .find(|c: char| !(c.is_ascii_hexdigit() || c == ':' || c == '.'))
            .unwrap_or(s.len());
        let a = s.get(..n).unwrap_or("");
        let next_is_word = s
            .get(n..)
            .and_then(|r| r.chars().next())
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if !next_is_word && (a.contains(':') || a.matches('.').count() == 3) {
            if let Ok(ip) = a.parse() {
                return Ok((Tok::Ip(ip), at + n));
            }
            if a.contains("::") || a.matches(':').count() > 1 {
                return Err(format!("Invalid IPv6 address {a}"));
            }
            if a.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
                return Err(format!("Invalid IPv4 address {a}"));
            }
        }
        let word = |s: &str| {
            s.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(s.len())
        };
        if c.is_ascii_digit() {
            let hex = s.strip_prefix("0x");
            let n = match hex {
                Some(h) => 2 + word(h),
                None => s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()),
            };
            let v = match hex {
                Some(_) => u64::from_str_radix(s.get(2..n).unwrap_or(""), 16),
                None => s.get(..n).unwrap_or("").parse(),
            };
            return match v {
                Ok(v) if v <= u32::MAX.into() => Ok((Tok::Num(v), at + n)),
                _ => Err("Number out of range".into()),
            };
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let n = word(s);
            return Ok((Tok::Word(s.get(..n).unwrap_or("")), at + n));
        }
        if c.is_ascii_graphic() {
            return Ok((Tok::Char(c), at + 1));
        }
        Err("Unknown character".into())
    }

    fn next(&mut self) -> R<Tok<'a>> {
        let (t, end) = self.scan()?;
        self.pos = end;
        Ok(t)
    }

    /// 下一个是关键字 `k` 就吃掉。
    fn eat(&mut self, k: &str) -> R<bool> {
        let (t, end) = self.scan()?;
        // 配置里起了这个名字的,词法就不再当它是关键字(BIRD 相同)
        let hit = matches!(t, Tok::Word(w) if w == k && self.st.class(w).is_none());
        if hit {
            self.pos = end;
        }
        Ok(hit)
    }
    /// 看下一个记号;配置里起了这个名字的词一律当名字给出,不再是关键字。
    fn peek_named(&self) -> R<(Tok<'a>, usize)> {
        Ok(match self.scan()? {
            (Tok::Word(w), end) if self.st.class(w).is_some() => (Tok::Quoted(w), end),
            t => t,
        })
    }
    /// 自己加的命令里的词,与配置里的名字无关。
    fn eat_own(&mut self, k: &str) -> R<bool> {
        let (t, end) = self.scan()?;
        let hit = matches!(t, Tok::Word(w) if w == k);
        if hit {
            self.pos = end;
        }
        Ok(hit)
    }
    fn eat_char(&mut self, c: char) -> R<bool> {
        let (t, end) = self.scan()?;
        let hit = t == Tok::Char(c);
        if hit {
            self.pos = end;
        }
        Ok(hit)
    }

    /// 现在的记号不该出现在这里。bison 只在候选不超过 4 个时才列出来。
    fn unexpected<T>(&self, expecting: &[&str]) -> R<T> {
        let (t, _) = self.scan()?;
        let name = match t {
            Tok::End => "END".into(),
            Tok::Text(_) => "TEXT".into(),
            Tok::Num(_) => "NUM".into(),
            Tok::Ip(IpAddr::V4(_)) => "IP4".into(),
            Tok::Ip(IpAddr::V6(_)) => "IP6".into(),
            Tok::Char(c) => format!("'{c}'"),
            Tok::Word(w) if KEYWORDS.contains(&w) && self.st.class(w).is_none() => {
                w.to_ascii_uppercase()
            }
            Tok::Word(w) | Tok::Quoted(w) => match self.st.class(w) {
                Some(_) => "CF_SYM_KNOWN".into(),
                None if self.st.is_keyword(w) => w.to_ascii_uppercase(),
                None => "CF_SYM_UNDEFINED".into(),
            },
        };
        let mut m = format!("syntax error, unexpected {name}");
        if !expecting.is_empty() && expecting.len() <= 4 {
            m += ", expecting ";
            m += &expecting.join(" or ");
        }
        Err(m)
    }

    fn end(&mut self) -> R<()> {
        match self.scan()?.0 {
            Tok::End => Ok(()),
            _ => self.unexpected(&["END"]),
        }
    }

    /// 已定义的符号。
    fn known(&mut self, expecting: &[&str]) -> R<(&'a str, SymClass)> {
        match self.opt_known()? {
            Some(s) => Ok(s),
            None => self.unexpected(expecting),
        }
    }
    fn opt_known(&mut self) -> R<Option<(&'a str, SymClass)>> {
        let (t, end) = self.scan()?;
        let name = match t {
            // 配置里起了这个名字就是它,哪怕与关键字同名(BIRD 的词法也先认符号)
            Tok::Word(w) if !KEYWORDS.contains(&w) || self.st.class(w).is_some() => w,
            Tok::Quoted(w) => w,
            _ => return Ok(None),
        };
        Ok(self.st.class(name).map(|c| {
            self.pos = end;
            (name, c)
        }))
    }
    fn assert_proto(s: (&str, SymClass)) -> R<String> {
        if s.1 == SymClass::Proto {
            Ok(s.0.into())
        } else {
            Err("Protocol name required".into())
        }
    }
    fn opt_proto(&mut self) -> R<Option<String>> {
        self.opt_known()?.map(Self::assert_proto).transpose()
    }
    fn opt_text(&mut self) -> R<Option<String>> {
        let (t, end) = self.scan()?;
        if let Tok::Text(s) = t {
            self.pos = end;
            return Ok(Some(s.into()));
        }
        Ok(None)
    }
    /// 命令末尾可有可无的说明。`show protocols` 会给所有人看,控制字符换成空格。
    fn reason(&mut self) -> R<Option<String>> {
        let clean = |s: String| s.replace(|c: char| c.is_control(), " ");
        let t = self.opt_text()?.map(clean);
        if t.is_none() && !matches!(self.scan()?.0, Tok::End) {
            return self.unexpected(&["END", "TEXT"]);
        }
        Ok(t)
    }
    fn number(&mut self) -> R<u32> {
        let (t, end) = self.scan()?;
        match t {
            Tok::Num(n) => {
                self.pos = end;
                Ok(n as u32)
            }
            _ => self.unexpected(&["NUM"]),
        }
    }
    /// `idval`:数字或点分十进制。
    fn idval(&mut self) -> R<u32> {
        let (t, end) = self.scan()?;
        if let Tok::Ip(IpAddr::V4(a)) = t {
            self.pos = end;
            return Ok(a.into());
        }
        self.number()
    }

    /// `proto_patt`
    fn which(&mut self, want: &[&str]) -> R<Which> {
        if self.eat("all")? {
            return Ok(Which::All);
        }
        if let Some(t) = self.opt_text()? {
            return Ok(Which::Pattern(t));
        }
        match self.opt_proto()? {
            Some(p) => Ok(Which::Name(p)),
            None => self.unexpected(want),
        }
    }

    /// 前缀,或(`host` 为真时)单个地址。
    fn net(&mut self, host: bool) -> R<Net> {
        if !host && self.eat("aspa")? {
            return Ok(Net::Aspa(self.number()?));
        }
        if !host && matches!(self.peek_named()?.0, Tok::Word("flow4" | "flow6")) {
            let frag = self.rest().trim_start();
            let at = self.text.len() - frag.len();
            let (n, used) = self.st.flow(frag)?;
            self.pos = at + used;
            return Ok(n);
        }
        let (t, end) = self.scan()?;
        let ip = match t {
            Tok::Ip(ip) => ip,
            _ => match self.opt_known()? {
                Some((n, _)) => {
                    return match self.st.net_const(n) {
                        Some((net, single)) if host || !single => Ok(net),
                        _ if host => Err("IP address or network constant expected".into()),
                        _ => Err("Network constant expected".into()),
                    }
                }
                None if host => return self.unexpected(&["IP4", "IP6", "VPN_RD", "CF_SYM_KNOWN"]),
                None => return self.unexpected(&[]),
            },
        };
        self.pos = end;
        if !self.eat_char('/')? {
            return if host {
                Ok(Net::host(ip))
            } else {
                self.unexpected(&["'/'"])
            };
        }
        let len = self.number()?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if len > max {
            return Err(format!("Invalid prefix length {len}"));
        }
        let l = len as u8;
        let (exact, masked, v) = match ip {
            IpAddr::V4(a) => (
                Prefix4::new(a, l).map(Net::Ip4),
                Prefix4::masked(a, l).map(Net::Ip4),
                4,
            ),
            IpAddr::V6(a) => (
                Prefix6::new(a, l).map(Net::Ip6),
                Prefix6::masked(a, l).map(Net::Ip6),
                6,
            ),
        };
        match (exact, masked) {
            (Some(n), _) => Ok(n),
            (None, Some(m)) => Err(format!(
                "Invalid IPv{v} prefix {ip}/{len}, maybe you wanted {m}"
            )),
            _ => Err(format!("Invalid prefix length {len}")),
        }
    }

    fn command(&mut self) -> R<Command> {
        let start = self.pos;
        let Tok::Word(w) = self.next()? else {
            self.pos = start;
            return self.unexpected(&[]);
        };
        Ok(match w {
            "show" => return self.show(),
            "configure" => return self.configure(),
            "down" => Command::Down,
            "graceful" => {
                if !self.eat("restart")? {
                    return self.unexpected(&["RESTART"]);
                }
                Command::GracefulRestart
            }
            "enable" => Command::Enable(self.which(PATT)?, self.reason()?),
            "disable" => Command::Disable(self.which(PATT)?, self.reason()?),
            "restart" => Command::Restart(self.which(PATT)?, self.reason()?),
            "reload" => {
                let dir = if self.eat("in")? {
                    Reload::In
                } else if self.eat("out")? {
                    Reload::Out
                } else {
                    Reload::Both
                };
                // 不带方向时可能的词超过四个,bison 就一个都不列
                let want = if dir == Reload::Both { &[][..] } else { PATT };
                Command::Reload(dir, self.which(want)?)
            }
            "debug" => {
                let who = self.which(PATT)?;
                if let Which::Name(p) = &who {
                    if self.eat_char('.')? {
                        let c = self.channel_name()?;
                        return Ok(Command::DebugChannel(p.clone(), c, self.mask(&DEBUG)?));
                    }
                    let mask = self.mask_or(&DEBUG, &["'.'"])?;
                    return Ok(Command::Debug(who, mask));
                }
                Command::Debug(who, self.mask(&DEBUG)?)
            }
            "mrtdump" => Command::Mrtdump(self.which(PATT)?, self.mask(&MRTDUMP)?),
            "echo" => {
                let mask = self.mask(&LOG)?;
                let mut size = 4096;
                if matches!(self.scan()?.0, Tok::Num(_)) {
                    size = self.number()? as usize;
                    if !(256..=65536).contains(&size) {
                        return Err("Invalid log buffer size".into());
                    }
                }
                Command::Echo { mask, size }
            }
            "restrict" => Command::Restrict,
            "timeformat" => Command::TimeFormat(self.timeformat()?),
            "eval" => {
                let t = self.rest().trim();
                if t.is_empty() {
                    return self.unexpected(&[]);
                }
                self.pos = self.text.len();
                Command::Eval(t.into())
            }
            "dump" => {
                let what = [
                    "resources",
                    "sockets",
                    "ao",
                    "events",
                    "interfaces",
                    "neighbors",
                    "attributes",
                    "routes",
                    "protocols",
                    "filter",
                ];
                return self.unsupported("dump", &what);
            }
            "mrt" => {
                if !self.eat("dump")? {
                    return self.unexpected(&["DUMP"]);
                }
                Command::MrtDump(self.mrt_dump()?)
            }
            _ => {
                self.pos = start;
                return self.unexpected(&[]);
            }
        })
    }

    /// `mrt dump` 的选项,次序不限,重复的以后写的为准。
    fn mrt_dump(&mut self) -> R<MrtDump> {
        let mut r = MrtDump::default();
        loop {
            let (t, end) = self.scan()?;
            let frag = self.rest().trim_start();
            match t {
                Tok::End => return Ok(r),
                Tok::Word("table") => {
                    self.pos = end;
                    if let Some(p) = self.opt_text()? {
                        r.pattern = Some(p);
                        continue;
                    }
                    let (n, c) = self.known(&["CF_SYM_KNOWN", "TEXT"])?;
                    if c != SymClass::Table {
                        return Err("Table name required".into());
                    }
                    r.table = Some(n.into());
                }
                Tok::Word("to") => {
                    self.pos = end;
                    match self.opt_text()? {
                        Some(f) => r.to = Some(f),
                        None => return self.unexpected(&["CF_SYM_KNOWN", "TEXT"]),
                    }
                }
                Tok::Word("where" | "filter") => {
                    let at = self.text.len() - frag.len();
                    let n = self.st.filter_len(frag)?;
                    r.filter = Some(frag.get(..n).unwrap_or(frag).trim_end().to_string());
                    self.pos = at + n;
                }
                _ => return self.unexpected(&["END", "TABLE", "FILTER", "WHERE", "TO"]),
            }
        }
    }

    /// 认得但没做的命令:整行吃掉,执行时明确报错。
    fn unsupported(&mut self, name: &str, second: &[&str]) -> R<Command> {
        for w in second {
            if self.eat(w)? {
                self.pos = self.text.len();
                return Ok(Command::Unsupported(format!("{name} {w}")));
            }
        }
        self.unexpected(&[])
    }

    fn show(&mut self) -> R<Command> {
        let start = self.pos;
        let Tok::Word(w) = self.next()? else {
            self.pos = start;
            return self.unexpected(&[]);
        };
        Ok(match w {
            "status" => {
                if self.eat_own("load")? {
                    Command::ShowLoad
                } else if self.eat_own("kernel")? {
                    let mut wait = None;
                    if self.eat_own("wait")? {
                        wait = Some(10);
                        if self.eat_own("timeout")? {
                            wait = Some(self.number()?);
                        }
                    }
                    Command::ShowKernel { wait }
                } else {
                    Command::ShowStatus
                }
            }
            "memory" => Command::ShowMemory,
            "protocols" => {
                let all = self.eat("all")?;
                let which = if let Some(t) = self.opt_text()? {
                    Which::Pattern(t)
                } else if let Some(p) = self.opt_proto()? {
                    Which::Name(p)
                } else if matches!(self.scan()?.0, Tok::End) {
                    Which::All
                } else if all {
                    return self.unexpected(&["END", "CF_SYM_KNOWN", "TEXT"]);
                } else {
                    return self.unexpected(&["END", "CF_SYM_KNOWN", "TEXT", "ALL"]);
                };
                Command::ShowProtocols { which, all }
            }
            "interfaces" => {
                let summary = self.eat("summary")?;
                if !summary && !matches!(self.scan()?.0, Tok::End) {
                    return self.unexpected(&["END", "SUMMARY"]);
                }
                Command::ShowInterfaces { summary }
            }
            "route" => Command::ShowRoute(Box::new(self.show_route()?)),
            "symbols" => {
                let mut class = None;
                let mut name = None;
                loop {
                    if let Some((n, _)) = self.opt_known()? {
                        name = Some(n.to_string());
                        continue;
                    }
                    let (t, end) = self.scan()?;
                    class = Some(match t {
                        Tok::Word("table") => SymClass::Table,
                        Tok::Word("filter") => SymClass::Filter,
                        Tok::Word("function") => SymClass::Function,
                        Tok::Word("protocol") => SymClass::Proto,
                        Tok::Word("template") => SymClass::Template,
                        Tok::End => return Ok(Command::ShowSymbols { class, name }),
                        _ => return self.unexpected(&[]),
                    });
                    self.pos = end;
                }
            }
            "static" => {
                let p = self.opt_proto()?;
                if p.is_none() && !matches!(self.scan()?.0, Tok::End) {
                    return self.unexpected(&["END", "CF_SYM_KNOWN"]);
                }
                Command::ShowStatic(p)
            }
            "ospf" => return self.show_ospf(),
            "bfd" => {
                if !self.eat("sessions")? {
                    return self.unexpected(&["SESSIONS"]);
                }
                Command::ShowBfd(self.show_bfd()?)
            }
            "mpls" => {
                if !self.eat("ranges")? {
                    return self.unexpected(&["RANGES"]);
                }
                Command::ShowMplsRanges(self.mpls_ranges()?)
            }
            "rip" => return self.unsupported("show rip", &["interfaces", "neighbors"]),
            "babel" => {
                let w = ["interfaces", "neighbors", "entries", "routes"];
                return self.unsupported("show babel", &w);
            }
            _ => {
                self.pos = start;
                return self.unexpected(&[]);
            }
        })
    }

    /// `show_mpls_ranges_args`
    fn mpls_ranges(&mut self) -> R<Option<(usize, Option<usize>)>> {
        const ONE: &str = "Only one MPLS label range expected";
        if self.st.mpls_domains() == 0 {
            return Err("No MPLS domain defined".into());
        }
        let (mut domain, mut range) = (None, None);
        loop {
            if let Some((n, _)) = self.opt_known()? {
                match self.st.mpls(n) {
                    Some(MplsSym::Domain(_)) if domain.is_some() => {
                        return Err("Only one MPLS domain expected".into())
                    }
                    Some(MplsSym::Domain(d)) => domain = Some(d),
                    Some(MplsSym::Range(..)) if range.is_some() => return Err(ONE.into()),
                    // 没先写域名也算"不是同一个域",官方就是这样比的
                    Some(MplsSym::Range(d, _)) if domain != Some(d) => {
                        return Err("MPLS label range from different MPLS domain".into())
                    }
                    Some(MplsSym::Range(_, r)) => range = Some(r),
                    None => return Err("MPLS domain or label range expected".into()),
                }
                continue;
            }
            let (t, end) = self.scan()?;
            let r = match t {
                Tok::End => return Ok(domain.map(|d| (d, range))),
                Tok::Word("static") => 0,
                Tok::Word("dynamic") => 1,
                _ => return self.unexpected(&["END", "CF_SYM_KNOWN", "STATIC", "DYNAMIC"]),
            };
            if range.is_some() {
                return Err(ONE.into());
            }
            self.pos = end;
            (domain, range) = (domain.or(Some(0)), Some(r));
        }
    }

    fn show_route(&mut self) -> R<ShowRoute> {
        let mut r = ShowRoute::default();
        let once = |r: &ShowRoute| match r.addr {
            Some(_) => Err("Only one prefix expected".to_string()),
            None => Ok(()),
        };
        loop {
            let (t, end) = self.peek_named()?;
            let Tok::Word(w) = t else {
                match t {
                    Tok::End => return Ok(r),
                    Tok::Ip(_) | Tok::Quoted(_) => {
                        let n = self.net(false)?;
                        once(&r)?;
                        r.addr = Some(n);
                        continue;
                    }
                    _ => return self.unexpected(&[]),
                }
            };
            if w == "where" || w == "filter" {
                let frag = self.rest().trim_start();
                let at = self.text.len() - frag.len();
                let n = self.st.filter_len(frag)?;
                if r.filter.is_some() {
                    return Err("Filter specified twice".into());
                }
                r.filter = Some(frag.get(..n).unwrap_or(frag).trim_end().to_string());
                self.pos = at + n;
                continue;
            }
            let mode = match w {
                "preexport" => Some(ExportMode::Preexport),
                "export" => Some(ExportMode::Export),
                "noexport" => Some(ExportMode::Noexport),
                "exported" => Some(ExportMode::Exported),
                _ => None,
            };
            if let Some(m) = mode {
                self.pos = end;
                if m == ExportMode::Export && self.eat("table")? {
                    let (p, c) = self.channel_arg()?;
                    r.tables.push(TableArg::Export(p, c));
                    r.indirect = false;
                    continue;
                }
                let p = Self::assert_proto(self.known(&[])?)?;
                let ch = if self.eat_char('.')? {
                    Some(self.channel_name()?)
                } else {
                    None
                };
                if r.export.is_some() {
                    return Err("Export specified twice".into());
                }
                r.export = Some((m, p, ch));
                r.indirect = true;
                continue;
            }
            match w {
                "all" => r.verbose = true,
                "primary" => r.primary = true,
                "filtered" => r.filtered = true,
                "stats" => (r.stats, r.count) = (true, false),
                "count" => (r.stats, r.count) = (true, true),
                "for" => {
                    self.pos = end;
                    let n = self.net(true)?;
                    once(&r)?;
                    (r.addr, r.addr_mode) = (Some(n), AddrMode::For);
                    continue;
                }
                "in" => {
                    self.pos = end;
                    let n = self.net(false)?;
                    once(&r)?;
                    if !matches!(n, Net::Ip4(_) | Net::Ip6(_)) {
                        return Err("Only IP networks accepted for 'in' argument".into());
                    }
                    (r.addr, r.addr_mode) = (Some(n), AddrMode::In);
                    continue;
                }
                "table" => {
                    self.pos = end;
                    r.indirect = false;
                    if self.eat("all")? {
                        r.tables.push(TableArg::All);
                        continue;
                    }
                    let (n, c) = self.known(&["CF_SYM_KNOWN", "ALL"])?;
                    if c != SymClass::Table {
                        return Err("Table name required".into());
                    }
                    r.tables.push(TableArg::Name(n.into()));
                    continue;
                }
                "import" => {
                    self.pos = end;
                    if !self.eat("table")? {
                        return self.unexpected(&["TABLE"]);
                    }
                    let (p, c) = self.channel_arg()?;
                    r.tables.push(TableArg::Import(p, c));
                    r.indirect = false;
                    continue;
                }
                "protocol" => {
                    self.pos = end;
                    let p = Self::assert_proto(self.known(&["CF_SYM_KNOWN"])?)?;
                    if r.protocol.is_some() {
                        return Err("Protocol specified twice".into());
                    }
                    r.protocol = Some(p);
                    r.indirect = true;
                    continue;
                }
                // 前缀常量
                _ => {
                    let n = self.net(false)?;
                    once(&r)?;
                    r.addr = Some(n);
                    continue;
                }
            }
            self.pos = end;
        }
    }

    fn channel_arg(&mut self) -> R<(String, String)> {
        let p = Self::assert_proto(self.known(&["CF_SYM_KNOWN"])?)?;
        if !self.eat_char('.')? {
            return self.unexpected(&["'.'"]);
        }
        Ok((p, self.channel_name()?))
    }

    /// `ipv4`、`ipv6-mpls`……
    fn channel_name(&mut self) -> R<String> {
        let (t, end) = self.scan()?;
        let Tok::Word(w) = t else {
            return self.unexpected(&[]);
        };
        const BASE: [&str; 12] = [
            "ipv4", "ipv6", "vpn4", "vpn6", "roa4", "roa6", "flow4", "flow6", "mpls", "pri", "sec",
            "aspa",
        ];
        if !BASE.contains(&w) {
            return self.unexpected(&[]);
        }
        self.pos = end;
        let r = self.rest();
        for suffix in ["-mc", "-mpls", "-sadr"] {
            if r.starts_with(suffix) {
                self.pos += suffix.len();
                return Ok(format!("{w}{suffix}"));
            }
        }
        Ok(w.into())
    }

    /// `optproto opttext`,后面必须结束。`more` 是这个位置还允许的别的词。
    fn proto_text(&mut self, more: &[&str]) -> R<(Option<String>, Option<String>)> {
        let p = self.opt_proto()?;
        let t = self.opt_text()?;
        if !matches!(self.scan()?.0, Tok::End) {
            let mut want = vec!["END"];
            match (&p, &t) {
                (_, Some(_)) => {}
                (Some(_), None) => want.push("TEXT"),
                (None, None) => {
                    want.extend(["CF_SYM_KNOWN", "TEXT"]);
                    want.extend(more);
                }
            }
            return self.unexpected(&want);
        }
        Ok((p, t))
    }

    fn show_ospf(&mut self) -> R<Command> {
        let (t, end) = self.peek_named()?;
        let w = match t {
            Tok::Word(w) => w,
            _ => "",
        };
        let known = ["neighbors", "interface", "topology", "state", "lsadb"].contains(&w);
        if known {
            self.pos = end;
        }
        Ok(match w {
            "neighbors" | "interface" => {
                let (p, t) = self.proto_text(&[])?;
                match w {
                    "neighbors" => Command::ShowOspfNeighbors(p, t),
                    _ => Command::ShowOspfInterface(p, t),
                }
            }
            "topology" | "state" => {
                let all = self.eat("all")?;
                let more: &[&str] = if all { &[] } else { &["ALL"] };
                let (proto, _) = self.proto_text(more)?;
                Command::ShowOspfState {
                    proto,
                    state: w == "state",
                    all,
                }
            }
            "lsadb" => {
                let mut a = ShowLsadb::default();
                loop {
                    let (t, end) = self.peek_named()?;
                    let w = match t {
                        Tok::End => break,
                        Tok::Word(w) => w,
                        Tok::Quoted(_) => "",
                        _ => return self.unexpected(&[]),
                    };
                    let take = ["global", "area", "link", "type", "lsid", "self", "router"];
                    if take.contains(&w) {
                        self.pos = end;
                    }
                    match w {
                        "global" => a.scope = Some(LsaScope::Global),
                        "area" => a.scope = Some(LsaScope::Area(self.idval()?)),
                        "link" => a.scope = Some(LsaScope::Link),
                        "type" => a.ty = Some(self.number()?),
                        "lsid" => a.lsid = Some(self.idval()?),
                        "self" => a.router = Some(LsaRouter::Own),
                        "router" => a.router = Some(LsaRouter::Id(self.idval()?)),
                        _ => a.proto = Some(Self::assert_proto(self.known(&[])?)?),
                    }
                }
                Command::ShowOspfLsadb(a)
            }
            _ => {
                let p = self.opt_proto()?;
                if p.is_none() && !matches!(self.scan()?.0, Tok::End) {
                    return self.unexpected(&[]);
                }
                Command::ShowOspf(p)
            }
        })
    }

    fn show_bfd(&mut self) -> R<ShowBfd> {
        let mut a = ShowBfd::default();
        loop {
            let (t, end) = self.peek_named()?;
            let w = match t {
                Tok::End => return Ok(a),
                Tok::Word(w) => w,
                Tok::Quoted(_) => "",
                _ => return self.unexpected(&[]),
            };
            let exclusive =
                |x: &str, y: &str| Err(format!("Options '{x}' and '{y}' are mutually exclusive"));
            match w {
                "address" | "interface" | "dev" => {
                    self.pos = end;
                    if w == "address" {
                        a.address = Some(self.net(true)?);
                    } else {
                        match self.opt_text()? {
                            Some(t) => a.iface = Some(t),
                            None => return self.unexpected(&["TEXT", "CF_SYM_KNOWN"]),
                        }
                    }
                    continue;
                }
                "all" => a.all = true,
                "ipv4" => a.ipv4 = true,
                "ipv6" => a.ipv6 = true,
                "direct" => a.direct = true,
                "multihop" => a.multihop = true,
                _ => {
                    a.proto = Some(Self::assert_proto(self.known(&[])?)?);
                    continue;
                }
            }
            self.pos = end;
            if a.ipv4 && a.ipv6 {
                return exclusive("ipv4", "ipv6");
            }
            if a.direct && a.multihop {
                return exclusive("direct", "multihop");
            }
        }
    }

    /// 计划或版本的编号:一个不带空白的词。对不对由守护进程判断。
    fn opt_id(&mut self) -> Option<String> {
        let rest = self.text.get(self.pos..)?;
        let w = rest.split_whitespace().next()?;
        self.pos += rest.len() - rest.trim_start().len() + w.len();
        Some(w.to_string())
    }

    /// `-r 秒数`:rbird 自己的短写法,等于 `timeout 秒数`,只能写在最后。官方在这个位置一律报语法错误,
    /// 所以不带数、写 0 都不猜,直接说清楚该怎么写。
    fn undo_after(&mut self) -> R<Option<u32>> {
        let rest = self.rest().trim_start_matches([' ', '\t']);
        let Some(arg) = rest.strip_prefix("-r") else {
            return Ok(None);
        };
        if arg.starts_with(|c: char| !matches!(c, ' ' | '\t' | '#')) {
            return Ok(None);
        }
        self.pos = self.text.len() - arg.len();
        match self.scan()?.0 {
            Tok::Num(n) if n > 0 => {
                let n = self.number()?;
                match self.scan()?.0 {
                    Tok::End => Ok(Some(n)),
                    _ => self.unexpected(&["END"]),
                }
            }
            _ => Err(
                "syntax error, -r needs a number of seconds, at least 1 (like `configure -r 60')"
                    .into(),
            ),
        }
    }

    fn configure(&mut self) -> R<Command> {
        for (w, c) in [
            ("undo", Command::ConfigureUndo),
            ("status", Command::ConfigureStatus),
            ("history", Command::ConfigureHistory),
        ] {
            if self.eat(w)? {
                return Ok(c);
            }
        }
        if self.eat("check")? {
            let file = self.opt_text()?;
            if file.is_none() && !matches!(self.scan()?.0, Tok::End) {
                return self.unexpected(&["END", "TEXT"]);
            }
            return Ok(Command::ConfigureCheck(file));
        }
        if self.eat("confirm")? {
            return Ok(Command::ConfigureConfirm(self.opt_id()));
        }
        if self.eat_own("rollback")? {
            return Ok(Command::ConfigureRollback(self.opt_id()));
        }
        if self.eat_own("plan")? {
            return Ok(Command::ConfigurePlan {
                soft: self.eat("soft")?,
                file: self.opt_text()?,
            });
        }
        if self.eat_own("commit")? {
            let plan = self.opt_id().ok_or("Plan number expected")?;
            let timeout = if self.eat_own("timeout")? {
                Some(self.number()?)
            } else {
                self.undo_after()?
            };
            return Ok(Command::ConfigureCommit { plan, timeout });
        }
        let soft = self.eat("soft")?;
        let file = self.opt_text()?;
        let mut timeout = None;
        if self.eat("timeout")? {
            timeout = Some(match self.scan()?.0 {
                Tok::End => DEFAULT_TIMEOUT,
                _ => self.number()?,
            });
        } else if let Some(t) = self.undo_after()? {
            timeout = Some(t);
        } else if !matches!(self.scan()?.0, Tok::End) {
            return self.unexpected(match (&file, soft) {
                (Some(_), _) => &["END", "TIMEOUT"],
                (None, true) => &["END", "TEXT", "TIMEOUT"],
                (None, false) => &[],
            });
        }
        Ok(Command::Configure {
            soft,
            file,
            // `timeout 0` 等于没有时限
            timeout: timeout.filter(|t| *t > 0),
        })
    }

    /// `all | off | { a, b, … }`
    fn mask(&mut self, names: &[(&str, u32)]) -> R<u32> {
        self.mask_or(names, &[])
    }
    /// `more`:这个位置还允许的别的记号,报错时要列出来。
    fn mask_or(&mut self, names: &[(&str, u32)], more: &[&str]) -> R<u32> {
        if self.eat("all")? {
            return Ok(!0);
        }
        if self.eat("off")? {
            return Ok(0);
        }
        if !self.eat_char('{')? {
            return self.unexpected(&[more, &["OFF", "'{'", "ALL"]].concat());
        }
        let mut m = 0;
        loop {
            let (t, end) = self.scan()?;
            let hit = match t {
                Tok::Word(w) => names.iter().find(|n| n.0 == w),
                _ => None,
            };
            let Some((_, bit)) = hit else {
                return self.unexpected(&[]);
            };
            m |= bit;
            self.pos = end;
            if self.eat_char('}')? {
                return Ok(m);
            }
            if !self.eat_char(',')? {
                return self.unexpected(&["'}'", "','"]);
            }
        }
    }

    fn timeformat(&mut self) -> R<TimeFormat> {
        if self.eat("iso")? {
            let long = if self.eat("long")? {
                true
            } else if self.eat("short")? {
                false
            } else {
                return self.unexpected(&["SHORT", "LONG"]);
            };
            let frac = if self.eat("ms")? {
                ".%3f"
            } else if self.eat("us")? {
                ".%6f"
            } else {
                ""
            };
            return Ok(iso(long, frac));
        }
        let Some(fmt1) = self.opt_text()? else {
            return self.unexpected(&["TEXT", "ISO"]);
        };
        let mut f = TimeFormat {
            fmt1,
            limit: 0,
            fmt2: None,
        };
        if !matches!(self.scan()?.0, Tok::End) {
            f.limit = self.number()?.into();
            match self.opt_text()? {
                Some(t) => f.fmt2 = Some(t),
                None => return self.unexpected(&[]),
            }
        }
        // `TM_DATETIME_BUFFER_SIZE`
        if [Some(&f.fmt1), f.fmt2.as_ref()]
            .into_iter()
            .flatten()
            .any(|t| t.len() + 1 > 32)
        {
            return Err("Format string too long".into());
        }
        Ok(f)
    }
}

/// `TM_ISO_SHORT_*` / `TM_ISO_LONG_*`
pub fn iso(long: bool, frac: &str) -> TimeFormat {
    if long {
        TimeFormat {
            fmt1: format!("%F %T{frac}"),
            limit: 0,
            fmt2: None,
        }
    } else {
        TimeFormat {
            fmt1: format!("%T{frac}"),
            limit: 20 * 3600,
            fmt2: Some("%F".into()),
        }
    }
}

const DEBUG: [(&str, u32); 6] = [
    ("states", 1),
    ("routes", 2),
    ("filters", 4),
    ("interfaces", 8),
    ("events", 16),
    ("packets", 32),
];
const MRTDUMP: [(&str, u32); 2] = [("states", 1), ("messages", 2)];
const LOG: [(&str, u32); 9] = [
    ("debug", 1 << 1),
    ("trace", 1 << 2),
    ("info", 1 << 3),
    ("remote", 1 << 4),
    ("warning", 1 << 5),
    ("error", 1 << 6),
    ("auth", 1 << 7),
    ("fatal", 1 << 8),
    ("bug", 1 << 9),
];

/// 命令里用到的关键字。
const KEYWORDS: &[&str] = &[
    "address",
    "all",
    "area",
    "attributes",
    "bfd",
    "bgp",
    "check",
    "configure",
    "confirm",
    "count",
    "debug",
    "dev",
    "device",
    "direct",
    "disable",
    "down",
    "dump",
    "dynamic",
    "echo",
    "enable",
    "eval",
    "events",
    "export",
    "exported",
    "filter",
    "filtered",
    "filters",
    "for",
    "function",
    "global",
    "graceful",
    "import",
    "in",
    "interface",
    "interfaces",
    "ipv4",
    "ipv6",
    "iso",
    "kernel",
    "link",
    "long",
    "lsadb",
    "lsid",
    "memory",
    "mpls",
    "ms",
    "multihop",
    "neighbors",
    "noexport",
    "off",
    "ospf",
    "out",
    "packets",
    "pipe",
    "preexport",
    "primary",
    "protocol",
    "protocols",
    "ranges",
    "reload",
    "restart",
    "restrict",
    "roa",
    "roa4",
    "roa6",
    "route",
    "router",
    "routes",
    "rpki",
    "self",
    "sessions",
    "short",
    "show",
    "soft",
    "state",
    "states",
    "static",
    "stats",
    "status",
    "summary",
    "symbols",
    "table",
    "template",
    "timeformat",
    "timeout",
    "topology",
    "type",
    "undo",
    "us",
    "where",
];

#[cfg(test)]
mod tests {
    use super::*;

    struct S;
    impl SymTab for S {
        fn mpls_domains(&self) -> usize {
            2
        }
        fn mpls(&self, n: &str) -> Option<MplsSym> {
            Some(match n {
                "dom1" => MplsSym::Domain(0),
                "dom2" => MplsSym::Domain(1),
                "rng2" => MplsSym::Range(1, 2),
                _ => return None,
            })
        }
        fn class(&self, n: &str) -> Option<SymClass> {
            Some(match n {
                "s1" | "b1" | "device1" | "dump" | "a-b" => SymClass::Proto,
                "t1" | "master4" => SymClass::Table,
                "f1" => SymClass::Filter,
                "X" | "NET" | "ADDR" => SymClass::Constant,
                "dom1" | "dom2" | "rng2" => SymClass::Other,
                _ => return None,
            })
        }
        fn net_const(&self, n: &str) -> Option<(Net, bool)> {
            match n {
                "NET" => Some((Net::Ip4(Prefix4::new([10, 0, 0, 0].into(), 8)?), false)),
                "ADDR" => Some((Net::host([10, 0, 0, 1].into()), true)),
                _ => None,
            }
        }
        /// 测试用:到下一个分号或 `all` 为止。
        fn filter_len(&self, t: &str) -> Result<usize, String> {
            if t == "where" {
                return Err("syntax error, unexpected END".into());
            }
            Ok(t.find(" all").unwrap_or(t.len()))
        }
    }
    fn ok(s: &str) -> Command {
        parse(s, &S).unwrap_or_else(|e| panic!("{s}: {e}"))
    }
    fn err(s: &str) -> String {
        match parse(s, &S) {
            Ok(c) => panic!("{s}: {c:?}"),
            Err(e) => e,
        }
    }
    #[test]
    fn names_never_carry_what_the_client_sent() {
        for (s, want) in [
            ("show route for 192.0.2.1 table t1 all", "show route"),
            ("show status", "show status"),
            ("configure \"/etc/private.conf\" timeout 5", "configure"),
            ("disable s1 \"why\"", "disable"),
            ("debug b1 all", "debug"),
        ] {
            assert_eq!(ok(s).name(), want, "{s}");
        }
        // 说明里的控制字符:终端转义不能原样进 `show protocols`
        let Command::Disable(_, Some(m)) = ok("disable s1 \"a\x1b[31m\u{9b}b\x07\"") else {
            panic!()
        };
        assert_eq!(m, "a [31m b ");
    }

    #[test]
    fn mpls_ranges() {
        let show = |s: &str| ok(&format!("show mpls ranges {s}"));
        for (s, want) in [
            ("", None),
            ("dom2", Some((1, None))),
            ("static", Some((0, Some(0)))),
            ("dom2 dynamic", Some((1, Some(1)))),
            ("dom2 rng2", Some((1, Some(2)))),
        ] {
            assert_eq!(show(s), Command::ShowMplsRanges(want), "{s}");
        }
        for (s, want) in [
            ("dom1 dom2", "Only one MPLS domain expected"),
            ("static dynamic", "Only one MPLS label range expected"),
            ("dom1 rng2", "MPLS label range from different MPLS domain"),
            ("rng2", "MPLS label range from different MPLS domain"),
            ("t1", "MPLS domain or label range expected"),
        ] {
            assert_eq!(err(&format!("show mpls ranges {s}")), want);
        }
    }

    fn route(s: &str) -> ShowRoute {
        match ok(s) {
            Command::ShowRoute(r) => *r,
            c => panic!("{c:?}"),
        }
    }

    #[test]
    fn errors_are_the_ones_official_bird_gives() {
        // 左边是命令,右边是官方 2.17.5 的原文
        for (c, e) in [
            ("show", "syntax error, unexpected END"),
            ("disable nosuch", "syntax error, unexpected CF_SYM_UNDEFINED, expecting CF_SYM_KNOWN or TEXT or ALL"),
            ("show ospf nosuch", "syntax error, unexpected CF_SYM_UNDEFINED"),
            ("show ospf neighbors nosuch", "syntax error, unexpected CF_SYM_UNDEFINED, expecting END or CF_SYM_KNOWN or TEXT"),
            ("show ospf interface s1 nosuch", "syntax error, unexpected CF_SYM_UNDEFINED, expecting END or TEXT"),
            ("show ospf state nosuch", "syntax error, unexpected CF_SYM_UNDEFINED, expecting END or CF_SYM_KNOWN or TEXT or ALL"),
            ("show ospf topology all nosuch", "syntax error, unexpected CF_SYM_UNDEFINED, expecting END or CF_SYM_KNOWN or TEXT"),
            ("show ospf lsadb nosuch", "syntax error, unexpected CF_SYM_UNDEFINED"),
            ("show bfd sessions nosuch", "syntax error, unexpected CF_SYM_UNDEFINED"),
            ("show ospf neighbors \"x\" y", "syntax error, unexpected CF_SYM_UNDEFINED, expecting END"),
            ("show foo", "syntax error, unexpected CF_SYM_UNDEFINED"),
            ("show protocols s1 extra", "syntax error, unexpected CF_SYM_UNDEFINED, expecting END"),
            ("show protocols t1", "Protocol name required"),
            ("show protocols foo-bar", "syntax error, unexpected CF_SYM_UNDEFINED, expecting END or CF_SYM_KNOWN or TEXT or ALL"),
            ("show route foo", "syntax error, unexpected CF_SYM_UNDEFINED"),
            ("show route table nosuch", "syntax error, unexpected CF_SYM_UNDEFINED, expecting CF_SYM_KNOWN or ALL"),
            ("show route 192.0.2.1/24", "Invalid IPv4 prefix 192.0.2.1/24, maybe you wanted 192.0.2.0/24"),
            ("show route 192.0.2.1", "syntax error, unexpected END, expecting '/'"),
            ("show route 198.51.100.0/24 for 1.2.3.4", "Only one prefix expected"),
            ("show route protocol s1 protocol s1", "Protocol specified twice"),
            ("show route protocol t1", "Protocol name required"),
            ("show route protocol nosuch", "syntax error, unexpected CF_SYM_UNDEFINED, expecting CF_SYM_KNOWN"),
            ("show route export s1 export s1", "Export specified twice"),
            ("show route s1", "Network constant expected"),
            ("show route where", "syntax error, unexpected END"),
            ("show static nosuch", "syntax error, unexpected CF_SYM_UNDEFINED, expecting END or CF_SYM_KNOWN"),
            ("show static s1 s1", "syntax error, unexpected CF_SYM_KNOWN, expecting END"),
            ("show symbols nosuch", "syntax error, unexpected CF_SYM_UNDEFINED"),
            ("show interfaces foo", "syntax error, unexpected CF_SYM_UNDEFINED, expecting END or SUMMARY"),
            ("show roa", "syntax error, unexpected ROA"),
            ("disable 'in'", "syntax error, unexpected IN, expecting CF_SYM_KNOWN or TEXT or ALL"),
            ("reload 'in'", "syntax error, unexpected END, expecting CF_SYM_KNOWN or TEXT or ALL"),
            ("show protocols 'nosuch'", "syntax error, unexpected CF_SYM_UNDEFINED, expecting END or CF_SYM_KNOWN or TEXT or ALL"),
            ("disable all s1", "syntax error, unexpected CF_SYM_KNOWN, expecting END or TEXT"),
            ("disable all \"x\" s1", "syntax error, unexpected CF_SYM_KNOWN, expecting END"),
            ("debug s1 nope", "syntax error, unexpected CF_SYM_UNDEFINED, expecting '.' or OFF or '{' or ALL"),
            ("debug all nope", "syntax error, unexpected CF_SYM_UNDEFINED, expecting OFF or '{' or ALL"),
            ("eval", "syntax error, unexpected END"),
            ("reload nosuch", "syntax error, unexpected CF_SYM_UNDEFINED"),
            ("echo { debug } 10", "Invalid log buffer size"),
            ("configure bogus", "syntax error, unexpected CF_SYM_UNDEFINED"),
            ("timeformat bogus", "syntax error, unexpected CF_SYM_UNDEFINED, expecting TEXT or ISO"),
            ("configure check -r", "syntax error, unexpected '-', expecting END or TEXT"),
            ("configure timeout 5 -r 60", "syntax error, unexpected '-', expecting END"),
            ("configure -rx", "syntax error, unexpected '-'"),
            ("configure soft 60", "syntax error, unexpected NUM, expecting END or TEXT or TIMEOUT"),
            ("configure \"x\" 60", "syntax error, unexpected NUM, expecting END or TIMEOUT"),
            ("configure -r", "syntax error, -r needs a number of seconds, at least 1 (like `configure -r 60')"),
            ("configure soft -r 0", "syntax error, -r needs a number of seconds, at least 1 (like `configure -r 60')"),
            ("configure commit 3 -r x", "syntax error, -r needs a number of seconds, at least 1 (like `configure -r 60')"),
            ("configure -r 60 soft", "syntax error, unexpected SOFT, expecting END"),
            ("configure check \"x\" y", "syntax error, unexpected CF_SYM_UNDEFINED, expecting END"),
            ("graceful", "syntax error, unexpected END, expecting RESTART"),
            ("dump", "syntax error, unexpected END"),
            ("down now", "syntax error, unexpected CF_SYM_UNDEFINED, expecting END"),
            ("nonsense", "syntax error, unexpected CF_SYM_UNDEFINED"),
            ("show status extra", "syntax error, unexpected CF_SYM_UNDEFINED, expecting END"),
        ] {
            assert_eq!(err(c), e, "{c}");
        }
    }

    #[test]
    fn show_route_arguments_combine_in_any_order() {
        let r = route("show route primary protocol s1 count");
        assert!(r.primary && r.stats && r.count && r.protocol.as_deref() == Some("s1"));
        let r = route("show route 2001:db8::/32 protocol b1 all");
        assert_eq!(r.addr.unwrap().to_string(), "2001:db8::/32");
        assert!(r.verbose && r.addr_mode == AddrMode::Equal);
        let r = route("show route for fe80::1 table t1 table master4");
        assert_eq!(r.addr.unwrap().to_string(), "fe80::1/128");
        assert_eq!(r.tables.len(), 2);
        let r = route("show route where (1, 2, 3) ~ bgp_large_community all");
        assert_eq!(
            r.filter.as_deref(),
            Some("where (1, 2, 3) ~ bgp_large_community")
        );
        assert!(r.verbose);
        assert_eq!(route("show route in NET").addr_mode, AddrMode::In);
        assert!(route("show route for ADDR").addr.is_some());
        assert_eq!(
            route("show route export b1.ipv6-mpls").export,
            Some((ExportMode::Export, "b1".into(), Some("ipv6-mpls".into())))
        );
        assert_eq!(
            route("show route import table b1.ipv4").tables,
            [TableArg::Import("b1".into(), "ipv4".into())]
        );
        assert_eq!(route("show route table all").tables, [TableArg::All]);
        // 与关键字同名的加不加单引号都行,带特殊字符的要加
        assert_eq!(
            route("show route protocol dump").protocol.as_deref(),
            Some("dump")
        );
        assert_eq!(
            route("show route protocol 'dump'").protocol.as_deref(),
            Some("dump")
        );
        assert_eq!(
            route("show route protocol 'a-b'").protocol.as_deref(),
            Some("a-b")
        );
    }

    /// 协议名恰好是关键字。
    struct Shadow;
    impl SymTab for Shadow {
        fn class(&self, n: &str) -> Option<SymClass> {
            let protos = [
                "all", "in", "out", "off", "state", "self", "ipv4", "primary",
            ];
            if n == "table" {
                return Some(SymClass::Filter);
            }
            protos.contains(&n).then_some(SymClass::Proto)
        }
        fn net_const(&self, _: &str) -> Option<(Net, bool)> {
            None
        }
        fn filter_len(&self, t: &str) -> R<usize> {
            Ok(t.len())
        }
    }

    #[test]
    fn a_protocol_named_like_a_keyword_is_only_that_protocol() {
        let one = |n: &str| Which::Name(n.into());
        let ok = |c: &str| parse(c, &Shadow).unwrap_or_else(|e| panic!("{c}: {e}"));
        assert_eq!(ok("disable all"), Command::Disable(one("all"), None));
        assert_eq!(ok("disable 'all'"), Command::Disable(one("all"), None));
        assert_eq!(ok("enable all"), Command::Enable(one("all"), None));
        assert_eq!(ok("restart all"), Command::Restart(one("all"), None));
        for (c, dir, n) in [
            ("reload all", Reload::Both, "all"),
            ("reload in", Reload::Both, "in"),
            ("reload out", Reload::Both, "out"),
        ] {
            assert_eq!(ok(c), Command::Reload(dir, one(n)), "{c}");
        }
        assert_eq!(
            ok("debug all { states }"),
            Command::Debug(one("all"), DEBUG[0].1)
        );
        assert_eq!(
            ok("show protocols all"),
            Command::ShowProtocols {
                which: one("all"),
                all: false
            }
        );
        assert_eq!(
            ok("show ospf state"),
            Command::ShowOspf(Some("state".into()))
        );
        let Command::ShowOspfLsadb(a) = ok("show ospf lsadb self") else {
            panic!()
        };
        assert!(a.router.is_none() && a.proto.as_deref() == Some("self"));
        for n in ["all", "ipv4"] {
            let Command::ShowBfd(a) = ok(&format!("show bfd sessions {n}")) else {
                panic!()
            };
            assert!(!a.all && !a.ipv4 && a.proto.as_deref() == Some(n));
        }
        // 说不通的照样报错,绝不退回去按关键字动全部
        for c in [
            "disable table",
            "reload in all",
            "restart all all",
            "debug all all",
            "show route all",
            "show route table all",
        ] {
            assert!(parse(c, &Shadow).is_err(), "{c}");
        }
    }

    #[test]
    fn everything_the_agent_sends_parses() {
        for c in [
            "show status",
            "show protocols",
            "show protocols all",
            "show protocols b1",
            "show interfaces",
            "show route protocol b1 all",
            "show route protocol b1",
            "show route table t1 count",
            "show route primary protocol b1 count",
            "show route 192.0.2.0/24 protocol b1 primary",
            "show ospf neighbors",
            "show ospf neighbors b1",
            "show ospf topology b1",
            "show static s1",
            "configure",
            "configure soft",
            "configure check \"/etc/bird/bird.conf\"",
            "configure timeout 60",
            "configure confirm",
            "configure undo",
            "show status load",
            "show status kernel",
            "show status kernel wait",
            "show status kernel wait timeout 0",
            "enable b1",
            "disable b1",
            "restart b1",
            "reload in b1",
            "reload out b1",
            "debug all { states, events }",
            "down",
        ] {
            ok(c);
        }
        assert_eq!(
            ok("configure soft \"/x\" timeout"),
            Command::Configure {
                soft: true,
                file: Some("/x".into()),
                timeout: Some(300)
            }
        );
        // `-r 秒数` 与 `timeout 秒数` 是同一条命令
        for (short, long) in [
            ("configure -r 60", "configure timeout 60"),
            ("configure soft -r 60", "configure soft timeout 60"),
            (
                "configure \"/x\" -r 60 # note",
                "configure \"/x\" timeout 60",
            ),
            (
                "configure soft \"/x\" -r 60",
                "configure soft \"/x\" timeout 60",
            ),
            ("configure commit 3 -r 60", "configure commit 3 timeout 60"),
        ] {
            assert_eq!(ok(short), ok(long), "{short}");
        }
        assert_eq!(
            ok("disable \"p*\" \"bye\""),
            Command::Disable(Which::Pattern("p*".into()), Some("bye".into()))
        );
        assert_eq!(
            ok("debug all { states, events }"),
            Command::Debug(Which::All, 17)
        );
        assert_eq!(
            ok("debug s1.ipv4 off"),
            Command::DebugChannel("s1".into(), "ipv4".into(), 0)
        );
        assert_eq!(
            ok("show ospf lsadb area 0.0.0.1 type 1 self b1"),
            Command::ShowOspfLsadb(ShowLsadb {
                scope: Some(LsaScope::Area(1)),
                ty: Some(1),
                router: Some(LsaRouter::Own),
                proto: Some("b1".into()),
                lsid: None,
            })
        );
        assert!(ok("configure").is_restricted() && !ok("show route").is_restricted());
        assert!(!ok("configure status").is_restricted());
    }

    #[test]
    fn random_input_never_panics() {
        let words = [
            "show",
            "route",
            "protocols",
            "all",
            "for",
            "in",
            "table",
            "t1",
            "s1",
            "\"",
            "'",
            "{",
            "}",
            ",",
            ".",
            "/",
            "192.0.2.0",
            "::",
            "2001:db8::/32",
            "/33",
            "-",
            "é",
            "\t",
            "configure",
            "timeout",
            "9999999999",
            "0x",
            "0xffffffffff",
            "echo",
            "debug",
            "where",
            "export",
            "ospf",
            "lsadb",
            "area",
            "bfd",
            "sessions",
            "address",
            "1",
            "...",
            ":::",
        ];
        let mut x = 0x1234_5678_9abc_def1u64;
        for _ in 0..200_000 {
            let mut s = String::new();
            for _ in 0..(x >> 60) {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                s += words[(x % words.len() as u64) as usize];
                if x & 0x100 != 0 {
                    s.push(' ');
                }
            }
            x = x.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
            let _ = parse(&s, &S);
        }
    }
}
