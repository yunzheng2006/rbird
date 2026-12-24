//! 顶层语句与全局项(`nest/config.Y`、`nest/mpls.Y`、`sysdep/unix/config.Y`)。

use super::lex::{host_net, Tok};
use super::{iso, iso_short, PResult, Parser, Symbol};
use crate::config::*;
use crate::lang::inst::{Ea, EaKind};
use crate::lang::net::{from_v6, NetKind, Px};
use crate::lang::value::{FType, Value};
use crate::Config;
use rbird_bgp_types::attr;
use rbird_core::{AttrCode, Net, NetType, RouterId, TableId};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// 自定义属性的编号。BIRD 按(名字,类型)登记在进程里,换配置后同名同类型的沿用原编号,
/// 这样旧路由里的值还认得。这里也是进程级的。
static CUSTOM: Mutex<Vec<(String, FType)>> = Mutex::new(Vec::new());

/// `show route all` 里自定义属性的名字(`ea_custom_name`)。
pub fn custom_attr_name(c: AttrCode) -> Option<String> {
    if !c.is_custom() {
        return None;
    }
    let t = CUSTOM.lock().unwrap_or_else(|e| e.into_inner());
    t.get((c.0 & !AttrCode::CUSTOM_BIT) as usize)
        .map(|x| x.0.clone())
}

fn custom_attr(name: &str, t: FType) -> Result<Ea, String> {
    let kind = match t {
        FType::Int => EaKind::Int,
        FType::Ip => EaKind::Ip,
        FType::Quad => EaKind::RouterId,
        FType::Path => EaKind::Path,
        FType::Clist => EaKind::Clist,
        FType::Eclist => EaKind::Eclist,
        FType::Lclist => EaKind::Lclist,
        FType::String => EaKind::String,
        FType::Bytes => EaKind::Opaque,
        _ => return Err("Custom route attribute of unsupported type".into()),
    };
    let mut tab = CUSTOM.lock().unwrap_or_else(|e| e.into_inner());
    let id = match tab.iter().position(|x| x.0 == name && x.1 == t) {
        Some(i) => i,
        None => {
            if tab.len() >= AttrCode::CUSTOM_BIT as usize {
                return Err("Too many custom attributes.".into());
            }
            tab.push((name.into(), t));
            tab.len() - 1
        }
    };
    Ok(Ea {
        code: AttrCode::custom(id as u16).0,
        kind,
        ty: t,
    })
}

impl Parser<'_> {
    pub(super) fn config(mut self) -> PResult<Config> {
        self.iproute_constants()?;
        for (n, k) in [("master4", NetKind::Ip4), ("master6", NetKind::Ip6)] {
            self.new_table(n, k)?;
        }
        while *self.peek()? != Tok::End {
            self.item()?;
        }
        self.finish()
    }

    fn finish(mut self) -> PResult<Config> {
        let n = self.cfg.tables.len() as u64;
        let gc = Duration::from_millis((400 * n).clamp(10_000, 600_000));
        for t in &mut self.cfg.tables {
            if t.gc_period == Duration::MAX {
                t.gc_period = gc;
            }
        }
        for r in std::mem::take(&mut self.raws) {
            let p = r.finish()?;
            self.cfg.protos.push(p);
        }
        if self.cfg.protos.is_empty() {
            return self.err("No protocol is specified in the config file");
        }
        self.finish_program();
        self.cfg.sources = std::mem::take(&mut self.lex.files.got);
        self.cfg.warnings = self.warnings.take();
        self.cfg.warnings.extend(crate::fresh::check(&self.cfg));
        self.cfg.messages =
            std::mem::take(&mut *self.msgs.0.lock().unwrap_or_else(|e| e.into_inner()));
        self.cfg.symbols = Arc::new(std::mem::take(&mut self.scopes[0].names));
        Ok(self.cfg)
    }

    fn define_const(&mut self, name: &str, v: Value<'static>) -> PResult<()> {
        // 大集合与旧配置里同名的一样就共用,重配置时内存不翻倍
        let v = match (self.prev.and_then(|p| p.constant(name)), v) {
            (Some(Value::PrefixSet(o)), Value::PrefixSet(n)) if **o == *n => {
                Value::PrefixSet(o.clone())
            }
            (Some(Value::Set(o)), Value::Set(n)) if **o == *n => Value::Set(o.clone()),
            (_, v) => v,
        };
        self.define(name, Symbol::Const(v))
    }

    /// `/etc/iproute2/rt_*` 里的名字作为常量:`ipt_main`、`ipp_bird` 等。
    fn iproute_constants(&mut self) -> PResult<()> {
        if self.lenient {
            return Ok(());
        }
        for (file, px, max) in [
            ("rt_protos", "ipp_", 255),
            ("rt_realms", "ipr_", u32::MAX),
            ("rt_scopes", "ips_", 255),
            ("rt_tables", "ipt_", u32::MAX),
        ] {
            let path = format!("/etc/iproute2/{file}");
            let Some(text) = self.lex.files.read_optional(path.as_ref()) else {
                continue;
            };
            for (i, l) in String::from_utf8_lossy(&text).lines().enumerate() {
                let mut w = l.split_whitespace();
                let (Some(v), Some(n)) = (w.next(), w.next()) else {
                    continue;
                };
                if v.starts_with('#') || !w.next().is_none_or(|c| c.starts_with('#')) {
                    continue;
                }
                let v = match v.strip_prefix("0x") {
                    Some(h) => u32::from_str_radix(h, 16),
                    None => v.parse(),
                };
                let Some(v) = v.ok().filter(|v| *v <= max) else {
                    continue;
                };
                let ok = |c: char| c.is_ascii_alphanumeric() || c == '_';
                let n = n.replace(|c| !ok(c), "_");
                let name = format!("{px}{n}");
                if self.lookup(&name).is_some() {
                    return self.err(format!(
                        "Error reading value for {name} from {path}:{}: already defined",
                        i + 1
                    ));
                }
                self.define(&name, Symbol::Const(Value::Int(v)))?;
            }
        }
        Ok(())
    }

    fn item(&mut self) -> PResult<()> {
        if self.accept_ch(b';')? {
            return Ok(());
        }
        let Some(w) = self.peek_kw()? else {
            return self.syntax();
        };
        if let Some(k) = self.net_kind()? {
            self.expect_kw("table")?;
            return self.table(k);
        }
        match &*w {
            // `mpls` 开头的既可能是表也可能是域
            "mpls" => {
                self.tok = None;
                if self.kw("domain")? {
                    self.mpls_domain()
                } else {
                    self.expect_kw("table")?;
                    self.table(NetKind::Mpls)
                }
            }
            "define" => {
                self.tok = None;
                let n = self.symbol()?;
                self.expect_ch(b'=')?;
                let t = self.term()?;
                self.expect_ch(b';')?;
                let v = self.eval(t)?;
                self.define_const(&n, v)
            }
            "function" => {
                self.tok = None;
                self.function_def()
            }
            "filter" => {
                self.tok = None;
                self.filter_def()
            }
            "protocol" => {
                self.tok = None;
                self.proto(false)
            }
            "template" => {
                self.tok = None;
                self.proto(true)
            }
            "attribute" => {
                self.tok = None;
                self.attribute()
            }
            "eval" => {
                self.tok = None;
                let t = self.term()?;
                self.peek()?;
                self.eval_int(t).map(|_| ())
            }
            "router" => {
                self.tok = None;
                self.expect_kw("id")?;
                if self.kw("from")? {
                    self.cfg.router_id_from = Some(self.iface_patterns()?);
                } else {
                    let v = self.idval()?;
                    self.cfg.router_id = (v != 0).then_some(RouterId(v));
                }
                self.expect_ch(b';')
            }
            "hostname" => {
                self.tok = None;
                self.cfg.hostname = Some(self.text()?.to_string());
                self.expect_ch(b';')
            }
            "graceful" => {
                self.tok = None;
                self.kws(&["restart", "wait"])?;
                self.cfg.gr_wait = self.expr()?;
                self.expect_ch(b';')
            }
            "debug" => {
                self.tok = None;
                self.debug_item()
            }
            "watchdog" => {
                self.tok = None;
                if self.kw("warning")? {
                    self.cfg.watchdog_warning = self.time()?;
                    self.no_effect("watchdog warning");
                } else {
                    self.expect_kw("timeout")?;
                    let t = self.time()?.as_micros();
                    self.cfg.watchdog_timeout = t.div_ceil(1_000_000) as u32;
                    if t > 0 {
                        return self.err("Option 'watchdog timeout' is not supported");
                    }
                }
                Ok(())
            }
            "threads" => {
                self.tok = None;
                self.expr()?;
                self.expect_ch(b';')
            }
            "timeformat" => {
                self.tok = None;
                self.timeformat()
            }
            "log" => {
                self.tok = None;
                self.log()
            }
            "mrtdump" => {
                self.tok = None;
                if self.kw("protocols")? {
                    self.defaults.mrtdump = self.mrtdump_mask()?;
                    return self.expect_ch(b';');
                }
                let f = self.text()?.to_string();
                // 官方读到分号才打开文件,报错指着分号
                self.expect_ch(b';')?;
                let p = &self.lex.pos;
                let at = format!("{}:{}:{}", p.file, p.line, p.col);
                self.cfg.mrtdump_file = Some((f, at));
                Ok(())
            }
            "cli" => {
                self.tok = None;
                let path = self.text()?.to_string();
                let mut restricted = false;
                if self.accept_ch(b'{')? {
                    while !self.accept_ch(b'}')? {
                        self.expect_kw("restrict")?;
                        restricted = true;
                    }
                }
                self.expect_ch(b';')?;
                self.cfg.clis.push(CliConfig { path, restricted });
                Ok(())
            }
            "bt_test_suite" | "bt_test_same" => {
                self.tok = None;
                self.bt_test(&w)
            }
            _ => self.syntax(),
        }
    }

    fn bt_test(&mut self, w: &str) -> PResult<()> {
        let func = |p: &mut Self| match p.known()?.1 {
            Symbol::Function(f) => Ok(f),
            _ => p.err("Function name required"),
        };
        self.expect_ch(b'(')?;
        let Some((name, _)) = self.peek_known()? else {
            return self.syntax();
        };
        let f = func(self)?;
        self.expect_ch(b',')?;
        if w == "bt_test_suite" {
            let d = self.text()?.to_string();
            self.cfg.tests.suites.push((f, name.to_string(), d));
        } else {
            let g = func(self)?;
            self.expect_ch(b',')?;
            let r = self.expr()? != 0;
            self.cfg.tests.same.push((f, g, r));
        }
        self.expect_ch(b')')
    }

    fn attribute(&mut self) -> PResult<()> {
        if !self.kw("bgp")? {
            let t = self.type_name()?;
            let n = self.symbol()?;
            self.expect_ch(b';')?;
            let ea = self.at(custom_attr(&n, t))?;
            return self.define(&n, Symbol::Attr(ea));
        }
        let id = self.expr()?;
        let t = self.type_name()?;
        let n = self.symbol()?;
        self.expect_ch(b';')?;
        if !(1..=255).contains(&id) {
            return self.err(format!(
                "Invalid attribute number (Given {id}, must be 1-255)"
            ));
        }
        if t != FType::Bytes {
            return self.err(format!(
                "Attribute type must be bytestring, not {}",
                t.name()
            ));
        }
        if let Some((k, _)) = attr::known(id as u8) {
            return self.err(format!("Attribute BGP.{id} already known as {k}"));
        }
        let ea = Ea {
            code: attr::code(id as u8).0,
            kind: EaKind::Opaque,
            ty: t,
        };
        self.define(&n, Symbol::Attr(ea))
    }

    // ---- 路由表 ----

    /// `net_type_base`(不含 `mpls`)
    pub(super) fn net_kind(&mut self) -> PResult<Option<NetKind>> {
        for (k, t) in [
            ("ipv4", NetKind::Ip4),
            ("ipv6", NetKind::Ip6),
            ("vpn4", NetKind::Vpn4),
            ("vpn6", NetKind::Vpn6),
            ("roa4", NetKind::Roa4),
            ("roa6", NetKind::Roa6),
            ("flow4", NetKind::Flow4),
            ("flow6", NetKind::Flow6),
            ("aspa", NetKind::Aspa),
        ] {
            if self.kw(k)? {
                if t == NetKind::Ip6 && self.kw("sadr")? {
                    return Ok(Some(NetKind::Ip6Sadr));
                }
                return Ok(Some(t));
            }
        }
        Ok(None)
    }

    /// 路由表不支持的类型。测试时放行,用别的类型占位。
    pub(super) fn core_type(&self, k: NetKind) -> PResult<NetType> {
        match k.core() {
            Some(t) => Ok(t),
            None if self.lenient => Ok(NetType::Mpls),
            None => self.err(format!("{} tables are not supported", k.label())),
        }
    }

    fn new_table(&mut self, name: &str, k: NetKind) -> PResult<usize> {
        // `master4` / `master6` 允许再声明一次
        if matches!(k, NetKind::Ip4 | NetKind::Ip6) {
            if let Some(Symbol::Table(t)) = self.lookup(name) {
                let t = *t;
                if self.def_tables.get(&k) == Some(&t) {
                    let i = self.cfg.tables.iter().position(|x| x.id == t);
                    return Ok(i.unwrap_or(0));
                }
            }
        }
        let net_type = self.core_type(k)?;
        let id = TableId(self.alloc_id(2, name));
        self.define(name, Symbol::Table(id))?;
        self.kinds.insert(id, k);
        self.def_tables.entry(k).or_insert(id);
        self.cfg.tables.push(TableConfig {
            id,
            name: name.into(),
            net_type,
            sorted: false,
            trie: false,
            debug: self.defaults.table_debug,
            gc_threshold: 1000,
            gc_period: Duration::MAX,
            min_settle_time: Duration::from_secs(1),
            max_settle_time: Duration::from_secs(20),
        });
        Ok(self.cfg.tables.len() - 1)
    }

    fn table(&mut self, k: NetKind) -> PResult<()> {
        let n = self.symbol()?;
        let i = self.new_table(&n, k)?;
        if self.kw("sorted")? {
            self.cfg.tables[i].sorted = true;
        }
        if !self.accept_ch(b'{')? {
            return Ok(());
        }
        while !self.accept_ch(b'}')? {
            if self.kw("sorted")? {
                self.cfg.tables[i].sorted = self.bool()?;
            } else if self.kw("debug")? {
                self.cfg.tables[i].debug = self.debug_mask()?;
            } else if self.kw("trie")? {
                let v = self.bool()?;
                if matches!(
                    k,
                    NetKind::Mpls | NetKind::Flow4 | NetKind::Flow6 | NetKind::Aspa
                ) {
                    return self.err(format!("Trie option not supported for {} table", k.label()));
                }
                self.cfg.tables[i].trie = v;
            } else if self.kw("min")? {
                self.kws(&["settle", "time"])?;
                self.cfg.tables[i].min_settle_time = self.time()?;
            } else if self.kw("max")? {
                self.kws(&["settle", "time"])?;
                self.cfg.tables[i].max_settle_time = self.time()?;
            } else {
                self.expect_kw("gc")?;
                if self.kw("threshold")? {
                    self.cfg.tables[i].gc_threshold = self.expr()?;
                    self.no_effect("gc threshold");
                } else {
                    self.expect_kw("period")?;
                    let t = self.time()?;
                    if t > Duration::from_secs(3600) {
                        return self.err("GC period must be at most 3600 s");
                    }
                    self.cfg.tables[i].gc_period = t;
                    self.no_effect("gc period");
                }
            }
            self.expect_ch(b';')?;
        }
        Ok(())
    }

    // ---- MPLS 域 ----

    pub(super) fn new_mpls_domain(&mut self, name: &str) -> PResult<u32> {
        let i = self.cfg.mpls_domains.len() as u32;
        self.define(name, Symbol::MplsDomain(i))?;
        let range = |n: &str, start, length| MplsRange {
            name: n.into(),
            start,
            length,
        };
        self.cfg.mpls_domains.push(MplsDomain {
            name: name.into(),
            ranges: vec![range("static", 16, 984), range("dynamic", 1000, 9000)],
        });
        Ok(i)
    }

    fn mpls_domain(&mut self) -> PResult<()> {
        const MAX: u32 = 1 << 20;
        let n = self.symbol()?;
        let d = self.new_mpls_domain(&n)?;
        let mut own: Vec<usize> = Vec::new();
        if self.accept_ch(b'{')? {
            while !self.accept_ch(b'}')? {
                self.kws(&["label", "range"])?;
                let i = if self.kw("static")? {
                    0
                } else if self.kw("dynamic")? {
                    1
                } else {
                    let n = self.symbol()?;
                    let v = &mut self.cfg.mpls_domains[d as usize].ranges;
                    v.push(MplsRange {
                        name: (&*n).into(),
                        start: u32::MAX,
                        length: u32::MAX,
                    });
                    let i = v.len() - 1;
                    own.push(i);
                    self.define(&n, Symbol::MplsRange(d, i as u32))?;
                    i
                };
                let mut r = self.cfg.mpls_domains[d as usize].ranges[i].clone();
                if self.accept_ch(b'{')? {
                    while !self.accept_ch(b'}')? {
                        if self.kw("start")? {
                            r.start = self.expr_in(
                                0,
                                MAX - 1,
                                "MPLS label range start must be less than 2^20",
                            )?;
                        } else {
                            self.expect_kw("length")?;
                            r.length = self.expr_in(
                                0,
                                MAX - 1,
                                "MPLS label range length must be less than 2^20",
                            )?;
                            if r.length == 0 {
                                return self.err("MPLS label range length must be nonzero");
                            }
                        }
                        self.expect_ch(b';')?;
                    }
                }
                if r.start == u32::MAX || r.length == u32::MAX {
                    return self.err("MPLS label range start and length must be specified");
                }
                if r.start + r.length > MAX {
                    return self.err("MPLS label range end must be less than 2^20");
                }
                self.cfg.mpls_domains[d as usize].ranges[i] = r;
                self.expect_ch(b';')?;
            }
        }
        let mut v: Vec<MplsRange> = own
            .iter()
            .map(|i| self.cfg.mpls_domains[d as usize].ranges[*i].clone())
            .collect();
        v.sort_by_key(|r| r.start);
        for w in v.windows(2) {
            if w[1].start < w[0].start + w[0].length {
                self.warn(format!(
                    "MPLS label ranges {} and {} intersect",
                    w[0].name, w[1].name
                ));
            }
        }
        Ok(())
    }

    // ---- 小件 ----

    /// `idval`:数字、点分十进制或同类常量。
    pub(super) fn idval(&mut self) -> PResult<u32> {
        match *self.peek()? {
            Tok::Num(n) => {
                self.tok = None;
                Ok(n)
            }
            Tok::Ip4(a) => {
                self.tok = None;
                Ok(a.into())
            }
            Tok::Ch(b'(') => {
                self.tok = None;
                let t = self.term()?;
                self.expect_ch(b')')?;
                self.eval_int(t)
            }
            _ => match self.known()?.1 {
                Symbol::Const(Value::Int(x) | Value::Quad(x)) => Ok(x),
                Symbol::Const(ref v) if v.as_ip4().is_some() => Ok(v.as_ip4().unwrap_or(0)),
                _ => self.err("Number or IPv4 address constant expected"),
            },
        }
    }
    pub(super) fn at_ipa(&mut self) -> PResult<bool> {
        Ok(match self.peek()? {
            Tok::Ip4(_) | Tok::Ip6(_) => true,
            _ => self.peek_known()?.is_some(),
        })
    }
    /// `ipa`
    pub(super) fn ipa(&mut self) -> PResult<IpAddr> {
        match *self.peek()? {
            Tok::Ip4(a) => {
                self.tok = None;
                Ok(a.into())
            }
            Tok::Ip6(a) => {
                self.tok = None;
                Ok(from_v6(a))
            }
            _ => match self.known()?.1 {
                Symbol::Const(Value::Ip(a)) => Ok(from_v6(a)),
                _ => self.err("IP address constant expected"),
            },
        }
    }
    /// `ipa_scope`:`%eth0`
    pub(super) fn ipa_scope(&mut self) -> PResult<Option<String>> {
        if self.accept_ch(b'%')? {
            return Ok(Some(self.symbol()?.to_string()));
        }
        Ok(None)
    }
    /// `net_ip`
    pub(super) fn net_ip(&mut self) -> PResult<Net> {
        match *self.peek()? {
            Tok::Ip4(a) => {
                self.tok = None;
                Ok(Net::Ip4(self.px4(a)?))
            }
            Tok::Ip6(a) => {
                self.tok = None;
                Ok(Net::Ip6(self.px6(a)?))
            }
            _ => {
                if let Symbol::Const(Value::Net(n)) = self.known()?.1 {
                    match (n.kind(), n.px()) {
                        (NetKind::Ip4, Some(Px::V4(p))) => return Ok(Net::Ip4(p)),
                        (NetKind::Ip6, Some(Px::V6(p))) => return Ok(Net::Ip6(p)),
                        _ => {}
                    }
                }
                self.err("IP network constant expected")
            }
        }
    }
    /// `net_or_ipa`:没有就返回 `None`。
    fn try_net_or_ipa(&mut self) -> PResult<Option<Net>> {
        Ok(Some(match *self.peek()? {
            Tok::Ip4(a) => {
                self.tok = None;
                if self.is_ch(b'/')? {
                    Net::Ip4(self.px4(a)?)
                } else {
                    host_net(a.into())
                }
            }
            Tok::Ip6(a) => {
                self.tok = None;
                if self.is_ch(b'/')? {
                    Net::Ip6(self.px6(a)?)
                } else {
                    host_net(from_v6(a))
                }
            }
            _ => match self.peek_known()? {
                None => return Ok(None),
                Some((_, Symbol::Const(Value::Ip(a)))) => {
                    self.tok = None;
                    host_net(from_v6(a))
                }
                Some((_, Symbol::Const(Value::Net(_)))) => match self.net_ip() {
                    Ok(n) => n,
                    Err(_) => return self.err("IP address or network constant expected"),
                },
                Some(_) => return self.err("IP address or network constant expected"),
            },
        }))
    }

    /// `iface_patt_list`
    pub(super) fn iface_patterns(&mut self) -> PResult<Vec<IfacePattern>> {
        let mut v = Vec::new();
        loop {
            let positive = !self.accept_ch(b'-')?;
            let name = match self.peek()? {
                Tok::Text(_) => Some(self.text_lit()?.to_string()),
                _ => None,
            };
            let prefix = self.try_net_or_ipa()?;
            if name.is_none() && prefix.is_none() {
                return self.syntax();
            }
            v.push(IfacePattern {
                positive,
                name,
                prefix,
            });
            if !self.accept_ch(b',')? {
                return Ok(v);
            }
        }
    }
    /// 只允许按名字匹配的场合。
    pub(super) fn check_names_only(&self, v: &[IfacePattern]) -> PResult<()> {
        if v.iter().any(|p| p.name.is_none() || p.prefix.is_some()) {
            return self.err("Interface name/mask expected, not IP prefix");
        }
        Ok(())
    }

    /// `all` / `off` / `{ a, b }`
    fn mask(&mut self, flags: &[(&str, u32)]) -> PResult<u32> {
        if self.kw("all")? {
            return Ok(!0);
        }
        if self.kw("off")? {
            return Ok(0);
        }
        self.expect_ch(b'{')?;
        let mut m = 0;
        loop {
            let mut hit = false;
            for (k, b) in flags {
                if self.kw(k)? {
                    m |= b;
                    hit = true;
                    break;
                }
            }
            if !hit {
                return self.syntax();
            }
            if self.accept_ch(b'}')? {
                return Ok(m);
            }
            self.expect_ch(b',')?;
        }
    }
    pub(super) fn debug_mask(&mut self) -> PResult<u32> {
        self.mask(&[
            ("states", debug::STATES),
            ("routes", debug::ROUTES),
            ("filters", debug::FILTERS),
            ("interfaces", debug::IFACES),
            ("events", debug::EVENTS),
            ("packets", debug::PACKETS),
        ])
    }
    pub(super) fn mrtdump_mask(&mut self) -> PResult<u32> {
        self.mask(&[("states", 1), ("messages", 2)])
    }

    fn debug_item(&mut self) -> PResult<()> {
        if self.kw("protocols")? {
            self.defaults.proto_debug = self.debug_mask()?;
        } else if self.kw("channels")? {
            self.defaults.channel_debug = self.debug_mask()?;
        } else if self.kw("tables")? {
            self.defaults.table_debug = self.debug_mask()?;
        } else if self.kw("commands")? {
            self.cfg.cli_debug = self.expr()?;
        } else {
            self.expect_kw("latency")?;
            if self.kw("limit")? {
                self.cfg.latency_limit = self.time()?;
                self.no_effect("debug latency limit");
            } else {
                self.cfg.latency_debug = self.bool()?;
                if self.cfg.latency_debug {
                    self.no_effect("debug latency");
                }
            }
        }
        Ok(())
    }

    fn timeformat(&mut self) -> PResult<()> {
        let Some(w) = self.peek_kw()? else {
            return self.syntax();
        };
        if !matches!(&*w, "route" | "protocol" | "base" | "log") {
            return self.syntax();
        }
        self.tok = None;
        let f = self.timeformat_spec()?;
        self.expect_ch(b';')?;
        let t = &mut self.cfg.timeformat;
        *match &*w {
            "route" => &mut t.route,
            "protocol" => &mut t.protocol,
            "base" => &mut t.base,
            _ => &mut t.log,
        } = f;
        Ok(())
    }
    pub(super) fn timeformat_spec(&mut self) -> PResult<TimeFormat> {
        if let Tok::Text(_) = self.peek()? {
            let fmt1 = self.text_lit()?.to_string();
            let (mut fmt2, mut limit) = (None, Duration::ZERO);
            if self.at_expr()? {
                limit = Duration::from_secs(self.expr()? as u64);
                fmt2 = Some(self.text_lit()?.to_string());
            }
            return Ok(TimeFormat { fmt1, fmt2, limit });
        }
        self.expect_kw("iso")?;
        let long = !self.kw("short")?;
        if long {
            self.expect_kw("long")?;
        }
        let frac = if self.kw("ms")? {
            ".%3f"
        } else if self.kw("us")? {
            ".%6f"
        } else {
            ""
        };
        Ok(if long {
            iso(&format!("%F %T{frac}"))
        } else {
            iso_short(&format!("%T{frac}"))
        })
    }

    /// 主机名或地址(`text_or_ipa`)。返回文本形式和地址。
    pub(super) fn text_or_ipa(&mut self) -> PResult<(String, Option<IpAddr>)> {
        let v = match self.peek()?.clone() {
            Tok::Text(t) => {
                self.tok = None;
                return Ok((t.to_string(), None));
            }
            Tok::Ip4(_) | Tok::Ip6(_) => Value::Ip(crate::lang::net::to_v6(self.ipa()?)),
            Tok::Ch(b'(') => {
                self.tok = None;
                let t = self.term()?;
                self.expect_ch(b')')?;
                let v = self.eval(t)?;
                if !matches!(v, Value::Str(_) | Value::Ip(_)) {
                    return self.err("String or IP value expected");
                }
                v
            }
            _ => match self.known()?.1 {
                Symbol::Const(v @ (Value::Str(_) | Value::Ip(_))) => v,
                _ => return self.err("String or IP constant expected"),
            },
        };
        Ok(match v {
            Value::Ip(a) => (v.format(), Some(from_v6(a))),
            v => (v.format(), None),
        })
    }

    fn log(&mut self) -> PResult<()> {
        let target = if self.kw("syslog")? {
            let name = if self.kw("name")? {
                Some(self.text()?.to_string())
            } else {
                None
            };
            LogTarget::Syslog(name)
        } else if self.kw("stderr")? {
            LogTarget::Stderr
        } else if self.kw("udp")? {
            let (host, _) = self.text_or_ipa()?;
            let port = if self.kw("port")? {
                let Tok::Num(p) = *self.peek()? else {
                    return self.syntax();
                };
                self.tok = None;
                self.port(p)?
            } else {
                514
            };
            LogTarget::Udp { host, port }
        } else {
            let path = self.text()?.to_string();
            let limit = if self.at_expr()? {
                let n = self.expr()?;
                let b = self.text()?.to_string();
                if n < 16384 {
                    return self.err("Log file size limit too low, must be at least 16384.");
                }
                Some((n, b))
            } else {
                None
            };
            LogTarget::File { path, limit }
        };
        if self.is_kw("off")? {
            return self.syntax();
        }
        let mask = self.mask(&[
            ("debug", log_class::DEBUG),
            ("trace", log_class::TRACE),
            ("info", log_class::INFO),
            ("remote", log_class::REMOTE),
            ("warning", log_class::WARNING),
            ("error", log_class::ERROR),
            ("auth", log_class::AUTH),
            ("fatal", log_class::FATAL),
            ("bug", log_class::BUG),
        ])?;
        self.expect_ch(b';')?;
        self.cfg.logs.push(LogConfig { target, mask });
        Ok(())
    }
    pub(super) fn port(&self, p: u32) -> PResult<u16> {
        match u16::try_from(p) {
            Ok(p) => Ok(p),
            Err(_) => self.err(format!("Value {p} out of range (0-65535)")),
        }
    }
}
