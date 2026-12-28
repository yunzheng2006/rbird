//! flowspec 规则(RFC 8955、8956)的线上格式:收到的检查与规整、配置里的拼装、显示。对照 `lib/flowspec.c`。
//!
//! 规则长短不一,放不进只有几十字节、到处按值传的 [`Net`](crate::Net)。键里只放目的前缀和一个编号,正文在
//! 全进程共用的 [`FlowTab`] 里:内容相同的编号一定相同,编号用过不再给别的内容,所以比编号就是比内容,
//! 手里拿着过时编号的也不会错认。

use crate::net::{Net, Prefix4, Prefix6};
use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU32, Ordering::*};
use std::sync::{Arc, LazyLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

pub const OP_EQ: u8 = 1;
pub const OP_GEQ: u8 = 3;
pub const OP_LEQ: u8 = 5;
pub const OP_AND: u8 = 0x40;
const OP_END: u8 = 0x80;

/// 组件类型号。
pub mod ty {
    pub const DST: u8 = 1;
    pub const SRC: u8 = 2;
    pub const PROTO: u8 = 3;
    pub const PORT: u8 = 4;
    pub const DPORT: u8 = 5;
    pub const SPORT: u8 = 6;
    pub const ICMP_TYPE: u8 = 7;
    pub const ICMP_CODE: u8 = 8;
    pub const TCP_FLAGS: u8 = 9;
    pub const LENGTH: u8 = 10;
    pub const DSCP: u8 = 11;
    pub const FRAGMENT: u8 = 12;
    pub const LABEL: u8 = 13;
}

pub fn type_name(t: u8, ipv6: bool) -> &'static str {
    match t {
        ty::DST => "dst",
        ty::SRC => "src",
        ty::PROTO if ipv6 => "next header",
        ty::PROTO => "proto",
        ty::PORT => "port",
        ty::DPORT => "dport",
        ty::SPORT => "sport",
        ty::ICMP_TYPE => "icmp type",
        ty::ICMP_CODE => "icmp code",
        ty::TCP_FLAGS => "tcp flags",
        ty::LENGTH => "length",
        ty::DSCP => "dscp",
        ty::FRAGMENT => "fragment",
        _ => "label",
    }
}

/// 一条规则。`raw` 从长度字段算起:短的规则对方也可以用两字节的长度,BIRD 当成不同的键,原样发出。
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Flow {
    ipv6: bool,
    raw: Box<[u8]>,
}

/// 收到的规则哪里不对(`flow_validated_state_str()`)。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Bad(pub &'static str);
const NOT_COMPLETE: Bad = Bad("Not complete");

/// 长度字段:(它自己几个字节, 后面有多少字节)。
fn length(d: &[u8]) -> Option<(usize, usize)> {
    let a = *d.first()?;
    if a & 0xf0 == 0xf0 {
        Some((2, ((a & 0xf) as usize) << 8 | *d.get(1)? as usize))
    } else {
        Some((1, a as usize))
    }
}
fn put_length(o: &mut Vec<u8>, n: usize) {
    if n >= 0xf0 {
        o.extend_from_slice(&(n as u16 | 0xf000).to_be_bytes());
    } else {
        o.push(n as u8);
    }
}
fn value_len(op: u8) -> usize {
    1 << (op >> 4 & 3)
}
/// 8 字节的按 0 算,同 BIRD。
fn value(b: &[u8]) -> u32 {
    match *b {
        [a] => a as u32,
        [a, b] => u16::from_be_bytes([a, b]) as u32,
        [a, b, c, d] => u32::from_be_bytes([a, b, c, d]),
        _ => 0,
    }
}
/// 前缀那两种组件:(前缀长度, 偏移, 正文从哪儿起, 正文几个字节)。`d` 从类型字节后面起。
fn prefix_head(d: &[u8], ipv6: bool) -> Option<(u8, u8, usize, usize)> {
    let len = *d.first()?;
    let (off, at) = if ipv6 { (*d.get(1)?, 2) } else { (0, 1) };
    Some((len, off, at, (len.saturating_sub(off) as usize).div_ceil(8)))
}

/// 检查一条规则(不含长度字段),该忽略的位清零(`flow_decode()`)。
fn normalize(d: &mut [u8], ipv6: bool) -> Result<(), Bad> {
    let (mut at, mut last) = (0, 0);
    while at < d.len() {
        let t = d[at];
        if t <= last {
            return Err(Bad("Bad component order"));
        }
        last = t;
        at += 1;
        match t {
            ty::DST | ty::SRC => {
                let h = prefix_head(&d[at..], ipv6);
                let (len, off, head, n) = h.ok_or(NOT_COMPLETE)?;
                if len > if ipv6 { 128 } else { 32 } {
                    return Err(Bad("Exceed maximal prefix length"));
                }
                if off > len {
                    return Err(Bad("Exceed maximal prefix offset"));
                }
                at += head + n;
                if at > d.len() {
                    return Err(NOT_COMPLETE);
                }
                let spare = (len - off) % 8;
                if spare != 0 {
                    d[at - 1] &= 0xff << (8 - spare);
                }
            }
            ty::PROTO..=ty::FRAGMENT => at = normalize_ops(d, at, t, ipv6)?,
            ty::LABEL if ipv6 => at = normalize_ops(d, at, t, ipv6)?,
            _ => return Err(Bad("Unknown component")),
        }
    }
    Ok(())
}
fn normalize_ops(d: &mut [u8], mut at: usize, t: u8, ipv6: bool) -> Result<usize, Bad> {
    let max = match t {
        ty::TCP_FLAGS => 2,
        ty::DSCP | ty::FRAGMENT => 1,
        _ => 8,
    };
    let from = at;
    loop {
        let op = *d.get(at).ok_or(NOT_COMPLETE)?;
        let n = value_len(op);
        if n > max {
            return Err(Bad("Exceed maximal value length"));
        }
        let v = d.get_mut(at..at + 1 + n).ok_or(NOT_COMPLETE)?;
        if at == from {
            v[0] &= !OP_AND;
        }
        v[0] &= !0x08;
        if matches!(t, ty::TCP_FLAGS | ty::FRAGMENT) {
            v[0] &= !0x04;
        }
        match (t, n) {
            (ty::TCP_FLAGS, 2) => v[1] &= 0x0f,
            (ty::FRAGMENT, 1) => v[1] &= if ipv6 { 0x0e } else { 0x0f },
            _ => {}
        }
        at += 1 + n;
        if op & OP_END != 0 {
            return Ok(at);
        }
    }
}

/// 一个组件。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Part<'a> {
    Prefix { ip: IpAddr, len: u8, offset: u8 },
    Ops(Ops<'a>),
}
/// (操作符, 值)。操作符里只留 AND 和低三位。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ops<'a>(&'a [u8]);
impl Iterator for Ops<'_> {
    type Item = (u8, u32);
    fn next(&mut self) -> Option<(u8, u32)> {
        let op = *self.0.first()?;
        let n = 1 + value_len(op);
        let v = value(self.0.get(1..n)?);
        self.0 = &self.0[n..];
        Some((op & (OP_AND | 7), v))
    }
}
pub struct Parts<'a> {
    d: &'a [u8],
    ipv6: bool,
}
impl<'a> Iterator for Parts<'a> {
    type Item = (u8, Part<'a>);
    fn next(&mut self) -> Option<Self::Item> {
        let (&t, d) = self.d.split_first()?;
        if !matches!(t, ty::DST | ty::SRC) {
            let mut n = 0;
            loop {
                let op = *d.get(n)?;
                n += 1 + value_len(op);
                if op & OP_END != 0 {
                    break;
                }
            }
            self.d = d.get(n..)?;
            return Some((t, Part::Ops(Ops(&d[..n]))));
        }
        let (len, offset, at, n) = prefix_head(d, self.ipv6)?;
        let b = d.get(at..at + n)?;
        self.d = &d[at + n..];
        let ip = if self.ipv6 {
            let mut a = [0; 16];
            a[..n].copy_from_slice(b);
            Ipv6Addr::from(
                u128::from_be_bytes(a)
                    .checked_shr(offset.into())
                    .unwrap_or(0),
            )
            .into()
        } else {
            let mut a = [0; 4];
            a[..n].copy_from_slice(b);
            Ipv4Addr::from(a).into()
        };
        Some((t, Part::Prefix { ip, len, offset }))
    }
}

impl Flow {
    /// 从报文里取一条(不含 path id),返回它和一共用了多少字节。`Err(None)` 是长度就不够。
    pub fn decode(d: &[u8], ipv6: bool) -> Result<(Flow, usize), Option<Bad>> {
        let (h, n) = length(d).filter(|_| d.len() >= 2).ok_or(None)?;
        let mut raw: Box<[u8]> = d.get(..h + n).ok_or(None)?.into();
        normalize(&mut raw[h..], ipv6).map_err(Some)?;
        Ok((Flow { ipv6, raw }, h + n))
    }
    pub fn ipv6(&self) -> bool {
        self.ipv6
    }
    /// 发出去的样子,含长度字段。
    pub fn wire(&self) -> &[u8] {
        &self.raw
    }
    pub fn parts(&self) -> Parts<'_> {
        let h = length(&self.raw).map_or(0, |l| l.0);
        Parts {
            d: &self.raw[h..],
            ipv6: self.ipv6,
        }
    }
    fn prefix(&self, t: u8) -> Option<(IpAddr, u8)> {
        self.parts().find_map(|(k, p)| match p {
            Part::Prefix { ip, len, .. } if k == t => Some((ip, len)),
            _ => None,
        })
    }
    /// 有没有写目的前缀;写了 0/0 也算。
    pub fn has_dst(&self) -> bool {
        self.prefix(ty::DST).is_some()
    }
    /// 目的、源前缀;没写的是 0/0。v6 带偏移时,偏移之前的位是 0。
    pub fn dst(&self) -> (IpAddr, u8) {
        self.prefix(ty::DST).unwrap_or(self.any())
    }
    pub fn src(&self) -> (IpAddr, u8) {
        self.prefix(ty::SRC).unwrap_or(self.any())
    }
    fn any(&self) -> (IpAddr, u8) {
        match self.ipv6 {
            true => (Ipv6Addr::UNSPECIFIED.into(), 0),
            false => (Ipv4Addr::UNSPECIFIED.into(), 0),
        }
    }
    fn dst4(&self) -> Prefix4 {
        match self.dst() {
            (IpAddr::V4(a), l) => Prefix4::masked(a, l).unwrap_or(Prefix4::DEFAULT),
            _ => Prefix4::DEFAULT,
        }
    }
    fn dst6(&self) -> Prefix6 {
        match self.dst() {
            (IpAddr::V6(a), l) => Prefix6::masked(a, l).unwrap_or(Prefix6::DEFAULT),
            _ => Prefix6::DEFAULT,
        }
    }
    /// `net_compare_flow4()`:目的前缀,然后先比长短、再逐字节比。
    pub fn compare(&self, o: &Flow) -> std::cmp::Ordering {
        (self.dst().cmp(&o.dst()))
            .then(self.raw.len().cmp(&o.raw.len()))
            .then_with(|| self.raw.cmp(&o.raw))
    }
}

/// 配置里写的规则。各组件按类型号排;同类的只有第一个算数。
#[derive(Default)]
pub struct Builder {
    parts: Vec<(u8, Vec<u8>)>,
}
impl Builder {
    fn put(&mut self, t: u8, b: Vec<u8>) {
        if let Err(i) = self.parts.binary_search_by_key(&t, |p| p.0) {
            self.parts.insert(i, (t, b));
        }
    }
    /// `offset` 只有 v6 有,不得大于 `len`。
    pub fn prefix(&mut self, t: u8, ip: IpAddr, len: u8, offset: u8) {
        let mut b = vec![t, len];
        let n = (len.saturating_sub(offset) as usize).div_ceil(8);
        match ip {
            IpAddr::V4(a) => b.extend_from_slice(&a.octets()[..n.min(4)]),
            IpAddr::V6(a) => {
                b.push(offset);
                let v = u128::from(a).checked_shl(offset.into()).unwrap_or(0);
                b.extend_from_slice(&v.to_be_bytes()[..n.min(16)]);
            }
        }
        self.put(t, b);
    }
    pub fn ops(&mut self, t: u8, ops: &[(u8, u32)]) {
        let mut b = vec![t];
        for (i, (op, v)) in ops.iter().enumerate() {
            let op = op & (OP_AND | 7) | if i + 1 == ops.len() { OP_END } else { 0 };
            if *v > 0xffff || t == ty::LABEL {
                b.push(op | 0x20);
                b.extend_from_slice(&v.to_be_bytes());
            } else if *v > 0xff {
                b.push(op | 0x10);
                b.extend_from_slice(&(*v as u16).to_be_bytes());
            } else {
                b.extend_from_slice(&[op, *v as u8]);
            }
        }
        if !ops.is_empty() {
            self.put(t, b);
        }
    }
    /// 长过 4095 字节的写不成。
    pub fn finish(self, ipv6: bool) -> Option<Flow> {
        let n: usize = self.parts.iter().map(|p| p.1.len()).sum();
        let mut raw = Vec::with_capacity(n + 2);
        put_length(&mut raw, n);
        self.parts.iter().for_each(|p| raw.extend_from_slice(&p.1));
        (n <= 0xfff).then(|| Flow {
            ipv6,
            raw: raw.into(),
        })
    }
}

/// 按 BIRD 的定长缓冲区拼字:放不下的那一截怎么丢、丢在哪儿,都照 `buffer_puts()` 和 `buffer_print()`。
struct Clip {
    s: String,
    end: usize,
    full: bool,
}
impl Clip {
    /// 逐字放,放满为止。
    fn puts(&mut self, t: &str) {
        let room = (self.end - 1).saturating_sub(self.s.len());
        if self.full {
            return;
        }
        self.s.push_str(t.get(..room.min(t.len())).unwrap_or(""));
        self.full = t.len() >= room;
    }
    /// 整段放,放不下整段丢掉。
    fn print(&mut self, t: fmt::Arguments<'_>) {
        let from = self.s.len();
        if !self.full && (fmt::write(&mut self.s, t).is_err() || self.s.len() >= self.end) {
            self.s.truncate(from);
            self.full = true;
        }
    }
    fn nums(&mut self, ops: Ops<'_>) {
        let mut l = ops.peekable();
        let mut last = None;
        while let Some((op, v)) = l.next() {
            let (k, and) = (op & 7, op & OP_AND != 0);
            match last {
                None => {}
                Some(OP_EQ | OP_LEQ) if !and && matches!(k, OP_EQ | OP_GEQ) => self.puts(","),
                Some(_) => self.puts(if and { " && " } else { " || " }),
            }
            last = Some(k);
            let to = l.next_if(|(o, _)| !and && k == OP_GEQ && *o == OP_AND | OP_LEQ);
            if let Some((o, v2)) = to {
                self.print(format_args!("{v}.."));
                self.print(format_args!("{v2}"));
                last = Some(o & 7);
            } else if k == OP_EQ {
                self.print(format_args!("{v}"));
            } else {
                let s = ["false", "=", ">", ">=", "<", "<=", "!=", "true"][k as usize];
                self.print(format_args!("{s} {v}"));
            }
        }
    }
    fn masks(&mut self, t: u8, ops: Ops<'_>) {
        for (i, (op, v)) in ops.enumerate() {
            if i > 0 {
                self.puts(if op & OP_AND != 0 { " && " } else { " || " });
            }
            if matches!(op & 3, 0 | 3) {
                self.puts("!");
            }
            let name = match v {
                1 => "dont_fragment",
                2 => "is_fragment",
                4 => "first_fragment",
                8 => "last_fragment",
                _ => "",
            };
            let on = op & 1 != 0;
            if t == ty::FRAGMENT && !name.is_empty() {
                self.print(format_args!("{}{name}", if on { "" } else { "!" }));
            } else {
                self.print(format_args!("0x{:x}/0x{v:x}", if on { v } else { 0 }));
            }
        }
    }
}

impl Flow {
    /// 写成文字,缓冲区一共 `size` 字节(含结尾的 0);写不下就截断、以 ` ...}` 收尾(`net_format_flow()`)。
    pub fn text(&self, size: usize) -> String {
        let mut b = Clip {
            s: String::new(),
            end: size.max(32),
            full: false,
        };
        b.puts(if self.ipv6 { "flow6 { " } else { "flow4 { " });
        for (t, p) in self.parts() {
            b.print(format_args!("{} ", type_name(t, self.ipv6)));
            match p {
                Part::Prefix { ip, len, offset } => {
                    let mut px = match ip {
                        // `ip6_ntop()` 与标准库只差这一处
                        IpAddr::V6(a) if u128::from(a) >> 32 == 0 && u128::from(a) >> 16 != 0 => {
                            format!("::{}/{len}", Ipv4Addr::from(u128::from(a) as u32))
                        }
                        _ => format!("{ip}/{len}"),
                    };
                    if offset != 0 {
                        px += &format!(" offset {offset}");
                    }
                    b.print(format_args!("{px}; "));
                }
                Part::Ops(o) => {
                    if matches!(t, ty::TCP_FLAGS | ty::FRAGMENT) {
                        b.masks(t, o);
                    } else {
                        b.nums(o);
                    }
                    b.puts("; ");
                }
            }
        }
        b.puts("}");
        if b.full {
            b.s.truncate(b.end - 6);
            b.s.push_str(" ...}");
        }
        b.s
    }
}
/// `show route` 里前缀一栏的缓冲区。
pub const ROUTE_TEXT: usize = 256 + 16 + 1;
/// 日志和别处(`%N`)。
const PRINT_TEXT: usize = 256 + 1;

impl fmt::Display for Flow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text(PRINT_TEXT))
    }
}
impl fmt::Debug for Flow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

// ---- 共用表 ----

/// 规则的编号。一直往上加,用过的不再给别的内容,所以过时的编号指不到别的规则。
///
/// 64 位:32 位的话,一个线程每秒能给出近三百万个,不到半小时就用完;64 位照这个速度要二十多万年。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct FlowId(NonZeroU64);
impl FlowId {
    pub fn raw(self) -> u64 {
        self.0.get()
    }
    pub fn from_raw(n: u64) -> Option<Self> {
        NonZeroU64::new(n).map(Self)
    }
}

struct Slot {
    flow: Arc<Flow>,
    /// 几处占着。在读锁里加减;减到 0 的那一方再拿写锁删,删之前重新看一眼。
    pins: AtomicU32,
}
#[derive(Default)]
struct Slots {
    by_flow: HashMap<Arc<Flow>, FlowId>,
    by_id: HashMap<FlowId, Slot>,
    /// 给出去的最后一个。
    last: u64,
    bytes: usize,
}

/// 全进程共用的规则表。
///
/// 没有闲置的条目:拿着编号的地方都要占着([`FlowPin`]、[`Pins`]),最后一处放手当场删掉。对端灌多少条不同的
/// 规则,留得下来的只有进了路由表的(归通道的上限管),和正在路上的(归各处队列的反压管)。
#[derive(Default)]
pub struct FlowTab {
    slots: RwLock<Slots>,
}
static FLOWS: LazyLock<FlowTab> = LazyLock::new(FlowTab::default);
/// 全进程的那张。
pub fn flows() -> &'static FlowTab {
    &FLOWS
}
impl FlowTab {
    fn read(&self) -> RwLockReadGuard<'_, Slots> {
        self.slots.read().unwrap_or_else(PoisonError::into_inner)
    }
    fn write(&self) -> RwLockWriteGuard<'_, Slots> {
        self.slots.write().unwrap_or_else(PoisonError::into_inner)
    }
    /// 内容换编号,没有就给一个新的;替调用者占着一份。编号用完了返回 `None`。
    fn intern(&self, f: Flow) -> Option<FlowId> {
        if let Some(id) = self.find(&f) {
            return Some(id);
        }
        let mut g = self.write();
        if let Some(id) = g.by_flow.get(&f).copied() {
            g.by_id.get(&id)?.pins.fetch_add(1, Relaxed);
            return Some(id);
        }
        let id = FlowId::from_raw(g.last.checked_add(1)?)?;
        g.last = id.raw();
        let flow = Arc::new(f);
        g.bytes += flow.raw.len();
        g.by_flow.insert(flow.clone(), id);
        let pins = AtomicU32::new(1);
        g.by_id.insert(id, Slot { flow, pins });
        Some(id)
    }
    /// 已经有的才给,也替调用者占一份。
    fn find(&self, f: &Flow) -> Option<FlowId> {
        let g = self.read();
        let id = *g.by_flow.get(f)?;
        g.by_id.get(&id)?.pins.fetch_add(1, Relaxed);
        Some(id)
    }
    /// 没人占着的返回 `None`。
    pub fn get(&self, id: FlowId) -> Option<Arc<Flow>> {
        self.read().by_id.get(&id).map(|s| s.flow.clone())
    }
    /// 再占一份。只有自己或别人正占着时才行;已经没了返回假。
    pub fn pin(&self, id: FlowId) -> bool {
        let g = self.read();
        let s = g.by_id.get(&id);
        s.map(|s| s.pins.fetch_add(1, Relaxed)).is_some()
    }
    /// 放掉一份。
    pub fn unpin(&self, id: FlowId) {
        {
            let g = self.read();
            let Some(s) = g.by_id.get(&id) else { return };
            if s.pins.fetch_sub(1, AcqRel) > 1 {
                return;
            }
        }
        let mut g = self.write();
        // 两把锁之间可能又有人占了,也可能占了又放、已经删掉
        if g.by_id.get(&id).is_some_and(|s| s.pins.load(Acquire) == 0) {
            if let Some(s) = g.by_id.remove(&id) {
                g.by_flow.remove(&s.flow);
                g.bytes -= s.flow.raw.len();
            }
        }
    }
    /// (几条, 正文共几个字节)
    pub fn size(&self) -> (usize, usize) {
        let g = self.read();
        (g.by_id.len(), g.bytes)
    }
    /// 只给测试用:当作编号已经用完。
    #[doc(hidden)]
    pub fn use_up(&self) {
        self.write().last = u64::MAX;
    }
}

fn id_of(n: &Net) -> Option<FlowId> {
    match n {
        Net::Flow4(_, id) | Net::Flow6(_, id) => Some(*id),
        _ => None,
    }
}

/// 占着一条规则,放手就不占了。
#[derive(Debug)]
pub struct FlowPin(FlowId);
impl FlowPin {
    /// 不是 flowspec 的不用占。
    #[inline]
    pub fn of(n: &Net) -> Option<Self> {
        id_of(n).filter(|id| flows().pin(*id)).map(Self)
    }
}
impl Clone for FlowPin {
    fn clone(&self) -> Self {
        flows().pin(self.0);
        Self(self.0)
    }
}
impl Drop for FlowPin {
    fn drop(&mut self) {
        flows().unpin(self.0);
    }
}

/// 键背后的正文。得有人占着;不是 flowspec 的没有。
pub fn of(n: &Net) -> Option<Arc<Flow>> {
    match n {
        Net::Flow4(_, id) | Net::Flow6(_, id) => flows().get(*id),
        _ => None,
    }
}
/// 规则里写没写目的前缀。
pub fn has_dst(n: &Net) -> bool {
    of(n).is_some_and(|f| f.has_dst())
}

/// 一批键占着的规则。没有 flowspec 时只是一个空指针。
#[derive(Default, Clone, Debug)]
pub struct Pins(#[allow(clippy::box_collection)] Option<Box<Vec<FlowPin>>>);
impl Pins {
    #[inline]
    pub fn hold(&mut self, n: &Net) {
        if matches!(n, Net::Flow4(..) | Net::Flow6(..)) {
            self.extend(FlowPin::of(n));
        }
    }
    pub fn extend(&mut self, p: Option<FlowPin>) {
        if let Some(p) = p {
            self.0.get_or_insert_default().push(p);
        }
    }
}
/// 只是占着,不算内容。
impl PartialEq for Pins {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Flow {
    /// 换成路由表的键,连同替它占着的那一份。
    pub fn into_net(self) -> Option<(Net, FlowPin)> {
        let n = self.key();
        flows().intern(self).map(n)
    }
    /// 同上,但没人用着的规则不收进来:撤销一条没见过的,没有东西可撤。
    pub fn known(&self) -> Option<(Net, FlowPin)> {
        flows().find(self).map(|id| self.key()(id))
    }
    fn key(&self) -> impl Fn(FlowId) -> (Net, FlowPin) {
        let (v6, p4, p6) = (self.ipv6, self.dst4(), self.dst6());
        move |id| {
            let n = match v6 {
                true => Net::Flow6(p6, id),
                false => Net::Flow4(p4, id),
            };
            (n, FlowPin(id))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec(d: &[u8], v6: bool) -> Result<Flow, Option<Bad>> {
        Flow::decode(d, v6).map(|(f, n)| {
            assert_eq!(n, f.wire().len());
            f
        })
    }

    #[test]
    fn decodes_normalizes_and_shows() {
        // dst 192.0.2.0/25(多余的位要清掉)、proto 头一个 AND 位和保留位要清掉
        let d = [
            0x0c, 1, 25, 192, 0, 2, 0x7f, 3, 0xc9, 6, 9, 0x8c, 0x12, 0xff,
        ];
        let f = dec(&d[..13], false).unwrap();
        assert_eq!(
            f.to_string(),
            "flow4 { dst 192.0.2.0/25; proto 6; tcp flags !0x0/0x12; }"
        );
        assert_eq!(f.wire()[6..], [0, 3, 0x81, 6, 9, 0x80, 0x12]);
        let (_, n) = Flow::decode(&d, false).unwrap();
        assert_eq!(n, 13);

        let mut b = Builder::default();
        b.ops(
            ty::DPORT,
            &[
                (OP_GEQ, 80),
                (OP_AND | OP_LEQ, 443),
                (OP_EQ, 8080),
                (2, 70000),
            ],
        );
        b.prefix(ty::DST, "2001:db8::".parse().unwrap(), 48, 0);
        b.prefix(ty::DST, "::".parse().unwrap(), 0, 0);
        b.prefix(ty::SRC, "0:0:1234:5600::".parse().unwrap(), 56, 32);
        b.ops(ty::LABEL, &[(OP_EQ, 5)]);
        b.ops(ty::FRAGMENT, &[(1, 2), (OP_AND | 2, 4)]);
        let f = b.finish(true).unwrap();
        assert_eq!(f.to_string(), "flow6 { dst 2001:db8::/48; src 0:0:1234:5600::/56 offset 32; dport 80..443,8080 || > 70000; fragment is_fragment && !first_fragment; label 5; }");
        assert_eq!(dec(f.wire(), true).unwrap(), f);
        assert_eq!(f.dst(), ("2001:db8::".parse().unwrap(), 48));
        assert!(f.has_dst());
    }

    #[test]
    fn long_rules_use_two_length_bytes() {
        let l: Vec<_> = (0..100).map(|i| (OP_EQ, 1000 + i)).collect();
        let mut b = Builder::default();
        b.ops(ty::PORT, &l);
        let f = b.finish(false).unwrap();
        assert_eq!(f.wire()[..2], [0xf1, 0x2d]);
        assert_eq!(dec(f.wire(), false).unwrap(), f);
        // 短的用了两字节长度:收得下,和一字节的不是同一条
        let (a, b) = (
            dec(&[0xf0, 3, 3, 0x81, 6], false),
            dec(&[3, 3, 0x81, 6], false),
        );
        let (a, b) = (a.unwrap(), b.unwrap());
        assert_eq!(a.to_string(), b.to_string());
        assert!(a != b && a.wire().len() == 5 && a.compare(&b).is_gt());
        let mut b = Builder::default();
        b.ops(ty::PORT, &vec![(OP_EQ, 70000); 900]);
        assert!(b.finish(false).is_none());
    }

    #[test]
    fn says_what_is_wrong() {
        let bad = |d: &[u8], v6| {
            let mut x = vec![d.len() as u8];
            x.extend(d);
            dec(&x, v6).unwrap_err().map_or("长度", |b| b.0)
        };
        for (d, v6, want) in [
            (
                &[3u8, 0x81, 6, 3, 0x81, 6][..],
                false,
                "Bad component order",
            ),
            (&[0, 0], false, "Bad component order"),
            (&[14, 0x81, 6], true, "Unknown component"),
            (&[13, 0x81, 6], false, "Unknown component"),
            (
                &[1, 33, 0, 0, 0, 0, 0],
                false,
                "Exceed maximal prefix length",
            ),
            (&[1, 24, 1, 2], false, "Not complete"),
            (&[1, 24, 32, 1], true, "Exceed maximal prefix offset"),
            (&[1, 24], true, "Not complete"),
            (&[3, 0x01, 6], false, "Not complete"),
            (&[3, 0x91, 6], false, "Not complete"),
            (&[11, 0x91, 0, 6], false, "Exceed maximal value length"),
            (&[9, 0xa1, 0, 0, 0, 6], false, "Exceed maximal value length"),
        ] {
            assert_eq!(bad(d, v6), want, "{d:?}");
        }
        assert_eq!(dec(&[5, 1], false), Err(None));
        assert_eq!(dec(&[0], false), Err(None), "BIRD 至少要两个字节");
        assert_eq!(dec(&[0, 9], false).unwrap().to_string(), "flow4 { }");
    }

    /// 随便什么字节:不 panic;收得下的,再解一遍、重新拼一遍都一样。
    #[test]
    fn random_bytes() {
        let mut x = 9u64;
        let mut byte = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 40) as u8
        };
        let mut good = 0;
        for k in 0..300_000 {
            let n = 2 + byte() as usize % 12;
            let mut d: Vec<u8> = (0..=n).map(|_| byte()).collect();
            d[0] = n as u8;
            // 类型字节给小一点,好走得深
            d[1] = 1 + d[1] % 13;
            let v6 = k % 2 == 0;
            let Ok(f) = dec(&d, v6) else { continue };
            good += 1;
            assert_eq!(dec(f.wire(), v6).unwrap(), f);
            let _ = (f.to_string(), f.dst(), f.src());
            let parts: usize = f.parts().count();
            assert!(parts > 0, "{d:?}");
        }
        assert!(good > 5_000, "{good}");
    }

    fn port(p: u32) -> Flow {
        let mut b = Builder::default();
        b.ops(ty::PORT, &[(OP_EQ, p)]);
        b.finish(false).unwrap()
    }

    #[test]
    fn numbers_stand_for_contents() {
        let t = FlowTab::default();
        let a = t.intern(port(1)).unwrap();
        let b = t.intern(port(2)).unwrap();
        assert!(a != b && t.intern(port(1)) == Some(a));
        assert_eq!(t.size(), (2, 8));
        // 占了两份,放一份还在;放完当场没了,再来是新编号
        t.unpin(a);
        assert!(t.get(a).is_some());
        t.unpin(a);
        assert!(t.get(a).is_none() && t.find(&port(1)).is_none() && !t.pin(a));
        let a2 = t.intern(port(1)).unwrap();
        assert_ne!(a, a2);
        t.unpin(a);
        assert!(t.get(a2).is_some(), "过时的编号动不了新的");
        t.unpin(a2);
        t.unpin(b);
        assert_eq!(t.size(), (0, 0));
    }

    /// 编号过了 32 位照样各是各的;真用完了,新的不收,在用的照旧。
    #[test]
    fn numbers_do_not_wrap() {
        let t = FlowTab::default();
        t.write().last = u64::from(u32::MAX) - 1;
        let ids: Vec<_> = (0..4).map(|p| t.intern(port(p)).unwrap()).collect();
        assert_eq!(ids[3].raw(), u64::from(u32::MAX) + 3);
        for (p, id) in (0..).zip(&ids) {
            assert_eq!(*t.get(*id).unwrap(), port(p));
        }
        t.use_up();
        assert_eq!(t.intern(port(9)), None);
        assert_eq!(t.intern(port(9)), None);
        assert_eq!(t.intern(port(2)), Some(ids[2]));
        assert_eq!(t.size().0, 4);
    }

    /// 一个线程每秒最多能给出多少个新编号,用来估多久用完。`cargo test --release -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn how_fast_numbers_go() {
        let t = FlowTab::default();
        let all: Vec<Flow> = (0..1_000_000).map(port).collect();
        let at = std::time::Instant::now();
        for f in all {
            let id = t.intern(f).unwrap();
            t.unpin(id);
        }
        let n = 1e6 / at.elapsed().as_secs_f64();
        println!(
            "每秒 {n:.0} 个;32 位 {:.1} 小时用完",
            2f64.powi(32) / n / 3600.
        );
    }

    /// 撤销没见过的规则不进表;一批里占着的,一放手全没了。
    #[test]
    fn nothing_stays_that_nobody_holds() {
        let before = flows().size().0;
        assert!(port(60_001).known().is_none());
        let mut all = Pins::default();
        for p in 0..10_000 {
            let (n, pin) = port(61_000 + p).into_net().unwrap();
            let (m, _again) = port(61_000 + p).known().unwrap();
            assert_eq!(n, m);
            all.extend(Some(pin));
        }
        assert!(flows().size().0 >= before + 10_000);
        drop(all);
        // 别的测试同时在用全局的那张,只看自己这一万条
        assert!((0..10_000).all(|p| port(61_000 + p).known().is_none()));
    }

    /// 几个线程同时占、放同几条:数得对,放完一条不剩。
    #[test]
    fn many_threads() {
        let t = FlowTab::default();
        std::thread::scope(|s| {
            for k in 0..4u32 {
                let t = &t;
                s.spawn(move || {
                    for i in 0..20_000 {
                        let f = port((i * 7 + k) % 5);
                        let id = t.intern(f.clone()).unwrap();
                        assert!(t.pin(id));
                        assert_eq!(*t.get(id).unwrap(), f);
                        t.unpin(id);
                        assert_eq!(*t.get(id).unwrap(), f);
                        t.unpin(id);
                    }
                });
            }
        });
        assert_eq!(t.size(), (0, 0));
    }

    /// 放掉一条的功夫和表里有多少条无关:不扫整张表。
    #[test]
    fn letting_go_does_not_scan() {
        let time = |n: u32| {
            let t = FlowTab::default();
            for p in 0..n {
                t.intern(port(100_000 + p)).unwrap();
            }
            let at = std::time::Instant::now();
            for p in 0..2_000 {
                let id = t.intern(port(p)).unwrap();
                t.unpin(id);
            }
            at.elapsed()
        };
        let (few, many) = (time(100), time(200_000));
        println!("表里 100 条:{few:?};20 万条:{many:?}");
        // 要扫整张表的话,两千次是四亿步
        assert!(
            many < few * 20 + std::time::Duration::from_millis(50),
            "{few:?} {many:?}"
        );
    }

    /// 官方实际输出的长度和收尾:`show route` 272 字节。
    #[test]
    fn long_rules_are_cut() {
        let rule = |n: u32| {
            let mut b = Builder::default();
            b.prefix(ty::DST, "192.0.2.0".parse().unwrap(), 24, 0);
            let v: Vec<_> = (1000..1000 + n).map(|k| (OP_EQ, k)).collect();
            b.ops(ty::DPORT, &v);
            b.finish(false).unwrap()
        };
        let t = rule(90).text(ROUTE_TEXT);
        assert_eq!(t.len(), 272);
        assert!(t.ends_with("1044,1045,1046, ...}"), "{t}");
        assert_eq!(rule(90).to_string().len(), 256);
        let t = rule(3).to_string();
        assert_eq!(t, "flow4 { dst 192.0.2.0/24; dport 1000,1001,1002; }");
    }
}
