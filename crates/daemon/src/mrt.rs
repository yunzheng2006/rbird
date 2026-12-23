//! MRT(RFC 6396、RFC 8050):`mrtdump` 把会话收到的报文与状态变化写进文件;`protocol mrt` 和 `mrt dump`
//! 把路由表写成文件。记录的内容逐字节照 BIRD(`proto/mrt/mrt.c`)。
//!
//! BIRD 在收报文的当场写文件。这里交给单独的线程:磁盘卡住时不能拖住会话。攒的量有上限,
//! 超过就丢掉新的并写日志,收报文不等它。

use crate::msg::Msg;
use rbird_bgp::update::put_attrs;
use rbird_bgp::{Tap, Tapped};
use rbird_conf::MrtTables;
use rbird_core::{BTime, Net, ProtoId, RouteFilter, RouterId, TableId};
use rbird_rib::{Query, Rib, Shown};
use rbird_sys::{log, Lane, Mailbox};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const TABLE_DUMP_V2: u16 = 13;
const PEER_INDEX_TABLE: u16 = 1;
const BGP4MP: u16 = 16;
const STATE_CHANGE_AS4: u16 = 5;

/// 当前墙上时间,微秒。
fn wall() -> i64 {
    let t = SystemTime::now().duration_since(UNIX_EPOCH);
    t.unwrap_or_default().as_micros() as i64
}
fn secs(us: i64) -> u32 {
    (us / 1_000_000) as u32
}
fn u16_(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_be_bytes());
}
fn u32_(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_be_bytes());
}
fn ip6(a: Option<IpAddr>) -> Ipv6Addr {
    match a {
        Some(IpAddr::V6(a)) => a,
        Some(IpAddr::V4(a)) => a.to_ipv6_mapped(),
        None => Ipv6Addr::UNSPECIFIED,
    }
}

fn begin(b: &mut Vec<u8>, ty: u16, subtype: u16) {
    b.clear();
    u32_(b, secs(wall()));
    u16_(b, ty);
    u16_(b, subtype);
    u32_(b, 0);
}
/// 补上长度。
fn end(b: &mut [u8]) {
    let n = b.len() as u32 - 12;
    b[8..12].copy_from_slice(&n.to_be_bytes());
}

// ---- 会话的报文与状态 ----

/// 一件旁听到的事写成一条 BGP4MP 记录。会话的起落不归这里,给空的。
pub fn record(t: &Tap) -> Vec<u8> {
    let mut b = Vec::new();
    let (subtype, as4) = match &t.what {
        // 状态变化一律用四字节 AS 号的格式
        Tapped::State { .. } => (STATE_CHANGE_AS4, true),
        Tapped::Received { as4, add_path, .. } => {
            let s = match (add_path, as4) {
                (false, false) => 1,
                (false, true) => 4,
                (true, false) => 8,
                (true, true) => 9,
            };
            (s, *as4)
        }
        Tapped::Up(_) | Tapped::Down { .. } => return b,
    };
    begin(&mut b, BGP4MP, subtype);
    for a in [t.peer_as, t.local_as] {
        if as4 {
            u32_(&mut b, a);
        } else {
            u16_(&mut b, u16::try_from(a).unwrap_or(23456));
        }
    }
    u16_(&mut b, u16::try_from(t.iface.0).unwrap_or(0));
    u16_(&mut b, if t.v4 { 1 } else { 2 });
    for a in [t.peer_ip, t.local_ip] {
        if t.v4 {
            let a = match a {
                Some(IpAddr::V4(a)) => a,
                _ => Ipv4Addr::UNSPECIFIED,
            };
            b.extend_from_slice(&a.octets());
        } else {
            b.extend_from_slice(&ip6(a).octets());
        }
    }
    match &t.what {
        Tapped::State { old, new } => {
            u16_(&mut b, (*old).into());
            u16_(&mut b, (*new).into());
        }
        Tapped::Received { message, .. } => b.extend_from_slice(message),
        Tapped::Up(_) | Tapped::Down { .. } => {}
    }
    end(&mut b);
    b
}

/// 最多攒多少字节没写出去的。
const MOST_QUEUED: usize = 16 << 20;

enum Job {
    /// 换文件;`None` 是不写了。
    Open(Option<(String, File)>),
    Data(Vec<u8>),
    Flush(Sender<()>),
}

struct Writer {
    tx: Sender<Job>,
    queued: AtomicUsize,
    lost: AtomicU64,
}

/// 第一次用到时才起写文件的线程。
static WRITER: OnceLock<Writer> = OnceLock::new();

fn writer() -> &'static Writer {
    WRITER.get_or_init(|| {
        let (tx, rx) = channel();
        let r = std::thread::Builder::new()
            .name("mrt".into())
            .spawn(move || write_loop(&rx));
        if let Err(e) = r {
            log!(Err, "Cannot start the MRT thread: {e}");
        }
        Writer {
            tx,
            queued: AtomicUsize::new(0),
            lost: AtomicU64::new(0),
        }
    })
}

fn write_loop(rx: &Receiver<Job>) {
    let mut file: Option<(String, File)> = None;
    let mut failed = false;
    while let Ok(j) = rx.recv() {
        match j {
            Job::Open(f) => (file, failed) = (f, false),
            Job::Flush(tx) => {
                let _ = tx.send(());
            }
            Job::Data(d) => {
                if let Some((name, f)) = &mut file {
                    // 整条一次写:多个进程往同一个文件追加也不会交错
                    match f.write_all(&d) {
                        // 磁盘满了时每条都失败,只说一次
                        Err(e) if !failed => {
                            failed = true;
                            let e = rbird_sys::process::strerror(&e);
                            log!(Err, "Write to MRT file {name} failed: {e}");
                        }
                        r => failed &= r.is_err(),
                    }
                }
                let w = writer();
                w.queued.fetch_sub(d.len(), Relaxed);
                let lost = w.lost.swap(0, Relaxed);
                if lost > 0 {
                    log!(
                        Warn,
                        "MRT file is written too slowly, {lost} records dropped"
                    );
                }
            }
        }
    }
}

/// 会话线程调:从不等待。
pub fn tapped(t: &Tap) {
    let (w, d) = (writer(), record(t));
    if d.is_empty() {
        return;
    }
    if w.queued.load(Relaxed) + d.len() > MOST_QUEUED {
        w.lost.fetch_add(1, Relaxed);
        return;
    }
    w.queued.fetch_add(d.len(), Relaxed);
    let _ = w.tx.send(Job::Data(d));
}

/// `mrtdump "文件"`:打开(追加)。
pub fn open(name: &str) -> io::Result<File> {
    File::options().append(true).create(true).open(name)
}

/// 以后写进这个文件。
pub fn switch(f: Option<(String, File)>) {
    if f.is_some() || WRITER.get().is_some() {
        let _ = writer().tx.send(Job::Open(f));
    }
}

/// 退出之前:等已经交出去的写完,磁盘卡住时不无限等。
pub fn finish() {
    if let Some(w) = WRITER.get() {
        let (tx, rx) = channel();
        let _ = w.tx.send(Job::Flush(tx));
        let _ = rx.recv_timeout(Duration::from_secs(5));
    }
}

// ---- 路由表 ----

/// 对端表里的一项。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Peer {
    pub proto: ProtoId,
    pub id: RouterId,
    pub asn: u32,
    /// 动态邻居的原协议没有对端地址。
    pub ip: Option<IpAddr>,
}

/// 把若干张表写成文件。
pub struct Dump {
    pub rib: Arc<Rib>,
    /// 名字、编号、是不是 IPv4。
    pub tables: Vec<(Arc<str>, TableId, bool)>,
    pub filter: Option<Arc<dyn RouteFilter>>,
    pub filename: String,
    pub always_add_path: bool,
    pub peers: Vec<Peer>,
    pub router_id: RouterId,
    pub cancel: Arc<AtomicBool>,
}

/// 挑出要写的表。`None`:哪张都不对。
pub fn pick(c: &rbird_conf::Config, t: &MrtTables) -> Vec<(Arc<str>, TableId, bool)> {
    use rbird_core::NetType::{Ip4, Ip6};
    c.tables
        .iter()
        .filter(|x| match t {
            MrtTables::One(id) => x.id == *id,
            MrtTables::Match(p) => {
                matches!(x.net_type, Ip4 | Ip6) && rbird_cli::fmt::pattern_match(p, &x.name)
            }
        })
        .map(|x| (x.name.clone(), x.id, x.net_type == Ip4))
        .collect()
}

fn peer_table(b: &mut Vec<u8>, router_id: RouterId, name: &str, peers: &[Peer]) {
    begin(b, TABLE_DUMP_V2, PEER_INDEX_TABLE);
    u32_(b, router_id.0);
    u16_(b, name.len() as u16);
    b.extend_from_slice(name.as_bytes());
    u16_(b, peers.len() as u16 + 1);
    // 第 0 个是假的,给不是 BGP 来的路由用
    let fake = Peer {
        proto: ProtoId(0),
        id: RouterId(0),
        asn: 0,
        ip: None,
    };
    for p in std::iter::once(&fake).chain(peers) {
        // 都用四字节 AS 号;没有地址的算 IPv6
        let v4 = matches!(p.ip, Some(IpAddr::V4(_)));
        b.push(if v4 { 2 } else { 3 });
        u32_(b, p.id.0);
        match p.ip {
            Some(IpAddr::V4(a)) => b.extend_from_slice(&a.octets()),
            a => b.extend_from_slice(&ip6(a).octets()),
        }
        u32_(b, p.asn);
    }
    end(b);
}

/// 一个前缀的一条记录:只含带(或不带)路径号的路由。没有就返回假。
struct Entry<'a> {
    net: &'a Net,
    seq: u32,
    add_path: bool,
    /// 单调时钟到墙上时间。
    offset: i64,
}

impl Entry<'_> {
    fn put(
        &self,
        b: &mut Vec<u8>,
        routes: &mut dyn Iterator<Item = &Shown>,
        index: &HashMap<ProtoId, u16>,
        warn: &mut dyn FnMut(String),
    ) -> bool {
        let (v4, plen, addr) = match self.net {
            Net::Ip4(p) => (true, p.plen(), p.addr().octets().to_vec()),
            Net::Ip6(p) => (false, p.plen(), p.addr().octets().to_vec()),
            _ => return false,
        };
        let subtype = match (v4, self.add_path) {
            (true, false) => 2,
            (false, false) => 4,
            (true, true) => 8,
            (false, true) => 10,
        };
        begin(b, TABLE_DUMP_V2, subtype);
        u32_(b, self.seq);
        b.push(plen);
        b.extend_from_slice(&addr[..usize::from(plen).div_ceil(8)]);
        let count = b.len();
        u16_(b, 0);
        let mut n = 0u16;
        for s in routes {
            let r = &s.route;
            u16_(b, index.get(&r.src.proto).copied().unwrap_or(0));
            u32_(b, secs(r.lastmod.0 + self.offset));
            if self.add_path {
                u32_(b, r.src.private);
            }
            let len = b.len();
            u16_(b, 0);
            if attributes(b, r, v4).is_none() {
                b.truncate(len + 2);
                warn(format!("Attribute list too long for {}", self.net));
            }
            let size = (b.len() - len - 2) as u16;
            b[len..len + 2].copy_from_slice(&size.to_be_bytes());
            n += 1;
        }
        b[count..count + 2].copy_from_slice(&n.to_be_bytes());
        end(b);
        n > 0
    }
}

/// BGP 属性。IPv6 的下一跳写成只有下一跳的 MP_REACH_NLRI(RFC 6396 4.3.4)。放不下返回 `None`。
fn attributes(b: &mut Vec<u8>, r: &rbird_core::Route, v4: bool) -> Option<()> {
    const MAX: usize = 65535;
    let start = b.len();
    let nh = put_attrs(b, &r.attrs.ext, true, !v4, MAX)?;
    if let (Some(nh), false) = (nh, v4) {
        let n = if nh.ll.is_some() { 32 } else { 16 };
        b.extend_from_slice(&[0x80, 14, n + 1, n]);
        b.extend_from_slice(&ip6(Some(nh.addr)).octets());
        if let Some(l) = nh.ll {
            b.extend_from_slice(&l.octets());
        }
    }
    (b.len() - start <= MAX).then_some(())
}

impl Dump {
    /// 写完或被叫停才返回。`warn` 收出错信息。
    fn run(&self, warn: &mut dyn FnMut(String)) {
        let mut index = HashMap::new();
        for (i, p) in self.peers.iter().enumerate() {
            index.insert(p.proto, i as u16 + 1);
        }
        // 序号跨表接着数
        let mut seq = 0;
        for (name, id, _) in &self.tables {
            if self.cancel.load(Relaxed) {
                return;
            }
            let now = wall();
            let file = rbird_sys::log::format_time(&self.filename.replace("%N", name), now);
            let f = match open(&file) {
                Ok(f) => f,
                Err(e) => {
                    let e = rbird_sys::process::strerror(&e);
                    warn(format!("Unable to open MRT file '{file}': {e}"));
                    continue;
                }
            };
            let offset = now - BTime::now().0;
            let mut f = BufWriter::with_capacity(1 << 16, f);
            if let Err(e) = self.table(&mut f, name, *id, offset, &index, &mut seq, warn) {
                let e = rbird_sys::process::strerror(&e);
                warn(format!("Write to MRT file '{file}' failed: {e}"));
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn table(
        &self,
        f: &mut impl Write,
        name: &str,
        id: TableId,
        offset: i64,
        index: &HashMap<ProtoId, u16>,
        seq: &mut u32,
        warn: &mut dyn FnMut(String),
    ) -> io::Result<()> {
        let mut b = Vec::new();
        peer_table(&mut b, self.router_id, name, &self.peers);
        f.write_all(&b)?;
        let mut q = Query::all(id);
        q.filter = self.filter.clone();
        q.router_id = self.router_id;
        q.bird_order = true;
        q.cancel = Some(self.cancel.clone());
        // 任何级别都不拒绝,只放慢
        let Ok(it) = self.rib.query(q) else {
            return Ok(());
        };
        for n in it {
            for add_path in [false, true] {
                let mine = |s: &&Shown| match self.always_add_path {
                    true => add_path,
                    false => add_path == (s.route.src.private != 0),
                };
                let e = Entry {
                    net: &n.net,
                    seq: *seq,
                    add_path,
                    offset,
                };
                if e.put(&mut b, &mut n.routes.iter().filter(mine), index, warn) {
                    f.write_all(&b)?;
                    *seq += 1;
                }
            }
        }
        f.flush()
    }

    /// 在单独的线程里跑。`proto`:定时写的那个协议,出错写日志;否则是控制口的命令,出错回给它。
    pub fn spawn(self, who: Who, main: Mailbox<Msg>) -> io::Result<()> {
        let run = move || {
            let mut errors = Vec::new();
            self.run(&mut |e| match &who {
                Who::Proto(_, name) => log!(Err, "{name}: {e}"),
                // 每条路由都可能出错,不能无限攒
                Who::Client(_) if errors.len() < 1000 => errors.push(e),
                Who::Client(_) => {}
            });
            let _ = main.send_wait(Lane::Control, Msg::Dumped(who, errors));
        };
        let t = std::thread::Builder::new().name("mrt-dump".into());
        t.spawn(run).map(drop)
    }
}

/// 谁要写的。
#[derive(Clone, Debug)]
pub enum Who {
    Proto(ProtoId, Arc<str>),
    Client(u64),
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbird_core::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// 时刻以外逐字节核对。
    #[test]
    fn session_records() {
        let mut t = Tap {
            peer_as: 70000,
            local_as: 64500,
            iface: IfIndex(3),
            v4: true,
            peer_ip: Some("192.0.2.2".parse().unwrap()),
            local_ip: None,
            what: Tapped::Received {
                message: vec![0xaa, 0xbb],
                as4: false,
                add_path: true,
            },
        };
        assert_eq!(
            hex(&record(&t)[4..]),
            "00100008000000125ba0fbf400030001c000020200000000aabb"
        );
        (t.v4, t.peer_ip) = (false, Some("2001:db8::2".parse().unwrap()));
        t.what = Tapped::State { old: 5, new: 6 };
        let b = record(&t);
        assert_eq!(hex(&b[4..16]), "001000050000003000011170");
        assert_eq!(hex(&b[b.len() - 4..]), "00050006");
    }

    #[test]
    fn table_records() {
        let mut b = Vec::new();
        let p = Peer {
            proto: ProtoId(9),
            id: RouterId(0x0a000001),
            asn: 64501,
            ip: Some("192.0.2.2".parse().unwrap()),
        };
        peer_table(&mut b, RouterId(1), "master4", &[p]);
        assert_eq!(
            hex(&b[4..]),
            format!(
                "000d00010000003500000001{:04x}{}000203{}02{}{}{}",
                7,
                hex(b"master4"),
                "0".repeat(8 + 32 + 8),
                "0a000001",
                "c0000202",
                "0000fbf5"
            )
        );
        let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::Blackhole, 100);
        a.ext
            .put(AttrCode::BGP_ORIGIN, AttrFlags::TRANSITIVE, AttrRef::U32(0));
        a.ext.put(
            AttrCode::BGP_NEXT_HOP,
            AttrFlags::TRANSITIVE,
            AttrRef::NextHop("2001:db8::9".parse().unwrap(), None),
        );
        let s = Shown {
            route: Route {
                net: Net::Ip6(Prefix6::new("2001:db8::".parse().unwrap(), 33).unwrap()),
                src: RouteSrc {
                    proto: ProtoId(9),
                    private: 4,
                    global: 1,
                },
                sender: ChannelId(0),
                attrs: Arc::new(a),
                lastmod: BTime(5_000_000),
                filtered: false,
            },
            best: true,
            pflags: 0,
        };
        let e = Entry {
            net: &s.route.net,
            seq: 2,
            add_path: true,
            offset: 1_000_000,
        };
        let index = HashMap::from([(ProtoId(9), 1)]);
        assert!(
            e.put(&mut b, &mut [&s].into_iter(), &index, &mut |e| panic!(
                "{e}"
            ))
        );
        assert_eq!(
            hex(&b[4..]),
            "000d000a00000030000000022120010db800000100010000000600000004\
             001840010100800e11 1020010db8000000000000000000000009"
                .replace(' ', "")
        );
        assert!(!e.put(&mut b, &mut std::iter::empty(), &index, &mut |_| ()));
    }
}
