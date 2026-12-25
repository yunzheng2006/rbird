//! 用公开的 MRT 数据扮演 BGP 对端和 RPKI 缓存,给 `shape.py` 用。只用标准库,单文件:
//! `rustc --edition 2021 -O compat/bench/mrt_feed.rs -o mrt_feed`
//!
//! 数据文件不进仓库。用法:
//!
//! - `zcat bview.gz | mrt_feed peers`
//!   列出快照里各对端的编号、AS 和条数,挑全表的用。
//! - `zcat bview.gz | mrt_feed prep <目录> <编号,…> [更新文件 …]`
//!   把选中的对端各存成 `<目录>/<编号>.{4,6}`(整表)与 `.{4,6}u`(这个对端的真实更新),另生成
//!   `<目录>/vrp`:真实前缀与起源里约 55% 有 ROA,其中约 1% 起源对不上。
//! - `mrt_feed peer <监听地址:端口> <AS> <4|6|46> <下一跳 v4> <下一跳 v6> [选项 …]`
//!   等被测来连。选项:`file=<目录>/<编号>`、`max=条数`(只取前若干条)、`first=AS`(路径最前面加一段)、
//!   `lp=本地优先级`(iBGP)、`large=a:b:c,…`、`keep=1`(记下收到的每条路由,供 `dump`)、
//!   `gr=1`(声明平滑重启能力,整表后发 End-of-RIB)、
//!   `gr=120`(同上,并声明重启时限 120 秒、各地址族保留转发:它断开时被测会替它留着路由)、
//!   `hops=N`(重放更新时每个前缀每次都换一个下一跳,在 N 个里轮;不带就一直是同一个),
//!   `churn=1`(限了 `max` 也照样能按 `rate` 重放更新)。标准输入一行一个命令,见 [`peer`]。
//! - `mrt_feed rtr <监听地址:端口> <vrp 文件>`:RTR 第 1 版缓存。
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::hash::{Hash, Hasher};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// 按大端取数;不够长就是 `None`。
struct Rd<'a>(&'a [u8]);
impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let r = self.0.get(..n)?;
        self.0 = &self.0[n..];
        Some(r)
    }
    fn n(&mut self, k: usize) -> Option<usize> {
        Some(self.take(k)?.iter().fold(0, |a, b| a << 8 | *b as usize))
    }
}

/// 一条 MRT 记录:(类型, 子类型, 正文)。
fn record(r: &mut impl Read) -> Option<(usize, usize, Vec<u8>)> {
    let mut h = [0; 12];
    r.read_exact(&mut h).ok()?;
    let mut h = Rd(&h[4..]);
    let (t, s, n) = (h.n(2)?, h.n(2)?, h.n(4)?);
    let mut b = vec![0; n];
    r.read_exact(&mut b).ok()?;
    Some((t, s, b))
}

struct Peer {
    asn: u32,
    ip: Vec<u8>,
    n: [usize; 2],
}

fn index(b: &[u8]) -> Option<Vec<Peer>> {
    let mut r = Rd(b);
    r.take(4)?;
    let l = r.n(2)?;
    r.take(l)?;
    let n = r.n(2)?;
    let mut v = Vec::new();
    for _ in 0..n {
        let t = r.n(1)?;
        r.take(4)?;
        let ip = r.take(if t & 1 != 0 { 16 } else { 4 })?.to_vec();
        let asn = r.n(if t & 2 != 0 { 4 } else { 2 })? as u32;
        v.push(Peer { asn, ip, n: [0; 2] });
    }
    Some(v)
}

/// 路径属性逐个给出 (标志, 编号, 值)。
fn attrs(b: &[u8]) -> Vec<(u8, u8, &[u8])> {
    let mut r = Rd(b);
    let mut v = Vec::new();
    while let (Some(f), Some(c)) = (r.n(1), r.n(1)) {
        let Some(l) = r.n(if f & 0x10 != 0 { 2 } else { 1 }) else {
            break;
        };
        let Some(x) = r.take(l) else { break };
        v.push((f as u8, c as u8, x));
    }
    v
}

fn put(out: &mut Vec<u8>, f: u8, c: u8, v: &[u8]) {
    out.extend([f | 0x10, c]);
    out.extend((v.len() as u16).to_be_bytes());
    out.extend(v);
}

/// 只留下与邻居无关、照抄就行的属性:ORIGIN、AS_PATH、MED、聚合、community、扩展与 large community。
fn keep(b: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    for (f, c, v) in attrs(b) {
        if matches!(c, 1 | 2 | 4 | 6 | 7 | 8 | 16 | 32) {
            put(&mut o, f & 0xe0, c, v);
        }
    }
    o
}

/// 一串 NLRI 切成一条一条(含长度字节)。
fn nets(mut b: &[u8]) -> Vec<&[u8]> {
    let mut v = Vec::new();
    while let Some(l) = b.first() {
        let n = 1 + l.div_ceil(8) as usize;
        let Some(x) = b.get(..n) else { break };
        v.push(x);
        b = &b[n..];
    }
    v
}

/// 存盘格式:一条是 `[属性长 u16][属性][前缀串长 u16][前缀串]`;属性长 0 表示撤销。
fn store(w: &mut impl Write, a: &[u8], n: &[u8]) {
    for x in [a, n] {
        w.write_all(&(x.len() as u16).to_be_bytes()).unwrap();
        w.write_all(x).unwrap();
    }
}
fn load(path: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
    let b = std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let mut r = Rd(&b);
    let mut v = Vec::new();
    while let Some(l) = r.n(2) {
        let a = r.take(l).unwrap().to_vec();
        let l = r.n(2).unwrap();
        v.push((a, r.take(l).unwrap().to_vec()));
    }
    v
}

fn hash(x: impl Hash) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    x.hash(&mut h);
    h.finish()
}

/// 一个 UPDATE 最多带几条(v4、v6):改写属性后仍装得进 4096 字节。
const PER: [usize; 2] = [150, 60];

/// AS 路径最后一段。
fn origin(a: &[u8]) -> Option<u32> {
    let v = attrs(a).into_iter().find(|x| x.1 == 2)?.2;
    Some(u32::from_be_bytes(v.get(v.len().checked_sub(4)?..)?.try_into().ok()?))
}

fn peers() {
    let mut r = BufReader::with_capacity(1 << 20, std::io::stdin().lock());
    let mut p = Vec::new();
    while let Some((t, s, b)) = record(&mut r) {
        match (t, s) {
            (13, 1) => p = index(&b).unwrap(),
            (13, 2 | 4) => {
                each_entry(&b, |_, i, _| p[i].n[(s == 4) as usize] += 1);
            }
            _ => {}
        }
    }
    for (i, x) in p.iter().enumerate().filter(|x| x.1.n != [0, 0]) {
        println!("{i} AS{} v4 {} v6 {}", x.asn, x.n[0], x.n[1]);
    }
}

fn each_entry(b: &[u8], mut f: impl FnMut(&[u8], usize, &[u8])) -> Option<()> {
    let mut r = Rd(b);
    r.take(4)?;
    let l = *r.0.first()? as usize;
    let net = r.take(1 + l.div_ceil(8))?;
    for _ in 0..r.n(2)? {
        let i = r.n(2)?;
        r.take(4)?;
        let l = r.n(2)?;
        f(net, i, r.take(l)?);
    }
    Some(())
}

type Groups = HashMap<Vec<u8>, Vec<Vec<u8>>>;

fn prep(dir: &str, want: &[usize], updates: &[String]) {
    let mut r = BufReader::with_capacity(1 << 20, std::io::stdin().lock());
    let mut p = Vec::new();
    let mut tab: HashMap<(usize, usize), Groups> = HashMap::new();
    while let Some((t, s, b)) = record(&mut r) {
        match (t, s) {
            (13, 1) => p = index(&b).unwrap(),
            (13, 2 | 4) => {
                each_entry(&b, |net, i, a| {
                    if want.contains(&i) {
                        let g = tab.entry((i, (s == 4) as usize)).or_default();
                        g.entry(keep(a)).or_default().push(net.to_vec());
                    }
                });
            }
            _ => {}
        }
    }
    let mut vrp = BufWriter::new(File::create(format!("{dir}/vrp")).unwrap());
    let mut seen = std::collections::HashSet::new();
    for ((i, f), g) in &tab {
        // 次序打散但固定:真实对端发来的次序与前缀大小无关,每次测试又要一样
        let mut l: Vec<_> = g.iter().collect();
        l.sort_by_key(|x| hash(x.0));
        let mut w = BufWriter::new(File::create(format!("{dir}/{i}.{}", 4 + 2 * f)).unwrap());
        for (a, n) in l {
            for c in n.chunks(PER[*f]) {
                store(&mut w, a, &c.concat());
            }
            let Some(o) = origin(a) else { continue };
            for x in n.iter().filter(|x| hash(x) % 100 < 55 && seen.insert((*f, x.to_vec()))) {
                let max = (x[0] + (hash((x, 1)) % 3) as u8).min(if *f == 0 { 32 } else { 128 });
                let o = if hash((x, 2)) % 100 == 0 { 64511 } else { o };
                let mut rec = vec![4 + 2 * *f as u8, max];
                rec.extend(o.to_be_bytes());
                rec.push(x.len() as u8);
                rec.extend(x);
                vrp.write_all(&rec).unwrap();
            }
        }
    }
    // 真实更新:同一个对端(按地址认)的 UPDATE,按原次序
    let mut up: HashMap<(usize, usize), BufWriter<File>> = HashMap::new();
    let mut n: HashMap<(usize, usize), usize> = HashMap::new();
    for u in updates {
        let mut r = BufReader::with_capacity(1 << 20, File::open(u).unwrap());
        while let Some((t, s, b)) = record(&mut r) {
            let skip = if t == 17 { 4 } else { 0 };
            if !matches!(t, 16 | 17) || s != 4 {
                continue; // 只要带 4 字节 AS 的报文
            }
            let _ = (|| {
                let mut r = Rd(b.get(skip..)?);
                r.take(8)?;
                r.take(2)?;
                let l = if r.n(2)? == 2 { 16 } else { 4 };
                let ip = r.take(l)?;
                r.take(l)?;
                let i = *want.iter().find(|i| p[**i].ip == ip)?;
                r.take(18)?;
                if r.n(1)? != 2 {
                    return None;
                }
                let l = r.n(2)?;
                let wd = r.take(l)?;
                let l = r.n(2)?;
                let a = r.take(l)?;
                let k = keep(a);
                let mut save = |f: usize, a: &[u8], n4: &[u8]| {
                    for c in nets(n4).chunks(PER[f]) {
                        *n.entry((i, f)).or_default() += c.len();
                        let path = format!("{dir}/{i}.{}u", 4 + 2 * f);
                        let w = up.entry((i, f)).or_insert_with(|| BufWriter::new(File::create(path).unwrap()));
                        store(w, a, &c.concat());
                    }
                };
                save(0, &[], wd);
                save(0, &k, r.0);
                for (_, c, v) in attrs(a) {
                    let mut v = Rd(v);
                    if !matches!(c, 14 | 15) || (v.n(2)?, v.n(1)?) != (2, 1) {
                        continue;
                    }
                    if c == 14 {
                        let l = v.n(1)? + 1;
                        v.take(l)?;
                    }
                    save(1, if c == 14 { &k } else { &[] }, v.0);
                }
                Some(())
            })();
        }
    }
    for ((i, f), g) in &tab {
        let c: usize = g.values().map(Vec::len).sum();
        let u = n.get(&(*i, *f)).copied().unwrap_or(0);
        println!("{i} AS{} v{}:{c} 条,{} 组属性,更新 {u} 条", p[*i].asn, 4 + 2 * f, g.len());
    }
    println!("ROA {} 条", seen.len());
}

fn message(out: &mut Vec<u8>, kind: u8, body: &[u8]) {
    out.extend([0xff; 16]);
    out.extend((body.len() as u16 + 19).to_be_bytes());
    out.push(kind);
    out.extend(body);
}

#[derive(Clone)]
struct Opts {
    nh4: Ipv4Addr,
    nh6: Ipv6Addr,
    first: Option<u32>,
    lp: Option<u32>,
    large: Vec<u8>,
}

impl Opts {
    /// 存盘的一条变成一个 UPDATE。
    ///
    /// `round` 不是 0 就多带一个 large community,值随它变:循环重放时第二圈起的内容若与表里的一样,
    /// 被测什么都不用做,量出来的开销会假低。
    fn update(&self, v6: bool, a: &[u8], n: &[u8], round: u32) -> Vec<u8> {
        let mut m = Vec::new();
        let mut body = Vec::new();
        if a.is_empty() {
            if v6 {
                let mut v = vec![0, 2, 1];
                v.extend(n);
                let mut w = Vec::new();
                put(&mut w, 0x80, 15, &v);
                body.extend([0, 0]);
                body.extend((w.len() as u16).to_be_bytes());
                body.extend(w);
            } else {
                body.extend((n.len() as u16).to_be_bytes());
                body.extend(n);
                body.extend([0, 0]);
            }
            message(&mut m, 2, &body);
            return m;
        }
        let mut w = Vec::new();
        let mut large = self.large.clone();
        // 数据里自带下一跳的(编号 3,4 或 16 字节)照它,用来演反射路由;公开表整理时已去掉这一项
        let mut own: Option<&[u8]> = None;
        if round != 0 {
            [64511, 0, round].iter().for_each(|x: &u32| large.extend(x.to_be_bytes()));
        }
        for (f, c, v) in attrs(a) {
            match (c, self.first) {
                // 第一段不是序列(少见)就另起一段
                (2, Some(x)) => {
                    let mut p = Vec::new();
                    if v.first() == Some(&2) && v[1] < 255 {
                        p.extend([2, v[1] + 1]);
                        p.extend(x.to_be_bytes());
                        p.extend(&v[2..]);
                    } else {
                        p.extend([2, 1]);
                        p.extend(x.to_be_bytes());
                        p.extend(v);
                    }
                    put(&mut w, f, c, &p);
                }
                (32, _) => large.extend(v),
                (3, _) => own = Some(v),
                _ => put(&mut w, f, c, v),
            }
        }
        if let Some(l) = self.lp {
            put(&mut w, 0x40, 5, &l.to_be_bytes());
        }
        if !large.is_empty() {
            put(&mut w, 0xc0, 32, &large);
        }
        if v6 {
            let mut v = vec![0, 2, 1, 16];
            v.extend(own.unwrap_or(&self.nh6.octets()));
            v.push(0);
            v.extend(n);
            put(&mut w, 0x80, 14, &v);
        } else {
            put(&mut w, 0x40, 3, own.unwrap_or(&self.nh4.octets()));
        }
        body.extend([0, 0]);
        body.extend((w.len() as u16).to_be_bytes());
        body.extend(w);
        if !v6 {
            body.extend(n);
        }
        // 属性本身就极长的(少见)装不下,略过
        if body.len() + 19 <= 4096 {
            message(&mut m, 2, &body);
        }
        m
    }
}

fn wall() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64()
}

/// 命令(做完各回一行):
/// - `announce` / `withdraw`:整表。
/// - `rate N`:每秒改 N 条前缀,用这个对端的真实更新循环放,每圈属性都不同;0 停。不等做完。
/// - `churn N`:每秒改 N 条,把整张表从头到尾循环地改属性,每次改出来的都是以前没出现过的;五分之一的条目先撤、约一秒后再宣告。0 停,回 `churn 0 <共改了几条>`。
/// - `renew`:以后宣告的整表换成从没出现过的属性。`reset`:直接断 TCP;`cease`:先发 NOTIFICATION 再断。
/// - `probe <v4 网段>`:轮流宣告、撤销这个 /24,回 `probe <1 宣告|0 撤销> <发出的墙上时间>`。
/// - `count`:回 `count <收到的 UPDATE> <其中的前缀> <已按 rate 发出的前缀>`。
/// - `dump <文件>`:此刻被测向它宣告着的全部路由,一行一条:前缀、下一跳、按编号排好的属性(都是十六进制)。
/// - `drop`:断开。
fn peer(a: &[String]) {
    let local: SocketAddr = a[0].parse().unwrap();
    let asn: u32 = a[1].parse().unwrap();
    let af: Vec<bool> = a[2].bytes().map(|b| b == b'6').collect();
    let o: HashMap<&str, &str> = a[5..].iter().map(|x| x.split_once('=').unwrap()).collect();
    let large = o.get("large").map_or(vec![], |s| {
        s.split([',', ':']).flat_map(|x| x.parse::<u32>().unwrap().to_be_bytes()).collect()
    });
    let opt = Opts {
        nh4: a[3].parse().unwrap(),
        nh6: a[4].parse().unwrap(),
        first: o.get("first").map(|x| x.parse().unwrap()),
        lp: o.get("lp").map(|x| x.parse().unwrap()),
        large,
    };
    // 整表事先编好:灌的时候不占 CPU
    let max: usize = o.get("max").map_or(usize::MAX, |x| x.parse().unwrap());
    let (mut up, mut down, mut feed, mut total) = (vec![], vec![], vec![], 0);
    if let Some(f) = o.get("file") {
        for v6 in &af {
            let mut n = 0;
            for (a, l) in load(&format!("{f}.{}", if *v6 { 6 } else { 4 })) {
                if n >= max {
                    break;
                }
                n += nets(&l).len();
                up.extend(opt.update(*v6, &a, &l, 0));
                down.extend(opt.update(*v6, &[], &l, 0));
            }
            total += n;
            let p = format!("{f}.{}u", if *v6 { 6 } else { 4 });
            if (max == usize::MAX || o.contains_key("churn")) && std::path::Path::new(&p).exists() {
                for (a, l) in load(&p) {
                    let n = nets(&l).len();
                    feed.push((*v6, a, l, n));
                }
            }
        }
    }
    let mut open = vec![4];
    open.extend((asn.min(65535) as u16).to_be_bytes());
    if asn > 65535 {
        open[1..3].copy_from_slice(&23456u16.to_be_bytes());
    }
    open.extend(180u16.to_be_bytes());
    // 路由器号每个对端要不同:v6 地址取散列
    open.extend(match local.ip() {
        IpAddr::V4(a) => a.octets(),
        IpAddr::V6(a) => ((hash(a) as u32 & 0x7fff_ffff) | 1 << 24).to_be_bytes(),
    });
    let mut caps = vec![2, 0, 65, 4];
    caps.extend(asn.to_be_bytes());
    for v6 in &af {
        caps.extend([1, 4, 0, if *v6 { 2 } else { 1 }, 0, 1]);
    }
    // gr=1:像官方缺省的 aware 那样声明平滑重启能力,整表发完后发 End-of-RIB
    let gr = o.contains_key("gr");
    if gr {
        let t: u16 = o["gr"].parse().unwrap();
        let full: &[bool] = if t > 1 { &af } else { &[] };
        caps.extend([64, 2 + 4 * full.len() as u8]);
        caps.extend(if t > 1 { t } else { 0 }.to_be_bytes());
        full.iter().for_each(|v6| caps.extend([0, if *v6 { 2 } else { 1 }, 1, 0x80]));
    }
    open.extend([caps.len() as u8 + 2, 2, caps.len() as u8]);
    open.extend(caps);

    let mut end = Vec::new();
    for v6 in &af {
        if gr && !*v6 {
            message(&mut end, 2, &[0; 4]);
        } else if gr {
            message(&mut end, 2, &[0, 0, 0, 6, 0x80, 15, 3, 0, 2, 1]);
        }
    }
    let listener = TcpListener::bind(local).unwrap_or_else(|e| panic!("{local}: {e}"));
    // 第几条连接、连接本身:断开前后可能两条并存,先连的不许盖掉后连的
    let conn: Conn = Arc::default();
    let held: Held = Arc::default();
    let marked: Marked = Arc::default();
    let keep = o.contains_key("keep");
    let seen: Arc<[AtomicU64; 3]> = Arc::default();
    let rate: Arc<AtomicU64> = Arc::default();
    let send = {
        let conn = conn.clone();
        move |b: &[u8]| {
            let mut g = conn.lock().unwrap();
            g.as_mut().is_some_and(|c| c.1.write_all(b).is_ok())
        }
    };
    {
        let send = send.clone();
        std::thread::spawn(move || loop {
            // 有的会话保持时间只有 30 秒
            std::thread::sleep(Duration::from_secs(9));
            let mut m = Vec::new();
            message(&mut m, 4, &[]);
            send(&m);
        });
    }
    {
        let (seen, rate, send) = (seen.clone(), rate.clone(), send.clone());
        // 换下一跳用的几个:只动后几位,和原来的在同一网段
        let opts: Vec<Opts> = (0..o.get("hops").map_or(1, |x| x.parse::<u32>().unwrap().clamp(1, 16)))
            .map(|k| {
                let mut p = opt.clone();
                p.nh4 = (u32::from(opt.nh4) ^ k << 1).into();
                p.nh6 = (u128::from(opt.nh6) ^ u128::from(k) << 1).into();
                p
            })
            .collect();
        // 各前缀上次用的是第几个
        let mut used: HashMap<(bool, Vec<u8>), usize> = HashMap::new();
        std::thread::spawn(move || {
            let (mut i, mut due, mut last) = (0, 0.0, Instant::now());
            loop {
                std::thread::sleep(Duration::from_millis(5));
                let now = Instant::now();
                let r = rate.load(Relaxed) as f64;
                due = if r == 0.0 { 0.0 } else { due + r * (now - last).as_secs_f64() };
                last = now;
                let mut b = Vec::new();
                while due > 0.0 && !feed.is_empty() {
                    let (v6, a, l, n) = &feed[i % feed.len()];
                    let mut k = 0;
                    if opts.len() > 1 && !a.is_empty() {
                        let keys: Vec<_> = nets(l).into_iter().map(|x| (*v6, x.to_vec())).collect();
                        let old: Vec<_> = keys.iter().map(|x| used.get(x).copied().unwrap_or(0)).collect();
                        k = (0..opts.len()).find(|k| !old.contains(k)).unwrap_or(i % opts.len());
                        used.extend(keys.into_iter().map(|x| (x, k)));
                    }
                    b.extend(opts[k].update(*v6, a, l, (i / feed.len()) as u32 + 1));
                    due -= *n as f64;
                    seen[2].fetch_add(*n as u64, Relaxed);
                    i += 1;
                }
                if !b.is_empty() {
                    send(&b);
                }
            }
        });
    }
    {
        let (conn, seen, held) = (conn.clone(), seen.clone(), held.clone());
        let marked = marked.clone();
        std::thread::spawn(move || {
            for (id, s) in listener.incoming().enumerate() {
                let Ok(mut s) = s else { continue };
                let _ = s.set_nodelay(true);
                let mut m = Vec::new();
                message(&mut m, 1, &open);
                message(&mut m, 4, &[]);
                if s.write_all(&m).is_err() {
                    continue;
                }
                let (c, conn, seen) = (s.try_clone().unwrap(), conn.clone(), seen.clone());
                let held = keep.then(|| held.clone());
                let marked = marked.clone();
                std::thread::spawn(move || reader(s, (id, c), conn, seen, held, marked));
            }
        });
    }
    println!("ready {total}");
    let mut probe = false;
    let (churn, churned): (Arc<AtomicU64>, Arc<AtomicU64>) = Default::default();
    let mut first = 1 << 20; // 每次 churn 的圈号从没用过的开始
    for l in std::io::stdin().lock().lines() {
        let l = l.unwrap();
        let w: Vec<&str> = l.split_whitespace().collect();
        match w[..] {
            ["announce"] => println!("sent {}", send(&up) && send(&end)),
            ["withdraw"] => println!("sent {}", send(&down)),
            ["rate", n] => {
                rate.store(n.parse().unwrap(), Relaxed);
                println!("rate {n}");
            }
            ["churn", n] => {
                let n: u64 = n.parse().unwrap();
                churn.store(n, Relaxed);
                if n == 0 {
                    println!("churn 0 {}", churned.swap(0, Relaxed));
                    continue;
                }
                println!("churn {n}");
                // 表这时才再读一遍:平时不多占内存
                let mut table = vec![];
                for (v6, f) in af.iter().filter_map(|v6| Some((*v6, o.get("file")?))) {
                    let mut n = 0;
                    for (a, l) in load(&format!("{f}.{}", if v6 { 6 } else { 4 })) {
                        if n >= max {
                            break;
                        }
                        n += nets(&l).len();
                        table.push((v6, a, l));
                    }
                }
                first += 1 << 10;
                let first = first;
                let (send, opt, churn, churned) = (send.clone(), opt.clone(), churn.clone(), churned.clone());
                std::thread::spawn(move || {
                    let (t0, len, mut i, mut n) = (Instant::now(), table.len(), 0, 0);
                    // 先撤的那些提前这么多个报文撤
                    let ahead = (churn.load(Relaxed) as usize / 4).clamp(1, 2000).min(len / 2);
                    while len > 0 && churn.load(Relaxed) > 0 {
                        if n as f64 > t0.elapsed().as_secs_f64() * churn.load(Relaxed) as f64 {
                            std::thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        let (mut b, soon) = (vec![], (i + ahead) % len);
                        if soon % 5 == 0 {
                            b.extend(opt.update(table[soon].0, &[], &table[soon].2, 0));
                        }
                        let (v6, a, l) = &table[i % len];
                        b.extend(opt.update(*v6, a, l, (i / len) as u32 + first));
                        if !send(&b) {
                            return;
                        }
                        n += nets(l).len();
                        churned.store(n as u64, Relaxed);
                        i += 1;
                    }
                    // 收尾:提前撤掉、还没补宣告的补上
                    for k in i..i + ahead {
                        let (v6, a, l) = &table[k % len];
                        if len > 0 && k % len % 5 == 0 {
                            send(&opt.update(*v6, a, l, (k / len) as u32 + first));
                        }
                    }
                });
            }
            ["probe", ip] => {
                probe = !probe;
                let mut n = vec![24];
                n.extend(&ip.parse::<Ipv4Addr>().unwrap().octets()[..3]);
                let mut a = Vec::new();
                put(&mut a, 0x40, 1, &[0]);
                let mut p = vec![2, 1];
                p.extend(3356u32.to_be_bytes());
                put(&mut a, 0x40, 2, &p);
                let m = opt.update(false, if probe { &a } else { &[] }, &n, 0);
                let t = wall();
                send(&m);
                println!("probe {} {t:.6}", probe as u8);
            }
            ["count"] => {
                let g = |i: usize| seen[i].load(Relaxed);
                println!("count {} {} {}", g(0), g(1), g(2));
            }
            ["dump", path] => {
                let g = held.lock().unwrap();
                let mut w = BufWriter::new(File::create(path).unwrap());
                let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
                for ((v6, n), a) in g.iter() {
                    writeln!(w, "{} {} {}", if *v6 { 6 } else { 4 }, hex(n), a).unwrap();
                }
                println!("dumped {}", g.len());
            }
            // 记下手上的前缀:下次重连后全部收回来时报 `back 条数`;收到 End-of-RIB 报 `eor 4|6 还差几条`
            ["mark"] => {
                let k: BTreeSet<_> = held.lock().unwrap().keys().cloned().collect();
                println!("marked {}", k.len());
                *marked.lock().unwrap() = k;
            }
            ["renew"] => {
                first += 1 << 10;
                let mut fresh = vec![];
                for (v6, f) in af.iter().filter_map(|v6| Some((*v6, o.get("file")?))) {
                    let mut n = 0;
                    for (a, l) in load(&format!("{f}.{}", if v6 { 6 } else { 4 })) {
                        if n >= max {
                            break;
                        }
                        n += nets(&l).len();
                        fresh.extend(opt.update(v6, &a, &l, first));
                    }
                }
                up = fresh;
                println!("renewed");
            }
            ["reset" | "cease"] => {
                if w[0] == "cease" {
                    let mut m = Vec::new();
                    message(&mut m, 3, &[6, 4]);
                    send(&m);
                }
                if let Some(c) = conn.lock().unwrap().take() {
                    let _ = c.1.shutdown(std::net::Shutdown::Both);
                }
                println!("reset");
            }
            ["drop"] => {
                // 读的线程也拿着一份,只放手关不掉
                if let Some(c) = conn.lock().unwrap().take() {
                    let _ = c.1.shutdown(std::net::Shutdown::Both);
                }
                println!("dropped");
            }
            _ => println!("?"),
        }
    }
}

/// 收到、还没撤的路由:(是不是 v6, 前缀) -> 写好的属性。
type Held = Arc<Mutex<BTreeMap<(bool, Vec<u8>), Arc<str>>>>;

/// `mark` 时手上有的前缀。
type Marked = Arc<Mutex<BTreeSet<(bool, Vec<u8>)>>>;

/// 把一个 UPDATE 记进去。属性按编号排,不计长度字段的写法。
/// lost:上次 `mark` 记下、重连后还没收回来的前缀;收到一条划掉一条。
fn hold(h: &mut BTreeMap<(bool, Vec<u8>), Arc<str>>, lost: &mut BTreeSet<(bool, Vec<u8>)>, b: &[u8]) -> Option<()> {
    let mut x = Rd(b);
    let l = x.n(2)?;
    for n in nets(x.take(l)?) {
        h.remove(&(false, n.to_vec()));
    }
    let l = x.n(2)?;
    let mut l = attrs(x.take(l)?);
    l.sort_by_key(|x| x.1);
    let (mut text, mut new) = (String::new(), vec![(false, x.0)]);
    for (f, c, v) in l {
        let mut r = Rd(v);
        let mut show = v;
        if matches!(c, 14 | 15) {
            let v6 = r.n(3)? >> 8 == 2;
            if c == 15 {
                for n in nets(r.0) {
                    h.remove(&(v6, n.to_vec()));
                }
                continue;
            }
            let l = r.n(1)?;
            show = r.take(l)?;
            r.take(1)?;
            new.push((v6, r.0));
        }
        text += &format!("{c}/{:x}=", f & 0xe0);
        show.iter().for_each(|x| text += &format!("{x:02x}"));
        text.push(' ');
    }
    let text: Arc<str> = text.into();
    for (v6, b) in new {
        for n in nets(b) {
            let k = (v6, n.to_vec());
            lost.remove(&k);
            h.insert(k, text.clone());
        }
    }
    Some(())
}

type Conn = Arc<Mutex<Option<(usize, TcpStream)>>>;

fn reader(
    s: TcpStream,
    (id, c): (usize, TcpStream),
    conn: Conn,
    seen: Arc<[AtomicU64; 3]>,
    held: Option<Held>,
    marked: Marked,
) {
    let mut lost = marked.lock().unwrap().clone();
    let mut wait = !lost.is_empty();
    // 重连后从头算
    if let Some(h) = &held {
        h.lock().unwrap().clear();
    }
    let mut r = BufReader::with_capacity(1 << 18, s);
    let mut h = [0; 19];
    let mut up = false;
    while r.read_exact(&mut h).is_ok() {
        let mut b = vec![0; (u16::from_be_bytes([h[16], h[17]]) as usize).saturating_sub(19)];
        if r.read_exact(&mut b).is_err() {
            break;
        }
        match h[18] {
            4 if !up => {
                up = true;
                let mut g = conn.lock().unwrap();
                if g.as_ref().is_none_or(|x| x.0 < id) {
                    *g = c.try_clone().ok().map(|c| (id, c));
                }
                drop(g);
                println!("connected");
            }
            2 => {
                if let Some(h) = &held {
                    hold(&mut h.lock().unwrap(), &mut lost, &b);
                    if wait && lost.is_empty() {
                        wait = false;
                        println!("back {}", h.lock().unwrap().len());
                    }
                }
                match b[..] {
                    [0, 0, 0, 0] => println!("eor 4 {}", lost.len()),
                    [0, 0, 0, 6, _, 15, 3, 0, 2, 1] | [0, 0, 0, 7, _, 15, 0, 3, 0, 2, 1] => println!("eor 6 {}", lost.len()),
                    _ => {}
                }
                let mut x = Rd(&b);
                let mut n = 0;
                let _ = (|| {
                    let l = x.n(2)?;
                    n += nets(x.take(l)?).len();
                    let l = x.n(2)?;
                    for (_, c, v) in attrs(x.take(l)?) {
                        let mut v = Rd(v);
                        if matches!(c, 14 | 15) {
                            v.take(3)?;
                            if c == 14 {
                                let l = v.n(1)? + 1;
                                v.take(l)?;
                            }
                            n += nets(v.0).len();
                        }
                    }
                    n += nets(x.0).len();
                    Some(())
                })();
                seen[0].fetch_add(1, Relaxed);
                seen[1].fetch_add(n as u64, Relaxed);
            }
            3 => println!("notify {b:?}"),
            _ => {}
        }
    }
    // 自己断了就不留着:否则往死连接上写,对端没收到却算送出
    let mut g = conn.lock().unwrap();
    if g.as_ref().is_some_and(|x| x.0 == id) {
        *g = None;
    }
    drop(g);
    println!("closed");
}

/// RTR 第 1 版(RFC 8210):一问全给,之后一直说没有变化。
fn rtr(at: &str, file: &str) {
    let b = std::fs::read(file).unwrap();
    let (mut r, mut all, mut n) = (Rd(&b), vec![], 0);
    while let (Some(f), Some(max), Some(asn), Some(l)) = (r.n(1), r.n(1), r.n(4), r.n(1)) {
        let x = r.take(l).unwrap();
        let mut a = x[1..].to_vec();
        a.resize(if f == 4 { 4 } else { 16 }, 0);
        all.extend([1, f as u8, 0, 0]);
        all.extend((16 + a.len() as u32).to_be_bytes());
        all.extend([1, x[0], max as u8, 0]);
        all.extend(a);
        all.extend((asn as u32).to_be_bytes());
        n += 1;
    }
    let pdu = |t: u8, sess: u16, v: &[u32]| {
        let mut o = vec![1, t];
        o.extend(sess.to_be_bytes());
        o.extend((8 + 4 * v.len() as u32).to_be_bytes());
        v.iter().for_each(|x| o.extend(x.to_be_bytes()));
        o
    };
    let (start, end) = (pdu(3, 7, &[]), pdu(7, 7, &[1, 900, 90, 172_800]));
    let l = TcpListener::bind(at).unwrap();
    println!("ready {n}");
    for s in l.incoming() {
        let Ok(mut s) = s else { continue };
        println!("connected");
        let mut h = [0; 8];
        while s.read_exact(&mut h).is_ok() {
            let rest = u32::from_be_bytes([h[4], h[5], h[6], h[7]]).saturating_sub(8) as usize;
            let mut b = vec![0; rest.min(1 << 16)];
            if s.read_exact(&mut b).is_err() {
                break;
            }
            let full = h[1] == 2;
            if !matches!(h[1], 1 | 2) {
                println!("rtr 收到类型 {}", h[1]);
                continue;
            }
            let mut o = start.clone();
            if full {
                o.extend(&all);
            }
            o.extend(&end);
            if s.write_all(&o).is_err() {
                break;
            }
        }
    }
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let s: Vec<&str> = a.iter().map(String::as_str).collect();
    match s[..] {
        ["peers"] => peers(),
        ["prep", dir, want, ..] => {
            let want: Vec<usize> = want.split(',').map(|x| x.parse().unwrap()).collect();
            prep(dir, &want, &a[3..]);
        }
        ["peer", ..] => peer(&a[1..]),
        ["rtr", at, file] => rtr(at, file),
        _ => eprintln!("用法见文件开头"),
    }
}
