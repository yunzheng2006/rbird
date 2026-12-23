//! 用真实全表快照(MRT,TABLE_DUMP_V2)算内存账,离线模拟几种省法。快照不进仓库。
//!
//! `zcat bview.gz | mrt_study peers`                 列出各对端有多少条
//! `zcat bview.gz | mrt_study study 4,9,30,31`       选几个对端当上游
//! `zcat bview.gz | mrt_study cold 4,9,30,31 更新文件…`  多久没变过、冷的部分占多少(更新文件要先解压)
//! 算:真实结构的占用、属性的重复度、几种编码的大小、LZ4 压缩率和解压速度。
#![allow(clippy::chunks_exact_to_as_chunks, clippy::needless_range_loop)]
use rbird_core::*;
use rbird_rib::*;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Instant;

struct Quiet;
impl RibHooks for Quiet {
    fn warn(&self, _: &str) {}
    fn limit_hit(&self, _: ChannelId, _: LimitDir, _: Limit) {}
    fn flushed(&self, _: ChannelId) {}
    fn roa_changed(&self, _: TableId) {}
}

fn rss() -> f64 {
    let s = std::fs::read_to_string("/proc/self/statm").unwrap();
    let p: f64 = s.split(' ').nth(1).unwrap().parse().unwrap();
    p * 4096.0 / 1e6
}
fn mb(n: usize) -> f64 {
    (n as f64 / 1e5).round() / 10.0
}

struct Rd<'a>(&'a [u8]);
impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a
    }
    fn n(&mut self, k: usize) -> usize {
        self.take(k).iter().fold(0, |v, b| v << 8 | *b as usize)
    }
}

/// 逐条读 MRT 记录:(类型, 子类型, 内容)。
fn records(mut r: impl Read, mut f: impl FnMut(usize, usize, &[u8])) {
    let mut h = [0; 12];
    let mut b = Vec::new();
    while r.read_exact(&mut h).is_ok() {
        let mut x = Rd(&h[4..]);
        let (t, s, l) = (x.n(2), x.n(2), x.n(4));
        b.resize(l, 0);
        if r.read_exact(&mut b).is_err() {
            break;
        }
        f(t, s, &b);
    }
}

/// 前缀:左对齐的 128 位(v4 在最高 32 位)和长度。
type Pfx = (u128, u8);
fn pfx(r: &mut Rd<'_>) -> Pfx {
    let l = r.n(1);
    let b = r.take(l.div_ceil(8));
    let mut v = 0;
    for (i, x) in b.iter().enumerate() {
        v |= (*x as u128) << (120 - 8 * i);
    }
    (v, l as u8)
}
fn net(p: Pfx, v6: bool) -> Net {
    if v6 {
        Net::Ip6(Prefix6::masked(p.0.into(), p.1).unwrap())
    } else {
        Net::Ip4(Prefix4::masked(((p.0 >> 96) as u32).into(), p.1).unwrap())
    }
}

fn each_attr(b: &[u8], mut f: impl FnMut(u8, u8, &[u8])) {
    let mut r = Rd(b);
    while !r.0.is_empty() {
        let (fl, c) = (r.n(1) as u8, r.n(1) as u8);
        let l = r.n(if fl & 0x10 != 0 { 2 } else { 1 });
        f(fl, c, r.take(l));
    }
}

fn build(raw: &[u8], v6: bool, gw: IpAddr) -> RouteAttrs {
    let mut b = ExtBuilder::new();
    let words = |v: &[u8]| -> Vec<u32> {
        v.chunks_exact(4)
            .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
            .collect()
    };
    let mut list: Vec<(u8, u8, Vec<u8>)> = Vec::new();
    each_attr(raw, |f, c, v| list.push((c, f, v.to_vec())));
    if v6 {
        list.push((3, 0x40, vec![]));
    }
    list.sort();
    list.dedup_by_key(|x| x.0);
    for (c, f, v) in &list {
        let (code, f) = (
            AttrCode::new(ProtoClass::Bgp, *c),
            AttrFlags((f & 0xe0) as _),
        );
        match c {
            1 => b.push(code, f, AttrRef::U32(v[0].into())),
            2 => b.push(code, f, AttrRef::AsPath(v)),
            3 => b.push(code, f, AttrRef::NextHop(gw, None)),
            4 | 35 => b.push(code, f, AttrRef::U32(words(v)[0])),
            8 => b.push(code, f, AttrRef::Clist(&words(v))),
            16 => {
                let w: Vec<u64> = words(v)
                    .chunks_exact(2)
                    .map(|p| (p[0] as u64) << 32 | p[1] as u64)
                    .collect();
                b.push(code, f, AttrRef::Eclist(EcSlice::Plain(&w)))
            }
            32 => {
                let w: Vec<[u32; 3]> = words(v)
                    .chunks_exact(3)
                    .map(|p| [p[0], p[1], p[2]])
                    .collect();
                b.push(code, f, AttrRef::Lclist(&w))
            }
            14 | 15 => {}
            _ => b.push(code, f, AttrRef::Opaque(v)),
        }
    }
    let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::via(gw, IfIndex(1)), 100);
    a.from = Some(gw);
    a.ext = b.finish();
    a
}

fn path_len(raw: &[u8]) -> usize {
    let mut n = 0;
    each_attr(raw, |_, c, v| {
        if c == 2 {
            let mut r = Rd(v);
            while !r.0.is_empty() {
                let (t, k) = (r.n(1), r.n(1));
                r.take(4 * k);
                n += if t == 1 { 1 } else { k };
            }
        }
    });
    n
}

fn lz(name: &str, data: &[u8]) {
    for k in [4, 16, 64] {
        let v: Vec<Vec<u8>> = data.chunks(k * 1024).map(lz4_flex::compress).collect();
        let z: usize = v.iter().map(Vec::len).sum();
        let mut o = vec![0; k * 1024];
        let at = Instant::now();
        for b in &v {
            lz4_flex::decompress_into(b, &mut o).unwrap();
        }
        let us = at.elapsed().as_secs_f64() * 1e6 / v.len().max(1) as f64;
        println!(
            "  LZ4 {name} {k}K 块:{} → {} MB({:.0}%),解一块 {us:.1} 微秒",
            mb(data.len()),
            mb(z),
            100.0 * z as f64 / data.len().max(1) as f64
        );
    }
}

fn varint(mut v: u128) -> usize {
    let mut n = 1;
    while v >= 128 {
        v >>= 7;
        n += 1;
    }
    n
}

struct Peer {
    idx: usize,
    v6: bool,
    routes: Vec<(Pfx, u32)>,
    /// 各条的更新时刻(快照里带着)。
    since: Vec<u32>,
}

/// 紧凑编码后的字节数,按哪一类分:路径、团体、扩展团体、大团体、其余。与 `tabs.rs` 的编法一致:
/// 公共的几项不算,五个字以上的列表另外共享。
const KINDS: [&str; 5] = ["AS 路径", "团体", "扩展团体", "大团体", "其余"];
fn coded(raw: &[u8], mut f: impl FnMut(usize, &[u8])) {
    each_attr(raw, |_, c, v| match c {
        1 | 3 | 5 | 6 | 14 | 15 => {}
        2 => {
            let (mut o, mut r) = (vec![0u8; 3], Rd(v));
            while !r.0.is_empty() {
                let (t, k) = (r.n(1), r.n(1));
                o.extend([t as u8, k as u8]);
                for _ in 0..k {
                    let mut x = r.n(4);
                    while x >= 128 {
                        o.push(x as u8 | 128);
                        x >>= 7;
                    }
                    o.push(x as u8);
                }
            }
            f(0, &o);
        }
        _ => {
            let k = match c {
                8 => 1,
                16 => 2,
                32 => 3,
                _ => 4,
            };
            f(k, &[&[c, v.len() as u8][..], v].concat());
        }
    });
}

/// 分层评估要的数:多久没变过,冷的占多少,按块再压能省多少,真实更新碰到多少。
fn cold(peers: &[Peer], raws: &[Box<[u8]>], who: &[(IpAddr, u32)], files: &[String]) {
    let now = peers
        .iter()
        .flat_map(|p| &p.since)
        .max()
        .copied()
        .unwrap_or(0);
    let steps = [
        (3600, "1 小时"),
        (86400, "1 天"),
        (7 * 86400, "7 天"),
        (30 * 86400, "30 天"),
    ];
    let show = |what: &str, v: &mut dyn Iterator<Item = u32>| {
        let mut n = [0usize; 5];
        for t in v {
            let age = now - t;
            n[steps.iter().position(|s| age < s.0).unwrap_or(4)] += 1;
        }
        let all: usize = n.iter().sum();
        let mut left = all;
        print!("  {what} {all}:");
        for (k, s) in steps.iter().enumerate() {
            left -= n[k];
            print!(
                " 超过{}没变 {:.1}%",
                s.1,
                100.0 * left as f64 / all.max(1) as f64
            );
        }
        println!();
    };
    println!("== 多久没变过(快照里各条自带的时刻)");
    show(
        "路由",
        &mut peers.iter().flat_map(|p| p.since.iter().copied()),
    );
    let mut newest: HashMap<(bool, Pfx), u32> = HashMap::new();
    let mut best: HashMap<(bool, Pfx), (usize, u32, usize)> = HashMap::new();
    let lens: Vec<usize> = raws.iter().map(|r| path_len(r)).collect();
    let mut used = vec![0u32; raws.len()]; // 这份属性最近一次被用上
    for (k, p) in peers.iter().enumerate() {
        for ((x, id), t) in p.routes.iter().zip(&p.since) {
            let e = newest.entry((p.v6, *x)).or_default();
            *e = (*e).max(*t);
            used[*id as usize] = used[*id as usize].max(*t);
            let l = lens[*id as usize];
            let e = best.entry((p.v6, *x)).or_insert((usize::MAX, 0, 0));
            if l < e.0 {
                *e = (l, *id, k);
            }
        }
    }
    show("前缀(看各来源里最近的)", &mut newest.values().copied());
    let users: HashSet<u32> = peers
        .iter()
        .flat_map(|p| p.routes.iter().map(|r| r.1))
        .collect();
    show(
        "属性(看用它的路由里最近的)",
        &mut users.iter().map(|i| used[*i as usize]),
    );

    let total: usize = peers.iter().map(|p| p.routes.len()).sum();
    let nets = best.len();
    let v6 = best.keys().filter(|k| k.0).count();
    println!("== 各占多少(按现在的结构算,百万字节)");
    println!(
        "  路由条目 24 字节 × {total}:{};其中非最优 {}",
        mb(total * 24),
        mb((total - nets) * 24)
    );
    println!(
        "  前缀条目 v4 16 × {} + v6 28 × {v6}:{};前缀哈希每个 6 到 11 字节:{} 到 {}",
        nets - v6,
        mb((nets - v6) * 16 + v6 * 28),
        mb(nets * 6),
        mb(nets * 11)
    );
    println!("  下一跳索引 4 字节 × {total}:{}", mb(total * 4));
    println!(
        "  属性表项 28 + 约 7 字节 × {}:{}",
        users.len(),
        mb(users.len() * 35)
    );
    let hot: HashSet<u32> = best.values().map(|b| b.1).collect();
    // 内容:路径不共享,五个字以上的团体列表共享
    let mut own = [[0usize; 2]; 5];
    let mut lists: HashMap<Vec<u8>, bool> = HashMap::new();
    let (mut all, mut idle) = (Vec::new(), Vec::new());
    for &i in &users {
        let is_hot = hot.contains(&i);
        let old = now - used[i as usize] > 86400 && !is_hot;
        coded(&raws[i as usize], |k, b| {
            if (1..=3).contains(&k) && b.len() >= 14 {
                own[k][is_hot as usize] += 5;
                *lists.entry(b.to_vec()).or_default() |= is_hot;
            } else {
                own[k][is_hot as usize] += b.len();
            }
            all.extend_from_slice(b);
            if old {
                idle.extend_from_slice(b);
            }
        });
    }
    for (k, name) in KINDS.iter().enumerate() {
        println!(
            "  {name}:{},其中只被非最优路由用的 {}",
            mb(own[k][0] + own[k][1]),
            mb(own[k][0])
        );
    }
    let size = |h: Option<bool>| -> usize {
        let v = lists.iter().filter(|l| h.is_none_or(|h| *l.1 == h));
        v.map(|l| l.0.len() + 30).sum()
    };
    println!(
        "  共享的团体列表 {} 份,连表项:{},其中只被非最优用的 {}",
        lists.len(),
        mb(size(None)),
        mb(size(Some(false)))
    );
    println!(
        "  只被非最优路由用、又超过 1 天没变的属性内容(不共享时):{} / {}",
        mb(idle.len()),
        mb(all.len())
    );
    println!("== 按块再压");
    lz("全部属性内容", &all);
    lz("冷的", &idle);
    // 路由条目按前缀次序排好、逐列存,看还能压多少
    let mut cols = Vec::new();
    for p in peers {
        for ((_, id), t) in p.routes.iter().zip(&p.since) {
            cols.extend(id.to_le_bytes());
            cols.extend(t.to_le_bytes());
        }
    }
    lz("路由的属性编号和时刻(8 字节一条)", &cols);

    let mut seen: Vec<HashSet<(bool, Pfx)>> = vec![HashSet::new(); peers.len()];
    let (mut msgs, mut ups, mut t0, mut t1) = (0u64, 0u64, u32::MAX, 0u32);
    for f in files {
        let mut b = Vec::new();
        std::fs::File::open(f).unwrap().read_to_end(&mut b).unwrap();
        let mut at = 0;
        while let Some(h) = b.get(at..at + 12) {
            let mut x = Rd(h);
            let (ts, t, s, l) = (x.n(4) as u32, x.n(2), x.n(2), x.n(4));
            let Some(body) = b.get(at + 12..at + 12 + l) else {
                break;
            };
            at += 12 + l;
            let body = if t == 17 { &body[4..] } else { body };
            if !matches!(t, 16 | 17) || s != 4 {
                continue;
            }
            let mut r = Rd(body);
            r.take(10);
            let afi = r.n(2);
            let k = if afi == 2 { 16 } else { 4 };
            let ip = r.take(k).to_vec();
            r.take(k + 16);
            let (_, ty) = (r.n(2), r.n(1));
            if ty != 2 {
                continue;
            }
            let ip: IpAddr = if k == 16 {
                <[u8; 16]>::try_from(&ip[..]).unwrap().into()
            } else {
                <[u8; 4]>::try_from(&ip[..]).unwrap().into()
            };
            let mine: Vec<usize> = (0..peers.len())
                .filter(|i| who[peers[*i].idx].0 == ip)
                .collect();
            if mine.is_empty() {
                continue;
            }
            (t0, t1, msgs) = (t0.min(ts), t1.max(ts), msgs + 1);
            let mut hit = |v6: bool, mut r: Rd<'_>| {
                while !r.0.is_empty() {
                    let p = pfx(&mut r);
                    ups += 1;
                    for &i in mine.iter().filter(|i| peers[**i].v6 == v6) {
                        seen[i].insert((v6, p));
                    }
                }
            };
            let l = r.n(2);
            hit(false, Rd(r.take(l)));
            let l = r.n(2);
            let raw = r.take(l);
            hit(false, Rd(r.0));
            each_attr(raw, |_, c, v| {
                let mut r = Rd(v);
                if c == 14 || c == 15 {
                    let v6 = r.n(2) == 2;
                    if r.n(1) == 1 {
                        if c == 14 {
                            let l = r.n(1);
                            r.take(l + 1);
                        }
                        hit(v6, Rd(r.0));
                    }
                }
            });
        }
    }
    if msgs > 0 {
        println!("== 真实更新 {} 秒,{msgs} 个报文,{ups} 个前缀次", t1 - t0);
        for (p, s) in peers.iter().zip(&seen) {
            println!(
                "  对端 {} v6={}:碰到 {} 个不同的前缀,占它的 {:.1}%",
                p.idx,
                p.v6,
                s.len(),
                100.0 * s.len() as f64 / p.routes.len() as f64
            );
        }
        let any: HashSet<_> = seen.iter().flatten().collect();
        println!(
            "  合起来 {} 个,占全部前缀的 {:.1}%",
            any.len(),
            100.0 * any.len() as f64 / nets as f64
        );
    }
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let want: Vec<usize> = a.get(1).map_or(vec![], |s| {
        s.split(',').map(|x| x.parse().unwrap()).collect()
    });
    let mut cnt: HashMap<(usize, bool), usize> = HashMap::new();
    let mut who: Vec<(IpAddr, u32)> = Vec::new();
    let mut ids: HashMap<Box<[u8]>, u32> = HashMap::new();
    let mut raws: Vec<Box<[u8]>> = Vec::new();
    let mut peers: Vec<Peer> = Vec::new();
    records(std::io::stdin().lock(), |t, s, b| {
        let mut r = Rd(b);
        if t != 13 {
            return;
        }
        if s == 1 {
            r.take(4);
            let l = r.n(2);
            r.take(l);
            for _ in 0..r.n(2) {
                let ty = r.n(1);
                r.take(4);
                let ip: IpAddr = if ty & 1 != 0 {
                    <[u8; 16]>::try_from(r.take(16)).unwrap().into()
                } else {
                    <[u8; 4]>::try_from(r.take(4)).unwrap().into()
                };
                who.push((ip, r.n(if ty & 2 != 0 { 4 } else { 2 }) as u32));
            }
        } else if s == 2 || s == 4 {
            r.take(4);
            let p = pfx(&mut r);
            for _ in 0..r.n(2) {
                let i = r.n(2);
                let since = r.n(4) as u32;
                let l = r.n(2);
                let raw = r.take(l);
                *cnt.entry((i, s == 4)).or_default() += 1;
                if want.contains(&i) {
                    let id = match ids.get(raw) {
                        Some(x) => *x,
                        None => {
                            raws.push(raw.into());
                            ids.insert(raw.into(), raws.len() as u32 - 1);
                            raws.len() as u32 - 1
                        }
                    };
                    let v6 = s == 4;
                    let k = match peers.iter().position(|x| x.idx == i && x.v6 == v6) {
                        Some(k) => k,
                        None => {
                            peers.push(Peer {
                                idx: i,
                                v6,
                                routes: Vec::new(),
                                since: Vec::new(),
                            });
                            peers.len() - 1
                        }
                    };
                    peers[k].routes.push((p, id));
                    peers[k].since.push(since);
                }
            }
        }
    });
    if a.first().is_some_and(|x| x == "cold") {
        peers.sort_by_key(|p| (p.v6, p.idx));
        return cold(&peers, &raws, &who, &a[2..]);
    }
    if a.first().is_none_or(|x| x != "study") {
        let mut v: Vec<_> = cnt.into_iter().collect();
        v.sort_by_key(|x| (x.0 .1, usize::MAX - x.1));
        for ((i, v6), n) in v {
            if n > if v6 { 200_000 } else { 900_000 } {
                println!("{i} AS{} v6={v6} {n}", who[i].1);
            }
        }
        return;
    }
    drop(ids);
    peers.sort_by_key(|p| (p.v6, p.idx));

    println!("== 数据");
    let total: usize = peers.iter().map(|p| p.routes.len()).sum();
    let mut nets: [HashSet<Pfx>; 2] = Default::default();
    for p in &peers {
        let d: HashSet<u32> = p.routes.iter().map(|r| r.1).collect();
        println!(
            "  对端 {} v6={}:{} 条,{} 份属性(每份 {:.1} 条)",
            p.idx,
            p.v6,
            p.routes.len(),
            d.len(),
            p.routes.len() as f64 / d.len() as f64
        );
        nets[p.v6 as usize].extend(p.routes.iter().map(|r| r.0));
    }
    println!(
        "  共 {total} 条;前缀 v4 {} v6 {}",
        nets[0].len(),
        nets[1].len()
    );

    // 最优:路径短的,平手取靠前的对端
    let mut blen: HashMap<(bool, Pfx), (usize, u32)> = HashMap::new();
    let lens: Vec<usize> = raws.iter().map(|r| path_len(r)).collect();
    for p in &peers {
        for (x, id) in &p.routes {
            let l = lens[*id as usize];
            let e = blen.entry((p.v6, *x)).or_insert((usize::MAX, 0));
            if l < e.0 {
                *e = (l, *id);
            }
        }
    }
    let hot: HashSet<u32> = blen.values().map(|x| x.1).collect();
    drop(blen);

    println!("== 路由表实测(1 分片,常驻内存增量)");
    let gw = |p: &Peer| -> IpAddr {
        if p.v6 {
            Ipv6Addr::from(0x2001_0db8_u128 << 96 | p.idx as u128).into()
        } else {
            Ipv4Addr::from(0xc633_6400 + p.idx as u32 % 200).into()
        }
    };
    let mut rc = RibConfig::new(Arc::new(Quiet));
    rc.shards = 1;
    let pressure = rc.pressure.clone();
    let rib = Rib::new(rc);
    rib.register_ops(ProtoClass::Bgp, Arc::new(rbird_bgp_types::select::BgpOps));
    for (i, ty) in [(0, NetType::Ip4), (1, NetType::Ip6)] {
        rib.create_table(TableId(i), TableConfig::new("t", ty))
            .unwrap();
    }
    let r0 = rss();
    let t0 = Instant::now();
    let mut heap = 0;
    let mut nattr = 0;
    let mut ch = Vec::new();
    for (k, p) in peers.iter().enumerate() {
        rib.add_proto(ProtoId(k as u32), "p", ProtoClass::Bgp);
        let c = ChannelConfig::new(
            ChannelId(k as u32),
            ProtoId(k as u32),
            "c",
            TableId(p.v6 as _),
        );
        let c = rib.open_channel(c).unwrap();
        let mut im = c.importer();
        let src = im.source(0);
        let mut seen: HashMap<u32, Arc<RouteAttrs>> = HashMap::new();
        let mut order: Vec<&(Pfx, u32)> = p.routes.iter().collect();
        order.sort_by_key(|r| r.1); // 真实会话里同一份属性的前缀挨着来
        for (x, id) in order {
            if !seen.contains_key(id) {
                seen.clear();
                let a = Arc::new(build(&raws[*id as usize], p.v6, gw(p)));
                heap += a.ext.heap_bytes();
                nattr += 1;
                seen.insert(*id, a);
            }
            let u = RouteUpdate {
                net: net(*x, p.v6),
                src,
                attrs: Some(seen[id].clone()),
            };
            im.update(u);
            if im.is_blocked() {
                im.flush_wait();
            }
        }
        im.flush_wait();
        rib.settle();
        println!("  收完对端 {}(v6={})后 {:.0} MB", p.idx, p.v6, rss() - r0);
        ch.push(c);
    }
    println!("  灌表 {:.2} 秒", t0.elapsed().as_secs_f64());
    rbird_sys::process::trim_heap();
    println!("  归还空闲内存后 {:.0} MB", rss() - r0);
    // 只量灌表的开销时用
    if std::env::var_os("LOAD_ONLY").is_some() {
        return;
    }
    // 逐条核对:从表里取出来的与当初放进去的逐字节相同
    let t1 = Instant::now();
    let mut n = 0;
    for (k, p) in peers.iter().enumerate() {
        let mut want: HashMap<Net, u32> = p.routes.iter().map(|r| (net(r.0, p.v6), r.1)).collect();
        let q = Query {
            proto: Some(ProtoId(k as u32)),
            ..Query::all(TableId(p.v6 as _))
        };
        let mut last: Option<(u32, RouteAttrs)> = None;
        for x in rib.query(q).unwrap_or_else(|_| panic!("查询被拒")) {
            for r in x.routes {
                let id = want.remove(&x.net).expect("多出来的路由");
                if last.as_ref().is_none_or(|l| l.0 != id) {
                    last = Some((id, build(&raws[id as usize], p.v6, gw(p))));
                }
                let w = &last.as_ref().unwrap().1;
                assert!(
                    *r.route.attrs == *w && r.route.attrs.ext.items().eq(w.ext.items()),
                    "{}",
                    x.net
                );
                n += 1;
            }
        }
        assert!(want.is_empty(), "少了 {} 条", want.len());
    }
    println!(
        "  逐条核对 {n} 条,全部逐字节一致,{:.2} 秒;核对后 {:.0} MB",
        t1.elapsed().as_secs_f64(),
        rss() - r0
    );
    for (n, b) in pressure.accounts() {
        println!("  记账 {n}: {} MB", mb(b));
    }
    let v4 = nets[0].len();
    let v6 = nets[1].len();
    rbird_sys::process::trim_heap();
    println!("  再归还一次 {:.0} MB", rss() - r0);
    println!("== 分项(按结构算,不含分配器开销)");
    println!("  路由 24 字节 × {total} = {} MB", mb(24 * total));
    println!(
        "  前缀 v4 16、v6 28 字节 = {} MB;哈希按 8 字节 = {} MB",
        mb(16 * v4 + 28 * v6),
        mb(8 * (v4 + v6))
    );
    println!(
        "  属性 {nattr} 份:表项 24+8 = {} MB,固定部分 144 = {} MB,扩展属性块 = {} MB(平均 {})",
        mb(32 * nattr),
        mb(144 * nattr),
        mb(heap),
        heap / nattr.max(1)
    );
    println!(
        "  只被非最优路由用的属性:{} 份,占 {:.0}%",
        raws.len() - hot.len(),
        100.0 - 100.0 * hot.len() as f64 / raws.len() as f64
    );

    println!("== 紧凑编码");
    for (v6, s) in nets.iter().enumerate() {
        let mut v: Vec<Pfx> = s.iter().copied().collect();
        v.sort_unstable();
        let sh = if v6 == 1 { 64 } else { 96 };
        let mut last = 0;
        let mut n = 0;
        for (a, _) in &v {
            let x = a >> sh;
            // 长度 1 字节 + 与上一个的差(去掉尾部的零)
            let d = x - last;
            n += 1 + varint(d >> d.trailing_zeros().min(8 * varint(d) as u32 / 2 * 2).min(63));
            last = x;
        }
        println!(
            "  前缀 {} 差分编码:{} MB(每个 {:.1} 字节)",
            ["v4", "v6"][v6],
            mb(n),
            n as f64 / v.len().max(1) as f64
        );
    }
    let mut parts: [HashSet<Vec<u8>>; 2] = Default::default();
    let (mut rest, mut dupsum) = (0, [0, 0]);
    for r in &raws {
        each_attr(r, |_, c, v| match c {
            2 => {
                dupsum[0] += v.len();
                parts[0].insert(v.to_vec());
            }
            8 | 16 | 32 => {
                dupsum[1] += v.len();
                parts[1].insert(v.to_vec());
            }
            _ => rest += v.len(),
        });
    }
    let u: Vec<usize> = parts.iter().map(|s| s.iter().map(Vec::len).sum()).collect();
    println!(
        "  属性原文 {} MB:路径 {} → 去重 {} MB({} 份),团体 {} → 去重 {} MB({} 份),其余 {} MB",
        mb(raws.iter().map(|r| r.len()).sum()),
        mb(dupsum[0]),
        mb(u[0]),
        parts[0].len(),
        mb(dupsum[1]),
        mb(u[1]),
        parts[1].len(),
        mb(rest)
    );
    println!("== 冷数据压缩");
    let cat = |f: &dyn Fn(u32) -> bool| -> Vec<u8> {
        raws.iter()
            .enumerate()
            .filter(|x| f(x.0 as u32))
            .flat_map(|x| x.1.iter().copied())
            .collect()
    };
    lz("全部属性原文", &cat(&|_| true));
    lz("非最优才用的属性", &cat(&|i| !hot.contains(&i)));
    let mut rows = Vec::new();
    for (k, p) in peers.iter().enumerate() {
        for (i, (_, id)) in p.routes.iter().enumerate() {
            rows.extend((id + 1).to_le_bytes());
            rows.extend((k as u32).to_le_bytes());
            rows.extend((i as u32).to_le_bytes());
            rows.extend(
                (1_000_000u64 + (i as u64 * 7919) % 86_400_000).to_le_bytes()[..6].to_vec(),
            );
            rows.extend([1, 0, 0, 0, 0, 0]);
        }
    }
    lz("路由条目(24 字节一条)", &rows);
}
