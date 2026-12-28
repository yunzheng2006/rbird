//! 分片核心的测速:`rib_bench <分片数,逗号隔开> [轮数] [v4 前缀数] [v6 前缀数]`。
//!
//! `EXPORTS=会话数`:改量很多会话一起导出,见 [`exports`]。
//!
//! 数据是造的,形状接近真实全表:三个来源各带 100% / 60% / 40% 的前缀,平均五个前缀共用
//! 一份属性。属性事先建好,计时只含导入句柄和分片。内存是常驻内存的增量。
use rbird_core::*;
use rbird_rib::*;
mod gen;
use gen::*;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering::*};
use std::sync::Arc;
use std::time::Instant;

struct Quiet;
impl RibHooks for Quiet {
    fn warn(&self, _: &str) {}
    fn limit_hit(&self, _: ChannelId, _: LimitDir, _: Limit) {}
    fn flushed(&self, _: ChannelId) {}
    fn roa_changed(&self, _: TableId) {}
}

fn rss() -> usize {
    let s = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
    let p: usize = s
        .split(' ')
        .nth(1)
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    p * 4096
}
fn load() -> String {
    let s = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    s.split(' ').next().unwrap_or("?").into()
}

type Job = Vec<(Net, Arc<RouteAttrs>)>;

struct Set {
    /// [来源][切片]
    jobs: Vec<Vec<Job>>,
    routes: usize,
}
const SLICES: usize = 4;

fn make(n4: u64, n6: u64, via: Option<&Arc<Recursive>>) -> Set {
    let mut routes = 0;
    let jobs = (0..3u32)
        .map(|p| {
            let mut v: Vec<Job> = (0..SLICES).map(|_| Vec::new()).collect();
            for (n, v6) in [(n4, false), (n6, true)] {
                let mut last = (u64::MAX, None);
                for i in 0..n {
                    // 相邻几个共用一份属性;整组一起取舍
                    let g = i / GROUP;
                    if !has(p, g) {
                        continue;
                    }
                    if last.0 != g {
                        last = (g, Some(attrs(p, g, v6, via.filter(|_| !v6))));
                    }
                    let net = if v6 { prefix6(i) } else { prefix4(i) };
                    routes += 1;
                    let a = last.1.clone().unwrap();
                    v[(g as usize) % SLICES].push((net, a));
                }
            }
            v
        })
        .collect();
    Set { jobs, routes }
}

/// 每个来源四个线程,尽量让分片成为瓶颈。
fn feed(rib: &Rib, chans: &[[Channel; 2]], jobs: &[Vec<Job>], withdraw: bool) {
    std::thread::scope(|s| {
        for (c, slices) in chans.iter().zip(jobs) {
            for j in slices {
                s.spawn(move || {
                    let mut im = [c[0].importer(), c[1].importer()];
                    let src = im[0].source(0);
                    for (k, (net, a)) in j.iter().enumerate() {
                        let i = &mut im[matches!(net, Net::Ip6(_)) as usize];
                        i.update(RouteUpdate {
                            net: *net,
                            src,
                            attrs: (!withdraw).then(|| a.clone()),
                        });
                        if k % 256 == 0 {
                            i.flush_wait();
                        }
                    }
                    im.iter_mut().for_each(Importer::flush_wait);
                });
            }
        }
    });
    rib.settle();
}

fn open(shards: usize) -> (Rib, Vec<[Channel; 2]>) {
    let rib = Rib::new(RibConfig {
        shards,
        ..RibConfig::new(Arc::new(Quiet))
    });
    rib.create_table(TableId(0), TableConfig::new("master4", NetType::Ip4))
        .unwrap();
    rib.create_table(TableId(1), TableConfig::new("master6", NetType::Ip6))
        .unwrap();
    rib.create_table(TableId(2), TableConfig::new("igp", NetType::Ip4))
        .unwrap();
    rib.register_ops(ProtoClass::Bgp, Arc::new(rbird_bgp_types::select::BgpOps));
    let ch = (0..3)
        .map(|p| {
            rib.add_proto(ProtoId(p), &format!("bgp{p}"), ProtoClass::Bgp);
            [0, 1].map(|t| {
                rib.open_channel(ChannelConfig::new(
                    ChannelId(p * 2 + t),
                    ProtoId(p),
                    "ip",
                    TableId(t),
                ))
                .unwrap()
            })
        })
        .collect();
    (rib, ch)
}

fn drain(rib: &Rib, e: &mut Exporter) -> usize {
    let mut n = 0;
    let mut v = Vec::new();
    loop {
        v.clear();
        e.poll(4096, &mut v);
        n += v.len();
        if v.is_empty() {
            rib.settle();
            if !e.has_pending() {
                return n;
            }
        }
    }
}

/// 几条线程轮着取,直到 `fed` 说灌完了、而且谁手上都没有排着的。
fn drain_all(rib: &Rib, es: &mut [Exporter], fed: &AtomicBool) -> usize {
    let part = es.len().div_ceil(4);
    std::thread::scope(|s| {
        let ts: Vec<_> = (es.chunks_mut(part))
            .map(|es| {
                s.spawn(move || {
                    let (mut n, mut v) = (0, Vec::new());
                    loop {
                        let (over, had) = (fed.load(Acquire), n);
                        for e in es.iter_mut() {
                            v.clear();
                            e.poll(4096, &mut v);
                            n += v.len();
                        }
                        if n == had {
                            rib.settle();
                            if over && !es.iter().any(Exporter::has_pending) {
                                return n;
                            }
                        }
                    }
                })
            })
            .collect();
        ts.into_iter().map(|t| t.join().unwrap()).sum()
    })
}

/// 很多会话一起导出:`EXPORTS=会话数`,`OUTLIM=1` 时各设一个够不到的导出上限。量两样:全部会话的首次下发;
/// 最优来源整个撤掉、最优大批切换时,从开始撤到全部会话都取完。
fn exports(shards: usize, k: u32, set: &Set, round: u64) {
    let (rib, ch) = open(shards);
    feed(&rib, &ch, &set.jobs, false);
    let limited = std::env::var_os("OUTLIM").is_some();
    let mut es: Vec<_> = (0..k)
        .map(|i| {
            let (p, id) = (ProtoId(100 + i), ChannelId(100 + i));
            rib.add_proto(p, &format!("out{i}"), ProtoClass::Bgp);
            let mut c = ChannelConfig::new(id, p, "ip", TableId(0));
            c.out_filter = FilterSpec::Accept;
            c.limits.export = limited.then_some(Limit {
                max: 100_000_000,
                action: LimitAction::Warn,
            });
            rib.open_channel(c).unwrap().exporter(Arc::new(|| {}))
        })
        .collect();
    let (fed, l) = (AtomicBool::new(true), load());
    let t = Instant::now();
    es.iter_mut().for_each(Exporter::start);
    let n = drain_all(&rib, &mut es, &fed);
    let first = t.elapsed().as_secs_f64();
    fed.store(false, Release);
    let t = Instant::now();
    let m = std::thread::scope(|s| {
        let d = s.spawn(|| drain_all(&rib, &mut es, &fed));
        feed(&rib, &ch[2..], &set.jobs[2..], true);
        fed.store(true, Release);
        d.join().unwrap()
    });
    let turn = t.elapsed().as_secs_f64();
    println!("{shards:4} {round:2} {l:>5} | {k} 个会话,上限 {limited} | 首次下发秒 {first:.3}({n} 件)| 切换秒 {turn:.3}({m} 件)");
}

/// 只量内存:属性边造边提交,量到的常驻内存含属性本体。
fn memory(shards: usize, n4: u64, n6: u64) {
    let base = rss();
    let (rib, ch) = open(shards);
    let (mut routes, mut sets) = (0usize, 0usize);
    for (p, c) in ch.iter().enumerate() {
        for (n, v6) in [(n4, false), (n6, true)] {
            let mut im = c[v6 as usize].importer();
            let src = im.source(0);
            for g in 0..n / GROUP {
                if !has(p as u32, g) {
                    continue;
                }
                sets += 1;
                for i in g * GROUP..(g + 1) * GROUP {
                    routes += 1;
                    // 同一组也各造一份:模拟出自不同报文,考验去重
                    let net = if v6 { prefix6(i) } else { prefix4(i) };
                    im.update(RouteUpdate {
                        net,
                        src,
                        attrs: Some(attrs(p as u32, g, v6, None)),
                    });
                }
                im.flush_wait();
            }
        }
    }
    rib.settle();
    let m = rss() - base;
    println!(
        "分片 {shards}:路由 {routes},不同属性 {sets},常驻 {:.0} MB,每条路由 {:.0} 字节",
        m as f64 / 1e6,
        m as f64 / routes as f64
    );
    for (n, b) in rib_accounts(&rib) {
        println!("  {n}: {:.1} MB", b as f64 / 1e6);
    }
}
fn rib_accounts(rib: &Rib) -> Vec<(String, usize)> {
    rib.channels_by_memory()
        .into_iter()
        .map(|(c, b)| (format!("通道 {} 记账", c.0), b))
        .collect()
}

fn main() {
    let arg = |i: usize, d: u64| {
        std::env::args()
            .nth(i)
            .and_then(|s| s.parse().ok())
            .unwrap_or(d)
    };
    let shards: Vec<usize> = std::env::args()
        .nth(1)
        .unwrap_or("1,2,4,8,16".into())
        .split(',')
        .filter_map(|s| s.parse().ok())
        .collect();
    let (rounds, n4, n6) = (arg(2, 3), arg(3, 1_000_000), arg(4, 200_000));
    let igp = Arc::new(Recursive {
        table: TableId(2),
        via: "203.0.113.1".parse().unwrap(),
        ll: None,
        labels: Default::default(),
        flow: None,
    });
    if std::env::var_os("MEM").is_some() {
        return memory(shards.first().copied().unwrap_or(1), n4, n6);
    }
    let set = make(n4, n6, None);
    println!("前缀 v4 {n4} v6 {n6},路由 {}", set.routes);
    if let Some(k) = std::env::var("EXPORTS").ok().and_then(|x| x.parse().ok()) {
        for &n in &shards {
            (0..rounds).for_each(|r| exports(n, k, &set, r));
        }
        return;
    }
    println!("分片 轮  负载 | 插入秒  万条/秒 | 撤主来源秒 万条/秒 | 首次下发秒 | 切换下一跳秒(全部 一千条) | 常驻MB 每条字节");
    for &n in &shards {
        for round in 0..rounds {
            let base = rss();
            let l = load();
            let (rib, ch) = open(n);
            let t = Instant::now();
            feed(&rib, &ch, &set.jobs, false);
            let ins = t.elapsed().as_secs_f64();
            let mem = rss().saturating_sub(base);
            // 一个导出方收全表
            rib.add_proto(ProtoId(50), "kernel", ProtoClass::Kernel);
            let mut c = ChannelConfig::new(ChannelId(50), ProtoId(50), "ip", TableId(0));
            c.out_filter = FilterSpec::Accept;
            let mut e = rib.open_channel(c).unwrap().exporter(Arc::new(|| {}));
            let t = Instant::now();
            e.start();
            drain(&rib, &mut e);
            let first = t.elapsed().as_secs_f64();
            drop(e);
            // 最优来源整个撤掉(逐条撤销)
            let cnt: usize = set.jobs[2].iter().map(Vec::len).sum();
            let t = Instant::now();
            feed(&rib, &ch[2..], &set.jobs[2..], true);
            let wd = t.elapsed().as_secs_f64();
            drop((ch, rib));

            // 递归下一跳:全部 v4 前缀指向同一个地址,改一次 IGP 要多久全部重算完
            let nhu = if round == 0 {
                let set = make(n4, 0, Some(&igp));
                let (rib, ch) = open(n);
                rib.add_proto(ProtoId(40), "igp", ProtoClass::Static);
                let mut im = rib
                    .open_channel(ChannelConfig::new(
                        ChannelId(40),
                        ProtoId(40),
                        "ip",
                        TableId(2),
                    ))
                    .unwrap()
                    .importer();
                let src = im.source(0);
                let mut hop = |host: &str, k: u8| {
                    let gw = Ipv4Addr::new(192, 0, 2, k).into();
                    im.update(RouteUpdate {
                        net: Net::host(host.parse().unwrap()),
                        src,
                        attrs: Some(Arc::new(RouteAttrs::new(
                            RtsSource::Static,
                            Dest::via(gw, IfIndex(1)),
                            200,
                        ))),
                    });
                    im.flush_wait();
                };
                hop("203.0.113.1", 1);
                hop("203.0.113.2", 1);
                feed(&rib, &ch[..1], &set.jobs[..1], false);
                let t = Instant::now();
                hop("203.0.113.1", 2);
                rib.settle();
                let all = t.elapsed().as_secs_f64();
                // 百万条里只有一千条用着另一个下一跳
                let few = Arc::new(Recursive {
                    via: "203.0.113.2".parse().unwrap(),
                    ..(*igp).clone()
                });
                let mut one = ch[1][0].importer();
                let src = one.source(0);
                for i in 0..1000 {
                    one.update(RouteUpdate {
                        net: prefix4(i * 997),
                        src,
                        attrs: Some(attrs(1, i, false, Some(&few))),
                    });
                }
                one.flush_wait();
                rib.settle();
                let t = Instant::now();
                hop("203.0.113.2", 2);
                rib.settle();
                format!("{all:.4} {:.4}", t.elapsed().as_secs_f64())
            } else {
                "-".into()
            };
            println!(
                "{n:4} {round:2} {l:>5} | {ins:6.3} {:8.1} | {wd:9.3} {:8.1} | {first:9.3} | {nhu:>13} | {:6.0} {:8.1}",
                set.routes as f64 / ins / 1e4,
                cnt as f64 / wd / 1e4,
                mem as f64 / 1e6,
                mem as f64 / set.routes as f64,
            );
        }
    }
}
