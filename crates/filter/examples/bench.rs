//! 过滤器执行速度。`cargo run --release -p rbird-filter --example bench [线程数 | runaway]`
//!
//! 用 `compat/configs/transit` 的真实写法跑合成路由,另有几个单项。数字是每次执行的平均耗时。

use rbird_conf::Config;
use rbird_core::*;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Instant;

struct Env;
impl FilterEnv for Env {
    fn roa_check(&self, _: TableId, _: &Net, _: u32) -> RoaResult {
        RoaResult::Unknown
    }
    fn proto_name(&self, _: ProtoId) -> Option<Arc<str>> {
        None
    }
    fn iface(&self, _: IfIndex) -> Option<Arc<Iface>> {
        None
    }
    fn iface_by_name(&self, _: &str) -> Option<Arc<Iface>> {
        None
    }
    fn neighbor(&self, _: IpAddr, _: Option<IfIndex>, _: bool) -> Option<IfIndex> {
        None
    }
}

/// 像全表那样的路由:/24 居多,路径 2–7 跳,带几个团体。
fn routes(n: u32, first: u32, own_tags: &[[u32; 3]]) -> Vec<Route> {
    (0..n)
        .map(|i| {
            let x = i.wrapping_mul(2_654_435_761);
            let mut path = vec![2u8, 2 + (x >> 28) as u8 % 6];
            path.extend(first.to_be_bytes());
            for k in 1..path[1] as u32 {
                path.extend((100_000 + (x >> k) % 50_000).to_be_bytes());
            }
            let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::Unreachable, 100);
            let f = AttrFlags::default();
            a.ext.set(AttrCode::BGP_ORIGIN, f, AttrRef::U32(0));
            a.ext.set(AttrCode::BGP_AS_PATH, f, AttrRef::AsPath(&path));
            a.ext
                .set(AttrCode::BGP_COMMUNITY, f, AttrRef::Clist(&[x | 1, x | 2]));
            a.ext
                .set(AttrCode::BGP_LARGE_COMMUNITY, f, AttrRef::Lclist(own_tags));
            let ip = Ipv4Addr::from(0x1700_0000 + (x >> 8 << 8) % 0x6000_0000);
            Route {
                net: Net::Ip4(Prefix4::masked(ip, 24).unwrap()),
                src: RouteSrc {
                    proto: ProtoId(1),
                    private: 0,
                    global: 1,
                },
                sender: ChannelId(1),
                attrs: Arc::new(a),
                lastmod: BTime::default(),
                filtered: false,
            }
        })
        .collect()
}

fn bench(name: &str, f: &dyn RouteFilter, rts: &[Route], threads: usize) {
    let round = |rts: &[Route]| {
        let ctx = FilterCtx {
            proto: ProtoId(1),
            router_id: RouterId(1),
            silent: true,
            env: &Env,
        };
        let mut ok = 0u32;
        for r in rts {
            let mut r = r.clone();
            ok += (f.run(&ctx, &mut r) == Verdict::Accept) as u32;
        }
        ok
    };
    let ok = round(rts);
    const ROUNDS: usize = 10;
    let t = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| (0..ROUNDS).map(|_| round(rts)).sum::<u32>());
        }
    });
    let dt = t.elapsed();
    println!(
        "{name:<34} {:>7.0} ns/条  接受 {:>3}%  合计 {:>6.2} 百万条/秒",
        dt.as_nanos() as f64 / (ROUNDS * rts.len()) as f64,
        ok as usize * 100 / rts.len(),
        (threads * ROUNDS * rts.len()) as f64 / dt.as_secs_f64() / 1e6
    );
}

/// 失控的过滤器多久被停下。路径和团体各 16000 个,是扩展报文的极限。
fn runaway() {
    rbird_filter::set_logger(|c, m| {
        if c == rbird_conf::lang::env::LogClass::Err {
            print!("{:<50}", m.chars().take(48).collect::<String>());
        }
    });
    let mut path = Vec::new();
    let asns: Vec<u32> = (0..16_000).map(|i| 100_000 + i).collect();
    for seg in asns.chunks(255) {
        path.extend([2, seg.len() as u8]);
        path.extend(seg.iter().flat_map(|a| a.to_be_bytes()));
    }
    let list: Vec<u32> = (0..16_000).collect();
    let mut rt = routes(1, 65540, &[[64500, 1, 1]]).remove(0);
    let a = Arc::make_mut(&mut rt.attrs);
    let f = AttrFlags::default();
    a.ext.set(AttrCode::BGP_AS_PATH, f, AttrRef::AsPath(&path));
    a.ext.set(AttrCode::BGP_COMMUNITY, f, AttrRef::Clist(&list));
    let asns: Vec<String> = (0..10_000).map(|i| (i * 40).to_string()).collect();
    let set = asns.join(",");
    let nets: Vec<String> = (0..20_000u32)
        .map(|i| {
            format!(
                "{}/24+",
                Ipv4Addr::from(0x1700_0000 + ((i * 40_503 % 0x60_0000) << 8))
            )
        })
        .collect();
    let nets = nets.join(",");
    // 三重循环包住各种循环体
    let deep = |body: &str| {
        format!("for int a in bgp_path do for int b in bgp_path do for int c in bgp_path do {{ {body} }}")
    };
    let cases = [
        ("空循环体", deep("")),
        ("算术", deep("a = b * c + a / 3;")),
        (
            "大路径找集合",
            deep(&format!("if bgp_path ~ [{set}] then a = 1;")),
        ),
        (
            "ASN 找一万个的集合",
            deep(&format!("if a ~ [{set}] then a = 1;")),
        ),
        (
            "查两万条前缀",
            deep(&format!("if net ~ [{nets}] then a = 1;")),
        ),
        (
            "路径匹配",
            deep("if bgp_path ~ [= * 5 * 6 * =] then a = 1;"),
        ),
        ("路径前置", deep("bgp_path.prepend(a);")),
        (
            "团体追加",
            deep("bgp_community.add((a - 100000, b - 100000));"),
        ),
        ("团体删除", deep("bgp_community.delete([(5, *)]);")),
        ("团体求交", deep("bgp_community.filter(bgp_community);")),
        ("写属性", deep("bgp_med = a; bgp_local_pref = b;")),
        ("格式化", deep("string s = format(bgp_path);")),
        ("打印", deep("printn a;")),
        (
            "查 ROA",
            deep("if roa_check(r4, net, a) = ROA_VALID then a = 1;"),
        ),
        ("函数调用", deep("a = one(b);")),
        ("无限递归", "int n = forever(1);".into()),
    ];
    for (name, body) in cases {
        let text = format!(
            "roa4 table r4;\nfunction one(int x) -> int {{ return x; }}\n\
             function forever(int x) -> int {{ return 1 + forever(x + 1); }}\n\
             protocol device {{}}\nprotocol static {{ ipv4 {{ import filter {{ {body} accept; }}; }}; }}"
        );
        let c = match rbird_conf::parse_text("t.conf", text, None) {
            Ok(c) => c,
            Err(e) => panic!("{name}: {e}"),
        };
        let f = rbird_filter::compile(&c, c.protos[1].channels[0].in_filter);
        let ctx = FilterCtx {
            proto: ProtoId(1),
            router_id: RouterId(1),
            silent: false,
            env: &Env,
        };
        let mut r = rt.clone();
        let t = Instant::now();
        let v = f.run(&ctx, &mut r);
        println!("{:>8.1} ms  {v:?}  {name}", t.elapsed().as_secs_f64() * 1e3);
    }
}

/// 像一份全表那样的路由:相邻 `group` 条来自同一个报文,共用一份属性。
fn table(n: u32, group: u32) -> Vec<Route> {
    let mut out = Vec::with_capacity(n as usize);
    while (out.len() as u32) < n {
        let k = out.len() as u32 / group;
        let base = routes(1, 65540, &[]).remove(0);
        let x = k.wrapping_mul(2_654_435_761);
        let mut path = vec![2u8, 3 + (x >> 28) as u8 % 4];
        path.extend(65540u32.to_be_bytes());
        for i in 1..path[1] as u32 {
            path.extend((1000 + (x >> i) % 59_000).to_be_bytes());
        }
        let mut a = RouteAttrs::clone(&base.attrs);
        let f = AttrFlags::default();
        a.ext = ExtAttrs::default();
        a.ext.set(AttrCode::BGP_ORIGIN, f, AttrRef::U32(0));
        a.ext.set(AttrCode::BGP_AS_PATH, f, AttrRef::AsPath(&path));
        a.ext.set(
            AttrCode::BGP_NEXT_HOP,
            f,
            AttrRef::NextHop([192, 0, 2, 1].into(), None),
        );
        a.ext
            .set(AttrCode::BGP_COMMUNITY, f, AttrRef::Clist(&[x | 1, x | 2]));
        a.ext.normalize();
        let a = Arc::new(a);
        for _ in 0..group.min(n - out.len() as u32) {
            let ip = Ipv4Addr::from((1 << 24) + ((out.len() as u32) << 8));
            out.push(Route {
                net: Net::Ip4(Prefix4::masked(ip, 24).unwrap()),
                attrs: a.clone(),
                ..base.clone()
            });
        }
    }
    out
}

/// `bench conf 配置 [协议名]`:用配置里每个 BGP 会话的过滤器跑同一批路由。
fn real(path: &str, only: Option<&str>) {
    let cfg = match rbird_conf::parse(path) {
        Ok(c) => c,
        Err(e) => panic!("{e}"),
    };
    let num = |k: &str| std::env::var(k).ok().and_then(|g| g.parse().ok());
    let raw = table(num("N").unwrap_or(300_000), num("GROUP").unwrap_or(6));
    let ctx = FilterCtx {
        proto: ProtoId(1),
        router_id: RouterId(1),
        silent: true,
        env: &Env,
    };
    let v4 = |p: &&rbird_conf::ProtoConfig| {
        matches!(p.kind, rbird_conf::ProtoKind::Bgp(_)) && p.channels[0].net_type == NetType::Ip4
    };
    let list: Vec<_> = cfg.protos.iter().filter(v4).collect();
    // 出方向的输入:先过一遍名字里带 upstream 的(没有就第一个)入方向过滤器
    let first = list.iter().find(|p| p.name.contains("upstream"));
    let first = first.or(list.first()).unwrap();
    let f = rbird_filter::compile(&cfg, first.channels[0].in_filter);
    let mut tagged: Vec<Route> = Vec::new();
    for r in &raw {
        let mut r = r.clone();
        if f.run(&ctx, &mut r) == Verdict::Accept {
            // 和路由表一样:清标志、内容相同的合成一份
            Arc::make_mut(&mut r.attrs).ext.normalize();
            let same: Option<&Route> = tagged.last();
            if let Some(o) = same.filter(|o| o.attrs == r.attrs) {
                r.attrs = o.attrs.clone();
            }
            tagged.push(r);
        }
    }
    let one = "protocol device {}\nprotocol static { ipv4 { import where net.len < 40; }; }";
    if let Ok(c) = rbird_conf::parse_text("t.conf", one, None) {
        let f = rbird_filter::compile(&c, c.protos[1].channels[0].in_filter);
        bench("(只看长度,底数)", &*f, &raw, 1);
    }
    for p in list
        .iter()
        .filter(|p| only.is_none_or(|n| p.name.contains(n)))
    {
        let c = &p.channels[0];
        for (dir, id, rts) in [("入", c.in_filter, &raw), ("出", c.out_filter, &tagged)] {
            if id.0 > 1 {
                bench(
                    &format!("{dir} {}", p.name),
                    &*rbird_filter::compile(&cfg, id),
                    rts,
                    1,
                );
            }
        }
    }
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("conf") {
        let a: Vec<String> = std::env::args().collect();
        return real(&a[2], a.get(3).map(|s| &**s));
    }
    if std::env::args().nth(1).as_deref() == Some("runaway") {
        return runaway();
    }
    let threads = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(1);
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../compat/configs/");
    let t = Instant::now();
    let cfg = match rbird_conf::parse(format!("{dir}transit/bird.conf")) {
        Ok(c) => c,
        Err(e) => panic!("{e}"),
    };
    println!("解析 transit: {:?};{threads} 个线程", t.elapsed());
    let find = |c: &Config, n: &str| c.protos.iter().find(|p| &*p.name == n).cloned().unwrap();
    let raw = routes(100_000, 65540, &[[65540, 1, 2]]);
    let up = routes(
        100_000,
        65540,
        &[[64500, 1, 3], [64500, 20, 65540], [64500, 21, 24]],
    );
    let cust = routes(100_000, 64501, &[[64500, 1, 1], [64500, 12, 65540]]);
    let a = find(&cfg, "upstream_a4").channels[0].clone();
    let get = |id| rbird_filter::compile(&cfg, id);
    bench(
        "上游入方向(全套检查、打标记)",
        &*get(a.in_filter),
        &raw,
        threads,
    );
    bench("上游出方向,多数拒绝", &*get(a.out_filter), &up, threads);
    bench(
        "上游出方向,客户路由放行",
        &*get(a.out_filter),
        &cust,
        threads,
    );
    let i = find(&cfg, "ibgp_n2").channels[0].clone();
    bench("iBGP 出方向", &*get(i.out_filter), &up, threads);
    let k = find(&cfg, "krt4").channels[0].clone();
    bench("内核导出(设 prefsrc)", &*get(k.out_filter), &up, threads);

    // 单项
    let nets: Vec<String> = (0..100_000u32)
        .map(|i| {
            format!(
                "{}/24+",
                Ipv4Addr::from(0x1700_0000 + ((i.wrapping_mul(40_503) % 0x60_0000) << 8))
            )
        })
        .collect();
    let one = |body: &str| {
        let t = Instant::now();
        let text = format!(
            "protocol device {{}}\nprotocol static {{ ipv4 {{ import filter {{ {body} accept; }}; }}; }}"
        );
        let c = match rbird_conf::parse_text("t.conf", text, None) {
            Ok(c) => c,
            Err(e) => panic!("{e}"),
        };
        (
            rbird_filter::compile(&c, c.protos[1].channels[0].in_filter),
            t.elapsed(),
        )
    };
    bench("空过滤器", &*one("").0, &raw, threads);
    let (f, t) = one(&format!("if net ~ [{}] then reject;", nets.join(",")));
    println!("    (十万条前缀的集合,解析 {t:?})");
    bench("查十万条前缀的集合", &*f, &raw, threads);
    let asns: Vec<String> = (0..10_000).map(|i| (100_000 + i * 7).to_string()).collect();
    let set = asns.join(",");
    bench(
        "路径里逐个查一万个 ASN 的集合",
        &*one(&format!("if bgp_path ~ [{set}] then reject;")).0,
        &raw,
        threads,
    );
    bench(
        "路径匹配 [= 65540 * ? =]",
        &*one("if bgp_path ~ [= 65540 * ? =] then reject;").0,
        &raw,
        threads,
    );
    bench(
        "路径前置 3 次",
        &*one("bgp_path.prepend(1); bgp_path.prepend(1); bgp_path.prepend(1);").0,
        &raw,
        threads,
    );
}
