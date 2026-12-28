//! 执行上限,以及耗时随列表长度线性增长。

use rbird_conf::lang::env::LogClass;
use rbird_conf::Config;
use rbird_core::*;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

struct NoEnv;
impl FilterEnv for NoEnv {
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

static LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());
/// 计时的和跑到上限的不要同时跑。
static ONE: Mutex<()> = Mutex::new(());

fn setup() -> MutexGuard<'static, ()> {
    let g = ONE.lock().unwrap_or_else(|e| e.into_inner());
    rbird_filter::set_logger(|c, m| {
        if c == LogClass::Err {
            LOG.lock().unwrap().push(m.into());
        }
    });
    LOG.lock().unwrap().clear();
    g
}

fn parse(text: String) -> Config {
    match rbird_conf::parse_text("t.conf", text, None) {
        Ok(c) => c,
        Err(e) => panic!("{e}"),
    }
}

/// 路径 n 个 ASN(每段 255 个),三种团体各 n 个。
fn route(n: u32) -> Route {
    let mut path = Vec::new();
    let asns: Vec<u32> = (0..n).map(|i| 100_000 + i).collect();
    for seg in asns.chunks(255) {
        path.extend([2, seg.len() as u8]);
        path.extend(seg.iter().flat_map(|a| a.to_be_bytes()));
    }
    let std: Vec<u32> = (0..n).collect();
    let ext: Vec<u64> = (0..n as u64).map(|i| 0x0002_fbf4_0000_0000 | i).collect();
    let large: Vec<[u32; 3]> = (0..n).map(|i| [64500, 1, i]).collect();
    let mut a = RouteAttrs::new(RtsSource::Bgp, Dest::Unreachable, 100);
    let f = AttrFlags::default();
    a.ext.set(AttrCode::BGP_AS_PATH, f, AttrRef::AsPath(&path));
    a.ext.set(AttrCode::BGP_COMMUNITY, f, AttrRef::Clist(&std));
    a.ext.set(
        AttrCode::BGP_EXT_COMMUNITY,
        f,
        AttrValue::Eclist(ext.into()).as_ref(),
    );
    a.ext
        .set(AttrCode::BGP_LARGE_COMMUNITY, f, AttrRef::Lclist(&large));
    Route {
        net: Net::Ip4(Prefix4::new([192, 0, 2, 0].into(), 24).unwrap()),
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
}

/// 执行 `rounds` 次,取最短的耗时。
fn run(body: &str, n: u32, rounds: u32) -> (Verdict, Duration) {
    let cfg = parse(format!(
        "function deep(int x) -> int {{ if x = 0 then return 0; return 1 + deep(x - 1); }}\n\
         function forever(int x) -> int {{ return forever(x + 1); }}\n\
         protocol device {{}}\nfilter t {{\n{body}\naccept;\n}}\n\
         protocol static {{ ipv4 {{ import filter t; }}; }}"
    ));
    let f = rbird_filter::compile(&cfg, cfg.protos[1].channels[0].in_filter);
    let base = route(n);
    let ctx = FilterCtx {
        proto: ProtoId(1),
        router_id: cfg.router_id.unwrap_or(RouterId(1)),
        silent: false,
        env: &NoEnv,
    };
    let mut best = Duration::MAX;
    let mut v = Verdict::Error;
    for _ in 0..rounds {
        let mut r = base.clone();
        let t = Instant::now();
        v = f.run(&ctx, &mut r);
        best = best.min(t.elapsed());
    }
    (v, best)
}

/// 长度变成 16 倍,耗时应当是 16 倍左右;平方级的会是 256 倍。
#[test]
fn time_grows_linearly() {
    let _g = setup();
    let bodies = [
        "int n = 0; for int a in bgp_path do n = n + a;",
        "int n = 0; for pair a in bgp_community do n = n + a.data;",
        "int n = 0; for ec a in bgp_ext_community do n = n + 1;",
        "int n = 0; for lc a in bgp_large_community do n = n + a.data2;",
        "if bgp_path ~ [1..5, 10..20, 64512..65534] then reject;",
        "if bgp_path ~ [= * 5 * 6 =] then reject;",
        "if bgp_community ~ [(65535,*)] then reject;",
        "if bgp_large_community ~ [(5,*,*)] then reject;",
        "if bgp_ext_community ~ [(ro,5,*)] then reject;",
        "if (65535,65535) ~ bgp_community then reject;",
        "bgp_path.delete([100005..100050]); bgp_path.filter([100000..200000]);",
        "bgp_community.delete([(0,5..50)]); bgp_community.add((65535,1));",
        "bgp_large_community.delete([(64500,1,5..50)]); bgp_large_community.add((1,1,1));",
        "bgp_ext_community.delete([(rt,64500,5..50)]); bgp_ext_community.add((rt,1,1));",
        "bgp_path.prepend(64500); bgp_path.prepend(64500); bgp_path.prepend(64500);",
        "int n = bgp_path.len + bgp_path.first + bgp_path.last + bgp_path.last_nonaggregated;",
        "pair a = bgp_community.min; lc b = bgp_large_community.max;",
    ];
    for b in bodies {
        let (v, small) = run(b, 1000, 5);
        assert_eq!(v, Verdict::Accept, "{b}: {:?}", LOG.lock().unwrap());
        let (v, large) = run(b, 16_000, 5);
        assert_eq!(v, Verdict::Accept, "{b}: {:?}", LOG.lock().unwrap());
        // 很短的耗时计不准,垫 2 微秒
        let ratio = large.as_secs_f64() / (small.as_secs_f64() + 2e-6);
        println!("{ratio:6.1}  {small:>10.1?} {large:>10.1?}  {b}");
        assert!(ratio < 80.0, "{b}: {small:?} -> {large:?}");
    }
}

#[test]
fn stops_runaway_filters() {
    let _g = setup();
    // 三重循环:16000^3
    let nested = "for int a in bgp_path do for int b in bgp_path do for int c in bgp_path do { }";
    for (body, why) in [
        (nested, "Filter runs too long"),
        // 两条长列表的交集是乘积级的,循环几次就超
        (
            "for int a in bgp_path do bgp_community.filter(bgp_community);",
            "Filter runs too long",
        ),
        ("int n = forever(1);", "Too deep recursion"),
    ] {
        let (v, t) = run(body, 16_000, 1);
        println!("{t:?}  {why}  {body}");
        assert_eq!(v, Verdict::Error, "{body}");
        let log = std::mem::take(&mut *LOG.lock().unwrap());
        assert!(log.iter().all(|l| l.contains(why)), "{log:?}");
        assert!(!log.is_empty());
    }
}

/// BIRD 自己能跑的规模都不受影响。
#[test]
fn limits_do_not_hit_sane_filters() {
    let _g = setup();
    // 官方 bird 递归 1360 层还能用,2000 层段错误
    assert_eq!(run("int n = deep(2000);", 1, 1).0, Verdict::Accept);
    // 一万六千个 ASN 的路径上查一千次
    let many = "if bgp_path ~ [1..5, 64512..65534] then reject;\n".repeat(1000);
    assert_eq!(run(&many, 16_000, 1).0, Verdict::Accept);
    // 上千行的 case 与两万条前缀的集合:与大小无关,不计入工作量
    let cases: String = (0..3000)
        .map(|i| format!("{}: n = {i};\n", i * 3))
        .collect();
    let nets: Vec<String> = (0..20_000u32)
        .map(|i| format!("{}/24+", std::net::Ipv4Addr::from(0x0a00_0000 + (i << 8))))
        .collect();
    let body = format!(
        "int n = 0; for int a in bgp_path do {{ case a - 100000 {{ {cases} else: n = 1; }} if net ~ [{}] then reject; }}",
        nets.join(",")
    );
    assert_eq!(run(&body, 5000, 1).0, Verdict::Accept);
    assert!(LOG.lock().unwrap().is_empty());
}

/// 每个 AS 都登记了 `n` 个提供者;路径里相邻的正好都在末尾。
struct Aspas(Vec<u32>);
impl AspaTable for Aspas {
    fn providers(&self, _: u32, each: &mut dyn FnMut(&[u32])) -> bool {
        each(&self.0);
        true
    }
}
impl FilterEnv for Aspas {
    fn with_aspa(
        &self,
        _: TableId,
        judge: &mut dyn FnMut(&dyn AspaTable) -> RoaResult,
    ) -> RoaResult {
        judge(self)
    }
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
    fn neighbor(&self, _: std::net::IpAddr, _: Option<IfIndex>, _: bool) -> Option<IfIndex> {
        None
    }
}

/// 属性装得下的最长路径,每个 AS 的提供者都占满一个 RTR 报文:查一次很快;放在循环里反复查,被上限截住。
#[test]
fn aspa_check_is_cheap_and_counted() {
    let _one = setup();
    // 路径 16000 个 AS 是 100000 起;提供者也是这一段
    const N: u32 = 16_000;
    let run = |body: &str| {
        let cfg = parse(format!(
            "aspa table at;\nprotocol device {{}}\nfilter t {{\n{body}\naccept;\n}}\n\
             protocol static {{ ipv4 {{ import filter t; }}; }}"
        ));
        let f = rbird_filter::compile(&cfg, cfg.protos[1].channels[0].in_filter);
        let env = Aspas((0..N).map(|i| 100_000 + i).collect());
        let ctx = FilterCtx {
            proto: ProtoId(1),
            router_id: RouterId(1),
            silent: false,
            env: &env,
        };
        let mut r = route(N);
        let t = Instant::now();
        let v = f.run(&ctx, &mut r);
        (v, t.elapsed())
    };
    let one = "if aspa_check(at, bgp_path, false) != ASPA_VALID then reject;";
    let (v, t) = run(one);
    println!("一次 {t:?}");
    assert_eq!(v, Verdict::Accept);
    assert!(t < Duration::from_millis(50), "{t:?}");
    // 路径里有一万六千个 AS,每个再查一遍整条路径
    let (v, t) = run(&format!("for int a in bgp_path do {{ {one} }}"));
    println!("循环里 {t:?}");
    assert_eq!(v, Verdict::Error, "没截住");
    assert!(t < Duration::from_secs(3), "{t:?}");
}
