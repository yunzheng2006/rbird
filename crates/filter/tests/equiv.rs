//! 整理过的字节码加上结果沿用,与老老实实逐条执行,结果必须一样。
//!
//! 过滤器和路由都是随机拼的,种子固定;`RBIRD_EQUIV=个数` 多试一些过滤器。

mod gen;
use gen::*;

use rbird_bgp_types::util::Rng;
use rbird_conf::lang::env::LogClass;
use rbird_core::*;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};

static LOG: Mutex<String> = Mutex::new(String::new());

#[test]
fn optimized_code_behaves_the_same() {
    rbird_filter::set_logger(|c, m| {
        let _ = writeln!(LOG.lock().unwrap(), "{} {m}", c == LogClass::Err);
    });
    let count: usize = std::env::var("RBIRD_EQUIV")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(150);
    let mut r = Rng::new(11);
    let (mut done, mut routes, mut shared, mut sure) = (0, 0, 0, 0);
    // 有线索的过滤器,凭线索判了必拒的、沾了线索的路由
    let (mut clued, mut early, mut hit) = (0, 0, 0);
    while done < count {
        let mut one = random_filter(&mut r);
        // 有些只管 BGP 以外的,查"凭来源就必拒"判得对不对
        let body = one
            .strip_prefix("filter {")
            .and_then(|x| x.strip_suffix('}'));
        if let (0, Some(b)) = (r.below(4), body) {
            let c =
                ["= RTS_DEVICE", "!= RTS_BGP", "~ [RTS_STATIC, RTS_DEVICE]"][r.below(3) as usize];
            one = format!("filter {{ if source {c} then {{ {b} }} reject; }}");
        }
        let body = one
            .strip_prefix("filter {")
            .and_then(|x| x.strip_suffix('}'));
        if let (0 | 1, Some(b)) = (r.below(3), body) {
            // 与现网的写法一样:先排除,再看带不带某个团体、在不在某个集合里
            const TESTS: [&str; 6] = [
                "(1, 2) ~ bgp_community",
                "(3, 1, 2) ~ bgp_large_community",
                "net ~ [ 10.0.0.0/8{8,24}, 2001:db8::/32+ ]",
                "(65000, 1, 1) ~ bgp_large_community && net.len > 12",
                "net = 10.0.0.0/8",
                "(rt, 1, 2) ~ bgp_ext_community",
            ];
            let t = |r: &mut Rng| TESTS[r.below(6) as usize];
            let (a, b2, c) = (t(&mut r), t(&mut r), t(&mut r));
            one = format!(
                "filter {{ if net.len > 30 || {a} && source = RTS_STATIC then reject; if {b2} || ({c}) then {{ {b} }} reject; }}"
            );
        }
        let text = format!("{HEAD}protocol static {{ ipv4 {{ import {one}; }}; }}");
        // 拼出来不合语法的跳过,但两种解析的结论要一样
        let fast = rbird_conf::parse_text("t.conf", text.as_str(), None);
        let slow = rbird_conf::testing::parse_plain("t.conf", &text);
        let (fast, slow) = match (fast, slow) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(a), Err(b)) => {
                assert_eq!(a, b);
                continue;
            }
            _ => panic!("一边接受一边拒绝:\n{text}"),
        };
        done += 1;
        let p = pool(&text);
        let [f, s] =
            [&fast, &slow].map(|c| rbird_filter::compile(c, c.protos[1].channels[0].in_filter));
        let never = f.rejects_source(RtsSource::Bgp);
        sure += never as u32;
        let clues = [f.clues(false), f.clues(true)];
        clued += clues[0].is_some() as u32;
        for _ in 0..40 {
            let bgp = r.below(5) > 0;
            let base = attrs(&mut r, &p, bgp);
            let v6 = r.below(4) == 0;
            let env = Env { salt: r.below(2) };
            let mut last: Option<Arc<RouteAttrs>> = None;
            for _ in 0..5 {
                let mut a = Route {
                    net: net(&mut r, &p, v6),
                    src: RouteSrc {
                        proto: ProtoId(r.below(3) as u32),
                        private: 0,
                        global: 1,
                    },
                    sender: ChannelId(1),
                    attrs: base.clone(),
                    lastmod: BTime::default(),
                    filtered: false,
                };
                // 每条一份新的属性,沿用不了
                let mut b = Route {
                    attrs: Arc::new(RouteAttrs::clone(&base)),
                    ..a.clone()
                };
                let ctx = FilterCtx {
                    proto: ProtoId(1),
                    router_id: RouterId(1),
                    silent: false,
                    env: &env,
                };
                let go = |f: &Arc<dyn RouteFilter>, x: &mut Route| {
                    let v = f.run(&ctx, x);
                    (v, std::mem::take(&mut *LOG.lock().unwrap()))
                };
                let (x, y) = (go(&f, &mut a), go(&s, &mut b));
                assert!(
                    x == y && a.attrs == b.attrs,
                    "{} 原来 {base:?}\n整理后 {x:?} {:?}\n逐条做 {y:?} {:?}\n{text}",
                    a.net,
                    a.attrs,
                    b.attrs
                );
                if never && base.source == RtsSource::Bgp {
                    assert_eq!(x, (Verdict::Reject, String::new()), "说了必拒:\n{text}");
                }
                if let Some(c) = &clues[v6 as usize] {
                    if c.iter().any(|c| c.hits(&a.net, &base.ext)) {
                        hit += 1;
                    } else {
                        early += 1;
                        let no = (Verdict::Reject, String::new());
                        assert_eq!(x, no, "一条线索都不沾:{c:?} {base:?}\n{text}");
                    }
                }
                routes += 1;
                let changed = !Arc::ptr_eq(&a.attrs, &base);
                shared += (changed && last.is_some_and(|l| Arc::ptr_eq(&l, &a.attrs))) as u32;
                last = Some(a.attrs);
            }
        }
    }
    println!("{done} 个过滤器,{routes} 条路由,{shared} 条沿用了改过的属性");
    assert!(sure > 5, "凭来源必拒的太少,等于没测:{sure}");
    println!("{clued} 个有线索;凭线索必拒 {early} 条,沾了线索 {hit} 条");
    assert!(
        clued > 20 && early > 500 && hit > 100,
        "{clued} {early} {hit}"
    );
    // 太少说明沿用根本没发生,等于没测
    assert!(shared > routes / 50, "{shared}");
}
