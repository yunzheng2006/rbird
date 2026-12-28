//! 与官方 bird 2.17.5 实际输出对照。
//!
//! 期望值取自官方 bird 在隔离环境里跑同一份配置、同样的 disable / enable 次序时
//! `show route table all` 和 `show protocols all` 的输出,压成一行一个前缀:
//! 协议 / 目的 / 优先级,按输出次序。涵盖:同优先级时直连胜静态、静态按 igp_metric、
//! 打平时先来的留在前面、递归下一跳的切换与失效、黑洞继承、pipe 串接与成环时的冲突。
mod common;
use common::*;
use rbird_core::*;
use rbird_rib::*;
use std::sync::Arc;

const IGP: TableId = TableId(0);
const M4: TableId = TableId(1);
const A: TableId = TableId(2);
const B: TableId = TableId(3);

const COMMON: &str = "\
198.51.100.0/24: direct1 dev 240, s3 unreachable 240, s1 blackhole 200
10.0.1.0/24: s1 blackhole 200
10.0.2.0/24: s1 unreachable 200
";

struct Lab {
    rib: Rib,
    log: Arc<Log>,
    im: Vec<Importer>,
}

const NAMES: [&str; 7] = ["ig", "ig2", "ig3", "s1", "s2", "s3", "direct1"];

impl Lab {
    /// `(前缀, 目的, igp_metric)`;目的是网关末位、`via:<地址>`(递归)、`dev` 或类型名。
    fn put(&mut self, who: &str, routes: &[(&str, &str, u32)]) {
        let k = NAMES.iter().position(|n| *n == who).unwrap();
        let pref = if who == "s3" || who == "direct1" {
            240
        } else {
            200
        };
        for (n, d, m) in routes {
            let dest = match *d {
                "blackhole" => Dest::Blackhole,
                "unreachable" => Dest::Unreachable,
                "dev" => Dest::device(IfIndex(1)),
                d if d.starts_with("via:") => Dest::None,
                gw => unicast(&format!("198.51.100.{gw}")),
            };
            let mut a = RouteAttrs::new(RtsSource::Static, dest, pref);
            if *d == "dev" {
                a.source = RtsSource::Device;
            }
            if let Some(ip) = d.strip_prefix("via:") {
                a.recursive = Some(Arc::new(Recursive {
                    table: IGP,
                    via: ip.parse().unwrap(),
                    ll: None,
                    labels: Default::default(),
                    flow: None,
                }));
            }
            if *m != 0 {
                a.put(AttrCode::IGP_METRIC, AttrFlags::NONE, AttrRef::U32(*m));
            }
            let src = self.im[k].source(0);
            self.im[k].update(RouteUpdate {
                net: net(n),
                src,
                attrs: Some(Arc::new(a)),
            });
        }
        self.im[k].flush_wait();
        self.rib.settle();
    }
    fn disable(&mut self, who: &str) {
        let k = NAMES.iter().position(|n| *n == who).unwrap();
        self.im[k].op(ChannelOp::Flush);
        self.im[k].flush_wait();
        self.rib.settle();
    }

    fn check(&self, step: &str, t: TableId, add: u16, want: &str) {
        let mut have: Vec<String> = dump(&self.rib, t)
            .iter()
            .map(|(n, v)| {
                let r: Vec<String> = v
                    .iter()
                    .map(|r| {
                        let d = match r.attrs.dest.next_hops() {
                            [] => r.attrs.dest.as_str().to_string(),
                            [h] => h.gw.map_or("dev".into(), |g| {
                                g.to_string().rsplit('.').next().unwrap().to_string()
                            }),
                            _ => "?".into(),
                        };
                        let who = NAMES[r.src.proto.0 as usize];
                        format!("{who} {d} {}", r.attrs.preference - add)
                    })
                    .collect();
                format!("{n}: {}", r.join(", "))
            })
            .collect();
        have.sort();
        let mut want: Vec<String> = COMMON.lines().chain(want.lines()).map(Into::into).collect();
        want.sort();
        assert_eq!(have, want, "{step} 表 {t:?}");
    }
    /// master4 与两张 pipe 表。10.0.4.0/24 被 p1 的过滤器挡住,只在 master4 里有。
    fn check_all(&self, step: &str, want: &str) {
        self.check(step, M4, 0, want);
        let piped: Vec<&str> = want.lines().filter(|l| !l.starts_with("10.0.4.")).collect();
        for t in [A, B] {
            self.check(step, t, 1, &piped.join("\n"));
        }
    }
}

#[test]
fn same_as_official() {
    let (rib, log) = rib(4, Tuning::default());
    for (t, n) in [(IGP, "tigp"), (M4, "master4"), (A, "t2"), (B, "t3")] {
        rib.create_table(t, TableConfig::new(n, NetType::Ip4))
            .unwrap();
    }
    let im = NAMES
        .iter()
        .enumerate()
        .map(|(k, n)| {
            let class = if *n == "direct1" {
                ProtoClass::Direct
            } else {
                ProtoClass::Static
            };
            let id = k as u32;
            rib.add_proto(ProtoId(id), n, class);
            let t = if k < 3 { IGP } else { M4 };
            rib.open_channel(ChannelConfig::new(ChannelId(id), ProtoId(id), "ipv4", t))
                .unwrap()
                .importer()
        })
        .collect();
    let mut l = Lab { rib, log, im };
    let ig2: &[_] = &[("203.0.113.8/32", "2", 5)];
    let s2: &[_] = &[
        ("10.0.3.0/24", "8", 7),
        ("10.0.0.0/24", "blackhole", 0),
        ("10.0.4.0/24", "blackhole", 0),
    ];
    l.put("ig", &[("203.0.113.0/24", "1", 10)]);
    l.put("ig2", ig2);
    l.put("ig3", &[("203.0.113.16/32", "blackhole", 0)]);
    l.put(
        "s1",
        &[
            ("10.0.0.0/24", "via:203.0.113.8", 0),
            ("10.0.1.0/24", "via:203.0.113.16", 0),
            ("10.0.2.0/24", "via:203.0.114.1", 0),
            ("10.0.3.0/24", "7", 0),
            ("198.51.100.0/24", "blackhole", 0),
        ],
    );
    l.put("s2", s2);
    l.put("s3", &[("198.51.100.0/24", "unreachable", 0)]);
    let pipe = |id: u32, a, b, import, export| PipeConfig {
        proto: ProtoId(id),
        router_id: RouterId(1),
        primary: ChannelId(id * 2),
        primary_table: a,
        peer: ChannelId(id * 2 + 1),
        peer_table: b,
        import,
        export,
        import_limit: None,
        export_limit: None,
        trace_routes: false,
        trace_filters: false,
    };
    let f = filter("p1", |_, r| {
        if r.net == net("10.0.4.0/24") {
            return false;
        }
        Arc::make_mut(&mut r.attrs).preference += 1;
        true
    });
    use FilterSpec::{Accept, Reject};
    for p in [
        pipe(11, M4, A, Accept, f),
        pipe(12, A, B, Accept, Accept),
        pipe(13, B, M4, Reject, Accept),
    ] {
        l.rib.add_proto(p.proto, "p", ProtoClass::Pipe);
        l.rib.open_pipe(p).unwrap();
        l.rib.settle();
    }
    l.put("direct1", &[("198.51.100.0/24", "dev", 0)]);

    l.check_all(
        "开始",
        "10.0.3.0/24: s2 8 200, s1 7 200\n10.0.4.0/24: s2 blackhole 200\n\
         10.0.0.0/24: s1 2 200, s2 blackhole 200",
    );
    let n = l.rib.query_count(Query::all(M4));
    assert_eq!((n.shown, n.routes, n.networks), (10, 10, 6));
    let stats = |l: &Lab, c: u32| l.rib.channel_stats(ChannelId(c)).unwrap();
    let s = stats(&l, 3);
    assert_eq!(
        (s.imp_routes, s.pref_routes, s.imp_updates_accepted),
        (5, 3, 5)
    );
    // p1:0 imported, 9 exported
    let (pri0, sec0) = (stats(&l, 22), stats(&l, 23));
    assert_eq!((pri0.imp_routes, sec0.imp_routes), (0, 9));

    l.disable("ig2");
    l.check_all(
        "停 ig2",
        "10.0.3.0/24: s2 8 200, s1 7 200\n10.0.4.0/24: s2 blackhole 200\n\
         10.0.0.0/24: s1 1 200, s2 blackhole 200",
    );
    l.disable("ig");
    l.check_all(
        "停 ig",
        "10.0.3.0/24: s2 8 200, s1 7 200\n10.0.4.0/24: s2 blackhole 200\n\
         10.0.0.0/24: s1 unreachable 200, s2 blackhole 200",
    );
    l.put("ig2", ig2);
    l.disable("s2");
    l.check_all("停 s2", "10.0.3.0/24: s1 7 200\n10.0.0.0/24: s1 2 200");
    l.put("s2", s2);
    l.check_all(
        "再起 s2",
        "10.0.3.0/24: s2 8 200, s1 7 200\n10.0.4.0/24: s2 blackhole 200\n\
         10.0.0.0/24: s1 2 200, s2 blackhole 200",
    );
    let s = stats(&l, 4);
    assert_eq!((s.imp_routes, s.pref_routes), (3, 2));
    // p1 在这几步里的增量:官方是 17/2/1/14 与 3/2,减去开始时的 11/1/1/9
    let (pri, sec) = (stats(&l, 22), stats(&l, 23));
    let up = (
        pri.exp_updates_received - pri0.exp_updates_received,
        pri.exp_updates_filtered - pri0.exp_updates_filtered,
        sec.imp_updates_ignored - sec0.imp_updates_ignored,
        sec.imp_updates_accepted - sec0.imp_updates_accepted,
    );
    assert_eq!(up, (6, 1, 0, 5));
    assert_eq!(
        (
            pri.exp_withdraws_received - pri0.exp_withdraws_received,
            sec.imp_withdraws_accepted - sec0.imp_withdraws_accepted
        ),
        (3, 2)
    );
    // p3 想把同一来源送回 master4:首次下发时是冲突,之后的变化是成环;什么也进不去
    assert_eq!(stats(&l, 27).imp_updates_accepted, 0);
    assert!(l
        .log
        .warns
        .lock()
        .unwrap()
        .iter()
        .all(|w| w.starts_with("Pipe collision detected when sending ")
            || w.starts_with("Pipe loop detected when sending ")));
}
