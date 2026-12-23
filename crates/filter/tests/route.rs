//! 过滤器对路由的作用,与官方 bird 实际运行的日志逐行对比(`compat/filter/route.golden`)。

use rbird_conf::lang::env::LogClass;
use rbird_conf::{Config, ProtoKind, StaticDest};
use rbird_core::*;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

static OUT: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct World<'a>(&'a Config);
impl FilterEnv for World<'_> {
    fn roa_check(&self, _: TableId, net: &Net, asn: u32) -> RoaResult {
        // 配置里唯一的 ROA:198.51.100.0/24 max 25 as 64500
        let Net::Ip4(n) = net else {
            return RoaResult::Unknown;
        };
        let roa = Prefix4::new([198, 51, 100, 0].into(), 24).unwrap();
        if !roa.contains(*n) {
            RoaResult::Unknown
        } else if asn == 64500 && n.plen() <= 25 {
            RoaResult::Valid
        } else {
            RoaResult::Invalid
        }
    }
    fn proto_name(&self, id: ProtoId) -> Option<Arc<str>> {
        let p = self.0.protos.iter().find(|p| p.id == id)?;
        Some((*p.name).into())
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

#[test]
fn same_as_official() {
    rbird_filter::set_logger(|c, m| {
        let c = if c == LogClass::Err { "ERR" } else { "INFO" };
        OUT.lock().unwrap().push(format!("<{c}> {m}"));
    });
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../compat/filter/");
    let cfg = match rbird_conf::parse(format!("{dir}route.conf")) {
        Ok(c) => c,
        Err(e) => panic!("{e}"),
    };
    let find = |n: &str| cfg.protos.iter().find(|p| &*p.name == n).unwrap();
    let (s1, p1) = (find("s1"), find("p1"));
    let ProtoKind::Static(st) = &s1.kind else {
        panic!("s1 不是 static")
    };
    let env = World(&cfg);
    let ctx = FilterCtx {
        proto: s1.id,
        router_id: cfg.router_id.unwrap(),
        silent: false,
        env: &env,
    };
    let mut table = Vec::new();
    for (i, r) in st.routes.iter().enumerate() {
        let dest = match r.dest {
            StaticDest::Blackhole => Dest::Blackhole,
            StaticDest::Prohibit => Dest::Prohibit,
            _ => Dest::Unreachable,
        };
        let mut rt = Route {
            net: r.net,
            src: RouteSrc {
                proto: s1.id,
                private: i as u32,
                global: i as u32 + 1,
            },
            sender: s1.channels[0].id,
            attrs: Arc::new(RouteAttrs::new(
                RtsSource::Static,
                dest,
                s1.channels[0].preference,
            )),
            lastmod: BTime::default(),
            filtered: false,
        };
        if let Some(c) = r.cmds {
            rbird_filter::compile(&cfg, c).run(&ctx, &mut rt);
        }
        if rbird_filter::compile(&cfg, s1.channels[0].in_filter).run(&ctx, &mut rt)
            == Verdict::Accept
        {
            table.push(rt);
        }
    }
    let out = rbird_filter::compile(&cfg, p1.channels[0].out_filter);
    for mut rt in table {
        out.run(&ctx, &mut rt);
    }
    let want = std::fs::read_to_string(format!("{dir}route.golden")).unwrap();
    let got = OUT.lock().unwrap().join("\n");
    let (gi, go) = split(&got);
    let (wi, wo) = split(&want);
    for (g, w) in [(gi, wi), (go, wo)] {
        for (g, w) in g.iter().zip(&w) {
            assert_eq!(g, w);
        }
        assert_eq!(g.len(), w.len());
    }
}

/// 分成入方向(逐行)和出方向(每条路由一组)。
/// 出方向的先后取决于 BIRD 遍历路由表的次序,与过滤器无关,排序后再比。
fn split(s: &str) -> (Vec<String>, Vec<String>) {
    const OUT: &str = "<INFO> out net ";
    let (a, b) = s.split_at(s.find(OUT).unwrap());
    let mut out: Vec<String> = b.split(OUT).map(|x| x.trim_end().to_string()).collect();
    out.sort();
    (a.lines().map(String::from).collect(), out)
}
