//! 跑写在配置里的过滤器测试(`bt_test_suite` / `bt_test_same`),格式与 BIRD 的 `filter/test.conf` 相同。
//!
//! 仓库里的用例是 `compat/filter/lang.conf`;要跑 BIRD 自带的那份,把路径放进 `RBIRD_TEST_CONF`。

use rbird_conf::lang::env::{LogClass, Sink};
use rbird_conf::lang::exec::Eval;
use rbird_conf::lang::net::{to_v6, FNet, Px};
use rbird_conf::{Config, ProtoKind};
use rbird_core::*;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

struct World<'a> {
    cfg: &'a Config,
    failed: Mutex<Vec<(u32, String)>>,
    count: Mutex<u32>,
}

impl Sink for World<'_> {
    fn log(&self, c: LogClass, msg: &str) {
        if c == LogClass::Err {
            self.failed.lock().unwrap().push((0, msg.into()));
        }
    }
    fn assertion(&self, ok: bool, line: u32, text: &str) {
        *self.count.lock().unwrap() += 1;
        if !ok {
            self.failed.lock().unwrap().push((line, text.into()));
        }
    }
    fn aspa_providers(&self, table: TableId, asn: u32) -> Option<Vec<u32>> {
        let nets = &self.cfg.tests.nets;
        nets.iter()
            .find(|n| n.0 == table && matches!(n.1, FNet::Aspa(a) if a == asn))
            .map(|n| n.2.clone())
    }
}

impl FilterEnv for World<'_> {
    fn roa_check(&self, table: TableId, net: &Net, asn: u32) -> RoaResult {
        let Some(want) = FNet::Core(*net).px() else {
            return RoaResult::Unknown;
        };
        let mut seen = RoaResult::Unknown;
        for p in &self.cfg.protos {
            let ProtoKind::Static(s) = &p.kind else {
                continue;
            };
            if p.channels[0].table != table {
                continue;
            }
            for r in &s.routes {
                let n = FNet::Core(r.net);
                let (Some(px), Some((max, a))) = (n.px(), n.roa()) else {
                    continue;
                };
                if !px.contains(want) {
                    continue;
                }
                if a == asn && asn != 0 && FNet::from(want).plen() <= max {
                    return RoaResult::Valid;
                }
                seen = RoaResult::Invalid;
            }
        }
        seen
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
    fn neighbor(&self, ip: IpAddr, _: Option<IfIndex>, _: bool) -> Option<IfIndex> {
        let own = Px::V4(Prefix4::new([192, 0, 2, 0].into(), 24)?);
        own.contains_ip(to_v6(ip)).then_some(IfIndex(1))
    }
}

/// 每个测试函数:(说明, 断言数, 没过的)
type Outcome = (String, u32, Vec<(u32, String)>);

fn run_file(path: &str) -> (Config, Vec<Outcome>) {
    let cfg = match rbird_conf::testing::parse_lenient(path) {
        Ok(c) => c,
        Err(e) => panic!("{e}"),
    };
    let mut out = Vec::new();
    for (unit, name, desc) in &cfg.tests.suites {
        let w = World {
            cfg: &cfg,
            failed: Mutex::default(),
            count: Mutex::default(),
        };
        let ev = Eval {
            prog: &cfg.program,
            sink: &w,
            env: Some(&w),
        };
        let r = ev.run(&cfg.program.units[*unit as usize]);
        let mut f = w.failed.into_inner().unwrap();
        if let Err(e) = r {
            f.push((0, format!("{name}: {e}")));
        }
        out.push((desc.clone(), w.count.into_inner().unwrap(), f));
    }
    for (a, b, want) in &cfg.tests.same {
        let got = cfg.program.body_same(*a, *b);
        let f = if got == *want {
            vec![]
        } else {
            vec![(0, format!("same({a},{b}) = {got}"))]
        };
        out.push(("same".into(), 1, f));
    }
    (cfg, out)
}

fn check(path: &str) {
    let (_, res) = run_file(path);
    assert!(!res.is_empty());
    let mut bad = 0;
    for (d, n, f) in &res {
        if !f.is_empty() {
            bad += 1;
            println!("没过: {d}({n} 条断言)");
            for (l, t) in f.iter().take(8) {
                println!("    行 {l}: {t}");
            }
        }
    }
    let total: u32 = res.iter().map(|r| r.1).sum();
    println!("{path}: {} 组 {total} 条断言,{bad} 组没过", res.len());
    assert_eq!(bad, 0);
}

#[test]
fn bird_own_suite() {
    if let Ok(p) = std::env::var("RBIRD_TEST_CONF") {
        check(&p);
    }
}
