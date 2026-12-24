//! 记下来反复用的答案不能过时:换了配置、集合改了、ROA 变了,下一条就得按新的来。

use rbird_core::*;
use std::cell::Cell;
use std::net::IpAddr;
use std::sync::Arc;

struct Env(Cell<RoaResult>);
impl FilterEnv for Env {
    fn roa_check(&self, _: TableId, _: &Net, _: u32) -> RoaResult {
        self.0.get()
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

fn route(net: &str, attrs: &Arc<RouteAttrs>) -> Route {
    Route {
        net: {
            let (a, l) = net.split_once('/').unwrap();
            Net::Ip4(Prefix4::new(a.parse().unwrap(), l.parse().unwrap()).unwrap())
        },
        src: RouteSrc {
            proto: ProtoId(1),
            private: 0,
            global: 1,
        },
        sender: ChannelId(1),
        attrs: attrs.clone(),
        lastmod: BTime::default(),
        filtered: false,
    }
}

fn filter(body: &str) -> Arc<dyn RouteFilter> {
    let t = format!(
        "router id 192.0.2.1;\nroa4 table r4;\nprotocol device {{}}\n\
         protocol static {{ ipv4 {{ import filter {{ {body} }}; }}; }}\n"
    );
    let c = rbird_conf::parse_text("t.conf", t, None).unwrap_or_else(|e| panic!("{e}"));
    rbird_filter::compile(&c, c.protos[1].channels[0].in_filter)
}

fn verdict(f: &dyn RouteFilter, env: &Env, net: &str, attrs: &Arc<RouteAttrs>) -> Verdict {
    let ctx = FilterCtx {
        proto: ProtoId(1),
        router_id: RouterId(1),
        silent: false,
        env,
    };
    f.run(&ctx, &mut route(net, attrs))
}

/// 每次都重新读一份配置,集合一会儿有这条前缀、一会儿没有。旧的随即扔掉,新集合多半落在旧的地址上。
#[test]
fn a_new_config_is_not_answered_from_the_old_one() {
    let env = Env(Cell::new(RoaResult::Unknown));
    let same = Arc::new(RouteAttrs::new(RtsSource::Static, Dest::Blackhole, 200));
    for k in 0..400u32 {
        let hit = k % 3 != 0;
        let set = if hit {
            "198.51.100.0/24"
        } else {
            "203.0.113.0/24"
        };
        let f = filter(&format!("if net ~ [ {set} ] then accept; reject;"));
        let want = if hit {
            Verdict::Accept
        } else {
            Verdict::Reject
        };
        // 属性相同(能沿用结果)和各一份(只能重跑)都试
        let own = Arc::new(RouteAttrs::clone(&same));
        for a in [&same, &own, &same] {
            assert_eq!(
                verdict(&*f, &env, "198.51.100.0/24", a),
                want,
                "第 {k} 份配置"
            );
        }
    }
}

/// 两份配置交替着用同一条前缀(重载期间旧的过滤器还在跑),各按各的来。
#[test]
fn two_configs_side_by_side() {
    let env = Env(Cell::new(RoaResult::Unknown));
    let a = Arc::new(RouteAttrs::new(RtsSource::Static, Dest::Blackhole, 200));
    let old = filter("if net ~ [ 198.51.100.0/24 ] then accept; reject;");
    let new = filter("if net ~ [ 198.51.100.0/25+ ] then accept; reject;");
    for _ in 0..50 {
        for (net, x, y) in [
            ("198.51.100.0/24", Verdict::Accept, Verdict::Reject),
            ("198.51.100.0/25", Verdict::Reject, Verdict::Accept),
        ] {
            assert_eq!(verdict(&*old, &env, net, &a), x);
            assert_eq!(verdict(&*new, &env, net, &a), y);
        }
    }
}

/// ROA 自己会变:同一条路由紧接着再问,必须是新答案。
#[test]
fn roa_is_asked_every_time() {
    let env = Env(Cell::new(RoaResult::Valid));
    let a = Arc::new(RouteAttrs::new(RtsSource::Static, Dest::Blackhole, 200));
    let f = filter(
        "if net ~ [ 198.51.100.0/24 ] && roa_check(r4, net, 64500) = ROA_INVALID then reject; accept;",
    );
    for _ in 0..50 {
        for (r, want) in [
            (RoaResult::Valid, Verdict::Accept),
            (RoaResult::Invalid, Verdict::Reject),
            (RoaResult::Unknown, Verdict::Accept),
        ] {
            env.0.set(r);
            assert_eq!(verdict(&*f, &env, "198.51.100.0/24", &a), want);
        }
    }
}
