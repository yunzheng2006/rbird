//! 标签不在扩展属性块里,过滤器改它时那一块必须照旧共用;一起改的别的属性不能丢。

use rbird_core::*;
use std::net::IpAddr;
use std::sync::Arc;

struct Nothing;
impl FilterEnv for Nothing {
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

/// 进来的路由:本机标签 100(可以没有)、标签栈 [7]、`bgp_med` 5。返回进、出两份属性。
fn run(label: Option<u32>, body: &str) -> (Arc<RouteAttrs>, Arc<RouteAttrs>) {
    let text = format!(
        "router id 192.0.2.1;\nprotocol device {{}}\nfilter f {{ {body} accept; }}\n\
         protocol static s {{ ipv4 {{ import filter f; }}; }}"
    );
    let cfg = match rbird_conf::parse_text("t.conf", text, None) {
        Ok(c) => c,
        Err(e) => panic!("{body}: {e}"),
    };
    let p = &cfg.protos[1];
    let mut a = RouteAttrs::new(RtsSource::Static, Dest::Blackhole, 200);
    a.put(AttrCode::BGP_MED, AttrFlags::NONE, AttrRef::U32(5));
    a.set_label(label);
    a.set_stack(&[7]);
    let old = Arc::new(a);
    let mut rt = Route {
        net: Net::Ip4(Prefix4::new([198, 51, 100, 0].into(), 24).unwrap()),
        src: RouteSrc {
            proto: p.id,
            private: 0,
            global: 1,
        },
        sender: p.channels[0].id,
        attrs: old.clone(),
        lastmod: BTime::default(),
        filtered: false,
    };
    let ctx = FilterCtx {
        proto: p.id,
        router_id: cfg.router_id.unwrap(),
        silent: true,
        env: &Nothing,
    };
    let v = rbird_filter::compile(&cfg, p.channels[0].in_filter).run(&ctx, &mut rt);
    assert_eq!(v, Verdict::Accept, "{body}");
    (old, rt.attrs)
}

#[test]
fn label_edits_keep_the_block_shared() {
    for (label, body, want) in [
        (Some(100), "mpls_label = 200;", Some(200)),
        (None, "mpls_label = 200;", Some(200)),
        (Some(100), "unset(mpls_label);", None),
        (None, "unset(mpls_label);", None),
        // 过滤器里先写后读,读到的是新值
        (
            Some(100),
            "mpls_label = 200; mpls_label = mpls_label + 1;",
            Some(201),
        ),
        (Some(100), "mpls_label = mpls_label + 1;", Some(101)),
        (
            None,
            "if defined(mpls_label) then reject; mpls_label = 9;",
            Some(9),
        ),
    ] {
        let (old, new) = run(label, body);
        assert_eq!(new.label(), want, "{body}");
        assert_eq!(new.stack(), [7], "{body}");
        assert!(new.ext.ptr_eq(&old.ext), "{body}");
        assert_eq!(old.label(), label, "原来那份不能动");
    }
}

#[test]
fn label_and_other_edits_together() {
    for body in [
        "mpls_label = 200; bgp_med = 6; bgp_local_pref = 70;",
        "bgp_local_pref = 70; bgp_med = 6; mpls_label = 200;",
    ] {
        let (old, new) = run(Some(100), body);
        assert_eq!((new.label(), new.stack()), (Some(200), &[7][..]));
        assert_eq!(new.get_u32(AttrCode::BGP_MED), Some(6));
        assert_eq!(new.get_u32(AttrCode::BGP_LOCAL_PREF), Some(70));
        assert_eq!(old.get_u32(AttrCode::BGP_MED), Some(5));
    }
    let (_, new) = run(Some(100), "unset(mpls_label); unset(bgp_med);");
    assert_eq!((new.label(), new.get(AttrCode::BGP_MED)), (None, None));
    // 只改别的属性,标签照旧
    let (_, new) = run(Some(100), "bgp_med = 6;");
    assert_eq!((new.label(), new.stack()), (Some(100), &[7][..]));
}
