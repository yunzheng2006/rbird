//! 编解码与收发路径的微基准:`cargo run --release --example bench`。
//! 数据是造的:20 万条前缀,3 万种属性,长度接近真实全表的平均值。
//! 两种次序:相邻路由的属性互不相关;相邻 5 条内容相同但各是一份新的(出方向过滤器改过就是这样)。

#[path = "../tests/common/mod.rs"]
mod common;

use common::*;
use rbird_bgp::attrs::BgpExt;
use rbird_bgp::types::attr;
use rbird_bgp::*;
use rbird_core::*;
use std::sync::Arc;
use std::time::Instant;

const ROUTES: u32 = 200_000;
const SETS: u32 = 30_000;

fn attrs(i: u32, r: &mut util::Rng) -> Arc<RouteAttrs> {
    let mut a = RouteAttrs::new(RtsSource::Static, Dest::Blackhole, 200);
    let n = 3 + r.below(4) as u8;
    let mut p = vec![2, n];
    (0..n).for_each(|_| p.extend((64496 + r.below(1000) as u32).to_be_bytes()));
    let c: Vec<u32> = (0..r.below(12)).map(|k| i << 8 | k as u32).collect();
    let l: Vec<[u32; 3]> = (0..r.below(3)).map(|k| [64496, i, k as u32]).collect();
    a.ext.put_bgp(attr::ORIGIN, AttrRef::U32(0));
    a.ext.put_bgp(attr::AS_PATH, AttrRef::AsPath(&p));
    if !c.is_empty() {
        a.ext.put_bgp(attr::COMMUNITY, AttrRef::Clist(&c));
    }
    if !l.is_empty() {
        a.ext.put_bgp(attr::LARGE_COMMUNITY, AttrRef::Lclist(&l));
    }
    Arc::new(a)
}

/// 内容相同、内存不同的一份。
fn fresh(a: &RouteAttrs) -> Arc<RouteAttrs> {
    let mut n = a.clone();
    let o = a.ext.entry(attr::code(attr::ORIGIN)).unwrap();
    n.ext.put(o.code, o.flags, o.value);
    Arc::new(n)
}

fn rate(what: &str, t: Instant, n: u32, bytes: usize) {
    let s = t.elapsed().as_secs_f64();
    println!(
        "{what}:{:.0} ms,{:.2} 百万条/秒,{:.0} MB/秒",
        s * 1e3,
        n as f64 / s / 1e6,
        bytes as f64 / s / 1e6
    );
}

fn main() {
    for (ext, run) in [(false, 1), (false, 5), (true, 1)] {
        let max = if ext { 65535 } else { 4096 };
        println!("最大报文 {max},相邻 {run} 条属性相同:");
        let mk = |h| {
            let mut c = config(h, [64496, 65551]);
            c.enable_extended_messages = ext;
            c
        };
        let mut p = Pair::establish(mk(A), mk(B));
        let mut r = util::Rng::new(1);
        let sets: Vec<_> = (0..SETS).map(|i| attrs(i, &mut r)).collect();
        let mut set = 0;
        let changes: Vec<RouteChange> = (0..ROUTES)
            .map(|i| {
                let net = Net::Ip4(Prefix4::masked((0x0a000000 + (i << 6)).into(), 26).unwrap());
                let src = RouteSrc {
                    proto: ProtoId(99),
                    private: 0,
                    global: 1,
                };
                if i % run == 0 {
                    set = r.below(SETS as u64) as usize;
                }
                let new = Route {
                    net,
                    src,
                    sender: ChannelId(0),
                    attrs: if run == 1 {
                        sets[set].clone()
                    } else {
                        fresh(&sets[set])
                    },
                    lastmod: p.now,
                    filtered: false,
                };
                RouteChange {
                    net,
                    path: None,
                    replaces: false,
                    new: Some(new),
                    nh_group: None,
                    pin: None,
                }
            })
            .collect();
        let t = Instant::now();
        changes.iter().for_each(|c| p.n[A].s.announce(0, c));
        rate("  改属性并入队", t, ROUTES, 0);
        parts(&changes);
        println!("  队列占 {:.1} MB", p.n[A].s.buffer_bytes() as f64 / 1e6);

        let (sa, sb) = (p.n[A].sock.unwrap(), p.n[B].sock.unwrap());
        let mut wire = vec![];
        let t = Instant::now();
        while p.n[A].s.transmit(p.now, sa, &mut wire, 1 << 16) != Transmit::Idle {}
        rate("  生成报文", t, ROUTES, wire.len());

        let t = Instant::now();
        let mut n = 0;
        for c in wire.chunks(1 << 16) {
            p.n[B].s.recv(p.now, sb, c);
            while let Some(o) = p.n[B].s.poll() {
                if let Output::Routes(b) = o {
                    n += b.nets.len() as u32;
                }
            }
        }
        rate("  解析报文", t, n, wire.len());
        assert_eq!(n, ROUTES);
    }
}

/// 把"改属性并入队"拆开计时。
fn parts(changes: &[RouteChange]) {
    use rbird_bgp::{export::*, tx::Queue};
    let mut cf = config(A, [64496, 65551]);
    cf.finalize(&T).unwrap();
    let nh = rbird_bgp::attrs::Nh {
        addr: ip("192.0.2.1"),
        ll: None,
    };
    let x = ExportCtx {
        proto: ProtoId(1),
        is_interior: false,
        public_as: 64496,
        rr_cluster_id: 0,
        remote_ip: ip("192.0.2.2"),
        iface: None,
        vrf: None,
        as4: true,
        peer_llgr_aware: true,
    };
    let ch = ExportChan {
        af: af::Af::IPV4,
        ext_next_hop: false,
        next_hop: nh,
    };
    let mut b = ExtBuilder::new();
    let t = Instant::now();
    let v: Vec<ExtAttrs> = changes
        .iter()
        .map(|c| {
            let r = &c.new.as_ref().unwrap().attrs;
            update_attrs(&x, &cf, &cf.channels[0], &ch, r, None, &mut b)
                .unwrap()
                .ext
        })
        .collect();
    rate("    其中改属性", t, ROUTES, 0);
    let mut q = Queue::new(1 << 20);
    let t = Instant::now();
    for (c, a) in changes.iter().zip(v) {
        q.change(c.net, 0, Some(a), Default::default(), false);
    }
    rate("    其中入队", t, ROUTES, 0);
}
