//! 零散更新在会话一侧要花多少:一个 iBGP 邻居每次来一条报文,三个 eBGP 邻居各收一份。
//! 形状与路由表那一半(`crates/rib/src/cost.rs`)相同,中间的入表选路和过滤器不在这里。
//!
//! 给 valgrind 数指令和内存分配用,只看下面三个函数以内的:
//!   valgrind --tool=callgrind --collect-atstart=no --toggle-collect='small::rx' … small <mix|real> <条数>
//! 直接跑则打印每条更新的用时和分配次数。

#[path = "../tests/common/mod.rs"]
mod common;

use common::*;
use rbird_bgp::attrs::BgpExt;
use rbird_bgp::types::attr;
use rbird_bgp::*;
use rbird_core::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Counted;
static ALLOCS: AtomicU64 = AtomicU64::new(0);
// SAFETY: 原样转给系统分配器,只多数一次。
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        unsafe { System.realloc(p, l, n) }
    }
}
#[global_allocator]
static A_: Counted = Counted;

fn put(o: &mut Vec<u8>, flags: u8, code: u8, v: &[u8]) {
    o.extend([flags, code, v.len() as u8]);
    o.extend(v);
}

fn attributes(r: &mut util::Rng, own: u32) -> Vec<u8> {
    let mut a = vec![];
    put(&mut a, 0x40, 1, &[0]);
    let n = 1 + r.below(4) as u8;
    let mut p = vec![2, n + 1];
    (0..n).for_each(|_| p.extend((4_200_000_000 + r.below(60_000) as u32).to_be_bytes()));
    p.extend((4_100_000_000 + own).to_be_bytes());
    put(&mut a, 0x40, 2, &p);
    put(&mut a, 0x40, 3, &[192, 0, 2, 2]);
    put(&mut a, 0x40, 5, &300u32.to_be_bytes());
    let c: Vec<u8> = (0..r.below(6))
        .flat_map(|_| (r.below(1 << 31) as u32).to_be_bytes())
        .collect();
    if !c.is_empty() {
        put(&mut a, 0xc0, 8, &c);
    }
    a
}

fn message(a: &[u8], nets: &[u32]) -> Vec<u8> {
    let mut m = vec![0xff; 16];
    m.extend((19 + 4 + a.len() as u16 + 4 * nets.len() as u16).to_be_bytes());
    m.extend([2, 0, 0]);
    m.extend((a.len() as u16).to_be_bytes());
    m.extend(a);
    for n in nets {
        m.push(24);
        m.extend(&(0xf000_0000 | n << 8).to_be_bytes()[..3]);
    }
    m
}

#[inline(never)]
fn rx(s: &mut Session, now: BTime, k: SockId, m: &[u8], out: &mut Vec<RouteBatch>) {
    s.recv(now, k, m);
    while let Some(o) = s.poll() {
        if let Output::Routes(b) = o {
            out.push(b);
        }
    }
    black_box(s.next_timeout());
}
#[inline(never)]
fn announce(s: &mut Session, c: &RouteChange) {
    s.announce(0, c);
    while s.poll().is_some() {}
}
#[inline(never)]
fn tx(s: &mut Session, now: BTime, k: SockId, wire: &mut Vec<u8>) {
    while s.transmit(now, k, wire, 1 << 16) == Transmit::Data {}
    black_box(s.next_timeout());
}

fn main() {
    let real = std::env::args().nth(1).is_some_and(|a| a == "real");
    let n: u32 = std::env::args()
        .nth(2)
        .map_or(20_000, |a| a.parse().unwrap());
    let link = |a: [u32; 2]| Pair::establish(config(A, a), config(B, a));
    let mut from = link([64496, 64496]);
    let mut to: Vec<_> = (1..4).map(|i| link([64496, 65000 + i])).collect();
    let mut r = util::Rng::new(7);
    let mut seen: Vec<Vec<u8>> = vec![];
    let todo: Vec<Vec<u8>> = (0..n)
        .map(|i| {
            // 重复的比例照公开更新存档,见 `compat/bench/steady.py`
            let x = r.below(1000);
            let back = match x {
                0..88 => 1 + r.below(16),
                88..462 => 17 + r.below(240),
                462..698 => 257 + r.below(3840),
                _ => u64::MAX,
            } as usize;
            let a = match seen.len().checked_sub(back).filter(|_| real) {
                Some(k) => seen.remove(k),
                None => attributes(&mut r, i),
            };
            let c = [1, 1, 1, 2, 4][r.below(5) as usize];
            let nets: Vec<u32> = (0..c).map(|_| r.below(20_000) as u32).collect();
            let m = message(&a, &nets);
            seen.push(a);
            if seen.len() > 4096 {
                seen.remove(0);
            }
            m
        })
        .collect();
    let src = RouteSrc {
        proto: ProtoId(99),
        private: 0,
        global: 1,
    };
    let (mut t, mut m) = ([Duration::ZERO; 3], [0u64; 3]);
    let (mut got, mut wire) = (vec![], vec![]);
    let mut stage = |i: usize, f: &mut dyn FnMut()| {
        let (a, s) = (ALLOCS.load(Relaxed), Instant::now());
        f();
        t[i] += s.elapsed();
        m[i] += ALLOCS.load(Relaxed) - a;
    };
    let mut bytes = 0;
    let (k, now) = (from.n[A].sock.unwrap(), from.now);
    for d in &todo {
        stage(0, &mut || rx(&mut from.n[A].s, now, k, d, &mut got));
        for b in got.drain(..) {
            // 出方向过滤器改过一次,三个会话拿到同一份
            let attrs = b.attrs.map(|a| {
                let mut a = (*a).clone();
                a.ext.put_bgp(attr::MED, AttrRef::U32(0));
                Arc::new(a)
            });
            for (net, _) in b.nets {
                let new = attrs.clone().map(|attrs| Route {
                    net,
                    src,
                    sender: ChannelId(0),
                    attrs,
                    lastmod: now,
                    filtered: false,
                });
                let c = RouteChange {
                    net,
                    path: None,
                    replaces: false,
                    new,
                    nh_group: None,
                    pin: None,
                };
                stage(1, &mut || {
                    to.iter_mut().for_each(|p| announce(&mut p.n[A].s, &c))
                });
            }
        }
        stage(2, &mut || {
            for p in &mut to {
                let k = p.n[A].sock.unwrap();
                wire.clear();
                tx(&mut p.n[A].s, p.now, k, &mut wire);
                bytes += wire.len();
            }
        });
    }
    assert!(bytes > 0);
    for (i, w) in ["收包解析", "改属性并排队(三个会话)", "编码(三个会话)"]
        .iter()
        .enumerate()
    {
        println!(
            "{w}:每条更新 {:.0} 纳秒,分配 {:.2} 次",
            t[i].as_nanos() as f64 / n as f64,
            m[i] as f64 / n as f64
        );
    }
}
