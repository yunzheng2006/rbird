//! 会话稳定后,收包、发包、计时、查看都不得分配或释放堆内存:内存紧张时分配可能卡很久,
//! 分配器内部的锁也可能要等别的线程。断线与重新建立的过程同样如此。

use rbird_bfd::*;
use rbird_core::time::BTime;
use rbird_core::IfIndex;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

struct Counting;
static ALLOCS: AtomicU64 = AtomicU64::new(0);

// 只在本测试里用的计数分配器:参数原样转给系统分配器,约束由它保证
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static G: Counting = Counting;

#[test]
fn steady_state_does_not_allocate() {
    let ip = |i: usize| std::net::IpAddr::from([192, 0, 2, 1 + i as u8]);
    let mut n = [1, 2].map(|s| {
        Bfd::new(
            Arc::new(BfdConfig::new("bfd1")),
            Limits::default(),
            s,
            BTime(0),
        )
    });
    for (i, b) in n.iter_mut().enumerate() {
        b.command(
            BTime(0),
            Command::Request {
                id: ReqId(1),
                addr: ip(1 - i),
                local: ip(i),
                iface: Some(IfIndex(1)),
                opts: RequestOptions::default(),
            },
        );
    }
    let mut now = BTime(0);
    let mut step = |n: &mut [Bfd; 2], cut: bool| {
        now = n
            .iter()
            .filter_map(Bfd::next_deadline)
            .min()
            .unwrap()
            .max(now);
        for i in 0..2 {
            n[i].poll(now);
            while let Some(o) = n[i].pop_output() {
                if let (Output::Send { pkt, .. }, false) = (o, cut) {
                    let r = Rx {
                        multihop: false,
                        iface: IfIndex(1),
                        src: ip(i),
                        ttl: Some(255),
                        data: pkt.bytes(),
                    };
                    n[1 - i].rx(now, r);
                }
            }
        }
    };
    for _ in 0..1000 {
        step(&mut n, false);
    }
    let q = SessionQuery::default();
    let mut list = Vec::with_capacity(8);
    let before = ALLOCS.load(Ordering::Relaxed);
    for _ in 0..10_000 {
        step(&mut n, false);
    }
    n[0].sessions_into(&q, BTime(0), &mut list);
    assert_eq!(list[0].state, State::Up);
    for _ in 0..20 {
        step(&mut n, true);
    }
    n[0].sessions_into(&q, BTime(0), &mut list);
    assert_eq!(list[0].state, State::Down);
    for _ in 0..100 {
        step(&mut n, false);
    }
    n[0].sessions_into(&q, BTime(0), &mut list);
    assert_eq!(list[0].state, State::Up);
    assert_eq!(ALLOCS.load(Ordering::Relaxed) - before, 0);
    assert!(n[0].stats().tx > 5000);
}
