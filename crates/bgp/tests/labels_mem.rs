//! 对端在一条满长的更新里放一块最大的属性,再给每个前缀一个不同的标签:属性块只能有一份。
//! 单独一个文件,因为计数的分配器管整个进程。

mod common;
use common::*;
use rbird_bgp::af::Af;
use rbird_bgp::*;
use rbird_core::AttrCode;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// 只在本测试里用的计数分配器:参数原样转给系统分配器,约束由它保证
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let n = LIVE.fetch_add(l.size(), Relaxed) + l.size();
        PEAK.fetch_max(n, Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size(), Relaxed);
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static G: Counting = Counting;

/// 执行 `f`,返回结果和期间比开始时多用的最大内存。
fn peak<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let base = LIVE.load(Relaxed);
    PEAK.store(base, Relaxed);
    let r = f();
    (r, PEAK.load(Relaxed) - base)
}

const NETS: usize = 3000;
const BLOCK: usize = 40_800;

fn put(o: &mut Vec<u8>, flags: u8, code: u8, v: &[u8]) {
    o.extend([flags | 0x10, code]);
    o.extend((v.len() as u16).to_be_bytes());
    o.extend(v);
}

#[test]
fn many_labels_share_one_block() {
    let mk = |h| {
        let mut c = config(h, [64496, 65551]);
        c.enable_extended_messages = true;
        c.channels = vec![channel(Af::IPV4_MPLS)];
        c
    };
    let mut p = Pair::establish(mk(A), mk(B));

    let mut reach = vec![0, 1, 4, 4, 192, 0, 2, 2, 0];
    for i in 0..NETS {
        let l = ((1000 + i as u32) << 4 | 1).to_be_bytes();
        reach.extend([48, l[1], l[2], l[3], 10, (i >> 8) as u8, i as u8]);
    }
    let large: Vec<u8> = (0..BLOCK as u32 / 12)
        .flat_map(|i| [64500, 1, i].map(u32::to_be_bytes))
        .flatten()
        .collect();
    let mut a = vec![];
    put(&mut a, 0x40, 1, &[0]);
    put(&mut a, 0x40, 2, &[2, 1, 0, 1, 0, 15]);
    put(&mut a, 0x80, 14, &reach);
    put(&mut a, 0xc0, 32, &large);
    let mut m = vec![0xff; 16];
    m.extend((19 + 4 + a.len() as u16).to_be_bytes());
    m.extend([2, 0, 0]);
    m.extend((a.len() as u16).to_be_bytes());
    m.extend(&a);
    assert!(m.len() > 60_000);

    // 收:全部留着不放
    let (got, used) = peak(|| {
        let (now, s) = (p.now, p.n[A].sock.unwrap());
        p.n[A].s.recv(now, s, &m);
        let mut v = vec![];
        while let Some(o) = p.n[A].s.poll() {
            match o {
                Output::Routes(b) => v.push(b),
                Output::Log(_, l) if !l.contains("Got UPDATE") => panic!("{l}"),
                _ => {}
            }
        }
        v
    });
    assert_eq!(got.len(), NETS);
    let attrs: Vec<_> = got.iter().map(|b| b.attrs.clone().unwrap()).collect();
    assert!(attrs[0].ext.heap_bytes() >= BLOCK);
    for (i, a) in attrs.iter().enumerate() {
        assert_eq!(a.stack(), [1000 + i as u32]);
        assert!(a.ext.ptr_eq(&attrs[0].ext), "第 {i} 条另有一份属性块");
    }
    println!("收 {used}");
    assert!(used < 3 << 20, "收:{used}");

    // 发:标签不同、属性相同的前缀共用一块,装进尽量少的报文
    let mut r = static_route();
    r.ext = attrs[0].ext.clone();
    // 里面有对端自己的 AS,原样发回去会被当成环路
    r.ext.unset(AttrCode::BGP_AS_PATH);
    drop((got, attrs));
    let ((), used) = peak(|| {
        for i in 0..NETS {
            let mut r = r.clone();
            r.set_label(Some(1000 + i as u32));
            let n = net(&format!("10.{}.{}.0/24", i >> 8, i & 255));
            p.announce_net(A, 0, n, Some(r), 0);
        }
        p.run(1);
    });
    assert!(p.is_up());
    assert_eq!(p.n[B].rib.len(), NETS);
    println!("发 {used}");
    assert!(used < 6 << 20, "发:{used}");
}
