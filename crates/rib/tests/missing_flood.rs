//! 拒收着的时候灌 200 万条不同的前缀:记录不能跟着涨,恢复后逐条不差。单独一个文件:要数整个进程的内存。

mod common;
use common::*;
use rbird_core::*;
use rbird_rib::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Arc;

struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
fn grow(n: usize) {
    let v = LIVE.fetch_add(n, Relaxed) + n;
    PEAK.fetch_max(v, Relaxed);
}
// SAFETY: 原样转给系统分配器,只多记个数。
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        grow(l.size());
        // SAFETY: 参数原样转交
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size(), Relaxed);
        // SAFETY: 参数原样转交
        unsafe { System.dealloc(p, l) }
    }
}
#[global_allocator]
static A: Counting = Counting;

const CH: ChannelId = ChannelId(1);
const MANY: u32 = 2_000_000;
const SHARDS: usize = 2;

fn nth(k: u32) -> Net {
    let a = (0x2001_0db8_u128 << 96) | (u128::from(k) << 64);
    Net::Ip6(Prefix6::masked(a.into(), 64).unwrap())
}

#[test]
fn two_million_refused_prefixes() {
    let (rib, _) = rib(SHARDS, Tuning::default());
    let t = TableConfig::new("master6", NetType::Ip6);
    rib.create_table(T0, t).unwrap();
    rib.add_proto(ProtoId(1), "p1", ProtoClass::Static);
    let c = ChannelConfig::new(CH, ProtoId(1), "ipv6", T0);
    let mut i = rib.open_channel(c).unwrap().importer();
    let src = i.source(0);
    // 一千份不同的属性,补回来之后逐条核对
    let kinds: Vec<_> = (0..1000)
        .map(|k| Arc::new(attrs(1 + k, &format!("2001:db8::{:x}", 1 + k))))
        .collect();
    let of = |k: u32| &kinds[(k.wrapping_mul(2_654_435_761) >> 7) as usize % kinds.len()];
    let send = |i: &mut Importer, r: std::ops::Range<u32>| {
        for k in r {
            i.update(RouteUpdate {
                net: nth(k),
                src,
                attrs: Some(of(k).clone()),
            });
            if k % 128 == 0 {
                i.flush_wait();
            }
        }
        i.flush_wait();
    };
    // 先过一小批,收发件的缓冲都分配好
    rib.set_intake(CH, Intake::KnownOnly);
    send(&mut i, 0..100_000);
    rib.settle();
    i.op(ChannelOp::Flush);
    i.flush_wait();
    rib.settle();
    let before = LIVE.load(Relaxed);
    PEAK.store(before, Relaxed);

    send(&mut i, 0..MANY);
    rib.settle();
    let s = rib.channel_stats(CH).unwrap();
    let (now, peak) = (LIVE.load(Relaxed), PEAK.load(Relaxed));
    println!(
        "记录前 {before},灌完 {now},最高 {peak};约缺 {}",
        s.missing_routes + s.missing_partial
    );
    assert!(s.missing_partial > 0 && s.imp_routes == 0);
    let about = s.missing_routes + s.missing_partial;
    assert!(about <= MANY && about > MANY / 10 * 8);
    // 每个分片的记录不到 256 KB;留下来的收发缓冲另算半兆。逐条记的话这里是上百兆。
    // 途中的最高值另留 8 MB 给排队的更新(收件箱本身有上限)
    let records = SHARDS * (256 << 10);
    assert!(now.saturating_sub(before) < records + (512 << 10));
    assert!(peak - before < records + (8 << 20));

    // 放开、完整重发:一条不差,标志清掉
    rib.set_intake(CH, Intake::Open);
    i.op(ChannelOp::RefreshBegin);
    send(&mut i, 0..MANY);
    i.op(ChannelOp::RefreshEnd);
    i.flush_wait();
    rib.settle();
    let s = rib.channel_stats(CH).unwrap();
    assert_eq!((s.missing_routes, s.missing_partial), (0, 0));
    assert_eq!(s.missing_unsure, 0);
    assert_eq!(s.imp_routes, MANY);
    let have = dump(&rib, T0);
    assert_eq!(have.len(), MANY as usize);
    for k in 0..MANY {
        let r = &have[&nth(k)];
        assert!(r.len() == 1 && r[0].attrs == *of(k), "{k}: {r:?}");
    }
}
