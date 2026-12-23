//! BFD 线程的接线层不得分配或释放堆内存(状态机本身见 `rbird-bfd` 的 `tests/no_alloc.rs`)。
//!
//! 要真的收发包,所以标了 `ignore`,只在实验虚拟机的独立命名空间里跑:
//! `unshare -n sh -c 'ip link set lo up; <测试程序> --ignored bfd_thread'`,要有 `nft`。

use crate::bfdd::{spawn, BfdHub, BfdRequest, BfdSub};
use crate::msg::Msg;
use rbird_bfd::ifs::IfacePattern;
use rbird_bfd::{BfdConfig, IfaceOptions, State};
use rbird_core::*;
use rbird_sys::thread::SchedPolicy;
use rbird_sys::{Reactor, ReactorSize};
use std::alloc::{GlobalAlloc, Layout, System};
use std::backtrace::Backtrace;
use std::cell::Cell;
use std::net::IpAddr;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

thread_local! {
    /// 本线程要不要数。
    static WATCHED: Cell<bool> = const { Cell::new(false) };
}
static ON: AtomicBool = AtomicBool::new(false);
static COUNT: AtomicU64 = AtomicU64::new(0);
/// 数到时打不打调用栈。
static TRACE: AtomicBool = AtomicBool::new(true);

struct Counting;

fn note() {
    if !ON.load(Relaxed) || !WATCHED.try_with(Cell::get).unwrap_or(false) {
        return;
    }
    // 头几次打出调用栈,方便找是谁;打印自己也分配,先摘掉标记
    if COUNT.fetch_add(1, Relaxed) < 4 && TRACE.load(Relaxed) {
        WATCHED.set(false);
        eprintln!("BFD 线程动了堆:\n{}", Backtrace::force_capture());
        WATCHED.set(true);
    }
}

// SAFETY: 只在测试里用;参数原样转给系统分配器,约束由它保证。
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        note();
        // SAFETY: 同上。
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        note();
        // SAFETY: 同上。
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static G: Counting = Counting;

fn sh(c: &str) {
    assert!(
        Command::new("sh")
            .args(["-c", c])
            .status()
            .unwrap()
            .success(),
        "{c}"
    );
}

fn wait(what: &str, subs: &[BfdSub], f: impl Fn(&BfdSub) -> bool) {
    let end = Instant::now() + Duration::from_secs(20);
    while !subs.iter().all(&f) {
        assert!(Instant::now() < end, "等不到:{what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
#[ignore = "要在实验虚拟机的独立命名空间里跑"]
fn bfd_thread_does_not_touch_the_heap() {
    let ns = |p: &str| std::fs::read_link(format!("/proc/{p}/ns/net")).unwrap();
    assert!(
        std::path::Path::new("/etc/rbird-lab").exists() && ns("self") != ns("1"),
        "只许在实验虚拟机的独立命名空间里跑"
    );
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let (r, main) = Reactor::<Msg>::new(ReactorSize::default()).unwrap();
    let hub: Arc<BfdHub> = Arc::default();
    spawn(main, SchedPolicy::default(), &hub, true).unwrap();
    let lo = Iface {
        index: IfIndex(1),
        name: "lo".into(),
        mtu: 65536,
        flags: IfaceFlags {
            up: true,
            admin_up: true,
            link_up: true,
            loopback: true,
            multiaccess: true,
            ..Default::default()
        },
        addrs: vec![IfaceAddr::new(ip("127.0.0.1"), 8, None)],
        ..Default::default()
    };
    hub.ifaces(Arc::new(vec![Arc::new(lo)]));
    let o = IfaceOptions {
        min_rx: 20_000,
        min_tx: 20_000,
        idle_tx: 100_000,
        multiplier: 5,
        ..Default::default()
    };
    let mut c = BfdConfig::new("bfd1");
    c.ifaces.push((IfacePattern::name("*"), o.clone()));
    c.multihop = Some(o);
    assert!(hub.start(ProtoId(1), c));
    // 同一个实例自己跟自己:单跳、多跳各一对
    let pairs = [
        ("127.0.0.1", "127.0.0.2", Some(IfIndex(1))),
        ("127.0.0.2", "127.0.0.1", Some(IfIndex(1))),
        ("127.0.0.3", "127.0.0.4", None),
        ("127.0.0.4", "127.0.0.3", None),
    ];
    let subs = pairs.map(|(a, b, iface)| {
        let q = BfdRequest {
            remote: ip(b),
            local: Some(ip(a)),
            iface,
            vrf: None,
            opts: Default::default(),
        };
        // 在 BFD 线程上执行:借它给那个线程打标记
        hub.request(q, Arc::new(|| WATCHED.set(true)))
    });
    let up = |s: &BfdSub| s.state() == State::Up;
    wait("建立", &subs, up);
    let show = || {
        let s = Default::default();
        let l = hub.show(ProtoId(1), "bfd1", &s, &Arc::default(), |_| "T".into());
        assert_eq!(l.len(), 2 + 4, "{l:?}");
    };
    // 让各处的缓冲都用过一遍
    show();
    std::thread::sleep(Duration::from_secs(2));
    for s in &subs {
        s.take();
    }

    ON.store(true, Relaxed);
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(100));
        show();
    }
    let steady = COUNT.swap(0, Relaxed);
    // 在收方向丢,发送不会报错
    sh("nft 'add table ip t; add chain ip t c { type filter hook input priority 0; }; add rule ip t c udp dport { 3784, 4784 } drop'");
    wait("断开", &subs, |s| s.state() == State::Down);
    let downs: Vec<_> = subs
        .iter()
        .map(|s| s.take().is_some_and(|e| e.down))
        .collect();
    sh("nft delete table ip t");
    wait("恢复", &subs, up);
    let flap = COUNT.swap(0, Relaxed);

    // 反证:打开事件日志后再断一次,计数必须数得到
    TRACE.store(false, Relaxed);
    hub.debug(ProtoId(1), rbird_conf::debug::EVENTS);
    sh("nft 'add table ip t; add chain ip t c { type filter hook input priority 0; }; add rule ip t c udp dport { 3784, 4784 } drop'");
    wait("再断开", &subs, |s| s.state() == State::Down);
    let proof = COUNT.load(Relaxed);
    ON.store(false, Relaxed);
    drop(r);
    println!("平稳 {steady} 次,断开与恢复 {flap} 次,打开日志后 {proof} 次;{downs:?}");
    assert!(proof > 0, "计数没起作用");
    assert_eq!(downs, [true; 4]);
    assert_eq!((steady, flap), (0, 0));
}
