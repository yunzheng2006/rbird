//! 事件循环的睡下与叫醒:把线程交错和弱内存序的各种可能都走一遍,任何一种里都不能有东西送到了却没人醒。
//!
//! 检查的是 `event.rs` 的原文(见 `build.rs`)。没有计时器兜底,所以漏叫一次就是死锁,loom 会报。
//! 各改坏一处的几份必须被抓到,否则这套检查不作数。
//!
//! 限度:loom 把 `SeqCst` 当 `AcqRel` 看,只会多报、不会漏报这一类问题;三个以上线程的情形限制了
//! 抢占次数(见各处的 `bounded`),不是全部交错。计时器、真实内核的 epoll 不在里面。
#![cfg(all(loom, test))]

mod fake;

macro_rules! module {
    ($($m:ident)*) => { $(
        #[allow(dead_code, unused_imports, clippy::all)]
        mod $m { include!(concat!(env!("OUT_DIR"), "/", stringify!($m), ".rs")); }
    )* };
}
module!(real weak_release weak_sender weak_flags no_second_look release_too_late still_registered);

/// 走完 `f` 的各种交错,返回走了几种。`preempt`:三个以上线程时最多这么多次抢占,否则走不完。
fn explore(preempt: Option<usize>, f: impl Fn() + Sync + Send + 'static) -> usize {
    use std::sync::{atomic::AtomicUsize, atomic::Ordering::Relaxed, Arc};
    let n = Arc::new(AtomicUsize::new(0));
    let k = n.clone();
    let mut b = loom::model::Builder::new();
    b.preemption_bound = preempt;
    b.max_branches = 20_000;
    b.check(move || {
        k.fetch_add(1, Relaxed);
        f();
    });
    n.load(Relaxed)
}

macro_rules! scenes {
    ($m:ident) => {
        use crate::fake;
        use crate::$m::*;
        use loom::sync::atomic::{AtomicU32, Ordering::Relaxed};
        use loom::thread;
        use std::sync::Arc;

        fn size(queue: usize) -> ReactorSize {
            ReactorSize {
                queue,
                flags: 65,
                preallocate: false,
            }
        }
        /// 收到够 `msgs` 条消息、控制口报过 `ios` 次为止;`f` 处理每个标志位。
        fn drain(r: &mut Reactor<u32>, msgs: usize, ios: usize) -> Vec<u32> {
            let (mut ev, mut got, mut io) = (vec![], vec![], 0);
            while got.len() < msgs || io < ios {
                r.poll(&mut ev).unwrap();
                for e in ev.drain(..) {
                    match e {
                        Event::Msg(m) => got.push(m),
                        Event::Io { .. } => {
                            fake::socket(0, false);
                            io += 1;
                        }
                        _ => {}
                    }
                }
            }
            got
        }

        /// 一个线程接连投两条:第二条可能赶上对方醒着、正要睡、已睡下。
        pub fn messages() {
            let (mut r, mb) = Reactor::<u32>::new(size(4)).unwrap();
            let t = thread::spawn(move || {
                mb.try_send(Lane::Control, 1).unwrap();
                mb.try_send(Lane::Control, 2).unwrap();
            });
            assert_eq!(drain(&mut r, 2, 0), [1, 2]);
            t.join().unwrap();
        }

        /// 同一个标志位置两次,每次之前先写数据:最后一次的数据必须看得到。
        pub fn flags() {
            let (mut r, mb) = Reactor::<u32>::new(size(1)).unwrap();
            let data = Arc::new(AtomicU32::new(0));
            let d = data.clone();
            let t = thread::spawn(move || {
                for k in 1..=2 {
                    d.store(k, Relaxed);
                    mb.set_flag(64);
                }
            });
            let (mut ev, mut seen) = (vec![], 0);
            while seen < 2 {
                r.poll(&mut ev).unwrap();
                for e in ev.drain(..) {
                    if let Event::Flag(i) = e {
                        assert_eq!(i, 64);
                        seen = data.load(Relaxed);
                    }
                }
            }
            t.join().unwrap();
        }

        /// 控制口就绪、消息、标志位各从一个线程来,正赶上对方要睡下。
        pub fn three_sources() {
            let (mut r, mb) = Reactor::<u32>::new(size(4)).unwrap();
            r.register(&fake::Socket, Token(7), Interest::READ).unwrap();
            let mb2 = mb.clone();
            let ts = [
                thread::spawn(move || mb.try_send(Lane::Control, 1).unwrap()),
                thread::spawn(move || mb2.set_flag(0)),
                thread::spawn(|| fake::socket(0, true)),
            ];
            let (mut ev, mut got) = (vec![], (0, 0, 0));
            while got.0 < 1 || got.1 < 1 || got.2 < 1 {
                r.poll(&mut ev).unwrap();
                for e in ev.drain(..) {
                    match e {
                        Event::Msg(_) => got.0 += 1,
                        Event::Flag(_) => got.1 += 1,
                        Event::Io { .. } => {
                            fake::socket(0, false);
                            got.2 += 1;
                        }
                        Event::Timer(_) => {}
                    }
                }
            }
            ts.into_iter().for_each(|t| t.join().unwrap());
        }

        /// 处理事件时给自己置位(接着取路由就是这样),同时别的线程来投递。
        pub fn own_flag() {
            let (mut r, mb) = Reactor::<u32>::new(size(4)).unwrap();
            let me = mb.clone();
            me.set_flag(0);
            let t = thread::spawn(move || mb.try_send(Lane::Data, 9).unwrap());
            let (mut ev, mut own, mut msg) = (vec![], 0, 0);
            while own < 2 || msg < 1 {
                r.poll(&mut ev).unwrap();
                for e in ev.drain(..) {
                    match e {
                        Event::Flag(0) => {
                            own += 1;
                            if own < 2 {
                                me.set_flag(0);
                            }
                        }
                        Event::Msg(9) => msg += 1,
                        _ => {}
                    }
                }
            }
            t.join().unwrap();
        }

        /// 队列只装得下一条:投递方等位置,取的一方可能正抢不到锁。
        pub fn full_queue() {
            let (mut r, mb) = Reactor::<u32>::new(size(1)).unwrap();
            let t = thread::spawn(move || {
                mb.send_wait(Lane::Control, 1).unwrap();
                mb.send_wait(Lane::Control, 2).unwrap();
            });
            assert_eq!(drain(&mut r, 2, 0), [1, 2]);
            t.join().unwrap();
        }

        /// 两个线程同时投:取的一方常会抢不到队列锁,隔一会儿再试,这期间也不能漏。
        pub fn two_senders() {
            let (mut r, mb) = Reactor::<u32>::new(size(4)).unwrap();
            let ts = [1, 2].map(|k| {
                let mb = mb.clone();
                thread::spawn(move || mb.try_send(Lane::Control, k).unwrap())
            });
            let mut got = drain(&mut r, 2, 0);
            got.sort();
            assert_eq!(got, [1, 2]);
            ts.into_iter().for_each(|t| t.join().unwrap());
        }

        /// 控制口来了命令,主线程转给分片线程,等它回话:查询就是这样走的。
        /// 两个事件循环各睡各的,哪边漏叫一次都会卡住。
        pub fn ask_and_answer() {
            let (mut main, to_main) = Reactor::<u32>::new(size(4)).unwrap();
            let (mut shard, to_shard) = Reactor::<u32>::new(size(4)).unwrap();
            main.register(&fake::Socket, Token(7), Interest::READ)
                .unwrap();
            let t = thread::spawn(move || {
                let m = drain(&mut shard, 1, 0);
                to_main.try_send(Lane::Control, m[0] + 1).unwrap();
            });
            fake::socket(0, true);
            drain(&mut main, 0, 1);
            to_shard.try_send(Lane::Control, 41).unwrap();
            assert_eq!(drain(&mut main, 1, 0), [42]);
            t.join().unwrap();
        }

        /// 停读期间对端复位,同时别的线程来投递:只听得到投递的,不能一直报复位;恢复读以后马上报。
        pub fn reset_while_paused() {
            let (mut r, mb) = Reactor::<u32>::new(size(4)).unwrap();
            r.register(&fake::Socket, Token(7), Interest::READ).unwrap();
            r.modify(&fake::Socket, Token(7), Interest::NONE).unwrap();
            let t = thread::spawn(move || {
                fake::reset(0);
                mb.try_send(Lane::Control, 1).unwrap();
            });
            let (mut ev, mut got) = (vec![], 0);
            while got == 0 {
                r.poll(&mut ev).unwrap();
                for e in ev.drain(..) {
                    match e {
                        Event::Msg(_) => got += 1,
                        Event::Io { .. } => panic!("told while paused"),
                        _ => {}
                    }
                }
            }
            t.join().unwrap();
            r.modify(&fake::Socket, Token(7), Interest::READ).unwrap();
            r.poll(&mut ev).unwrap();
            assert!(ev.iter().any(|e| matches!(e, Event::Io { readable: true, .. })));
        }
    };
}

/// `least`:至少该走这么多种交错,少了说明情形写空了。
macro_rules! correct {
    ($($t:ident($preempt:expr, $least:expr);)*) => {
        mod correct {
            mod scenes { scenes!(real); }
            $(
                #[test]
                fn $t() {
                    let n = crate::explore($preempt, scenes::$t);
                    println!("{}:{n} 种交错", stringify!($t));
                    assert!(n >= $least, "只走了 {n} 种");
                }
            )*
        }
    };
}
correct! {
    messages(None, 1000);
    flags(None, 1000);
    own_flag(None, 100);
    full_queue(Some(4), 100);
    two_senders(Some(3), 1000);
    three_sources(Some(3), 1000);
    ask_and_answer(Some(4), 100);
    reset_while_paused(None, 10);
}

/// 改坏的必须报出 `what`:死锁就是有东西送到了,却谁也不会醒。
///
/// loom 报死锁时会在收尾途中再次崩溃,进程直接中止,`should_panic` 认不出,所以另起一个进程跑。
fn must_fail(name: &str, what: &str, run: fn()) {
    const ASK: &str = "LOOM_BROKEN";
    if std::env::var(ASK).is_ok_and(|v| v == name) {
        explore(Some(3), run);
        return;
    }
    let o = std::process::Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--nocapture"])
        .env(ASK, name)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&o.stderr) + String::from_utf8_lossy(&o.stdout);
    assert!(
        !o.status.success() && text.contains(what),
        "改坏了却没抓到:{name}\n{text}"
    );
}
macro_rules! broken {
    ($($m:ident: $hit:ident, $what:literal;)*) => { $(
        mod $m {
            #![allow(dead_code)]
            mod scenes { scenes!($m); }
            #[test]
            fn is_caught() {
                let name = concat!("wrong::", stringify!($m), "::is_caught");
                crate::must_fail(name, $what, scenes::$hit);
            }
        }
    )* };
}
mod wrong {
    broken! {
        weak_release: messages, "deadlock";
        weak_sender: messages, "deadlock";
        weak_flags: flags, "deadlock";
        no_second_look: messages, "deadlock";
        release_too_late: messages, "deadlock";
        still_registered: reset_while_paused, "told while paused";
    }
}
