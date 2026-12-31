//! 把 `crates/sys/src/event.rs` 的原文拿来,只换掉锁、原子量和系统调用,逻辑一个字不动。
//! 另外各改坏一处,用来证明检查抓得到。原文变了、对不上时这里就编不过,不会悄悄检查旧的。

use std::{env, fs, path::Path};

fn swap(s: &str, from: &str, to: &str, times: usize) -> String {
    let n = s.matches(from).count();
    assert_eq!(n, times, "event.rs 变了,这里要跟着改:{from}");
    s.replace(from, to)
}

fn main() {
    let src = "../src/event.rs";
    println!("cargo:rerun-if-changed={src}");
    let s = fs::read_to_string(src).unwrap();
    let s = s.split("#[cfg(test)]").next().unwrap();
    // 模块说明不能放进 include!
    let s: String = s
        .lines()
        .filter(|l| !l.starts_with("//!"))
        .map(|l| format!("{l}\n"))
        .collect();
    let s = swap(
        &s,
        "use crate::fd::{cvt, own};",
        "use crate::fake::{cvt, libc, own};",
        1,
    );
    let s = swap(
        &s,
        "use crate::hash::FastHasher;",
        "use std::collections::hash_map::DefaultHasher as FastHasher;",
        1,
    );
    // 叫醒监视线程的那一头不在检查之内
    let s = swap(
        &s,
        "use rbird_core::pressure::Alarm;",
        "use crate::fake::Alarm;",
        1,
    );
    let s = swap(
        &s,
        "use rbird_core::time::BTime;",
        "use crate::fake::BTime;",
        1,
    );
    let s = swap(
        &s,
        "use std::os::fd::{AsRawFd, OwnedFd};",
        "use crate::fake::{AsRawFd, OwnedFd};",
        1,
    );
    let s = swap(&s, "use std::sync::atomic::", "use loom::sync::atomic::", 1);
    let s = swap(
        &s,
        "use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, TryLockError};",
        "use loom::sync::{Condvar, Mutex, MutexGuard};\nuse std::sync::{Arc, OnceLock, TryLockError};",
        1,
    );
    assert!(!s.contains("std::sync::Mutex") && !s.contains("std::sync::atomic"));

    let release = "self.shared.signalled.swap(false, Ordering::SeqCst);";
    let sender = "self.0.signalled.swap(true, Ordering::SeqCst)";
    let look = "let wait = if self.shared.flagged() {";
    let gauge = "} else if !self.shared.gauge.is_empty() {";
    let one = |a: &str, b: &str| swap(&s, a, b, 1);
    let all = [
        ("real", s.clone()),
        // 睡下前放开时用普通的写,不与投递方建立先后
        (
            "weak_release",
            one(
                release,
                "self.shared.signalled.store(false, Ordering::Relaxed);",
            ),
        ),
        // 投递方换标志时不带先后
        (
            "weak_sender",
            one(sender, "self.0.signalled.swap(true, Ordering::Relaxed)"),
        ),
        // 标志位那条路自己也有先后(`dirty` 全用 SeqCst),两层都改弱才会漏
        ("weak_flags", {
            let t = one(sender, "self.0.signalled.swap(true, Ordering::Relaxed)");
            let t = swap(
                &t,
                "d.fetch_or(1 << (at % 64), Ordering::SeqCst);",
                "d.fetch_or(1 << (at % 64), Ordering::Relaxed);",
                1,
            );
            swap(
                &t,
                "self.dirty.iter().any(|d| d.load(Ordering::SeqCst) != 0)",
                "self.dirty.iter().any(|d| d.load(Ordering::Relaxed) != 0)",
                1,
            )
        }),
        // 放开以后不再看一眼
        (
            "no_second_look",
            swap(
                &one(look, "let wait = if false {"),
                gauge,
                "} else if false {",
                1,
            ),
        ),
        // 看过了才放开:中间来的没人叫
        (
            "release_too_late",
            swap(
                &one(release, ""),
                "let mut evs = [",
                &format!("{release}\n        let mut evs = ["),
                1,
            ),
        ),
        // 什么都不关心了还登记着
        (
            "still_registered",
            one(
                "        if i == Interest::NONE {\n            return self.deregister(fd);\n        }\n",
                "",
            ),
        ),
    ];
    let out = env::var("OUT_DIR").unwrap();
    for (name, text) in all {
        fs::write(Path::new(&out).join(format!("{name}.rs")), text).unwrap();
    }
}
