//! rbird 守护进程入口。启动次序照 BIRD 的 `main()`:
//! 控制口 → 降权 → 读配置 → 转后台 → 之后才起线程。

mod args;
mod bfdd;
#[cfg(test)]
mod bfdd_alloc;
mod bgp;
mod bgpconf;
mod children;
mod clients;
mod commands;
mod core;
mod crash;
mod dev;
mod direct;
mod hits;
mod ifmon;
mod impact;
mod krt;
mod learn;
mod limits;
mod listen;
mod locks;
mod logging;
mod mpls;
mod mrt;
mod msg;
mod ospfd;
mod overload;
mod proto;
mod recheck;
mod route;
mod rpkid;
mod settled;
mod statics;
mod txn;
mod versions;
mod vpn;

use crate::core::{Daemon, Parts};
use rbird_core::{Pressure, ProtoClass};
use rbird_rib::{Rib, RibConfig};
use rbird_sys::{log, process, Interest, Reactor, ReactorSize};
use std::path::{Path, PathBuf};
use std::process::exit;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// `die()`:记日志后退出。
fn die(m: impl std::fmt::Display) -> ! {
    log!(Fatal, "{m}");
    exit(1)
}

/// 要换到哪个组。只给 `-u` 时 BIRD 仍留在 root 组并带着全部附加组,这里改用该用户的主组;
/// 查不到主组就不启动。都没给(或都是 root)时不动。
fn group(
    uid: Option<u32>,
    gid: Option<u32>,
    primary: impl Fn(u32) -> Option<u32>,
) -> Result<Option<u32>, String> {
    match (uid.filter(|u| *u != 0), gid) {
        (None, g) => Ok(g.filter(|g| *g != 0)),
        (Some(_), Some(g)) => Ok(Some(g)),
        (Some(u), None) => primary(u)
            .map(Some)
            .ok_or_else(|| format!("Cannot find primary group of user {u}, use -g")),
    }
}

fn main() {
    let argv: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let a = match args::parse(&argv) {
        args::Parsed::Run(a) => *a,
        args::Parsed::Exit(text, code) => {
            eprint!("{text}");
            exit(code)
        }
    };
    logging::initial(&a);

    let uid = a
        .user
        .as_ref()
        .map(|u| process::uid_of(u).unwrap_or_else(|| die(format_args!("Cannot find user '{u}'"))));
    let gid = a.group.as_ref().map(|g| {
        process::gid_of(g).unwrap_or_else(|| die(format_args!("Cannot find group '{g}'")))
    });

    let gid = group(uid, gid, process::primary_gid).unwrap_or_else(|e| die(e));

    let (r, mb) = Reactor::new(ReactorSize {
        queue: 65536,
        flags: 1,
        ..Default::default()
    })
    .unwrap_or_else(|e| die(format_args!("Cannot create event loop: {e}")));
    let mut clients = clients::Clients::default();
    if !a.parse_only {
        if std::os::unix::net::UnixStream::connect(&a.socket).is_ok() {
            die("I found another BIRD running.");
        }
        if let Err(e) = clients.listen(&r, &a.socket, false, true) {
            let e = process::strerror(&e);
            log!(Err, "Cannot create control socket {}: {e}", a.socket);
            die("Won't run without control socket");
        }
        if uid.is_some() || gid.is_some() {
            if let Err(e) = std::os::unix::fs::chown(&a.socket, uid, gid) {
                die(format_args!(
                    "Cannot chown control socket {}: {e}",
                    a.socket
                ));
            }
        }
    }
    // 换用户之后就建不了了
    let starts = (!a.parse_only).then(|| crash::prepare(&a.socket, uid, gid));
    if let Some(g) = gid {
        process::drop_gid(g).unwrap_or_else(|e| die(format_args!("setgid: {e}")));
    }
    if let Some(u) = uid.filter(|u| *u != 0) {
        process::drop_uid(u).unwrap_or_else(|e| die(format_args!("setresuid: {e}")));
    }
    let pid = a.pid_file.as_ref().filter(|_| !a.parse_only).map(|p| {
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(p)
            .unwrap_or_else(|e| {
                die(format_args!(
                    "Cannot create PID file {p}: {}",
                    process::strerror(&e)
                ))
            })
    });

    let limits = read_limits(&a);
    // 赶在读配置、分配大块之前
    let huge = if limits.huge_pages {
        Ok(())
    } else {
        process::no_huge_pages()
    };
    // `-p` 只看指定的文件,不碰存档
    let (mut txn, boot) = if a.parse_only {
        let cfg = rbird_conf::parse(&a.config).unwrap_or_else(|e| die(e));
        (
            None,
            txn::Boot {
                cfg,
                why: None,
                note: None,
                problem: None,
            },
        )
    } else {
        let mut t = txn::Txn::new(&limits, &a.socket);
        let b = t.boot(&a.config).unwrap_or_else(|e| die(e));
        (Some(t), b)
    };
    let cfg = boot.cfg;
    // `-p` 不碰 `mrtdump` 的文件
    let checked = match txn {
        Some(_) => core::check_supported(&cfg),
        None => core::check_protocols(&cfg),
    };
    if let Err(e) = checked {
        die(e);
    }
    let Some(mut txn) = txn.take() else {
        for w in &cfg.warnings {
            log!(Warn, "{}:{}:{}: {}", w.file, w.line, w.col, w.msg);
        }
        exit(0);
    };
    txn.started(&cfg);

    if !a.foreground {
        match process::daemonize() {
            Ok(true) => exit(0),
            Ok(false) => {}
            Err(e) => die(format_args!("fork: {e}")),
        }
    }
    if let Some(mut f) = pid {
        use std::io::Write;
        let r = f
            .set_len(0)
            .and_then(|()| f.write_all(format!("{}\n", std::process::id()).as_bytes()));
        r.unwrap_or_else(|e| die(format_args!("write: {e}")));
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let starts = starts.unwrap_or_else(|| Err("not prepared".into()));
    let (crash, found) = crash::CrashLog::begin(starts, now.as_secs(), limits.crash_window.into());
    let conservative = limits.crash_count > 0 && found.count >= limits.crash_count as usize;
    let window = limits.crash_window;
    let mut d = assemble(
        a,
        limits,
        cfg,
        txn,
        r,
        mb,
        clients,
        conservative,
        found.count,
    )
    .unwrap_or_else(|e| die(format_args!("Cannot start: {e}")));
    if let Err(e) = d.boot() {
        die(e);
    }
    if let Some(w) = boot.why {
        // 日志目标到这时才按配置打开
        log!(Warn, "{w}");
    }
    if let Some(p) = boot.problem {
        log!(Err, "{p}");
    }
    if let Some(n) = boot.note {
        log!(Info, "{n}");
    }
    if conservative {
        log!(
            Warn,
            "{} unclean exits recently, starting in conservative mode: one thread for tables and one for BGP, smaller batches for {window} s",
            found.count
        );
    }
    if let Some(p) = found.problem {
        log!(Warn, "Unclean exits cannot be counted: {p}");
    }
    if let Err(e) = huge {
        let e = process::strerror(&e);
        log!(Warn, "Cannot disable transparent huge pages: {e}");
    }
    log!(
        Info,
        "rbird {} ({}) starting",
        rbird_cli::OWN_VERSION,
        rbird_cli::COMMIT
    );
    log!(Info, "Started");
    d.run();

    // 应答要在关掉控制口之前送完
    d.clients.finish(&d.r);
    if let Some(p) = &d.args.pid_file {
        let _ = std::fs::remove_file(p);
    }
    d.clients.close_all();
    mrt::finish();
    crash.clean_exit();
    log!(Fatal, "Shutdown completed");
    exit(0);
}

fn read_limits(a: &args::Args) -> limits::Limits {
    let p = match &a.limits {
        Some(p) => PathBuf::from(p),
        None => Path::new(&a.config).with_file_name("rbird.limits"),
    };
    match std::fs::read_to_string(&p) {
        Ok(t) => limits::parse(&t).unwrap_or_else(|e| die(format_args!("{}:{e}", p.display()))),
        // 指名要的文件必须在
        Err(e) if a.limits.is_some() => {
            die(format_args!("{}: {}", p.display(), process::strerror(&e)))
        }
        Err(_) => limits::Limits::default(),
    }
}

#[allow(clippy::too_many_arguments)]
fn assemble(
    args: args::Args,
    limits: limits::Limits,
    cfg: rbird_conf::Config,
    txn: txn::Txn,
    r: Reactor<msg::Msg>,
    mb: rbird_sys::Mailbox<msg::Msg>,
    clients: clients::Clients,
    conservative: bool,
    crashes: usize,
) -> std::io::Result<Daemon> {
    // 转后台之后才锁(子进程不继承),起线程之前锁(之后的分配都算上)
    let lock = match limits.lock_memory {
        limits::LockMemory::Off => false,
        limits::LockMemory::Critical => true,
        limits::LockMemory::All => match rbird_sys::thread::lock_all() {
            Ok(()) => false,
            Err(e) => {
                let e = rbird_sys::process::strerror(&e);
                log!(
                    Warn,
                    "Cannot lock all memory: {e}, locking critical threads only"
                );
                true
            }
        },
    };
    // 信号要在起线程之前屏蔽,新线程继承
    rbird_sys::signal::die_when_told();
    let signals = rbird_sys::signal::Signals::new()?;
    r.register(&signals, core::TOK_SIGNAL, Interest::READ)?;
    let echo = mb.clone();
    rbird_sys::log::set_echo(Box::new(move |l, m| {
        let _ = echo.try_send(rbird_sys::Lane::Data, msg::Msg::Echo(l as u32, m.into()));
    }));
    rbird_filter::set_logger(|c, m| match c {
        rbird_conf::lang::env::LogClass::Info => log!(Info, "{m}"),
        rbird_conf::lang::env::LogClass::Err => {
            static RL: rbird_sys::log::RateLimit = rbird_sys::log::RateLimit::new();
            rbird_sys::log_rl!(RL, Err, "{m}")
        }
    });

    // 保守模式:少开线程
    let pick = |n: usize| if conservative { 1 } else { n };
    let policy = limits.sched;
    // 这两个先起:锁内存时全表那些线程还没有,不会把它们的内存也锁住
    let hub: Arc<bfdd::BfdHub> = Arc::default();
    bfdd::spawn(mb.clone(), policy, &hub, lock)?;
    let ospf = ospfd::spawn(mb.clone(), hub.clone(), policy, lock)?;
    if lock {
        // 各问一句:答得上来就说明线程已经跑起来、自己的堆也有了,这时锁才锁得到。
        // 只锁栈不够:换页时关键线程会为代码和堆读盘,hello 能迟几十毫秒
        let _ = hub.show(
            rbird_core::ProtoId(0),
            "",
            &Default::default(),
            &Arc::default(),
            |_| String::new(),
        );
        let _ = ospfd::show(&ospf, rbird_core::ProtoId(0), "", ospfd::OspfShow::Summary);
        if let Err(e) = rbird_sys::thread::lock_current() {
            let e = rbird_sys::process::strerror(&e);
            log!(Warn, "Cannot lock memory of critical threads: {e}");
        }
    }
    let mut rc = RibConfig::new(Arc::new(msg::Hooks(mb.clone())));
    rc.shards = pick(limits.shards);
    rc.tuning.direct = limits.direct;
    rc.tuning.max_recheck = limits
        .recheck
        .unwrap_or_else(|| overload::usable(&limits) / 10) as usize;
    let pressure: Arc<Pressure> = rc.pressure.clone();
    if conservative {
        // 起线程之前设好:第一批活就按小的来
        pressure.set_floor(rbird_core::PressureLevel::Elevated);
    }
    let rib = Arc::new(Rib::new(rc));
    rib.register_ops(ProtoClass::Bgp, Arc::new(rbird_bgp::types::select::BgpOps));
    rib.register_ops(ProtoClass::L3vpn, Arc::new(vpn::VpnOps));

    let mut m = rbird_sys::iface::Monitor::new()?;
    m.rescan()?;
    m.table.flush();
    let ifaces = m.table.snapshot();
    let ifmon = ifmon::spawn(m, mb.clone(), policy)?;
    let backlog: Arc<settled::Backlog> = Arc::default();
    let krt = krt::spawn(
        mb.clone(),
        limits.kernel_share,
        limits.kernel_batch,
        limits.kernel_gather,
        policy,
        backlog.clone(),
    )?;
    let n = pick(limits.bgp_threads);
    let rpki = rpkid::spawn(mb.clone(), rib.clone(), policy)?;
    let bgp = bgp::Pool::new(n, mb.clone(), &rib, &pressure, &hub, policy, limits.refuse)?;
    // 只看会话线程(分片自己另报)。内核线程排队多半是在等别人放开全机共用的内核锁,主线程排队
    // 多半是在读配置,都不是 CPU 不够;算进来会把一台好好的机器判成过载,白白减速十几秒
    let gauges = bgp.workers.iter().map(|w| w.gauge()).collect();
    overload::monitor(
        &limits,
        pressure.clone(),
        gauges,
        mb.clone(),
        backlog.clone(),
    )?;
    Ok(Daemon::new(Parts {
        args,
        limits,
        r,
        signals,
        rib,
        ifmon,
        krt,
        backlog,
        bgp,
        hub,
        ospf,
        rpki,
        policy,
        clients,
        cfg,
        ifaces,
        pressure,
        txn,
        crashes,
        conservative,
    }))
}

#[cfg(test)]
mod tests {
    use super::group;

    #[test]
    fn a_user_without_a_group_never_keeps_the_root_group() {
        let p = |u| (u == 100).then_some(200);
        assert_eq!(group(Some(100), None, p), Ok(Some(200)));
        assert!(group(Some(101), None, p).is_err());
        assert_eq!(group(Some(100), Some(300), p), Ok(Some(300)));
        // 明说要 root 组也要走一遍 drop_gid,好清掉附加组
        assert_eq!(group(Some(100), Some(0), p), Ok(Some(0)));
        assert_eq!(group(None, None, p), Ok(None));
        assert_eq!(group(Some(0), Some(0), p), Ok(None));
        assert_eq!(group(None, Some(300), p), Ok(Some(300)));
    }
}
