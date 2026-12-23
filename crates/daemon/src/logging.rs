//! 日志目标:配置里的 `log` 语句,没写时用 BIRD 的默认(`default_log_list`)。

use crate::args::Args;
use rbird_conf::{Config, LogTarget};
use rbird_sys::log::{configure, Dest, Target};
use rbird_sys::{log, process};

const PROG: &str = "bird";
const DEFAULT_FMT: &str = "%F %T.%3f";

fn defaults(a: &Args, initial: bool) -> Vec<Target> {
    let all = |dest| Target { dest, mask: !0 };
    let mut v = Vec::new();
    match a.debug.as_deref() {
        None => v.push(all(Dest::Syslog(PROG.into()))),
        Some("") => {}
        Some(f) => v.push(all(Dest::File {
            path: f.into(),
            limit: None,
        })),
    }
    if initial || a.debug.as_deref() == Some("") {
        v.push(all(Dest::Terminal));
    }
    v
}

/// 读配置之前。
pub fn initial(a: &Args) {
    // 只解析配置时不该在系统日志里留东西,BIRD 也只在启动阶段两边都写
    configure(PROG, "", DEFAULT_FMT, &defaults(a, true));
}

pub fn apply(a: &Args, c: &Config, hostname: &str) {
    let mut v = Vec::new();
    for l in &c.logs {
        let dest = match &l.target {
            LogTarget::File { path, limit } => Dest::File {
                path: path.into(),
                limit: limit.as_ref().map(|(n, b)| (u64::from(*n), b.into())),
            },
            LogTarget::Syslog(n) => Dest::Syslog(n.clone().unwrap_or(PROG.into())),
            LogTarget::Stderr => Dest::Stderr,
            LogTarget::Udp { host, port } => {
                use std::net::ToSocketAddrs;
                match (host.as_str(), *port)
                    .to_socket_addrs()
                    .ok()
                    .and_then(|mut i| i.next())
                {
                    Some(a) => Dest::Udp(a),
                    None => {
                        log!(Warn, "Cannot resolve hostname '{host}'");
                        continue;
                    }
                }
            }
        };
        v.push(Target { dest, mask: l.mask });
    }
    if v.is_empty() {
        v = defaults(a, false);
    }
    for (t, e) in configure(PROG, hostname, &c.timeformat.log.fmt1, &v) {
        let e = process::strerror(&e);
        log!(Err, "Unable to open log {:?}: {e}", t.dest);
    }
}
