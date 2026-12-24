//! 接口线程:收内核通知,定期扫描,把变化报给主线程。

use crate::msg::Msg;
use rbird_core::BTime;
use rbird_sys::iface::{Monitor, Poll, PreferredFn};
use rbird_sys::{log, Event, Interest, Lane, Mailbox, Reactor, ReactorSize, TimerId, Token};
use std::io;

pub enum IfMsg {
    /// `device` 协议起来或换了配置;0 秒表示只在启动时扫描。
    Device {
        scan_time: u32,
        preferred: PreferredFn,
    },
}

const SCAN: TimerId = TimerId(0);

pub fn spawn(
    mut m: Monitor,
    main: Mailbox<Msg>,
    policy: rbird_sys::thread::SchedPolicy,
) -> io::Result<Mailbox<IfMsg>> {
    use rbird_sys::thread::{spawn, Class};
    let (mut r, mb) = Reactor::new(ReactorSize {
        queue: 64,
        ..Default::default()
    })?;
    r.register(&m, Token(0), Interest::READ)?;
    spawn(
        "iface",
        Class::Normal,
        policy,
        |w| log!(Warn, "{w}"),
        move || {
            let mut ev = Vec::new();
            let mut period = 0i64;
            loop {
                if let Err(e) = r.poll(&mut ev) {
                    log!(Err, "KIF: {e}");
                    return;
                }
                let mut scan = false;
                for e in ev.drain(..) {
                    match e {
                        Event::Io { .. } => match m.handle() {
                            Ok(Poll::Done) => {}
                            Ok(Poll::Overrun) => {
                                log!(Warn, "Kernel dropped some netlink messages, will resync on next scan.");
                                scan = true;
                            }
                            Err(e) => log!(Err, "Netlink recvmsg: {e}"),
                        },
                        Event::Msg(IfMsg::Device {
                            scan_time,
                            preferred,
                        }) => {
                            m.table.set_preferred(preferred);
                            period = i64::from(scan_time) * 1_000_000;
                            scan = true;
                        }
                        Event::Timer(_) => scan = true,
                        Event::Flag(_) => {}
                    }
                }
                if scan {
                    if let Err(e) = m.rescan() {
                        log!(Err, "KIF: Interface scan failed: {e}");
                    }
                    if period > 0 {
                        r.timers.set(SCAN, BTime(BTime::now().0 + period));
                    } else {
                        r.timers.cancel(SCAN);
                    }
                }
                for fallen in [true, false] {
                    let n = match fallen {
                        true => m.table.flush_fallen(),
                        false => m.table.flush(),
                    };
                    if n.is_empty() {
                        continue;
                    }
                    let m = Msg::Ifaces(m.table.snapshot(), n);
                    if main.send_wait(Lane::Control, m).is_err() {
                        return;
                    }
                }
            }
        },
    )?;
    Ok(mb)
}
