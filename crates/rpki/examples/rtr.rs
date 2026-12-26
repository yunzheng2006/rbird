//! 互通测试用的 RTR 客户端:`rtr <地址:端口> <最高版本> <结果文件>`。
//! 标准输入写 `dump` 就把 ROA 表存进结果文件,`show` 打印状态,`quit` 退出。

use rbird_core::*;
use rbird_rpki::*;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{mpsc, Arc};
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let addr: SocketAddr = args[1].parse().unwrap();
    let i = |secs| Interval { secs, keep: true };
    let cf = RpkiConfig {
        host: addr.ip().to_string(),
        ip: Some(addr.ip()),
        port: addr.port(),
        max_version: args[2].parse().unwrap(),
        refresh: i(2),
        retry: i(2),
        expire: i(600),
        roa4: true,
        roa6: true,
        ..Default::default()
    };
    cf.check().unwrap();
    let mut c = Rpki::new("rpki1", Arc::new(cf), [100; 2], D_EVENTS);
    let mut roas: BTreeMap<u8, BTreeSet<String>> = BTreeMap::new();
    let mut stale: BTreeMap<u8, BTreeSet<String>> = BTreeMap::new();
    let mut sock: Option<(SockId, TcpStream)> = None;
    let (tx, cmds) = mpsc::channel();
    std::thread::spawn(move || {
        for l in std::io::stdin().lock().lines().map_while(Result::ok) {
            if tx.send(l).is_err() {
                break;
            }
        }
    });
    c.start(BTime::now());
    let mut buf = [0; 4096];
    loop {
        let now = BTime::now();
        while let Some(o) = c.poll() {
            match o {
                Output::Log(_, l) => println!("{l}"),
                Output::State(ProtoState::Down) => {
                    roas.clear();
                    c.start(now);
                }
                // 只有一个地址,没有别的可换
                Output::State(_) | Output::Spent => {}
                Output::Connect(id) => {
                    match TcpStream::connect_timeout(&addr, Duration::from_secs(1)) {
                        Ok(s) => {
                            s.set_nonblocking(true).unwrap();
                            sock = Some((id, s));
                            c.connected(now, id);
                        }
                        Err(e) => c.closed(now, id, &e.to_string()),
                    }
                }
                Output::Close(id) => {
                    if sock.as_ref().is_some_and(|s| s.0 == id) {
                        sock = None;
                    }
                }
                Output::Send(_, d) => {
                    if let Some((_, s)) = &mut sock {
                        let _ = s.write_all(&d);
                    }
                }
                Output::Route(ch, n, a) => {
                    let n = n.to_string();
                    if let Some(s) = stale.get_mut(&(ch as u8)) {
                        s.remove(&n);
                    }
                    let t = roas.entry(ch as u8).or_default();
                    if a.is_some() {
                        t.insert(n);
                    } else {
                        t.remove(&n);
                    }
                }
                Output::Channel(ch, ChannelOp::RefreshBegin) => {
                    let t = roas.entry(ch as u8).or_default().clone();
                    stale.insert(ch as u8, t);
                }
                Output::Channel(ch, _) => {
                    let gone = stale.remove(&(ch as u8)).unwrap_or_default();
                    let t = roas.entry(ch as u8).or_default();
                    gone.iter().for_each(|n| {
                        t.remove(n);
                    });
                }
            }
        }
        if let Some((id, s)) = &mut sock {
            let id = *id;
            match s.read(&mut buf) {
                Ok(0) => {
                    sock = None;
                    c.closed(now, id, "");
                }
                Ok(n) => {
                    c.recv(now, id, &buf[..n]);
                    continue;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => {
                    sock = None;
                    c.closed(now, id, &e.to_string());
                }
            }
        }
        if c.next_timeout().is_some_and(|t| t <= now) {
            c.timeout(now, false);
        }
        while let Ok(l) = cmds.try_recv() {
            match l.as_str() {
                "dump" => {
                    let all: Vec<&str> = roas.values().flatten().map(|s| s.as_str()).collect();
                    let tmp = format!("{}.tmp", args[3]);
                    std::fs::write(&tmp, all.join("\n")).unwrap();
                    std::fs::rename(tmp, &args[3]).unwrap();
                }
                "show" => {
                    println!("{}", c.status());
                    c.show(now, &mut |n, l| println!("{n}-{l}"));
                }
                _ => return,
            }
        }
        std::thread::sleep(Duration::from_millis(3));
    }
}
