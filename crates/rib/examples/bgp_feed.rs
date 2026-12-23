//! 测速用的 BGP 对端:等被测方来连,建一个会话,然后听标准输入的命令。
//!
//! `bgp_feed <监听地址> <AS> <来源编号> <v4 前缀数> <v6 前缀数> [v4 下一跳] [v6 下一跳]`
//!
//! 命令一行一个,做完回一行:
//! - `announce` / `withdraw`:发(撤)全部路由。报文事先编好,发送不占多少时间。
//! - `count`:对方眼下给我宣告着多少条(v4 v6),以及收到最后一条更新距今多少毫秒。
//! - `drop`:断开会话,等对方重连。
//!
//! 来源编号 0..3 决定属性(本地优先级 100 + 编号);每个来源都带全部前缀。
mod gen;
use gen::*;
use rbird_core::*;
use std::collections::HashSet;
use std::io::{BufRead, Read, Write};
use std::net::{IpAddr, Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn message(out: &mut Vec<u8>, kind: u8, body: &[u8]) {
    out.extend([0xff; 16]);
    out.extend((body.len() as u16 + 19).to_be_bytes());
    out.push(kind);
    out.extend(body);
}
fn attr(out: &mut Vec<u8>, flags: u8, code: u8, v: &[u8]) {
    out.extend([flags | 0x10, code]);
    out.extend((v.len() as u16).to_be_bytes());
    out.extend(v);
}
fn nlri(out: &mut Vec<u8>, n: &Net) {
    match n {
        Net::Ip4(p) => {
            out.push(p.plen());
            out.extend(&p.addr().octets()[..p.plen().div_ceil(8) as usize]);
        }
        Net::Ip6(p) => {
            out.push(p.plen());
            out.extend(&p.addr().octets()[..p.plen().div_ceil(8) as usize]);
        }
        _ => {}
    }
}

/// 编好的(宣告, 撤销)报文流。
fn encode(peer: u32, n4: u64, n6: u64, nh: [IpAddr; 2]) -> (Vec<u8>, Vec<u8>) {
    let (mut up, mut down) = (Vec::new(), Vec::new());
    for (n, v6) in [(n4, false), (n6, true)] {
        for g in 0..n / GROUP {
            let at = attrs(peer, g, v6, None);
            let mut list = Vec::new();
            for i in g * GROUP..(g + 1) * GROUP {
                nlri(&mut list, &if v6 { prefix6(i) } else { prefix4(i) });
            }
            let mut w = Vec::new();
            for e in at.ext.iter() {
                let (f, c) = (e.flags.wire(), e.code.id());
                match e.value {
                    AttrRef::U32(v) if c == 1 => attr(&mut w, f, c, &[v as u8]),
                    AttrRef::U32(v) => attr(&mut w, f, c, &v.to_be_bytes()),
                    AttrRef::AsPath(b) => attr(&mut w, f, c, b),
                    AttrRef::Clist(l) => {
                        let b: Vec<u8> = l.iter().flat_map(|x| x.to_be_bytes()).collect();
                        attr(&mut w, f, c, &b);
                    }
                    AttrRef::NextHop(..) => match nh[v6 as usize] {
                        IpAddr::V4(a) => attr(&mut w, f, c, &a.octets()),
                        IpAddr::V6(a) => {
                            let mut b = vec![0, 2, 1, 16];
                            b.extend(a.octets());
                            b.push(0);
                            b.extend(&list);
                            attr(&mut w, 0x80, 14, &b);
                        }
                    },
                    _ => {}
                }
            }
            let mut body = vec![0, 0];
            body.extend((w.len() as u16).to_be_bytes());
            body.extend(w);
            if !v6 {
                body.extend(&list);
            }
            message(&mut up, 2, &body);
            let mut body = Vec::new();
            if v6 {
                let mut b = vec![0, 2, 1];
                b.extend(&list);
                let mut w = Vec::new();
                attr(&mut w, 0x80, 15, &b);
                body.extend([0, 0]);
                body.extend((w.len() as u16).to_be_bytes());
                body.extend(w);
            } else {
                body.extend((list.len() as u16).to_be_bytes());
                body.extend(&list);
                body.extend([0, 0]);
            }
            message(&mut down, 2, &body);
        }
    }
    (up, down)
}

struct Seen {
    nets: [HashSet<Vec<u8>>; 2],
    last: Instant,
}

/// 一串 NLRI。格式不对就停:对端是被测方,只求不崩。
fn each(mut b: &[u8], mut f: impl FnMut(&[u8])) {
    while let Some(l) = b.first() {
        let n = 1 + l.div_ceil(8) as usize;
        let Some(x) = b.get(..n) else { return };
        f(x);
        b = &b[n..];
    }
}

fn update(s: &mut Seen, b: &[u8]) -> Option<()> {
    let u16_at =
        |b: &[u8], i: usize| Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize);
    s.last = Instant::now();
    let w = u16_at(b, 0)?;
    each(b.get(2..2 + w)?, |x| {
        s.nets[0].remove(x);
    });
    let b = b.get(2 + w..)?;
    let a = u16_at(b, 0)?;
    each(b.get(2 + a..)?, |x| {
        s.nets[0].insert(x.to_vec());
    });
    let mut at = b.get(2..2 + a)?;
    while at.len() > 3 {
        let (h, l) = if at[0] & 0x10 != 0 {
            (4, u16_at(at, 2)?)
        } else {
            (3, at[2] as usize)
        };
        let v = at.get(h..h + l)?;
        match at[1] {
            14 => each(v.get(4 + *v.get(3)? as usize + 1..)?, |x| {
                s.nets[1].insert(x.to_vec());
            }),
            15 => each(v.get(3..)?, |x| {
                s.nets[1].remove(x);
            }),
            _ => {}
        }
        at = &at[h + l..];
    }
    Some(())
}

fn reader(mut r: TcpStream, seen: Arc<Mutex<Seen>>) {
    let mut h = [0; 19];
    while r.read_exact(&mut h).is_ok() {
        let mut b = vec![0; (u16::from_be_bytes([h[16], h[17]]) as usize).saturating_sub(19)];
        if r.read_exact(&mut b).is_err() {
            break;
        }
        match h[18] {
            2 => {
                update(&mut seen.lock().unwrap(), &b);
            }
            3 => eprintln!("对端发来通知 {b:?}"),
            _ => {}
        }
    }
    let _ = r.shutdown(Shutdown::Both);
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let local: IpAddr = a[0].parse().unwrap();
    let asn: u32 = a[1].parse().unwrap();
    let num = |i: usize| a[i].parse::<u64>().unwrap();
    let nh = |i: usize, d: &str| a.get(i).map_or(d, |s| s).parse().unwrap();
    let nh = [nh(5, "198.51.100.1"), nh(6, "2001:db8::1")];
    let (up, down) = encode(num(2) as u32, num(3), num(4), nh);
    let listener = TcpListener::bind((local, 179)).unwrap();

    let mut open = vec![4];
    open.extend((asn.min(23456) as u16).to_be_bytes());
    open.extend(0u16.to_be_bytes()); // 不设保持时间,免得干扰
    open.extend(match local {
        IpAddr::V4(a) => a.octets(),
        IpAddr::V6(_) => [192, 0, 2, 99],
    });
    let mut caps = vec![1, 4, 0, 1, 0, 1, 1, 4, 0, 2, 0, 1, 65, 4];
    caps.extend(asn.to_be_bytes());
    open.extend([caps.len() as u8 + 2, 2, caps.len() as u8]);
    open.extend(caps);

    let conn: Arc<Mutex<Option<TcpStream>>> = Arc::default();
    let seen = Arc::new(Mutex::new(Seen {
        nets: Default::default(),
        last: Instant::now(),
    }));
    let (c2, s2) = (conn.clone(), seen.clone());
    std::thread::spawn(move || {
        for s in listener.incoming() {
            let Ok(mut s) = s else { continue };
            let mut m = Vec::new();
            message(&mut m, 1, &open);
            message(&mut m, 4, &[]);
            if s.write_all(&m).is_err() {
                continue;
            }
            s2.lock().unwrap().nets = Default::default();
            *c2.lock().unwrap() = s.try_clone().ok();
            println!("connected");
            let s3 = s2.clone();
            std::thread::spawn(move || reader(s, s3));
        }
    });
    println!("ready");
    for l in std::io::stdin().lock().lines() {
        let l = l.unwrap();
        let get = || {
            conn.lock()
                .unwrap()
                .as_ref()
                .and_then(|c| c.try_clone().ok())
        };
        match l.trim() {
            "announce" | "withdraw" => {
                let b = if l.trim() == "announce" { &up } else { &down };
                let t = Instant::now();
                let ok = get().is_some_and(|mut c| c.write_all(b).is_ok());
                println!("sent {ok} {}", t.elapsed().as_millis());
            }
            "count" => {
                let s = seen.lock().unwrap();
                let (a, b) = (s.nets[0].len(), s.nets[1].len());
                println!("count {a} {b} {}", s.last.elapsed().as_millis());
            }
            "drop" => {
                if let Some(c) = conn.lock().unwrap().take() {
                    let _ = c.shutdown(Shutdown::Both);
                }
                println!("dropped");
            }
            _ => println!("?"),
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
