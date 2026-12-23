//! 把 `gen` 造的路由经 BGP 发给一个真实的路由守护进程,量它的内存用:
//! `bgp_feed <监听地址> <AS> <来源编号 0..3> <v4 前缀数> <v6 前缀数>`。
//! 等对方来连,建一个 iBGP 会话,发完全部路由、维持 keepalive。
mod gen;
use gen::*;
use rbird_core::*;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener};

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![0xff; 16];
    m.extend((body.len() as u16 + 19).to_be_bytes());
    m.push(kind);
    m.extend(body);
    m
}
fn attr(out: &mut Vec<u8>, flags: u8, code: u8, v: &[u8]) {
    out.extend([flags | 0x10, code]);
    out.extend((v.len() as u16).to_be_bytes());
    out.extend(v);
}
fn nlri(out: &mut Vec<u8>, n: &Net) {
    let (l, b) = match n {
        Net::Ip4(p) => (p.plen(), p.addr().octets().to_vec()),
        Net::Ip6(p) => (p.plen(), p.addr().octets().to_vec()),
        _ => return,
    };
    out.push(l);
    out.extend(&b[..l.div_ceil(8) as usize]);
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let local: IpAddr = a[0].parse().unwrap();
    let asn: u32 = a[1].parse().unwrap();
    let (peer, n4, n6): (u32, u64, u64) = (
        a[2].parse().unwrap(),
        a[3].parse().unwrap(),
        a[4].parse().unwrap(),
    );
    let (mut s, _) = TcpListener::bind((local, 179)).unwrap().accept().unwrap();
    let id = match local {
        IpAddr::V4(a) => a.octets(),
        IpAddr::V6(_) => [192, 0, 2, 99],
    };
    let mut open = vec![4];
    open.extend((asn.min(23456) as u16).to_be_bytes());
    if asn < 65536 {
        open[1..3].copy_from_slice(&(asn as u16).to_be_bytes());
    }
    open.extend(600u16.to_be_bytes());
    open.extend(id);
    let mut caps = vec![1, 4, 0, 1, 0, 1, 1, 4, 0, 2, 0, 1, 65, 4];
    caps.extend(asn.to_be_bytes());
    open.extend([caps.len() as u8 + 2, 2, caps.len() as u8]);
    open.extend(caps);
    s.write_all(&message(1, &open)).unwrap();
    s.write_all(&message(4, &[])).unwrap();
    // 对方发来的一律读掉
    let mut r = s.try_clone().unwrap();
    std::thread::spawn(move || {
        let mut b = [0; 65536];
        while matches!(r.read(&mut b), Ok(n) if n > 0) {}
        eprintln!("来源 {peer}:对端断开");
        std::process::exit(1);
    });
    std::thread::sleep(std::time::Duration::from_secs(1));
    let mut out = std::io::BufWriter::with_capacity(1 << 16, s);
    let mut routes = 0;
    for (n, v6) in [(n4, false), (n6, true)] {
        for g in (0..n / GROUP).filter(|g| has(peer, *g)) {
            let at = attrs(peer, g, v6, None);
            let mut w = Vec::new();
            let mut list = Vec::new();
            for i in g * GROUP..(g + 1) * GROUP {
                nlri(&mut list, &if v6 { prefix6(i) } else { prefix4(i) });
                routes += 1;
            }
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
                    AttrRef::NextHop(IpAddr::V4(a), _) => attr(&mut w, f, c, &a.octets()),
                    AttrRef::NextHop(IpAddr::V6(a), _) => {
                        let mut b = vec![0, 2, 1, 16];
                        b.extend(a.octets());
                        b.push(0);
                        b.extend(&list);
                        attr(&mut w, 0x80, 14, &b);
                    }
                    _ => {}
                }
            }
            let mut body = vec![0, 0];
            body.extend((w.len() as u16).to_be_bytes());
            body.extend(w);
            if !v6 {
                body.extend(&list);
            }
            out.write_all(&message(2, &body)).unwrap();
        }
    }
    out.flush().unwrap();
    println!("来源 {peer}:发完 {routes} 条");
    loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
        out.write_all(&message(4, &[])).unwrap();
        out.flush().unwrap();
    }
}
