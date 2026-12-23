//! 报文头、OPEN、能力协商、错误文字(参照 `packets.c`)。

use crate::af::Af;
use crate::aspath::AS_TRANS;
use crate::config::*;
use crate::update::{be16, be32};

pub const HEADER_LEN: usize = 19;
pub const MAX_LEN: usize = 4096;
pub const MAX_EXT_LEN: usize = 65535;

pub const OPEN: u8 = 1;
pub const UPDATE: u8 = 2;
pub const NOTIFICATION: u8 = 3;
pub const KEEPALIVE: u8 = 4;
pub const ROUTE_REFRESH: u8 = 5;

pub const RR_REQUEST: u8 = 0;
pub const RR_BEGIN: u8 = 1;
pub const RR_END: u8 = 2;

/// 在 `at` 处补写报文头;报文体已经写在后面。
pub fn finish(o: &mut [u8], at: usize, ty: u8) {
    let len = (o.len() - at) as u16;
    if let Some(h) = o[at..].first_chunk_mut::<HEADER_LEN>() {
        h[..16].fill(0xff);
        h[16..18].copy_from_slice(&len.to_be_bytes());
        h[18] = ty;
    }
}

/// 一个地址族的能力。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AfCaps {
    pub af: Af,
    pub ready: bool,
    pub gr_able: bool,
    pub gr_af_flags: u8,
    pub llgr_able: bool,
    pub llgr_time: u32,
    pub llgr_flags: u8,
    pub ext_next_hop: bool,
    pub add_path: u8,
}
impl AfCaps {
    pub fn new(af: Af) -> Self {
        AfCaps {
            af,
            ready: false,
            gr_able: false,
            gr_af_flags: 0,
            llgr_able: false,
            llgr_time: 0,
            llgr_flags: 0,
            ext_next_hop: false,
            add_path: 0,
        }
    }
}

/// GR 能力公共标志里的"正在重启",以及各地址族标志里的"转发状态保留着"。
pub const GRF_RESTART: u8 = 0x80;
pub const GRF_FORWARDING: u8 = 0x80;

/// 一方在 OPEN 里宣布的能力。
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Caps {
    pub as4: Option<u32>,
    pub ext_messages: bool,
    pub route_refresh: bool,
    pub enhanced_refresh: bool,
    pub role: Option<u8>,
    pub gr_aware: bool,
    pub gr_flags: u8,
    pub gr_time: u16,
    pub llgr_aware: bool,
    pub hostname: Option<String>,
    /// 能力部分的总长;0 表示对方一个能力都没给。
    pub length: usize,
    pub afs: Vec<AfCaps>,
}

/// 对方最多宣布多少个地址族;再多的忽略,免得一条 OPEN 占很多内存和时间。
const MAX_AFS: usize = 256;

impl Caps {
    /// 某地址族的能力。没给过任何能力时按老式 BGP 处理:只有 IPv4 单播。
    pub fn af(&self, af: Af) -> AfCaps {
        if let Some(a) = self.afs.iter().find(|a| a.af == af) {
            return a.clone();
        }
        let ready = self.length == 0 && af == Af::IPV4;
        AfCaps {
            ready,
            ..AfCaps::new(af)
        }
    }
    fn get(&mut self, af: Af) -> Option<&mut AfCaps> {
        if let Some(i) = self.afs.iter().position(|a| a.af == af) {
            return Some(&mut self.afs[i]);
        }
        if self.afs.len() >= MAX_AFS {
            return None;
        }
        self.afs.push(AfCaps::new(af));
        self.afs.last_mut()
    }

    /// 本机要宣布的能力。
    pub fn local(cf: &BgpConfig, public_as: u32, hostname: &str, gr_recovery: bool) -> Self {
        if !cf.capabilities {
            return Caps::default();
        }
        let gr = cf.gr_mode != GrMode::Off;
        let mut c = Caps {
            as4: cf.enable_as4.then_some(public_as),
            ext_messages: cf.enable_extended_messages,
            route_refresh: cf.enable_refresh,
            enhanced_refresh: cf.enable_refresh && cf.enable_enhanced_refresh,
            role: cf.local_role.map(|r| r as u8),
            gr_aware: gr,
            gr_flags: if gr && gr_recovery { GRF_RESTART } else { 0 },
            gr_time: if gr { cf.gr_time as u16 } else { 0 },
            llgr_aware: cf.llgr() != GrMode::Off,
            hostname: (cf.enable_hostname && !hostname.is_empty()).then(|| hostname.to_string()),
            ..Default::default()
        };
        let fwd = if gr_recovery { GRF_FORWARDING } else { 0 };
        for ch in &cf.channels {
            let gr_able = ch.gr_able == Some(true);
            let llgr_able = ch.llgr_able == Some(true);
            c.afs.push(AfCaps {
                af: ch.af,
                ready: true,
                gr_able,
                gr_af_flags: if gr_able { fwd } else { 0 },
                llgr_able,
                llgr_time: if llgr_able {
                    ch.llgr_time.unwrap_or(0)
                } else {
                    0
                },
                llgr_flags: if llgr_able { fwd } else { 0 },
                ext_next_hop: ch.af.is_ipv4() && ch.ext_next_hop,
                add_path: ch.add_path,
            });
        }
        c.afs.sort_by_key(|a| a.af);
        c
    }

    fn write(&self) -> Vec<u8> {
        let mut o = vec![];
        let mut put = |code: u8, d: &[u8]| {
            o.extend_from_slice(&[code, d.len() as u8]);
            o.extend_from_slice(d);
        };
        let per_af = |pick: fn(&AfCaps) -> bool, f: fn(&AfCaps, &mut Vec<u8>)| {
            let mut d = vec![];
            self.afs
                .iter()
                .filter(|a| pick(a))
                .for_each(|a| f(a, &mut d));
            d
        };
        for a in self.afs.iter().filter(|a| a.ready) {
            let mut d = vec![];
            a.af.put4(0, &mut d);
            put(1, &d);
        }
        if self.route_refresh {
            put(2, &[]);
        }
        let d = per_af(
            |a| a.ext_next_hop,
            |a, d| {
                a.af.put4(0, d);
                d.extend_from_slice(&[0, 2]);
            },
        );
        if !d.is_empty() {
            put(5, &d);
        }
        if self.ext_messages {
            put(6, &[]);
        }
        if let Some(r) = self.role {
            put(9, &[r]);
        }
        if self.gr_aware {
            let t = self.gr_time.to_be_bytes();
            let mut d = vec![t[0] | self.gr_flags, t[1]];
            d.extend(per_af(
                |a| a.gr_able,
                |a, d| {
                    a.af.put3(d);
                    d.push(a.gr_af_flags);
                },
            ));
            put(64, &d);
        }
        if let Some(a) = self.as4 {
            put(65, &a.to_be_bytes());
        }
        let d = per_af(
            |a| a.add_path != 0,
            |a, d| {
                a.af.put3(d);
                d.push(a.add_path);
            },
        );
        if !d.is_empty() {
            put(69, &d);
        }
        if self.enhanced_refresh {
            put(70, &[]);
        }
        if self.llgr_aware {
            put(
                71,
                &per_af(
                    |a| a.llgr_able,
                    |a, d| {
                        a.af.put3(d);
                        d.push(a.llgr_flags);
                        d.extend_from_slice(&a.llgr_time.to_be_bytes()[1..]);
                    },
                ),
            );
        }
        if let Some(h) = &self.hostname {
            let h = &h.as_bytes()[..h.len().min(253)];
            let mut d = vec![h.len() as u8];
            d.extend_from_slice(h);
            d.push(0);
            put(73, &d);
        }
        o
    }

    /// 解析一段能力选项,可以多次调用。`Err` 是 OPEN 错误子码。
    fn read(&mut self, mut d: &[u8], log: &mut Vec<String>) -> Result<(), u8> {
        self.length += d.len();
        while !d.is_empty() {
            let len = *d.get(1).ok_or(0u8)? as usize;
            let v = d.get(2..2 + len).ok_or(0u8)?;
            let af4 = |x: &[u8]| Af::new(u16::from_be_bytes([x[0], x[1]]), x[3]);
            let af3 = |x: &[u8]| Af::new(u16::from_be_bytes([x[0], x[1]]), x[2]);
            let want = |c: bool| if c { Ok(()) } else { Err(0u8) };
            match d[0] {
                1 => {
                    want(len == 4)?;
                    if let Some(a) = self.get(af4(v)) {
                        a.ready = true;
                    }
                }
                2 => {
                    want(len == 0)?;
                    self.route_refresh = true;
                }
                5 => {
                    let (c, r) = v.as_chunks::<6>();
                    want(r.is_empty())?;
                    for x in c.iter().filter(|x| x[..2] == [0, 1] && x[4..] == [0, 2]) {
                        if let Some(a) = self.get(af4(x)) {
                            a.ext_next_hop = true;
                        }
                    }
                }
                6 => {
                    want(len == 0)?;
                    self.ext_messages = true;
                }
                9 => {
                    want(len == 1)?;
                    // 255 是保留值;多次给出不同的角色也算错
                    if v[0] == 255 || self.role.is_some_and(|r| r != v[0]) {
                        return Err(11);
                    }
                    self.role = Some(v[0]);
                }
                64 => {
                    want(len % 4 == 2)?;
                    // 出现多次时以最后一次为准
                    for a in &mut self.afs {
                        (a.gr_able, a.gr_af_flags) = (false, 0);
                    }
                    self.gr_aware = true;
                    self.gr_flags = v[0] & 0xf0;
                    self.gr_time = be16(v, 0).unwrap_or(0) & 0x0fff;
                    for x in v[2..].as_chunks::<4>().0 {
                        if let Some(a) = self.get(af3(x)) {
                            (a.gr_able, a.gr_af_flags) = (true, x[3]);
                        }
                    }
                }
                65 => {
                    want(len == 4)?;
                    self.as4 = be32(v, 0);
                }
                69 => {
                    let (c, r) = v.as_chunks::<4>();
                    want(r.is_empty())?;
                    if let Some(x) = c.iter().find(|x| !(1..=3).contains(&x[3])) {
                        // BIRD 说"忽略"但仍会记下这个值;超出范围的位对后面没有影响
                        log.push(format!(
                            "Got ADD-PATH capability with unknown value {}, ignoring",
                            x[3]
                        ));
                    }
                    for x in c {
                        if let Some(a) = self.get(af3(x)) {
                            a.add_path = x[3];
                        }
                    }
                }
                70 => {
                    want(len == 0)?;
                    self.enhanced_refresh = true;
                }
                71 => {
                    let (c, r) = v.as_chunks::<7>();
                    want(r.is_empty())?;
                    for a in &mut self.afs {
                        (a.llgr_able, a.llgr_flags, a.llgr_time) = (false, 0, 0);
                    }
                    self.llgr_aware = true;
                    for x in c {
                        if let Some(a) = self.get(af3(x)) {
                            a.llgr_able = true;
                            a.llgr_flags = x[3];
                            a.llgr_time = u32::from_be_bytes([0, x[4], x[5], x[6]]);
                        }
                    }
                }
                73 => {
                    let n = *v.first().ok_or(0u8)? as usize;
                    want(len >= 2 + n)?;
                    self.hostname = Some(clean_text(&v[1..1 + n]));
                }
                _ => {}
            }
            d = &d[2 + len..];
        }
        // LLGR 离开 GR 没有意义
        if !self.gr_aware && self.llgr_aware {
            self.llgr_aware = false;
            for a in &mut self.afs {
                (a.llgr_able, a.llgr_flags, a.llgr_time) = (false, 0, 0);
            }
        }
        Ok(())
    }
}

/// 对端给的文字:控制字符换成空格。
pub fn clean_text(d: &[u8]) -> String {
    let d: Vec<u8> = d.iter().map(|c| (*c).max(b' ')).collect();
    String::from_utf8_lossy(&d).into_owned()
}

/// 写 OPEN 的报文体。
pub fn put_open(o: &mut Vec<u8>, public_as: u32, hold: u32, id: u32, caps: Option<&mut Caps>) {
    let as2 = if public_as < 0xffff {
        public_as
    } else {
        AS_TRANS
    };
    o.push(4);
    o.extend_from_slice(&(as2 as u16).to_be_bytes());
    o.extend_from_slice(&(hold as u16).to_be_bytes());
    o.extend_from_slice(&id.to_be_bytes());
    let Some(caps) = caps else {
        o.push(0);
        return;
    };
    let c = caps.write();
    caps.length = c.len();
    if c.len() < 254 {
        o.extend_from_slice(&[c.len() as u8 + 2, 2, c.len() as u8]);
    } else {
        // RFC 9072 的加长写法
        o.extend_from_slice(&[255, 255]);
        o.extend_from_slice(&(c.len() as u16 + 3).to_be_bytes());
        o.push(2);
        o.extend_from_slice(&(c.len() as u16).to_be_bytes());
    }
    o.extend_from_slice(&c);
}

/// 要回给对端的错误:代码、子码、附带数据。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Error {
    pub code: u8,
    pub sub: u8,
    pub data: Vec<u8>,
    /// 数据只写进日志,不发给对端。
    pub log_only: bool,
}
impl Error {
    pub fn new(code: u8, sub: u8, data: &[u8]) -> Self {
        Error {
            code,
            sub,
            data: data.into(),
            log_only: false,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Open {
    pub asn: u16,
    pub hold: u16,
    pub id: u32,
    pub caps: Caps,
}

/// 解析 OPEN 的报文体。`use_caps` 为假(`capabilities off`)时跳过能力内容。
pub fn read_open(b: &[u8], use_caps: bool, log: &mut Vec<String>) -> Result<Open, Error> {
    let e = |sub| Error::new(2, sub, &[]);
    let &[ver, a0, a1, h0, h1, i0, i1, i2, i3, plen, ref rest @ ..] = b else {
        return Err(Error::new(
            1,
            2,
            &((b.len() + HEADER_LEN) as u16).to_be_bytes(),
        ));
    };
    if ver != 4 {
        // BIRD 按本机字节序把 4 写进去,这里照抄小端的结果
        return Err(Error::new(2, 1, &4u16.to_le_bytes()));
    }
    let mut caps = Caps::default();
    let ext = plen > 0 && rest.first() == Some(&255);
    let mut d = if ext {
        let n = be16(rest, 1).ok_or_else(|| e(0))? as usize;
        rest.get(3..3 + n)
    } else {
        rest.get(..plen as usize)
    }
    .ok_or_else(|| e(0))?;
    while !d.is_empty() {
        let (len, h) = if ext {
            (be16(d, 1).map(usize::from), 3)
        } else {
            (d.get(1).map(|l| *l as usize), 2)
        };
        let len = len.ok_or_else(|| e(0))?;
        let v = d.get(h..h + len).ok_or_else(|| e(0))?;
        if d[0] != 2 {
            return Err(Error::new(2, 4, &d[..h + len]));
        }
        if use_caps {
            caps.read(v, log).map_err(e)?;
        }
        d = &d[h + len..];
    }
    Ok(Open {
        asn: u16::from_be_bytes([a0, a1]),
        hold: u16::from_be_bytes([h0, h1]),
        id: u32::from_be_bytes([i0, i1, i2, i3]),
        caps,
    })
}

/// `bgp_error_dsc()`。
pub fn error_text(code: u8, sub: u8) -> String {
    let s = match (code, sub) {
        (1, 0) => "Invalid message header",
        (1, 1) => "Connection not synchronized",
        (1, 2) => "Bad message length",
        (1, 3) => "Bad message type",
        (2, 0) => "Invalid OPEN message",
        (2, 1) => "Unsupported version number",
        (2, 2) => "Bad peer AS",
        (2, 3) => "Bad BGP identifier",
        (2, 4) => "Unsupported optional parameter",
        (2, 5) => "Authentication failure",
        (2, 6) => "Unacceptable hold time",
        (2, 7) => "Required capability missing",
        (2, 8) => "No supported AFI/SAFI",
        (2, 11) => "Role mismatch",
        (3, 0) => "Invalid UPDATE message",
        (3, 1) => "Malformed attribute list",
        (3, 2) => "Unrecognized well-known attribute",
        (3, 3) => "Missing mandatory attribute",
        (3, 4) => "Invalid attribute flags",
        (3, 5) => "Invalid attribute length",
        (3, 6) => "Invalid ORIGIN attribute",
        (3, 7) => "AS routing loop",
        (3, 8) => "Invalid NEXT_HOP attribute",
        (3, 9) => "Optional attribute error",
        (3, 10) => "Invalid network field",
        (3, 11) => "Malformed AS_PATH",
        (4, 0) => "Hold timer expired",
        (5, 0) => "Finite state machine error",
        (5, 1) => "Unexpected message in OpenSent state",
        (5, 2) => "Unexpected message in OpenConfirm state",
        (5, 3) => "Unexpected message in Established state",
        (6, 0) => "Cease",
        (6, 1) => "Maximum number of prefixes reached",
        (6, 2) => "Administrative shutdown",
        (6, 3) => "Peer de-configured",
        (6, 4) => "Administrative reset",
        (6, 5) => "Connection rejected",
        (6, 6) => "Other configuration change",
        (6, 7) => "Connection collision resolution",
        (6, 8) => "Out of Resources",
        (7, 0) => "Invalid ROUTE-REFRESH message",
        (7, 1) => "Invalid ROUTE-REFRESH message length",
        (8, 0) => "Send hold timer expired",
        _ => return format!("Unknown error {code}.{sub}"),
    };
    s.to_string()
}

/// 错误日志里说明文字后面那段(`bgp_log_error()`)。
/// 第二个返回值是 RFC 9003 的关闭说明,要存起来给 `show protocols all`。
pub fn error_args(code: u8, sub: u8, d: &[u8]) -> (String, Option<String>) {
    if d.is_empty() {
        return (String::new(), None);
    }
    if code == 2 && (sub == 2 || sub == 6) {
        if let Some(v) = match d.len() {
            2 => be16(d, 0).map(u32::from),
            4 => be32(d, 0),
            _ => None,
        } {
            return (format!(": {v}"), None);
        }
    }
    if let (2, 11, &[r]) = (code, sub, d) {
        return (format!(" ({})", Role::name((r != 255).then_some(r))), None);
    }
    if code == 6 && (sub == 2 || sub == 4) {
        let n = d[0] as usize;
        if n == 0 {
            return (String::new(), None);
        }
        if let Some(t) = d.get(1..1 + n) {
            let t = clean_text(t);
            return (format!(": \"{t}\""), Some(t));
        }
    }
    let hex: String = d.iter().take(128).map(|b| format!("{b:02x}")).collect();
    (format!(": {hex}"), None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_round_trip() {
        let mut cf = crate::config::tests::base(64496, 64497);
        cf.gr_mode = GrMode::Able;
        cf.llgr_mode = Some(GrMode::Able);
        cf.enable_extended_messages = true;
        cf.enable_hostname = true;
        cf.local_role = Some(Role::Customer);
        cf.channels[0].add_path = 3;
        cf.channels[0].ext_next_hop = true;
        cf.finalize(&crate::config::tests::T).unwrap();
        let mut c = Caps::local(&cf, 65551, "r1", true);
        let mut o = vec![];
        put_open(&mut o, 65551, 240, 7, Some(&mut c));
        let r = read_open(&o, true, &mut vec![]).unwrap();
        assert_eq!((r.asn, r.hold, r.id), (23456, 240, 7));
        assert_eq!(r.caps, c);
    }

    #[test]
    fn long_capability_list_uses_extended_form() {
        let mut c = Caps {
            hostname: Some("h".repeat(250)),
            ..Default::default()
        };
        let mut o = vec![];
        put_open(&mut o, 1, 90, 7, Some(&mut c));
        assert_eq!(o[9..11], [255, 255]);
        assert_eq!(read_open(&o, true, &mut vec![]).unwrap().caps, c);
    }

    #[test]
    fn garbage_never_panics() {
        let mut r = crate::util::Rng::new(3);
        let caps = [1u8, 2, 5, 6, 9, 64, 65, 69, 70, 71, 73];
        for _ in 0..50000 {
            let mut b = vec![4, 0, 1, 0, 90, 1, 1, 1, 1];
            let mut p = vec![];
            for _ in 0..r.below(6) {
                p.push(caps[r.below(caps.len() as u64) as usize]);
                let n = r.below(16) as u8;
                p.push(n);
                let short = r.below(8) == 0;
                p.extend((0..n - u8::from(short && n > 0)).map(|_| r.next() as u8 % 5));
            }
            if r.below(4) == 0 {
                b.extend_from_slice(&[255, 255, 0, p.len() as u8 + 3, 2, 0, p.len() as u8]);
            } else {
                b.extend_from_slice(&[p.len() as u8 + 2, 2, p.len() as u8]);
            }
            b.extend(p);
            b.truncate(b.len() - r.below(3) as usize);
            let _ = read_open(&b, true, &mut vec![]);
            let _ = error_args(
                r.below(9) as u8,
                r.below(12) as u8,
                &b[..r.below(6) as usize],
            );
        }
    }
}
