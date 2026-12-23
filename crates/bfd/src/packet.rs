//! BFD 控制报文的编码、解析与认证。对照 `proto/bfd/packets.c`。

use crate::auth::{self, mac_eq, Alg, MAX_MAC};
use crate::config::{AuthType, IfaceOptions};

pub const CONTROL_PORT: u16 = 3784;
pub const MULTIHOP_PORT: u16 = 4784;
pub(crate) const BASE_LEN: usize = 24;
/// 报文最长字节数,也是接收缓冲应有的大小。
pub const MAX_LEN: usize = 64;

pub(crate) const F_POLL: u8 = 1 << 5;
pub(crate) const F_FINAL: u8 = 1 << 4;
pub(crate) const F_AP: u8 = 1 << 2;
pub(crate) const F_DEMAND: u8 = 1 << 1;
pub(crate) const F_MULTIPOINT: u8 = 1;

/// 固定大小的报文,收发都不需要堆内存。
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Packet {
    len: u8,
    buf: [u8; MAX_LEN],
}

impl Packet {
    pub fn bytes(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }
    /// 超过 [`MAX_LEN`] 的部分丢掉,与 bird 的接收缓冲一致。
    pub(crate) fn copy(d: &[u8]) -> Self {
        let n = d.len().min(MAX_LEN);
        let mut buf = [0; MAX_LEN];
        buf[..n].copy_from_slice(&d[..n]);
        Packet { len: n as u8, buf }
    }
}

impl std::fmt::Debug for Packet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Packet({} bytes)", self.len)
    }
}

/// 控制报文的固定部分。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) struct Ctl {
    pub diag: u8,
    pub state: u8,
    pub flags: u8,
    pub mult: u8,
    pub snd_id: u32,
    pub rcv_id: u32,
    pub min_tx: u32,
    pub min_rx: u32,
}

fn be32(b: &[u8], o: usize) -> u32 {
    match b.get(o..o + 4) {
        Some(&[a, b, c, d]) => u32::from_be_bytes([a, b, c, d]),
        _ => 0,
    }
}

pub(crate) type Reject = (&'static str, u32);

/// 解析并做与会话无关的检查。成功时 `p` 的长度收缩为报文自称的长度。
pub(crate) fn parse(p: &mut Packet) -> Result<Ctl, Reject> {
    let len = p.len as usize;
    let b = &p.buf;
    if len < BASE_LEN {
        return Err(("too short", len as u32));
    }
    if b[0] >> 5 != 1 {
        return Err(("version mismatch", (b[0] >> 5) as u32));
    }
    let plen = b[3] as usize;
    if plen < BASE_LEN || plen > len {
        return Err(("length mismatch", plen as u32));
    }
    if b[2] == 0 {
        return Err(("invalid detect mult", 0));
    }
    let fl = b[1];
    if fl & F_MULTIPOINT != 0 || (fl & F_POLL != 0 && fl & F_FINAL != 0) {
        return Err(("invalid flags", fl as u32));
    }
    let c = Ctl {
        diag: b[0] & 0x1f,
        state: fl >> 6,
        flags: fl & 0x3f,
        mult: b[2],
        snd_id: be32(b, 4),
        rcv_id: be32(b, 8),
        min_tx: be32(b, 12),
        min_rx: be32(b, 16),
    };
    if c.snd_id == 0 {
        return Err(("invalid my discriminator", 0));
    }
    p.len = plen as u8;
    Ok(c)
}

pub(crate) fn encode(c: &Ctl) -> Packet {
    let mut b = [0u8; MAX_LEN];
    b[0] = 1 << 5 | c.diag;
    b[1] = c.state << 6 | c.flags;
    b[2] = c.mult;
    b[3] = BASE_LEN as u8;
    b[4..8].copy_from_slice(&c.snd_id.to_be_bytes());
    b[8..12].copy_from_slice(&c.rcv_id.to_be_bytes());
    b[12..16].copy_from_slice(&c.min_tx.to_be_bytes());
    b[16..20].copy_from_slice(&c.min_rx.to_be_bytes());
    Packet {
        len: BASE_LEN as u8,
        buf: b,
    }
}

/// 认证用的序号状态。
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Csn {
    pub rx: Option<u32>,
    pub tx: u32,
    pub tx_time: u32,
}

fn crypto(t: AuthType) -> Option<(Alg, bool)> {
    Some(match t {
        AuthType::KeyedMd5 => (Alg::Md5, false),
        AuthType::MeticulousKeyedMd5 => (Alg::Md5, true),
        AuthType::KeyedSha1 => (Alg::Sha1, false),
        AuthType::MeticulousKeyedSha1 => (Alg::Sha1, true),
        _ => return None,
    })
}

/// 附上认证段。没有可用口令时返回 `false`,报文照样发出(bird 也是)。
pub(crate) fn sign(p: &mut Packet, cf: &IfaceOptions, csn: &mut Csn, now: i64, wall: i64) -> bool {
    if cf.auth == AuthType::None {
        return true;
    }
    let Some(pass) = auth::find(&cf.passwords, wall, false) else {
        return false;
    };
    let o = BASE_LEN;
    p.buf[o] = cf.auth as u8;
    p.buf[o + 2] = pass.id;
    let alen = if let Some((alg, meticulous)) = crypto(cf.auth) {
        // 普通模式约每秒加一
        let t = (now as u64 >> 20) as u32;
        if t != csn.tx_time || meticulous {
            csn.tx = csn.tx.wrapping_add(1);
            csn.tx_time = t;
        }
        let h = alg.mac_len();
        p.buf[o + 4..o + 8].copy_from_slice(&csn.tx.to_be_bytes());
        pass.strncpy(&mut p.buf[o + 8..o + 8 + h]);
        8 + h
    } else {
        let n = pass.password.expose().len().min(16);
        p.buf[o + 3..o + 3 + n].copy_from_slice(&pass.password.expose()[..n]);
        3 + n
    };
    p.buf[o + 1] = alen as u8;
    p.buf[1] |= F_AP;
    p.len += alen as u8;
    p.buf[3] = p.len;
    if let Some((alg, _)) = crypto(cf.auth) {
        let mut m = [0; MAX_MAC];
        alg.compute(&[], &p.buf[..p.len as usize], &mut m);
        let h = alg.mac_len();
        p.buf[o + 8..o + 8 + h].copy_from_slice(&m[..h]);
    }
    true
}

/// 认证失败的原因;序号不对时两个值都要报。
pub(crate) enum AuthError {
    Plain(&'static str, u32),
    Csn { rcv: u32, old: u32 },
}

pub(crate) fn verify(
    p: &Packet,
    cf: &IfaceOptions,
    csn: &mut Csn,
    detect_mult: u8,
    wall: i64,
) -> Result<(), AuthError> {
    use AuthError::Plain;
    let b = p.bytes();
    let o = BASE_LEN;
    let mut t = 0;
    let mut alen = 0;
    if b[1] & F_AP != 0 {
        if b.len() < o + 2 || b.len() < o + b[o + 1] as usize {
            return Err(Plain("packet length mismatch", b.len() as u32));
        }
        t = b[o];
        alen = b[o + 1] as usize;
        if t == 0 {
            return Err(Plain("reserved authentication type", 0));
        }
    }
    if t != cf.auth as u8 {
        return Err(Plain("authentication method mismatch", t as u32));
    }
    if cf.auth == AuthType::None {
        return Ok(());
    }
    if let Some((alg, meticulous)) = crypto(cf.auth) {
        let h = alg.mac_len();
        if alen != 8 + h {
            return Err(Plain("wrong authentication length", alen as u32));
        }
        let id = b[o + 2] as u32;
        let pass = auth::find_by_id(&cf.passwords, wall, id)
            .ok_or(Plain("no suitable password found", id))?;
        let rcv = be32(b, o + 4);
        if let Some(old) = csn.rx {
            if rcv.wrapping_sub(old) > 3 * detect_mult as u32 || (meticulous && rcv == old) {
                return Err(AuthError::Csn { rcv, old });
            }
        }
        let mut c = *p;
        pass.strncpy(&mut c.buf[o + 8..o + 8 + h]);
        let mut m = [0; MAX_MAC];
        alg.compute(&[], c.bytes(), &mut m);
        if !mac_eq(&m[..h], &b[o + 8..o + 8 + h]) {
            return Err(Plain("wrong authentication code", id));
        }
        csn.rx = Some(rcv);
    } else {
        if alen < 3 {
            return Err(Plain("wrong authentication length", alen as u32));
        }
        let id = b[o + 2] as u32;
        let pass = auth::find_by_id(&cf.passwords, wall, id)
            .ok_or(Plain("no suitable password found", id))?;
        let n = pass.password.expose().len().min(16);
        if alen != 3 + n || !mac_eq(&b[o + 3..o + 3 + n], &pass.password.expose()[..n]) {
            return Err(Plain("wrong password", id));
        }
    }
    Ok(())
}

pub(crate) fn fmt_flags(f: u8) -> String {
    let mut s = String::new();
    if f & 0x3f != 0 {
        s.push(' ');
    }
    for (bit, c) in [(5, 'P'), (4, 'F'), (3, 'C'), (2, 'A'), (1, 'D'), (0, 'M')] {
        if f & 1 << bit != 0 {
            s.push(c);
        }
    }
    s
}
