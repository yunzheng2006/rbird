//! RTR 报文编解码(参照 `proto/rpki/packets.c`)。

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const HEADER: usize = 8;

pub const SERIAL_NOTIFY: u8 = 0;
pub const SERIAL_QUERY: u8 = 1;
pub const RESET_QUERY: u8 = 2;
pub const CACHE_RESPONSE: u8 = 3;
pub const IPV4_PREFIX: u8 = 4;
pub const IPV6_PREFIX: u8 = 6;
pub const END_OF_DATA: u8 = 7;
pub const CACHE_RESET: u8 = 8;
pub const ROUTER_KEY: u8 = 9;
pub const ERROR: u8 = 10;
pub const ASPA: u8 = 11;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u16)]
pub enum ErrorCode {
    Corrupt = 0,
    UnsupportedVersion = 4,
    UnsupportedType = 5,
}

fn error_name(c: u16) -> &'static str {
    match c {
        0 => "Corrupt-Data",
        1 => "Internal-Error",
        2 => "No-Data-Available",
        3 => "Invalid-Request",
        4 => "Unsupported-Protocol-Version",
        5 => "Unsupported-PDU-Type",
        6 => "Withdrawal-Of-Unknown-Record",
        7 => "Duplicate-Announcement",
        32 => "PDU-Too-Big",
        _ => "Unknown error type",
    }
}

pub fn type_name(t: u8) -> &'static str {
    match t {
        SERIAL_NOTIFY => "Serial Notify",
        SERIAL_QUERY => "Serial Query",
        RESET_QUERY => "Reset Query",
        CACHE_RESPONSE => "Cache Response",
        IPV4_PREFIX => "IPv4 Prefix",
        5 => "Reserved",
        IPV6_PREFIX => "IPv6 Prefix",
        END_OF_DATA => "End of Data",
        CACHE_RESET => "Cache Reset",
        ROUTER_KEY => "Router Key",
        ERROR => "Error",
        ASPA => "ASPA",
        _ => "Undefined packet type",
    }
}

/// 某版本下这种报文至少多长;该版本没有这种报文时返回 `None`。
pub fn min_len(ty: u8, ver: u8) -> Option<usize> {
    Some(match ty {
        SERIAL_NOTIFY | SERIAL_QUERY => 12,
        RESET_QUERY | CACHE_RESPONSE | CACHE_RESET | 5 => 8,
        IPV4_PREFIX => 20,
        IPV6_PREFIX => 32,
        END_OF_DATA => {
            if ver >= 1 {
                24
            } else {
                12
            }
        }
        ROUTER_KEY if ver >= 1 => 8,
        ERROR => 16,
        ASPA if ver >= 2 => 12,
        _ => return None,
    })
}

/// 报文头里的长度;头不全返回 `None`。
pub fn length(d: &[u8]) -> Option<usize> {
    let h = d.first_chunk::<HEADER>()?;
    usize::try_from(u32::from_be_bytes([h[4], h[5], h[6], h[7]])).ok()
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Pdu<'a> {
    SerialNotify {
        session: u16,
        serial: u32,
    },
    SerialQuery {
        session: u16,
        serial: u32,
    },
    ResetQuery,
    CacheResponse {
        session: u16,
    },
    Prefix {
        add: bool,
        ip: IpAddr,
        len: u8,
        max_len: u8,
        asn: u32,
    },
    /// 版本 1 起带刷新、重试、过期三个时间。
    EndOfData {
        session: u16,
        serial: u32,
        timers: Option<[u32; 3]>,
    },
    CacheReset,
    RouterKey,
    Error {
        code: u16,
        pdu: &'a [u8],
        text: &'a [u8],
    },
    Aspa {
        add: bool,
        customer: u32,
        /// 提供者,每个 4 字节,网络序;不足 4 字节的零头不看。
        providers: &'a [u8],
    },
}

/// ASPA 报文里的提供者。
pub fn asns(b: &[u8]) -> impl Iterator<Item = u32> + '_ {
    b.as_chunks::<4>().0.iter().map(|c| u32::from_be_bytes(*c))
}

fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    d.get(at..at + 4)?.try_into().ok().map(u32::from_be_bytes)
}

impl<'a> Pdu<'a> {
    /// 解析一条完整的报文。长度应当先用 [`min_len`] 查过;不认识的返回 `None`。
    pub fn decode(d: &'a [u8]) -> Option<Self> {
        let h = d.first_chunk::<HEADER>()?;
        let hdr = u16::from_be_bytes([h[2], h[3]]);
        let prefix = |ip: IpAddr, at: usize| {
            Some(Pdu::Prefix {
                add: d[8] & 1 != 0,
                ip,
                len: d[9],
                max_len: d[10],
                asn: u32_at(d, at)?,
            })
        };
        Some(match h[1] {
            SERIAL_NOTIFY => Pdu::SerialNotify {
                session: hdr,
                serial: u32_at(d, 8)?,
            },
            SERIAL_QUERY => Pdu::SerialQuery {
                session: hdr,
                serial: u32_at(d, 8)?,
            },
            RESET_QUERY => Pdu::ResetQuery,
            CACHE_RESPONSE => Pdu::CacheResponse { session: hdr },
            IPV4_PREFIX => return prefix(Ipv4Addr::from(u32_at(d, 12)?).into(), 16),
            IPV6_PREFIX => {
                let b: [u8; 16] = d.get(12..28)?.try_into().ok()?;
                return prefix(Ipv6Addr::from(b).into(), 28);
            }
            END_OF_DATA => Pdu::EndOfData {
                session: hdr,
                serial: u32_at(d, 8)?,
                timers: if h[0] >= 1 {
                    Some([u32_at(d, 12)?, u32_at(d, 16)?, u32_at(d, 20)?])
                } else {
                    None
                },
            },
            CACHE_RESET => Pdu::CacheReset,
            ROUTER_KEY => Pdu::RouterKey,
            ERROR => {
                // 里面两个长度不可信:对不上就当没有附带内容
                let n = u32_at(d, 8)? as usize;
                let pdu = n.checked_add(12).and_then(|e| d.get(12..e));
                let text = pdu.and_then(|p| {
                    let at = 12 + p.len();
                    let m = u32_at(d, at)? as usize;
                    d.get(at + 4..(at + 4).checked_add(m)?)
                });
                Pdu::Error {
                    code: hdr,
                    pdu: pdu.unwrap_or(&[]),
                    text: text.unwrap_or(&[]),
                }
            }
            ASPA => Pdu::Aspa {
                add: h[2] & 1 != 0,
                customer: u32_at(d, 8)?,
                providers: d.get(12..)?,
            },
            _ => return None,
        })
    }

    pub fn encode(&self, ver: u8) -> Vec<u8> {
        let (ty, hdr) = match self {
            Pdu::SerialNotify { session, .. } => (SERIAL_NOTIFY, *session),
            Pdu::SerialQuery { session, .. } => (SERIAL_QUERY, *session),
            Pdu::ResetQuery => (RESET_QUERY, 0),
            Pdu::CacheResponse { session } => (CACHE_RESPONSE, *session),
            Pdu::Prefix { ip, .. } if ip.is_ipv4() => (IPV4_PREFIX, 0),
            Pdu::Prefix { .. } => (IPV6_PREFIX, 0),
            Pdu::EndOfData { session, .. } => (END_OF_DATA, *session),
            Pdu::CacheReset => (CACHE_RESET, 0),
            Pdu::RouterKey => (ROUTER_KEY, 0),
            Pdu::Error { code, .. } => (ERROR, *code),
            // 标志在第三个字节
            Pdu::Aspa { add, .. } => (ASPA, (*add as u16) << 8),
        };
        let mut o = vec![ver, ty];
        o.extend_from_slice(&hdr.to_be_bytes());
        o.extend_from_slice(&[0; 4]);
        match self {
            Pdu::SerialNotify { serial, .. } | Pdu::SerialQuery { serial, .. } => {
                o.extend_from_slice(&serial.to_be_bytes())
            }
            Pdu::Prefix {
                add,
                ip,
                len,
                max_len,
                asn,
            } => {
                o.extend_from_slice(&[*add as u8, *len, *max_len, 0]);
                match ip {
                    IpAddr::V4(a) => o.extend_from_slice(&a.octets()),
                    IpAddr::V6(a) => o.extend_from_slice(&a.octets()),
                }
                o.extend_from_slice(&asn.to_be_bytes());
            }
            Pdu::EndOfData { serial, timers, .. } => {
                o.extend_from_slice(&serial.to_be_bytes());
                for t in timers.iter().flatten() {
                    o.extend_from_slice(&t.to_be_bytes());
                }
            }
            Pdu::Error { pdu, text, .. } => {
                o.extend_from_slice(&(pdu.len() as u32).to_be_bytes());
                o.extend_from_slice(pdu);
                // BIRD 把结尾的 0 也算进文字长度
                let n = if text.is_empty() { 0 } else { text.len() + 1 };
                o.extend_from_slice(&(n as u32).to_be_bytes());
                o.extend_from_slice(text);
                if n > 0 {
                    o.push(0);
                }
            }
            Pdu::Aspa {
                customer,
                providers,
                ..
            } => {
                o.extend_from_slice(&customer.to_be_bytes());
                o.extend_from_slice(providers);
            }
            _ => {}
        }
        let n = o.len() as u32;
        o[4..8].copy_from_slice(&n.to_be_bytes());
        o
    }

    pub fn name(&self) -> &'static str {
        type_name(match self {
            Pdu::SerialNotify { .. } => SERIAL_NOTIFY,
            Pdu::SerialQuery { .. } => SERIAL_QUERY,
            Pdu::ResetQuery => RESET_QUERY,
            Pdu::CacheResponse { .. } => CACHE_RESPONSE,
            Pdu::Prefix { ip, .. } if ip.is_ipv4() => IPV4_PREFIX,
            Pdu::Prefix { .. } => IPV6_PREFIX,
            Pdu::EndOfData { .. } => END_OF_DATA,
            Pdu::CacheReset => CACHE_RESET,
            Pdu::RouterKey => ROUTER_KEY,
            Pdu::Error { .. } => ERROR,
            Pdu::Aspa { .. } => ASPA,
        })
    }
}

/// 日志里括号中的明细(`rpki_log_packet()`)。
impl fmt::Display for Pdu<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Pdu::SerialNotify { session, serial } | Pdu::SerialQuery { session, serial } => {
                write!(f, "(session id: {session}, serial number: {serial})")
            }
            Pdu::EndOfData {
                session,
                serial,
                timers,
            } => {
                write!(f, "(session id: {session}, serial number: {serial}")?;
                if let Some([a, b, c]) = timers {
                    write!(f, ", refresh: {a}s, retry: {b}s, expire: {c}s")?;
                }
                f.write_str(")")
            }
            Pdu::CacheResponse { session } => write!(f, "(session id: {session})"),
            Pdu::Prefix {
                ip,
                len,
                max_len,
                asn,
                ..
            } => write!(f, "({ip}/{len}-{max_len} AS{asn})"),
            Pdu::RouterKey => f.write_str("(ignored)"),
            Pdu::Error { code, text, .. } => {
                write!(f, "({}", error_name(*code))?;
                if !text.is_empty() {
                    let t: Vec<u8> = text.iter().take(200).map(|c| (*c).max(b' ')).collect();
                    write!(f, ": '{}'", String::from_utf8_lossy(&t).trim_end())?;
                }
                f.write_str(")")
            }
            Pdu::Aspa {
                customer,
                providers,
                ..
            } => {
                let mut s = format!("{customer} transit");
                for (i, p) in asns(providers).enumerate() {
                    if i == 0 {
                        s = format!("{customer} (providers");
                    }
                    let end = if (i + 1) * 4 + 4 > providers.len() {
                        ')'
                    } else {
                        ','
                    };
                    s += &format!(" {p}{end}");
                    // BIRD 的缓冲区 256 字节,写不下时末尾盖上这一句
                    if s.len() > 255 {
                        s.truncate(240);
                        s += "... <too long>)";
                        break;
                    }
                }
                f.write_str(&s)
            }
            _ => Ok(()),
        }
    }
}
