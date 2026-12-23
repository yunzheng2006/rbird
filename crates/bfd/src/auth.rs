//! 口令与报文认证码,BFD 与 OSPF 共用。对照 bird 的 `nest/password.c`、`lib/mac.c`。

use blake2::digest::consts::{U16, U32};
use blake2::digest::{Digest, Mac};
use hmac::Hmac;

/// 算法编号与 bird 的 `ALG_*` 相同。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Alg {
    Md5 = 0x01,
    Sha1 = 0x02,
    Sha224 = 0x03,
    Sha256 = 0x04,
    Sha384 = 0x05,
    Sha512 = 0x06,
    Blake2s128 = 0x07,
    Blake2s256 = 0x08,
    Blake2b256 = 0x09,
    Blake2b512 = 0x0a,
    HmacMd5 = 0x11,
    HmacSha1 = 0x12,
    HmacSha224 = 0x13,
    HmacSha256 = 0x14,
    HmacSha384 = 0x15,
    HmacSha512 = 0x16,
}

/// 最长的认证码。
pub const MAX_MAC: usize = 64;

impl Alg {
    pub fn mac_len(self) -> usize {
        match self {
            Alg::Md5 | Alg::HmacMd5 | Alg::Blake2s128 => 16,
            Alg::Sha1 | Alg::HmacSha1 => 20,
            Alg::Sha224 | Alg::HmacSha224 => 28,
            Alg::Sha256 | Alg::HmacSha256 | Alg::Blake2s256 | Alg::Blake2b256 => 32,
            Alg::Sha384 | Alg::HmacSha384 => 48,
            Alg::Sha512 | Alg::HmacSha512 | Alg::Blake2b512 => 64,
        }
    }

    pub fn is_hmac(self) -> bool {
        self as u8 >= 0x10
    }

    /// 算出认证码写进 `out` 的前 [`Alg::mac_len`] 字节。不分配内存。
    ///
    /// 普通散列算法不使用 `key`(调用方已把口令拼进 `data`),与 bird 的 `nrmh_*` 一致。
    pub fn compute(self, key: &[u8], data: &[u8], out: &mut [u8; MAX_MAC]) {
        let n = self.mac_len();
        fn h<D: Digest>(data: &[u8], out: &mut [u8]) {
            out.copy_from_slice(&D::digest(data));
        }
        macro_rules! mac {
            ($t:ty) => {{
                // 这些算法接受的密钥长度见 bird 的 mac_table;配置检查已挡住过长的 Blake2 密钥
                if let Ok(mut m) = <$t as Mac>::new_from_slice(key) {
                    m.update(data);
                    out[..n].copy_from_slice(&m.finalize().into_bytes());
                }
            }};
        }
        let o = &mut out[..n];
        match self {
            Alg::Md5 => h::<md5::Md5>(data, o),
            Alg::Sha1 => h::<sha1::Sha1>(data, o),
            Alg::Sha224 => h::<sha2::Sha224>(data, o),
            Alg::Sha256 => h::<sha2::Sha256>(data, o),
            Alg::Sha384 => h::<sha2::Sha384>(data, o),
            Alg::Sha512 => h::<sha2::Sha512>(data, o),
            Alg::Blake2s128 => mac!(blake2::Blake2sMac<U16>),
            Alg::Blake2s256 => mac!(blake2::Blake2sMac<U32>),
            Alg::Blake2b256 => mac!(blake2::Blake2bMac<U32>),
            Alg::Blake2b512 => mac!(blake2::Blake2bMac512),
            Alg::HmacMd5 => mac!(Hmac<md5::Md5>),
            Alg::HmacSha1 => mac!(Hmac<sha1::Sha1>),
            Alg::HmacSha224 => mac!(Hmac<sha2::Sha224>),
            Alg::HmacSha256 => mac!(Hmac<sha2::Sha256>),
            Alg::HmacSha384 => mac!(Hmac<sha2::Sha384>),
            Alg::HmacSha512 => mac!(Hmac<sha2::Sha512>),
        }
    }
}

/// 比较时间与内容无关,避免按字节试出认证码。
pub fn mac_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// 一条 `password`。时间是墙上时间的微秒数(UNIX 纪元)。
#[derive(Clone, PartialEq, Eq)]
pub struct Password {
    pub password: Vec<u8>,
    pub id: u8,
    /// OSPF 必填(配置层按 v2 → MD5、v3 → HMAC-SHA256 补默认值);BFD 不用这一项。
    pub alg: Option<Alg>,
    pub accept_from: i64,
    pub accept_to: i64,
    pub generate_from: i64,
    pub generate_to: i64,
}

impl std::fmt::Debug for Password {
    /// 口令不得进日志。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Password(id {}, alg {:?})", self.id, self.alg)
    }
}

impl Password {
    pub fn new(id: u8, password: impl Into<Vec<u8>>, alg: Option<Alg>) -> Self {
        Password {
            password: password.into(),
            id,
            alg,
            accept_from: 0,
            accept_to: i64::MAX,
            generate_from: 0,
            generate_to: i64::MAX,
        }
    }

    /// 等价于 C 的 `strncpy(out, password, out.len())`:遇 0 停,不足补 0。
    pub fn strncpy(&self, out: &mut [u8]) {
        let n = self.password.iter().take_while(|b| **b != 0).count();
        for (i, o) in out.iter_mut().enumerate() {
            *o = if i < n { self.password[i] } else { 0 };
        }
    }
}

/// 选发送用的口令。`first_fit` 取第一个有效的,否则取开始时间最晚的。
pub fn find(list: &[Password], wall: i64, first_fit: bool) -> Option<&Password> {
    let mut best: Option<&Password> = None;
    for p in list {
        if p.generate_from < wall && p.generate_to > wall {
            if first_fit {
                return Some(p);
            }
            if best.is_none_or(|b| b.generate_from < p.generate_from) {
                best = Some(p);
            }
        }
    }
    best
}

/// 按报文里的编号选接收用的口令。
pub fn find_by_id(list: &[Password], wall: i64, id: u32) -> Option<&Password> {
    list.iter()
        .find(|p| p.id as u32 == id && p.accept_from <= wall && wall < p.accept_to)
}

pub fn max_mac_len(list: &[Password]) -> usize {
    list.iter()
        .filter_map(|p| p.alg.map(Alg::mac_len))
        .max()
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(alg: Alg, key: &[u8], data: &[u8]) -> String {
        let mut o = [0; MAX_MAC];
        alg.compute(key, data, &mut o);
        o[..alg.mac_len()]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    #[test]
    fn known_vectors() {
        assert_eq!(
            hex(Alg::Md5, b"", b"abc"),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            hex(Alg::HmacSha256, b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex(Alg::HmacMd5, b"Jefe", b"what do ya want for nothing?"),
            "750c783e6ab0b503eaa86e310a5db738"
        );
    }

    #[test]
    fn selection_follows_bird() {
        let mut a = Password::new(1, "a", None);
        let mut b = Password::new(2, "b", None);
        a.generate_from = 10;
        b.generate_from = 20;
        let l = [a, b];
        assert_eq!(find(&l, 15, false).unwrap().id, 1);
        assert_eq!(find(&l, 25, false).unwrap().id, 2);
        assert_eq!(find(&l, 25, true).unwrap().id, 1);
        assert!(find(&l, 5, false).is_none());
        assert_eq!(find_by_id(&l, 5, 2).unwrap().id, 2);
    }
}
