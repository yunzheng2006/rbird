//! 沿用以前的解码结果。
//!
//! 真实的更新流里属性反复出现(路由来回翻动):记最近 256 份能认出将近一半,4096 份约七成。
//! 按报文里的原始字节认,认出来就给回**同一份** `Arc`:既省掉解析,后面按指针沿用结果的各处
//! (过滤器、导出时改写属性)也才认得出来。
//!
//! 只记完全正常的:出过错、记过日志的都不记。结果还取决于会话状态,由会话在变化时清空。

use crate::af::Af;

use rbird_bgp_types::attr::{EXT_LEN, MP_REACH, MP_UNREACH};
use rbird_bgp_types::util;
use rbird_core::attrs::RouteAttrs;
use std::sync::Arc;

/// 每个会话一张,每份连属性约几百字节。路由表那边也只记这么多,再多后面接不上,白占内存。
const SLOTS: usize = 256;
/// 太长的不记,免得白占内存。
const MAX_KEY: usize = 512;

/// 一条只发布一个地址族的更新,拆成"属性"和"前缀"。
pub struct Split<'a> {
    pub unreach: &'a [u8],
    pub nlri: &'a [u8],
}

#[derive(Debug)]
struct Entry {
    hash: u64,
    key: Vec<u8>,
    af: Af,
    attrs: Arc<RouteAttrs>,
}

#[derive(Default, Debug)]
pub struct Seen {
    slots: Vec<Option<Box<Entry>>>,
    /// 当前这条的键和哈希。
    key: Vec<u8>,
    hash: u64,
}

fn be16(d: &[u8], at: usize) -> Option<usize> {
    let b = d.get(at..at + 2)?;
    Some(u16::from_be_bytes([b[0], b[1]]) as usize)
}

impl Seen {
    pub fn clear(&mut self) {
        self.slots.clear();
    }

    /// 拆开报文体并算好键。格式不对、带 `MP_UNREACH`、两处都有或都没有前缀的返回 `None`,走正常解析。
    pub fn split<'a>(&mut self, body: &'a [u8]) -> Option<Split<'a>> {
        let wl = be16(body, 0)?;
        let unreach = body.get(2..2 + wl)?;
        let al = be16(body, 2 + wl)?;
        let attrs = body.get(4 + wl..4 + wl + al)?;
        let ip = &body[4 + wl + al..];
        // (起点, 头长, 总长)
        let mut mp: Option<(usize, usize, usize)> = None;
        let mut at = 0;
        while at < attrs.len() {
            let (flags, ty) = (attrs[at], *attrs.get(at + 1)?);
            let (len, h) = if flags & EXT_LEN != 0 {
                (be16(attrs, at + 2)?, 4)
            } else {
                (*attrs.get(at + 2)? as usize, 3)
            };
            let end = at + h + len;
            if end > attrs.len() || ty == MP_UNREACH || ty == MP_REACH && mp.is_some() {
                return None;
            }
            if ty == MP_REACH {
                mp = Some((at, h, h + len));
            }
            at = end;
        }
        let k = &mut self.key;
        k.clear();
        let nlri = match mp {
            None => {
                k.push(0);
                k.extend_from_slice(attrs);
                ip
            }
            Some((at, h, all)) => {
                let m = &attrs[at + h..at + all];
                // 地址族 3 字节、下一跳长度、下一跳、保留字节
                let cut = 5 + *m.get(3)? as usize;
                let (head, nlri) = (m.get(..cut)?, &m[cut..]);
                if !ip.is_empty() {
                    return None;
                }
                // 前缀和随它变的长度不算在内;各段多长要算,否则不同的拆法会拼出同样的字节
                k.extend_from_slice(&[1, attrs[at] & !EXT_LEN]);
                k.extend_from_slice(&(at as u16).to_be_bytes());
                k.extend_from_slice(&(cut as u16).to_be_bytes());
                k.extend_from_slice(&attrs[..at]);
                k.extend_from_slice(head);
                k.extend_from_slice(&attrs[at + all..]);
                nlri
            }
        };
        if nlri.is_empty() || k.len() > MAX_KEY {
            return None;
        }
        self.hash = util::hash(&k[..]);
        Some(Split { unreach, nlri })
    }

    /// 刚拆开的这条以前解析过没有。
    pub fn get(&self) -> Option<(Af, Arc<RouteAttrs>)> {
        let e = self.slots.get(self.hash as usize % SLOTS)?.as_ref()?;
        (e.hash == self.hash && e.key == self.key).then(|| (e.af, e.attrs.clone()))
    }

    /// 记下刚拆开的这条的结果。
    pub fn put(&mut self, af: Af, attrs: Arc<RouteAttrs>) {
        if self.slots.is_empty() {
            self.slots.resize_with(SLOTS, || None);
        }
        let s = &mut self.slots[self.hash as usize % SLOTS];
        match s {
            // 盒子和键的内存接着用
            Some(e) => {
                e.key.clone_from(&self.key);
                (e.hash, e.af, e.attrs) = (self.hash, af, attrs);
            }
            None => {
                *s = Some(Box::new(Entry {
                    hash: self.hash,
                    key: self.key.clone(),
                    af,
                    attrs,
                }))
            }
        }
    }
}
