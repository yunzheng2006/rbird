//! 收下了、还没往分片送的 ROA。
//!
//! 首次灌表时读得比进表快:读一条就等它进表的话,后面的 ROA 还在套接字里,路由已经过滤完了。
//! 所以先读、先生效(见 [`crate::roa`]),进表放在后面。排的次序就是收到的次序,对通道的操作也排在里头。

use rbird_core::*;
use std::collections::VecDeque;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Instant;

/// 一段最多这么多条。一段用一个标记,生效、送完都按段算。
pub(crate) const CHUNK: usize = 16 * 1024;

/// 排着的一条占多少字节。
pub(crate) const COST: usize = size_of::<Packed>();
/// 每一步(一段、一次操作)另外顶多少条:内存是小头,分片做一次操作、提前生效一段都比一条费事得多。
/// 来源不等我们查询就能连着报"整个重来",一次只花几十字节,只按条数算的话上限形同虚设。
const STEP: usize = 64;

/// 压紧的一条:首次灌表能攒上百万条,照收件箱里的样子放要占三四倍。IPv4 的地址放在 `lo`。
struct Packed {
    hi: u64,
    lo: u64,
    asn: u32,
    len: u8,
    max: u8,
    v6: bool,
    on: bool,
}

impl Packed {
    fn new(n: &Net, on: bool) -> Option<Self> {
        let (bits, len, max, asn, v6) = match *n {
            Net::Roa4 {
                prefix,
                max_len,
                asn,
            } => (prefix.bits() as u128, prefix.plen(), max_len, asn, false),
            Net::Roa6 {
                prefix,
                max_len,
                asn,
            } => (prefix.bits(), prefix.plen(), max_len, asn, true),
            _ => return None,
        };
        Some(Self {
            hi: (bits >> 64) as u64,
            lo: bits as u64,
            asn,
            len,
            max,
            v6,
            on,
        })
    }
    /// 主机位、长度放进来时就对,不会是 `None`。
    fn net(&self) -> Option<Net> {
        let (max_len, asn) = (self.max, self.asn);
        if self.v6 {
            let a = Ipv6Addr::from((self.hi as u128) << 64 | self.lo as u128);
            Prefix6::new(a, self.len).map(|prefix| Net::Roa6 {
                prefix,
                max_len,
                asn,
            })
        } else {
            Prefix4::new((self.lo as u32).into(), self.len).map(|prefix| Net::Roa4 {
                prefix,
                max_len,
                asn,
            })
        }
    }
}

/// 同一个来源、同一份属性的一段。
pub(crate) struct Chunk {
    src: RouteSrc,
    attrs: Option<Arc<RouteAttrs>>,
    /// 第一条什么时候来的。
    pub at: Instant,
    items: Vec<Packed>,
    /// 前多少条已经看过要不要提前生效。
    seen: usize,
    /// 提前生效过的,是哪一轮。
    pub round: Option<u64>,
}
impl Chunk {
    /// 还没提前生效的新增。
    pub fn fresh(&mut self) -> Vec<Net> {
        let from = std::mem::replace(&mut self.seen, self.items.len());
        let new = self.items[from..].iter().filter(|p| p.on);
        new.filter_map(Packed::net).collect()
    }
    pub fn updates(self) -> impl Iterator<Item = RouteUpdate> {
        let (src, attrs) = (self.src, self.attrs);
        self.items.into_iter().filter_map(move |p| {
            Some(RouteUpdate {
                net: p.net()?,
                src,
                attrs: if p.on { attrs.clone() } else { None },
            })
        })
    }
}

pub(crate) enum Step {
    Chunk(Chunk),
    Op(ChannelOp, Instant),
}
impl Step {
    pub fn at(&self) -> Instant {
        match self {
            Step::Chunk(c) => c.at,
            Step::Op(_, at) => *at,
        }
    }
}

#[derive(Default)]
pub(crate) struct Ahead {
    q: VecDeque<Step>,
    len: usize,
    /// 各段空着的格子。
    spare: usize,
}
impl Ahead {
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.q.is_empty()
    }
    /// 折合多少条,比上限、分批都用它:空着的格子也占内存,每一步另算。
    pub fn weight(&self) -> usize {
        self.len + self.spare + self.q.len() * STEP
    }
    /// 占多少内存。
    pub fn bytes(&self) -> usize {
        (self.len + self.spare) * COST + self.q.capacity() * size_of::<Step>()
    }
    /// 最早的一条什么时候来的。
    pub fn since(&self) -> Option<Instant> {
        self.q.front().map(Step::at)
    }
    /// 放不进来(不是 ROA)就退回。
    pub fn push(&mut self, u: RouteUpdate) -> Result<(), RouteUpdate> {
        let Some(p) = Packed::new(&u.net, u.attrs.is_some()) else {
            return Err(u);
        };
        let fits = |c: &Chunk| {
            let same = match (&c.attrs, &u.attrs) {
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => true,
            };
            same && c.src.global == u.src.global && c.items.len() < CHUNK
        };
        self.len += 1;
        match self.q.back_mut() {
            Some(Step::Chunk(c)) if fits(c) => {
                self.spare -= c.items.capacity() - c.items.len();
                c.items.push(p);
                self.spare += c.items.capacity() - c.items.len();
                if c.attrs.is_none() {
                    c.attrs = u.attrs;
                }
            }
            _ => self.q.push_back(Step::Chunk(Chunk {
                src: u.src,
                attrs: u.attrs,
                at: Instant::now(),
                items: vec![p],
                seen: 0,
                round: None,
            })),
        }
        Ok(())
    }
    pub fn push_op(&mut self, op: ChannelOp) {
        self.len += 1;
        self.q.push_back(Step::Op(op, Instant::now()));
    }
    pub fn pop(&mut self) -> Option<Step> {
        let s = self.q.pop_front()?;
        match &s {
            Step::Chunk(c) => {
                self.len -= c.items.len();
                self.spare -= c.items.capacity() - c.items.len();
            }
            Step::Op(..) => self.len -= 1,
        }
        if self.q.is_empty() {
            // 攒过很多步的,别一直占着
            self.q.shrink_to(64);
        }
        Some(s)
    }
    /// 还没提前生效的那几段,从早到晚。它们总在队尾。
    pub fn unseen(&mut self) -> impl Iterator<Item = &mut Chunk> {
        let new = |s: &Step| matches!(s, Step::Chunk(c) if c.seen == c.items.len());
        let from = self.q.iter().rposition(new).map_or(0, |i| i + 1);
        self.q.range_mut(from..).filter_map(|s| match s {
            Step::Chunk(c) => Some(c),
            Step::Op(..) => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 段切得再碎、夹多少操作,折合的条数和内存都跟着涨;取空了归零。
    #[test]
    fn small_steps_weigh_more() {
        let src = RouteSrc {
            proto: ProtoId(1),
            private: 0,
            global: 1,
        };
        let a = Arc::new(RouteAttrs::new(RtsSource::Rpki, Dest::None, 100));
        let one = |q: &mut Ahead, k: u32| {
            let net = Net::Roa4 {
                prefix: Prefix4::new((k << 8).into(), 24).unwrap(),
                max_len: 24,
                asn: 1,
            };
            let attrs = Some(a.clone());
            assert!(q.push(RouteUpdate { net, src, attrs }).is_ok());
        };
        // 折合的分量按这个大小定的:涨了要重新掂量 `STEP`
        println!("一步 {} 字节,一条 {COST}", size_of::<Step>());
        assert!(size_of::<Step>() <= 96, "{}", size_of::<Step>());
        const N: usize = 4 * CHUNK;
        let (mut solid, mut loose) = (Ahead::default(), Ahead::default());
        for k in 0..N as u32 {
            one(&mut solid, k);
            one(&mut loose, k);
            loose.push_op(ChannelOp::RefreshBegin);
        }
        assert_eq!((solid.len(), loose.len()), (N, 2 * N));
        assert!(solid.weight() < N + N / 8, "{}", solid.weight());
        assert!(solid.bytes() < N * COST * 9 / 8, "{}", solid.bytes());
        assert!(loose.weight() > 100 * N, "{}", loose.weight());
        assert!(loose.bytes() >= 2 * N * size_of::<Step>() + N * COST);
        for q in [&mut solid, &mut loose] {
            while q.pop().is_some() {}
            assert_eq!((q.len(), q.weight()), (0, 0));
            assert!(q.bytes() <= 128 * size_of::<Step>(), "{}", q.bytes());
        }
    }

    #[test]
    fn packs_and_unpacks() {
        assert_eq!(size_of::<Packed>(), 24);
        let p4 = |a: [u8; 4], l| Prefix4::new(a.into(), l).unwrap();
        let p6 = |a: &str, l| Prefix6::new(a.parse().unwrap(), l).unwrap();
        for n in [
            Net::Roa4 {
                prefix: p4([198, 51, 100, 0], 24),
                max_len: 25,
                asn: u32::MAX,
            },
            Net::Roa4 {
                prefix: Prefix4::DEFAULT,
                max_len: 0,
                asn: 0,
            },
            Net::Roa6 {
                prefix: p6("2001:db8::", 32),
                max_len: 48,
                asn: 64500,
            },
            Net::Roa6 {
                prefix: p6("2001:db8::1", 128),
                max_len: 128,
                asn: 1,
            },
        ] {
            assert_eq!(Packed::new(&n, true).and_then(|p| p.net()), Some(n));
        }
        assert!(Packed::new(&Net::Mpls(3), true).is_none());
    }
}
