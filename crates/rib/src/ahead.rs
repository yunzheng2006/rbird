//! 收下了、还没往分片送的 ROA。
//!
//! 首次灌表时读得比进表快:读一条就等它进表的话,后面的 ROA 还在套接字里,路由已经过滤完了。
//! 所以先读、先生效(见 [`crate::roa`]),进表放在后面。排的次序就是收到的次序,对通道的操作也排在里头。

use rbird_core::*;
use std::collections::VecDeque;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// 一段最多这么多条。一段用一个标记,生效、送完都按段算。
pub(crate) const CHUNK: usize = 16 * 1024;

/// 排着的一条占多少字节。
pub(crate) const COST: usize = size_of::<Packed>();
/// 每一步(一段、一次操作)另外顶多少条:内存是小头,分片做一次操作、提前生效一段都比一条费事得多。
/// 来源不等我们查询就能连着报"整个重来",一次只花几十字节,只按条数算的话上限形同虚设。
const STEP: usize = 64;

/// 进了表才管用的(撤销、操作、没能提前生效的新增)最多压这么久就该开始送。只是开始:来源不停的话,
/// 排在后面的还要更晚。
pub(crate) const HOLD: Duration = Duration::from_millis(500);
/// 前头全是已经生效的新增时放宽到这么久:早送没有好处,反而和读抢同一个核,后面的 ROA 生效得更晚。
/// 代价:`show` 里的条数、经 pipe 转出去的会晚到;比 ROA 先收下的路由当时判的是"没有 ROA",要等进了表
/// 才重判,也跟着晚。平常是读完要多久就晚多久,来源一直不停地发时最多晚这么久。
const LAST: Duration = Duration::from_secs(10);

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
    at: Instant,
    /// 里头进了表才管用的,最早的一条什么时候来的。
    need: Option<Instant>,
    items: Vec<Packed>,
    /// 前多少条已经看过要不要提前生效。
    seen: u32,
    /// 提前生效过的,是哪一轮。
    pub round: Option<u64>,
}
impl Chunk {
    /// 还没提前生效的新增。
    pub fn fresh(&mut self) -> Vec<Net> {
        let from = std::mem::replace(&mut self.seen, self.items.len() as u32);
        let new = self.items[from as usize..].iter().filter(|p| p.on);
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
    fn need(&self) -> Option<Instant> {
        match self {
            Step::Chunk(c) => c.need,
            Step::Op(_, at) => Some(*at),
        }
    }
    /// 最晚什么时候该开始送。
    pub fn due(&self) -> Instant {
        match self {
            Step::Chunk(c) => c.need.map_or(c.at + LAST, |t| (t + HOLD).min(c.at + LAST)),
            Step::Op(_, at) => *at + HOLD,
        }
    }
}

#[derive(Default)]
pub(crate) struct Ahead {
    q: VecDeque<Step>,
    len: usize,
    /// 各段空着的格子。
    spare: usize,
    /// 进了表才管用的,最早在第几步。
    need: Option<usize>,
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
    /// 最晚什么时候该开始送。
    pub fn due(&self) -> Option<Instant> {
        let need = self.need.and_then(|i| self.q.get(i)).map(Step::due);
        self.q.front().map(Step::due).into_iter().chain(need).min()
    }
    /// 放不进来(不是 ROA)就退回。
    pub fn push(&mut self, u: RouteUpdate) -> Result<(), RouteUpdate> {
        self.push_at(u, Instant::now)
    }
    /// `now` 用到才问:多数条目只是接在一段后面。
    fn push_at(&mut self, u: RouteUpdate, now: impl Fn() -> Instant) -> Result<(), RouteUpdate> {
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
        let on = p.on;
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
                at: now(),
                need: None,
                items: vec![p],
                seen: 0,
                round: None,
            })),
        }
        if let (false, Some(Step::Chunk(c))) = (on, self.q.back_mut()) {
            if c.need.is_none() {
                c.need = Some(now());
                self.need.get_or_insert(self.q.len() - 1);
            }
        }
        Ok(())
    }
    pub fn push_op(&mut self, op: ChannelOp) {
        self.push_op_at(op, Instant::now());
    }
    fn push_op_at(&mut self, op: ChannelOp, now: Instant) {
        self.len += 1;
        self.q.push_back(Step::Op(op, now));
        self.need.get_or_insert(self.q.len() - 1);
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
        self.need = match self.need {
            // 轮到它了才往后找下一个:每一步总共只看一遍
            Some(0) => self.q.iter().position(|s| s.need().is_some()),
            n => n.map(|i| i - 1),
        };
        if self.q.is_empty() {
            // 攒过很多步的,别一直占着
            self.q.shrink_to(64);
        }
        Some(s)
    }
    /// 从第几步起还没看过要不要提前生效。
    fn unseen_from(&self) -> usize {
        let done = |s: &Step| matches!(s, Step::Chunk(c) if c.seen as usize == c.items.len());
        self.q.iter().rposition(done).map_or(0, |i| i + 1)
    }
    /// 还没提前生效的那几段,从早到晚。它们总在队尾。
    pub fn unseen(&mut self) -> impl Iterator<Item = &mut Chunk> {
        let from = self.unseen_from();
        self.q.range_mut(from..).filter_map(|s| match s {
            Step::Chunk(c) => Some(c),
            Step::Op(..) => None,
        })
    }
    /// 新来的不能提前生效:要进了表才管用。
    pub fn not_early(&mut self) {
        for i in self.unseen_from()..self.q.len() {
            if let Some(Step::Chunk(c)) = self.q.get_mut(i) {
                if !c.fresh().is_empty() {
                    c.need = Some(c.at);
                    self.need = Some(self.need.map_or(i, |n| n.min(i)));
                }
            }
        }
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

    /// 到期时刻是顺手记的:随便怎么进、出,都和从头扫一遍算出来的一样。
    #[test]
    fn due_matches_a_full_scan() {
        let src = RouteSrc {
            proto: ProtoId(1),
            private: 0,
            global: 1,
        };
        let a = Arc::new(RouteAttrs::new(RtsSource::Rpki, Dest::None, 100));
        let (mut q, mut seed, mut hit) = (Ahead::default(), 1u32, [0; 4]);
        let mut now = Instant::now();
        for k in 0..200_000u32 {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let dice = seed >> 16 & 63;
            // 两步之间最多隔半秒多,一段能拖上好几秒
            now += Duration::from_millis((seed >> 22 & 511).into());
            match dice {
                0 => q.push_op_at(ChannelOp::RefreshBegin, now),
                1 => q.not_early(),
                2..=9 => q.unseen().for_each(|c| drop(c.fresh())),
                10..=11 => drop(q.pop()),
                _ => {
                    let net = Net::Roa4 {
                        prefix: Prefix4::new((k << 8).into(), 24).unwrap(),
                        max_len: 24,
                        asn: 1,
                    };
                    // 偶尔换来源,就另起一段
                    let src = RouteSrc {
                        global: k / 40,
                        ..src
                    };
                    let attrs = (dice != 14).then(|| a.clone());
                    let u = RouteUpdate { net, src, attrs };
                    assert!(q.push_at(u, || now).is_ok());
                }
            }
            if k % 5000 == 0 {
                while q.pop().is_some() {}
            }
            assert_eq!(q.need, q.q.iter().position(|s| s.need().is_some()));
            // 照定义从头算
            let due = q.q.iter().flat_map(|s| match s {
                Step::Chunk(c) => [Some(c.at + LAST), c.need.map(|t| t + HOLD)],
                Step::Op(_, t) => [Some(*t + HOLD), None],
            });
            assert_eq!(q.due(), due.flatten().min(), "{k}");
            // 撤销来得太晚,先到的是整段的时限
            let first = q.q.front();
            hit[3] += first.is_some_and(|s| {
                matches!(s, Step::Chunk(c) if c.need.is_some_and(|t| t + HOLD > c.at + LAST))
            }) as u32;
            hit[match (q.is_empty(), q.need) {
                (true, _) => 0,
                (_, None) => 1,
                _ => 2,
            }] += 1;
        }
        assert!(hit.iter().all(|n| *n > 0), "{hit:?}");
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
