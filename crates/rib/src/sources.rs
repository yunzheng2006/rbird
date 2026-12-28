//! 路由来源的登记:给每个(协议, 协议自己的编号)一个全局编号,没人用的定期收回。
//!
//! add-path 的对端可以不断换 path id,每个都是一个新来源:不收回,登记表会一直涨;编号只加不绕,32 位迟早用完,
//! 从头再来时撞上还在用的,两个来源就被当成同一个,路由互相顶掉。所以编号转圈用,跳过还占着的。
//!
//! 与 BIRD(`rt_get_source()`、`lib/idm.c`)相同的:编号从 1 开始,来源还有路由时不变,发 add-path 时就用它作
//! path id,没有路由的来源才收回。不同的:BIRD 的位图够用就不加大,收回的编号很快再用;这里转完一整圈才再用,
//! 排在队列里的旧更新、对端还没收到的撤销,碰不上同号的新来源。

use crate::sync::{lock, Mutex};
use rbird_core::*;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering::*};
use std::time::{Duration, Instant};

/// 几个限度。只有测试会改。
#[derive(Clone, Copy, Debug)]
pub struct SourceBounds {
    /// 最大的编号。
    pub max: u32,
    /// 登记的不到这么多就不清理。
    pub idle: usize,
    /// 各导入句柄扔掉缓存之后,再过多久才收回:还在队列里的更新要来得及用上。
    pub ttl: Duration,
    /// 两次清理至少隔多久。
    pub gap: Duration,
}
impl Default for SourceBounds {
    fn default() -> Self {
        Self {
            max: u32::MAX,
            idle: 4096,
            ttl: Duration::from_secs(60),
            gap: Duration::from_secs(10),
        }
    }
}

struct Entry {
    src: RouteSrc,
    /// 哪一次清理时发现闲着的;那之后没有人再来取过。
    idle: Option<Instant>,
}

#[derive(Default)]
struct Registry {
    by_key: HashMap<(ProtoId, u32), Entry>,
    /// 占着的编号,各有几处路由在用。登记着的都在里面,没有路由的是 0。
    refs: HashMap<u32, u32>,
    /// 上一个给出去的编号。
    last: u32,
    swept: Option<Instant>,
    bounds: SourceBounds,
}

#[derive(Default)]
pub(crate) struct Sources {
    reg: Mutex<Registry>,
    gen: AtomicU32,
}

impl Registry {
    /// 从上一个往后找第一个没占着的,到头再从 1 开始。
    fn number(&mut self) -> u32 {
        // 占着 n 个,连看 n + 1 个必有空的;四十亿个全占着,内存早就不够了
        for _ in 0..=self.refs.len() {
            self.last = match self.last < self.bounds.max {
                true => self.last + 1,
                false => 1,
            };
            if !self.refs.contains_key(&self.last) {
                break;
            }
        }
        self.last
    }

    /// 分两步:这一次发现闲着的先记下,让导入句柄扔掉缓存;满了 `ttl` 还没人来取的才收回。
    /// 直接收回的话,缓存着旧编号的导入句柄刚送出一条更新,接着取到新编号来撤,就撤不掉了。
    ///
    /// 返回真:有新发现闲着的。
    fn sweep(&mut self, now: Instant) -> bool {
        let Self {
            by_key,
            refs,
            bounds,
            ..
        } = self;
        let mut found = false;
        by_key.retain(|_, e| {
            if refs.get(&e.src.global).is_some_and(|n| *n > 0) {
                e.idle = None;
                return true;
            }
            match e.idle {
                Some(t) if now - t >= bounds.ttl => {
                    refs.remove(&e.src.global);
                    false
                }
                Some(_) => true,
                None => {
                    e.idle = Some(now);
                    found = true;
                    true
                }
            }
        });
        self.swept = Some(now);
        found
    }
}

impl Sources {
    /// 变了,各导入句柄就要扔掉自己的缓存。
    pub fn generation(&self) -> u32 {
        self.gen.load(Acquire)
    }
    pub fn get(&self, proto: ProtoId, private: u32) -> RouteSrc {
        let mut g = lock(&self.reg);
        let now = Instant::now();
        let due = g.swept.is_none_or(|t| now - t >= g.bounds.gap);
        if g.by_key.len() >= g.bounds.idle && due && g.sweep(now) {
            self.gen.fetch_add(1, Release);
        }
        if let Some(e) = g.by_key.get_mut(&(proto, private)) {
            e.idle = None;
            return e.src;
        }
        let global = g.number();
        let src = RouteSrc {
            proto,
            private,
            global,
        };
        g.refs.insert(global, 0);
        g.by_key.insert((proto, private), Entry { src, idle: None });
        src
    }
    pub fn hold(&self, s: RouteSrc) {
        let mut g = lock(&self.reg);
        *g.refs.entry(s.global).or_default() += 1;
        // 更新在队列里排得太久,登记已经收回了:放回去,不然撤的时候编号对不上
        let key = (s.proto, s.private);
        g.by_key.entry(key).or_insert(Entry { src: s, idle: None });
    }
    pub fn release(&self, s: RouteSrc) {
        let mut g = lock(&self.reg);
        let Some(n) = g.refs.get_mut(&s.global) else {
            return;
        };
        *n = n.saturating_sub(1);
        let unused = *n == 0;
        // 登记着的等清理;已经换了编号的,这一个就此空出来
        let key = (s.proto, s.private);
        if unused && g.by_key.get(&key).is_none_or(|e| e.src != s) {
            g.refs.remove(&s.global);
        }
    }
    pub fn set_bounds(&self, b: SourceBounds) {
        lock(&self.reg).bounds = b;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: ProtoId = ProtoId(1);
    fn tight(max: u32, ttl: Duration) -> Sources {
        let s = Sources::default();
        s.set_bounds(SourceBounds {
            max,
            idle: 8,
            ttl,
            gap: Duration::ZERO,
        });
        s
    }

    /// 转很多圈:给出去的从不与占着的相同,登记表不涨。
    #[test]
    fn numbers_go_round_and_skip_those_in_use() {
        let s = tight(50, Duration::ZERO);
        let take = |p| {
            let x = s.get(P, p);
            s.hold(x);
            x
        };
        let kept: Vec<_> = (1..=10).map(take).collect();
        let mut laps = 0;
        let mut last = 0;
        for p in 100..5_000 {
            let x = s.get(P, p);
            assert!((1..=50).contains(&x.global) && !kept.contains(&x), "{x:?}");
            laps += u32::from(x.global < last);
            last = x.global;
            s.hold(x);
            s.release(x);
        }
        assert!(laps > 50, "{laps}");
        for (p, k) in (1..).zip(&kept) {
            assert_eq!(s.get(P, p).global, k.global, "有路由的编号不变");
        }
        let g = lock(&s.reg);
        assert!(g.by_key.len() < 20 && g.refs.len() == g.by_key.len());
    }

    /// 闲着的先通知、再等,期间有人来取就留着。
    #[test]
    fn idle_ones_go_in_two_steps() {
        let s = tight(u32::MAX, Duration::from_millis(50));
        let a = s.get(P, 0);
        for p in 1..8 {
            s.get(P, p);
        }
        let before = s.generation();
        s.get(P, 8);
        assert_ne!(s.generation(), before, "发现闲着的就通知");
        assert_eq!(s.get(P, 0), a, "没到时候不收");
        std::thread::sleep(Duration::from_millis(60));
        s.get(P, 9);
        assert_eq!(lock(&s.reg).by_key.len(), 2, "取过的 0 和新来的");
        assert_eq!(s.get(P, 0), a);
    }

    /// 登记收回以后,排在队列里的更新才到:编号仍算占着,再取还是它。
    #[test]
    fn late_updates_keep_their_number() {
        let s = tight(u32::MAX, Duration::ZERO);
        let a = s.get(P, 0);
        for p in 1..20 {
            s.get(P, p);
        }
        assert!(!lock(&s.reg).refs.contains_key(&a.global));
        s.hold(a);
        assert_eq!(s.get(P, 0), a);
        s.release(a);
        // 已经换了编号的,旧的放手就空出来
        for p in 20..40 {
            s.get(P, p);
        }
        let b = s.get(P, 0);
        assert_ne!(a, b);
        s.hold(a);
        assert_eq!(s.get(P, 0), b);
        s.release(a);
        let g = lock(&s.reg);
        assert!(!g.refs.contains_key(&a.global) && g.refs.contains_key(&b.global));
    }
}
