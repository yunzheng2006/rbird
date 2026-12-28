//! ASPA 表的只读快照,给过滤器里的 `aspa_check()` 用。怎么发布、为什么分层,见 [`crate::roa`]。
//!
//! 和 ROA 不同,一条登记带着内容(提供者),同一个客户 AS 还可以有几个来源各登一份。所以按
//! (客户 AS, 来源)存:上层的盖掉底层同一来源的那份,不同来源的并着。

use rbird_core::*;
use std::sync::Arc;

const BUCKETS: usize = 256;

/// 一份登记是谁给的:从哪个通道进来、路由来源编号。
type Who = (ChannelId, u32);

/// 一份登记。
#[derive(Clone, PartialEq, Debug)]
pub(crate) struct AspaRec {
    asn: u32,
    who: Who,
    /// 从小到大、不重复:查的时候二分。显示用的是路由属性里原来的次序。
    providers: Arc<[u32]>,
}
impl AspaRec {
    /// 没带提供者属性的不算登记(BIRD 查表时跳过)。
    pub fn of(asn: u32, who: Who, a: &RouteAttrs) -> Option<Self> {
        let AttrRef::Clist(p) = a.ext.get(AttrCode::ASPA_PROVIDERS)? else {
            return None;
        };
        let mut p = p.to_vec();
        p.sort_unstable();
        p.dedup();
        let providers = p.into();
        Some(Self {
            asn,
            who,
            providers,
        })
    }
    /// 折合多少条 ROA,估内存用。
    pub fn weight(&self) -> usize {
        4 + self.providers.len() / 3
    }
    fn key(&self) -> (u32, Who) {
        (self.asn, self.who)
    }
}

/// 桶里按(客户 AS, 来源)排。改动只复制碰到的桶。
#[derive(Clone)]
pub(crate) struct AspaMap(Box<[Arc<Vec<AspaRec>>]>);
impl Default for AspaMap {
    fn default() -> Self {
        Self(vec![Arc::default(); BUCKETS].into())
    }
}
fn bucket(asn: u32) -> usize {
    (asn.wrapping_mul(0x9e37_79b1) >> 24) as usize
}
impl AspaMap {
    /// `asn` 的各份。
    fn of(&self, asn: u32) -> &[AspaRec] {
        let b = &self.0[bucket(asn)];
        let from = b.partition_point(|r| r.asn < asn);
        let n = b[from..].partition_point(|r| r.asn == asn);
        &b[from..from + n]
    }
    /// 放一份,盖掉同一来源原来的。
    pub fn put(&mut self, r: AspaRec) {
        let b = Arc::make_mut(&mut self.0[bucket(r.asn)]);
        match b.binary_search_by_key(&r.key(), AspaRec::key) {
            Ok(i) => b[i] = r,
            Err(i) => b.insert(i, r),
        }
    }
    /// `asn` 现在就是这几份。返回变没变。
    pub fn replace(&mut self, asn: u32, mut new: Vec<AspaRec>) -> bool {
        new.sort_by_key(AspaRec::key);
        if self.of(asn) == new {
            return false;
        }
        let b = Arc::make_mut(&mut self.0[bucket(asn)]);
        let from = b.partition_point(|r| r.asn < asn);
        let to = from + b[from..].partition_point(|r| r.asn == asn);
        b.splice(from..to, new);
        true
    }
    /// 这里有的,`o` 里都有,而且内容相同。
    pub fn within(&self, o: &Self) -> bool {
        self.0.iter().zip(&o.0).all(|(a, b)| {
            let has = |r: &AspaRec| {
                let i = b.binary_search_by_key(&r.key(), AspaRec::key);
                i.is_ok_and(|i| b[i] == *r)
            };
            Arc::ptr_eq(a, b) || a.iter().all(has)
        })
    }
}

/// 从新到旧的几层,合起来看。
pub(crate) struct AspaLayers<'a>(pub [Option<&'a AspaMap>; 3]);
impl AspaTable for AspaLayers<'_> {
    fn providers(&self, asn: u32, each: &mut dyn FnMut(&[u32])) -> bool {
        let mut any = false;
        let newer = |i: usize, who: Who| {
            let mut up = self.0[..i].iter().flatten();
            up.any(|m| m.of(asn).iter().any(|r| r.who == who))
        };
        for (i, m) in self.0.iter().enumerate() {
            for r in m.iter().flat_map(|m| m.of(asn)) {
                if !newer(i, r.who) {
                    any = true;
                    each(&r.providers);
                }
            }
        }
        any
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(asn: u32, ch: u32, p: &[u32]) -> AspaRec {
        AspaRec {
            asn,
            who: (ChannelId(ch), 1),
            providers: p.into(),
        }
    }
    fn all(l: [Option<&AspaMap>; 3], asn: u32) -> Option<Vec<u32>> {
        let mut v = Vec::new();
        let any = AspaLayers(l).providers(asn, &mut |p| v.extend_from_slice(p));
        v.sort();
        any.then_some(v)
    }

    #[test]
    fn sources_add_up_and_newer_layers_win() {
        let (mut base, mut old, mut now) =
            (AspaMap::default(), AspaMap::default(), AspaMap::default());
        assert!(base.replace(64500, vec![rec(64500, 2, &[3]), rec(64500, 1, &[1, 2])]));
        assert!(!base.replace(64500, vec![rec(64500, 1, &[1, 2]), rec(64500, 2, &[3])]));
        assert_eq!(all([None, None, Some(&base)], 64500), Some(vec![1, 2, 3]));
        assert_eq!(all([None, None, Some(&base)], 64501), None);
        // 来源 1 换了内容:旧的那份不再算,来源 2 的还在
        old.put(rec(64500, 1, &[7]));
        assert_eq!(
            all([None, Some(&old), Some(&base)], 64500),
            Some(vec![3, 7])
        );
        now.put(rec(64500, 1, &[]));
        assert_eq!(
            all([Some(&now), Some(&old), Some(&base)], 64500),
            Some(vec![3])
        );
        // 登记了、一个提供者也没有,和没登记不是一回事
        now.put(rec(64502, 1, &[]));
        assert_eq!(all([Some(&now), None, Some(&base)], 64502), Some(vec![]));

        assert!(!old.within(&base), "内容不同不算有");
        base.replace(64500, vec![rec(64500, 1, &[7])]);
        assert!(old.within(&base));
        assert!(base.replace(64500, vec![]));
        assert_eq!(all([None, None, Some(&base)], 64500), None);
    }

    /// 同一个桶里挤着别的客户 AS 时,增删只碰自己的。
    #[test]
    fn neighbours_in_a_bucket_are_left_alone() {
        let mut m = AspaMap::default();
        for a in 1..=4096 {
            m.put(rec(a, 1, &[a + 1]));
        }
        for a in (1..=4096).step_by(2) {
            assert!(m.replace(a, vec![]));
        }
        for a in 1..=4096 {
            let want = (a % 2 == 0).then(|| vec![a + 1]);
            assert_eq!(all([None, None, Some(&m)], a), want, "{a}");
        }
    }
}
