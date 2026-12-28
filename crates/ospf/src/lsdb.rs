//! LSA 库,以及邻居的请求表 / 重传表。对照 `topology.c` 里的 `top_graph`。
//!
//! bird 用散列表加一条按插入次序的链表。这里:条目放在启动时预留好的数组里,另有两个有序索引
//! (按身份、按插入序号)。有序索引按小块增长,不会突然要一大块内存。

use crate::config::Limits;
use crate::lsa::*;
use rbird_core::time::BTime;
use rbird_core::Net;
use std::collections::BTreeMap;
use std::sync::Arc;

/// 对照 `LSA_M_*`。
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Mode {
    #[default]
    Basic,
    /// 引入的外部路由;每次完整下发都要重新出现。
    Export,
    /// 路由计算产生;每次计算都要重新出现。
    RtCalc,
    ExportStale,
    RtCalcStale,
}

#[derive(Clone, Debug)]
pub struct NextLsa {
    pub body: Arc<[u8]>,
    pub opts: u16,
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub key: Key,
    pub hdr: LsaHdr,
    /// `None`:已清空,只为记住序号与时间而留着。
    pub body: Option<Arc<[u8]>>,
    /// 推迟的新版本。
    pub next: Option<NextLsa>,
    pub init_age: u16,
    pub inst_time: Option<BTime>,
    /// 汇总 / 外部 LSA 对应的网段。
    pub nf: Option<Net>,
    /// 有多少个重传表、泛洪队列引用着它。
    pub ret_count: u32,
    pub mode: Mode,
    /// 平滑重启恢复期里收回来的自己的 LSA:没重新生成就要撤。
    pub gr_dirty: bool,
    /// 插入序号,单调递增,也是遍历次序。
    pub seq: u64,
    /// 上次路由计算的结果:到达时的距离。
    pub dist: Option<u32>,
}

impl Entry {
    pub fn maxage(&self) -> bool {
        self.hdr.age == MAXAGE
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LsaId(pub u32);

type Sort = (u32, u16, u32, u32);

#[derive(Debug)]
pub struct Lsdb {
    v2: bool,
    slots: Vec<Option<Entry>>,
    free: Vec<u32>,
    index: BTreeMap<Sort, u32>,
    order: BTreeMap<u64, u32>,
    seq: u64,
    pub bytes: usize,
    pub external: usize,
    pub external_bytes: usize,
}

impl Lsdb {
    pub fn new(v2: bool, l: &Limits) -> Self {
        Lsdb {
            v2,
            slots: Vec::with_capacity(l.reserve_lsas),
            free: Vec::with_capacity(l.reserve_lsas),
            index: BTreeMap::new(),
            order: BTreeMap::new(),
            seq: 0,
            bytes: 0,
            external: 0,
            external_bytes: 0,
        }
    }

    /// v2 查 Network-LSA 时不知道路由器号,v3 查 Router-LSA 时不知道 LSA 编号,
    /// 所以把未知的那一项放在最后。
    fn sort(&self, k: &Key) -> Sort {
        if self.v2 && k.ty == T_NET {
            (k.domain, k.ty, k.id, k.rt)
        } else {
            (k.domain, k.ty, k.rt, k.id)
        }
    }

    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn get(&self, i: LsaId) -> &Entry {
        self.slots[i.0 as usize].as_ref().expect("LSA 编号有效")
    }
    pub fn get_mut(&mut self, i: LsaId) -> &mut Entry {
        self.slots[i.0 as usize].as_mut().expect("LSA 编号有效")
    }

    /// 含已清空的条目。
    pub fn find_any(&self, k: &Key) -> Option<LsaId> {
        self.index.get(&self.sort(k)).map(|i| LsaId(*i))
    }
    pub fn find(&self, k: &Key) -> Option<LsaId> {
        self.find_any(k).filter(|i| self.get(*i).body.is_some())
    }

    /// v2:按编号(指定路由器的接口地址)找 Network-LSA。
    pub fn find_net2(&self, domain: u32, id: u32) -> Option<LsaId> {
        let r = (domain, T_NET, id, 0)..=(domain, T_NET, id, u32::MAX);
        self.index
            .range(r)
            .map(|(_, i)| LsaId(*i))
            .filter(|i| self.get(*i).body.is_some())
            .max_by_key(|i| self.get(*i).seq)
    }

    /// 某台路由器的各条 Router-LSA(v3 可以有几条)。
    pub fn router_lsas(&self, area: u32, rt: u32) -> impl Iterator<Item = &Entry> {
        let r = (area, T_RT, rt, 0)..=(area, T_RT, rt, u32::MAX);
        let l = self.index.range(r).map(|(_, i)| self.get(LsaId(*i)));
        l.filter(|e| e.body.is_some() && !e.maxage())
    }

    /// 找不到就建一个空条目,排在遍历次序的最后。
    pub fn get_or_insert(&mut self, k: &Key) -> LsaId {
        if let Some(i) = self.find_any(k) {
            return i;
        }
        self.seq += 1;
        let e = Entry {
            key: *k,
            hdr: LsaHdr {
                age: 0,
                type_raw: k.ty,
                id: k.id,
                rt: k.rt,
                sn: ZEROSEQ,
                checksum: 0,
                length: 0,
            },
            body: None,
            next: None,
            init_age: 0,
            inst_time: None,
            nf: None,
            ret_count: 0,
            mode: Mode::Basic,
            gr_dirty: false,
            seq: self.seq,
            dist: None,
        };
        let i = match self.free.pop() {
            Some(i) => {
                self.slots[i as usize] = Some(e);
                i
            }
            None => {
                self.slots.push(Some(e));
                self.slots.len() as u32 - 1
            }
        };
        self.index.insert(self.sort(k), i);
        self.order.insert(self.seq, i);
        if is_external(k.ty) {
            self.external += 1;
        }
        LsaId(i)
    }

    pub fn set_body(&mut self, i: LsaId, b: Option<Arc<[u8]>>) {
        let e = self.slots[i.0 as usize].as_mut().expect("LSA 编号有效");
        let new = b.as_ref().map_or(0, |b| b.len());
        let old = std::mem::replace(&mut e.body, b).map_or(0, |b| b.len());
        self.bytes = self.bytes + new - old;
        if is_external(e.key.ty) {
            self.external_bytes = self.external_bytes + new - old;
        }
    }

    pub fn remove(&mut self, i: LsaId) {
        self.set_body(i, None);
        let Some(e) = self.slots[i.0 as usize].take() else {
            return;
        };
        self.index.remove(&self.sort(&e.key));
        self.order.remove(&e.seq);
        if is_external(e.key.ty) {
            self.external -= 1;
        }
        self.free.push(i.0);
    }

    pub fn iter(&self) -> impl Iterator<Item = (LsaId, &Entry)> {
        self.order
            .values()
            .map(|i| (LsaId(*i), self.get(LsaId(*i))))
    }

    /// 序号不小于 `seq` 的第一条:可以边走边增删。
    pub fn next_from(&self, seq: u64) -> Option<LsaId> {
        self.order.range(seq..).next().map(|(_, i)| LsaId(*i))
    }

    /// 还能不能再收一条新的 LSA。
    pub fn has_room(&self, l: &Limits, ty: u16, len: usize) -> bool {
        self.len() < l.lsas
            && (!is_external(ty) || self.external < l.external_part(l.lsas))
            && self.fits(l, ty, len)
    }
    /// 已有的一条还能不能再大 `more` 字节;不变大的总可以。
    pub fn can_grow(&self, l: &Limits, ty: u16, more: usize) -> bool {
        more == 0 || self.fits(l, ty, more)
    }
    fn fits(&self, l: &Limits, ty: u16, more: usize) -> bool {
        self.bytes + more <= l.lsa_bytes
            && (!is_external(ty) || self.external_bytes + more <= l.external_part(l.lsa_bytes))
    }
}

/// 按插入次序排列、可按身份查找的一串 LSA 头。
#[derive(Debug, Default)]
pub struct LsaList {
    by_key: BTreeMap<Key, u64>,
    items: BTreeMap<u64, (Key, LsaHdr)>,
    seq: u64,
}

impl LsaList {
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn get(&self, k: &Key) -> Option<&LsaHdr> {
        self.items.get(self.by_key.get(k)?).map(|x| &x.1)
    }
    /// 放入或更新(次序不变);返回 (位置, 是否新增)。
    pub fn put(&mut self, k: Key, h: LsaHdr) -> (u64, bool) {
        if let Some(s) = self.by_key.get(&k) {
            self.items.insert(*s, (k, h));
            return (*s, false);
        }
        self.seq += 1;
        self.by_key.insert(k, self.seq);
        self.items.insert(self.seq, (k, h));
        (self.seq, true)
    }
    pub fn remove(&mut self, k: &Key) -> Option<u64> {
        let s = self.by_key.remove(k)?;
        self.items.remove(&s);
        Some(s)
    }
    pub fn iter(&self) -> impl Iterator<Item = (u64, &Key, &LsaHdr)> {
        self.items.iter().map(|(s, (k, h))| (*s, k, h))
    }
    pub fn first(&self) -> Option<u64> {
        self.items.keys().next().copied()
    }
    /// 位置在 `s` 之后的第一项。
    pub fn after(&self, s: u64) -> Option<u64> {
        self.items.range(s + 1..).next().map(|x| *x.0)
    }
    pub fn clear(&mut self) {
        self.by_key.clear();
        self.items.clear();
    }
}
