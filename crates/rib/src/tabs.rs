//! 分片内的两张去重表:属性、路由来源。

use crate::hash::Seeds;
use crate::host::Host;
use crate::index::Index;
use crate::slab::{Slab, Slot, NONE};
use hashbrown::HashTable;
use rbird_core::*;
use smallvec::SmallVec;
use std::sync::Arc;

/// 一份属性(24 字节 + 哈希表里约 7 字节)。
///
/// 递归路由存的是**没填解析结果**的那份(`dest` 为 `None`、`igp_metric` 为 0),
/// 解析结果按下一跳共用。IGP 变化时属性表不用动。
#[derive(Default)]
pub(crate) struct AttrEnt {
    pub arc: Option<Arc<RouteAttrs>>,
    pub hash: u32,
    pub refs: u32,
    /// 所用下一跳的编号;不是递归路由为 `NONE`。
    pub host: u32,
    /// 记在哪个通道账上。
    pub owner: u32,
    /// 选路用:高 16 位是优先级,其余见 [`RouteOps::rank`]。
    pub rank: u64,
}
impl Slot for AttrEnt {
    fn link(&self) -> u32 {
        self.hash
    }
    fn set_link(&mut self, v: u32) {
        self.hash = v
    }
    fn dead(&self) -> bool {
        self.arc.is_none()
    }
}

/// 一份属性大约占多少内存:本体、`Arc` 头、扩展属性块、分配器开销、表项。
pub(crate) fn attr_cost(a: &RouteAttrs) -> usize {
    std::mem::size_of::<RouteAttrs>() + 16 + a.ext.heap_bytes() + 16 + 39
}

/// 32 位哈希展开成哈希表要的 64 位。
fn spread(h: u32) -> u64 {
    (h as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

#[derive(Default)]
pub(crate) struct AttrTab {
    idx: Index,
    pub ents: Slab<AttrEnt>,
    /// 属性本体占用的估计值。
    pub bytes: usize,
}

impl AttrTab {
    /// 找到或放入,引用数加一。返回(编号,是不是新放入的)。
    pub fn intern(&mut self, a: Arc<RouteAttrs>, hash: u32, host: u32, owner: u32) -> (u32, bool) {
        let found = self.idx.find(spread(hash), |&i| {
            let e = self.ents.get(i);
            e.hash == hash
                && e.arc
                    .as_ref()
                    .is_some_and(|x| Arc::ptr_eq(x, &a) || **x == *a)
        });
        if let Some(i) = found {
            self.ents.get_mut(i).refs += 1;
            return (i, false);
        }
        self.bytes += attr_cost(&a);
        let i = self.ents.insert(AttrEnt {
            arc: Some(a),
            hash,
            refs: 1,
            host,
            owner,
            rank: 0,
        });
        let ents = &self.ents;
        self.idx
            .insert(spread(hash), i, |j| spread(ents.get(j).hash));
        (i, true)
    }
    pub fn add_ref(&mut self, i: u32) {
        self.ents.get_mut(i).refs += 1;
    }
    /// 引用数减一;到 0 时取出整项。
    pub fn release(&mut self, i: u32) -> Option<AttrEnt> {
        let e = self.ents.get_mut(i);
        e.refs -= 1;
        if e.refs > 0 {
            return None;
        }
        let h = spread(e.hash);
        let ents = &self.ents;
        self.idx.remove(h, i, |j| spread(ents.get(j).hash));
        let e = self.ents.remove(i);
        if let Some(a) = &e.arc {
            self.bytes -= attr_cost(a);
        }
        Some(e)
    }
    #[inline]
    pub fn arc(&self, i: u32) -> &Arc<RouteAttrs> {
        match &self.ents.get(i).arc {
            Some(a) => a,
            None => unreachable!("引用着的属性不会被回收"),
        }
    }
    pub fn table_bytes(&self) -> usize {
        self.ents.bytes() + self.idx.bytes()
    }
}

/// 来源 × 发送通道。每条路由只存 4 字节编号。
pub(crate) struct SrcEnt {
    pub src: RouteSrc,
    pub sender: ChannelId,
    /// 发送通道所属的协议:pipe 防环、冲突检测用。
    pub sender_proto: ProtoId,
    pub class: ProtoClass,
    /// 哪个 BGP 对端。属性里也有,放在这里是因为每个订阅都要问一遍,不必为此去翻属性。
    pub peer: Option<PeerRef>,
    pub refs: u32,
}
impl Default for SrcEnt {
    fn default() -> Self {
        Self {
            src: RouteSrc {
                proto: ProtoId(0),
                private: 0,
                global: 0,
            },
            sender: ChannelId(0),
            sender_proto: ProtoId(0),
            class: ProtoClass::None,
            peer: None,
            refs: 0,
        }
    }
}
impl SrcEnt {
    /// 不带对端的一份,用来放进表里。
    pub fn bare(&self) -> Self {
        Self {
            peer: None,
            refs: 0,
            ..*self
        }
    }
}
impl Slot for SrcEnt {
    fn link(&self) -> u32 {
        self.refs
    }
    fn set_link(&mut self, v: u32) {
        self.refs = v
    }
    fn dead(&self) -> bool {
        self.class == ProtoClass::None
    }
}

pub(crate) struct SrcTab {
    idx: HashTable<u32>,
    pub ents: Slab<SrcEnt>,
    seeds: Seeds,
    /// 上次用的:一批更新多半来自同一来源。
    last: u32,
}

impl SrcTab {
    pub fn new(seeds: Seeds) -> Self {
        Self {
            idx: HashTable::new(),
            ents: Slab::default(),
            seeds,
            last: NONE,
        }
    }
    fn hash(s: &Seeds, g: u32, c: ChannelId) -> u64 {
        s.h1((g as u64) << 32 | c.0 as u64)
    }
    /// 找到或放入,引用数加一。第二个返回值:是不是新放入的。
    ///
    /// 会话重建后来源不变而对端换了一份,那是另一项:旧路由留着旧的。
    pub fn intern(&mut self, e: SrcEnt, peer: Option<&PeerRef>) -> (u32, bool) {
        let same = |x: &SrcEnt| x.src == e.src && x.sender == e.sender && x.peer.as_ref() == peer;
        if self.last != NONE && self.ents.get(self.last).refs > 0 && same(self.ents.get(self.last))
        {
            self.ents.get_mut(self.last).refs += 1;
            return (self.last, false);
        }
        let h = Self::hash(&self.seeds, e.src.global, e.sender);
        let found = self.idx.find(h, |&i| same(self.ents.get(i))).copied();
        if let Some(i) = found {
            self.ents.get_mut(i).refs += 1;
            self.last = i;
            return (i, false);
        }
        let i = self.ents.insert(SrcEnt {
            refs: 1,
            peer: peer.cloned(),
            ..e
        });
        let (ents, s) = (&self.ents, &self.seeds);
        self.idx.insert_unique(h, i, |&j| {
            let x = ents.get(j);
            Self::hash(s, x.src.global, x.sender)
        });
        self.last = i;
        (i, true)
    }
    pub fn release(&mut self, i: u32) -> Option<SrcEnt> {
        let e = self.ents.get_mut(i);
        e.refs -= 1;
        if e.refs > 0 {
            return None;
        }
        let h = Self::hash(&self.seeds, e.src.global, e.sender);
        if let Ok(o) = self.idx.find_entry(h, |&j| j == i) {
            o.remove();
        }
        self.last = NONE;
        Some(self.ents.remove(i))
    }
}

/// 用着某个下一跳的前缀(一张表里的)。
///
/// 只加不减的编号列表,每条递归路由约 4 字节,路由条目本身不用变大。路由删掉后编号留着,
/// 用的时候再核对;作废的超过一半就整理一次。所以列表里可能有多余的,但不会漏。
///
/// 重算进行中,开头 `pinned` 个是这一轮要走的,位置不能动;之后挂上来的路由用的已经是新结果,
/// 这一轮不用走,照常整理。对端在重算期间反复增删,列表也不会一直变长。
pub(crate) struct Users {
    pub table: TableId,
    /// 现有路由条数。
    pub live: u32,
    pub nets: Vec<u32>,
    pub pinned: usize,
    /// 表里大部分前缀都用它:不记清单,重算时走整张表(BIRD 一直是这样)。
    pub whole: bool,
    /// 正走着整张表,顺手重新收集;收完很少就换回清单,见 [`Users::settle`]。
    pub gather: bool,
}

/// 清单有这么长,才考虑换成走整张表。
const WIDE: usize = if cfg!(test) { 256 } else { 64 * 1024 };

impl Users {
    /// 作废的太多,该整理了。
    pub fn crowded(&self) -> bool {
        if self.whole && self.live == 0 {
            return true;
        }
        self.nets.len() - self.pinned > 2 * self.live as usize + 64
    }
    /// 占到表的一半以上就不记了。走清单的那一轮没完时不换。
    fn widen(&mut self, size: usize) {
        if self.nets.len() >= WIDE && self.pinned == 0 && self.live as usize * 2 > size {
            self.whole = true;
            self.nets = Vec::new();
        }
    }
    /// 走整张表时看到一个用着它的前缀。已经超过八分之一就不收了。
    pub fn collect(&mut self, net: u32, size: usize) {
        if self.gather {
            self.nets.push(net);
            self.settle(size, false);
        }
    }
    /// 不到八分之一才换回清单,离换出去的界线远,不会来回换。`done`:整张表走完了。
    pub fn settle(&mut self, size: usize, done: bool) {
        if !self.gather {
            return;
        }
        if self.nets.len() * 8 > size.max(WIDE) {
            self.gather = false;
            self.nets = Vec::new();
        } else if done {
            self.gather = false;
            self.whole = false;
        }
    }
}

/// 分片对一个递归下一跳的了解。
#[derive(Default)]
pub(crate) struct HostSlot {
    /// 本分片有属性用着它时持有。
    pub host: Option<Arc<Host>>,
    pub state: Option<Arc<crate::host::HostState>>,
    /// 这一轮重算之前的结果,只给 `deterministic med` 比较旧路由用。
    pub prev: Option<Arc<crate::host::HostState>>,
    /// 用着它的属性份数。
    pub attrs: u32,
    /// 结果变了,还没轮到重算。
    pub dirty: bool,
    /// 正在重算的这一轮包含它。
    pub active: bool,
    /// 下一跳 → 前缀的索引,按表分。
    pub users: SmallVec<[Users; 1]>,
}

impl HostSlot {
    /// 多了一条路由。`known`:这个前缀刚才就在列表里(同一来源换了属性)。
    /// `size`:这张表有多少前缀。
    pub fn link(&mut self, table: TableId, net: u32, known: bool, size: usize) {
        match self.users.iter_mut().find(|u| u.table == table) {
            Some(u) => {
                u.live += 1;
                if !known && (!u.whole || u.gather) {
                    u.nets.push(net);
                }
                if !u.whole {
                    u.widen(size);
                }
            }
            None => self.users.push(Users {
                table,
                live: 1,
                nets: vec![net],
                pinned: 0,
                whole: false,
                gather: false,
            }),
        }
    }
    /// 少了一条。返回真:作废的太多,该整理了。
    pub fn unlink(&mut self, table: TableId) -> bool {
        let Some(u) = self.users.iter_mut().find(|u| u.table == table) else {
            return false;
        };
        u.live -= 1;
        u.crowded()
    }
}
