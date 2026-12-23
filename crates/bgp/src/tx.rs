//! 待发队列(参照 `attrs.c` 的 bucket / prefix 两张哈希表)。
//!
//! 属性相同的前缀挂在同一个桶里一起发;同一前缀再次变化时原地换桶,不排队。
//! 撤销单独一桶,总是先发。
//!
//! 上限(来自对端的东西不能让它无限增长):
//! - 等着**发布**的前缀不超过 `cap`;
//! - 桶一空就释放,所以桶数不会超过前缀数;
//! - 存活桶的属性总字节不超过 `attr_cap`。
//!
//! 超过任何一条,这次发布就丢掉(该前缀若已在队列里也一并取出,不能发旧属性),
//! 记下 `overflow`,等队列排空后由会话要求重新下发一遍。撤销从不丢,
//! 它的个数不会超过对端已经收到的前缀数。

use crate::af::Af;
use crate::attrs::Nh;
use crate::config::LlnhFormat;
use crate::labeled::{put_vpn_next_hop, Labels, Shape};
use crate::update::*;
use hashbrown::HashTable;
use rbird_bgp_types::attr::{EXT_LEN, MP_REACH, MP_UNREACH, OPTIONAL};
use rbird_bgp_types::util::hash;
use rbird_core::{ExtAttrs, Net};
use std::cell::RefCell;

const NIL: u32 = u32::MAX;
/// 撤销桶的编号。
const WITHDRAW: u32 = 0;

struct Px {
    /// 存着,取出时不用重算。
    hash: u64,
    net: Net,
    id: u32,
    bucket: u32,
    prev: u32,
    next: u32,
}
struct Bucket {
    attrs: ExtAttrs,
    hash: u64,
    head: u32,
    tail: u32,
    /// 发送次序链表。
    prev: u32,
    next: u32,
}

pub struct Queue {
    px: Vec<Px>,
    /// 带标签的地址族才有,与 `px` 对应。标签跟着前缀,不进桶:每个前缀一个标签时,仍共用一份属性、
    /// 装进同一条报文。
    labels: Vec<Labels>,
    px_free: Vec<u32>,
    px_index: HashTable<u32>,
    bk: Vec<Bucket>,
    bk_free: Vec<u32>,
    bk_index: HashTable<u32>,
    first: u32,
    last: u32,
    /// 上一次放进的桶。相邻的路由常是同一份属性,比指针就能认出来,不用再算哈希。
    recent: u32,
    attr_bytes: usize,
    reach: usize,
    unreach: usize,
    pub cap: usize,
    pub attr_cap: usize,
    pub overflow: bool,
}

/// 生成报文时的会话参数。
#[derive(Clone, Copy, Debug)]
pub struct Write {
    pub af: Af,
    /// `Shape::of(af)`:带标签单播和 VPN 才有。
    pub shape: Option<Shape>,
    pub as4: bool,
    pub add_path: bool,
    pub ext_next_hop: bool,
    pub llnh: LlnhFormat,
    /// 含报文头的最大长度:4096 或 65535。
    pub max_len: usize,
}

const HEADER: usize = 19;
/// 待发属性总字节的上限。全表约有几十万种属性、每种一两百字节,但同时在队列里的只有一部分。
const ATTR_CAP: usize = 32 << 20;

/// 上一份属性写成的字节。
#[derive(Default)]
struct Wire {
    attrs: ExtAttrs,
    how: (bool, bool),
    bytes: Vec<u8>,
    next_hop: Option<Nh>,
}

thread_local! {
    static LAST: RefCell<Wire> = RefCell::default();
}

/// 同 [`put_attrs`]。参数相同的几个会话拿到的是同一份属性(见 [`crate::export::shared`]),
/// 零散更新时又是一个接一个地发,所以记住上一份就够:后面的会话直接抄。
#[allow(clippy::option_option)]
fn encoded(o: &mut Vec<u8>, a: &ExtAttrs, as4: bool, mp: bool, max: usize) -> Option<Option<Nh>> {
    LAST.with_borrow_mut(|l| {
        let same = l.how == (as4, mp) && a.heap_bytes() != 0 && l.attrs.ptr_eq(a);
        if same && l.bytes.len() <= max {
            o.extend_from_slice(&l.bytes);
            return Some(l.next_hop);
        }
        let start = o.len();
        let nh = put_attrs(o, a, as4, mp, max)?;
        l.bytes.clear();
        l.bytes.extend_from_slice(&o[start..]);
        // 手里留着那份属性,地址就不会被别的占用
        (l.attrs, l.how, l.next_hop) = (a.clone(), (as4, mp), nh);
        Some(nh)
    })
}

fn empty_bucket(attrs: ExtAttrs, hash: u64) -> Bucket {
    Bucket {
        attrs,
        hash,
        head: NIL,
        tail: NIL,
        prev: NIL,
        next: NIL,
    }
}
/// 常见的两种先拼成整数再算,不用逐个字段喂给哈希器。
fn px_hash(net: &Net, id: u32) -> u64 {
    match net {
        Net::Ip4(p) => hash(&(u64::from(p.bits()) << 8 | u64::from(p.plen()), id)),
        Net::Ip6(p) => hash(&(p.bits(), u64::from(id) << 8 | u64::from(p.plen()))),
        n => hash(&(n, id)),
    }
}

impl Queue {
    pub fn new(cap: usize) -> Self {
        Queue {
            px: vec![],
            labels: vec![],
            px_free: vec![],
            px_index: HashTable::new(),
            bk: vec![empty_bucket(ExtAttrs::default(), 0)],
            bk_free: vec![],
            bk_index: HashTable::new(),
            first: NIL,
            last: NIL,
            recent: WITHDRAW,
            attr_bytes: 0,
            attr_cap: ATTR_CAP,
            reach: 0,
            unreach: 0,
            cap,
            overflow: false,
        }
    }
    pub fn clear(&mut self) {
        let attr_cap = self.attr_cap;
        *self = Queue::new(self.cap);
        self.attr_cap = attr_cap;
    }
    /// 等着发布的和等着撤销的前缀数。
    pub fn pending(&self) -> (usize, usize) {
        (self.reach, self.unreach)
    }
    pub fn is_empty(&self) -> bool {
        self.reach + self.unreach == 0
    }

    fn unlink(&mut self, i: u32) {
        let Px {
            bucket, prev, next, ..
        } = self.px[i as usize];
        match prev {
            NIL => self.bk[bucket as usize].head = next,
            p => self.px[p as usize].next = next,
        }
        match next {
            NIL => self.bk[bucket as usize].tail = prev,
            n => self.px[n as usize].prev = prev,
        }
        if bucket == WITHDRAW {
            self.unreach -= 1;
        } else {
            self.reach -= 1;
        }
    }
    /// 桶空了就马上释放。不能等轮到它再说:同一前缀反复换属性时会攒下无数空桶。
    fn release(&mut self, b: u32) {
        if b != WITHDRAW && self.bk[b as usize].head == NIL {
            self.free_bucket(b);
        }
    }
    /// 把桶接到发送次序的末尾 / 从中摘掉。
    fn enqueue(&mut self, b: u32) {
        let last = std::mem::replace(&mut self.last, b);
        (self.bk[b as usize].prev, self.bk[b as usize].next) = (last, NIL);
        match last {
            NIL => self.first = b,
            l => self.bk[l as usize].next = b,
        }
    }
    fn dequeue(&mut self, b: u32) {
        let (prev, next) = (self.bk[b as usize].prev, self.bk[b as usize].next);
        match prev {
            NIL => self.first = next,
            p => self.bk[p as usize].next = next,
        }
        match next {
            NIL => self.last = prev,
            n => self.bk[n as usize].prev = prev,
        }
    }
    fn link(&mut self, i: u32, bucket: u32) {
        let tail = std::mem::replace(&mut self.bk[bucket as usize].tail, i);
        let p = &mut self.px[i as usize];
        (p.bucket, p.prev, p.next) = (bucket, tail, NIL);
        match tail {
            NIL => self.bk[bucket as usize].head = i,
            t => self.px[t as usize].next = i,
        }
        if bucket == WITHDRAW {
            self.unreach += 1;
        } else {
            self.reach += 1;
        }
    }

    /// 属性相同的桶;没有就新建。属性总量超限时返回 `None`。
    fn bucket(&mut self, attrs: ExtAttrs) -> Option<u32> {
        // 桶释放后属性是空的,不会误认;空属性自己不走这条路
        let r = self.recent;
        if r != WITHDRAW && attrs.heap_bytes() != 0 && self.bk[r as usize].attrs.ptr_eq(&attrs) {
            return Some(r);
        }
        let h = hash(&attrs);
        let bk = &self.bk;
        let same = |i: &u32| bk[*i as usize].hash == h && bk[*i as usize].attrs == attrs;
        if let Some(&i) = self.bk_index.find(h, same) {
            self.recent = i;
            return Some(i);
        }
        let bytes = attrs.heap_bytes();
        if self.attr_bytes + bytes > self.attr_cap {
            return None;
        }
        self.attr_bytes += bytes;
        let b = empty_bucket(attrs, h);
        let i = match self.bk_free.pop() {
            Some(i) => {
                self.bk[i as usize] = b;
                i
            }
            None => {
                self.bk.push(b);
                self.bk.len() as u32 - 1
            }
        };
        let bk = &self.bk;
        self.bk_index.insert_unique(h, i, |i| bk[*i as usize].hash);
        self.enqueue(i);
        self.recent = i;
        Some(i)
    }
    fn free_bucket(&mut self, i: u32) {
        self.dequeue(i);
        self.attr_bytes -= self.bk[i as usize].attrs.heap_bytes();
        let h = self.bk[i as usize].hash;
        if let Ok(e) = self.bk_index.find_entry(h, |x| *x == i) {
            e.remove();
        }
        self.bk[i as usize] = empty_bucket(ExtAttrs::default(), 0);
        self.bk_free.push(i);
    }

    /// 同 [`push`](Self::push),发布一条带标签的。
    pub fn push_labeled(&mut self, net: Net, id: u32, attrs: ExtAttrs, l: Labels) -> bool {
        let ok = self.push(net, id, Some(attrs));
        if ok {
            // 刚放进去的总在它那个桶的末尾
            let i = self.bk[self.recent as usize].tail as usize;
            if self.labels.len() <= i {
                self.labels.resize(i + 1, Labels::new());
            }
            self.labels[i] = l;
        }
        ok
    }

    /// 排一条变化。`attrs` 为 `None` 是撤销。返回假表示因为队列满而丢下了。
    pub fn push(&mut self, net: Net, id: u32, attrs: Option<ExtAttrs>) -> bool {
        let h = px_hash(&net, id);
        let px = &self.px;
        let same = |i: &u32| px[*i as usize].id == id && px[*i as usize].net == net;
        let found = self.px_index.find(h, same).copied();
        let b = match attrs {
            None => Some(WITHDRAW),
            Some(_) if found.is_none() && self.reach >= self.cap => None,
            Some(a) => self.bucket(a),
        };
        let Some(b) = b else {
            self.overflow = true;
            if let Some(i) = found {
                self.remove(i);
            }
            return false;
        };
        let i = match found {
            Some(i) => {
                // 换到同一个桶时也要挪到队尾,和 BIRD 一致
                let old = self.px[i as usize].bucket;
                self.unlink(i);
                self.link(i, b);
                self.release(old);
                return true;
            }
            None => {
                let p = Px {
                    hash: h,
                    net,
                    id,
                    bucket: b,
                    prev: NIL,
                    next: NIL,
                };
                match self.px_free.pop() {
                    Some(i) => {
                        self.px[i as usize] = p;
                        i
                    }
                    None => {
                        self.px.push(p);
                        self.px.len() as u32 - 1
                    }
                }
            }
        };
        let px = &self.px;
        self.px_index.insert_unique(h, i, |i| px[*i as usize].hash);
        self.link(i, b);
        true
    }

    /// 把一个前缀从队列里去掉。
    fn remove(&mut self, i: u32) {
        let b = self.px[i as usize].bucket;
        self.forget(i);
        self.release(b);
    }
    /// 同上,但不释放空桶。
    fn forget(&mut self, i: u32) -> (Net, u32) {
        let Px { hash, net, id, .. } = self.px[i as usize];
        self.unlink(i);
        if let Ok(e) = self.px_index.find_entry(hash, |x| *x == i) {
            e.remove();
        }
        self.px_free.push(i);
        (net, id)
    }

    fn pop(&mut self, bucket: u32) -> Option<(Net, u32)> {
        match self.bk[bucket as usize].head {
            NIL => None,
            i => Some(self.forget(i)),
        }
    }

    fn put_nlris(&mut self, o: &mut Vec<u8>, bucket: u32, w: &Write, end: usize) {
        if let Some(s) = w.shape {
            loop {
                let i = self.bk[bucket as usize].head;
                if i == NIL {
                    break;
                }
                let n = self.labels.get(i as usize).map_or(0, |l| l.len());
                if o.len() + s.max_len(n) > end {
                    break;
                }
                let l = self.labels.get_mut(i as usize).map(std::mem::take);
                // 撤销时标签栏的内容没有意义
                let l = l.filter(|_| bucket != WITHDRAW).unwrap_or_default();
                let (net, id) = self.forget(i);
                // 放不下的在入队之前就挡掉了
                let ok = s.put(o, w.add_path.then_some(id), &l, &net);
                debug_assert!(ok, "{net}");
            }
            return;
        }
        while o.len() + NLRI_MAX <= end {
            let Some((net, id)) = self.pop(bucket) else {
                break;
            };
            put_nlri(o, w.add_path.then_some(id), &net);
        }
    }

    /// 生成一条 UPDATE 的报文体,接在 `o` 后面。没有东西可发时返回假。
    /// 属性太长发不出去的前缀改成撤销,记在 `too_long` 里供写日志。
    pub fn create(&mut self, w: &Write, o: &mut Vec<u8>, too_long: &mut Vec<Net>) -> bool {
        let start = o.len();
        let end = start + w.max_len - HEADER;
        let max_attrs = w.max_len - 1024;
        let mp = w.af != Af::IPV4 || w.ext_next_hop;
        let set16 = |o: &mut Vec<u8>, at: usize, v: usize| {
            o[at..at + 2].copy_from_slice(&(v as u16).to_be_bytes())
        };
        loop {
            if self.bk[WITHDRAW as usize].head != NIL {
                if mp {
                    o.extend_from_slice(&[0, 0, 0, 0, OPTIONAL | EXT_LEN, MP_UNREACH, 0, 0]);
                    w.af.put3(o);
                    self.put_nlris(o, WITHDRAW, w, end);
                    let n = o.len() - start;
                    set16(o, start + 2, n - 4);
                    set16(o, start + 6, n - 8);
                } else {
                    o.extend_from_slice(&[0, 0]);
                    self.put_nlris(o, WITHDRAW, w, end - 2);
                    let n = o.len() - start - 2;
                    set16(o, start, n);
                    o.extend_from_slice(&[0, 0]);
                }
                self.shrink();
                return true;
            }
            let b = self.first;
            if b == NIL {
                self.shrink();
                return false;
            }
            o.extend_from_slice(&[0, 0, 0, 0]);
            let attrs = std::mem::take(&mut self.bk[b as usize].attrs);
            let ok = if mp {
                let mut ab = Vec::new();
                let nh = encoded(&mut ab, &attrs, w.as4, true, max_attrs);
                if let Some(nh) = nh {
                    o.extend_from_slice(&[OPTIONAL | EXT_LEN, MP_REACH, 0, 0]);
                    w.af.put3(o);
                    let lp = o.len();
                    o.push(0);
                    if let Some(nh) = nh {
                        match w.shape {
                            Some(s) if s.vpn => put_vpn_next_hop(o, s.v4, nh, w.llnh),
                            _ => put_next_hop(o, w.af.is_ipv4(), nh, w.llnh),
                        }
                    }
                    o[lp] = (o.len() - lp - 1) as u8;
                    o.push(0);
                    self.put_nlris(o, b, w, end - ab.len());
                    let n = o.len() - start - 8;
                    set16(o, start + 6, n);
                    o.extend_from_slice(&ab);
                }
                nh.is_some()
            } else {
                encoded(o, &attrs, w.as4, false, max_attrs).is_some()
            };
            self.bk[b as usize].attrs = attrs;
            if !ok {
                o.truncate(start);
                while self.bk[b as usize].head != NIL {
                    let i = self.bk[b as usize].head;
                    too_long.push(self.px[i as usize].net);
                    self.unlink(i);
                    self.link(i, WITHDRAW);
                }
                self.free_bucket(b);
                continue;
            }
            let n = o.len() - start - 4;
            set16(o, start + 2, n);
            if !mp {
                self.put_nlris(o, b, w, end);
            }
            if self.bk[b as usize].head == NIL {
                self.free_bucket(b);
            } else {
                // 轮到别的桶,免得一大桶占着不放
                self.dequeue(b);
                self.enqueue(b);
            }
            return true;
        }
    }

    pub fn heap_bytes(&self) -> usize {
        let b: usize = self.bk.iter().map(|b| b.attrs.heap_bytes()).sum();
        b + self.px.capacity() * std::mem::size_of::<Px>()
            + self.labels.capacity() * std::mem::size_of::<Labels>()
            + self.bk.capacity() * std::mem::size_of::<Bucket>()
            + (self.px_index.capacity() + self.bk_index.capacity()) * 5
    }

    /// 排空后把大块内存还回去。
    fn shrink(&mut self) {
        if self.is_empty() && self.px.capacity() > 1024 {
            let (attr_cap, overflow) = (self.attr_cap, self.overflow);
            *self = Queue::new(self.cap);
            (self.attr_cap, self.overflow) = (attr_cap, overflow);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attrs::BgpExt;
    use rbird_core::{AttrRef, Prefix4};

    fn net(i: u32) -> Net {
        Net::Ip4(Prefix4::masked(i.into(), 32).unwrap())
    }
    fn attrs(med: u32) -> ExtAttrs {
        let mut a = ExtAttrs::default();
        a.put_bgp(rbird_bgp_types::attr::MED, AttrRef::U32(med));
        a
    }
    const W: Write = Write {
        af: Af::IPV4,
        shape: None,
        as4: true,
        add_path: false,
        ext_next_hop: false,
        llnh: LlnhFormat::Native,
        max_len: 4096,
    };
    fn drain(q: &mut Queue, w: &Write) -> (Vec<Net>, Vec<Net>) {
        let (mut r, mut u) = (vec![], vec![]);
        loop {
            let mut o = vec![];
            if !q.create(w, &mut o, &mut vec![]) {
                return (r, u);
            }
            assert!(o.len() + HEADER <= w.max_len);
            let wl = be16(&o, 0).unwrap() as usize;
            let al = be16(&o, 2 + wl).unwrap() as usize;
            for (mut d, l) in [(&o[2..2 + wl], &mut u), (&o[4 + wl + al..], &mut r)] {
                while !d.is_empty() {
                    l.push(next_nlri(&mut d, true, w.add_path).unwrap().1);
                }
            }
        }
    }

    #[test]
    fn merges_and_withdraws_first() {
        let mut q = Queue::new(1 << 20);
        for i in 1..=3000 {
            q.push(net(i), 0, Some(attrs(i % 3)));
        }
        for i in 1..=1000 {
            q.push(net(i), 0, Some(attrs(9))); // 改属性:不增加条数
        }
        for i in 1..=500 {
            q.push(net(i), 0, None);
        }
        assert_eq!(q.pending(), (2500, 500));
        let mut o = vec![];
        q.create(&W, &mut o, &mut vec![]);
        assert_ne!(be16(&o, 0), Some(0), "撤销先发");
        let (r, _) = drain(&mut q, &W);
        assert_eq!(r.len(), 2500);
        assert!(q.is_empty() && q.px.capacity() == 0);
    }

    #[test]
    fn cap_drops_reach_only() {
        let mut q = Queue::new(10);
        for i in 1..=20 {
            q.push(net(i), 0, Some(attrs(1)));
        }
        assert!(q.overflow);
        assert_eq!(q.pending().0, 10);
        assert!(q.push(net(5), 0, Some(attrs(2))), "已在队列里的照常更新");
        for i in 11..=20 {
            assert!(q.push(net(i), 0, None));
        }
        let (r, u) = drain(&mut q, &W);
        assert_eq!((r.len(), u.len()), (10, 10));
    }

    /// 前缀数固定、属性不断变:桶和内存都不能涨。
    #[test]
    fn churn_does_not_grow() {
        let mut q = Queue::new(1000);
        let mut steady = 0;
        for i in 0..600_000u32 {
            assert!(q.push(net(1 + i % 100), 0, Some(attrs(i))));
            if i == 1000 {
                steady = q.heap_bytes();
            }
        }
        assert_eq!(q.pending(), (100, 0));
        assert_eq!(q.bk.len() - 1 - q.bk_free.len(), 100, "存活的桶");
        assert_eq!(q.bk_index.len(), 100);
        // 哈希表的可用容量会随墓碑略有起伏
        assert!(
            q.heap_bytes() <= steady + 1024,
            "{} > {steady}",
            q.heap_bytes()
        );
        let (r, _) = drain(&mut q, &W);
        assert_eq!(r.len(), 100);
        assert_eq!(q.attr_bytes, 0);
    }

    #[test]
    fn attribute_bytes_are_capped() {
        let mut q = Queue::new(1 << 20);
        q.attr_cap = 10 * attrs(0).heap_bytes();
        for i in 0..50 {
            q.push(net(1 + i), 0, Some(attrs(i)));
        }
        assert_eq!(q.pending().0, 10);
        assert!(q.overflow);
        // 已在队列里的换成放不下的属性:不能留着旧属性发出去
        assert!(!q.push(net(1), 0, Some(attrs(100))));
        assert_eq!(q.pending().0, 9);
        assert!(
            q.push(net(1), 0, Some(attrs(5))),
            "腾出地方、属性已有的照收"
        );
        assert!(q.push(net(2), 0, None));
        let (r, u) = drain(&mut q, &W);
        assert_eq!((r.len(), u.len()), (9, 1));
        assert_eq!(q.attr_bytes, 0);
    }

    #[test]
    fn oversized_attrs_become_withdraw() {
        let mut q = Queue::new(100);
        let mut a = attrs(1);
        let big: Vec<u32> = (0..2000).collect();
        a.put_bgp(rbird_bgp_types::attr::COMMUNITY, AttrRef::Clist(&big));
        q.push(net(1), 0, Some(a));
        let mut long = vec![];
        let mut o = vec![];
        assert!(q.create(&W, &mut o, &mut long));
        assert_eq!(long, [net(1)]);
        assert_eq!(o, [0, 5, 32, 0, 0, 0, 1, 0, 0]);
    }
}
