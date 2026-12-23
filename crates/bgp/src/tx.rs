//! 待发队列(参照 `attrs.c` 的 bucket / prefix 两张哈希表)。
//!
//! 属性相同的前缀挂在同一个桶里一起发;同一前缀再次变化时原地换桶,不排队。
//! 撤销单独一桶,总是先发。
//!
//! 上限:等着**发布**的前缀不超过 [`Queue::cap`]。超过后新来的发布直接丢掉,
//! 记下 `overflow`,等队列排空后由会话要求重新下发一遍;撤销从不丢,
//! 它的个数不会超过对端已经收到的前缀数。

use crate::af::Af;
use crate::config::LlnhFormat;
use crate::update::*;
use hashbrown::HashTable;
use rbird_bgp_types::attr::{EXT_LEN, MP_REACH, MP_UNREACH, OPTIONAL};
use rbird_bgp_types::util::hash;
use rbird_core::{ExtAttrs, Net};
use std::collections::VecDeque;

const NIL: u32 = u32::MAX;
/// 撤销桶的编号。
const WITHDRAW: u32 = 0;

struct Px {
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
}

pub struct Queue {
    px: Vec<Px>,
    px_free: Vec<u32>,
    px_index: HashTable<u32>,
    bk: Vec<Bucket>,
    bk_free: Vec<u32>,
    bk_index: HashTable<u32>,
    order: VecDeque<u32>,
    reach: usize,
    unreach: usize,
    pub cap: usize,
    pub overflow: bool,
}

/// 生成报文时的会话参数。
#[derive(Clone, Copy, Debug)]
pub struct Write {
    pub af: Af,
    pub as4: bool,
    pub add_path: bool,
    pub ext_next_hop: bool,
    pub llnh: LlnhFormat,
    /// 含报文头的最大长度:4096 或 65535。
    pub max_len: usize,
}

const HEADER: usize = 19;

fn empty_bucket(attrs: ExtAttrs, hash: u64) -> Bucket {
    Bucket {
        attrs,
        hash,
        head: NIL,
        tail: NIL,
    }
}
fn px_hash(net: &Net, id: u32) -> u64 {
    hash(&(net, id))
}

impl Queue {
    pub fn new(cap: usize) -> Self {
        Queue {
            px: vec![],
            px_free: vec![],
            px_index: HashTable::new(),
            bk: vec![empty_bucket(ExtAttrs::default(), 0)],
            bk_free: vec![],
            bk_index: HashTable::new(),
            order: VecDeque::new(),
            reach: 0,
            unreach: 0,
            cap,
            overflow: false,
        }
    }
    pub fn clear(&mut self) {
        *self = Queue::new(self.cap);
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

    fn bucket(&mut self, attrs: ExtAttrs) -> u32 {
        let h = hash(&attrs);
        let bk = &self.bk;
        if let Some(i) = self.bk_index.find(h, |i| {
            let b = &bk[*i as usize];
            b.hash == h && b.attrs == attrs
        }) {
            return *i;
        }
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
        self.order.push_back(i);
        i
    }
    fn free_bucket(&mut self, i: u32) {
        let h = self.bk[i as usize].hash;
        if let Ok(e) = self.bk_index.find_entry(h, |x| *x == i) {
            e.remove();
        }
        self.bk[i as usize] = empty_bucket(ExtAttrs::default(), 0);
        self.bk_free.push(i);
    }

    /// 排一条变化。`attrs` 为 `None` 是撤销。返回假表示因为队列满而丢下了。
    pub fn push(&mut self, net: Net, id: u32, attrs: Option<ExtAttrs>) -> bool {
        let h = px_hash(&net, id);
        let px = &self.px;
        let same = |i: &u32| px[*i as usize].id == id && px[*i as usize].net == net;
        let found = self.px_index.find(h, same).copied();
        if attrs.is_some() && found.is_none() && self.reach >= self.cap {
            self.overflow = true;
            return false;
        }
        // 先取桶再摘链:换到同一个桶时也要挪到队尾,和 BIRD 一致
        let b = attrs.map_or(WITHDRAW, |a| self.bucket(a));
        let i = match found {
            Some(i) => {
                self.unlink(i);
                i
            }
            None => {
                let p = Px {
                    net,
                    id,
                    bucket: b,
                    prev: NIL,
                    next: NIL,
                };
                let i = match self.px_free.pop() {
                    Some(i) => {
                        self.px[i as usize] = p;
                        i
                    }
                    None => {
                        self.px.push(p);
                        self.px.len() as u32 - 1
                    }
                };
                let px = &self.px;
                let f = |i: &u32| px_hash(&px[*i as usize].net, px[*i as usize].id);
                self.px_index.insert_unique(h, i, f);
                i
            }
        };
        self.link(i, b);
        true
    }

    fn pop(&mut self, bucket: u32) -> Option<(Net, u32)> {
        let i = self.bk[bucket as usize].head;
        let p = self.px.get(i as usize)?;
        let (net, id) = (p.net, p.id);
        self.unlink(i);
        if let Ok(e) = self.px_index.find_entry(px_hash(&net, id), |x| *x == i) {
            e.remove();
        }
        self.px_free.push(i);
        Some((net, id))
    }

    fn put_nlris(&mut self, o: &mut Vec<u8>, bucket: u32, w: &Write, end: usize) {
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
            let Some(b) = self.order.pop_front() else {
                self.shrink();
                return false;
            };
            if self.bk[b as usize].head == NIL {
                self.free_bucket(b);
                continue;
            }
            o.extend_from_slice(&[0, 0, 0, 0]);
            let attrs = std::mem::take(&mut self.bk[b as usize].attrs);
            let ok = if mp {
                let mut ab = Vec::new();
                let nh = put_attrs(&mut ab, &attrs, w.as4, true, max_attrs);
                if let Some(nh) = nh {
                    o.extend_from_slice(&[OPTIONAL | EXT_LEN, MP_REACH, 0, 0]);
                    w.af.put3(o);
                    let lp = o.len();
                    o.push(0);
                    if let Some(nh) = nh {
                        put_next_hop(o, w.af.is_ipv4(), nh, w.llnh);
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
                put_attrs(o, &attrs, w.as4, false, max_attrs).is_some()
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
                self.order.push_back(b);
            }
            return true;
        }
    }

    pub fn heap_bytes(&self) -> usize {
        let b: usize = self.bk.iter().map(|b| b.attrs.heap_bytes()).sum();
        b + self.px.capacity() * std::mem::size_of::<Px>()
            + self.bk.capacity() * std::mem::size_of::<Bucket>()
            + (self.px_index.capacity() + self.bk_index.capacity()) * 5
    }

    /// 排空后把大块内存还回去。
    fn shrink(&mut self) {
        if self.is_empty() && self.px.capacity() > 1024 {
            let (cap, overflow) = (self.cap, self.overflow);
            *self = Queue::new(cap);
            self.overflow = overflow;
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
