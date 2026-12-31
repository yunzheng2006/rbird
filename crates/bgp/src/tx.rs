//! 待发队列(参照 `attrs.c` 的 bucket / prefix 两张哈希表)。
//!
//! 属性相同的前缀挂在同一个桶里一起发;同一前缀再次变化时原地换桶,不排队。
//! 撤销单独一桶,总是先发。
//!
//! 上限(来自对端的东西不能让它无限增长):
//! - 等着发布的和等着撤销的合计到了 `cap`,或存活桶的属性总字节到了 `attr_cap`,[`Queue::room`] 就说满了,
//!   取的一方不再去取,变化留在路由表里按前缀合并;
//! - 桶一空就释放,所以桶数不会超过前缀数;
//! - 没发出去过的,撤掉时直接忘掉,所以撤销的个数不会超过对端已经收到的前缀数;
//! - flowspec 的规则每条拖着正文,连正文带表项都算进 `attr_cap`,到了就连撤销也先不收([`Queue::full`]),由取的一方留着。
//!
//! 满了只是不再收,一条不丢:丢下就得整张表重发,而收得慢的对端重发时照样会满,于是没完没了。
//! 路由表按批给,放不下的由取的一方按次序留着([`Session::export`](crate::Session::export)),
//! 所以至多超出一条。

use crate::af::Af;
use crate::attrs::Nh;
use crate::config::LlnhFormat;
use crate::labeled::{put_vpn_next_hop, SentLabels, Shape};
use crate::update::*;
use hashbrown::HashTable;
use rbird_bgp_types::attr::{EXT_LEN, MP_REACH, MP_UNREACH, OPTIONAL};
use rbird_bgp_types::util::hash;
use rbird_core::flow::{self, flows, FlowPin};
use rbird_core::{ExtAttrs, Net};
use std::cell::RefCell;

const NIL: u32 = u32::MAX;
/// 撤销桶的编号。
const WITHDRAW: u32 = 0;
/// [`Px::bucket`] 的最高位:从没发给对端。撤掉时直接忘掉,不用发撤销。
const UNSENT: u32 = 1 << 31;

struct Px {
    /// 存着,取出时不用重算。
    hash: u64,
    net: Net,
    id: u32,
    /// 在哪个桶,外加 [`UNSENT`]。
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
    labels: Vec<SentLabels>,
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
    /// 排着的规则一共占多少字节。
    flow_bytes: usize,
    pub cap: usize,
    pub attr_cap: usize,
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
#[inline(always)]
fn px_hash(net: &Net, id: u32) -> u64 {
    match net {
        Net::Ip4(p) => hash(&(u64::from(p.bits()) << 8 | u64::from(p.plen()), id)),
        Net::Ip6(p) => hash(&(p.bits(), u64::from(id) << 8 | u64::from(p.plen()))),
        n => hash(&(n, id)),
    }
}

/// 没有在队列里另放一格:只有 flowspec 用得着,全表时每条多 8 字节不值得。
fn hold(n: &Net) {
    if let Net::Flow4(_, id) | Net::Flow6(_, id) = n {
        flows().pin(*id);
    }
}
fn release(n: &Net) {
    if let Net::Flow4(_, id) | Net::Flow6(_, id) = n {
        flows().unpin(*id);
    }
}
/// 一条规则除了正文,在共用表和队列里还占这么多。
const FLOW_COST: usize = 256;
/// 排一条规则占多少;不是规则的不算。得有人占着它。
fn flow_cost(n: &Net) -> usize {
    match n {
        Net::Flow4(..) | Net::Flow6(..) => FLOW_COST + flow::of(n).map_or(0, |f| f.wire().len()),
        _ => 0,
    }
}
/// 会话断了,排着的不发了。
impl Drop for Queue {
    fn drop(&mut self) {
        let one = self
            .px_index
            .iter()
            .next()
            .map(|i| self.px[*i as usize].net);
        // 一个队列里的键都是同一类
        if matches!(one, Some(Net::Flow4(..) | Net::Flow6(..))) {
            self.px_index
                .iter()
                .for_each(|i| release(&self.px[*i as usize].net));
        }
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
            flow_bytes: 0,
            cap: cap.max(1),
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
    /// 还能去取几条变化。为 0 就等发掉一些再说。
    ///
    /// 等着撤销的也占位置:整张表撤掉而对端又不收时,不算它们就会一直取,每个会话攒下一整张表。
    ///
    /// 队列空时必须大于 0([`new`](Self::new) 保证 `cap` 不是 0),否则没有东西可发、也就没人再来取,会一直停着。单份属性至多 64 KB,
    /// 所以两个上限都不能调到比这还小。
    pub fn room(&self) -> usize {
        match self.attr_bytes + self.flow_bytes < self.attr_cap {
            true => self.cap.saturating_sub(self.reach + self.unreach),
            false => 0,
        }
    }

    /// 排着的规则占满了额度:撤销也先别交来。已经收下的一条不丢,发掉一些就又能收。
    ///
    /// 普通前缀没有这一说。
    pub fn full(&self) -> bool {
        self.flow_bytes > 0 && self.attr_bytes + self.flow_bytes >= self.attr_cap
    }

    fn unlink(&mut self, i: u32) {
        let Px {
            bucket, prev, next, ..
        } = self.px[i as usize];
        let bucket = bucket & !UNSENT;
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
        (p.bucket, p.prev, p.next) = (p.bucket & UNSENT | bucket, tail, NIL);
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

    /// 属性相同的桶;没有就新建。
    fn bucket(&mut self, attrs: ExtAttrs) -> u32 {
        // 桶释放后属性是空的,不会误认;空属性自己不走这条路
        let r = self.recent;
        if r != WITHDRAW && attrs.heap_bytes() != 0 && self.bk[r as usize].attrs.ptr_eq(&attrs) {
            return r;
        }
        let h = hash(&attrs);
        let bk = &self.bk;
        let same = |i: &u32| bk[*i as usize].hash == h && bk[*i as usize].attrs == attrs;
        if let Some(&i) = self.bk_index.find(h, same) {
            self.recent = i;
            return i;
        }
        let bytes = attrs.heap_bytes();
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
        i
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

    /// 排一条变化。`attrs` 为 `None` 是撤销。满没满由调用者先看 [`room`](Self::room),这里总是收下。
    ///
    /// `had`:这一条以前交来过、没撤,对端可能有。从没发给对端的,撤掉时直接忘掉,所以排着的撤销不会超过对端已有的。
    /// `l`:带标签的地址族这一条的标签,别的给空的。标签不算属性,只换标签也照排。
    pub fn change(&mut self, net: Net, id: u32, attrs: Option<ExtAttrs>, l: SentLabels, had: bool) {
        if l.is_none() && self.labels.is_empty() {
            self.queue(net, id, attrs, had);
        } else {
            self.queue_labeled(net, id, attrs, l, had);
        }
    }
    /// 每次入队都写标签,没有也要:格子会重用,留着上一条的就发错了。
    /// 空出来的格子不清,下次用到时盖掉。
    #[cold]
    fn queue_labeled(
        &mut self,
        net: Net,
        id: u32,
        attrs: Option<ExtAttrs>,
        l: SentLabels,
        had: bool,
    ) {
        self.queue(net, id, attrs, had);
        // 再找一遍是哪一格:不让不带标签的那条路为此多做一步。没发过就撤掉的不排,找不到
        let px = &self.px;
        let same = |i: &u32| px[*i as usize].id == id && px[*i as usize].net == net;
        let at = self.px_index.find(px_hash(&net, id), same);
        if let Some(i) = at.map(|i| *i as usize) {
            if self.labels.len() <= i {
                self.labels.resize(i + 1, None);
            }
            self.labels[i] = l;
        }
    }
    fn queue(&mut self, net: Net, id: u32, attrs: Option<ExtAttrs>, had: bool) {
        let h = px_hash(&net, id);
        let px = &self.px;
        let same = |i: &u32| px[*i as usize].id == id && px[*i as usize].net == net;
        let found = self.px_index.find(h, same).copied();
        if let (Some(i), None) = (found, &attrs) {
            let old = self.px[i as usize].bucket;
            if old & UNSENT != 0 {
                self.forget(i);
                self.release(old & !UNSENT);
                return;
            }
        }
        let unsent = if had || attrs.is_none() { 0 } else { UNSENT };
        let b = match attrs {
            None => WITHDRAW,
            Some(a) => self.bucket(a),
        };
        let i = match found {
            Some(i) => {
                // 换到同一个桶时也要挪到队尾,和 BIRD 一致
                let old = self.px[i as usize].bucket & !UNSENT;
                self.unlink(i);
                self.link(i, b);
                self.release(old);
                return;
            }
            None => {
                // 排着期间占着,取出时放手([`forget`](Self::forget))
                hold(&net);
                self.flow_bytes += flow_cost(&net);
                let p = Px {
                    hash: h,
                    net,
                    id,
                    bucket: unsent,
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
    }

    /// 把一个前缀从队列里去掉。不释放空桶。
    fn forget(&mut self, i: u32) -> (Net, u32, Option<FlowPin>) {
        let Px { hash, net, id, .. } = self.px[i as usize];
        self.unlink(i);
        if let Ok(e) = self.px_index.find_entry(hash, |x| *x == i) {
            e.remove();
        }
        self.px_free.push(i);
        self.flow_bytes -= flow_cost(&net);
        let pin = FlowPin::of(&net);
        release(&net);
        (net, id, pin)
    }

    fn pop(&mut self, bucket: u32) -> Option<(Net, u32, Option<FlowPin>)> {
        match self.bk[bucket as usize].head {
            NIL => None,
            i => Some(self.forget(i)),
        }
    }

    #[cold]
    fn put_labeled(&mut self, o: &mut Vec<u8>, bucket: u32, w: &Write, s: Shape, end: usize) {
        loop {
            let i = self.bk[bucket as usize].head;
            if i == NIL {
                break;
            }
            let n = self.labels.get(i as usize);
            let n = n.and_then(Option::as_ref).map_or(0, |l| l.len());
            if o.len() + s.max_len(n) > end {
                break;
            }
            let l = self.labels.get_mut(i as usize).and_then(Option::take);
            // 撤销时标签栏的内容没有意义
            let l = l.filter(|_| bucket != WITHDRAW);
            let (net, id, _held) = self.forget(i);
            // 放不下的在入队之前就挡掉了
            let ok = s.put(
                o,
                w.add_path.then_some(id),
                l.as_ref().map_or(&[], |l| &l[..]),
                &net,
            );
            debug_assert!(ok, "{net}");
        }
    }

    fn put_nlris(&mut self, o: &mut Vec<u8>, bucket: u32, w: &Write, end: usize) {
        if let Some(shape) = w.shape {
            return self.put_labeled(o, bucket, w, shape, end);
        }
        while o.len() + NLRI_MAX <= end || w.af.is_flow() {
            if w.af.is_flow() && !self.fits(bucket, end.saturating_sub(o.len())) {
                break;
            }
            let Some((net, id, _held)) = self.pop(bucket) else {
                break;
            };
            put_nlri(o, w.add_path.then_some(id), &net);
        }
    }
    /// flowspec:排头那条放不放得下。
    fn fits(&self, bucket: u32, room: usize) -> bool {
        match self.bk[bucket as usize].head {
            NIL => true,
            i => nlri_len(&self.px[i as usize].net) <= room,
        }
    }
    /// 排头那些长得空报文里也放不下的,拿出这个桶:宣告的改成撤销,对端手里可能还有同一条规则的旧属性;
    /// 连撤销都放不下的只能丢掉,那样长的从来没发出去过。都记进 `too_long`。
    fn drop_oversized(&mut self, bucket: u32, room: usize, too_long: &mut Vec<Net>) {
        while !self.fits(bucket, room) {
            let i = self.bk[bucket as usize].head;
            too_long.push(self.px[i as usize].net);
            if bucket == WITHDRAW {
                self.forget(i);
            } else {
                self.unlink(i);
                self.link(i, WITHDRAW);
            }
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
            if w.af.is_flow() {
                // 撤销的报文最空;发得出去的才撤得掉
                self.drop_oversized(WITHDRAW, w.max_len - HEADER - 11, too_long);
            }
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
                    if w.af.is_flow() {
                        let room = (end - ab.len()).saturating_sub(o.len());
                        self.drop_oversized(b, room, too_long);
                        if self.bk[b as usize].head == NIL {
                            self.bk[b as usize].attrs = attrs;
                            self.free_bucket(b);
                            o.truncate(start);
                            continue;
                        }
                    }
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
        b + self.flow_bytes
            + self.px.capacity() * std::mem::size_of::<Px>()
            + self.labels.capacity() * std::mem::size_of::<SentLabels>()
            + self.bk.capacity() * std::mem::size_of::<Bucket>()
            + (self.px_index.capacity() + self.bk_index.capacity()) * 5
    }

    /// 排空后把大块内存还回去。
    fn shrink(&mut self) {
        if self.is_empty() && self.px.capacity() > 1024 {
            let attr_cap = self.attr_cap;
            *self = Queue::new(self.cap);
            self.attr_cap = attr_cap;
        }
    }
}

#[cfg(test)]
impl Queue {
    fn push(&mut self, net: Net, id: u32, attrs: Option<ExtAttrs>) {
        self.change(net, id, attrs, None, true);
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
    /// 不带标签。
    fn no() -> SentLabels {
        None
    }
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

    /// 到了上限就说满,但已经取来的一条不丢;发掉一些又有地方。
    #[test]
    fn full_queue_keeps_what_it_is_given() {
        let mut q = Queue::new(10);
        for i in 1..=20 {
            q.push(net(i), 0, Some(attrs(1)));
        }
        assert_eq!((q.pending().0, q.room()), (20, 0));
        for i in 11..=20 {
            q.push(net(i), 0, None);
        }
        assert_eq!((q.pending(), q.room()), ((10, 10), 0));
        q.push(net(1), 0, None);
        assert_eq!((q.pending(), q.room()), ((9, 11), 0));
        let (r, u) = drain(&mut q, &W);
        assert_eq!((r.len(), u.len(), q.room()), (9, 11, 10));
    }

    /// 对端手里有一整张表、又不收,这时整张表撤掉:取到上限就停,发掉一些接着取,一条不少、一条不重。
    #[test]
    fn withdrawals_take_up_room() {
        const N: u32 = 5000;
        for cap in [0, 1, 1000] {
            let mut q = Queue::new(cap);
            let (mut next, mut most, mut full) = (0, 0, 0);
            let mut gone = vec![];
            loop {
                while next < N && q.room() > 0 {
                    q.change(net(next), 0, None, no(), true);
                    next += 1;
                }
                most = most.max(q.pending().1);
                full += u32::from(q.room() == 0);
                // 排空了还不让取,就再也没人来取了
                assert!(next == N || !q.is_empty());
                let mut o = vec![];
                if !q.create(&W, &mut o, &mut vec![]) {
                    break;
                }
                let mut d = &o[2..2 + be16(&o, 0).unwrap() as usize];
                while !d.is_empty() {
                    gone.push(next_nlri(&mut d, true, false).unwrap().1);
                }
            }
            assert!(most <= cap.max(1), "{most}");
            assert!(full > 1, "没有真的满过");
            assert_eq!(gone, (0..N).map(net).collect::<Vec<_>>());
            assert!(q.room() > 0);
        }
    }

    /// 前缀数固定、属性不断变:桶和内存都不能涨。
    #[test]
    fn churn_does_not_grow() {
        let mut q = Queue::new(1000);
        let mut steady = 0;
        for i in 0..600_000u32 {
            q.push(net(1 + i % 100), 0, Some(attrs(i)));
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
    fn attribute_bytes_count_towards_full() {
        let mut q = Queue::new(1 << 20);
        q.attr_cap = 10 * attrs(0).heap_bytes();
        for i in 0..50 {
            assert_eq!(q.room() > 0, i < 10);
            q.push(net(1 + i), 0, Some(attrs(i)));
        }
        assert_eq!(q.pending().0, 50);
        // 换成别的前缀已有的属性,原来那份就放掉了
        for i in 5..50 {
            q.push(net(1 + i), 0, Some(attrs(0)));
        }
        assert!(q.room() > 0);
        let (r, u) = drain(&mut q, &W);
        assert_eq!((r.len(), u.len()), (50, 0));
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

    fn rule(ports: u32, first: u32) -> (Net, FlowPin) {
        use rbird_core::flow::*;
        let mut b = Builder::default();
        let l: Vec<_> = (0..ports).map(|i| (OP_EQ, first + i)).collect();
        b.ops(ty::PORT, &l);
        b.finish(false).unwrap().into_net().unwrap()
    }
    /// 发空队列:(宣告的, 撤销的, 说发不出去的)
    fn drain_flows(q: &mut Queue, w: &Write) -> (Vec<Net>, Vec<Net>, Vec<Net>) {
        let (mut r, mut u, mut long) = (vec![], vec![], vec![]);
        loop {
            let mut o = vec![];
            if !q.create(w, &mut o, &mut long) {
                return (r, u, long);
            }
            assert!(o.len() + HEADER <= w.max_len, "{}", o.len());
            let ty = o[5];
            let n = be16(&o, 6).unwrap() as usize;
            let (mut d, l) = match ty {
                MP_REACH => (&o[8 + 3 + 1 + 1..8 + n], &mut r),
                MP_UNREACH => (&o[8 + 3..8 + n], &mut u),
                t => panic!("{t}"),
            };
            while !d.is_empty() {
                let (_, net, _) = next_flow(&mut d, true, w.add_path, true).unwrap().unwrap();
                l.push(net);
            }
        }
    }
    const FLOW: Write = Write { af: Af::FLOW4, ..W };

    /// 属性长得让规则装不下时改发撤销,对端不会留着这条规则的旧属性;连撤销都装不下的才丢。都要报。
    #[test]
    fn rules_that_do_not_fit_are_withdrawn() {
        let mut long = ExtAttrs::default();
        let c: Vec<u32> = (0..700).collect();
        long.put_bgp(rbird_bgp_types::attr::COMMUNITY, AttrRef::Clist(&c));
        // 端口都大于 255,每个 3 字节:一条约 1500 字节,一条约 4090 字节
        let (small, _a) = rule(3, 1000);
        let (big, _b) = rule(500, 2000);
        let (huge, _c) = rule(1360, 3000);
        let mut q = Queue::new(1 << 20);
        for n in [small, big, huge] {
            q.push(n, 0, Some(long.clone()));
        }
        let (r, u, mut lost) = drain_flows(&mut q, &FLOW);
        assert_eq!((r, u), (vec![small], vec![big]));
        lost.sort();
        lost.dedup();
        let mut want = vec![big, huge];
        want.sort();
        assert_eq!(lost, want);
        assert!(q.is_empty());
        // 属性短时都装得下的照发
        q.push(big, 0, Some(attrs(1)));
        assert_eq!(drain_flows(&mut q, &FLOW).0, [big]);
    }

    /// 对端不收,规则换个不停:没发出去过的,撤掉就忘;发过的,撤销一条不少。
    #[test]
    fn rules_never_sent_are_forgotten() {
        let mut q = Queue::new(1 << 20);
        let sent: Vec<_> = (0..10).map(|k| rule(1, 50_000 + k)).collect();
        for (n, _) in &sent {
            q.change(*n, 0, Some(attrs(1)), no(), false);
        }
        assert_eq!(drain_flows(&mut q, &FLOW).0.len(), 10);
        for k in 0..20_000 {
            let (n, pin) = rule(1, 100_000 + k);
            q.change(n, 0, Some(attrs(k % 5)), no(), false);
            // 换过属性也一样
            q.change(n, 0, Some(attrs(k % 7)), no(), true);
            q.change(n, 0, None, no(), true);
            drop(pin);
            assert!(FlowPin::of(&n).is_none());
        }
        assert!(q.is_empty() && q.flow_bytes == 0);
        assert!(q.bk_index.is_empty());
        // 发过的:撤了又加、又撤,最后仍是撤销
        for (n, _) in &sent {
            q.change(*n, 0, None, no(), true);
            q.change(*n, 0, Some(attrs(2)), no(), false);
            q.change(*n, 0, None, no(), true);
        }
        let (r, u, _) = drain_flows(&mut q, &FLOW);
        assert_eq!((r.len(), u.len()), (0, 10));
        assert_eq!(q.flow_bytes, 0);
    }

    /// 随机地加、改、撤、发:对端最后和该有的一样;每条撤销撤的都是对端有的;排着的撤销不超过对端有的条数。
    #[test]
    fn withdrawals_never_exceed_what_the_peer_has() {
        use std::collections::BTreeMap;
        let w = Write {
            add_path: true,
            ..W
        };
        let mut x = 88172645463325252u64;
        let mut rnd = |n: u32| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 33) as u32 % n
        };
        for round in 0..30 {
            let mut q = Queue::new(1 << 20);
            // (该有的, 对端有的):值是 MED
            let (mut want, mut peer) = (BTreeMap::new(), BTreeMap::<(Net, u32), u32>::new());
            let send = |q: &mut Queue, peer: &mut BTreeMap<(Net, u32), u32>| -> bool {
                let mut o = vec![];
                if !q.create(&w, &mut o, &mut vec![]) {
                    return false;
                }
                let wl = be16(&o, 0).unwrap() as usize;
                let al = be16(&o, 2 + wl).unwrap() as usize;
                let mut d = &o[2..2 + wl];
                while !d.is_empty() {
                    let (id, n) = next_nlri(&mut d, true, true).unwrap();
                    assert!(peer.remove(&(n, id)).is_some(), "撤了对端没有的 {n}");
                }
                let mut d = &o[4 + wl + al..];
                // 只带 MED 一个属性,值在末尾四个字节
                let med = (al > 0).then(|| be32(&o, 4 + wl + al - 4).unwrap());
                while !d.is_empty() {
                    let (id, n) = next_nlri(&mut d, true, true).unwrap();
                    peer.insert((n, id), med.unwrap());
                }
                true
            };
            for _ in 0..4000 {
                // 一半的轮次里前缀很多、几乎不重复:来了又走的不能攒下
                let many = if round % 2 == 0 { 40 } else { 1 << 24 };
                let k = match want.len() {
                    n if n > 0 && rnd(2) == 0 => *want.keys().nth(rnd(n as u32) as usize).unwrap(),
                    _ => (net(1 + rnd(many)), rnd(3)),
                };
                let had = want.contains_key(&k);
                if had && rnd(3) > 0 {
                    want.remove(&k);
                    q.change(k.0, k.1, None, no(), true);
                } else {
                    let m = rnd(4);
                    want.insert(k, m);
                    q.change(k.0, k.1, Some(attrs(m)), no(), had);
                }
                assert!(
                    q.pending().1 <= peer.len(),
                    "{:?} {}",
                    q.pending(),
                    peer.len()
                );
                if rnd(60) == 0 {
                    send(&mut q, &mut peer);
                }
            }
            while send(&mut q, &mut peer) {}
            assert_eq!(peer, want, "{round}");
        }
    }

    /// 正文算进额度:满了说得出来,发掉一些又能收;一条没丢。
    #[test]
    fn rule_text_counts() {
        let mut q = Queue::new(1 << 20);
        q.attr_cap = 100_000;
        let mut n = 0;
        while q.room() > 0 {
            assert!(!q.full());
            q.change(
                rule(300, 10_000 + n * 300).0,
                0,
                Some(attrs(1)),
                no(),
                false,
            );
            n += 1;
        }
        // 一条约 900 字节正文,另算表项
        assert!((70..100).contains(&n), "{n}");
        assert!(q.full() && q.heap_bytes() > 100_000);
        assert!(q.create(&FLOW, &mut vec![], &mut vec![]));
        assert!(q.room() > 0 && !q.full());
        let (r, u, lost) = drain_flows(&mut q, &FLOW);
        assert!(r.len() < n as usize && r.len() + 5 > n as usize);
        assert!(u.is_empty() && lost.is_empty() && q.flow_bytes == 0);
    }

    /// 排着的规则由队列占着:别处都放手了也还发得出去,发完当场没了;会话断了丢掉的也一样。
    #[test]
    fn queued_rules_are_kept_until_sent() {
        for cut in [false, true] {
            let mut q = Queue::new(1 << 20);
            let mut ids = vec![];
            for k in 0..200 {
                let (n, pin) = rule(2, 20_000 + k * 2);
                q.push(n, 0, (k % 3 > 0).then(|| attrs(k % 5)));
                q.push(n, 0, (k % 2 > 0).then(|| attrs(k % 7)));
                ids.push(n);
                drop(pin);
            }
            assert!(ids.iter().all(|n| FlowPin::of(n).is_some()));
            if cut {
                q.clear();
            } else {
                let (r, u, _) = drain_flows(&mut q, &FLOW);
                assert_eq!((r.len(), u.len()), (100, 100));
            }
            assert!(ids.iter().all(|n| FlowPin::of(n).is_none()), "{cut}");
        }
    }

    const L: Write = Write {
        af: Af::IPV4_MPLS,
        shape: Some(Shape {
            v4: true,
            mpls: true,
            vpn: false,
        }),
        add_path: true,
        ..W
    };
    /// 发空,逐条列出 (前缀, 路径编号, 标签);撤销的标签是 `None`。没给标签的,标签栏写的是 0
    /// (会话总会给:没有就给隐式空标签)。
    fn wire(q: &mut Queue) -> Vec<(Net, u32, Option<Vec<u32>>)> {
        let mut got = vec![];
        let mut o = vec![];
        while q.create(&L, &mut o, &mut vec![]) {
            assert_eq!(be16(&o, 0), Some(0));
            let mut d = &o[4..];
            while !d.is_empty() {
                let ext = d[0] & EXT_LEN != 0;
                let (n, at) = match ext {
                    true => (be16(d, 2).unwrap() as usize, 4),
                    false => (d[2] as usize, 3),
                };
                let (code, mut v) = (d[1], &d[at..at + n]);
                d = &d[at + n..];
                let reach = code == MP_REACH;
                if !reach && code != MP_UNREACH {
                    continue;
                }
                v = &v[if reach { 5 + v[3] as usize } else { 3 }..];
                while !v.is_empty() {
                    let mut l = crate::labeled::Labels::new();
                    let (id, n) = L.shape.unwrap().next(&mut v, true, reach, &mut l).unwrap();
                    got.push((n, id, reach.then(|| l.to_vec())));
                }
            }
            o.clear();
        }
        got
    }
    fn hop(med: u32) -> ExtAttrs {
        let mut a = attrs(med);
        let nh = AttrRef::NextHop("192.0.2.1".parse().unwrap(), None);
        a.put_bgp(rbird_bgp_types::attr::NEXT_HOP, nh);
        a
    }
    fn l(x: &[u32]) -> SentLabels {
        Some(std::sync::Arc::new(x.into()))
    }

    /// 没发过就撤掉的空出一格,下一条用到它:不能带着上一条的标签。
    #[test]
    fn a_reused_slot_has_no_old_label() {
        let mut q = Queue::new(1 << 20);
        q.change(net(1), 0, Some(hop(1)), l(&[1000, 2000]), false);
        q.change(net(1), 0, None, no(), true);
        assert!(q.is_empty());
        q.change(net(2), 0, Some(hop(1)), no(), false);
        q.change(net(3), 0, Some(hop(1)), l(&[77]), false);
        assert_eq!(q.px.len(), 2, "没用到空出来的那格,没测到");
        let want = [(net(2), 0, Some(vec![0])), (net(3), 0, Some(vec![77]))];
        assert_eq!(wire(&mut q), want);
    }
    /// 排着的时候从带标签改成不带。
    #[test]
    fn a_label_taken_away_while_queued() {
        let mut q = Queue::new(1 << 20);
        q.change(net(1), 0, Some(hop(1)), l(&[1000]), false);
        q.change(net(1), 0, Some(hop(1)), no(), true);
        assert_eq!(wire(&mut q), [(net(1), 0, Some(vec![0]))]);
    }
    /// 属性没变、只换了标签:发过的要重发,还排着的发新的那个。
    #[test]
    fn a_new_label_alone_is_sent_again() {
        let mut q = Queue::new(1 << 20);
        q.change(net(1), 0, Some(hop(1)), l(&[1000]), false);
        assert_eq!(wire(&mut q), [(net(1), 0, Some(vec![1000]))]);
        q.change(net(1), 0, Some(hop(1)), l(&[1001]), true);
        assert_eq!(wire(&mut q), [(net(1), 0, Some(vec![1001]))]);
        q.change(net(1), 0, Some(hop(1)), l(&[1002]), true);
        q.change(net(1), 0, Some(hop(1)), l(&[1003]), true);
        assert_eq!(wire(&mut q), [(net(1), 0, Some(vec![1003]))]);
    }
    /// 同一前缀两条路径、属性一样、标签不同:各发各的;撤一条不碍另一条。
    #[test]
    fn paths_keep_their_own_labels() {
        let mut q = Queue::new(1 << 20);
        q.change(net(1), 1, Some(hop(1)), l(&[1000]), false);
        q.change(net(1), 2, Some(hop(1)), l(&[2000, 3]), false);
        let want = [
            (net(1), 1, Some(vec![1000])),
            (net(1), 2, Some(vec![2000, 3])),
        ];
        assert_eq!(wire(&mut q), want);
        q.change(net(1), 2, Some(hop(1)), l(&[2001]), true);
        q.change(net(1), 1, None, no(), true);
        let want = [(net(1), 1, None), (net(1), 2, Some(vec![2001]))];
        assert_eq!(wire(&mut q), want);
    }
}
