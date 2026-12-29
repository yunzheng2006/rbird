//! 标签路由归谁。
//!
//! 内核里一个标签只有一条路由,没有 metric 可以隔开,替换和删除也不看原来是谁写的。所以动手之前先问
//! 这个标签现在归谁,不是自己的不动。问和动之间总有一小段空档,别人可能正好在里面换掉它:另开一个
//! 套接字听标签路由的变更,动完核对一遍,误动了的照内核给的原样写回去。
//!
//! 变更通知在改动的当场发,排在内核那把大锁里,所以次序就是真实的次序,而且我们的请求一返回,之前的
//! 都已经到了。通知带着发起者的端口;删除的那条带着被删路由的完整内容。

use super::{u16_at, Attrs, Builder, Msg, Msgs, Socket, RX_BUF};
use crate::nl::route::RTPROT_BIRD;
use std::collections::HashMap;
use std::io;

const RTA_DST: u16 = 1;
const RTA_MULTIPATH: u16 = 9;
const RTNLGRP_MPLS_ROUTE: u32 = 27;
/// 要路由本身,不要"往哪里转发"的结果:下一跳断着时后者答的是错误。
const RTM_F_FIB_MATCH: u32 = 0x2000;
/// 写回时又撞上别人在改,再来几次。
const TRIES: u32 = 3;

/// 被我们误动的、别人的一条。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Harm {
    pub label: u32,
    pub protocol: u8,
    /// 写回去了(或者别人自己又写上了)。
    pub restored: bool,
}

/// 一条标签路由报文:哪个标签、谁写的。
fn label_of(m: &Msg<'_>) -> Option<(u32, u8)> {
    let h: &[u8; 12] = m.body.first_chunk()?;
    if h[0] != libc::AF_MPLS as u8 {
        return None;
    }
    let (_, v) = Attrs(m.body.get(12..)?).find(|a| a.0 == RTA_DST)?;
    // 只有一个标签的;成串的 rbird 不会写
    let v: &[u8; 4] = v.try_into().ok()?;
    Some((u32::from_be_bytes(*v) >> 12, h[5]))
}

fn head(b: &mut Builder, ty: u16, flags: i32, seq: u32, rtm_flags: u32) {
    b.begin(ty, (flags | libc::NLM_F_REQUEST) as u16, seq);
    let mut h = [0u8; 12];
    (h[0], h[1]) = (libc::AF_MPLS as u8, 20);
    (h[4], h[5]) = (libc::RT_TABLE_MAIN, RTPROT_BIRD);
    (h[6], h[7]) = (libc::RT_SCOPE_UNIVERSE, libc::RTN_UNICAST);
    h[8..].copy_from_slice(&rtm_flags.to_ne_bytes());
    if ty == libc::RTM_GETROUTE {
        // 严格检查时查询只许填地址族、长度和标志
        h[4..8].fill(0);
    }
    b.raw(&h);
}
fn dst(b: &mut Builder, label: u32) {
    b.attr(RTA_DST, &(label << 12 | 1 << 8).to_be_bytes());
}

/// 照通知里的内容重新写一遍:只新增,已经有了就算了。
fn put_back(b: &mut Builder, seq: u32, body: &[u8]) {
    let fl = libc::NLM_F_REQUEST | libc::NLM_F_CREATE | libc::NLM_F_EXCL;
    b.begin(libc::RTM_NEWROUTE, fl as u16, seq);
    let mut v = body.to_vec();
    // 断没断之类的状态是内核报的,不能带回去
    if let Some(f) = v.get_mut(8..12) {
        f.fill(0);
    }
    let mut at = 12;
    while let (Some(len), Some(ty)) = (u16_at(&v, at), u16_at(&v, at + 2)) {
        let len = len as usize;
        if len < 4 {
            break;
        }
        if ty & 0x3fff == RTA_MULTIPATH {
            let (mut h, end) = (at + 4, (at + len).min(v.len()));
            while h + 8 <= end {
                let n = u16_at(&v, h).unwrap_or(0) as usize;
                v[h + 2] = 0;
                if n < 8 {
                    break;
                }
                h += super::align(n);
            }
        }
        at += super::align(len);
    }
    b.raw(&v);
    b.end();
}

/// 听着标签路由的变更,从 [`owners`](Self::owners) 那一刻起记。
pub struct Watch {
    ask: Socket,
    hear: Socket,
    /// 写内核的套接字的端口:通知里用它认出哪些是我们自己动的。
    me: u32,
    buf: Vec<u8>,
}

impl Watch {
    pub fn new(writer: &Socket) -> io::Result<Self> {
        let ask = Socket::open(0)?;
        ask.set_cap_ack()?;
        ask.set_rcvbuf(2 << 20)?;
        let hear = Socket::open(0)?;
        // 一批几百条,每条在内核里按一千字节左右记账
        hear.set_rcvbuf(4 << 20)?;
        hear.join(RTNLGRP_MPLS_ROUTE)?;
        Ok(Self {
            ask,
            hear,
            me: writer.port()?,
            buf: vec![0; RX_BUF],
        })
    }

    /// 这几个标签现在各是谁写的,没有是 `None`。之前积着的通知都不要了。
    pub fn owners(&mut self, labels: &[u32]) -> io::Result<Vec<Option<u8>>> {
        loop {
            match self.hear.recv(&mut self.buf, false) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                // 之前的丢了不要紧
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {}
                Err(e) => return Err(e),
            }
        }
        // 上一次没问完的也不要了
        while self.ask.recv(&mut self.buf, false).is_ok() {}
        let mut b = Builder::default();
        for (i, l) in labels.iter().enumerate() {
            head(&mut b, libc::RTM_GETROUTE, 0, i as u32 + 1, RTM_F_FIB_MATCH);
            dst(&mut b, *l);
            b.end();
        }
        self.ask.send(b.bytes())?;
        let mut out: Vec<Option<Option<u8>>> = vec![None; labels.len()];
        let mut left = labels.len();
        while left > 0 {
            // 发送返回时内核已经答完了,收不到就是真没有
            let n = self.ask.recv(&mut self.buf, false)?;
            for m in Msgs(self.buf.get(..n).unwrap_or(&[])) {
                let i = m.seq.wrapping_sub(1) as usize;
                let Some(slot) = out.get_mut(i).filter(|s| s.is_none()) else {
                    continue;
                };
                *slot = Some(match m.error() {
                    // 没有这个标签
                    Some(libc::ENETUNREACH | libc::ENOENT | libc::ESRCH) => None,
                    Some(0) => continue,
                    Some(e) => return Err(io::Error::from_raw_os_error(e)),
                    None => match label_of(&m) {
                        Some((l, p)) if labels.get(i) == Some(&l) => Some(p),
                        _ => return Err(io::ErrorKind::InvalidData.into()),
                    },
                });
                left -= 1;
            }
        }
        Ok(out.into_iter().map(Option::flatten).collect())
    }

    /// 从上次问归属到现在,我们自己动掉的里有哪些是别人的:标签,和它原来的报文体。
    fn harmed(&mut self) -> io::Result<Vec<(u32, Vec<u8>)>> {
        let mut theirs: HashMap<u32, Vec<u8>> = HashMap::new();
        let mut out = Vec::new();
        loop {
            let n = match self.hear.recv(&mut self.buf, false) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(out),
                Err(e) => return Err(e),
            };
            for m in Msgs(self.buf.get(..n).unwrap_or(&[])) {
                let Some((label, by)) = label_of(&m) else {
                    continue;
                };
                let new = m.ty == libc::RTM_NEWROUTE;
                let before = theirs.remove(&label);
                if m.pid == self.me {
                    match before {
                        Some(b) => out.push((label, b)),
                        // 删除的通知带的是被删的那条
                        None if !new && by != RTPROT_BIRD => out.push((label, m.body.to_vec())),
                        None => {}
                    }
                } else if new && by != RTPROT_BIRD {
                    theirs.insert(label, m.body.to_vec());
                }
            }
        }
    }

    /// 核对刚才动过的,误动了的写回去。通知没收全时返回 `ENOBUFS`:不知道有没有误动。
    pub fn make_good(&mut self, writer: &Socket) -> io::Result<Vec<Harm>> {
        let mut done = Vec::new();
        let mut todo = self.harmed()?;
        for _ in 0..TRIES {
            if todo.is_empty() {
                break;
            }
            // 同一个标签动过几次,留最后那一条
            let last: HashMap<u32, Vec<u8>> = todo.into_iter().collect();
            let labels: Vec<u32> = last.keys().copied().collect();
            let now = self.owners(&labels)?;
            let mut b = Builder::default();
            let mut sent = Vec::new();
            for (l, owner) in labels.iter().zip(now) {
                let body = &last[l];
                let harm = Harm {
                    label: *l,
                    protocol: body.get(5).copied().unwrap_or(0),
                    restored: true,
                };
                match owner {
                    // 别人自己又写上了
                    Some(p) if p != RTPROT_BIRD => {
                        done.push(harm);
                        continue;
                    }
                    Some(_) => {
                        head(&mut b, libc::RTM_DELROUTE, 0, 0, 0);
                        dst(&mut b, *l);
                        b.end();
                    }
                    None => {}
                }
                sent.push(harm);
                put_back(&mut b, sent.len() as u32, body);
            }
            if !b.is_empty() {
                writer.send(b.bytes())?;
            }
            while let Ok(n) = writer.recv(&mut self.buf, false) {
                for m in Msgs(self.buf.get(..n).unwrap_or(&[])) {
                    let bad = m.error().filter(|e| *e != 0 && *e != libc::EEXIST);
                    if let (Some(_), Some(h)) =
                        (bad, sent.get_mut((m.seq as usize).wrapping_sub(1)))
                    {
                        h.restored = false;
                    }
                }
            }
            done.append(&mut sent);
            // 写回时先删自己那条,又可能碰着别人的
            todo = self.harmed()?;
        }
        Ok(done)
    }
}

/// 只给测试和核对用:从报文体里取标志位。
#[cfg(test)]
fn flags(body: &[u8]) -> Option<u32> {
    super::u32_at(body, 8)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 写回去的除了状态位都和原来一样;乱的长度不越界。
    #[test]
    fn a_route_is_put_back_as_it_was() {
        let mut b = Builder::default();
        head(&mut b, libc::RTM_NEWROUTE, 0, 7, 0x11);
        dst(&mut b, 100);
        let at = b.open(RTA_MULTIPATH);
        for f in [1u8, 16] {
            let nh = b.len();
            b.raw(&[0, 0, f, 0]);
            b.raw(&5u32.to_ne_bytes());
            b.attr(18, &[2, 0, 192, 0, 2, 1]);
            b.close(nh);
        }
        b.close(at);
        b.end();
        let one = |b: &Builder| Msgs(b.bytes()).next().map(|m| m.body.to_vec());
        let was = one(&b).unwrap();
        assert_eq!(
            label_of(&Msgs(b.bytes()).next().unwrap()),
            Some((100, RTPROT_BIRD))
        );
        let mut c = Builder::default();
        put_back(&mut c, 9, &was);
        let now = one(&c).unwrap();
        assert_eq!((flags(&was), flags(&now)), (Some(0x11), Some(0)));
        let diff: Vec<_> = (0..was.len()).filter(|i| was[*i] != now[*i]).collect();
        // 标志一处,两个下一跳各一处
        assert_eq!(diff.len(), 3, "{diff:?}");
        for n in 0..was.len() {
            put_back(&mut Builder::default(), 1, &was[..n]);
        }
        crate::nl::testutil::mutate(&was, 20_000, |x| {
            put_back(&mut Builder::default(), 1, x);
            let _ = label_of(&Msg {
                ty: 0,
                flags: 0,
                seq: 0,
                pid: 0,
                body: x,
            });
        });
    }
}
