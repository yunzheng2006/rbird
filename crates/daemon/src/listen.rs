//! BGP 监听口。条件相同的会话共用一个套接字,由主线程持有;接进来的连接转给会话线程认领。

use crate::dev::device;
use rbird_bgp::{Incoming, ListenSpec};
use rbird_core::{IfIndex, Iface, ProtoId};
use rbird_sys::sock::{Md5Key, SockOpts, TcpListener, TcpStream};
use rbird_sys::{Interest, Reactor, Token};
use std::io;
use std::net::IpAddr;
use std::sync::Arc;

/// 监听口在主线程事件循环里的编号从这里起。
pub const TOKEN_BASE: u64 = 1 << 32;

#[derive(PartialEq, Eq, Clone)]
struct Key {
    addr: IpAddr,
    port: u16,
    iface: Option<String>,
    vrf: IfIndex,
    free_bind: bool,
}

struct Entry {
    key: Key,
    sock: TcpListener,
    token: u64,
    users: Vec<ProtoId>,
    keys: Keys,
}

/// 一个套接字上装着的 MD5 密钥,以及谁在用。内核里同一范围只有一条,要等最后一个使用者
/// 离开才能删:早删一步,别的会话就成了不验证。
#[derive(Default)]
struct Keys(Vec<(ProtoId, Md5Key)>);

#[derive(Debug, PartialEq, Eq)]
enum Fix {
    Remove(Md5Key),
    /// 剩下的使用者密码不同:换成它的。
    Set(Md5Key),
}

impl Keys {
    fn same(a: &Md5Key, b: &Md5Key) -> bool {
        (a.remote, a.plen, a.scope) == (b.remote, b.plen, b.scope)
    }
    /// 内核里现在生效的就是这一把:后装的盖掉先装的,所以只看同一范围的最后一条。
    fn holds(&self, k: &Md5Key) -> bool {
        let last = self.0.iter().rev().find(|o| Self::same(&o.1, k));
        last.is_some_and(|o| o.1.password == k.password)
    }
    fn add(&mut self, who: ProtoId, k: Md5Key) {
        self.0.push((who, k));
    }
    fn remove(&mut self, who: ProtoId) -> Option<Fix> {
        let at = self.0.iter().position(|k| k.0 == who)?;
        let (_, k) = self.0.remove(at);
        // 内核里生效的是最后装上去的那条
        match self.0.iter().rev().find(|o| Self::same(&o.1, &k)) {
            None => Some(Fix::Remove(k)),
            Some((_, o)) if o.password != k.password => Some(Fix::Set(o.clone())),
            Some(_) => None,
        }
    }
}

/// 一条进来的连接,以及登记在收到它的那个监听口上的会话。
pub struct Arrival {
    pub what: Incoming,
    pub stream: TcpStream,
    pub owners: Arc<[ProtoId]>,
}

#[derive(Default)]
pub struct Listeners {
    list: Vec<Entry>,
    next: u64,
}

fn key(l: &ListenSpec) -> Key {
    Key {
        addr: l.addr,
        port: l.port,
        iface: l.iface.clone(),
        vrf: l.vrf,
        free_bind: l.free_bind,
    }
}

fn index_of(name: &Option<String>, ifs: &[Arc<Iface>]) -> IfIndex {
    name.as_ref()
        .and_then(|n| ifs.iter().find(|i| i.name == *n))
        .map_or(IfIndex(0), |i| i.index)
}

fn md5(l: &ListenSpec, ifs: &[Arc<Iface>]) -> Option<Md5Key> {
    let m = l.md5.as_ref()?;
    let host = if m.peer.addr.is_ipv4() { 32 } else { 128 };
    Some(Md5Key {
        remote: m.peer.addr,
        plen: (m.peer.len != host).then_some(m.peer.len),
        scope: index_of(&m.iface, ifs),
        password: m.key.clone(),
    })
}

/// 会话在第几轮能不能认领从某个监听口来的连接。`dynamic`:地址段的原协议;`trusted`:没有密码,
/// 或者在这个监听口上登记过。
///
/// 三轮:写明对端、收得了的;写明对端、第一轮没认的(停着,或者还没登记监听口:在等邻居、等锁);地址段。
/// 第二轮认领了也不收,连接到此为止。否则停用一个写明的会话,地址段马上替它另生成一个。
///
/// 密钥只装在会话自己登记的监听口上。没有登记的那些口(比如别的会话 `strict bind` 的具体地址)
/// 不替它验证,从那里来的连接等于没有密码,有密码的会话不能认。没密码的照 BIRD:都可以认。
pub fn claims(round: usize, dynamic: bool, running: bool, trusted: bool) -> bool {
    match round {
        0 => !dynamic && running && trusted,
        1 => !dynamic,
        _ => dynamic && (trusted || !running),
    }
}

fn in_range(a: IpAddr, k: &Md5Key) -> bool {
    let bits = |a: IpAddr| match a {
        IpAddr::V4(a) => (u128::from(u32::from(a)) << 96, 32),
        IpAddr::V6(a) => (u128::from(a), 128),
    };
    let ((x, n), (y, m)) = (bits(a), bits(k.remote));
    let len = u32::from(k.plen.unwrap_or(m)).min(128);
    n == m && (len == 0 || (x ^ y) >> (128 - len) == 0)
}

impl Listeners {
    /// 出错时第一项表示是不是密码设不上。成功时交回顺带取出的连接。
    pub fn add<M>(
        &mut self,
        r: &Reactor<M>,
        who: ProtoId,
        l: &ListenSpec,
        ifs: &[Arc<Iface>],
    ) -> Result<Vec<Arrival>, (bool, io::Error)> {
        let vrf = device(l.vrf, ifs).map_err(|e| (false, e))?;
        let k = key(l);
        let at = match self.list.iter().position(|e| e.key == k) {
            Some(i) => i,
            None => {
                let o = SockOpts {
                    bind_dev: l.iface.clone().or(vrf),
                    scope: index_of(&l.iface, ifs),
                    tos: Some(0xc0),
                    freebind: l.free_bind,
                    ..Default::default()
                };
                let sock = TcpListener::bind(l.addr, l.port, &o).map_err(|e| (false, e))?;
                self.next += 1;
                let token = TOKEN_BASE + self.next;
                r.register(&sock, Token(token), Interest::READ)
                    .map_err(|e| (false, e))?;
                self.list.push(Entry {
                    key: k,
                    sock,
                    token,
                    users: Vec::new(),
                    keys: Keys::default(),
                });
                self.list.len() - 1
            }
        };
        let e = &mut self.list[at];
        let mut early = Vec::new();
        // 同一把已经装着的不用再装,排着的连接也都是验证过的
        let held = |k: &Md5Key| e.keys.holds(k);
        let have = md5(l, ifs);
        if let Some(m) = have.clone().filter(held) {
            e.keys.add(who, m);
        } else if let Some(m) = have {
            if let Err(err) = e.sock.add_md5(&m) {
                if e.users.is_empty() {
                    self.list.remove(at);
                }
                return Err((true, err));
            }
            // 装上密钥之前就排进队列的连接没有验证过:这个对端的扔掉,别人的照常交出去
            early = take(e, usize::MAX);
            early.retain(|a| !in_range(a.what.remote, &m));
            e.keys.add(who, m);
        }
        e.users.push(who);
        Ok(early)
    }

    pub fn remove(&mut self, who: ProtoId, l: &ListenSpec) {
        let k = key(l);
        let Some(at) = self.list.iter().position(|e| e.key == k) else {
            return;
        };
        let e = &mut self.list[at];
        if let Some(u) = e.users.iter().position(|p| *p == who) {
            e.users.remove(u);
        }
        let fix = e.keys.remove(who);
        if e.users.is_empty() {
            self.list.remove(at);
            return;
        }
        let r = match &fix {
            None => Ok(()),
            Some(Fix::Remove(k)) => e.sock.remove_md5(k),
            Some(Fix::Set(k)) => e.sock.add_md5(k),
        };
        if let Err(e) = r {
            rbird_sys::log!(Warn, "BGP: Cannot update TCP MD5 key: {e}");
        }
    }

    /// 取出已到达的连接。一次不多取,免得连接洪水占住主线程。
    pub fn accept(&self, token: Token) -> Vec<Arrival> {
        match self.list.iter().find(|e| e.token == token.0) {
            Some(e) => take(e, 64),
            None => Vec::new(),
        }
    }
}

fn take(e: &Entry, max: usize) -> Vec<Arrival> {
    let owners: Arc<[ProtoId]> = e.users.as_slice().into();
    let mut v = Vec::new();
    // 队列长度由内核限着,取空就停
    while v.len() < max {
        let Ok(s) = e.sock.accept() else { break };
        if let (Ok(p), Ok(l)) = (s.peer(), s.local()) {
            let what = Incoming {
                remote: p.0,
                remote_port: p.1,
                local: l.0,
                local_port: l.1,
                iface: if p.2 .0 != 0 { p.2 } else { l.2 },
                vrf: e.key.vrf,
            };
            v.push(Arrival {
                what,
                stream: s,
                owners: owners.clone(),
            });
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbird_bgp::config::IpRange;
    use rbird_bgp::Md5Spec;
    use rbird_core::Secret;
    use rbird_sys::ReactorSize;
    use std::net::TcpStream as Std;
    use std::time::Duration;

    fn key_for(pw: &str) -> Md5Key {
        Md5Key {
            remote: "192.0.2.1".parse().unwrap(),
            plen: None,
            scope: IfIndex(0),
            password: Secret::new(pw),
        }
    }

    #[test]
    fn a_shared_key_stays_until_the_last_user_leaves() {
        let mut k = Keys::default();
        let (a, b) = (ProtoId(1), ProtoId(2));
        k.add(a, key_for("x"));
        k.add(b, key_for("x"));
        assert_eq!(k.remove(a), None);
        assert_eq!(k.remove(a), None);
        assert_eq!(k.remove(b), Some(Fix::Remove(key_for("x"))));
        assert!(!k.holds(&key_for("x")));
        k.add(a, key_for("x"));
        assert!(k.holds(&key_for("x")) && !k.holds(&key_for("y")));
        k.remove(a);
        // 密码不同:后装的生效,它走了要换回前一个的,而不是删光
        k.add(a, key_for("x"));
        k.add(b, key_for("y"));
        assert!(!k.holds(&key_for("x")), "已经被盖掉了");
        assert_eq!(k.remove(b), Some(Fix::Set(key_for("x"))));
    }

    #[test]
    fn a_missing_vrf_is_an_error_not_the_default_vrf() {
        assert_eq!(device(IfIndex(0), &[]).unwrap(), None);
        assert!(device(IfIndex(7), &[]).is_err());
        assert!(device(IfIndex(u32::MAX), &[]).is_err());
        let (r, _mb) = Reactor::<()>::new(ReactorSize::default()).unwrap();
        let mut l = Listeners::default();
        let mut s = spec(0, false);
        s.vrf = IfIndex(u32::MAX);
        let e = l.add(&r, ProtoId(1), &s, &[]).err().unwrap();
        assert!(!e.0 && l.list.is_empty(), "不得留下监听口");
    }

    #[test]
    fn sessions_with_a_password_only_claim_from_their_own_listener() {
        // 在跑的
        for (round, dynamic) in [(0, false), (2, true)] {
            assert!(claims(round, dynamic, true, true));
            assert!(!claims(round, dynamic, true, false));
        }
    }

    #[test]
    fn stopped_session_keeps_its_peer_from_the_range() {
        let rounds =
            |dynamic, running, trusted| [0, 1, 2].map(|r| claims(r, dynamic, running, trusted));
        assert!(rounds(false, true, true)[0]);
        // 停着的、在跑却没登记监听口的:没有登记也认领,但排在收得了的后面、地址段前面
        assert_eq!(rounds(false, true, false), [false, true, false]);
        assert_eq!(rounds(false, false, false), [false, true, false]);
        assert_eq!(rounds(false, false, true), [false, true, false]);
        assert_eq!(rounds(true, true, true), [false, false, true]);
        assert_eq!(rounds(true, false, false), [false, false, true]);
    }

    #[test]
    fn ranges() {
        let mut k = key_for("x");
        k.plen = Some(24);
        assert!(in_range("192.0.2.200".parse().unwrap(), &k));
        assert!(!in_range("192.0.3.1".parse().unwrap(), &k));
        assert!(!in_range("2001:db8::1".parse().unwrap(), &k));
        k.plen = Some(0);
        assert!(in_range("198.51.100.1".parse().unwrap(), &k));
    }

    fn spec(port: u16, md5: bool) -> ListenSpec {
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        ListenSpec {
            addr: lo,
            port,
            iface: None,
            vrf: IfIndex(0),
            free_bind: false,
            md5: md5.then(|| Md5Spec {
                local: None,
                peer: IpRange { addr: lo, len: 32 },
                iface: None,
                key: Secret::new("k"),
            }),
        }
    }

    /// 真套接字:没有签名的连接什么时候连得上。
    #[test]
    fn unsigned_connections_are_refused_while_any_user_needs_the_key() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .unwrap()
            .port();
        let to = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let open = || Std::connect_timeout(&to, Duration::from_millis(300)).is_ok();
        let (r, _mb) = Reactor::<()>::new(ReactorSize::default()).unwrap();
        let mut l = Listeners::default();
        let (plain, a, b) = (ProtoId(1), ProtoId(2), ProtoId(3));
        assert!(l.add(&r, plain, &spec(port, false), &[]).is_ok());
        // 装密钥之前排进队列的连接不能留到之后
        let _early = Std::connect(to).unwrap();
        let got = l.add(&r, a, &spec(port, true), &[]).ok().unwrap();
        assert!(got.is_empty());
        assert!(l.accept(Token(TOKEN_BASE + 1)).is_empty());
        assert!(l.add(&r, b, &spec(port, true), &[]).is_ok());
        assert!(!open());
        l.remove(a, &spec(port, true));
        assert!(!open(), "还有一个会话在用这条密钥");
        l.remove(b, &spec(port, true));
        assert!(open());
    }
}
