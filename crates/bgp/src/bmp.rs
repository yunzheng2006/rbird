//! BMP(RFC 7854)的报文。写法照 BIRD 2.17.5,几处与 RFC 不同的也照它:内部对端的类型写成 2,
//! 起落的通知总是标成过滤前,只有对端断开时才标"不支持四字节 AS 号"。

use crate::af::Af;
use crate::api::SockId;
use crate::config::LlnhFormat;
use crate::msg;
use crate::update::{put_attrs, put_next_hop, put_nlri};
use rbird_bgp_types::attr::{EXT_LEN, MP_REACH, MP_UNREACH, OPTIONAL};
use rbird_core::*;
use std::net::IpAddr;

const VERSION: u8 = 3;
const ROUTE_MONITORING: u8 = 0;
const PEER_DOWN: u8 = 2;
const PEER_UP: u8 = 3;
const INITIATION: u8 = 4;
const TERMINATION: u8 = 5;

/// 属性总长的上限(`MAX_ATTRS_LENGTH`)。
const MAX_ATTRS: usize = msg::MAX_EXT_LEN - 1024;

/// 报文头里的对端。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BmpPeer {
    pub addr: IpAddr,
    pub asn: u32,
    pub id: RouterId,
    pub external: bool,
}

/// 一个建立着的会话,够写 Peer Up。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BmpUp {
    pub peer: BmpPeer,
    /// 建立着的是哪条连接:两边同时连上时,输的那条可能还没关。
    pub sock: Option<SockId>,
    pub local: Option<IpAddr>,
    /// 两边的 OPEN,整条报文。
    pub sent: Vec<u8>,
    pub received: Vec<u8>,
    /// 各通道怎么编码,次序与配置里的相同;没协商成的是 `None`。
    pub families: Vec<Option<BmpFamily>>,
    /// 早就建立了,是后来问到的。
    pub late: bool,
}

/// 会话怎么断的。
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum BmpDown {
    /// 我们发的 NOTIFICATION(停用、重启也算)。
    Local(u8, u8, Vec<u8>),
    /// 对端发来的。
    Remote(u8, u8, Vec<u8>),
    /// 没有 NOTIFICATION:连接断了。
    Lost,
}

/// 路由的宣告属于哪种会话,决定编码。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BmpFamily {
    pub af: Af,
    /// 协商过扩展下一跳的 IPv4 也写进 MP_REACH。
    pub ext_next_hop: bool,
    /// 收到的前缀带路径号。
    pub add_path: bool,
    pub llnh: LlnhFormat,
}

fn message(o: &mut Vec<u8>, kind: u8, f: impl FnOnce(&mut Vec<u8>) -> bool) -> bool {
    let at = o.len();
    o.extend_from_slice(&[VERSION, 0, 0, 0, 0, kind]);
    if !f(o) {
        o.truncate(at);
        return false;
    }
    let n = (o.len() - at) as u32;
    o[at + 1..at + 5].copy_from_slice(&n.to_be_bytes());
    true
}
fn ip16(a: Option<IpAddr>) -> [u8; 16] {
    match a {
        Some(IpAddr::V6(a)) => a.octets(),
        // 前 12 个字节是零,不是 IPv4 映射地址
        Some(IpAddr::V4(a)) => u128::from(u32::from(a)).to_be_bytes(),
        None => [0; 16],
    }
}
/// `at`:墙上时间,微秒;0 是不知道。
fn peer_header(o: &mut Vec<u8>, p: &BmpPeer, flags: u8, at: i64) {
    let v6 = if p.addr.is_ipv6() { 0x80 } else { 0 };
    o.extend_from_slice(&[if p.external { 0 } else { 2 }, flags | v6]);
    o.extend_from_slice(&[0; 8]);
    o.extend_from_slice(&ip16(Some(p.addr)));
    o.extend_from_slice(&p.asn.to_be_bytes());
    o.extend_from_slice(&p.id.0.to_be_bytes());
    o.extend_from_slice(&((at / 1_000_000) as u32).to_be_bytes());
    o.extend_from_slice(&((at % 1_000_000) as u32).to_be_bytes());
}
fn bgp_message(o: &mut Vec<u8>, ty: u8, body: impl FnOnce(&mut Vec<u8>) -> bool) -> bool {
    let at = o.len();
    o.extend_from_slice(&[0xff; 16]);
    o.extend_from_slice(&[0, 0, ty]);
    let ok = body(o);
    let n = (o.len() - at) as u16;
    o[at + 16..at + 18].copy_from_slice(&n.to_be_bytes());
    ok
}

/// 连上监控站后的第一条。
pub fn initiation(o: &mut Vec<u8>, descr: &str, name: &str) {
    message(o, INITIATION, |o| {
        for (t, s) in [(1u16, descr), (2, name)] {
            o.extend_from_slice(&t.to_be_bytes());
            o.extend_from_slice(&(s.len() as u16).to_be_bytes());
            o.extend_from_slice(s.as_bytes());
        }
        true
    });
}
/// 主动断开前的最后一条(原因:管理员停的)。
pub fn termination(o: &mut Vec<u8>) {
    message(o, TERMINATION, |o| {
        o.extend_from_slice(&[0, 1, 0, 2, 0, 0]);
        true
    });
}
/// `sent`、`received`:两边的 OPEN,整条报文。`ports`:本地、对端。
pub fn peer_up(
    o: &mut Vec<u8>,
    p: &BmpPeer,
    local: Option<IpAddr>,
    ports: (u16, u16),
    sent: &[u8],
    received: &[u8],
) {
    message(o, PEER_UP, |o| {
        peer_header(o, p, 0, 0);
        o.extend_from_slice(&ip16(local));
        o.extend_from_slice(&ports.0.to_be_bytes());
        o.extend_from_slice(&ports.1.to_be_bytes());
        o.extend_from_slice(sent);
        o.extend_from_slice(received);
        true
    });
}
pub fn peer_down(o: &mut Vec<u8>, p: &BmpPeer, as4: bool, why: &BmpDown) {
    message(o, PEER_DOWN, |o| {
        peer_header(o, p, if as4 { 0 } else { 0x20 }, 0);
        let (reason, n) = match why {
            BmpDown::Local(c, s, d) => (1, Some((c, s, d))),
            BmpDown::Remote(c, s, d) => (3, Some((c, s, d))),
            BmpDown::Lost => (4, None),
        };
        o.push(reason);
        if let Some((c, s, d)) = n {
            bgp_message(o, msg::NOTIFICATION, |o| {
                o.extend_from_slice(&[*c, *s]);
                o.extend_from_slice(d);
                true
            });
        }
        true
    });
}

/// 一条路由的变化;`attrs` 是 `None` 表示撤销。`post`:过滤后的。属性太长、写不下时返回假,什么都没写。
pub fn route(
    o: &mut Vec<u8>,
    p: &BmpPeer,
    f: &BmpFamily,
    post: bool,
    at: i64,
    (net, path): (&Net, u32),
    attrs: Option<&ExtAttrs>,
) -> bool {
    let id = f.add_path.then_some(path);
    let mp = !f.af.is_ipv4() || f.ext_next_hop;
    message(o, ROUTE_MONITORING, |o| {
        peer_header(o, p, if post { 0x40 } else { 0 }, at);
        bgp_message(o, msg::UPDATE, |o| match (attrs, mp) {
            (None, false) => {
                sized(o, |o| put_nlri(o, id, net));
                o.extend_from_slice(&[0, 0]);
                true
            }
            (None, true) => {
                o.extend_from_slice(&[0, 0]);
                sized(o, |o| {
                    o.extend_from_slice(&[OPTIONAL | EXT_LEN, MP_UNREACH]);
                    sized(o, |o| {
                        put_af(o, f.af);
                        put_nlri(o, id, net);
                    });
                });
                true
            }
            (Some(a), false) => {
                o.extend_from_slice(&[0, 0]);
                let mut ok = true;
                sized(o, |o| {
                    ok = put_attrs(o, a, true, false, MAX_ATTRS).is_some()
                });
                put_nlri(o, id, net);
                ok
            }
            (Some(a), true) => {
                let mut rest = Vec::new();
                let Some(nh) = put_attrs(&mut rest, a, true, true, MAX_ATTRS) else {
                    return false;
                };
                o.extend_from_slice(&[0, 0]);
                sized(o, |o| {
                    o.extend_from_slice(&[OPTIONAL | EXT_LEN, MP_REACH]);
                    sized(o, |o| {
                        put_af(o, f.af);
                        let at = o.len();
                        o.push(0);
                        if let Some(nh) = nh {
                            put_next_hop(o, f.af.is_ipv4(), nh, f.llnh);
                        }
                        o[at] = (o.len() - at - 1) as u8;
                        o.push(0);
                        put_nlri(o, id, net);
                    });
                    o.extend_from_slice(&rest);
                });
                true
            }
        })
    })
}
/// 这个地址族已经给全了。
pub fn end_of_rib(o: &mut Vec<u8>, p: &BmpPeer, af: Af, post: bool, at: i64) {
    message(o, ROUTE_MONITORING, |o| {
        peer_header(o, p, if post { 0x40 } else { 0 }, at);
        bgp_message(o, msg::UPDATE, |o| {
            o.extend_from_slice(&[0, 0]);
            sized(o, |o| {
                if !af.is_ipv4() {
                    // 与 BGP 会话里的一样:不用扩展长度
                    o.extend_from_slice(&[OPTIONAL, MP_UNREACH, 3]);
                    put_af(o, af);
                }
            });
            true
        })
    });
}

/// 前面留两个字节写长度。
fn sized(o: &mut Vec<u8>, f: impl FnOnce(&mut Vec<u8>)) {
    let at = o.len();
    o.extend_from_slice(&[0, 0]);
    f(o);
    let n = (o.len() - at - 2) as u16;
    o[at..at + 2].copy_from_slice(&n.to_be_bytes());
}
fn put_af(o: &mut Vec<u8>, af: Af) {
    o.extend_from_slice(&af.afi().to_be_bytes());
    o.push(af.safi());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attrs::BgpExt;
    use rbird_bgp_types::attr;

    fn peer(a: &str) -> BmpPeer {
        BmpPeer {
            addr: a.parse().unwrap(),
            asn: 65551,
            id: RouterId(0x0a00_0002),
            external: true,
        }
    }
    fn net(a: &str, l: u8) -> Net {
        match a.parse().unwrap() {
            IpAddr::V4(a) => Net::Ip4(Prefix4::masked(a, l).unwrap()),
            IpAddr::V6(a) => Net::Ip6(Prefix6::masked(a, l).unwrap()),
        }
    }
    /// 去掉两层头,剩下 UPDATE 的正文;顺带核对各处长度。
    fn update(o: &[u8]) -> &[u8] {
        assert_eq!((o[0], o[5]), (3, 0));
        assert_eq!(o[1..5], (o.len() as u32).to_be_bytes());
        let b = &o[6 + 42..];
        assert_eq!(b[..16], [0xff; 16]);
        assert_eq!(b[16..18], (b.len() as u16).to_be_bytes());
        assert_eq!(b[18], msg::UPDATE);
        &b[19..]
    }

    #[test]
    fn headers() {
        let mut o = vec![];
        initiation(&mut o, "d", "nm");
        assert_eq!(o, b"\x03\0\0\0\x11\x04\0\x01\0\x01d\0\x02\0\x02nm");
        o.clear();
        termination(&mut o);
        assert_eq!(o, [3, 0, 0, 0, 12, 5, 0, 1, 0, 2, 0, 0]);
        o.clear();
        let mut p = peer("192.0.2.2");
        p.external = false;
        peer_down(&mut o, &p, false, &BmpDown::Local(6, 2, vec![1, b'x']));
        assert_eq!(o[5..8], [PEER_DOWN, 2, 0x20]);
        assert_eq!(
            o[16..32],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 2]
        );
        assert_eq!(o[32..40], [0, 1, 0, 15, 10, 0, 0, 2]);
        assert_eq!(o[48], 1);
        assert_eq!(o[65..], [0, 23, 3, 6, 2, 1, b'x']);
        o.clear();
        peer_down(&mut o, &peer("2001:db8::2"), true, &BmpDown::Lost);
        assert_eq!((o[7], o[48], o.len()), (0x80, 4, 49));
    }

    #[test]
    fn routes() {
        let mut f = BmpFamily {
            af: Af::IPV4,
            ext_next_hop: false,
            add_path: false,
            llnh: LlnhFormat::Native,
        };
        let p = peer("192.0.2.2");
        let mut a = ExtAttrs::default();
        a.put_bgp(attr::ORIGIN, AttrRef::U32(0));
        a.put_bgp(
            attr::NEXT_HOP,
            AttrRef::NextHop("192.0.2.2".parse().unwrap(), None),
        );
        let n = net("198.51.100.0", 24);
        let mut o = vec![];
        assert!(route(&mut o, &p, &f, true, 5_000_007, (&n, 9), Some(&a)));
        assert_eq!(o[7], 0x40);
        assert_eq!(o[40..48], [0, 0, 0, 5, 0, 0, 0, 7]);
        let want = [
            0, 0, 0, 11, 0x40, 1, 1, 0, 0x40, 3, 4, 192, 0, 2, 2, 24, 198, 51, 100,
        ];
        assert_eq!(update(&o), want);
        o.clear();
        f.add_path = true;
        assert!(route(&mut o, &p, &f, false, 0, (&n, 9), None));
        assert_eq!(update(&o), [0, 8, 0, 0, 0, 9, 24, 198, 51, 100, 0, 0]);
        // IPv6:下一跳写进 MP_REACH
        (f.af, f.add_path) = (Af::IPV6, false);
        let n = net("2001:db8:1::", 48);
        a.put_bgp(
            attr::NEXT_HOP,
            AttrRef::NextHop("2001:db8::2".parse().unwrap(), None),
        );
        o.clear();
        assert!(route(&mut o, &p, &f, true, 0, (&n, 0), Some(&a)));
        let u = update(&o);
        assert_eq!(
            u[..13],
            [0, 0, 0, 36, 0x90, attr::MP_REACH, 0, 28, 0, 2, 1, 16, 0x20]
        );
        assert_eq!(
            u[27..],
            [2, 0, 48, 0x20, 1, 0x0d, 0xb8, 0, 1, 0x40, 1, 1, 0]
        );
        o.clear();
        assert!(route(&mut o, &p, &f, true, 0, (&n, 0), None));
        let want = [
            0, 0, 0, 14, 0x90, 15, 0, 10, 0, 2, 1, 48, 0x20, 1, 0x0d, 0xb8, 0, 1,
        ];
        assert_eq!(update(&o), want);
        o.clear();
        end_of_rib(&mut o, &p, Af::IPV6, true, 0);
        assert_eq!(update(&o), [0, 0, 0, 6, 0x80, 15, 3, 0, 2, 1]);
        o.clear();
        end_of_rib(&mut o, &p, Af::IPV4, true, 0);
        assert_eq!(update(&o), [0; 4]);
    }

    /// 写不下的整条不写,前面已有的不动。
    #[test]
    fn oversized_attributes_leave_nothing() {
        let f = BmpFamily {
            af: Af::IPV4,
            ext_next_hop: false,
            add_path: false,
            llnh: LlnhFormat::Native,
        };
        let mut a = ExtAttrs::default();
        a.put_bgp(attr::COMMUNITY, AttrRef::Clist(&vec![1; 20_000]));
        let mut o = vec![7];
        let n = net("198.51.100.0", 24);
        assert!(!route(
            &mut o,
            &peer("192.0.2.2"),
            &f,
            true,
            0,
            (&n, 0),
            Some(&a)
        ));
        assert_eq!(o, [7]);
    }
}
