//! 本机的平滑重启(RFC 3623、RFC 5187)。帮邻居重启的那半在 `neigh.rs`。
//! 对照 `ospf.c` 的 `ospf_*_gr_recovery()`、`rt.c` 的 `ospf_update_gr_recovery()`、`topology.c` 的 Grace-LSA。
//!
//! 停的时候每个接口发一条 Grace-LSA,不发空 hello,邻居就当我们还在。带 `-R` 起来后先不生成自己的拓扑 LSA,
//! 从邻居那里收回重启前的那份装进库,照它算路由;里头写的每个邻接都重新到了 Full 就结束,再重新生成,没人再要的撤掉。
//!
//! 与官方不同的几处,都是为了少断:
//! - 起来后先静两秒再碰接口([`QUIET`])。官方当场就发 hello:邻居收到 Grace-LSA 后的下一个整秒要重算一次路由,
//!   那时邻接已经被打回 Init,经我们的路由就被它丢了,实测断 3 秒。
//! - 接口开了 BFD 的,新会话建好才算恢复完。官方不等:几秒后邻居手上重启前的旧会话超时,那时它已经不在帮忙,
//!   当场拆邻接,实测断 16 秒。
//! - 重启前是 DR 或 BDR 的,照邻居 hello 里写的接着当(RFC 3623 2.2);网段 LSA 里列着的本机自己不算在要等的
//!   邻居里。官方会重新选举,自己是 DR 时还把自己算进去,要等满时限才结束。
//! - 收尾(撤掉没重新生成的旧 LSA)等自己的 LSA 都重新发出、路由也重算完才做。官方当场做:重启前的
//!   Router-LSA 刚收回不到 5 秒,还不许重发,会先被撤掉,下一次调度才补回来。

use crate::api::*;
use crate::config::*;
use crate::iface::{IState, OIface};
use crate::lsa::*;
use crate::lsdb::*;
use crate::neigh::{NState, Neigh};
use crate::proto::*;
use crate::topology::NewLsa;
use rbird_bfd::util::Level;
use rbird_core::time::BTime;
use rbird_core::RouterId;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

/// 恢复时先等多久(微秒)再把接口交给实例,由调用方照做。邻居缺省每秒调度一次。
pub const QUIET: i64 = 2 * SEC;

/// 别人的 Router-LSA 里的一条连接,从我们这头看:(类型, 对方, 我们的接口号, 对方的接口号)。v2 没有接口号。
type Back = (u8, u32, u32, u32);

/// 查一遍恢复进度时用:每台路由器的 Router-LSA 只展开一次。连接、邻居都由收到的 LSA 说了算,一条就能写几千个,
/// 逐个去翻整个库的话,一次要停上好几秒。
#[derive(Default)]
struct Backs(HashMap<(u32, u32), HashSet<Back>>);
impl Backs {
    /// `rid` 在 `area` 里的 Router-LSA 有没有这样一条连接。
    fn has(&mut self, db: &Lsdb, v2: bool, area: u32, rid: u32, b: Back) -> bool {
        let all = self.0.entry((area, rid)).or_insert_with(|| {
            let bodies = db.router_lsas(area, rid).filter_map(|e| e.body.as_deref());
            let links = bodies.flat_map(|b| rt_links(v2, b));
            links
                .filter_map(|l| match l.kind {
                    L_PTP | L_VLNK => Some((L_PTP, l.id, l.nif, l.lif)),
                    L_NET => Some((L_NET, l.id, l.nif, 0)),
                    _ => None,
                })
                .collect()
        });
        all.contains(&b)
    }
}

/// Grace-LSA 的"原因"。
const GR_REASON: u16 = 2;

impl Ospf {
    /// 带 `-R` 起来、又写了 `graceful restart yes`:从头就在恢复。没写的与 [`Ospf::new`] 相同。
    pub fn recover(cf: Arc<OspfConfig>, limits: Limits, seed: u64, now: BTime) -> Self {
        let on = cf.gr_able;
        Self::build(cf, limits, seed, now, on)
    }

    /// 平滑重启还没收尾。引入的外部路由要等它结束再给,见 [`Ospf::recover`]。
    pub fn recovering(&self) -> bool {
        self.gr_recovery || self.gr_cleanup
    }

    /// 平滑地停:邻居留着我们的邻接和路由。没写 `graceful restart yes` 的照平常停。
    pub fn shutdown_graceful(&mut self, now: BTime) {
        if !self.cf.gr_able {
            return self.shutdown(now);
        }
        self.trace(|| "Shutdown requested".into());
        let l: Vec<IfaceId> = (self.ifaces.values())
            .filter(|i| !i.stub && i.state > IState::Loop)
            .map(|i| i.id)
            .collect();
        for i in l {
            self.originate_grace(i, now);
        }
        // 停下之后没有机会再发
        self.flood_event(now);
        self.finish_shutdown();
    }

    /// 恢复期里随时告诉它:哪些邻居的会话没有 BFD 协议接管,不用等。[`Input::BfdUp`] 照常给。
    pub fn recovery_bfd(&mut self, none: &dyn Fn(NeighId) -> bool) {
        for n in self.neighs.values_mut().filter(|n| n.bfd) {
            n.bfd_none = none(n.id);
        }
    }

    /// 还有没有邻居的 BFD 会话没重新建好。新会话起来之前,对方手上的旧会话先断,那时它把邻接也打回重来,
    /// 我们要等它的下一个 hello 才知道,所以还要再听到一次。满一个失联时间还没好的,当作对方没开。
    fn bfd_pending(&self, now: BTime) -> bool {
        self.neighs.values().any(|n| {
            let dead = self.ifaces.get(&n.iface).map_or(0, |i| i.cf.dead);
            n.bfd && !n.bfd_seen && !n.bfd_none && now < after(self.began, dead)
        })
    }

    fn originate_grace(&mut self, id: IfaceId, now: BTime) {
        let Some(i) = self.ifaces.get(&id) else {
            return;
        };
        let v2 = self.v2();
        let mut b = Vec::with_capacity(24);
        let mut tlv = |ty: u16, len: u16, v: u32| {
            b.extend_from_slice(&ty.to_be_bytes());
            b.extend_from_slice(&len.to_be_bytes());
            b.extend_from_slice(&v.to_be_bytes());
        };
        tlv(GR_PERIOD, 4, self.cf.gr_time);
        // 原因只占一个字节,在最前面;0 是"没说"
        tlv(GR_REASON, 1, 0);
        if let (true, IpAddr::V4(a)) = (v2 && i.kind != IfaceKind::Ptp, i.addr.ip) {
            tlv(GR_ADDRESS, 4, a.into());
        }
        let l = NewLsa {
            ty: T_GR,
            mode: Mode::Basic,
            domain: i.iface_id,
            // v2 的不透明 LSA:编号最高字节是不透明类型
            id: if v2 { 3 << 24 } else { i.iface_id },
            opts: 0,
            nf: None,
        };
        self.originate(l, b, now);
    }

    /// 每次调度开头看一次:恢复该结束了没有(RFC 3623 2.2)。
    pub(crate) fn update_recovery(&mut self, now: BTime) {
        if now > self.gr_timeout {
            self.log(
                Level::Info,
                "Graceful restart ended - grace period expired".into(),
            );
        } else {
            match self.recovered() {
                Ok(false) => return,
                Ok(true) if self.bfd_pending(now) => return,
                Ok(true) => self.trace(|| "Graceful restart finished".into()),
                Err((why, v)) => {
                    let m = format!("Graceful restart ended - {why} ({})", RouterId(v));
                    self.log(Level::Info, m);
                }
            }
        }
        self.gr_recovery = false;
        self.gr_cleanup = true;
        // 汇总 LSA 由路由计算生成,恢复期里没生成的要补上
        self.schedule_rtcalc();
    }

    /// 重启前的 Router-LSA 里写的邻接是不是都回来了;对方已经不认我们就是 `Err`。
    pub(crate) fn recovered(&self) -> Result<bool, (&'static str, u32)> {
        let v2 = self.v2();
        let me = self.router_id();
        let mut all = true;
        let mut backs = Backs::default();
        let mut ifaces: HashMap<(u32, u32), &OIface> = HashMap::new();
        for i in self.ifaces.values().filter(|i| !i.queued) {
            let k = if v2 { i.link_data() } else { i.iface_id };
            ifaces.entry((i.area, k)).or_insert(i);
        }
        let full = |n: Option<&Neigh>| match n {
            Some(n) if n.state == NState::Full => match n.got_my_rt {
                true => Ok(true),
                false => Err(("not received my router-LSA", n.rid)),
            },
            _ => Ok(false),
        };
        for a in &self.areas {
            let Some(rt) = (a.rt.and_then(|k| self.db.find(&k)))
                .map(|i| self.db.get(i))
                .filter(|e| !e.maxage())
            else {
                all = false;
                continue;
            };
            let body = rt.body.as_deref().unwrap_or(&[]);
            let mut seen = HashSet::new();
            for l in rt_links(v2, body).filter(|l| l.kind != L_STUB) {
                // 开销不看;写重了的只看一遍
                if !seen.insert((l.kind, l.id, l.data, l.lif, l.nif)) {
                    continue;
                }
                // 重启前的 LSA 里这条连接是现在的哪个接口:位置已经对不上,只能看写在里头的地址 / 接口号
                let id = if v2 { l.data } else { l.lif };
                let Some(i) = ifaces.get(&(a.id, id)).copied() else {
                    return Err(("inconsistent interface", id));
                };
                if l.kind != L_NET {
                    let n = self.neigh_on(i, |n| n.rid == l.id);
                    if !full(n)? {
                        all = false;
                    } else if !backs.has(&self.db, v2, a.id, l.id, (L_PTP, me, l.lif, l.nif)) {
                        return Err(("inconsistent router-LSA", l.id));
                    }
                    continue;
                }
                let net = match v2 {
                    true => self.db.find_net2(a.id, l.id),
                    false => self.db.find(&Key {
                        domain: a.id,
                        ty: T_NET,
                        rt: l.id,
                        id: l.nif,
                    }),
                };
                let Some(net) = net.and_then(|i| self.db.get(i).body.clone()) else {
                    all = false;
                    continue;
                };
                if !net_routers(&net).any(|r| r == me) {
                    return Err(("Inconsistent network-LSA", l.id));
                }
                if i.state != IState::Dr {
                    let n = self.neigh_on(i, |n| match n.ip {
                        IpAddr::V4(ip) if v2 => u32::from(ip) == l.id,
                        _ => n.rid == l.id,
                    });
                    all &= full(n)?;
                    continue;
                }
                let mut seen = HashSet::from([me]);
                for r in net_routers(&net).filter(|r| seen.insert(*r)) {
                    if !full(self.neigh_on(i, |n| n.rid == r))? {
                        all = false;
                    } else if !backs.has(&self.db, v2, a.id, r, (L_NET, l.id, l.nif, 0)) {
                        return Err(("inconsistent router-LSA", r));
                    }
                }
            }
        }
        Ok(all)
    }

    fn neigh_on(&self, i: &OIface, f: impl Fn(&Neigh) -> bool) -> Option<&Neigh> {
        (i.neighs.iter())
            .filter_map(|n| self.neighs.get(n))
            .find(|n| f(n))
    }

    /// 自己的 LSA 都重新发出、路由也重算完了,就撤掉没有重新生成的旧的。
    pub(crate) fn finish_recovery(&mut self, now: BTime) {
        let m = match self.gr_mark {
            Some(m) => m,
            None => {
                let m = self.calc_mark();
                self.gr_mark = Some(m);
                m
            }
        };
        if !self.calc_passed(m) {
            return;
        }
        self.gr_mark = None;
        self.gr_cleanup = false;
        self.walk(|p, i| {
            let e = p.db.get_mut(i);
            if !e.gr_dirty || e.next.is_some() {
                return;
            }
            if is_external(e.key.ty) {
                // 引入的外部路由:随后整张重灌,没再出现的那时撤
                e.mode = Mode::Export;
            } else {
                p.flush_lsa(i, now);
            }
        });
    }
}
