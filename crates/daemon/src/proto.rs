//! 协议实例在主线程里的状态。

use crate::direct::Direct;
use crate::statics::Static;
use rbird_conf::{ChannelConfig, Config, ProtoConfig};
use rbird_core::*;
use rbird_rib::Importer;
use std::net::IpAddr;
use std::sync::Arc;

/// 一份配置里的某个协议。连同整份配置一起持有,过滤器的编号才有意义。
#[derive(Clone)]
pub struct Conf {
    pub all: Arc<Config>,
    at: usize,
    /// 动态邻居生成的会话。
    pub child: Option<Arc<Child>>,
}

pub struct Child {
    /// 照着哪个协议生成的。
    pub parent: Arc<str>,
    pub remote: IpAddr,
    conf: ProtoConfig,
}
impl Conf {
    pub fn new(all: &Arc<Config>, at: usize) -> Self {
        Self {
            all: all.clone(),
            at,
            child: None,
        }
    }
    /// 照 `self` 生成一个会话。通道编号在 `chans` 里按名字找,没有的取 `free` 给的。
    pub fn spawn(
        &self,
        id: ProtoId,
        name: Arc<str>,
        remote: IpAddr,
        chans: &[ChannelConfig],
        mut free: impl FnMut() -> ChannelId,
    ) -> Self {
        let conf = self.spawned(id, name, |n| {
            let old = chans.iter().find(|c| c.name == n);
            old.map_or_else(&mut free, |c| c.id)
        });
        Self {
            child: Some(Arc::new(Child {
                parent: self.name.clone(),
                remote,
                conf,
            })),
            ..self.clone()
        }
    }
    pub fn remote(&self) -> Option<IpAddr> {
        self.child.as_ref().map(|c| c.remote)
    }
}
impl std::ops::Deref for Conf {
    type Target = ProtoConfig;
    fn deref(&self) -> &ProtoConfig {
        match &self.child {
            Some(c) => &c.conf,
            None => &self.all.protos[self.at],
        }
    }
}

pub struct Chan {
    pub id: ChannelId,
    pub state: ChannelState,
    pub importer: Option<Importer>,
    /// 平滑重启恢复要等它。
    pub gr_lock: bool,
    /// 正在完整下发,灌完要写一行 `UP/READY`。
    pub feeding: bool,
    /// 上次写进日志的状态。
    pub logged: &'static str,
    /// 路由表里的通道开着,停的时候要等它清完。
    pub open: bool,
    /// `c->reloadable`:入方向能重新来一遍。
    pub reloadable: bool,
    /// 会话拒绝过限制收路由,只限速。
    pub rate_only: bool,
    /// 上限到过没有(接收、导入、导出)。通道关了还留着给 `show protocols all` 看。
    pub hit: [bool; 3],
    /// 其中通道还没报开就先到的。
    pub early: [bool; 3],
}

pub enum Driver {
    Device,
    Direct(Direct),
    Static(Static),
    /// 在跑的才有参数。
    Kernel(Option<crate::krt::Handle>),
    Pipe,
    Bgp,
    Ospf,
    Bfd,
    Rpki,
    Vpn,
    /// 正在写文件时是叫停的标志。
    Mrt(Option<Arc<std::sync::atomic::AtomicBool>>),
}

/// 为什么停(`down_code`)。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Down {
    CfRemove,
    CfDisable,
    CfRestart,
    CmdDisable,
    CmdRestart,
    CmdShutdown,
    Graceful,
    RxLimit { restart: bool },
    InLimit { restart: bool },
    OutLimit { restart: bool },
}

pub struct Proto {
    pub id: ProtoId,
    pub name: Arc<str>,
    pub conf: Conf,
    pub state: ProtoState,
    /// 起来过、还没清理完(`p->active`)。
    pub active: bool,
    pub disabled: bool,
    pub message: Option<String>,
    pub debug: u32,
    pub mrtdump: u32,
    pub since: BTime,
    pub chans: Vec<Chan>,
    /// 有 `mpls` 通道、又起来了才有。
    pub labels: Option<Arc<crate::mpls::ProtoLabels>>,
    pub driver: Driver,
    pub down: Option<Down>,
    /// 等停下来换配置;`Some(None)` 是停下来就删除。
    pub reconfiguring: Option<Option<Conf>>,
    /// 内核协议、BGP 会话还没报告停下。
    pub waiting: bool,
    /// OSPF、BFD、RPKI:已经叫它停,还没答复。只叫一次,多叫的那次会多一个答复,被当成新起来的实例停了。
    pub stopping: bool,
    pub logged: &'static str,
    /// 生成这个会话的那条连接,起来时交给它。
    pub arrival: Option<Box<crate::listen::Arrival>>,
    /// 会话建立时 `vrf` 设备的编号。
    pub vrf: rbird_bgp::neigh::Vrf,
}

impl Proto {
    /// `proto_state_name`
    pub fn state_name(&self) -> &'static str {
        match self.state {
            ProtoState::Down if self.active => "flush",
            s => s.as_str(),
        }
    }
    pub fn chan(&mut self, id: ChannelId) -> Option<&mut Chan> {
        self.chans.iter_mut().find(|c| c.id == id)
    }
    /// 没有还活动着的通道。
    pub fn quiet(&self) -> bool {
        !self.waiting && self.chans.iter().all(|c| c.state == ChannelState::Down)
    }
    pub fn class(&self) -> ProtoClass {
        match self.driver {
            Driver::Device => ProtoClass::Device,
            Driver::Direct(_) => ProtoClass::Direct,
            Driver::Static(_) => ProtoClass::Static,
            Driver::Kernel(_) => ProtoClass::Kernel,
            Driver::Pipe => ProtoClass::Pipe,
            Driver::Bgp => ProtoClass::Bgp,
            Driver::Ospf => ProtoClass::Ospf,
            Driver::Bfd => ProtoClass::Bfd,
            Driver::Rpki => ProtoClass::Rpki,
            Driver::Vpn => ProtoClass::L3vpn,
            Driver::Mrt(_) => ProtoClass::Mrt,
        }
    }
}
