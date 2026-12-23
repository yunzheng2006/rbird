//! 线程之间的消息。主线程管配置、协议生命周期和控制口;别的线程只把事情报给它。

use rbird_bgp::Incoming;
use rbird_core::*;
use rbird_rib::{Limit, LimitDir, RibHooks};
use rbird_sys::iface::{IfaceNotice, Snapshot};
use rbird_sys::{log, Lane, Mailbox, SendError};

/// 发给主线程的。
pub enum Msg {
    Ifaces(Snapshot, Vec<IfaceNotice>),
    /// 某个通道的路由在所有分片里都清完了。
    Flushed(ChannelId),
    LimitHit(ChannelId, LimitDir, Limit),
    RoaChanged(TableId),
    Trace {
        channel: ChannelId,
        export: bool,
        text: String,
        net: Net,
        src: RouteSrc,
        dest: &'static str,
    },
    /// 内核协议已经停下(该清的清了)。
    KrtStopped(ProtoId),
    Bgp(ProtoId, BgpNotice),
    #[allow(dead_code)]
    Igp(ProtoId, crate::bfdd::IgpNotice),
    Pressure(crate::overload::Report),
    /// 第几次改动之前送进路由表的都处理完了。
    Settled(u64),
    /// 排在它前面的都处理过了:放开发送端就是答复。
    Mark(#[allow(dead_code)] std::sync::mpsc::Sender<()>),
    /// `show status kernel wait` 的结果;`None` 是到时没等到。
    KernelWaited(u64, Option<Vec<(ProtoId, crate::settled::Progress)>>),
    /// 某个计划的宣告试算完了。
    Trial(u64, Vec<rbird_rib::TrialResult>),
    /// 日志线程以外产生的日志,转给控制口的 `echo`。
    Echo(u32, String),
}

#[derive(Clone, Copy, Debug)]
pub struct Opened {
    pub active: bool,
    /// 能请对端重发,或者有 import table。
    pub reloadable: bool,
    /// 打开时就限制了收新前缀。
    pub limited: bool,
}

pub enum BgpNotice {
    State(ProtoState),
    /// 会话建立,每个通道的情况。
    Channels(Vec<Opened>),
    /// 过载时丢过或拒收过的路由补齐了。
    Recovered(usize),
    /// 会话不能限制收路由(对端不支持刷新),只限速。
    ShedRefused(usize),
    /// 因错误停用。
    Disabled,
    Listen(rbird_bgp::ListenSpec),
    Unlisten(rbird_bgp::ListenSpec),
    /// 所有线程都没认领的连接。
    Unclaimed(Incoming),
    GrUnlock(usize),
}

/// 路由表的回调 → 主线程的消息。队列满时丢掉可以重来的,其余等一下再放。
pub struct Hooks(pub Mailbox<Msg>);

impl Hooks {
    /// 个数以协议、通道为限,正常放得下;主线程从不等分片线程腾队列,所以可以等。
    fn must(&self, m: Msg) {
        if let Err(SendError::Full(_)) = self.0.send_wait(Lane::Control, m) {
            log!(Bug, "main queue refused a control message");
        }
    }
}

impl RibHooks for Hooks {
    fn warn(&self, msg: &str) {
        // BIRD 里 pipe 撞上或成环是错误级
        if msg.starts_with("Pipe ") {
            log!(Err, "{msg}");
        } else {
            log!(Warn, "{msg}");
        }
    }
    fn limit_hit(&self, channel: ChannelId, dir: LimitDir, limit: Limit) {
        self.must(Msg::LimitHit(channel, dir, limit));
    }
    fn flushed(&self, channel: ChannelId) {
        self.must(Msg::Flushed(channel));
    }
    fn roa_changed(&self, table: TableId) {
        self.must(Msg::RoaChanged(table));
    }
    fn trace(&self, t: &rbird_rib::Trace) {
        // 跟踪日志丢了就丢了,不能拖住分片
        let m = Msg::Trace {
            channel: t.channel,
            export: t.export,
            text: t.text.into(),
            net: *t.net,
            src: t.src,
            dest: t.dest,
        };
        let _ = self.0.try_send(Lane::Data, m);
    }
}
