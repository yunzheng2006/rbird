# BGP 对公共类型的需求(给 `crates/core` 负责人)

> 已全部合入,具体定义以 `crates/core` 为准。留着说明当时的理由。

趁还没人大量依赖,越早改越省事。1、2、3 不做,eBGP 的 MED / 下一跳、反射、选路都没法和 BIRD 一致。

## 1. 属性要带标志位

`ext` 的元素从 `(AttrCode, AttrValue)` 改成:

```rust
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct ExtAttr { pub code: AttrCode, pub flags: AttrFlags, pub value: AttrValue }

/// 低 8 位是 BGP 线路上的属性标志(0x80 可选、0x40 可传递、0x20 部分)。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct AttrFlags(pub u16);
impl AttrFlags {
    pub const OPTIONAL: u16 = 0x80;
    pub const TRANSITIVE: u16 = 0x40;
    pub const PARTIAL: u16 = 0x20;
    /// 本机设的(BIRD 的 originated),进表后保留。
    pub const ORIGINATED: u16 = 0x100;
    /// 刚被过滤器设过、还没进表(BIRD 的 fresh);进表去重时必须清掉。
    pub const FRESH: u16 = 0x200;
}
```

`get` / `unset` 签名不变;`set(code, value)` 保留(标志为 0),另加 `set_flags(code, flags, value)` 和 `entry(code) -> Option<&ExtAttr>`。`AttrValue` 是 24 字节,加 `u16` 标志后每项仍是 32 字节,不多占内存。

为什么:
- 过滤器赋值时(已定案,语义由 core 的 `set` / `unset` 统一实现):`FRESH` 总是置位;`ORIGINATED` 只在原来没有这个属性时置位,原来有就沿用原值,先 `unset` 再赋值也算原来有(`rt-attr.c` 的 `ea_do_prune`)。**赋相同的值也算赋值**,所以比较过滤前后的值推不出来。
- 出方向:eBGP 只在 `bgp_med` 是出方向过滤器刚设的(`fresh`)时才发 MED;`bgp_next_hop` 同理。
- 未知属性要不要继续传、`show route all` 里的 `[t]`,都看可传递位。

## 2. 路由属性带上来源会话

`RouteAttrs` 加 `pub bgp: Option<Arc<BgpPeer>>`(`Eq` / `Hash` 按指针)。`BgpPeer` 放 core,只读,会话建立时换新的:

```rust
pub struct BgpPeer {
    pub proto: ProtoId,
    pub remote_ip: IpAddr,
    pub iface: IfIndex,          // 单跳会话所在接口,多跳为 0
    pub local_as: u32, pub remote_as: u32, pub confederation: u32,
    pub remote_id: RouterId, pub rr_cluster_id: u32,
    pub is_internal: bool, pub is_interior: bool, pub rr_client: bool,
    // 选路要用的会话选项
    pub default_local_pref: u32, pub default_med: u32,
    pub compare_path_lengths: bool, pub med_metric: bool, pub igp_metric: bool,
    pub prefer_older: bool, pub deterministic_med: bool,
}
```

为什么:选路(`bgp_rte_better`)和出方向(反射规则、originator / cluster)都要**来源**会话的信息,现在只有 `ProtoId`。跟着属性走就不用跨线程查表、不用锁,也没有"路由先到、会话信息后到"的问题。属性本来就因 `from` 不同而不会跨会话去重,只多 8 字节一份。

选路函数由 `rbird-bgp-types` 提供(`rbird_bgp_types::select`:`better` / `mergable` / `neighbor_as` / `is_stale`),只依赖 core;路由表直接用或照抄都行。

## 3. 下一跳

- `AttrValue` 加 `NextHop2(Arc<(IpAddr, IpAddr)>)`:IPv6 的全局 + 本地链路两个地址,显示成 `BGP.next_hop: 2001:db8::1 fe80::1`。过滤器读 `bgp_next_hop` 取第一个。
- `recursive_via: Option<IpAddr>` 改成 `recursive: Option<Recursive>`,`Recursive { table: TableId, via: IpAddr, ll: Option<IpAddr> }`。同一条路由经 pipe 进别的表后仍按原通道的 IGP 表解析;`ll` 是解析到直连时实际用的网关。

## 4. 路由表操作,必须和路由更新在同一条队列里保序、到达所有分片

```rust
pub enum ChannelOp {
    RefreshBegin,   // rt_refresh_begin
    RefreshEnd,     // rt_refresh_end:这一轮没更新过的删掉
    ModifyStale,    // LLGR:带 NO_LLGR 的删掉,其余加 LLGR_STALE 团体
}
```

`ModifyStale` 的单条改法由 `rbird_bgp_types::select::modify_stale` 给出。

## 5. 出方向事件

- add-path 发送和 `secondary` 需要 `ExportEvent::Any { net, new: Option<Route>, old: Option<Route> }`(BIRD 的 RA_ANY / RA_ACCEPTED);通道的模式由会话输出 `Output::ExportMode` 给出。
- 重新下发要有 `FeedBegin { feed: u32, initial: bool }` 和 `FeedEnd { feed, shard, shards }`。没有编号时,两次刷新重叠会提前发 End-of-RIB。

## 6. 平滑重启后换导出方式(未解决,rib 与 daemon)

对端平滑重启回来时 add-path 可能与上次不同,通道却是留着接着用的,所以导出方式要能换。
现在换不了,用例 `compat/run.py crates/bgp/tests/interop/gr_change.py` 过不去:

- `Rib::reconfigure_channel` 遇到 `mode` 不同就返回 `Mismatch`。daemon 的 `renew` 只记一条 `<BUG>` 日志,
  新的协议规则(`policy`)也跟着没换上。需要在导出停着的时候允许换;正在导出时仍应拒绝。
- 只放行还不够:`Exporter::start` 用的是缓存的 `cfg`,只有 `poll` 才更新。停着再开始时要先取最新的。

另有一处显示差异:对端不再支持的地址族,BIRD 的通道停在 `START`(平滑重启时退到这里,之后不再起来),
我们显示 `DOWN`;路由都已清掉。
