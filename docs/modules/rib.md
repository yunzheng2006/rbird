# rbird-rib

路由表:分片、选路、pipe、递归下一跳、ROA、条数上限、查询。

> 状态:接口已定,实现进行中。下面的签名是约定,实现时如有出入会同时改这里。

## 用法

```rust
let rib = Rib::new(RibConfig { shards: 0 /* 核数,最多 16 */, pressure, hooks, tuning });
rib.register_ops(ProtoClass::Bgp, Arc::new(BgpOps));      // 选路规则,每类协议一次
rib.add_proto(ProtoId(3), "peer1", ProtoClass::Bgp);       // 每个协议实例
rib.create_table(TableId(0), TableConfig::new("master4", NetType::Ip4));

let ch = rib.open_channel(ChannelConfig { .. })?;          // 通道:协议 × 表
let mut imp: Importer = ch.importer();                      // 给收报文的线程,每个线程一个
let mut exp: Exporter = ch.exporter(waker);                 // 给发报文的线程,只有一个
rib.open_pipe(PipeConfig { .. })?;
rib.iface_event(&ev);                                       // 接口线程把接口变化转进来
```

编号(`ProtoId`、`TableId`、`ChannelId`)由配置装配方分配:稠密小整数,重配置后同名对象沿用。

## 导入:`Importer`

| 方法 | 作用 |
|---|---|
| `source(private) -> RouteSrc` | 取来源;add-path 用收到的 path id,其余传 0 |
| `update(RouteUpdate)` | 校验、填递归下一跳、跑入方向过滤器、攒批。不阻塞 |
| `op(ChannelOp)` | 刷新开始 / 结束、LLGR、清空;与更新保序 |
| `flush() -> bool` | 把攒的发出去。处理完一批报文就调一次。返回假:分片忙,先别读套接字,等 `waker` |
| `is_blocked()` | 还有没发出去的 |

- 第一次见到的递归下一跳要问一圈各分片,`update` 会短暂等待(不排队,通常不到 1 毫秒);
  之后命中缓存。
- `ChannelOp::Flush` 做完后调 `RibHooks::flushed`。在这之前不要重新使用同一个通道编号。

## 导出:`Exporter`

| 方法 | 作用 |
|---|---|
| `start()` | 开始下发:先 `FeedBegin{initial:true}`,全部前缀,`FeedEnd`,之后是变化 |
| `refeed()` | 重新下发(`reload out`、对端要求刷新、出方向过滤器变了) |
| `resend(net)` | 单个前缀重发当前状态(内核对账发现不一致时用) |
| `poll(max, &mut Vec<ExportEvent>) -> bool` | 取事件,跑出方向过滤器。返回真表示还有 |
| `stop()` | 停止导出,忘掉宣告过什么 |

- `waker` 在"从没有变成有"时调一次,可能来自任何线程,不得阻塞。
- 出方向过滤器在调 `poll` 的线程里跑。
- 不取就不发:每个分片只排几批,其余留在"待发集合"里,同一前缀合并,撤销优先发。
  所以对端再慢,占用也以前缀数为限。

## 重配置

`rib.reconfigure_channel(ChannelConfig)`:过滤器、上限、`keep_filtered` 当场换。返回哪些变了,由调用方决定
`refeed()` 或请对端重发(与 BIRD 的 `channel_reconfigure` 相同)。换表、换 `mode` 要关了重开。

## 查询(`show route`)

`rib.query(Query) -> QueryIter`:逐批向分片取,每批只看几百个前缀,不影响转发;查询条件里的过滤器和
出方向过滤器都在调用方线程里跑。支持:精确、最长匹配(`for`)、范围内(`in`)、按协议、`primary`、
`filtered`、`export / preexport / noexport / exported`。

结果里每条带 `best` 标记,同一前缀的路由按表内次序(最优在前)。前缀之间没有次序(BIRD 是哈希次序)。

其他:`rib.lookup(table, ip)` 最长匹配;`rib.roa_check(table, &net, asn)`;
`rib.channel_stats(id) -> ChannelStats`(字段与 `show protocols all` 一一对应,读原子量,不打扰分片);
`rib.memory()`。

## 过载保护

| 接口 | 作用 |
|---|---|
| `rib.set_intake(channel, Intake::KnownOnly)` | 不收新路由,已有的更新和撤销照常 |
| `rib.shed(channel)` | 丢掉这个通道收到的、**另有去路**的路由;会话和我方宣告不动 |
| `ChannelStats::shed_routes` | 拒收和丢掉的条数;非 0 时恢复后要请对端重发 |

压力级别由分片自己读 `Pressure::level()`,不用外面通知:偏高及以上时完整下发、清理改成小步慢走。

### 队列满了怎么办

| 队列 | 上限 | 满了 |
|---|---|---|
| 分片收件箱 | `inbox_limit` 条更新 | 不收,`flush()` 返回假,会话停读,TCP 自然减速 |
| 导入句柄里攒的 | 会话处理一次报文的量 | 由会话停读来限制 |
| 导出批次 | 每通道每分片 `export_window` 批 | 分片不再取,前缀留在待发集合里合并 |
| 待发集合 | 每前缀 1 位 + 4 字节 | 天然以前缀数为限 |
| 加急(下一跳变化、查询) | 与下一跳个数、并发查询数成正比 | 查询每次只有一个未完成请求 |
