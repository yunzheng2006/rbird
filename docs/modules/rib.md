# rbird-rib

路由表:分片、选路、pipe、递归下一跳、ROA、条数上限、查询。

> 状态:分片、选路、导入导出、pipe、递归下一跳、ROA、上限、刷新、查询、丢弃都已实现并有测试。
> 没做完的见文末。

## 用法

```rust
let rib = Rib::new(RibConfig { shards: 0 /* 核数,最多 16 */, pressure, hooks, tuning });
rib.register_ops(ProtoClass::Bgp, Arc::new(rbird_bgp_types::select::BgpOps)); // 选路规则,每类协议一次
rib.add_proto(ProtoId(3), "peer1", ProtoClass::Bgp);       // 每个协议实例
rib.create_table(TableId(0), TableConfig::new("master4", NetType::Ip4))?;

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

`rib.query(Query) -> Result<QueryIter, Overloaded>`:迭代器,逐个前缀给出;丢掉就是放弃,分片上不留东西。
每次只向一个分片要几百个前缀,不影响转发;`where` 过滤器和出方向过滤器都在调用方线程里跑。支持:精确、
最长匹配(`for`)、范围内(`in`)、按协议、`primary`、`filtered`、`export / preexport / noexport / exported`。
压力到"高"时拒绝全表遍历。

- 每条带 `best`(`*`);同一前缀的路由按表内次序,与 BIRD 的链表次序相同。
- `bird_order: true` 时前缀之间按 BIRD 的固定哈希升序(`net_hash()`);`in` 查询在 `trie` 打开的表里按前缀
  次序。只对不超过 `BIRD_ORDER_MAX`(16384)个前缀的表有效。哈希相同的两个前缀谁先谁后没有照做
  (BIRD 是后插入的在前;同一前缀的几条 ROA 就是这种情况)。
- `rib.query_count(q) -> Totals { shown, routes, networks }`:没有过滤条件时在分片里数,不搬路由。
- `rib.lookup(table, ip)`:最长匹配的最优路由。`rib.filter_env()`:表外跑过滤器用。
- `rib.channel_stats(id)`:字段与 `show protocols all` 一一对应,读原子量;`rib.limit_state(id)`:`[HIT]`。

上限触发由 `RibHooks::limit_hit` 通知,动作是 `Restart` / `Disable` 时由总装停协议。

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

`shed()` 只执行,不判断该不该丢:默认不允许丢弃、只对 eBGP、按什么次序,都由监视线程决定。
`channels_by_memory()` 给出各通道收到的路由占多少内存(从多到少)。属性由几个分片共用时每片都记一次,
所以分片多时偏大,适合排次序,**不适合当绝对值**;总量请看进程常驻内存。

级别到"偏高"及以上时,完整下发每隔 2 / 10 / 50 毫秒(偏高 / 高 / 危急)每分片只走 64 个前缀,而不是完全停住:
压力可能长期偏高,停住的话新会话永远收不到路由。清理路由(会话断开、刷新结束)不减速,它是在释放内存。
收件箱里撤销不能插到新增前面(同一前缀必须有序),靠 `inbox_limit` 保证排队不长;下一跳变化走加急道;
导出方向撤销优先。

## 一条路由占多少字节

分片内的存法,不含分配器开销:

| 项 | 字节 | 说明 |
|---|---|---|
| 路由 | 24 | 属性、来源、下一条各 4 字节编号;时间 6;刷新轮次、标志、协议标志各 1 |
| 前缀 v4 / v6 | 16 / 28 | 前缀 8 / 20,链头 4,引用数 4 |
| 前缀哈希 | 约 6–11 | 4 字节编号加 1 字节标签,装载率 44%–87% |
| 属性表项 | 24 + 约 6–11 | 每份不同的属性,每个碰到它的分片一份 |
| 属性本体 | 128 + 16 + 扩展属性块 | 全进程一份(各分片共用 `Arc`);扩展属性块是一整块,每项 8 字节头 |

实测(造的数据:100 万 v4 + 20 万 v6 前缀,240 万条路由,48 万份不同属性,边造边提交,常驻内存增量):

| 分片 | 常驻 | 每条路由 |
|---|---|---|
| 1 | 242 MB | 101 字节 |
| 4 | 276 MB | 115 字节 |
| 8 | 296 MB | 123 字节 |
| 16 | 304 MB | 126 字节 |

分片越多,同一份属性在越多分片里各有一个表项。和官方 bird 的实测对比归 `compat/bench`,这里没有做。

## 测速

`cargo run --release -p rbird-rib --example rib_bench -- 1,2,4,8,16 3`;只量内存加 `MEM=1`。

双路 10 核(超线程 40 线程)、2.2 GHz 的共用构建机,测时一分钟负载 8–9。每档三轮取中位数;生产者是 12 个线程,
属性事先建好,不含报文解析和过滤器。

| 分片 | 插入 240 万条 | 万条/秒 | 撤掉一个来源(48 万条) | 首次下发 100 万条 | 100 万条共用的下一跳切换 |
|---|---|---|---|---|---|
| 1 | 1.96 秒 | 123 | 0.55 秒 | 0.21 秒 | 0.13 秒 |
| 2 | 1.12 秒 | 214 | 0.29 秒 | 0.12 秒 | 0.10 秒 |
| 4 | 0.61 秒 | 395 | 0.20 秒 | 0.13 秒 | 0.08 秒 |
| 8 | 0.45 秒 | 538 | 0.11 秒 | 0.14 秒 | 0.12 秒 |
| 16 | 0.40 秒 | 597 | 0.08 秒 | 0.14 秒 | 0.17 秒 |

8 片以后收益很小。原因没有细查;16 片加 12 个生产者已超过 20 个物理核。首次下发受单个接收线程限制,与分片数无关。
下一跳切换只测了一轮,含最多 0.5 毫秒的攒批等待,没有导出方。

## 测试

- `tests/basic.rs`:各功能。
- `tests/model.rs`:随机输入与一个照源码逐行写的简单实现对照,比整条路由链(含次序)、各导出模式的结果、统计。
  `MODEL_SEEDS=3000` 可以多跑。
- `tests/stress.rs`:递归下一跳随机对照;多写者、慢读者、反复刷新和查询的并发压力。
- `tests/bird.rs`:官方 bird 2.17.5 实际输出的对照(同优先级、递归下一跳、pipe 串接与成环、统计增量)。
- 收件箱和导出队列:`RUSTFLAGS="--cfg loom" cargo test --release --lib loom_tests` 穷举线程交错。

## 和 BIRD 不一样的地方

- 导出事件会合并,所以对端慢时 `Export updates received` 之类的计数比 BIRD 少。最终状态相同。
- `show route` 里超过 16384 个前缀的表,前缀次序不定。
- pipe 换过滤器后直接重新过一遍,不用等 `reload`。pipe 通道的 `exp_routes` 不维护(BIRD 也不显示它)。
- IGP 变化时,同一批变化只重算一次;`deterministic med` 比较旧路由时用的是这一轮开始前的解析结果。
- 递归下一跳不做整表快照(DESIGN 第 3 节的写法):默认的 `igp table` 往往就是全表。改成各分片只上报覆盖
  被跟踪地址的前缀,由后台线程算好再广播。

## 没做完的

- `import table` / `export table`(配置里的选项)。
- flowspec、`aspa_check`、`ip6 sadr`。
- MPLS:标签能随下一跳带着走,VPN / MPLS 表能存能查;标签分配没有。
