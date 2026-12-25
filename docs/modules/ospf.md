# rbird-ospf

OSPFv2(RFC 2328)与 OSPFv3(RFC 5340),同一套代码。行为对照 bird 2.17.5 的 `proto/ospf/`,多数函数能在 bird 里找到同名的一个。

## 做了什么

- 接口类型 ptp、broadcast(含 DR/BDR 选举、`real broadcast`)、nbma、ptmp、stub;自动判断类型。
- 普通区、stub、NSSA(含 7 类转 5 类、`translator`、`default nssa`)、`networks` / `external` 汇总、`stubnet`。
- 区内、区间、E1/E2、ECMP、`merge external`、`rfc1583compat`、`stub router`、`vpn pe`。
- 认证:v2 的 none / simple / cryptographic(MD5、SHA、HMAC、Blake2),v3 的 RFC 7166 尾部。`ttl security`。
- RFC 5838(v3 承载 IPv4)、实例号、VRF、BFD、`link lsa suppression`、`ptp netmask/address`。
- 帮助邻居优雅重启(bird 缺省就开)。
- 重配置原地生效,判断要不要重启的条件与 bird 相同。

## 用法

一个 `protocol ospf` 对应一个 `Ospf`,独占一个线程。库不碰套接字、不读时钟、不加锁。
完整的接线例子:`examples/igpd.rs`。配置用 `from_conf::config()` 换算。

```text
循环:
  1. epoll_wait,超时取 next_deadline()
  2. 取命令 / 接口事件 / 引入的路由 / 算好的 SPF → handle()
  3. 读套接字,每轮每个套接字最多 32 个报文      → rx()
  4. poll(now)
  5. pop_output() 直到没有;next_route() 取要写进路由表的变化,队列满就先停,下轮再取
```

- `Output::Open(SocketSpec)` → 开原始套接字(协议号 89)→ `Input::SocketReady`。成功前接口停在 Down;失败则改为 stub。bird 的对象锁(同一接口、同一实例号只能有一个 OSPF 使用)由开套接字的一方负责:占用期间先不答复。
- 接收缓冲用 64 KiB;套接字 `SO_RCVBUF` 建议 1 MiB。`rx buffer` 选项只影响能发多大的单条 LSA。
- `Rx.data` 不含 IP 头。`want_ttl` 时必须给出 TTL,**内核不替原始套接字拦 TTL**,由这里检查并记 `wrong TTL`。
- `Output::RunSpf(job)`:交给**另一个线程**执行 `job.run()`,再用 `Input::SpfDone(job)` 送回。同一时刻最多一个;任务对象来回复用。
- `next_route()` 是"拉"的:每次给出一个有变化的前缀的**当前**结果,`None` 为撤销。取走之前变几次只给最后一次,对方慢时不积压。`OspfRoute::to_attrs()` 换成路由属性。
- `Input::Export`:只送过了出方向过滤器、且不是本实例产生的路由;`accepts_export()` 为假(主区是 stub)时不要送。完整下发前后送 `FeedBegin`、`FeedEnd`,中间没再出现的外部路由在结束时撤掉。
- `reconfigure()` 返回 `false` 表示要重启实例。`shutdown()` 给邻居发空的 hello,让对方立刻知道;剩下的输出要取完。
- 发完的缓冲用 `recycle()` 还回来。
- `OspfRouteOps` 注册给路由表选路;`route_info()` 给控制口排 `show route`;`status()` 是 `show protocols` 的说明栏。
- 墙上时间:启动和校时后调 `set_wall_base()`(口令有效期、v2 认证序号)。

## 查看

`w(应答编号, 一行)`,不含结束行;实例没起来时由控制口输出 `<编号>-<实例名>: is not up`。

| 命令 | 函数 | 编号 |
|---|---|---|
| `show ospf [实例]` | `show` | 1014 |
| `show ospf neighbors [实例] ["接口"]` | `show_neighbors`(数据:`neighbors`) | 1013 |
| `show ospf interface [实例] ["接口"]` | `show_interface` | 1015 |
| `show ospf topology [all]` | `show_topology` | 1016 |
| `show ospf state [all]` | `show_state` | 1016 |
| `show ospf lsadb …` | `show_lsadb`(数据:`lsadb`) | 1017 |

bird 的排版(`→` 代表制表符):

```text
ospf1:
Router ID   →Pri→     State     →DTime→Interface  Router IP
10.255.0.2  →  1→Full/PtP  →38.104→l1         10.0.1.2
```

```text
ospf1:
Interface l1 (10.0.1.0/24)
→Type: ptp
→Area: 0.0.0.0 (0)
→State: PtP
→Priority: 1
→Cost: 10
→ECMP weight: 1
→Hello timer: 10
→Wait timer: 40
→Dead timer: 40
→Retransmit timer: 5
```

```text

area 0.0.0.0

→router 10.255.0.1
→→distance 0
→→router 10.255.0.2 metric 10

→router 10.255.0.2
→→distance 10
→→router 10.255.0.1 metric 10
```

v3 的接口行是 `Interface l1 (IID 0)`,点对点地址是 `Interface l1 (peer 10.0.1.2)`。

## tick 与快速调度

与 bird 相同:每 `tick` 秒(缺省 1)调度一次,依次更新本机 LSA、老化与刷新、路由计算。拓扑变化要等到下一次调度。

`OspfConfig::fast_spf`(**缺省关**,bird 没有)打开后,变化在 `initial`(20 ms)后就处理;连续变化时两次处理的间隔从 `hold`(200 ms)起加倍到 `max`(5 s),安静 `max` 之后复位。区别只在本机多快反应:
报文内容、协议规定的最短间隔(同一 LSA 5 秒内不重发)都不变,可以和 bird 混用。它不是 BIRD 配置语法的一部分,放在 `rbird.limits` 或命令行里。代价是链路反复抖动时计算次数更多,靠加倍的间隔封顶。

## 线程、调度与内存(给系统负责人)

- **协议线程**:每个实例一个,`SCHED_FIFO` 优先级 40(比 BFD 低),拿不到时 nice -10。收发 hello、确认、泛洪都在这里,不做路由计算。
- **计算线程**:普通优先级,可以与别的实例共用;多核时不要和协议线程绑在同一个核。它被饿住只会让新路由来得晚,邻居不掉(有测试:压住 60 秒)。
- 协议线程里最长的一步是落实计算结果,随路由条数增长;`Stats::hello_late` 常开,能看到实际迟了多久。
- 栈 256 KiB,先碰一遍再锁。堆:建议进程启用 `mlockall(MCL_CURRENT)`,并对这两类线程用到的预留区 `mlock`;缺省上限下 LSA 库约 1 MiB 起,随 LSA 增长。需要 `CAP_IPC_LOCK` 或足够的 `RLIMIT_MEMLOCK`。
- 与 bird 不同的一点:邻居失联只看 `dead`,报文积压在套接字里时先收再判,所以循环里必须先读套接字再 `poll()`。

### 等路由算到位

`calc_mark()` 记下现在,`calc_passed(编号)` 为真表示标记之前收下的 LSA、已应用的配置与接口变化引发的计算都已完成,结果都能从 `next_route()` 取到。标记之后的变化不算,所以邻居一直在刷 LSA 时也会变成真。本机的接口或配置变化要先写进本机 LSA,可能被 5 秒最短间隔多拖几秒。

### 内存与上限(`Limits`)

| 项 | 缺省 | 满了怎么办 |
|---|---|---|
| `lsas`、`lsa_bytes` | 10 万条、64 MiB | 不收新的:**照常确认**(免得对方一直重传),邻居关系照常建立;记日志、计入 `lsa_refused`。对方最迟 30 分钟刷新一次,有空位时自动补上 |
| `external_percent` | 80 | 外部 LSA 只能占上面两项的 80%,其余留给拓扑 LSA,所以外部路由泛滥时骨干拓扑仍然完整 |
| 引入的外部路由 | 同上 | 不宣告新的,已宣告的不动 |
| `neighbors` | 1024 | 忽略新邻居并记日志 |
| 重传表、泛洪队列 | 不超过库的大小 | 泛洪队列满了先发一半;一次重传有上限 |
| 请求表 | 外部 `lsas` 条、全部 2 倍 | 多出的不去要 |
| 延迟确认 | 1024 | 立即发出 |
| 给一个邻居的数据库应答 `reply_min`、`reply_max` | 整库的 4 倍,不低于 1 MiB、不高于 8 MiB | 剩下的不答,记日志;对方过一个重传间隔(缺省 5 秒)再要,每次都有进展。库大到碰得到时,同步最多多花"库字节 ÷ 8 MiB"个间隔 |
| 待发报文合计 `out_bytes` | 32 MiB 一个实例 | 只停数据库应答;hello、确认、泛洪、重传照放 |

- 整批报文处理完才开始发,所以应答要有上限:一个 64 KB 的请求能要五千多次同一条 64 KB 的 LSA,拿着旧版本来换也一样。同一批里同一个邻居的同一条只答一次,库里换了新版本才再答。
- 上面三个数的依据:实际部署约 100–130 条 LSA、整库 10 KB 上下;MTU 1500 的一个请求最多要 121 条,就算每条都是 64 KB 也只有 7.9 MB,而正常邻居要齐一批才要下一批,所以碰不到 8 MiB;32 MiB 够三个邻居同时到顶,合计快满时单个邻居占的不得多于还空着的,所以总剩一截给正常邻居。**有边界**:坏邻居每多一个,剩的约减半,后来的越补越慢,十一个同时占满时一条都拿不到。实际部署每实例 3 到 7 个邻居。

  下表是按上面的规则一批批推算的,**不是实测**。每条 LSA 64 KB(比实际大几百倍),坏邻居每一批都抢在前面要 300 条:

  | 坏邻居 | 正常邻居每批拿到几条 | 100 条要几批 |
  |---|---|---|
  | 4 个 | 32 | 4 |
  | 6 个 | 8 | 13 |
  | 8 个 | 2 | 50 |
  | 9、10 个 | 1 | 100 |
  | 11 个 | 0 | 补不完 |

  两批之间隔一个重传间隔(缺省 5 秒)。实际大小的库(约 10 KB,7 个报文)在 9 个坏邻居以内一批就补完,10 个时每批只进 2 个报文。整库的倍数单独管不住,因为邻居自己能把库灌大。
- `show status load` 的 `OSPF pending:` 一行:起来以后合计、单个邻居的峰值(字节),到上限没答的和重复没再答的条数。去重的记录不在里面,最多与报文相当。

- 启动时预留:LSA 数组(`reserve_lsas`,缺省等于上限,每实例约 20 MB 地址空间,用到才占内存;整个进程 `mlockall` 时要么加 `MCL_ONFAULT`,要么调小上限)、报文缓冲。运行中的分配是单条 LSA 正文、索引节点这样的小块;例外是路由计算的快照,第一次按拓扑大小分配,之后复用,拓扑变大时会再扩。
- hello 路径复用缓冲,但还有几次很小的临时分配,没做到 BFD 那样完全不分配。

### 过载实测

`tests/interop/pressure.py`,在实验虚拟机里(8 核,测时同一台宿主上别的虚拟机也在跑):两台 `igpd`,4 条链路、每条 v4 与 v6 各一个 BFD 会话和 OSPF 邻居,全部限在 2 个核上,每 5 秒改 500 个网段的开销。换页那几项的内存上限是 128 MiB,另有程序再抢 160 MiB,换出约 100 MB。**全部场景 BFD 掉线 0 次、OSPF 掉邻居 0 次**;每次跑完故意断一条链路,确认计数有效。

| 场景 | 优先级 | 锁内存 | hello 最多迟 | BFD 发送最多迟 | BFD 线程读盘缺页 |
|---|---|---|---|---|---|
| 8 个进程抢 CPU,300 ms × 3,45 秒 | 普通 | 只锁栈 | 10 ms | 12 ms | 0 |
| 同上 | 实时 | 只锁栈 | 0.1 ms | 1.0 ms | 0 |
| 32 个进程抢 CPU,100 ms × 3,30 秒 | 普通 | 只锁栈 | 45 ms | 38 ms | 0 |
| 同上 | 实时 | 只锁栈 | 1.7 ms | 6.2 ms | 0 |
| 8 个抢 CPU 加换页,300 ms × 3,60 秒 | 普通 | 只锁栈 | 12 ms | 14 ms | 17 |
| 同上 | 实时 | 只锁栈 | **70 ms** | 0.8 ms | 17 |
| 同上 | 实时 | 全部,`MCL_ONFAULT` | 1.0 ms | 2.0 ms | 0 |

- 实时优先级只解决抢 CPU。换页时只锁栈不够:代码页和堆被换出后,实时线程照样要等读盘(OSPF 线程有上百次)。
- 锁全部内存要带 `MCL_ONFAULT`。不带的话,预留而没用到的部分也会被填实:同样条件下曾把 128 MiB 占满,抢内存的程序被 OOM 杀掉。
- 以上是只有 OSPF、BFD 的 `igpd`;完整守护进程见下一节。

### 带全表的过载实测

`tests/interop/fullpress.py`,完整 `rbird`。100 万 v4 + 20 万 v6,两路 iBGP 各灌一份,一个 eBGP 对端收全表;被测限在 2 个核。加压时其中一路不停撤空、重灌,8 个进程抢 CPU,内存上限只比当时用量多 15%,另有程序抢内存(换出约 520 MiB,`all` 那次 373 MiB)。BFD 300 ms × 3(判断线 900 ms),hello 1 秒、dead 4 秒。迟到在链路上抓包量,不用程序自报。**每一次 BFD、OSPF 掉线都是 0**,撤压后路由齐全,BGP 会话没断过。

| 被测 | 写内核 | 灌完表 | 不加压翻动时 hello 最多迟 | 加压时 hello 最多迟 | 加压时 BFD 最大发包间隔 |
|---|---|---|---|---|---|
| rbird `critical`(两次) | 否 | 6.0 / 5.0 秒 | 0.0 / 0.0 ms | 0.0 / 0.9 ms | 270 / 270 ms |
| rbird `off` | 否 | 6.0 秒 | 0.0 ms | 0.0 ms | 270 ms |
| rbird `all` | 否 | 5.0 秒 | 0.0 ms | 0.0 ms | 270 ms |
| 官方 bird 2.17.5 | 否 | 9.0 秒 | 0.9 ms | 720 ms | 274 ms |
| rbird `critical` | 是 | 18.7 秒 | 0.2 ms | 0.6 ms | 270 ms |
| 官方 bird 2.17.5 | 是 | 34.3 秒 | 8.8 ms | 748 ms | 277 ms |

写内核时,内核里全部路由换一次下一跳(撤空 / 换回):rbird 13.0 / 14.7 秒,官方 bird 13.3 / 19.5 秒;换完后逐条数过 v4。**表里和这里的灌表、换下一跳用时是 12-23 的程序、各跑一两次的数,不能再当"比官方快"引用**:12-24 重量,缺省设置下整表写内核比官方慢约 1.7 倍,见 `STATUS.md`。

- BFD 正常间隔是随机的 225–270 ms,小于 45 ms 的迟到用这种量法看不出来。灌表用时按 1 秒一查,误差约 1 秒。
- 官方 bird 按它平常的方式跑(普通优先级、不锁内存),所以比的是两种部署方式。加压时它有 12–16 万次读盘缺页,hello 迟到多半来自单线程等读盘,没有单独证实。
- `rbird.limits` 的 `lock-memory`:`critical`(默认)实际只锁 5 MiB,全表灌进来也不涨,主堆增长不继承锁定;`all` 锁住整个进程(约 334 MiB),读盘缺页为 0,代价是这些内存系统紧张时收不回来;`off` 时 OSPF 线程有 33 次读盘缺页,这一次没有落在 hello 上。三档的延迟在这里分不出高下,`critical` 代价最小,保持默认。
- 首组 `critical`(更早的版本)出现过一次 28.5 ms 的 hello 迟到,当时没有记录宿主干扰;之后同条件两次都没有重现,那一组的延迟不采用。
- 没有覆盖:真实流量、多个邻居、连续数小时、`rbird` 与 `bird` 之外的程序同时写内核。每种条件除 `critical` 外只跑了一次。

### 长跑

`tests/interop/soak.py`,7 台混合拓扑(4 台 rbird、3 台官方 bird),v2 与 v3 同时,38 分钟、跨过一次 30 分钟刷新:每条 LSA 恰好更新 1 次,掉邻居 0 次,期间路由计算 0 次,rbird 的匿名内存涨 12–28 KiB,25 分钟以后基本不再涨。

## 与 bird 不同

- 路由计算在快照上进行,结果晚一点落实;计算途中的变化在下一轮处理。
- 掩码不合法的网段:bird 会当成长度 255 的前缀继续走一段,这里直接按"前缀不合法"跳过。
- `FeedEnd` 撤掉的外部路由同时清掉"正在引入"的标记(bird 没清,会挡住同网段的 NSSA 转换)。
- 判邻居失联之前先把该实例的各套接字收空(每个最多 4096 个,比接收缓冲装得下的多),hello 可能已经到了、只是还没读;bird 每圈普通套接字合计只读 4 次就去看计时器,耽误过之后可能误判。
- 自身停顿(进程被停、整机被抢占、本线程忙过头)不短于失联时间时,给邻居一次宽限:两个 hello 间隔,至少 3 秒,不超过失联时间,期限定了不再改,到期没有 hello 才删。再收到 hello 并连续一个失联时间没再停顿,才有下一次;每次都短于失联时间的停顿不算。规则与 BFD 相同(见 `bfd.md`),经 BFD 得知的失联也由那边的宽限管。bird 没有这一层。日志:`<协议>: This process was stalled for N s, waiting for hello from M neighbors before dropping any`。
- 上限与限速(见上)。

## 没做

- 虚链路(`virtual link`)。别的路由器之间的虚链路能正确处理(传输区规则已实现)。
- 本机的优雅重启(`graceful restart yes`):缺省的 `aware` 已支持。
  以上两项配置了会报错,不会静默忽略。

## 测试

- `cargo test -p rbird-ospf`:解析器随机测试;进程内模拟(`src/sim.rs`):多台路由器、虚拟时钟,随机拓扑与独立写的最短路模型比对,断链、改开销、重启、丢包乱序、序号回绕、四小时不泄漏、随机报文、计算线程被饿、库满。每一步都从头核对引用计数。
- `tests/interop/`:与官方 bird 互通(要独立网络命名空间)。`run.py` 同一拓扑先全用 bird、再混着跑,逐项比较路由与 `show` 输出;`bfd.py` 量断线检测时间;`soak.py` 长跑;`pressure.py` 过载。
