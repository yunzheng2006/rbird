# daemon:装配与生命周期

## 线程

| 线程 | 做什么 | 源文件 |
|---|---|---|
| 主线程 | 配置、协议生命周期、控制口、监听口、倒计时 | `core.rs` `commands.rs` `clients.rs` `listen.rs` |
| `iface` | 接口与地址 | `ifmon.rs` |
| `krt` / `krt-scan` | 写内核 / 扫描内核表,互不阻塞 | `krt.rs` |
| `bgp-N` | 会话的套接字、计时、收发 | `bgp.rs` |
| 路由表分片 | 由 `rbird-rib` 自己起 | — |
| `pressure` | 量压力、判级 | `overload.rs` |

## 谁可以等谁

- 主线程可以等工作线程(`send_wait`、等答复);工作线程**从不**等主线程,只用 `try_send` 或标志位。
- 取消息不等锁:`Reactor::poll` 拿不到队列锁就先处理计时器和套接字,最多 500 微秒后再取。
- 主线程改过路由之后的第一次 `show route` / `show protocols all` 要等分片处理完再执行(另一个线程去等,最多两秒):BIRD 是同步的,脚本会在 `configure` 之后马上查询。
- 回退先应用、后写存档:写磁盘再慢也不能拖住回退。提交则相反,先存好退路再应用。
- 控制口的 `show route` 分批输出,每批之间处理别的事件;中途换了配置答 8004。

## OSPF、BFD 线程


| 线程 | 做什么 |
|---|---|
| `ospf` | 全部 OSPF 实例的收发、计时、进出路由 |
| `ospf-spf` | 路由计算,普通优先级;被饿住只会让新路由晚到,不影响 hello |
| `bfd` | 全部 BFD 实例的收发与计时 |
| `ospf-aux` / `bfd-aux` | 替上面两个写日志、转交通知与答复 |

- 要 BFD 会话的都调 `BfdHub::request`,丢弃返回的 `BfdSub` 就是撤回。没有 BFD 协议肯接时请求挂着,有了自动建。状态变化用 `wake` 叫,`wake` 只许置标志位;`take()` 里的 `down` 保留到取走为止。
- `bfd` 线程不等任何线程:请求队列只 `try_lock`,往外走不阻塞的有界通道。会话稳定后不分配也不释放:交进来的 `Arc` 在 `BfdHub` 另留一份,由 `bfd-aux` 清理。建删会话、换配置、打开 `debug` 时仍会分配。
- OSPF 停下时不等分片:清空请求送不进去就留着,有空位再送,送完才报 `State(Down)`。

## OSPF、BFD、RPKI

- OSPF、BFD 各用一个高优先级线程,全部实例共用(`ospfd.rs`、`bfdd.rs`);RPKI 用一个普通线程(`rpkid.rs`),主机名解析放在临时线程里。
- BGP、OSPF、静态路由都直接向 `BfdHub` 要会话,断线通知也直接来自 BFD 线程,不经过主线程。
- 接口编号换成要绑定的设备名,只用 `dev::device`。它把"没配"和"配了但找不到"分开:找不到时不得打开套接字。`vrf` 的设备出现或换了编号时,这三种协议的实例会重启。

写内核路由的节流见 `docs/DESIGN.md` 5.7。

## 重配置

`commit` → 逐个协议用 `rbird_conf::diff::proto_diff` 比较:相同的只换配置,过滤器变的重载,其余重启。
上一次还没做完时新配置排队,只留最新的一份,与 BIRD 相同。

## 配置提交与回退

设计见 `docs/DESIGN.md` 第 6 节。版本存档在 `versions.rs`,计划、确认状态、启动时选哪一份在 `txn.rs`,影响列表在 `impact.rs`,命令在 `commands.rs`,终端里的两次确认在客户端 `birdc`。

| 命令 | 成功 | 说明 |
|---|---|---|
| `configure plan [soft] ["文件"]` | 0000 | 0028 行:先是 `Plan <编号>`,然后每个协议一行(`added` / `removed` / `changed` / `restart`),每个 BGP 通道 `会话.通道: +增 -减` |
| `configure commit <编号> [timeout N]` | 0003 / 0004 | 默认 300 秒内要确认 |
| `configure confirm [编号]` | 0018 | 编号对不上时拒绝,倒计时照走 |
| `configure rollback [版本]` | 0003 / 0004 | 不带版本:内容与现在不同的、最近一个确认过的 |
| `configure history` | 0000 | 0029 行:版本号、时间、摘要、是否确认、`current`、来源 |

拒绝一律 8011。最多留 3 份没提交的计划。

`rbird.limits` 里的设置:`config-mode = compat|strict`、`state-dir`(默认 `/var/lib/rbird/<控制口路径>`,每个实例各用各的)、`config-history = 20`、`plan-time = 毫秒`(默认 3000)。

- 试算只算出过滤器的变化。入过滤器写 `not counted`;增删或改动了静态、直连、pipe 协议时另有一行说明它们没有计入。
- 两段式提交的倒计时中,普通 `configure` 读到坏配置**不**取消倒计时;`configure timeout` 的倒计时会取消,与 BIRD 相同。
- 默认的存档目录用不了时照常启动,不报错;`plan` 可以用,`commit` 拒绝,原有的 `configure` 照做并写错误日志。

## 与 BIRD 不同的地方

- **只给 `-u` 不给 `-g`:** BIRD 仍留在 root 组,附加组也不清。rbird 换到该用户的主组并清空附加组,控制口文件也归这个组;查不到主组就拒绝启动。要保留原来的组,用 `-g` 写明。
- **有密码的会话只认自己监听口来的连接。** 别的会话 `strict bind` 的地址上没有它的密钥,从那里来的连接没有验证过。BIRD 会认领。
- **一行命令太长。** BIRD 直接断开控制口连接;rbird 答 `9000 Command too long`,连接不断。
- **共用的 MD5 密钥等最后一个会话离开才删。**
- **语法错误不列候选词。** BIRD 会说 `unexpected X, expecting Y`,rbird 只说 `unexpected X`(控制口命令除外)。文件名、行号和前半句相同。
- **倒计时中重启。** 有未确认的提交时进程重启,用上一个确认过的版本启动,不读磁盘文件,哪怕磁盘上又改成了别的内容;日志写明怎么加载新文件。BIRD 一律读磁盘。没有未确认的提交时与 BIRD 相同。

## 负载查询

`show load`(应答 0030,受限模式下也能用)列出:内存与 CPU 级别及原因、用量与上限、停顿与换页、最长排队时延、
排着的路由更新数、各模块用量;停收新前缀的、丢过路由的、还没补齐的通道各一行。

## 还没有的

配置检查会直接拒绝这些写法:`learn`、动态邻居、MPLS。
