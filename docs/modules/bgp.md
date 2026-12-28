# rbird-bgp

BGP 会话状态机与编解码。**不碰套接字、不读时钟、不起线程**:时间由调用方传入(`BTime`),
要做的事排进输出队列。一个 `Session` 只能由一个线程用。

## 怎么接

```rust
let mut cf = BgpConfig { .. };              // 由配置模块填;默认值同 BIRD
let fin = cf.finalize(&tables)?;            // bgp_postconfig:补默认、报错、警告
let mut s = Session::new(params, Arc::new(cf));
s.start(now, ifaces, gr_recovery);          // 拿到 lock_key() 对应的锁之后:
s.acquired(now);
loop {
    // 事件 → 调一个输入方法 → 取空 s.poll()
    // 等到 s.next_timeout() 或下一个事件
}
```

### 输入(方法)

| 事件 | 方法 |
|---|---|
| 起 / 停 | `start`、`acquired`、`shutdown(Shutdown)` |
| 本机平滑重启恢复期结束 | `gr_recovery_done()`,**每个会话都要调**,否则以后重连时仍会宣称自己正在重启 |
| 主动连接成功 / 失败、断开 | `connected(sock, 本地地址)`、`closed(sock, errno)`(0 是对端正常关闭) |
| 进来的连接 | 先用 `matches(&Incoming)` 找会话:`Some(false)` 优先于 `Some(true)`(动态);再 `accept` |
| 监听口开不了、MD5 设不上 | `listen_failed(auth)` |
| 收到字节 | `recv(sock, &[u8])`,切多碎都行 |
| 可写了 | `transmit(sock, &mut Vec<u8>, max)` |
| 计时到点 | `timeout(now, rx_pending)`;时刻由 `next_timeout()` 给,一个会话只要一个计时器 |
| 接口变化 | `ifaces(快照)` |
| BFD 断开 | `bfd_down` |
| 路由表的导出事件 | `feed_begin` / `announce(&RouteChange)` / `feed_end` |
| `reload in` | `request_refresh(ch)`,假表示对端不支持 |
| 过载 | `set_rx_rate`、`read_budget`、`shed`、`recover`、`room` |
| 重配置 | `reconfigure` |

套接字用 `SockId` 标识,用过不再用;过期编号的事件会被忽略,所以关闭和到达交错也没关系。

### 输出(`Output`)

`State`、`Disabled`、`Listen` / `Unlisten`、`Connect` / `Close`、`WantWrite`、`Bfd`、`Established`、
`Routes`、`Channel(ChannelOp)`、`RequestFeed`、`GrUnlock`、`Recovered`、`Log`。逐项说明在 `api.rs`。

- **发送是拉的。** 没有"要发的字节"这种输出:只给 `WantWrite`,可写时调 `transmit` 现生成。
  这样对端慢时,没发出去的变化留在队列里按前缀合并,撤销先发。`transmit` 返回 `Data` 后,
  等这批**全部交给内核**再调下一次;返回 `Idle` 就等下一个 `WantWrite`。
  NOTIFICATION 发完后下一次调用会给出 `Close`,所以写完一定要再调一次。
- `Routes` 是一条 UPDATE 里属性相同的一批,`u32` 是对端 path id,拿它向导入句柄要 `RouteSrc`。
  `Channel(op)` 与它保序。
- `State(Up)` 前一定有 `Established(peer, 各通道情况)`。`Up` 变回 `Start` 是平滑重启:通道和路由都留着,
  不要 `Flush`;但要停掉导出(这期间 `announce` 会被忽略),重连后从头开始,并换上新的导出模式和 `export_rules`。`Stop` 时停通道,`Down` 后才能再 `start`;`Disabled` 之后不要自动重启。
- 出错后的等待(`error wait time`)在会话内部:`Down` 之后马上 `start` + `acquired` 即可,
  它自己会等。所以**对象要一直留着**,不能重建。

### 监听与匹配

`Listen(ListenSpec)` 给出地址、端口、接口、VRF、free bind、MD5(对端或网段 + 密码)。条件相同的共用一个
套接字,由系统侧计数;MD5 加在那个套接字上。TTL 要求在 `accept` / `Connect` 返回的 `SockOpts` 里。
`Accept::Spawn`:动态邻居,新建子会话(`dynamic_ip` 填对端),`start`、`acquired` 后对子会话再调一次 `accept`。

### 旁听

`set_tap(掩码)` 打开后,会话每收到一条报文、每变一次状态,就排一个 `Output::Tap`:原样的整条报文,加上当时两头的地址、AS、
是不是四字节 AS、前缀带不带路径号。与别的输出保序,在解析报文之前给出,所以坏报文也有。没打开时只多一次整数比较。
MRT 用它写文件。BMP 要的也是这些,还差发出去的 OPEN 和断开的原因,到时加在 `Tapped` 里。

### 显示(`show.rs`)

写行闭包收 `(应答编号, 文字)`。

| 用在 | 函数 |
|---|---|
| `show protocols` 的 info 栏 | `Session::status()` |
| `show protocols all`,通道之前 | `show::show_proto(&s.info(now), out)` |
| 每个通道的通用信息之后 | `show::show_channel(&info.channels[i], 表名, out)` |
| `show route` 行尾 ` (100/10) [AS64496i]` | `show::route_info(..)` |
| `show route all` 的 BGP 属性 | `show::show_attr(&attr, out)` |

`bgp_show_proto_info()` 的每一行都在 `BgpInfo` 里,只缺 TCP-AO(不支持)和 flowspec 的 `Base table`。

### 重配置

`reconfigure(新配置, 路由器号, 主机名)` 返回:
- `Applied([{import, export}])`:已原地换好。`import` 为真要请对端重发(即使有 import table 也要 `request_refresh`),
  `export` 为真要重新下发。过滤器、限额、表的变化由配置和路由表判断。
- `Restart`:什么都没改;`shutdown(ConfigRestart)`,停稳后用新配置重建会话。

## 过载保护

- **限速读取**:`set_rx_rate(字节/秒)`,之后每次读之前问 `read_budget`,给 0 时等到它说的时刻。
  速率有保底(`rx_floor`):三分之一保持时间内至少读完两条最大报文,不低于 8 KB/s。读到任何一条完整的
  UPDATE 或 KEEPALIVE 都会重置保持时间,所以不会误判超时。
- **我方 KEEPALIVE** 由计时器驱动,在 `transmit` 里排在 UPDATE 前面,与读不读无关。只要照常响应
  `next_timeout` 和可写事件,停读期间对方不会因保持时间超时断开。
- **最长能停读多久**:我方保持时间。到点时如果套接字里还有数据,`timeout(.., rx_pending = true)` 不会断会话,
  所以我方这边不设上限;对方那边受它的发送保持时间(RFC 9687,默认 2 倍保持时间)限制——它的发送缓冲
  一直排不空就会断。**按不超过一个保持时间算是安全的**;用 `read_budget` 则不会停死。
- **丢弃收到的路由**:丢哪些由路由表定(`rib.shed` / `KnownOnly`)。动手前先问 `shed(ch)`:内部会话、
  对端不支持路由刷新的会话会被拒绝。
  - **对端不支持刷新怎么办**:丢了以后只有断会话才能补齐,而断会话会撤掉我方宣告,比不丢更糟。
    所以这种会话只限速,不丢、也不拒收新前缀。
- **取回**:`recover(ch)` 发 ROUTE-REFRESH。返回真就一定会有一次 `Recovered(ch)`,等到它再轮到下一个会话;
  返回假是没有缺口,不用等。支持增强刷新的以 EoRR 为准;不支持的,连续 15 秒没有该地址族的更新就算收完。
  两种都最多等 10 分钟。
  - 会话断开或重连也算补齐,会给出 `Recovered`,哪怕还没调过 `recover`。所以每次 `shed` 成功,
    最终都对应且只对应一次 `Recovered`。
- **上限**:
  - 收:每条连接最多缓存一条报文(4096 或 65535 字节),长度在缓存之前校验。
  - 发:待发队列每通道到 `tx_cap` 条发布、或属性总字节到 32 MB 就算满;属性桶一空就释放,所以同一前缀反复
    变化不会让内存上涨。下发时看 `room(ch)`,为 0 就停下等 `transmit`。
    满了就不再收,一条不丢:路由表按批给,放不下的按次序留在守护进程手里(`Session::export` 的 `held`),
    只持路由表里属性的引用,腾出地方再交。所以至多超出一条。
    (原来超出的会丢下、排空后要求整张表重发;收得慢的对端重发时照样会满,就没完没了。)
  - 对端能力最多记 256 个地址族;对端引起的错误日志按 `log_rate` 限速(默认每秒 20 条)。
  - 对端狂发刷新请求:一次完整下发期间不管来多少,`RequestFeed` 只再给一次。所以每个 `RequestFeed` 都必须
    以 `feed_begin` … `feed_end` 回应,否则后面的请求会一直合并着不发。

## 和 BIRD 不一样的地方

- **两边同时互连:** 官方有三种次序会把刚建好的会话弄断,对端按平滑重启留着的路由跟着全撤,一两秒后重来。本程序避开:
  - 该留对端发起的那条、而它还没收到对端的 OPEN 时,另一条就算 OPEN、KEEPALIVE 都齐了也先不建立,最多等 2 秒;那条关了,或对端在这条上又发了别的,立刻建立。
  - 我们连过去的那条还没收到对端的 OPEN 时,在对端那条上先不发第一条 KEEPALIVE,也是最多 2 秒:对端要是还没取出我们那条就先建好了,官方对端会把它当成我们重启。
  - 会话建好 5 秒之内进来的连接,或者轮到处理时对端已经关了的,是同时互连剩下的,拒掉,同时在老连接上发一条 KEEPALIVE:对端真是没打招呼就重启了的话,它的内核回 RST,马上断开重连;官方当成对端重启。过了 5 秒照官方的来。
  - 用例 `bgp/collide.only`,次序由自制对端控制。
- 不支持:TCP-AO、flowspec、`disable rx`、BMP。TCP-AO 和不支持的地址族在 `finalize` 里报错。
- IPv4 / IPv6 组播地址族按单播同样的方式处理。带标签单播、VPN 只留了编号和名字。
- 以对端数据为键的表用带进程随机密钥的哈希(`bgp_types::util::hash`),构造不出碰撞。
- 被拒收的属性、坏路由的日志有限速;BIRD 没有。
- 能力列表里地址族超过 256 个时,后面的忽略。
- LLGR:官方 2.17.5 有个缺陷,没有照抄。进入长期平滑重启时,如果该会话里有路由**原本就带** `LLGR_STALE`,
  `rte_modify()` 不清 `REF_MODIFY`,`rt_prune_table()` 会在这条路由上反复重来,排在后面的路由都打不上陈旧标记,
  直到陈旧期结束。已实测;换成没有这种路由的数据,两边一致。
- 会话重建后重新计算"自己当下一跳"的地址;BIRD 在平滑重启后沿用旧的。
- 进表之前(静态路由的附加语句、导入过滤器、pipe 过滤器)设的 `bgp_med`、`bgp_next_hop`,
  发给外部邻居时一律不算数。BIRD 在路由没有任何别的扩展属性时会照发:"刚设过"的标记本该在进表时
  清掉,只有一项的列表已标成排好序,`ea_sort()` 就漏过了;多加一个团体它又不发了,所以不照抄。
  加载时对受影响的外部会话写警告,点名位置(`crates/conf/src/fresh.rs`)。
  替代写法:在导出过滤器里设(`bgp_med = bgp_med;` 也算),或者用 `next hop keep`、`allow bgp_med`。

## 照抄 BIRD 的怪地方

- **发给 `rs client` 的路径里会带着联盟内部的 AS 段。** `bgp_update_attrs()` 算出了剥掉联盟段的路径,
  但在 iBGP / rs client 分支里没有写回属性。普通 eBGP 会话没有这个问题。已对照官方 2.17.5 实跑
  (互通场景 `confed-rs`),行为一致;用到联盟又开 `rs client` 的,要在出方向过滤器里自己处理。
- 外部邻居给的 LOCAL_PREF 会被丢弃,而且不再补默认值。
- 收到版本号不是 4 的 OPEN 时,NOTIFICATION 里的版本号是小端写法(`04 00`)。

## 测试

- `cargo test -p rbird-bgp`:两个会话面对面跑(`tests/pair.rs`),时间自己推进;含解析器随机测试。
- `tests/interop/gr_change.case.py`:对端平滑重启后换能力回来(add-path 有无、地址族增减),用 `compat/run.py` 跑。
  与官方 bird 全部一致。
- `tests/interop/interop.py <relay 程序> [场景…]`:与官方 bird 对拍。同一个 bird 把路由喂给官方 bird 和
  本程序(`examples/relay.rs`),两者配置相同,再各自转给同一个下游,比收到的和发出的属性。
  `malformed` 场景喂坏报文,比日志、留下的路由和回的 NOTIFICATION。
- `cargo run --release -p rbird-bgp --example bench`:编解码与队列的微基准。20 万条前缀、3 万种属性,单线程,
  在有其他负载的 40 核机器上多次测得:解析 260–440 万条/秒,生成 110–340 万条/秒,改属性并入队 34–57 万条/秒。
  入队是最慢的一步,耗在小块分配和随机访存上,还没有专门优化。没有和 BIRD 比过。
