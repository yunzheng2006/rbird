# rbird-bfd

BFD 异步模式(RFC 5880/5881/5883),单跳与多跳。行为对照 bird 2.17.5 的 `proto/bfd/`。
另外提供 OSPF 也要用的三个小模块:`auth`(口令、认证码)、`ifs`(接口表、`interface` 匹配、判断直连邻居)、`util`(日志级别与限速、计时堆、误差统计)。

## 用法

一个 `protocol bfd` 对应一个 `Bfd`,独占一个线程。库本身不碰套接字、不读时钟、不加锁。

```text
循环:
  1. epoll_wait,超时取 next_deadline()
  2. 取出命令队列里的全部 Command(try_recv,绝不阻塞) → command()
  3. 把所有接收套接字读空(recvmmsg 读到 EAGAIN)      → rx()
  4. poll(now)                                          ← 必须在读空之后
  5. pop_output() 直到没有:发包、开关套接字、把通知放进对方队列
```

第 3 步在第 4 步之前是硬要求:本线程被耽误后,报文其实已经在套接字里,先判超时就会误断。

`now` 用 `BTime::now()`。口令有效期用墙上时间,启动和校时后调 `set_wall_base(当前 UNIX 微秒 - BTime::now().0)`。

### 套接字

- 接收:3784(`accept_direct`)、4784(`accept_multihop`),按 `accept_ipv4/6` 各开一个,绑定通配地址;要取得入接口,3784 还要取得 TTL。缓冲 64 字节(`MAX_LEN`)。`zero_udp6_checksum_rx` 对应 `UDP_NO_CHECK6_RX`。
- 发送:按 `Output::Open(TxSocket)` 开,绑定本端地址与接口,源端口 49152–65535,单跳 TTL 255。`bound_rx`(`strict bind`)时再在 (本端地址, 目的端口) 开一个接收套接字。
- 两种都设 TOS 0xc0、`SO_PRIORITY` 7。发送用非阻塞,`EAGAIN` 就丢掉这一个。

### 会话请求(OSPF、BGP、static 用)

```rust
Command::Request { id, addr, local, iface, opts }   // iface 为 None 是多跳
Command::Update { id, opts }
Command::Cancel(id)
Output::Notify(Event { id, state, diag, down })
```

- `id` 由守护进程分配,全局不重复,最高位留给本模块。
- 相同 (对端地址, 接口) 的请求合成一个会话,**本端地址不算在内**;参数取最早那个请求的,它撤回后不立即改,等下次重配置才换成新的队首。这些都与 bird 相同。
- 请求方没写的选项取 `protocol bfd` 里对应接口(或 `multihop`)的。
- 请求后立即收到一次当前状态(通常是 Down、`down = false`)。**只在 `down = true` 时按邻居失联处理**;对方主动停用(AdminDown)不算。
- 多个 BFD 实例:按配置次序交给第一个 `config().accepts(...)` 的。没有实例接受的请求由守护进程留着,实例启动或重启后重交;`shutdown()` 会给每个请求方发 AdminDown。

### 查看

`sessions_into(&SessionQuery, now, &mut 数组)` 写出 `SessionInfo`(不含堆内存)。数组由控制口线程预先分配、随请求带来,BFD 线程只往里填。排版在控制口线程做:`TABLE_HEADER`、`SessionInfo::line(接口名, 时间)`、`detail(接口名, 时间)`(应答编号 1020)。例:

```text
1020-bfd1:
 IP address                Interface  State      Since         Interval  Timeout
 192.0.2.2                 eth0       Up         12:00:00.000    0.050    0.150
```

实例没起来时是 `1020-<实例名>: is not up`。

## 线程、调度与内存(给系统负责人)

- 单独一个线程,**`SCHED_FIFO` 优先级 50**(要 `CAP_SYS_NICE` 或 `RLIMIT_RTPRIO` ≥ 50);拿不到时用 nice -20,再不行照常运行并记警告。它每次醒来只做几微秒,不会占住 CPU。
- 栈 256 KiB 足够。建好线程后先碰一遍整个栈,再 `mlock2`/`mlockall(MCL_CURRENT)` 锁住。所需锁定量:栈 + 约 `会话上限 × 0.5 KiB + 请求上限 × 0.2 KiB`,缺省上限下约 2 MiB。要 `CAP_IPC_LOCK` 或 `RLIMIT_MEMLOCK`(systemd:`LimitMEMLOCK=infinity`)。程序的代码页也要锁住,否则换出后第一次执行要等磁盘。
- 不等别的线程:取命令用 `try_lock` 一类取不到就走的办法;往外只置标志位(`Mailbox::set_flag`),不用要拿对方锁的 `try_send`。通知留在本地待发表里(同一请求只留最新状态,`down` 要保留到对方取走)。
- 不分配也不释放:收到的命令里带堆内存的(接口事件、选项、换下来的旧配置)用完后不在本线程释放,交回发送方;日志字符串也交给日志线程去释放。
- 日志不得在本线程里写文件,交给日志线程;放不下就丢并计数。
- 会话稳定后,收包、发包、计时、断线、重新建立、查看都不分配也不释放堆内存(状态机由 `tests/no_alloc.rs` 守着;守护进程的线程与套接字那一层由 `crates/daemon/src/bfdd_alloc.rs` 守着,要在虚拟机里跑,命令见文件开头)。会分配的只有:建新会话、重配置、打开 `debug` 时、坏报文的限速日志。表在启动时按 `Limits` 一次分配;会话满了拒绝新请求(AdminDown 通知 + 错误日志),已有会话不受影响。
- 坏报文的日志限速为每秒 1 条、突发 5 条(bird 不限)。

## 检测抖动怎么量

1. 内部:`stats()` 的 `tx_late`、`hold_late` 是计时器"该到"与"实际处理"之差的分布(2 的幂分格)与最大值,常开。断线检测时间 = 间隔 × 倍数 + `hold_late`。
2. 外部:在对端一侧切断(`ip link set down` 或丢包规则)并记下最后一个报文的抓包时刻,与本端状态变化时刻相减,应落在 `间隔 × 倍数` 之后很短的时间内。

实测(`tests/interop/bfd.py`,对端是官方 bird 2.17.5,从切断到判定,每项 24 次):

| 间隔 × 倍数 | rbird | 对端 bird | rbird 超时迟到最大 |
|---|---|---|---|
| 100 ms × 3 | 213–297 ms | 216–296 ms | 0.5 ms |
| 50 ms × 5 | 207–248 ms | 206–252 ms | 0.2 ms |
| 300 ms × 3 | 639–924 ms | 630–916 ms | 0.2 ms |

比"间隔 × 倍数"短的部分是切断时离上一个报文已过的时间。过载下的数据见 `ospf.md`。

## 与 bird 不同

- 状态通知逐次送出,真掉线一次不漏;bird 用管道唤醒主线程,连着变几次时只看到最后一次。
- 自身停顿(进程被停、整机被抢占、本线程忙过头)之后先重新核对,不马上报掉线。对端是因为收不到我们才断的,链路多半没坏,这时收掉 BGP、删路由只会多一次中断。
  - 条件:醒来比最早一个计时器的到点时刻晚了不短于该会话的检测时间(`Reactor::stall`),停之前是 Up。不靠对端报文猜;每次都短于检测时间的停顿不算,按平时规则判。
  - 做法:给一次宽限,长度是检测时间与 3 秒中较大的。期间照常收发、照常走状态,`show bfd sessions` 显示的是真实状态,只是掉线先不告诉 BGP、OSPF、static。回到 Up 就不报;到期还不是 Up 才报。期限定了不再改,对端再发 Down 也不往后推。
  - 只给一次:回到 Up 并连续一个检测时间没再停顿,才有下一次。对端主动停用(AdminDown)不等。
  - 日志:`<协议>: This process was stalled for N s, rechecking M BFD sessions before reporting any as down`。
  - 代价:停顿期间对端真的没了,最多晚报一个宽限期。bird 没有这一层:停顿后断不断,看主线程取到的是哪个中间状态。
- 单跳报文取不到 TTL 时拒绝。
- 报文带来的会话编号不当作来源的证明:找到会话后(按编号、按地址都一样)、验认证和使用内容之前,先核对来源,不符就丢弃,计入 `rx_bad`,日志限速。bird 按编号找到后不核对,猜中编号就能从不查 TTL 的 4784 端口驱动单跳会话。
  - 单跳会话:只认 3784 端口、TTL 255、入接口一致的报文。源地址不核对:对方可能用同一接口上的另一个地址应答(相同对端、接口的请求会合并,只用最早那个的本端地址),RFC 5880 第 6.3 节也允许。
  - 多跳会话:只认 4784 端口、源地址等于会话对端地址的报文。代价:对方的会话若绑在另一个本端地址上,bird 能建立,这里建不起来,日志是 `Bad packet from <收到的> - wrong source address, session expects <配置的>`。绕开办法:两端的多跳会话都写明 `local`,并与对方配的邻居地址一致。
- 日志限速、会话数上限(见上)。

## 没做

- 查询模式(demand)、回声功能:bird 也没有。
- 多跳的最小 TTL 检查:bird 也没有。
