# rbird-sys

和内核打交道的部分。工作区里只有这里能写 `unsafe`。只支持 Linux。

## 事件循环 `event`

每个工作线程一个 `Reactor<M>`,别的线程只拿 `Mailbox<M>`。

```rust
let (mut r, mailbox) = Reactor::<Msg>::new(ReactorSize { queue: 4096, flags: 0, preallocate: false })?;
r.register(&sock, Token(1), Interest::READ)?;          // 水平触发
r.timers.set(TimerId(7), BTime(now.0 + 1_000_000));    // 同编号再设 = 改时间
loop {
    let mut ev = Vec::new();                           // 反复用同一个,别每次新建
    r.poll(&mut ev)?;                                  // Io / Timer / Flag / Msg
}
```

- **队列有上限**。工作线程之间只准 `try_send`,满了把消息还回来:更新类的按前缀合并,读套接字的停读,等 `has_room`。`send_wait` 会等,只给主线程、监视线程用。
- 两条队:`Lane::Control` 先处理,只放个数天然有限的消息;有先后要求的消息走同一条。
- `Mailbox::set_flag(i)` 不加锁、不分配、不失败,对方收到 `Event::Flag(i)`,重复置位合并。BFD 报告状态变化用它。
- `Mailbox::gauge()` 给出队列长度和排队时延,登记给压力监视。
- 读写都不关心(`Interest::NONE`)就是不登记,出错和挂断也不报,等再关心时才报。停读的连接被对端复位时不会空转。
- 计时器是微秒精度(`epoll_pwait2`)。`Timers` 可以单独拿去做纯逻辑测试。

## 套接字 `sock`

全部非阻塞,`WouldBlock` 原样返回。

| 用途 | 用法 |
|---|---|
| BGP 监听 | `TcpListener::bind(地址, 端口, &SockOpts)`;每个对端 `add_md5(&Md5Key)`(可按网段);`accept()` 后按会话 `set_ttl` / `set_min_ttl` |
| BGP 主动连接 | `TcpStream::connect(&ConnectOpts)`,可写时 `take_error()`:`None` = 连上 |
| BFD | `DgramSocket::udp_port_range(af, 49152, 65535, 起点, &opts)` 发;`udp(af, 3784, …)` 收;`recv` 给出目的地址、接口、TTL |
| OSPF | `DgramSocket::raw(af, 89, &opts)`,再 `setup_multicast` / `join_group`;v3 用 `set_ipv6_checksum(12)`;IPv4 收包已跳过 IP 头(`start..end`) |

`SockOpts::bind_dev` 绑定接口或 VRF。发数据报时 `src` 指定源地址,`ifindex` 指定出接口。

- 口令一律用 `rbird_core::Secret`:`Debug` / `Display` 只显示 `(set)` / `(unset)`,内容要用 `expose()` 取。
- `min_ttl`:TCP 由内核执行;UDP 和 raw 套接字上内核接受这个选项但不拦包(已在构建机实测),所以由 `recv` 检查,TTL 不足或取不到就返回 `InvalidData`(丢这一个,接着收)。**BFD 和 OSPF 不设它**:它们像 BIRD 一样在协议里检查并记 `wrong TTL`,只查一处。
- UDP 端口默认独占。BIRD 只要绑了端口就开 `SO_REUSEADDR`,那样别的进程也能绑同一端口截走报文;UDP 没有 TIME_WAIT,重启不需要它。确实要共用时写 `reuse_addr`。TCP 监听仍开着(否则重启要等 TIME_WAIT);Linux 上它不允许两个监听并存。

## 接口 `iface`

- `Monitor`(接口线程独占)收 netlink、定期 `rescan`;`table.flush()` 给出 `IfaceNotice`;`snapshot()` 是只读快照,次序与 `show interfaces` 一致。
- `find_neighbor(&快照, 地址, 接口, onlink, vrf)` 就是 BIRD 的 `neigh_find`:直连判断、本机地址(`Scope::Host`)、最长匹配、排除网络号与广播地址。
- 变化太大(换编号、名字、类型、主设备)报 `Gone` 再报 `Update`,与 BIRD 的 IF_CHANGE_TOO_MUCH 对应。

## 内核路由 `krt`

- `Syncer` 由内核写入线程独占。`set(协议, 前缀, 属性)` 记下应有的样子,`flush()` 批量下发;`feed_end` 之后做第一轮扫描,对账完才开始写内核。
- `scan()` 在另一个线程、另一个套接字上读内核表,分批送回 `scanned`,最后 `end_scan`。扫描期间改过的路由不参加本轮对账。
- 只动 `proto bird` 且在自己表里的。`remove(协议, 是否清空)` 对应 `persist`。
- 每条路由占 16 字节(IPv4),属性去重后只存一份。
- 应答溢出时把整批算作没同步,由调用者立即安排重新对账(`Notice::Overrun`)。

## 其他

- `nl`:netlink 编解码。解析不会 panic,有随机变异测试。
- `log`:`log!(Info, "…")`,限速用 `log_rl!`;格式、级别、轮转与 BIRD 相同,另有 `format_time`(支持 `%3f`)。
- `thread::spawn(名字, Class, 策略, …)`:关键线程实时调度,工作线程让出核,`worker-nice` 不为 0 时再降 nice。没有权限只告警。`lock_stack` / `lock_slice` 锁内存。
- `pressure`:取数(cgroup、PSI、换页)和判级;写进 `rbird_core::Pressure` 的是守护进程的监视线程。
- `signal`:起线程之前建一次 `Signals`。

## 和 BIRD 不一样的地方

- 监听队列 128(BIRD 是 8):重启后大量对端同时连入时不丢。
- TCP 都关了 Nagle。
- netlink 通知丢失后立即重新扫描(BIRD 等下一个周期)。

- 内核路由重启后先对账:内容一致的一条都不写(BIRD 会把全部路由重写一遍)。

## 没做完

- `learn`:`Syncer::scanned` 已把别人写的路由交出来,导入路由表还没做。
- 下一跳对象没做。
- TCP-AO 不支持。
