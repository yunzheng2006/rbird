# rbird-ospf

OSPFv2 与 OSPFv3。行为对照 bird 2.17.5 的 `proto/ospf/`。

> 接口已定,实现进行中。

## 用法

一个 `protocol ospf` 对应一个 `Ospf`。库不碰套接字、不读时钟、不加锁。

```text
循环:
  1. epoll_wait,超时取 next_deadline()
  2. 取命令 / 接口事件 / 引入的路由 / 算好的 SPF → handle()
  3. 读套接字,每轮最多 32 个报文              → rx()
  4. poll(now)
  5. pop_output() 直到没有;next_route() 取要写进路由表的变化,队列满就先停,下轮再取
```

- `Output::Open` → 开原始套接字(协议号 89)→ `Input::SocketReady`。成功前接口停在 Down。bird 的对象锁(同一接口、同一实例号只能有一个 OSPF 使用)由开套接字的一方负责:占用期间先不答复。
- `Output::RunSpf(job)`:交给**另一个线程**执行 `job.run()`,再用 `Input::SpfDone(job)` 送回。这样 SPF 再久也不耽误 hello 和确认。同一时刻最多一个任务;任务对象来回复用,缓冲不重新分配。
- `next_route()` 是"拉"的:每次给出一个有变化的前缀的**当前**结果,`None` 为撤销。同一前缀在取走之前变几次只给最后一次,所以对方慢时不会积压。
- `Input::Export`:只送过了出方向过滤器、且不是本实例产生的路由;`accepts_export()` 为假(主区是 stub)时不要送。完整下发前后送 `FeedBegin`、`FeedEnd`(所有分片都完成之后)。
- `reconfigure()` 返回 `false` 表示要重启实例。
- `shutdown()` 会给邻居发空的 hello,让对方立刻知道;发完再关套接字。
- `api::rte_better`、`igp_metric`、`route_info`、`EA_*` 给路由表和控制口用。
