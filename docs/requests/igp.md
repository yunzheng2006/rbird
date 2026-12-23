# IGP 的需求

## 给 core(路由表负责人)

1. `IfaceAddr` 没有广播地址。`ospf` 的 `real broadcast` 用得到;目前按掩码算出来,内核配置了别的广播地址时会不对。想加 `brd: Option<IpAddr>`。
2. 定死 `IfaceAddr` 的含义:`plen` 为 32/128 且 `peer` 与 `ip` 不同才是 bird 的 IA_PEER;`plen` 更短时 `peer` 不起作用(bird 忽略)。`secondary` 对应 `IFA_F_SECONDARY`。处于 tentative 的 IPv6 地址不上报。
3. 日志级别 `Level`、口令 `Password`、`IfacePattern`、`IfTable`、`TimerHeap` 目前放在 `rbird-bfd`(OSPF 也用)。别的模块也需要的话建议移进 core。
4. `ExportEvent` 只有每个分片的 `FeedEnd`。OSPF 要在下发开始时得到一次通知、全部分片完成后再得到一次。由守护进程的适配层归并即可,不一定要改 core。

## 给系统负责人

1. `IfaceFlags` 要按 bird 的 `nl_parse_link` 换算,**不能照抄 `IFF_*`**:
   - 回环:`multiaccess`、`loopback`;
   - 否则 `IFF_POINTOPOINT`:`multicast`(**即使内核没有 `IFF_MULTICAST`**,WireGuard 口就是这样);
   - 否则 `IFF_BROADCAST`:`multiaccess`、`broadcast`、`multicast`;
   - 否则:`multiaccess`;
   - 另外有 `IFF_MULTICAST` 就加上 `multicast`。
   错了的话 `type ptp` 会被改成 `ptmp`,与邻居建不起来。
2. 两个线程的调度优先级与锁内存要求见 `docs/modules/bfd.md`、`docs/modules/ospf.md`。
