# 进度

## 对拍结果(主干 `0c6b558`,虚拟机里跑)

替换前必须全绿的是里程碑 1–4,共 380 条:**绿 234,红 8,未测 138。** 逐条状态见 `docs/REQUIREMENTS.md`。

| 红的原因 | 条数 | 用例 | 负责 |
|---|---|---|---|
| `reload all` 时内核协议答 `reload failed`,bird 是 `reloading` 并记日志。`8bda3db` 上是一致的,属于退步 | 7 | `cli/write` | 系统 |
| 带 OSPF、BFD 的配置,重配置后等不到全部就绪 | 1 | `reconf/igp` | 系统 |

上次没定论的两处已查清:

- **`bgp/ebgp` 的导出计数**:路由正好在首轮下发期间到达时,rbird 的统计会多数一遍;发出去的路由和对端看到的都一致。用例改成会话稳定后再放出路由。
- **`reconf/rules` 少两条内核路由**:不是漏写,是写得晚。别的进程长时间占住整机共用的内核锁时,rbird 的内核写入线程要等,控制口却照常应答;官方 bird 单线程,会一起卡住。虚拟机里复现到 0.97 秒,75 次没有一次漏写(`compat/cases/README.md`)。

还没有结果的:新写的 16 个用例和刚改过的 `daemon/closing`、`bfd/ospf`,已在官方 bird 上验证,等对 rbird 跑;限内存、有 systemd 的条目都没有测过。

## 里程碑


| 里程碑 | 状态 |
|---|---|
| 骨架与公共类型 | 完成 |
| 1 竖线打通 | 主路径已通,`smoke/m1` 与官方一致;需求条目还没全绿,见上 |
| 2 配置全覆盖 | 未开始 |
| 3 单机替换 | 未开始 |
| 4 性能与稳定 | 未开始 |
| 5 下一跳对象、MPLS | 未开始 |

daemon 已能启动并应答控制口:配置、接口、静态与直连、内核同步、BGP、pipe、过滤器、重配置、配置提交与回退。
还不支持的:`learn`、动态邻居、MRT、MPLS;OSPF 的虚链路和本机平滑重启;RPKI 的 SSH 传输。配置里出现会报错并拒绝启动。
已知的小差异(不影响路由):会话刚建立时,导出更新的"收到 / 被拒"计数偶尔比官方多 1(`cases/bgp/ebgp` 40 次里 2 次,原因是推断,没证实)。
另一处:被过滤器拒掉的路由重放时,官方表里若还留着没回收的空前缀,会多记一次「忽略的撤销」;rbird 当场回收,不记。
对端平滑重启回来后 add-path 变了仍不生效,等路由表那边的修改(`docs/requests/bgp.md` 第 6 节)。

过载保护已接线,只有单元测试,没有做过限内存的端到端测试。

## 待做:还不支持的部分

目标是完整替代 BIRD 2.17.5,下面这些都要补。没补之前,配置里出现必须报"不支持"并指出行号。

| 项目 | 里程碑 | 要做的事 | 牵涉 |
|---|---|---|---|
| 带标签单播(`ipv4 mpls` / `ipv6 mpls`) | 5 | 前缀里的标签编解码、标签栈属性、`mpls` 通道 | bgp、rib、sys |
| VPNv4 / VPNv6(`vpn4 mpls` 等) | 5 | RD 编解码、VPN 下一跳;L3VPN 协议 | bgp、rib、conf |
| TCP-AO(`authentication ao`、`keys`) | 6 | 会话侧的钥匙选择与轮换、重配置;套接字选项;`show protocols all` 的 TCP-AO 几行 | bgp、sys、conf |
| flowspec(`flow4` / `flow6`) | 6 | 规则编解码与校验、`validate`、`base table`;新的表类型和过滤器类型 | bgp、core、rib、filter |
| VPN 组播地址族(`vpn4 multicast` 等) | 6 | 与 VPN 单播相同,不带标签 | bgp |
| RPKI 的 SSH 传输 | 6 | 选一个许可证相容的 SSH 实现;用户、私钥、服务器公钥核对 | rpki、sys、conf |
| ASPA(`aspa` 表、`aspa_check`) | 6 | 新的表键类型;RTR 版本 2 的 ASPA 报文写表(现在收到会忽略);过滤器函数 | core、rpki、rib、filter |
| BGP `disable rx` | 6 | 只用来模拟故障 | bgp、conf |
