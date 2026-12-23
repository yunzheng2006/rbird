# 进度

## 主干上的已知错误

**路由表会偶尔选错最优路由。修好之前,任何对拍通过都不算数。** 负责人:rib。

- 复现:`cargo test -p rbird-rib --test stress`,测试 `recursive_random`,`种子 12 第 148 步 10.0.2.0/24`,选中协议 4,应为 3。与时机有关,13 次里失败 3 次。
- 这个测试会让全工作区测试时过时不过。不许跳过或标忽略。
- 修好后要重跑:`smoke/m1` 和 `compat/run.py` 全套。

## 里程碑


| 里程碑 | 状态 |
|---|---|
| 骨架与公共类型 | 完成 |
| 1 竖线打通 | 已接通,等下面的选路错误修好后重跑才算完成 |
| 2 配置全覆盖 | 未开始 |
| 3 单机替换 | 未开始 |
| 4 性能与稳定 | 未开始 |
| 5 下一跳对象、MPLS | 未开始 |

daemon 已能启动并应答控制口:配置、接口、静态与直连、内核同步、BGP、pipe、过滤器、重配置。
还没接进 daemon 的:BFD、OSPF、RPKI(模块已有)、`learn`、动态邻居、import / export table、MRT。配置里出现会报错并拒绝启动。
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
