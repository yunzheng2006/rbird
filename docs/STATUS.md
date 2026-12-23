# 进度

## 对拍结果(主干 `8bda3db`)

替换前必须全绿的是里程碑 1–4,共 379 条:**绿 167,红 61,未测 151。** 逐条状态见 `docs/REQUIREMENTS.md`。

跑了 34 个对照用例和 5 个 rbird 专有用例:24 个通过,14 个不通过,1 个待复核。

| 红的原因 | 条数 | 用例 | 负责 |
|---|---|---|---|
| OSPF、BFD、RPKI 没接进 daemon,拒绝启动,行为一条都没比到 | 51 | `ospf/*` `bfd/ospf` `ix/rs` `rpki/rtr` `cond/announce4` `cond/announce6` `kernel/follow` `reconf/igp` | 系统 |
| `import table` 还不支持,`configure` 答 8002 | 6 | `reconf/rules` | 系统(路由表一侧已有) |
| 关闭途中协议已经查不到:`show protocols X`、`disable X` 答 9002,bird 仍显示 `flush`、答 0009 | 1 | `daemon/closing` | 系统 |
| 一行超过上限:bird 断开连接,rbird 答 `9000 Command too long`。所涉三条(并发、断开、堵塞)本身都一致 | 3 | `cli/clients` | 待主线定 |

还没有定论的:

- `bgp/ebgp` 有一次 `Export updates` 是 7 对 6,之后重跑 10 次都一致;官方 bird 自己跑 10 次两遍对比,也有 1 次计数不同,但跳的是另一行。先记未测,用例改稳后重跑。
- `reconf/rules` 有一次在会话重启后半秒,内核里少两条 BGP 路由,前一版没出现。重复测试没跑完,不能断定是偶发还是退步。
- 限内存、有 systemd 的条目都没有测过。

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
