# 进度

## 对拍结果(主干 `d9ff5eb`,虚拟机里跑)

替换前必须全绿的是里程碑 1–4,共 384 条:**绿 269,红 25,未测 90。** 逐条状态见 `docs/REQUIREMENTS.md`。

一个用例里有一处不同,它覆盖的条目全部算红,所以条数比缺陷多。实际是下面几处:

| 缺陷 | 用例 | 负责 |
|---|---|---|
| `reload all` 时内核协议答 `reload failed`,少一句日志 | `cli/write` | 系统 |
| 本机平滑重启恢复没做:状态、能力位都没有;`birdc graceful restart` 后对端立刻撤掉我方路由 | `bgp/graceful` | 系统 |
| 同一前缀的非最优路由先后不同(带递归下一跳的静态);pipe 成环的日志级别不同、少一句 | `static/tables` | 路由表、系统 |
| pipe 与内核协议的 Import / Export updates 计数偏少(路由都对) | `cli/detail` | 系统 |
| 写内核失败的日志多带了前缀 | `kernel/restart` | 待定是否接受 |
| `down` 之后 `show protocols` 仍写 `up` | `daemon/closing`(用例刚改过,等重跑) | 系统 |

上层要注意的一点:**会话已 Established 不等于内核已写完。** 别的进程长时间占住整机共用的内核锁时,rbird 的内核写入线程要等,控制口却照常应答;官方 bird 单线程,会一起卡住。
虚拟机里复现到 0.97 秒,没有漏写。查询与等待的命令 `show status kernel [wait [timeout N]]` 正在做(KRN-019 到 KRN-022)。

还没测的:过载保护与限内存、响应时限、systemd、时钟跳变、BFD 时序。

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
还不支持的:动态邻居、MRT、MPLS;OSPF 的虚链路和本机平滑重启;RPKI 的 SSH 传输。配置里出现会报错并拒绝启动。
已知的小差异(不影响路由):**首次下发途中**,更新、撤销的累计次数可以与官方不同。官方对途中到来的变化先单独通知一次、
下发时再过一遍;rbird 按前缀合并,通常少记,偶尔多记 1。稳定后的现存条数(imported / exported / preferred / filtered)
必须完全相同,上限的判定不受影响(用例 `smoke/limitfeed`)。
另一处:被过滤器拒掉的路由重放时,官方表里若还留着没回收的空前缀,会多记一次「忽略的撤销」;rbird 当场回收,不记。
同一前缀、同一优先级来自几个静态协议时,启动按声明次序定,并写警告;官方按到达先后定,每次重启可能不同。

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
