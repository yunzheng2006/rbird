# 边缘节点上线必需的条目

由 `compat/cases/coverage.py` 生成,不要手改。边缘节点:多上游全表 eBGP、iBGP 反射、OSPF v2/v3 加 BFD、RPKI、多张内核表。
里程碑 1–4 里不需要的列在 `compat/cases/edge.txt` 并写明理由,其余都必需。

**必需 373 条:绿 351,红 9,未测 13**(其中没有用例 13)。全绿才可以上线。

另有逐台门槛:替换某一台之前,用它的真实配置分别跑官方与 rbird,`compat/bestdiff.py` 逐条比各表最优与内核表,有任何不同就不上;`compat/bestdiff.py check` 报出阻断的警告(BGP-051)也不上。

## 红(9)

| 编号 | 归谁 | 要求 | 用例 |
|---|---|---|---|
| CFG-010 | conf | 几万条的 `define` 前缀集(IRR 生成)能解析,耗时与内存不高于 bird | — |
| RIB-014 | conf | 改**导入**过滤器,没开 `import table`,请对端重发(路由刷新)后全表重算完:≤ 官方的 1.2 倍;1、2、4 核,不抢占与被抢占都要达到(8 核只作参考)。从 … | — |
| CMD-084 | conf | `configure` 不比 bird 慢 | — |
| CMD-089 | rib | 会话重开、整表正在下发时,`show route`、`show route count`、`show protocols all` 不得空等:从敲下到答完,中位与官方差不超过 0.… | — |
| OVL-008 | conf | "高":每个会话减速。**判据(12-24 协调者改,按效果判)**:发得猛的会话读速降到限速值以内;同时在场的少量更新会话,从收到到下发的时延不超过没压力时的 1.5 倍和 1 … | — |
| OVL-012 | conf | 升降级、丢弃、恢复都有日志,并有命令可查;新增命令不影响原有命令的输出 | — |
| OVL-018 | bgp | **分两级(业主 12-24 同意):第一台换装,各档位、各核数的 CPU 时间(不挂 perf)和周期(挂 perf)都 ≤ 官方 1.0 倍,常驻内存 ≤ 1.0 倍(含限内存… | — |
| OVL-030 | conf | 限速的速率反复变(压力起落、会话进出引起平分变化)时,每个会话仍读得到保底的量,不因此断开;换速率不得白丢已经攒下的时间 | — |
| OVL-033 | conf | 反复断线重灌之后,常驻要停在一个水平:至少 20 轮,每轮静止后取数,后 10 轮没有上升趋势(三条都过才算:斜率不到误差的 2 倍;斜率加 2 倍误差推 10 轮不超过均值的 5… | — |

## 有用例,还没有有效结果(0)

无。

## 没有用例(13)

| 编号 | 归谁 | 要求 | 用例 |
|---|---|---|---|
| RIB-015 | conf | 改**导出**过滤器,本地重放,全表重新下发完:≤ 官方的 1.2 倍;1、2、4 核,不抢占与被抢占都要达到(8 核只作参考)。从 `configure` 到对端收齐全部新属性,… | — |
| RIB-016 | conf | 导入、导出过滤器**一起改**,全部重算并下发完:≤ 官方的 1.2 倍;1、2、4 核,不抢占与被抢占都要达到(8 核只作参考)。从 `configure` 到对端收齐全部新属性… | — |
| RIB-021 | conf | 整表变化的收敛时间不差于官方:一路、两路、五路全表对端,分别做整表换属性、断线重连。终点是内核和对端都与源头一致。同场各 3 遍,中位数 ≤ 官方的 1.1 倍 | — |
| KRN-027 | sys | 接口断开又恢复后,内核自己删掉的那些路由(尤其去 iBGP 邻居的主机路由)重新写回要多久,不比官方差:平时、整表正在重灌或大批撤销时各测;断 1 秒和瞬断(断开与恢复的通知落在同… | — |
| EXC-008 | 验收 | 上层系统自己的集成实验在换成 rbird 后结果不变 | — |
| OVL-002 | rib, bgp | 撤销与下一跳失效先于新增处理 | — |
| OVL-004 | daemon | 内存上限取 配置 / cgroup `memory.max` / 物理内存比例 的最小;PSI 与换页计入 | — |
| OVL-007 | daemon, rib | "偏高":完整下发 / 重载 / 大查询改成小步慢走,**不完全停**(压力长期偏高时新会话也要能收到路由);归还空闲内存 | — |
| OVL-014 | daemon | 10 分钟内异常退出 3 次进入保守模式,稳定后自动恢复 | — |
| OVL-020 | conf | 限内存(cgroup)下全表 + 对端猛发 + 旁边程序抢内存:进程不被杀(OOM 计数为 0)。同组另有进程先被 OOM 杀时,内核会在它的内存还没从账上减掉的空当里再挑一个,组… | — |
| OVL-025 | conf | 限 CPU(cgroup)且有程序抢占时,020–024 同样成立 | — |
| OVL-032 | rib | 长时间反复断线、重灌之后,程序自己没释放的内存(分配器记的已分配字节)没有持续上涨的趋势,或能证明有上限、写明上限是多少。与还没归还给系统的空闲内存分开算 | — |
| OVL-034 | rib | 负载级别升高时,新会话的整表下发与内核协议的首次写入可以让路,但不能慢到不合用:同场对官方,被抢 CPU 或限内存触发 Elevated、High 时,100 万条从会话建立到对端… | — |

## 不需要的(56)

| 编号 | 理由 |
|---|---|
| SW-003 | 不做条件宣告;首台:导出过滤器里没有按前缀集条件宣告的逻辑 |
| SW-004 | 不做条件宣告;首台:同 SW-003 |
| CFG-093 | 只有条件宣告用到三级以上的 pipe;首台:配置里 pipe 嵌套不超过两级 |
| SW-015 | 不做路由服务器;首台:没有路由服务器协议实例 |
| SW-016 | 同机只有一个进程;首台:只运行一个 bird 实例 |
| BGP-006 | 不做路由服务器;首台:没有路由服务器协议实例 |
| BGP-012 | 不用链路本地邻居;首台:所有 BGP 邻居用全局地址 |
| FLT-090 | 官方过滤器自测含边缘不用的类型;用到的由 FLT-033 覆盖;首台:从配置过滤器静态列出用到的类型和运算,与 FLT-033 覆盖范围比对 |
| RIB-011 | 不同前缀的列出次序,没有调用方依赖;首台:上层系统不解析 show route 的列出次序 |
| LIFE-008 | 主进程以 root 运行;首台:systemd 单元不设 User=,即 root |
| LIFE-009 | 单元里写明配置与控制口路径;首台:单元文件使用固定路径,不靠模板参数 |
| LIFE-011 | 前台式模板单元只给路由服务器用;首台:不运行路由服务器 |
| CMT-001 | plan/commit/rollback 式两段提交,上层系统只用 bird 原有的 check/timeout/confirm/undo,不开 strict;首台:上层系统不调用 plan/commit/rollback/history API |
| CMT-002 | plan/commit/rollback 式两段提交,上层系统只用 bird 原有的 check/timeout/confirm/undo,不开 strict;首台:上层系统不调用 plan/commit/rollback/history API |
| CMT-003 | plan/commit/rollback 式两段提交,上层系统只用 bird 原有的 check/timeout/confirm/undo,不开 strict;首台:上层系统不调用 plan/commit/rollback/history API |
| CMT-004 | plan/commit/rollback 式两段提交,上层系统只用 bird 原有的 check/timeout/confirm/undo,不开 strict;首台:上层系统不调用 plan/commit/rollback/history API |
| CMT-005 | plan/commit/rollback 式两段提交,上层系统只用 bird 原有的 check/timeout/confirm/undo,不开 strict;首台:上层系统不调用 plan/commit/rollback/history API |
| CMT-006 | plan/commit/rollback 式两段提交,上层系统只用 bird 原有的 check/timeout/confirm/undo,不开 strict;首台:上层系统不调用 plan/commit/rollback/history API |
| CMT-007 | plan/commit/rollback 式两段提交,上层系统只用 bird 原有的 check/timeout/confirm/undo,不开 strict;首台:上层系统不调用 plan/commit/rollback/history API |
| CMT-012 | plan/commit/rollback 式两段提交与 strict 模式;首台:上层系统不经 plan/commit/rollback 也不开 strict |
| CMT-013 | plan/commit/rollback 式两段提交与 strict 模式;首台:上层系统不经 plan/commit/rollback 也不开 strict |
| CMT-014 | plan/commit/rollback 式两段提交与 strict 模式;首台:上层系统不经 plan/commit/rollback 也不开 strict |
| CMT-015 | plan/commit/rollback 式两段提交与 strict 模式;首台:上层系统不经 plan/commit/rollback 也不开 strict |
| CMT-016 | plan/commit/rollback 式两段提交与 strict 模式;首台:上层系统不经 plan/commit/rollback 也不开 strict |
| CMT-020 | plan/commit/rollback 式两段提交与 strict 模式;首台:上层系统不经 plan/commit/rollback 也不开 strict |
| CMT-021 | plan/commit/rollback 式两段提交与 strict 模式;首台:上层系统不经 plan/commit/rollback 也不开 strict |
| CMT-022 | plan/commit/rollback 式两段提交与 strict 模式;首台:上层系统不经 plan/commit/rollback 也不开 strict |
| CMT-023 | plan/commit/rollback 式两段提交与 strict 模式;首台:上层系统不经 plan/commit/rollback 也不开 strict |
| CMT-024 | plan/commit/rollback 式两段提交与 strict 模式;首台:上层系统不经 plan/commit/rollback 也不开 strict |
| CMT-025 | plan/commit/rollback 式两段提交与 strict 模式;首台:上层系统不经 plan/commit/rollback 也不开 strict |
| CMT-026 | plan/commit/rollback 式两段提交与 strict 模式;首台:上层系统不经 plan/commit/rollback 也不开 strict |
| CMT-027 | plan/commit/rollback 式两段提交与 strict 模式;首台:上层系统不经 plan/commit/rollback 也不开 strict |
| CMT-030 | 版本存档与回退(CMT-036/037/041/043/044 移回必需);首台:上层系统不调用配置版本存档或回退 API |
| CMT-031 | 版本存档与回退(CMT-036/037/041/043/044 移回必需);首台:上层系统不调用配置版本存档或回退 API |
| CMT-032 | 版本存档与回退(CMT-036/037/041/043/044 移回必需);首台:上层系统不调用配置版本存档或回退 API |
| CMT-033 | 版本存档与回退(CMT-036/037/041/043/044 移回必需);首台:上层系统不调用配置版本存档或回退 API |
| CMT-034 | 版本存档与回退(CMT-036/037/041/043/044 移回必需);首台:上层系统不调用配置版本存档或回退 API |
| CMT-035 | 版本存档与回退(CMT-036/037/041/043/044 移回必需);首台:上层系统不调用配置版本存档或回退 API |
| CMT-038 | 版本存档与回退;首台:同 CMT-030 |
| CMT-040 | 版本存档与回退;首台:同 CMT-030 |
| CMT-042 | 版本存档与回退;首台:同 CMT-030 |
| CMT-045 | 版本存档与回退;首台:同 CMT-030 |
| CMT-050 | 版本存档与回退;首台:同 CMT-030 |
| CMT-051 | 版本存档与回退;首台:同 CMT-030 |
| CMT-053 | plan/commit/rollback 式两段提交;首台:同 CMT-001 |
| CMT-055 | plan/commit/rollback 式两段提交;首台:同 CMT-001 |
| OVL-005 | 过载分级的内部判断:只影响快慢,缺省不丢路由(OVL-009 必需);首台:分级判断仅影响内部优先级排序,不改变路由收发结果 |
| OVL-006 | 过载分级的内部判断:只影响快慢,缺省不丢路由(OVL-009 必需);首台:分级判断仅影响内部优先级排序,不改变路由收发结果 |
| OVL-010 | 只在手工打开丢弃时才有;首台:配置里没有 import limit action discard |
| OVL-013 | 慢启动:只影响快慢;首台:慢启动仅延缓启动后最初几秒的处理速度 |
| BGP-048 | 现有配置都不设 bgp_med;首台:配置里没有 bgp_med 相关属性 |
| BGP-049 | 现有配置都不设 bgp_med;首台:同 BGP-048 |
| RIB-017 | 现网没有一处开 import table;首台:配置里没有 import table 语句 |
| RPKI-010 | 现网没有一处开 import table,BGP 通道本来就不自动重判;首台:配置里没有 import table,RPKI 变更不触发 BGP 自动重判 |
| CFG-096 | 有意不同:配置与过滤器表达式报错末尾的 expecting 一段,不影响退出码和位置;首台:有意行为差异,退出码和错误位置一致 |
| KRN-026 | 协调者有条件降级:官方也一样;第一台换装前要有自然接手的出现机会数据(sys 负责出数据,在 sys 端到端时延场之后安排),本程序高于官方且单侧 Fisher p<0.05 就恢复为必需(换装条件第 8 条) |
