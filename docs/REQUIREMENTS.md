# 需求清单

rbird 要能完全替代 BIRD 2.17.5:停掉 bird、换上 rbird,上层系统一行不改。这张表逐条列出"上层系统依赖 bird 的什么"。**里程碑 1–4 的条目没有全绿,就不叫能替代。**

<!-- 统计开始 -->
| 里程碑 | 条数 | 有用例(官方 bird 已跑通) | 有用例(rbird 专有) | rbird 通过(当前候选) | 旧版结果 | 不一致 |
|---|---|---|---|---|---|---|
| 1 | 240 | 215 | 8 | 0 | 199 | 11 |
| 2 | 120 | 87 | 3 | 0 | 69 | 9 |
| 3 | 5 | 0 | 4 | 0 | 4 | 0 |
| 4 | 109 | 8 | 55 | 0 | 50 | 9 |
| 5 | 2 | 0 | 0 | 0 | 0 | 0 |
| 6 | 424 | 117 | 1 | 0 | 117 | 0 |
| **1–4 合计(替换前必须全绿)** | 474 | 310 (65%) | 70 | 0 | 322 | 29 |
| 全部 | 900 | 427 (47%) | 71 | 0 | 439 | 29 |

用例 98 个已在官方 bird 上跑通且两遍一致,37 个还没有:cases/bgp/edges、cases/bgp/ifdown、cases/bgp/limitreset、cases/bgp/longstale、cases/bgp/outlimit、cases/bgp/outpaths、cases/bgp/outstuck、cases/bgp/words、cases/cli/ifaces、cases/filter/evalroa、cases/interop/rosbulk、cases/interop/routeros、cases/kernel/firstscan、cases/kernel/ifdown、cases/kernel/persist、cases/kernel/samekey、cases/load/bfdbusy、cases/load/flapping、cases/load/frozen、cases/ospf/areas、cases/ospf/defaults、cases/ospf/ifopts、cases/ospf/loaddr、cases/ospf/nbrstate、cases/ospf/ptpopts、cases/ospf/refresh、cases/ospf/stubrouter、cases/ospf/twoll、cases/pipe/limit、cases/pipe/refeed、cases/rib/unreach2、cases/rpki/family、cases/rpki/reconf、cases/rpki/refuse、cases/rpki/stall、cases/static/many、cases/static/metric。
<!-- 统计结束 -->

## 怎么读

- 每条:编号 | 里程碑 | 要求 | 依据 | 怎么验证 | 负责模块 | 用例 | 状态。编号一旦发布不改义、不复用;作废的写明"作废"。
- "用例"与"状态"两列和上面的统计由 `compat/cases/coverage.py` 生成,不要手改。"有用例"= 已在官方 bird 2.17.5 上跑出稳定的标准答案;"通过"只指当前候选程序(`results.json` 的 `candidate`)跑同一用例结果一致。
- 状态:未测 / 通过 / 旧版结果 / 待核 / 不一致,怎么定见 `compat/cases/coverage.py` 开头。"旧版结果"是别的程序过的、或没记是哪个程序的,要重跑,不算绿;"待核"是手工登记的,或用例没有真正验到要求。发现不一致先写成最小用例再记到这里。
- **要求与官方 bird 的实际行为冲突时,以实际行为为准**,并改这里。
- "依据"列:`B/` = bird 2.17.5 源码;"实跑" = 在官方 bird 上确认过;"DESIGN" = 本仓库的设计文档;"上层系统" = 使用 bird 的上层系统依赖它(出处不在本仓库)。
- 允许与 bird 不同的地方(其余一律要一致):
  1. `show route` 不同前缀之间的先后:上层没有依赖,单列为低优先的 RIB-011;其余用例比较前都按前缀排序。
  2. `show memory`、`show protocols all` 里的字节数、耗时等数值;字样、列位置、单位格式要一致。
  3. `dump …` 的内容(给开发者看的内部状态)。
  4. 语法错误说明里的内部记号名(如 `CF_SYM_UNDEFINED`)可以不同,但 `syntax error`、文件、行号必须一致,列号尽量一致。

## 1. 配置语法与语义

### 1.1 顶层与词法

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| CFG-001 | 1 | `include "相对路径"` 以**所在文件**的目录为基准(同一套文件放 `/etc/bird` 与 `/etc/bird/staging` 都能用) | 上层系统;B/sysdep/unix/main.c cf_open/cf_include | 用例:主文件与子目录 include,换目录再跑 | conf | conf/errors | 待核 |
| CFG-002 | 1 | `include "目录/*.conf"` 通配:按文件名排序展开(glob 的次序);跳过目录;目录存在但没有匹配的文件不算错;**目录不存在则报错**(`Unable to match pattern …`)。没有通配符而文件不存在也报错 | 上层系统;B/conf/cf-lex.l:470-545 | 用例:乱序文件名、空目录 | conf | conf/errors | 待核 |
| CFG-003 | 1 | `#` 行注释与 `/* */`;注释、`description` 字符串里可以有中文等非 ASCII 字节与 `#` | 上层系统 | 用例 | conf | conf/lang | 旧版结果 |
| CFG-004 | 1 | `log syslog all;` `log stderr all;` 同时出现;`log "文件" all;` | 上层系统 | 用例 + syslog 检查 | conf, daemon | daemon/unit | 旧版结果 |
| CFG-005 | 1 | `router id A.B.C.D;`;没写时按接口地址选(见 B/nest/iface.c:660) | 上层系统 | 用例 | conf, daemon | conf/lang | 旧版结果 |
| CFG-006 | 1 | `timeformat base/log/protocol/route iso long;`;**不写时**用默认格式 | 上层系统 | 用例:两种格式下 show protocols / show route / 日志 | conf, cli, daemon | cli/show | 旧版结果 |
| CFG-007 | 1 | `ipv4 table 名;` `ipv6 table 名;`,包括**重复声明默认表** `master4` / `master6` | 上层系统 | 用例 | conf, rib | cli/show | 旧版结果 |
| CFG-008 | 2 | `roa4 table` `roa6 table` | 上层系统 | 用例 | conf, rib | rpki/rtr<br>rpki/reconf(官方未跑通) | 未测 |
| CFG-009 | 1 | `define 名 = 表达式;`:整数、前缀集(单行、多行、一条一行) | 上层系统 | 用例 | conf | filter/eval | 旧版结果 |
| CFG-010 | 2 | 几万条的 `define` 前缀集(IRR 生成)能解析,耗时与内存不高于 bird | 上层系统 | 用例:5 万条;计时 | conf, filter | — | 不一致 |
| CFG-011 | 2 | `debug protocols { states };` | 上层系统 | 用例:日志出现状态变化 | conf, daemon | ix/rs | 旧版结果 |
| CFG-012 | 1 | 表与协议可以在使用处**之前或之后**的文件里定义:按 bird 的规则,先用后定义报错的地方也要报错 | B/conf/confbase.Y、cf-lex.l | 用例:正反各一 | conf | conf/errors | 旧版结果 |
| CFG-013 | 1 | 语法错误的报法 `文件:行:列 说明`,行、列、文件名(含 include 进来的文件)与 bird 相同 | 上层系统;B/conf/conf.c:560 | 用例:一组错误配置,比较行列;说明文字列差异 | conf | conf/errors | 旧版结果 |
| CFG-014 | 1 | 不支持的语法必须报错并给出行号,不得静默忽略 | DESIGN 2 | 用例:M6 各关键字逐个给 rbird,要么行为一致要么报错 | conf | conf/options.only(专有)<br>filter/aspa.only(专有) | 未测 |
| CFG-015 | 2 | 协议名、过滤器名、函数名允许的字符与长度;协议重名报错;未命名协议自动取名(`direct1` `device1`) | 上层系统 | 用例 | conf | ix/rs | 旧版结果 |
| CFG-016 | 2 | 只有注释的 `sessions/00-empty.conf` 等空文件能 include | 上层系统 | 用例 | conf | conf/lang | 旧版结果 |

### 1.2 协议通用与通道

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| CFG-030 | 1 | `ipv4;` `ipv6;` 空通道与 `ipv4 { … };`;`table`、`import/export all\|none\|filter 名\|filter {…}\|where 表达式` | 上层系统 | 用例 | conf, rib | bgp/ebgp | 旧版结果 |
| CFG-031 | 1 | 默认值:多数协议 `import all; export none`;eBGP 按 RFC 8212 不写即报错(`EBGP requires explicit import policy`) | B/nest/proto.c:763;B/proto/bgp/bgp.c:2625-2640 | 用例:不写 import/export 的 eBGP 报错;iBGP 不报错 | conf, bgp | conf/errors | 旧版结果 |
| CFG-032 | 1 | `preference N;` 在通道里(比默认高、比默认低各一) | 上层系统 | 用例:与 direct、BGP 同前缀竞争 | conf, rib | bgp/ebgp | 旧版结果 |
| CFG-033 | 2 | `import limit N action restart;` 与 `action disable;`。默认动作 `disable`(nest/config.Y:370 PLA_DISABLE),没写 action 时按 disable 生效,**默认那一档必测** | 上层系统 | 用例(见 BGP-040) | conf, rib, bgp | bgp/limit | 旧版结果 |
| CFG-034 | 1 | `description "…";` 出现在 `show protocols all` | 上层系统 | 用例 | conf, cli | bgp/ebgp | 旧版结果 |
| CFG-035 | 1 | `interface "模式", -"模式", …;`:shell 通配、否定、先中先得 | 上层系统 | 用例:真接口列表对照 | conf, sys | conf/lang | 旧版结果 |
| CFG-036 | 1 | `'名'` 作符号要能解析(CLI 与配置) | B/conf/cf-lex.l | 用例 | conf | conf/lang | 旧版结果 |

### 1.3 device / direct / kernel

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| CFG-050 | 1 | `protocol device { scan time 10; }`,可带 `interface "名";` | 上层系统 | 用例 | sys | static/nexthop | 旧版结果 |
| CFG-051 | 1 | `protocol direct`:接口地址变成 `RTS_DEVICE` 路由,preference 240;地址增删**靠内核通知秒级生效**,不等扫描 | 上层系统 | 用例:运行中增删地址,1 秒内出现与消失 | sys, rib | static/nexthop | 旧版结果 |
| CFG-052 | 1 | 两个 direct 协议按接口分工,同一接口被两个匹配时各出一条 | 上层系统 | 用例 | sys | conf/lang | 旧版结果 |
| CFG-053 | 1 | direct 对接口 down / 删除的处理:路由撤掉;同名接口重建(ifindex 变)后重新出现 | 上层系统 | 用例 | sys | static/nexthop | 旧版结果 |
| CFG-054 | 1 | direct 对 IPv6 link-local、对端地址(peer)、/32 与 /128、`noprefixroute` 地址的取舍与 bird 相同 | B/nest/rt-dev.c:29-98 | 用例 | sys | static/nexthop | 旧版结果 |
| CFG-055 | 1 | `protocol kernel`:`kernel table N; scan time N; metric N;`,`ipv4 { table X; import none; export filter {…}; }` | 上层系统 | 用例 | sys | kernel/foreign | 旧版结果 |
| CFG-056 | 1 | 多个 kernel 协议并存:v4、v6 共用一个表号;不同 bird 表写不同内核表;同一张 bird 表挂两个 kernel 报错 | 上层系统;B/sysdep/unix/krt.c:1048 | 用例:正反各一 | sys, conf | conf/errors | 旧版结果 |
| CFG-057 | 1 | `metric` 不写时的默认值(32) | B/sysdep/linux/netlink.c krt_sys_init_config | 用例 | sys | conf/lang | 旧版结果 |

### 1.4 static

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| CFG-070 | 1 | `route P via GW;` `route P via "接口";` | 上层系统 | 用例 | rib, sys | static/nexthop | 旧版结果 |
| CFG-071 | 1 | `route P via GW%接口 onlink;`,网关不在直连网段也生效 | 上层系统 | 用例 | rib, sys | static/nexthop | 旧版结果 |
| CFG-072 | 1 | `route P reject\|unreachable\|blackhole\|prohibit;`:`reject` 等于 `unreachable` | 上层系统 | 用例 | rib | cli/show | 旧版结果 |
| CFG-073 | 1 | `route P recursive IP;` + `igp table X;`:按最长匹配解析,取其下一跳;**解析不到时路由留在表里变 unreachable,不撤销** | 上层系统;B/nest/rt-table.c:2555-2690 | 用例:可解析 ↔ 不可解析来回切 | rib | static/nexthop | 旧版结果 |
| CFG-074 | 1 | 每条路由带属性块 `{ krt_prefsrc = …; bgp_large_community.add(…); bgp_path.prepend(…); bgp_origin = …; bgp_local_pref = …; }` | 上层系统 | 用例 | conf, filter, rib | static/nexthop | 旧版结果 |
| CFG-075 | 1 | `via` 网关:所在直连网段的接口 up 才生效,接口 down 撤掉,恢复后自动回来 | B/proto/static/static.c:286-310、443 | 用例 | rib, sys | static/nexthop | 旧版结果 |
| CFG-076 | 1 | 同一 static 里同前缀写多条时的取舍(`static_rte_better` 只比 igp_metric 扩展属性,平手保旧) | 上层系统;B/proto/static/static.c:481 | 用例 | rib | static/nexthop<br>static/metric(官方未跑通) | 未测 |
| CFG-077 | 2 | 下一跳是"经递归路由才能到"的地址时拒绝解析并告警 | B/nest/rt-table.c:3674 | 用例:日志与结果 | rib | static/tables | 旧版结果 |
| CFG-078 | 1 | recursive 的解析结果随 IGP 表**立即**更新(锚点增删、下一跳变化),不需要重载 | 上层系统 | 用例:OSPF 路由变化带动 | rib | static/nexthop | 旧版结果 |
| CFG-079 | 2 | recursive 解析到多下一跳时继承多下一跳 | 上层系统 | 用例 | rib | kernel/follow | 旧版结果 |

### 1.5 pipe

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| CFG-090 | 1 | `protocol pipe { table A; peer table B; import none; export filter/where …; }`:方向(export = A→B) | 上层系统 | 用例 | rib | pipe/cond | 旧版结果 |
| CFG-091 | 1 | 经 pipe 的路由保留原协议名、属性、preference、`source`;`show route table B` 的协议名列是**原协议** | 上层系统;B/proto/pipe/pipe.c:47-87 | 用例 | rib, cli | pipe/cond | 旧版结果 |
| CFG-092 | 1 | pipe 过滤器只看最优还是全部:与 bird 相同(pipe 默认逐条传 `RA_ANY`) | B/proto/pipe/pipe.c:137 | 用例:同前缀三条路由 | rib | static/tables | 旧版结果 |
| CFG-093 | 1 | 多级 pipe 串联(三张表以上),变化逐级传到底 | 上层系统 | 用例 | rib | cond/announce4<br>pipe/cond | 旧版结果 |
| CFG-094 | 1 | `export where dest = RTD_UNICAST`:下一跳从可达变不可达时,**对端表里的路由被撤掉**(属性变化触发重新过滤) | 上层系统 | 用例 | rib | pipe/cond | 旧版结果 |
| CFG-095 | 2 | 成环的 pipe 不死循环,给出 `Pipe collision detected` 日志 | B/nest/rt-table.c:1331 | 用例 | rib | static/tables | 旧版结果 |
| CFG-096 | 2 | **有意不同(协调方定):** 配置文件写错、或控制口命令里的过滤器表达式写错时,官方末尾列出"接下来可以写什么"(`expecting …`),这段由语法生成工具产生,rbird 不列;错误码、退出码、文件名、行号和前半句仍须一致。**控制口命令本身写错不在此列,候选仍照官方逐字比。**用例只许抹掉这一段,并打印抹掉的次数 | 协调方定 | 有意不同 | conf | — | 有意不同 |
| CFG-097 | 1 | 同一次 `configure` 里既换 pipe 的过滤器、又删或改静态路由:先做完配置里的删改再重灌,对端表里不得短暂出现已经删掉的路由,也不得通知出去 | 实跑(12-26):rbird 重灌排在删除之前,多发了一下,官方没有 | 用例:旁听对端表和 eBGP 实收,看全过程 | rib | pipe/refeed(官方未跑通) | 不一致 |
| CFG-098 | 1 | pipe 的 `import limit`、`export limit` 四种动作都要生效:写日志、停或重启 pipe、`[HIT]` 显示,与官方相同 | 实跑(12-26):`export limit` 到了 rbird 只挡不办,没有日志,`disable` 不停 | 用例:两个方向、四种动作,降到以下再超,重启后又撞上 | conf, rib | pipe/limit(官方未跑通) | 不一致 |
| CFG-099 | 2 | 几万条静态路由全改时,`configure` 的用时随条数线性增长,不高于官方;期间控制口和 BFD 不受影响 | 实跑(12-26):旧程序按平方增长,6 万条十秒以上,官方不到 0.3 秒 | 用例:1.5 万、6 万条,带不带附加语句各一组;另量主线程连续占住多久 | conf, daemon | static/many(官方未跑通) | 不一致 |

### 1.6 组合结构(上层系统会用到的整套写法)

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| SW-001 | 2 | 旁路表:从主表 pipe 过滤出一部分,加几条 static,再由单独的 kernel 协议写进另一张内核表 | 上层系统 | 用例 | 全部 | static/tables | 旧版结果 |
| SW-002 | 2 | 单独的出向表:每个上游一条默认路由(recursive 或 via onlink),pipe 过滤后写进单独的内核表 | 上层系统 | 用例 | 全部 | static/tables | 旧版结果 |
| SW-003 | 2 | 条件宣告 v4:多级 pipe、长度不同的嵌套递归探针、可用命令关开的一级 pipe、kernel 导出时改 dest、eBGP 导出按 dest 拒绝 | 上层系统 | 用例:依赖的路由全失 / 部分失 / 命令关开 | rib, filter, sys | cond/announce4<br>pipe/cond | 旧版结果 |
| SW-004 | 2 | 条件宣告 v6 | 上层系统 | 同上 | rib, filter, sys | cond/announce6 | 旧版结果 |
| SW-005 | 2 | 单独表里一条 recursive 默认路由,kernel 导出时按 `ifname` 过滤、用 `gw = gw` 收成单下一跳 | 上层系统 | 用例:含等价多路径 | rib, filter, sys | kernel/follow | 旧版结果 |
| SW-006 | 2 | 只对本机有效的高优先级 static(高 preference),iBGP 导出时按协议名通配拒绝 | 上层系统 | 用例 | filter | static/pin | 旧版结果 |
| SW-007 | 2 | 兜底 static(低 preference):输给 OSPF(150),OSPF 没了才顶上 | 上层系统 | 用例 | rib | kernel/follow | 旧版结果 |
| SW-008 | 2 | static(高 preference,属性块里 prepend 别的 ASN)压过同前缀 direct(240);iBGP 见 `<该ASN>`,eBGP 见 `<本ASN> <该ASN>` | 上层系统 | 用例:对端收到的路径 | rib, bgp | static/tables | 旧版结果 |
| SW-009 | 2 | 只进 iBGP、不进内核的 blackhole static(kernel 导出按 `proto =` 拒绝) | 上层系统 | 用例 | filter, sys | static/tables | 旧版结果 |
| SW-010 | 2 | 各种静态路由混写(via 网关 / via 接口 / 三种特殊类型,带 prefsrc 与团体) | 上层系统 | 用例 | rib, filter | static/tables | 旧版结果 |
| SW-011 | 2 | OSPF stub router、部分直连主机路由作 E1 外部路由导出 | 上层系统 | 用例(见 OSPF-*) | ospf | edge/policy | 旧版结果 |
| SW-012 | 2 | 配置里有 / 没有 RPKI 两种情况;运行中从没有改成有 | 上层系统 | 用例(见 RPKI-*) | rpki | edge/rov | 旧版结果 |
| SW-013 | 2 | 与本机另一个 BGP 进程的会话:`local 127.0.0.2 as X; neighbor 127.0.0.1 port 1790 as X; multihop;`(绑 lo 的第二地址、非标端口) | 上层系统 | 用例 | bgp, sys | bgp/options | 旧版结果 |
| SW-014 | 2 | 会话的可选项全组合:link-local 邻居(`fe80::…%if` + `interface`)、source address、strict bind、multihop 带 / 不带 TTL、password、graceful restart、extended next hop、allow local as、双栈单会话 | 上层系统 | 用例:每项至少一个会话真的建立 | bgp, sys | bgp/combo | 旧版结果 |
| SW-015 | 2 | 路由服务器:单文件配置,成员双族会话、前缀集过滤、RPKI、transit 会话与默认路由起源、passive 与非 passive 成员 | 上层系统 | 用例:三成员互通 | bgp, filter, rib | ix/rs | 旧版结果 |
| SW-016 | 2 | 同机两个以上进程,各自的套接字、端口绑定互不影响(`strict bind`) | 上层系统 | 用例:两实例同时绑 179 的不同地址 | bgp, sys, daemon | ix/rs | 旧版结果 |
| SW-017 | 2 | 热补丁文件(`sessions/*.conf`、`protocols/custom-*.conf`)单个增删后 `configure`,只影响涉及的协议 | 上层系统 | 用例(见 RCF-*) | daemon | edge/change | 旧版结果 |

## 2. 过滤器

下面是上层系统的过滤器用到的写法。官方自带的 `filter/test.conf` 是另一套标准,见 FLT-090。

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| FLT-001 | 1 | `filter 名 { … }`、匿名 `filter { … }`、`where 表达式`;没走到 accept / reject 就结束时按 bird 的处理(报错并拒绝) | 上层系统;B/filter/filter.c | 用例 | filter | bgp/ebgp | 旧版结果 |
| FLT-002 | 1 | `function 名(int a) -> bool { … }`、无参、无返回类型、`-> enum roa`;函数里可以 `reject`(`basic()`) | 上层系统 | 用例 | filter | bgp/ebgp | 旧版结果 |
| FLT-003 | 1 | `if … then … else …`、`else if` 链、语句块、`then` 与 `else` 之间允许分号的写法(`if c then a = a; else b = b;`) | 上层系统 | 用例 | conf, filter | ix/rs | 旧版结果 |
| FLT-004 | 1 | `case net.type { NET_IP4: …; NET_IP6: …; }`:没匹配到的往下走 | 上层系统 | 用例 | filter | bgp/ebgp | 旧版结果 |
| FLT-005 | 1 | `&&` `\|\|` `!` 短路求值与优先级;括号 | 上层系统 | 用例:右侧会出错的表达式在短路时不求值 | filter | filter/eval | 旧版结果 |
| FLT-006 | 1 | 比较 `= != < <= > >=`,整数加减 | 上层系统 | 用例 | filter | filter/eval | 旧版结果 |
| FLT-007 | 1 | 前缀集匹配 `net ~ [ … ]`:裸前缀、`+`、`-`、`{a,b}`;`{a,b}` 中 a 小于前缀长度;空集合占位 `0.0.0.0/32{32,32}`、`::/128{128,128}` | 上层系统 | 用例:边界长度逐个 | filter | filter/eval | 旧版结果 |
| FLT-008 | 1 | 集合里 v4 / v6 混用报错的条件;拿 v6 路由去比 v4 集合得 FALSE 而不是出错 | 上层系统 | 用例 | filter | filter/eval | 旧版结果 |
| FLT-009 | 1 | `net = 0.0.0.0/0`:族不同时得 FALSE | 上层系统 | 用例 | filter | filter/eval | 旧版结果 |
| FLT-010 | 1 | `net.len`、`net.type`、`net.ip` | 上层系统 | 用例 | filter | filter/eval | 旧版结果 |
| FLT-011 | 1 | `source` 与 `RTS_STATIC/RTS_BGP/RTS_DEVICE/RTS_OSPF/RTS_OSPF_IA/RTS_OSPF_EXT1/RTS_OSPF_EXT2` 的比较与 `source ~ [ 枚举集 ]` | 上层系统 | 用例 | filter | bgp/ebgp | 旧版结果 |
| FLT-012 | 1 | `proto = "名"`、`proto ~ "abc*"`(shell 通配);经 pipe 之后仍是原协议名 | 上层系统 | 用例 | filter | pipe/cond | 旧版结果 |
| FLT-013 | 1 | `dest` 读与写:`dest != RTD_UNICAST`、`dest = RTD_UNREACHABLE` 赋值后下一跳清空 | 上层系统 | 用例:写进内核是 unreachable | filter, sys | kernel/foreign | 旧版结果 |
| FLT-014 | 1 | `ifname = / != / ~ "模式"`;`ifname = ifname;`、`gw = gw;` 赋值会把多下一跳收成一个;`gw = ::` 判断没有网关 | 上层系统 | 用例:等价多路径 | filter | kernel/follow | 旧版结果 |
| FLT-015 | 1 | `krt_prefsrc = IP;`、`unset(krt_prefsrc);` | 上层系统 | 用例:内核 src | filter, sys | kernel/foreign | 旧版结果 |
| FLT-016 | 2 | `ospf_metric1 = 10;` 在导出过滤器里把路由定为 E1 | 上层系统 | 用例:对端见 E1 | filter, ospf | ospf/basic | 旧版结果 |
| FLT-017 | 1 | `bgp_large_community`:`(a,b,c) ~ 列表`(b、c 可以是变量 / 参数)、`.add((a,b,变量))`、`列表 ~ [(a, b, *)]` | 上层系统 | 用例 | filter | bgp/ebgp | 旧版结果 |
| FLT-018 | 1 | `bgp_large_community.delete([ … ])`:`(a, b, *)`、`(a, *, *)`、`(a, m..n, *)`、`(a, b, m..n)`、`(0..x, *, *)`、单个值、多行 | 上层系统 | 用例:每种写法 | filter | bgp/ebgp | 旧版结果 |
| FLT-019 | 1 | `bgp_community`:`(a,b) ~`、`~ [(a, *)]`、`.add((a,b))`、`.delete([(*,*)])`、`.delete([(0, *), (a, *)])`、`.delete([(a,b)])` | 上层系统 | 用例 | filter | bgp/ebgp | 旧版结果 |
| FLT-020 | 1 | 对**没有**团体属性的路由做 `~`、`.delete`、`.add`:不出错,语义按空列表 | 上层系统 | 用例 | filter | bgp/ebgp | 旧版结果 |
| FLT-021 | 1 | 重复 `.add` 不产生重复项;输出顺序与 bird 相同 | 上层系统 | 用例:对端收到的原始字节 | filter, bgp | rib/select | 旧版结果 |
| FLT-022 | 1 | `bgp_path ~ [= * N * =]`、`[= * a..b * =]`;32 位 ASN;ASN 0 与 23456 | 上层系统 | 用例 | filter | filter/eval | 旧版结果 |
| FLT-023 | 1 | `bgp_path.len / .first / .last / .last_nonaggregated`;空路径时的值 | 上层系统 | 用例:空路径、AS_SET 结尾 | filter | filter/eval<br>ix/rs | 旧版结果 |
| FLT-024 | 1 | `bgp_path.prepend(N)` 与 `bgp_path.prepend(bgp_path.first)` 连续多次;对空路径 prepend | 上层系统 | 用例 | filter, bgp | filter/eval | 旧版结果 |
| FLT-025 | 1 | `bgp_local_pref` 读、写、相减;没有该属性时读到的值(eBGP 导入时) | 上层系统 | 用例 | filter | bgp/ebgp | 旧版结果 |
| FLT-026 | 1 | `bgp_next_hop` 比较与赋值;在导出过滤器里赋值后覆盖 `next hop self/keep` 的结果 | 上层系统 | 用例:对端收到的下一跳 | filter, bgp | rib/reject<br>rib/select | 旧版结果 |
| FLT-027 | 1 | `bgp_origin = ORIGIN_IGP;` | 上层系统 | 用例 | filter | bgp/ebgp | 旧版结果 |
| FLT-028 | 2 | `roa_check(表, net, asn)` 返回 `ROA_VALID/INVALID/UNKNOWN`;表空时 UNKNOWN | 上层系统 | 用例:maxlen、多条 ROA、AS0 | filter, rib | rpki/rtr<br>filter/evalroa(官方未跑通) | 未测 |
| FLT-029 | 1 | `net.type = NET_IP4 && !(net ~ 集合)` | 上层系统 | 用例 | filter | conf/lang | 旧版结果 |
| FLT-030 | 1 | 常量表达式与集合里用已 `define` 的名字 | 上层系统 | 用例 | conf, filter | filter/eval | 旧版结果 |
| FLT-034 | 1 | 加载配置时就对常量表达式求值;求值出错(如除零)即配置错误,报 `文件:行:列 filter preevaluation, line N: …` 并拒绝加载 | B/filter/f-inst.c 常量折叠;实跑 | 用例 | conf, filter | conf/lang | 旧版结果 |
| FLT-031 | 1 | 类型不符的比较(如 `net.len = "x"`)加载时**不报错**。过滤器运行出错时:日志字样、路由按拒绝处理、进程不退 | B/filter/filter.c | 用例 | filter | conf/lang | 旧版结果 |
| FLT-032 | 2 | 过滤器"是否改变"的判断:只改注释、空白、无关函数不触发重载;改了它**调用的函数或引用的 define** 要触发 | B/filter/filter.c filter_same;B/conf/conf.c | 用例(见 RCF-010) | filter, daemon | reconf/rules | 旧版结果 |
| FLT-033 | 2 | 同一批路由过真实结构的全套策略(eBGP、iBGP、路由服务器,import 与 export),逐条结果与 bird 一致 | 上层系统 | 随机路由批量对拍 | filter | edge/policy | 旧版结果 |
| FLT-090 | 2 | `filter/test.conf` 里全部 `bt_test_*` 通过(M6 才用到的类型可列例外) | B/filter/test.conf | 官方 `birdtest` 结果为准,rbird 提供等价入口 | filter | — | 待核 |

## 3. 路由表

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| RIB-001 | 1 | 选优总规则:preference 高者优先;同协议类型比协议自己的规则;不同协议同 preference 按 bird 的次序(`rte_better`) | B/nest/rt-table.c:709 | 用例 | rib | bgp/ibgp | 旧版结果 |
| RIB-002 | 1 | 同一前缀多条路由的**排列顺序**与 `*` 标记(`show route` 逐条可见) | 上层系统;B/nest/rt-table.c:1302 | 用例:先后到达次序交换 | rib, cli | pipe/cond | 旧版结果 |
| RIB-003 | 1 | 路由更新替换旧路由(同来源),相同则忽略并计入 ignored | B/nest/rt-table.c:1290-1420 | 用例:计数 | rib | bgp/pick<br>rib/select | 旧版结果 |
| RIB-004 | 1 | 递归下一跳(BGP `gateway recursive`):按 IGP 表最长匹配;IGP 度量参与选路;IGP 变化后所有依赖路由更新 | 上层系统;B/nest/rt-table.c:3632-3740 | 用例:切换与恢复 | rib | bgp/ibgp | 旧版结果 |
| RIB-005 | 1 | 下一跳不可解析的 BGP 路由:留在表里但 `unreachable`,不参与选优的规则与 bird 相同 | B/nest/rt-table.c:709-735 | 用例 | rib | bgp/ibgp | 旧版结果 |
| RIB-006 | 1 | 协议停用 / 会话断开时撤掉它的全部路由,别的协议同前缀的次优立即顶上,内核不出现空档 | 上层系统 | 用例:旁听内核通知看先后 | rib, sys | kernel/restart | 旧版结果 |
| RIB-007 | 1 | 导出过滤器把已导出的路由从"接受"变"拒绝"时发撤销 | B/nest/rt-table.c:850-1000 | 用例 | rib | rib/reject<br>rib/select | 旧版结果 |
| RIB-008 | 2 | 百万级路由表下的更新、撤销、遍历不阻塞控制口、OSPF、BFD | 上层系统;DESIGN 3 | 性能用例 | rib | — | 待核 |
| RIB-009 | 2 | `show route` 边走边让出,客户端断开后立即停止遍历 | 上层系统 | 用例:杀掉 birdc 后 CPU 回落 | cli, rib | — | 待核 |
| RIB-010 | 2 | 无效路由(前缀如 127/8 长度错误、组播等)`Ignoring bogus prefix … received via …` | B/nest/rt-table.c:1223-1262 | 用例 | rib | rib/bogus | 旧版结果 |
| RIB-011 | 1 | **低优先,不挡替换。** `show route` 不同前缀之间的**输出**次序与 bird 相同(按 32 位前缀哈希升序,同哈希后插入的在前;`show route in` 按前缀次序)。只约束输出,内部用什么哈希不管。结果不超过 4096 个前缀时要排;超过时可以直接流式输出、任意次序,但同一前缀的多条路由必须连在一起、同一张表不得拆开。`count` 不涉及次序 | 上层系统;B/lib/net.h | 用例:不排序直接比(450 条) | rib, cli | cli/order | 旧版结果 |
| RIB-012 | 2 | **平局**(同一张表、同前缀、同优先级的几条静态,只能靠到达先后分)在启动与重起后用固定规则选最优:与时序、与配置里别的内容多少无关,每次重起结果相同。配置里有这类平局时日志给 `<WARN>`,点名前缀和全部有关协议;优先级不同的不警告;`-p` 与控制口的应答不变。与官方的有意差异:官方先到先得,而启动时的先后取决于整份配置的通道数(首轮下发每圈 10 个),改一行无关配置就可能换最优 | 协调方定;B/sysdep/unix/io.c:2457、nest/proto.c:258 | 用例:重起 5 次、换配置大小 | rib, conf | static/tie.only(专有) | 旧版结果 |
| RIB-013 | 2 | 优先级不同时,各表最优与内核表逐条与官方一致:启动、重起、断线恢复、停用启用、重配置、下一跳变化之后都要一样。平局时,运行中的这些变化之后也一样;启动与重起后见 RIB-012 | 协调方定 | 用例:7 组,只最优 / 合并 / 取前两条 / add-path | rib | static/order | 旧版结果 |
| RIB-014 | 2 | 改**导入**过滤器,没开 `import table`,请对端重发(路由刷新)后全表重算完:≤ 官方的 1.2 倍;1、2、4 核,不抢占与被抢占都要达到(8 核只作参考)。从 `configure` 到对端收齐全部新属性,与官方同机对比。过载降速可以给会话和首次下发让路,但不得把重算拖过此数 | 上层系统(每次推导入过滤器都走这条);实跑 | `compat/cases/load/refilter.py` | rib, bgp, conf, daemon | — | 不一致 |
| RIB-015 | 2 | 改**导出**过滤器,本地重放,全表重新下发完:≤ 官方的 1.2 倍;1、2、4 核,不抢占与被抢占都要达到(8 核只作参考)。从 `configure` 到对端收齐全部新属性,与官方同机对比 | 上层系统(每次推导出过滤器都走这条) | `compat/cases/load/refilter.py` | rib, bgp, conf, daemon | — | 未测 |
| RIB-016 | 2 | 导入、导出过滤器**一起改**,全部重算并下发完:≤ 官方的 1.2 倍;1、2、4 核,不抢占与被抢占都要达到(8 核只作参考)。从 `configure` 到对端收齐全部新属性,与官方同机对比 | 上层系统(推送常会同时改两边) | `compat/cases/load/refilter.py` | rib, bgp, conf, daemon | — | 未测 |
| RIB-017 | 2 | 开了 `import table` 时改导入过滤器,本地重放完:≤ 官方的 1.2 倍;1、2、4 核,不抢占与被抢占都要达到(8 核只作参考)。从 `configure` 到对端收齐全部新属性,与官方同机对比 | 配置语法支持;上层系统目前不用 | `compat/cases/load/refilter.py --import-table` | rib, bgp, conf, daemon | — | 未测 |
| RIB-018 | 1 | 表内**总条数(含落选的)与每条路由的全部属性**,和官方逐条一致:来源协议与对端、优先级、下一跳、属性、哪条最优。对所有存储格式都适用,任何改存储格式的提交进主干前都要过:小表随机增改撤之后,以及现网形状的全量表灌完停稳后;**压缩存储另加一项:** 按句柄查属性的近邻缓存过期(句柄释放后被复用)时,属性、下一跳不得取错,多分片跑,并有故意改坏的一轮 | 协调方定 | `bgp/pick`(含同一前缀内的先后);全量表:`compat/bench/alldiff.py` 自己灌数据,`compat/allroutes.py` 接在现成的守护进程上 | rib | bgp/pick | 旧版结果 |
| RIB-019 | 1 | 另开一张表经管道只收 OSPF 的主机路由:`peer table X; import none; export where net.len = 32 && ( source ~ [ RTS_OSPF, RTS_OSPF_IA, RTS_OSPF_EXT1, RTS_OSPF_EXT2 ] );`(v6 为 128),过滤器可再加 `\|\| proto = "…"`;改这个过滤器不重置任何会话,结果与官方同 | 上层系统 | 用例:单独的表里只有主机路由,改过滤器前后会话起来的次数不变 | rib, ospf | bgp/igptable | 旧版结果 |
| RIB-020 | 1 | X 里没有那条主机路由时,BGP 路由留在表里变不可达、不撤;OSPF 路由回来后恢复解析;对端失联时切到另一条;过程中没有一条丢失或停在旧下一跳 | 上层系统 | 用例:对端失联、OSPF 重启、来回切,逐条比 | rib, ospf | kernel/backup | 旧版结果 |
| RIB-021 | 2 | 整表变化的收敛时间不差于官方:一路、两路、五路全表对端,分别做整表换属性、断线重连。终点是内核和对端都与源头一致。同场各 3 遍,中位数 ≤ 官方的 1.1 倍 | 协调方定;实跑 | 用例:六种情形,与官方同场,从动作开始计到内核和对端逐条与源头相同 | rib, bgp, sys, conf | — | 待核 |
| RIB-022 | 2 | 三家来源不同的真实全表同时在时,与官方逐条相同:每个前缀的全部路由(含落选的)及全部属性、内核、发给对端的内容;v4、v6 都比,1 分片和 4 分片各一遍;断开其中一路后、接回后各再比一次。同时记三路停稳的内存是官方几倍 | 业主提出;协调方定 | 用例:全表对拍扩成三路,故意改坏一条落选路由必须报得出来 | rib, bgp, sys | — | 待核 |

## 4. BGP

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| BGP-001 | 1 | eBGP 会话建立、收发 IPv4 / IPv6 单播(双栈单会话、v4 邻居发 v6 及反向) | 上层系统 | 用例 | bgp | bgp/options | 旧版结果 |
| BGP-002 | 1 | iBGP 会话,`multihop;`、loopback 源地址、`next hop keep ibgp; next hop self ebgp;` | 上层系统 | 用例:对端收到的下一跳 | bgp | bgp/ibgp | 旧版结果 |
| BGP-003 | 1 | `next hop self;`(eBGP) `next hop keep;` | 上层系统 | 用例 | bgp | bgp/ebgp<br>bgp/sethop | 旧版结果 |
| BGP-047 | 1 | IPv6 直连会话宣告的下一跳带本机链路本地地址;该地址在**会话建立时**取定,当时接口还没有就只发全局地址,之后不补 | B/proto/bgp/bgp.c:2363-2375;实跑 | 用例:先起会话后给链路本地地址 | bgp | bgp/linklocal | 旧版结果 |
| BGP-048 | 6 | 发给 eBGP 时 `bgp_med` 的去留:别人发来的去掉,导出过滤器里赋值的照发;`allow bgp_med` 时都发;iBGP 都发 | B/proto/bgp/attrs.c:1854-1857 | 用例:逐种来源 | bgp, filter, rib | bgp/med | 旧版结果 |
| BGP-049 | 6 | **有意差异(协调方定):** 在静态路由、导入过滤器、pipe 过滤器里设的 `bgp_med` 一律不发给 eBGP(官方在路由没有别的属性时会发,是内部标记漏清);加载时若有 eBGP 通道会导出它,日志给 `<WARN>` 并点名文件与行列;严格模式也只警告。写进兼容说明,附替代写法:在导出过滤器里设,或 `allow bgp_med` | 协调方定;B/nest/rt-attr.c:ea_do_prune | 用例:四种来源 | bgp, conf | bgp/med.only(专有) | 旧版结果 |
| BGP-050 | 1 | 本机设的 `bgp_next_hop` 发出去是什么,与官方逐格一致:设的位置(静态 / 导入 / pipe / 导出过滤器)× 有没有别的属性 × 路由有没有网关 × eBGP / iBGP × 默认 / `next hop self` / `next hop keep`;只有 BGP-051 那几格除外 | B/proto/bgp/packets.c:1184 | 用例:对照表 | bgp, filter, rib | bgp/sethop | 旧版结果 |
| BGP-051 | 1 | **有意差异(协调方定),上线阻断项:** 不在导出过滤器里设的 `bgp_next_hop`,发给没写 self / keep 的 eBGP 时,一律发本机 / 网关地址(官方在路由没有别的属性时发设的地址,多一个属性就不发)。加载时必须警告:点名过滤器、文件与行列、受影响的 eBGP 协议,日志与 `rbird -p` 都要有。目标节点的真实配置触发该警告就不换 | 协调方定;B/nest/rt-attr.c:ea_do_prune | 用例:四种位置;不该警告的四种 | bgp, conf | bgp/sethop.only(专有) | 旧版结果 |
| BGP-052 | 1 | 超限动作(restart、disable)不得丢失:对端一建立就灌过上限时,每一次都必须停会话;receive、import、export 三种上限都算 | 上层系统(防对端误灌全表);B/nest/proto.c channel_verify_limit | 用例:反复许多遍 | sys, rib, bgp | bgp/limitrush | 旧版结果 |
| BGP-053 | 1 | 超限动作为 disable 时,对端灌超后自己断开也必须停用,不自动重连再灌。超限远早于断开:与官方相同;挤在一起:官方时停时不停,rbird 一律停用(**有意更严**,多一条警告日志,写进兼容说明);人重新启用、重启、换配置后,上一次迟到的通知作废 | B/nest/proto.c proto_schedule_down、proto_do_stop | 用例 | sys, bgp | bgp/limitgone<br>bgp/limitgone.only(专有) | 旧版结果 |
| BGP-054 | 1 | 对端收得慢时,每条路由的每一版最多发一遍,不反复整表重发;表不动之后队列能排空,End-of-RIB 发得出去;撤销一条不丢;对端最后收到的与官方逐条相同 | 实跑发现(整表重发一百多遍) | 用例:慢读的对端,数收到的宣告总数、End-of-RIB,逐前缀比 | bgp, rib | bgp/slowpeer<br>bgp/slowready.only(专有) | 旧版结果 |
| BGP-055 | 1 | iBGP 通道写 `igp table X;`(v4、v6 各自):下一跳只在 X 里解析;同一台上有的会话写、有的不写,互不影响;给一条会话加上或去掉它时,会话重置与否同官方 | 上层系统 | 用例:逐条会话切换,比会话建立次数与解析结果 | bgp, rib | bgp/igptable | 旧版结果 |
| BGP-056 | 1 | 用 `-R` 起来恢复时,何时放开与官方一致:有会话写在配置里却一直没建立、有对端从不发 End-of-RIB 时,都等到上限;全局 `graceful restart wait N` 能缩短上限;会话写 `graceful restart off` 的不参与等待。等待期间对外已保留的路由不撤、内核里已有的不删,放开之后与正常启动逐条相同。**两个程序互相交接也一样**:官方停下由本程序带 `-R` 接手,以及反过来。用例没覆盖:缺省上限 240 秒、大表、RouterOS 对端,由逐台换装演练验。GR 默认 aware(BGP_GR_AWARE=2,config.Y:78),OSPF 默认 aware(OSPF_GR_AWARE=1,config.Y:229),**默认那一档必测** | 协调方;B/nest/proto.c graceful restart 一段 | 用例:四种情形各自的放开时刻(差不超过 1 秒)、对端手里的路由有没有撤过 | bgp, daemon | bgp/handover.only(专有)<br>bgp/recover | 旧版结果 |
| BGP-057 | 1 | 平滑重启(`graceful restart`)停机时,断开之前不向任何对端撤销路由:从一个会话学来、发给另一个会话的,对端收到的撤销为 0,对端照样替我们保留;内核协议学来的同样。会话分在几个线程上也一样 | 官方单线程,停机时先断开后清表 | 用例:两个以上会话、多线程,旁听另一侧对端收到的撤销;先用没修的程序证明判得出来 | bgp, daemon | bgp/stopleak | 旧版结果 |
| BGP-058 | 1 | 同一次 `configure` 既删路由、又把 `export limit` 调到旧条数以下:删完不超的不得误报超限,会话不得因此停掉;真超的一定报,只报一次。对端一直不收时,核之前 `Export limit` 后面写 `[NOT CHECKED YET]`(**有意不同**,官方是同步的,没有这句)。已知差别:调低之后马上又删路由,可能少报一次 | 实跑(12-26):2000 条删到 5 条、上限 50,rbird 十次误报九次,官方没有 | 用例:四种动作,最优、合并、add-path 各种导出方式,对端卡住不读 | rib | bgp/outlimit(官方未跑通)<br>bgp/outpaths(官方未跑通)<br>bgp/outstuck(官方未跑通) | 不一致 |
| BGP-059 | 1 | 每次 `configure`,接收、导入、导出上限的状态都从头算,再按现有条数核一遍;`block` 挡住以后,条数降下来或把上限抬高再 `configure`,后来的路由要进得来。只用 `debug` 命令时不复位 | B/nest/proto.c channel_reconfigure、channel_verify_limits;实跑(12-26):rbird 一直挡着 | 用例:三种上限乘四种动作;另贴着上限边灌边换配置,量最多多收几条 | conf, rib | bgp/limitreset(官方未跑通) | 不一致 |
| BGP-004 | 1 | `rr client;`:反射、`originator_id` 与 `cluster_list`、环路丢弃 | 上层系统 | 用例:三节点 | bgp | bgp/ibgp<br>bgp/edges(官方未跑通) | 待核 |
| BGP-005 | 1 | iBGP 学来的不再发给普通 iBGP 邻居 | B/proto/bgp/attrs.c:1740 | 用例 | bgp | bgp/edges(官方未跑通) | 待核 |
| BGP-006 | 2 | `rs client;`:路径不加自己、下一跳保留、MED 等属性透传;不把路由发回来源(靠过滤器) | 上层系统 | 用例 | bgp | ix/rs | 旧版结果 |
| BGP-007 | 2 | `interpret communities off;` 与默认开(no-export、no-advertise 在哪些情况下拦截)。默认 `yes`(config.Y:75),不写时也靠它让 no-export 生效,**默认那一档必测**(含第三方节点验证 NO_EXPORT 不转 eBGP 且照发 iBGP,关掉时转出作对照) | 上层系统;B/proto/bgp/attrs.c:1740 | 用例:两种设置 | bgp | bgp/options | 待核 |
| BGP-008 | 1 | `local as X; neighbor A as Y;`、`local IP as X;`、`source address IP;`、`neighbor A port P as Y;` | 上层系统 | 用例 | bgp | bgp/options<br>bgp/edges(官方未跑通) | 待核 |
| BGP-009 | 1 | `direct;` / 默认 eBGP 直连检查 / `multihop;` / `multihop N;`(发出的 TTL) | 上层系统 | 用例:抓 TTL | bgp, sys | bgp/options | 不一致 |
| BGP-010 | 1 | `strict bind;`:只监听自己的地址;不写时监听通配地址;同一地址多个会话共用监听 | 上层系统 | 用例:`ss -ltn` 对照 | bgp, sys | bgp/bind | 旧版结果 |
| BGP-011 | 2 | `strict bind` 的会话在本机地址还没配上时启动:停在 `down`,Info 为 `Error: No listening socket`,**地址配上后也不自己恢复**;`reload`、`restart` 答 `0008 …: already disabled`,`enable` 才能救回来。同机已有具体地址的监听时,不写 `strict bind` 的会话同样起不来,反之亦然。日志先 `<ERR> 名: Socket error: bind: 原因` 再 `<ERR> 名: Cannot open listening socket` | 上层系统;实跑 | 用例:先起进程后加地址 | bgp, sys | bgp/bind | 旧版结果 |
| BGP-012 | 2 | link-local 邻居:`neighbor fe80::x%if as Y; interface "if";` | 上层系统 | 用例 | bgp, sys | bgp/options | 旧版结果 |
| BGP-013 | 2 | `password "…";` 与 `authentication md5;`(TCP MD5);密码错时连不上;改密码后的行为 | 上层系统 | 用例 | bgp, sys | bgp/options<br>bgp/edges(官方未跑通) | 待核 |
| BGP-014 | 2 | `passive on;`:不主动连;`show protocols` 显示 `Passive` | 上层系统;B/proto/bgp/bgp.c:2982 | 用例 | bgp, cli | ix/rs<br>bgp/words(官方未跑通) | 未测 |
| BGP-015 | 1 | 计时器:`hold time` `keepalive time`(协商取小)、默认 240 / 三分之一、`connect retry time`(默认 120,config.Y:66)、`connect delay time`(默认 5,config.Y:65,决定启动/断线后第一次发起连接的时刻)、`error wait time a, b;`(默认 60,300,config.Y:68-69,指数退避)、`error forget time`(默认 300,config.Y:67)。**默认那一档必测**:抓 SYN 时刻验 connect delay 5 秒与 connect retry 120 秒 | 上层系统 | 用例:对端停应答,按时断开与重连 | bgp | bgp/session | 待核 |
| BGP-016 | 2 | `graceful restart yes;` 与默认(aware,BGP_GR_AWARE=2,config.Y:78):OPEN 能力位;对端重启时保留陈旧路由、超时清掉。**默认那一档必测**:不写 graceful restart 时 OPEN 中出现 GR 能力(aware 模式) | 上层系统 | 用例:杀对端再起 | bgp, rib | bgp/graceful | 旧版结果 |
| BGP-017 | 2 | 本端 `graceful restart` 恢复(`-R` 与 `birdc graceful restart`) | B/nest/proto.c:1556-1690 | 用例 | daemon, bgp | bgp/graceful | 旧版结果 |
| BGP-018 | 2 | `allow local as N;`:路径里允许出现自己 N 次;不写时丢弃 | 上层系统 | 用例:0/1/2 次 | bgp | bgp/options | 旧版结果 |
| BGP-019 | 2 | `extended next hop;`(RFC 8950):v4 路由配 v6 下一跳,写进内核 `via inet6` | 上层系统 | 用例 | bgp, sys | bgp/options | 旧版结果 |
| BGP-020 | 1 | 能力协商:多协议、路由刷新(默认 yes,config.Y:70)、增强刷新(默认 yes,config.Y:71)、4 字节 AS、扩展消息(默认关)、GR、LLGR aware 等:默认发哪些、顺序与 bird 相同。**默认那一档必测**:不写 enable route refresh / enable enhanced route refresh 时 OPEN 中有对应能力 | B/proto/bgp/packets.c:230-420 | 用例:抓 OPEN 逐字节 | bgp | bgp/open | 旧版结果 |
| BGP-021 | 1 | UPDATE 编码:属性次序、标志位、同属性合并、撤销、MP_REACH / UNREACH、End-of-RIB | B/proto/bgp/attrs.c:1221、packets.c | 用例:抓包比语义 | bgp | bgp/open<br>bgp/edges(官方未跑通) | 待核 |
| BGP-022 | 1 | 未知可选传递属性原样转发并置 partial 位 | B/proto/bgp/attrs.c | 用例 | bgp | bgp/wire0<br>bgp/wire1<br>bgp/wire2<br>bgp/edges(官方未跑通) | 待核 |
| BGP-023 | 1 | 出错 UPDATE 按 RFC 7606 处理:按撤销对待、丢属性、断会话三档与 bird 相同 | B/proto/bgp/packets.c、attrs.c | 用例:一组坏报文 | bgp | bgp/wire0<br>bgp/wire1<br>bgp/wire2 | 旧版结果 |
| BGP-024 | 1 | 选路次序:可解析、local_pref、路径长、origin、MED(同邻居 AS)、eBGP 优先、IGP 度量、陈旧、router id / originator、cluster 长、邻居地址 | B/proto/bgp/attrs.c:2015-2160 | 用例:每一步一组 | bgp, rib | bgp/pick<br>rib/select | 旧版结果 |
| BGP-025 | 1 | eBGP 默认 local_pref 100(config.Y:77);iBGP 传 local_pref;eBGP 出方向去掉 local_pref 与(非起源的)MED。选路算法中 `path metric`(默认 yes,config.Y:63,AS path 长度比较)与 `igp metric`(默认 yes,config.Y:64,IGP 度量比较)均参与,**默认那一档必测** | B/proto/bgp/attrs.c:1814-1985 | 用例 | bgp | bgp/ebgp<br>bgp/edges(官方未跑通) | 待核 |
| BGP-026 | 1 | 收到路由刷新请求重发;`reload in` 发刷新请求;`reload out` 重发 | 上层系统 | 用例 | bgp | bgp/refresh | 旧版结果 |
| BGP-027 | 1 | 连接冲突处理(两边同时连) | B/proto/bgp/bgp.c:1690、packets.c | 用例:双向主动 | bgp | bgp/edges(官方未跑通) | 待核 |
| BGP-028 | 1 | 断会话的 NOTIFICATION 代码:管理员关闭、重启、配置变更、协议删除、前缀超限各不相同,带说明文字 | B/proto/bgp/bgp.c:2215-2290 | 用例:对端日志 | bgp | bgp/session | 旧版结果 |
| BGP-029 | 1 | 收到 NOTIFICATION / 连接被拒 / 对端不可达时 `show protocols` Info 列的字样(`Active        Socket: Connection refused` 等) | 上层系统;B/proto/bgp/bgp.c:2950-3000 | 用例 | bgp, cli | bgp/ebgp<br>bgp/words(官方未跑通) | 未测 |
| BGP-030 | 1 | 状态字样 `Idle Connect Active OpenSent OpenConfirm Established Close Passive Down` | 上层系统;B/bgp.c:2950 | 用例 | bgp, cli | bgp/words(官方未跑通) | 待核 |
| BGP-040 | 1 | `import limit … action restart`:断开后按错误等待时间自动重连;日志 `Protocol X hits route import limit (N), action: restart` | 上层系统;B/nest/proto.c:1870 | 用例 | bgp, rib | bgp/limit<br>bgp/limitrush | 旧版结果 |
| BGP-041 | 1 | `action disable`:协议停在 `down`,Info 列 `Automatic shutdown: Route limit exceeded`,不自动恢复;`enable` 之后重新连 | 上层系统 | 用例 | bgp, cli | bgp/limit | 旧版结果 |
| BGP-042 | 1 | 恰好等于上限不触发,多一条才触发;被导入过滤器拒绝的不计入 import limit | B/nest/proto.c:1893 | 用例 | rib | bgp/limit | 旧版结果 |
| BGP-043 | 2 | 邻居地址所在接口 down:会话立即断(`check link` / 直连邻居消失),Info 为 `Neighbor lost`。默认 `check link` = auto(config.Y:89,直连→yes,multihop→no),直连会话自动开,**默认那一档必测** | B/proto/bgp/bgp.c:1815-1870 | 用例 | bgp, sys | bgp/session<br>bgp/ifdown(官方未跑通) | 未测 |
| BGP-044 | 1 | 邻居从同一地址重连(对端重启):旧会话释放、新会话建立,路由不重复 | B/proto/bgp/bgp.c:1690 | 用例:杀对端 | bgp | bgp/session<br>bgp/edges(官方未跑通) | 未测 |
| BGP-045 | 2 | 与别的实现互通:GoBGP、RouterOS(4 字节 AS、MP v4、大团体、hold 300) | 上层系统 | GoBGP 用例;RouterOS 另行安排 | bgp | bgp/gobgp | 待核 |
| BGP-046 | 2 | `send hold time`(RFC 9687):对端不收时断开 | B/proto/bgp/bgp.c | 用例:对端停读 | bgp | bgp/session | 旧版结果 |

## 5. OSPF

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| OSPF-001 | 2 | `protocol ospf v2` / `v3` 各一,多区域,区域号写成整数或点分 | 上层系统 | 用例 | ospf | ospf/basic<br>ospf/areas(官方未跑通) | 待核 |
| OSPF-002 | 2 | `interface "名" { type ptp\|broadcast…; cost N; };` 默认 hello 10 / dead 40 | 上层系统 | 用例 | ospf | ospf/broadcast<br>ospf/defaults(官方未跑通) | 待核 |
| OSPF-003 | 2 | `ptp netmask yes; ptp address yes;`(v2,与 RouterOS 互通) | 上层系统 | 用例:抓 hello 掩码 | ospf | ospf/ptpopts(官方未跑通) | 待核 |
| OSPF-004 | 2 | `stub; cost N;` 接口:宣告网段、不发 hello | 上层系统 | 用例 | ospf | ospf/basic | 待核 |
| OSPF-005 | 2 | `stubnet P { cost N; };` | 上层系统 | 用例 | ospf | ospf/basic | 旧版结果 |
| OSPF-006 | 2 | `stub router yes;`:router-LSA 度量取最大,自己的网段仍可达,别人不穿它 | 上层系统 | 用例:三节点 | ospf | ospf/stubrouter(官方未跑通) | 未测 |
| OSPF-007 | 2 | `bfd yes;`:BFD 断立即拆邻居,不等 dead | 上层系统 | 用例:计时 | ospf, bfd | bfd/ospf | 旧版结果 |
| OSPF-008 | 2 | 导入过滤器按 `net ~` 拒绝;导出 `none` 或只放主机路由作 E1(`ospf_metric1`) | 上层系统 | 用例 | ospf, rib | ospf/basic | 旧版结果 |
| OSPF-009 | 2 | 学到的路由来源区分 `OSPF / OSPF-IA / OSPF-E1 / OSPF-E2`,preference 150,度量与 `show route` 的写法 `(150/20)`、`E1` | 上层系统;B/proto/ospf/ospf.c:568 | 用例 | ospf, cli | ospf/basic | 旧版结果 |
| OSPF-010 | 2 | 等价多路径:默认开(rt_default_ecmp=16,netlink.c:34),上限 16,写进内核多下一跳。**默认那一档必测**:不写 ecmp 时确实等价且写多下一跳 | 上层系统;B/proto/ospf/config.Y | 用例 | ospf, sys | ospf/basic<br>ospf/defaults(官方未跑通) | 未测 |
| OSPF-011 | 2 | LSA 老化、刷新、MaxAge 清除、序号处理、自生成旧 LSA(重启后) | B/proto/ospf/lsupd.c、topology.c | 用例:重启节点 | ospf | ospf/restart<br>ospf/refresh(官方未跑通) | 待核 |
| OSPF-012 | 2 | 链路断、恢复、单向丢包、对端重启:收敛时间与 bird 相当 | 上层系统 | 用例 | ospf | ospf/linkloss.only(专有)<br>ospf/restart<br>ospf/stopext | 未测 |
| OSPF-013 | 2 | 改 cost 只重发 LSA 不断邻居;加删接口不影响其余邻居 | 上层系统;B/proto/ospf/ospf.c:675 | 用例(RCF-*) | ospf | ospf/change | 旧版结果 |
| OSPF-014 | 2 | 邻居表的 `State`:`Full/PtP` `Full/DR` `Full/BDR` `Full/Other` `Init/…` `Loading/…` | 上层系统 | 用例 | ospf, cli | ospf/basic<br>ospf/broadcast<br>ospf/nbrstate(官方未跑通) | 待核 |
| OSPF-015 | 2 | 协议 loopback 地址变化(lo 地址增删)后 LSA 更新 | 上层系统 | 用例 | ospf, sys | ospf/loaddr(官方未跑通) | 待核 |
| OSPF-016 | 2 | v3 使用 link-local 下一跳;`show route` `via fe80::… on if` | 上层系统 | 用例 | ospf | ospf/basic | 旧版结果 |
| OSPF-017 | 2 | 与官方 bird 混跑:同一区域里一台换成 rbird,数据库与路由一致 | DESIGN 1 | 用例:LSDB 对照 | ospf | ospf/restart | 旧版结果 |
| OSPF-018 | 2 | 停机(`down`、`graceful restart`、SIGTERM,不论 OSPF 写在配置里哪个位置)时当场通知邻居断开,不让邻居等满 dead 时间还往这里送流量;断开之前不冲刷引入的外部路由,与官方同。OSPF GR 默认 aware(OSPF_GR_AWARE=1,config.Y:229),处理对端 Grace-LSA,**默认那一档必测** | 协调方;实跑(官方约 2 毫秒断开) | 用例:四种停法,在邻居上计时并数收到的冲刷 | ospf, daemon | ospf/stopext<br>ospf/defaults(官方未跑通) | 待核 |
| OSPF-019 | 2 | OSPF `check link` 默认 yes(config.Y:479):接口 down 时立即撤邻居与路由,不等 dead timer。测法:拔链路(对端 veth down),量邻居消失与路由撤掉的时刻,与官方比。**默认那一档必测** | 默认值审计;B/proto/ospf/config.Y:479 | 用例:拔链路后邻居状态变化时刻 | ospf, sys | ospf/defaults(官方未跑通) | 未测 |
| OSPF-020 | 2 | 一个邻居发来的请求不得让待发报文无限攒大:同一批报文里对同一邻居重复要的同一条 LSA 只答一次;数据库应答的字节有上限:每个邻居按整库大小的若干倍、且不低于一个固定下限(建议 1 MB),给全部邻居的应答合计另有封顶,免得邻居先把库灌大再撑;合计只数应答,泛洪和重传不占它的份额,否则一个邻居灌大 LSA 就能把别人的应答挡掉(泛洪、重传自己的上限归 OVL-040);数值写明依据。目标网络每实例约 100–130 条 LSA、整库约 10 KB,库大十倍时正常邻居初次同步也不得碰到。超了丢掉的,靠对方按重传间隔再要。实际规模到十倍(约 130 条、1300 条)根本不许碰到上限,一条不丢,用时不超过同场官方加一个重传周期(协调方定);碰得到上限的大库归 OSPF-021。被人故意这样发时,别的邻居的 hello 与 BFD 不受影响 | 协调方定(12-25);读代码查出 | 用例:一份塞满同一条大 LSA 的请求、一份塞满旧版本 LSA 的更新,各量应答字节、待发总量与常驻的峰值;真实大小的 LSDB 初次同步,一条不丢;同时看另一个邻居的 hello、BFD。反证:去掉去重与上限,同一报文必须量到内存暴涨 | ospf | ospf/flood.only(专有) | 未测 |
| OSPF-021 | 2 | 故意造的、碰得到 OSPF-020 那道上限的大库(约 8 MB、约 20 MB,七个邻居同时初次同步):每个重传周期必须有进展,总用时不超过同场官方加"大库字节 ÷ 单个邻居上限,向上取整"个重传周期,最后都到 Full、库逐条相同。界不改;判定以被测照常运行、不人为停顿的那种为准,最接近实际部署(协调方定) | 协调方定(12-25);实跑:约 8 MB 的库官方约 20 到 30 秒、rbird 约 55 到 60 秒,对端套接字丢的报文约为官方的两到三倍;去掉上限的程序、没有 OSPF-020 改动的旧程序都一样慢,不是上限造成的;为什么让邻居多丢一倍还没查清。**挡铺开,不挡第一台**(协调方定) | 用例:两种大小各两遍,先后倒过来,被测不停;走走停停、放大对端收包缓冲两种只用来找原因;记两边各邻居丢了几个报文、每 100 毫秒发出多少 | ospf | — | 不一致 |
| OSPF-022 | 2 | 协议里写 `graceful restart yes`:要能接受,不得拒绝整份配置;控制口 `graceful restart` 停下时每个接口发一条 Grace-LSA,邻居不断;带 `-R` 起来时占住恢复期,重启前的邻接都回来、路由算完才放开(与 KRN-026 同一套等待,上限也同) | 协调方定(12-25);B/proto/ospf/ospf.c:229–275、318;现在拒绝整份配置 | 用例:v2、v3 各写一份,`-p` 通过;带 `-R` 起来,`show status` 里等待的通道含 OSPF,算完才放开;`aware`、`off`、不写与原来相同 | ospf, conf | — | 不一致 |
| OSPF-023 | 2 | 两个 v3 协议写了同一个接口、同一个实例号(v2 还要网段地址相同):先起的启用,后来的停在 Down;先起的停掉或撤下接口后由后来的接上。没有用例,读代码得出:rbird 两个都启用(锁只在实例内,`ospf/src/iface.rs` 的 `lock_key`;`daemon/src/ospfd.rs` 的 `open` 不查别的实例) | B/proto/ospf/iface.c:664-673、B/nest/locks.c:41-53 | 用例:未写 | ospf, daemon | — | 未测 |
| OSPF-024 | 2 | 校时(墙上时间跳变,往前往回都算)之后,口令的有效期从下一个收发的报文起就按新时间判;v2 认证序号只在接口头一次发包时取墙上时间,之后只递增,校时不回头改 | B/sysdep/unix/io.c:301-330、B/nest/password.c:20-72、B/proto/ospf/packet.c:88-99 | 单测:校时后不动接口,口令到期、生效、往回拨。不做对拍:虚拟机里改墙上时间会影响同机别人的场次 | ospf, daemon | — | 未测 |
| OSPF-025 | 2 | v3 一个接口有两个链路本地地址:只启用先来的,别的停在 Down;在用的撤掉由排第一的接上,撤掉又加回的排到最后;加删没在用的不影响已 Full 的邻居 | B/proto/ospf/iface.c:664;彩排 | 用例:起动前就有、运行中加、删在用的、加回 | ospf | ospf/twoll(官方未跑通) | 未测 |

## 6. BFD

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| BFD-001 | 2 | `protocol bfd { interface "x" { min rx interval N ms; min tx interval N ms; multiplier N; }; }`,按接口取参数 | 上层系统 | 用例 | bfd | bfd/ospf | 旧版结果 |
| BFD-002 | 2 | 会话由 OSPF 请求建立,邻居没了自动删除;v4 与 v6 link-local 各一个会话 | 上层系统 | 用例 | bfd, ospf | bfd/ospf | 旧版结果 |
| BFD-003 | 2 | 检测时间 = 协商间隔 × 倍数;慢启动(未 up 时 1 秒);抖动 | B/proto/bfd/bfd.c:216-260 | 用例:停对端计时 | bfd | bfd/timing | 旧版结果 |
| BFD-004 | 2 | UDP 3784;源端口在会话期间不变(官方 bird 由系统随机给,不保证在 49152 以上);发出的 TTL 255,收到的不是 255 就不认;单跳 | B/proto/bfd/packets.c | 用例:抓包 | bfd, sys | bfd/timing | 旧版结果 |
| BFD-005 | 2 | 改间隔不断会话(Poll / Final 序列) | B/proto/bfd/bfd.c:279-310、558 | 用例 | bfd | bfd/ospf | 旧版结果 |
| BFD-006 | 2 | 对端管理性关闭(AdminDown)与检测超时的区别 | B/proto/bfd/bfd.c:314-370 | 用例 | bfd | bfd/timing | 旧版结果 |
| BFD-007 | 2 | 全表收敛、`show route` 大查询、CPU 抢占时不误报断线 | DESIGN 5.6 | 压力用例 | bfd, daemon | load/bfdbusy(官方未跑通) | 未测 |
| BFD-008 | 2 | 校时(往前往回都算)之后,BFD 口令的有效期从下一个收发的报文起就按新时间判 | B/sysdep/unix/io.c:301-330、B/nest/password.c:20-72 | 单测:校时后不动接口,口令到期、生效、往回拨。不做对拍:虚拟机里改墙上时间会影响同机别人的场次 | bfd, daemon | — | 未测 |

## 7. RPKI

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| RPKI-001 | 2 | `protocol rpki { roa4 { table r4; }; roa6 { table r6; }; remote "主机名或地址" port N; retry N; refresh N; expire N; }`,主机名要解析 | 上层系统 | 用例:本地假 RTR 服务 | rpki | rpki/life | 旧版结果 |
| RPKI-002 | 2 | 协议版本协商(2→1→0),Serial / Reset Query,增量更新 | B/proto/rpki/packets.c | 用例 | rpki | rpki/rtr<br>rpki/reconf(官方未跑通)<br>rpki/refuse(官方未跑通) | 未测 |
| RPKI-003 | 2 | 服务器断开:`expire` 之前保留 ROA,过期后清空 | B/proto/rpki/rpki.c:512 | 用例 | rpki | rpki/life | 旧版结果 |
| RPKI-004 | 2 | 两个以上 rpki 协议共用同一对 ROA 表;一个断开不影响另一个提供的记录 | 上层系统 | 用例 | rpki, rib | rpki/rtr | 旧版结果 |
| RPKI-005 | 2 | ROA 变化后,**没有配 `import table on` 的 BGP 通道不会自动重新过滤**:会话建立时记一条 `<WARN> X.ipv4: Automatic RPKI reload not active for import`,已收到的路由保持原判定,直到 `reload in`、重配置或会话重建。rbird 平时必须一样,不得自作主张重载(会多向对端发刷新请求)。**有意与官方不同(协调方 12-26 定),唯一例外:** 本次进程首次灌 ROA 期间收下的路由,在该来源首次收齐或到时限时,用当时完整的 ROA 在本机重判一次,只对结论变了的路由动内核与邻居,判完即释放留存,不向对端发请求;见 RPKI-013 | B/nest/proto.c:389-440;实跑 | 用例:改 ROA 后路由不变,`reload in` 后才变 | rib, rpki | rpki/rtr<br>rpki/stall(官方未跑通) | 未测 |
| RPKI-008 | 6 | 配了 `import table on` 的 BGP 通道、以及 pipe 等非 BGP 通道:ROA 变化后在安定时间(1–20 秒)后自动重新过滤 | B/nest/proto.c:315-345;B/doc/bird.sgml:780 | 用例 | rib | — | 未测 |
| RPKI-009 | 5 | **可选,默认关闭**(关着时行为与 RPKI-005 完全一致):不配 `import table on`,也能在 ROA 变化后只重新判定受影响的前缀(被变化的 ROA 覆盖的那些),不全表重载、不影响其他路由。开关不写进 bird 配置语法。需要保留过滤前属性的代价(内存)要写明并实测 | rbird 新增 | 用例:开关两种状态;判定从有效变无效、从无效变有效、从未知变有效;统计被重算的条数 | rib, rpki, bgp | — | 未测 |
| RPKI-006 | 2 | `show protocols all` 的 RPKI 段字样 | B/proto/rpki/rpki.c:892-970 | 用例 | rpki, cli | rpki/rtr | 旧版结果 |
| RPKI-007 | 2 | 服务器连不上、返回错误报文、数据不全时:不清已有记录,按 retry 重试 | B/proto/rpki/rpki.c:416-520 | 用例 | rpki | rpki/life<br>rpki/refuse(官方未跑通) | 未测 |
| RPKI-010 | 1 | ROA 变化时,会自动重判的通道(BGP 开了 `import table on`)正在建立或刚建立也不能漏,最终都按新 ROA 判 | B/nest/proto.c channel_roa_subscribe;上层系统(来源校验) | 用例:反复许多遍,改 ROA 落在会话建立前后的不同位置 | sys, rib, rpki | bgp/roarush | 不一致 |
| RPKI-011 | 1 | 启动时 ROA 与上游全表同时灌入、没有配 `import table on`:最后收下的无效路由不得比官方多,有效的路由也不得比官方多拒。判错的一条不会自动重判(RPKI-005),会一直留到 `reload in` 或会话重建,所以启动这一段不能漏。漏的原因有两种,都要修:ROA 读出来了还没生效;ROA 还没从套接字读出来。多拒是同一件事的另一面:一条路由有几条 ROA 覆盖,只到了对不上的那条就会判成无效 | 实跑(12-25):ROA 先收齐时两边拒收逐条相同;同时灌入时官方六遍都不漏,rbird 五遍每遍都多收同一条;官方那条 ROA 比路由早约半秒进表。没带修法的程序在首台规模带 `-R` 重启里,三遍有一遍少了 3 条有效路由,官方同场都在;这 3 条都是两条 ROA 覆盖、对不上的先到,没有拒收名单,原因是推断 | 整机对照:真实全表加真实规模的 ROA,同时启动,两边各 ≥5 遍,拒收名单逐条比,rbird 一条不得少,官方没拒的也一条不得多拒,有一条就算不过;另量余量:两边都把余量最小的那条路由逐档提早发,rbird 开始漏判或多拒的那档不得早于官方;不得靠拖慢收路由 | rib, rpki | rpki/stall(官方未跑通) | 不一致 |
| RPKI-012 | 1 | 一台 ROA 服务器只发不收、又不停发空刷新时:没发出去的查询占的内存有上限,只留最新的一个;别的 ROA 服务器照常生效;它肯收以后收到的查询个个完整,不等重试计时器就重新收齐 | rbird 自查(12-25) | 用例:连发几万圈空刷新再放开;另一台改 ROA 照常生效 | rpki, daemon | rpki/deaf.only(专有) | 未测 |
| RPKI-013 | 1 | 首次 ROA 收齐后本机重判一次(RPKI-005 的例外):没有 `import table`、导入过滤器用到 `roa_check` 的 BGP 通道,把首次灌 ROA 期间判过的路由留一份过滤前的,要等的 ROA 表都首次收齐(一张表有几个来源的,全部收齐)后全部重判,没有时限,之后与官方一样。留不下的(到内存上限)直接放掉、不撤路由,没重判的条数要在日志和 `show` 里看得见。`rpki reload off` 的通道不做;运行中新加的来源不触发。没收齐齐就一条也不判、不撤:拿不全的 ROA 去撤,后到的才放行的路由回不来;起动 5 分钟后写警告,之后每小时一次。拿路由自己的前缀去查另一族的表不用等 | rbird 新增,**有意与官方不同**。原因:ROA 比路由晚到时漏判、误拒会一直留着,彩排里(ROA 晚 5 秒、限速)rbird 漏判 12、18 条而官方 0 条 | 用例:ROA 与路由任意交错,收齐后与先灌完 ROA 再收路由完全一样;全速、晚 5 秒且限速两种来源下漏判、误拒都是 0;判完内存归还;抓包没有刷新请求 | rib, rpki, bgp | rpki/half.only(专有)<br>rpki/late.only(专有)<br>rpki/recheck.only(专有)<br>rpki/twosrc.only(专有)<br>rpki/twotab.only(专有)<br>bgp/longstale(官方未跑通)<br>rpki/family(官方未跑通) | 未测 |
| RPKI-014 | 1 | RTR 服务器不认识我们的版本时要能连上:回错误码 4 的用报文里的版本马上重连(与官方相同);收到查询就断开、一个字节不回的,降一版马上再连;一直不回的,每等满 `retry` 降一版。主机名有几个地址时,连不上、哪一版都没回音、回了但没收齐就断的,换下一个。收齐过的没有回音时不降(与官方相同);版本对不上时手里的 ROA 不清(官方会重起协议、清空)。每种失败写一行警告 | **有意与官方不同**:官方不降版、只用第一个地址、只有调试日志。原因:有的公开服务器收到版本 2 就直接断开,官方会一直连不上 | 用例:正常、错误码 4、断开、不回、拒绝、回一半,单地址和两个地址;官方同场 | rpki, daemon | — | 未测 |
| RPKI-015 | 1 | 在线改 RPKI 的 `min version`、`max version`、`ignore max length`、三个时间:连着时 ROA 一条不少,不整个重启;断着时要降版本的,重启并清空,与官方相同 | B/proto/rpki/rpki.c rpki_reconfigure;实跑(12-26):rbird 重启协议,ROA 清空几秒到十几秒,期间收下的无效路由一直留着 | 用例:每项单独改和一起改,连续采条数;期间对端发无效路由,全部要拒 | rpki, conf | — | 不一致 |
| RPKI-016 | 1 | 首次收齐之前收过一部分 ROA 又重新全量收的,收齐后清掉没再出现的;清掉过的要写警告,写明靠它们放行的路由没有重判、怎么办 | **有意与官方不同**:官方只在收齐过之后才清,多出来的会一直留着 | 用例:一台给一半就断、另一台收齐;首次收齐只报一次 | rpki, rib, daemon | — | 未测 |
| RPKI-017 | 2 | 主机位不为 0 的 ROA 前缀:忽略并记 `Ignoring bogus prefix … received via …`,计入收到和无效两个计数;撤销这种前缀不写日志 | B/nest/rt-table.c rte_update2、rte_validate(读代码,没实跑);rbird 现在日志字样不同、不计数、撤销多写一行 | 用例:v4、v6 各宣告、撤销一条,比日志和计数 | rpki, rib | — | 不一致 |
| RPKI-018 | 2 | RTR 致命协议错误之后隔 1 秒再连 | **有意与官方不同**:官方立刻重连,服务器每次都回坏数据时成了不停的循环(实跑:官方 3 秒问了一千六百多次,rbird 2 次) | 用例:每次都回坏数据的服务器,数查询次数 | rpki | — | 有意不同 |

## 8. 控制口与命令

上层系统会执行的命令。它可能只看输出里的几个词,但**输出仍按整行逐字比较**(归一化只处理时间与计数)。

### 8.1 连接与协议

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| CMD-001 | 1 | 官方 2.17.5 `birdc` 原样可用:UNIX 流套接字、行协议、4 位应答码 + `-` / 空格、续行以空格开头 | DESIGN 2;B/client/client.c:270-300 | 用例:一律用官方 birdc | cli | cli/show | 旧版结果 |
| CMD-002 | 1 | 欢迎行 `0001 BIRD 2.17.5 ready.`,**恰好三个词**(版本号后不得再有带空格的后缀) | 上层系统 | 用例 | cli | cli/show | 旧版结果 |
| CMD-003 | 1 | 默认套接字路径 `/run/bird/bird.ctl`:`birdc` 会**不带 `-s`** 使用 | 上层系统 | 用例:不带 -s | cli, daemon | daemon/unit | 旧版结果 |
| CMD-004 | 1 | `birdc -r`(先发 `restrict`):回 `Access restricted`;写命令回 `8007 Access denied`,`birdc` 以 1 退出 | 上层系统;实跑 | 用例 | cli | cli/show | 旧版结果 |
| CMD-005 | 1 | 退出码规则由应答码决定:≥8000 → 1。所以每条应答的**编号**也要一致 | 上层系统;B/client/client.c:200 | 用例:`birdc -v` 比编号 | cli | cli/show | 旧版结果 |
| CMD-006 | 1 | 套接字权限 0660,`-u/-g` 时属主为指定用户;退出时删除;启动时覆盖残留文件 | 上层系统;B/sysdep/unix/main.c:561-600 | 用例 | cli, daemon | daemon/unit | 旧版结果 |
| CMD-007 | 1 | 多个客户端同时连接;一个客户端的大查询不挡别的客户端 | 上层系统 | 用例:并发 | cli | cli/clients | 旧版结果 |
| CMD-008 | 1 | 客户端半途被杀:释放资源、停止遍历 | 上层系统 | 用例 | cli | cli/clients | 旧版结果 |
| CMD-009 | 1 | 客户端不读(输出堵住):内存不涨,别的客户端不受影响 | B/nest/cli.c | 用例 | cli | cli/clients | 旧版结果 |
| CMD-010 | 1 | 命令关键字可缩写到不歧义(`show proto`、`sh ro`)与 `?` 帮助(由 birdc 本地完成) | 上层系统;B/client/commands.c | 用例 | cli | cli/detail | 旧版结果 |
| CMD-011 | 1 | 认不出的命令、语法错误:`9001 syntax error, unexpected …`,退出码 1 | 上层系统;实跑 | 用例 | cli | cli/show | 旧版结果 |
| CMD-012 | 1 | 套接字不存在 / 没人听:birdc 自己的 `Unable to connect to server control socket`;守护进程崩溃时连接立即断(birdc 报 `Connection closed`),调用方据此重试 | 上层系统 | 用例 | daemon | cli/nosock<br>daemon/unit | 旧版结果 |

### 8.2 查询命令

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| CMD-020 | 1 | `show status`:`BIRD 2.17.5`(下一行是 rbird 自己的版本和提交短号)、`Router ID is`、`Hostname is`、`Current server time is`、`Last reboot on`、`Last reconfiguration on`、`Daemon is up and running` | 上层系统 | 用例 | cli | cli/show | 旧版结果 |
| CMD-021 | 2 | 重配置没完成时末行为 `Reconfiguration in progress`(调用方据此判断是否收敛) | 上层系统 | 用例:制造慢关闭的会话 | cli, daemon | reconf/queue | 旧版结果 |
| CMD-022 | 1 | `show protocols`:表头 `Name Proto Table State Since Info`,列宽 10/10/10/6/12;单通道协议显示表名,多通道显示 `---` | 上层系统 | 用例 | cli | cli/show | 旧版结果 |
| CMD-023 | 1 | `Since` 列:`iso long` 时是"日期 时间"两个词;默认格式是一个词(当天 `HH:MM:SS.mmm`,更早只有日期);**Active↔Connect 重试不刷新它** | 上层系统 | 用例 | cli, bgp | cli/show | 旧版结果 |
| CMD-024 | 1 | 类型名大小写:`BGP OSPF Static Direct Device Kernel Pipe BFD RPKI`;状态 `up start down stop` | 上层系统 | 用例 | cli | bgp/ebgp | 旧版结果 |
| CMD-025 | 1 | Info 列末词 `Established` 恰为一个词(调用方取最后一列比较) | 上层系统 | 用例 | cli | bgp/ebgp | 旧版结果 |
| CMD-026 | 1 | `show protocols 名`、`show protocols "通配"` | 上层系统 | 用例 | cli | cli/show | 旧版结果 |
| CMD-027 | 1 | `show protocols all`:BGP 段(`BGP state:` `Neighbor address:` `Neighbor AS:` `Local AS:` `Last error:` 能力、计时器、`Channel ipv4`、`Routes: N imported, N exported, N preferred`、五列统计) | 上层系统 | 用例:每种状态一份 | cli, bgp | cli/states | 旧版结果 |
| CMD-028 | 1 | `Routes:` 行**没有** filtered 一段(只有 `import keep filtered` 时才有);`imported,` 后面直接是 `exported` | 上层系统 | 用例 | cli | bgp/ebgp | 旧版结果 |
| CMD-029 | 1 | `show protocols all` 里 pipe、static、kernel、direct、device、ospf、bfd 各段;**已知差异(协调方定):** 首次下发途中"导出更新 / 撤销"的累计值可与官方不同,现存条数与之后的增量必须一致 | B/proto/pipe/pipe.c:208-268;B/nest/proto.c:2098 | 用例 | cli | cli/states | 旧版结果 |
| CMD-030 | 1 | `show route`:`Table 名:` 头、`%-20s` 前缀列、同前缀续行前缀留空、`类型 [协议 时间 from 源] * (优先级/度量) [AS来源i]`、`\tvia X on 接口 [onlink] [weight N]`、`\tdev 接口` | 上层系统;B/nest/rt-show.c:41-100 | 用例 | cli | bgp/ebgp | 旧版结果 |
| CMD-031 | 1 | 目的类型字样:`unicast blackhole unreachable prohibited`(是 `prohibited`,不是 `prohibit`) | 实跑 | 用例 | cli | cli/show | 旧版结果 |
| CMD-032 | 1 | `show route all` 的属性行:`Type: BGP univ`、`BGP.origin: IGP`、`BGP.as_path:`、`BGP.next_hop:`(v6 可两个)、`BGP.local_pref:`、`BGP.med:`、`BGP.community: (a,b)`、`BGP.large_community: (a, b, c)`、`Kernel.prefsrc:`、`OSPF.metric1:` 等,次序与格式 | 上层系统;B/nest/rt-attr.c rta_show | 用例:各属性一份 | cli | cli/states | 旧版结果 |
| CMD-033 | 1 | `show route protocol 名 [all]`:只列该协议的路由,不是最优的也列、不带 `*` | 上层系统 | 用例 | cli | bgp/ebgp | 旧版结果 |
| CMD-034 | 1 | `show route primary protocol X count` → `N of M routes for K networks in table T`,每张表一行 | 上层系统 | 用例 | cli | cli/show | 旧版结果 |
| CMD-035 | 1 | `show route 前缀 protocol 协议 primary`:有 → 列出;前缀存在但最优的不是该协议 → 没有路由行;前缀不存在 → `8001 Network not found`,退出码 1 | 上层系统 | 用例:三种情况 | cli | cli/show<br>ospf/leave | 旧版结果 |
| CMD-036 | 1 | `show route count` → 每表一行 + `Total: N of M routes for K networks in T tables`;不带 table 时走**每种类型的第一张表**:`master4`、`master6`,开了 RPKI 还有第一张 `roa4` / `roa6` 表(它们也计入 Total) | B/nest/rt-show.c:403;B/nest/rt-table.c:2933 | 用例 | cli | cli/show | 旧版结果 |
| CMD-037 | 1 | `show route table 名 count`(单表,无 Total 行) | 上层系统 | 用例 | cli | cli/show | 旧版结果 |
| CMD-038 | 1 | `show route where 过滤表达式`(整个表达式作为一个参数传入;`(a, b, c) ~ bgp_large_community`) | 上层系统 | 用例 | cli, filter | cli/show | 旧版结果 |
| CMD-039 | 1 | `show route for 前缀\|地址 [all]`:最长匹配 | 上层系统 | 用例 | cli | cli/show | 旧版结果 |
| CMD-040 | 1 | `show route 前缀 all`、`show route all for 前缀`、`show route table T all`、`show route export 协议`、`import/noexport/filtered` 等组合 | 上层系统 | 用例:常用组合 | cli | cli/detail | 旧版结果 |
| CMD-041 | 2 | 遍历期间发生重配置:输出到此为止,末行 `8004 Stopped due to reconfiguration` | 上层系统 | 用例 | cli, rib | cli/states | 旧版结果 |
| CMD-042 | 1 | `show interfaces`:`名 up\|down (index=N)`、标志行、`\t地址/长度 (Preferred, scope …)`;调用方据此判断地址去留,不得多报、错报 | 上层系统 | 用例:含 dummy、别名地址、peer 地址 | cli, sys | cli/show<br>cli/ifaces(官方未跑通) | 待核 |
| CMD-043 | 1 | `show interfaces summary` | 上层系统 | 用例 | cli | cli/show | 旧版结果 |
| CMD-044 | 1 | `show memory`(字样与列;数值不比) | 上层系统 | 用例 | cli | cli/detail | 旧版结果 |
| CMD-045 | 2 | `show ospf neighbors`(全部实例,每个以 `名:` 开头)与 `show ospf neighbors 协议`:列 `Router ID Pri State DTime Interface Router IP` | 上层系统 | 用例 | cli, ospf | ospf/basic | 旧版结果 |
| CMD-046 | 2 | 没有 OSPF 协议时 `There is no OSPF protocol running`,退出码 1;协议没起来时 `名: is not up` | 实跑;B/proto/ospf/ospf.c:785 | 用例 | cli | cli/show<br>ospf/basic | 旧版结果 |
| CMD-047 | 2 | `show ospf topology 协议`:空行分段,`\trouter R`、`\t\tdistance N`、`\t\trouter R metric N`、`unreachable` | 上层系统 | 用例 | cli, ospf | ospf/basic<br>ospf/leave | 旧版结果 |
| CMD-048 | 2 | `show ospf topology all 协议`、`show ospf state [all]`、`show ospf interface`、`show ospf`、`show ospf lsadb` | 上层系统 | 用例 | cli, ospf | ospf/basic | 旧版结果 |
| CMD-049 | 2 | `show bfd sessions [协议]`(含表头列宽)与 `all` | 上层系统;B/proto/bfd/bfd.c:1189-1285 | 用例 | cli, bfd | bfd/ospf | 旧版结果 |
| CMD-050 | 1 | `show static [协议]`、`show symbols`。**有意差异(协调方定):** `show symbols` 不同名字之间的先后可以不同;每行格式、内容、条数必须一致(12-26 查出:`via 地址%接口` 里的接口名,官方会多登记一行 undefined,rbird 没有,要补),且同一份配置多次执行、重启之后次序固定 | 上层系统 | 用例 | cli | cli/show<br>cli/symbols<br>static/pin | 不一致 |
| CMD-051 | 2 | `eval 表达式` | 上层系统 | 用例 | cli, filter | filter/eval<br>filter/evalroa(官方未跑通) | 未测 |

### 8.3 写命令

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| CMD-060 | 1 | `configure check "路径"`:成功行 `Reading configuration from …` + `Configuration OK`;**不影响在跑的配置**;失败 `8002 文件:行:列 …` 退出 1 | 上层系统 | 用例 | cli, conf | reconf/undo | 旧版结果 |
| CMD-061 | 1 | `configure`:立即完成答 `0003 Reconfigured`;有协议要等关闭答 `0004 Reconfiguration in progress`;正忙答 `0005 … already in progress, queueing new config`。有的调用方只认 `Reconfigured`,**不得比 bird 更常答后两种** | 上层系统;B/sysdep/unix/main.c:320-335 | 用例:改会话参数 / 删会话 / 加会话各答什么 | cli, daemon | reconf/queue | 旧版结果 |
| CMD-062 | 1 | `configure "文件"`、`configure soft`、`configure soft "文件" timeout N` 的组合 | DESIGN 2 | 用例 | cli | reconf/undo | 旧版结果 |
| CMD-063 | 1 | `configure timeout N`:`Undo scheduled in N s`;不写 N 时默认 300 | 上层系统;B/sysdep/unix/main.c:356-372 | 用例 | cli, daemon | reconf/undo | 旧版结果 |
| CMD-064 | 1 | `configure confirm`:有待确认 `Reconfiguration confirmed`;没有 `Nothing to do`(编号 0019,退出码 0) | 上层系统;实跑 | 用例 | cli | reconf/undo | 旧版结果 |
| CMD-065 | 1 | `configure undo`:`Undo requested` + 结果;连着第二次 `Nothing to do` | 上层系统;B/conf/conf.c:432-490 | 用例 | cli, daemon | reconf/undo | 旧版结果 |
| CMD-066 | 1 | `configure status`:含 `Configuration unconfirmed, undo in N s` | 实跑 | 用例 | cli | reconf/undo | 旧版结果 |
| CMD-067 | 1 | `enable / disable / restart 协议`:`名: enabled`、`already enabled`、`disabled`、`already disabled`、`restarted` | 上层系统 | 用例 | cli, daemon | cli/write | 旧版结果 |
| CMD-068 | 1 | 同上带引号的通配:`disable "abc4_*"`(双引号是参数的一部分),逐个协议回一行 | 上层系统 | 用例 | cli | cli/write | 旧版结果 |
| CMD-069 | 1 | 通配无匹配 `8003 No protocols match`;名字不存在 `9001 syntax error, unexpected CF_SYM_UNDEFINED, …`:退出码都是 1 | 上层系统;实跑 | 用例 | cli | cli/write | 旧版结果 |
| CMD-070 | 1 | `reload in 协议`、`reload out 协议`、`reload 协议\|"通配"\|all`:`名: reloading`;协议没 up 时**没有任何输出**、退出码 0 | 上层系统;实跑 | 用例 | cli, rib | cli/write | 旧版结果 |
| CMD-071 | 1 | `disable static` 协议:路由立即撤、pipe 与内核表同步撤;`enable` 后恢复 | 上层系统 | 用例 | rib, sys | cli/write | 旧版结果 |
| CMD-072 | 1 | `down`:`Shutdown requested`,进程退出(systemd `ExecStop`) | 上层系统 | 用例 | daemon | daemon/unit | 旧版结果 |
| CMD-073 | 2 | `debug 协议 all\|off\|{ states, events, … }`、`echo`、`timeformat`、`restrict`(12-26 查出:pipe 的 routes、filters 跟踪行一行没记,`pipe/log` 只验过 states) | 上层系统 | 用例 | cli | bgp/updlog<br>cli/states<br>daemon/chanlog<br>daemon/lifelog<br>pipe/log | 不一致 |
| CMD-075 | 1 | 对端没有路由刷新能力(本端也没配 `import table`)时,`reload in` / `reload` 答 `8006 名: reload failed`、退出码 1,路由不动;`reload out` 照常。此时改导入过滤器,重配置会重启该会话 | B/nest/proto.c:838-960、2229-2266 | 用例 | cli, bgp | bgp/refresh | 旧版结果 |
| CMD-074 | 6 | `graceful restart`、`dump …`、`mrtdump …`、`mrt dump` | B/sysdep/unix/config.Y | M6 | daemon | — | 未测 |

### 8.4 响应时限(忙的时候也要做到)

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| CMD-080 | 4 | `show ospf neighbors` 在 1 秒内答完 | 上层系统 | 压力用例 | cli, ospf | — | 待核 |
| CMD-081 | 4 | 单条精确前缀的 `show route P protocol X primary`、`show ospf topology X` 在 2 秒内 | 上层系统 | 压力用例 | cli, rib | — | 待核 |
| CMD-082 | 4 | `show protocols`、`show route count` 在 20 秒内 | 上层系统 | 压力用例 | cli | — | 待核 |
| CMD-083 | 4 | `show route protocol X`(按会话列源)在 8 秒内;全表 `show route where …` 30 秒内 | 上层系统 | 压力用例 | cli, rib | — | 待核 |
| CMD-084 | 4 | `configure` 不比 bird 慢 | 上层系统 | 性能用例 | daemon | — | 不一致 |
| CMD-085 | 2 | 协议名、表名恰好是命令里的关键字(如 `all`、`out`、`table`、`off`)时:同一位置上名字与关键字都说得通的,**只认名字**,与官方逐字一致;尤其会改状态的命令(`disable all`、`reload in` 等)绝不能扩大成"全部"。官方因此报错的写法,rbird 也报错 | B/conf/cf-lex.l | 用例:名为 all / table / out / soft | cli, sys | cli/names<br>cli/shadow | 旧版结果 |
| CMD-086 | 4 | **有意差异(协调方定):** 官方从不因客户端收得慢而断开。rbird 只在查询名额全部占满、且确有查询因此排队时才断;只要名额有空,停在分页器里多久都不断。受限口有自己的名额(12 个):它占满、且受限口有查询在排队时,断一个受限口的,这种情况不得断管理口的。先断受限口的,再断管理口的;同类里先断累计拖得最久的。断开前尽量给客户端一行说明,日志记一条;写进兼容说明 | 协调方定 | 用例:单个停住的分页器;正常速度读完整张大表;名额占满时断最久的、排队的随后完成;受限口优先;受限口自己占满 | cli, daemon | cli/slow.only(专有) | 旧版结果 |
| CMD-087 | 4 | **有意差异(协调方定):** 客户端发来的原文不保存、不外传。`debug commands` 的日志与"最慢一次"只写固定命令名,解析不了的写 `invalid command`(官方写整条命令,而日志能经 `echo` 转给只读会话);`disable` 等附带的说明里控制字符换成空格 | 安全要求;B/nest/cli.c:258 | 用例 | cli, daemon | cli/verbatim.only(专有) | 未测 |
| CMD-088 | 1 | `show route exported 协议`(以及 `export`、`noexport`、`preexport`)对管道协议也列出实际的路由,与官方逐条相同 | 实跑:官方列得出,本程序总是空的,只影响显示 | 用例:`rib/reject` 全部一致(613 项,候选 `5f96c518` 只有这条命令的 5 项不同) | cli, rib | — | 待核 |
| CMD-089 | 4 | 会话重开、整表正在下发时,`show route`、`show route count`、`show protocols all` 不得空等:从敲下到答完,中位与官方差不超过 0.1 秒,最长不超过 0.5 秒;而且敲命令之前已经收下的路由必须查得到 | 验收方定;同场实测 | 用例:五路各 50 万条同时重连,会话一建立就反复敲;反证用第四批程序,必须不过 | rib, cli | — | 待核 |
| CMD-090 | 2 | `show route` 的前缀可以是 ROA:`show route <前缀> max N as 号码 table <ROA 表>`(v4、v6),`for`、`in` 后面能写什么、各报什么错,与官方逐字相同 | 实跑(12-25):官方列出那条 ROA,rbird 报 `syntax error, unexpected MAX`;B/nest/config.Y:664–682、conf/confbase.Y:282–290、312、354 | 用例:v4、v6 各查到与查不到;`for`、`in` 各一;写错的各一 | cli, rib | — | 不一致 |
| CMD-091 | 2 | `show route` 直接写 VPN、flowspec、SADR、MPLS、ASPA 前缀的写法,能查什么、报什么错,与官方逐字相同 | B/nest/config.Y;看代码推断缺,没实跑 | 用例:先在官方上每种写法敲一遍记下应答,再对 rbird | cli, rib | — | 未测 |

## 9. 重配置

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| RCF-001 | 1 | 配置没变时 `configure`:一个协议都不重启,BGP 会话不断、路由不重发、内核不动 | 上层系统 | 用例:对端收不到任何 UPDATE,`ip monitor` 无事件 | daemon, 全部 | reconf/rules | 旧版结果 |
| RCF-002 | 1 | 只重启真正变了的协议;加一个会话不影响别的;日志 `Adding/Removing/Restarting protocol X` | 上层系统;B/nest/proto.c:1379-1420 | 用例 | daemon | reconf/rules | 旧版结果 |
| RCF-003 | 1 | 每种协议"可以不重启就改"的项与 bird 相同(BGP:过滤器、描述、limit、preference、部分计时器;OSPF:cost、hello、增删接口;static:路由表;direct:接口模式;pipe:过滤器) | 上层系统 | 用例:每项一次,比日志 | 各协议 | reconf/igp<br>reconf/rules<br>bgp/limitreset(官方未跑通)<br>static/many(官方未跑通) | 未测 |
| RCF-004 | 1 | static 改一条路由:只动那一条 | B/proto/static/static.c:689-770 | 用例 | rib | reconf/rules | 旧版结果 |
| RCF-005 | 1 | 改不了的必须重启:BGP 换邻居地址 / AS / 源地址 / 密码 / TTL / rr client / strict bind;kernel 换表号、metric、**scan time** 或 learn | B/proto/bgp/bgp.c:2726;B/sysdep/unix/krt.c:1141 | 用例 | bgp, sys | reconf/rules | 旧版结果 |
| RCF-006 | 1 | 配置错误时 `configure` 报错且**在跑的配置完全不变** | 上层系统 | 用例 | daemon | reconf/undo | 旧版结果 |
| RCF-007 | 1 | 改 router id:哪些协议重启与 bird 相同 | B/conf/conf.c:255-275、config.Y | 用例 | daemon | reconf/igp | 旧版结果 |
| RCF-010 | 1 | 导入过滤器变了:自动重新过滤(BGP 靠路由刷新或内部保留),日志 `Reloading channel X.ipv4` | 上层系统;B/nest/proto.c:897-910 | 用例:对端支持 / 不支持刷新 | bgp, rib | bgp/refresh | 旧版结果 |
| RCF-011 | 1 | 导出过滤器变了:重新导出,只发有变化的,日志同上 | B/nest/proto.c:900 | 用例 | bgp, rib | reconf/rules | 旧版结果 |
| RCF-012 | 1 | `configure soft`:过滤器变化不触发重载,新路由用新过滤器;日志 `Channel X.ipv4 changed import` / `changed export`(**只有 soft 时才记这两句**) | B/nest/proto.c:1268-1310 | 用例 | daemon | reconf/rules | 旧版结果 |
| RCF-013 | 1 | **重配置会重新打开被命令 `disable` 的协议**(配置里没写 disabled 的) | 上层系统;B/nest/proto.c:1276 | 用例 | daemon | cli/write | 旧版结果 |
| RCF-014 | 1 | `configure timeout` 到时自动回到旧配置;超时前再 `configure`、`confirm`、`undo` 的效果 | B/conf/conf.c:350-520 | 用例:四种次序 | daemon | reconf/undo | 旧版结果 |
| RCF-015 | 1 | 重配置进行中再来一次:排队,只保留最后一次;`undo` 取消排队的 | B/conf/conf.c:376-400、462-480 | 用例 | daemon | reconf/queue | 旧版结果 |
| RCF-016 | 1 | 增删 `table`:有协议用着的表随协议一起处理,不泄漏 | B/nest/rt-table.c:3033 | 用例:来回切 20 次看内存 | rib | reconf/queue | 旧版结果 |
| RCF-017 | 1 | 反复重配置:描述符不涨;内存不漏,也不比官方涨得快。内存的判法见本节末"反复重配置的内存" | DESIGN 1.5;协调方定(12-25) | 用例:100 次看描述符;换装前另跑 2000 轮,官方同场 | 全部 | reconf/queue | 待核 |
| RCF-018 | 2 | 从旧配置到新配置,内核里没有变化的路由不闪断 | 上层系统 | 用例:旁听内核通知 | sys, rib | kernel/restart | 旧版结果 |
| RCF-019 | 1 | 通道增删(单族变双栈):BGP 是否重启与 bird 相同 | B/nest/proto.c:925-960 | 用例 | bgp | reconf/rules | 旧版结果 |

**反复重配置的内存(RCF-017,协调方 12-25 定,新候选出数之前写死)。** 同一份配置一字不改,按第一台的写法记日志,重配置 2000 轮,官方同场;看后 1000 轮,分 10 段各取均值。两条都要过:

1. **不漏。** 程序自己的堆块数,和关掉线程缓存那场分配器记的"已分配",都不随轮数线性增长(斜率减 2 倍误差不大于零);凡有增长,每一处都要查明是谁的、而且有上限。堆块数要用带计数的程序读,它与正式程序出自同一个提交,只多计数。
2. **不比官方差。** 用正式程序、正常分配器:每轮私有内存的增量,rbird 的 95% 区间上端不高于同场官方的下端。

"完全停住"只列不判:官方自己也停不住。以前用别的程序跑的那些场只作参考,不能顶这一场。

## 10. 内核路由

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| KRN-001 | 1 | 写入的路由:`proto bird`(12)、指定 `metric`、指定表、直连写 `scope link`、经网关写 `scope global` | 上层系统;实跑 | 用例:`ip -N -d route` | sys | static/nexthop | 旧版结果 |
| KRN-002 | 1 | `src`(prefsrc)、`onlink`、多下一跳(`nexthop … weight`)、`unreachable/blackhole/prohibit` 类型 | 上层系统 | 用例 | sys | static/nexthop | 旧版结果 |
| KRN-003 | 1 | v6:替换用"先加后删"还是 replace、metric 相同的并存规则,与 bird 的可见结果一致(不出现重复、不丢) | B/sysdep/linux/netlink.c:1515-1560 | 用例 | sys | kernel/restart<br>kernel/samekey(官方未跑通) | 待核 |
| KRN-004 | 1 | **只动自己的**:同表里 `proto boot/static` 的 throw、unreachable 默认(大 metric)、metric 100 的静态默认,任何时候都不删不改;同前缀不同 metric 并存 | 上层系统 | 用例:预先放好这些路由,跑完整个生命周期再比 | sys | kernel/foreign | 旧版结果 |
| KRN-005 | 1 | 别的程序删了自己的路由:下一次扫描(按 `scan time`)补回;补回之前不告警不崩 | 上层系统 | 用例:scan time 2 | sys | kernel/foreign | 旧版结果 |
| KRN-006 | 1 | 表里多出 `proto bird` 但自己没有的路由:扫描时删掉 | B/sysdep/unix/krt.c:633-720 | 用例 | sys | kernel/foreign | 旧版结果 |
| KRN-007 | 1 | **正常退出时清掉自己写的全部路由**(没有 persist);`persist` 时保留 | B/sysdep/unix/krt.c:1117-1140;实跑 | 用例 | sys, daemon | kernel/foreign<br>kernel/persist(官方未跑通) | 待核 |
| KRN-008 | 1 | 被 `kill -9` 或崩溃后路由留着;重启后对账:相同的不删不重写成空档,多余的删掉 | DESIGN 5.4;B/krt.c:660-700 | 用例:旁听内核通知,无空档 | sys, daemon | kernel/relearn<br>kernel/restart<br>load/oom | 旧版结果 |
| KRN-009 | 1 | 启动后第一次扫描前不动内核(`initialized`);首次装入完成前不删旧的。扫描途中可以动已经扫到的那条(官方收到一条就当场换或删),还没扫到的不许动 | B/sysdep/unix/krt.c:975、640 | 用例 | sys | kernel/swap<br>kernel/firstscan(官方未跑通) | 未测 |
| KRN-010 | 1 | netlink 写入失败(网关不可达、接口刚删):日志 `Netlink: …`、`show route` 里 `!` 标记、之后扫描重试 | B/sysdep/linux/netlink.c:276;B/nest/rt-show.c:70 | 用例 | sys, cli | kernel/restart<br>kernel/trouble | 旧版结果 |
| KRN-011 | 2 | netlink 通知丢失(缓冲溢出):`Kernel dropped some netlink messages, will resync on next scan.`,之后状态正确 | B/sysdep/linux/netlink.c:2009 | 用例:大量外部改动 | sys | kernel/overrun | 旧版结果 |
| KRN-012 | 1 | 按表扫描(不扫别的表);表里有别的程序的大量路由时不受影响 | 上层系统;B/netlink.c:127 | 用例 | sys | kernel/follow | 旧版结果 |
| KRN-013 | 1 | 接口 down 时内核自己删了路由:bird 侧对应路由已失效;接口恢复后重新写入 | B/sysdep/unix/krt.c:980 | 用例 | sys | static/nexthop | 旧版结果 |
| KRN-014 | 1 | 目标内核表不存在或为空:直接写,不需要预先建 | 上层系统 | 用例 | sys | kernel/foreign | 旧版结果 |
| KRN-015 | 1 | 默认路由只有过滤器放行时才写(有的表拒绝、有的表写) | 上层系统 | 用例 | sys | kernel/foreign | 旧版结果 |
| KRN-016 | 1 | `krt_prefsrc` 指向的地址不在本机:内核拒绝,记日志,不影响其余 | B/netlink.c | 用例 | sys | kernel/restart | 旧版结果 |
| KRN-017 | 5 | 使用内核下一跳对象时,`ip route` 的可见输出、`ip route get fibmatch` 仍是老写法(`via X dev Y`,不是只有 `nhid N`) | 上层系统 | 用例 | sys | — | 未测 |
| KRN-018 | 1 | 从 bird 换成 rbird、再换回:先停后起,内核路由最终一致,且不残留 | DESIGN 1 | 用例:两个方向 | sys, daemon | kernel/swap | 旧版结果 |
| KRN-019 | 3 | `show status kernel`:每个内核协议一行,给出表号、`synced` / `behind`、`pending N`(已进路由表而内核还没确认的)、`failed N`(内核拒绝的),没启用的写 `down`。官方 `birdc` 也能用;`show status`、`show protocols` 等原有命令的输出一字不变 | 主线定:上层推送后立刻核对内核路由 | 用例:空闲、积压、被拒绝、停用各一 | daemon, sys, rib | kernel/settled.only(专有) | 旧版结果 |
| KRN-020 | 3 | `show status kernel wait [timeout N]`:收到命令那一刻**之前**已收下的变化(应用了的配置、BGP 更新与撤销、OSPF 结果(含已排上或正在算的那一轮)、接口变化,以及经递归下一跳、pipe 的后果)全部写进内核并得到确认后才返回;之后到的不等。重配置没做完就先等它。对端还没发来的路由不在内 | 主线定:上层推送后立刻核对内核路由 | 用例:内核锁被占时反复大批增删,每次返回后立刻核对内核表,不许差一条 | daemon, sys, rib | kernel/settled.only(专有) | 旧版结果 |
| KRN-021 | 3 | 等待的结果能靠退出码区分:写完 0032;到时没写完 8012 并给出 `pending N`;写完但内核拒绝了一些 8013 并给出 `failed N`;同时等待的太多 8014 | 主线定:上层推送后立刻核对内核路由 | 用例:各一 | daemon, sys, rib | kernel/settled.only(专有) | 旧版结果 |
| KRN-022 | 3 | 等待不挡别的客户端;断开即取消;可同时等多个;受限模式下可用;对端持续猛发时也能返回 | 主线定:上层推送后立刻核对内核路由 | 用例 | daemon, sys, rib | kernel/settled.only(专有) | 旧版结果 |
| KRN-023 | 1 | 写内核的导出过滤器里兜底改写:`if source = RTS_BGP && dest = RTD_UNREACHABLE then { if bgp_next_hop = A then { ifname = "I"; gw = G; } }`,先写 ifname 再写 gw,G 可以是 `fe80::`;不可达时内核用兜底首跳,解析恢复后自动换回,两次都不出现空档 | 上层系统 | 用例:OSPF 重启期间逐条比内核,旁路监听有没有删 | rib, sys, conf | kernel/backup | 旧版结果 |
| KRN-024 | 1 | 进程被杀或崩溃后重启,**BGP 学来的**路由在内核里怎么变与官方一致:不带 `-R` 时一样清掉再学,带 `-R` 时一样不清;停的时候删的与起来之后删的分开比,各自的条数、最多同时缺多少、多久补齐。异常退出后要不要带 `-R` 拉起由上层决定,不由本程序改行为 | 协调方定;B/nest/proto.c、proto/kernel | 用例:对端灌表,强杀、OOM、正常停起三种,旁路监听内核 | sys, daemon | kernel/bgprestart | 旧版结果 |
| KRN-025 | 4 | 别的进程占住内核路由锁时,转发停顿不超过 100 毫秒:用默认写法(交给写入线程),三档各 3 遍,实测占锁分别不少于 0.7、1.8、10 秒,没占到就是没测到,不算过;量转发最长停多久,会话与带 BFD 的邻居不断。结果写实测的占锁时间。已测(第五批候选 `874842a4`,三档各 3 遍,独占):占 0.76–0.82 秒最长停 3 毫秒,占 1.84–1.96 秒最长停 1 毫秒,占 10.51–12.12 秒最长停 3 毫秒,会话与带 BFD 的邻居都没断。主循环里当场写内核(`kernel-direct-time`)不管省多少 CPU 都默认关,只作选项保留:它会把几十毫秒的停顿变成停满全程;CPU 是否达标不看它 | 协调方定 | 占锁用例,与官方对照;默认值要核对 | sys | kernel/stall.only(专有) | 旧版结果 |
| KRN-026 | 1 | 带 `-R` 接手、平滑重启放开那一刻,内核里已有的路由不得被撤掉,也不得先改写成别的下一跳再改回来。恢复期要等 OSPF 首次算出来的结果和下一跳重算都落定,再放开写内核、清掉没人认领的旧路由;OSPF 没写 `graceful restart yes` 也要等。等待有上限,不超过 `graceful restart wait`;等待期间旧路由原样留着。官方缺省只等 BGP,这里比官方多做一步。**协调方 12-25 定:挡铺开**(12-24 曾降级为不挡,当时只见到下一跳短暂改写,后来看到 OSPF 学来的主机路由整条被撤,约 4 分钟才回来)。第一台不等它修好,但有三个前提,任一条不满足就同样挡:连不上的会话都留着(恢复期等满 240 秒);带 `-R` 的整机试跑证明 OSPF 远早于恢复期结束算完;起点里有的路由(含 iBGP 下一跳的主机路由)一条都没被撤 | 换装演练发现(v6 前缀先写成走静态兜底,59–154 毫秒后改回);B/proto/ospf/ospf.c:318(没写 `graceful restart yes` 就不占恢复期)、nest/proto.c:1576–1584 | 用例:BGP 几秒收齐、OSPF 晚于它算完,旁听内核,起点里有的路由一条不撤、不改写,反证用没修的程序;OSPF 一直起不来时等到上限就放开;另跑大表,兜底与 OSPF 指向不同接口,官方接官方作对照 | ospf, sys, daemon | ospf/grwait.only(专有) | 不一致 |
| KRN-027 | 1 | 接口断开又恢复后,内核自己删掉的那些路由(尤其去 iBGP 邻居的主机路由)重新写回要多久,不比官方差:平时、整表正在重灌或大批撤销时各测;断 1 秒和瞬断(断开与恢复的通知落在同一轮)都测。整表正在重灌时放出的一条,从放出到写进内核,中位和最长都不超过"1 秒"和"同场官方的 1.5 倍"中较大的那个。**大批撤销时**(12-24 重量之前定死,出数后不改):放出的单独一条、几千条里的最后一条,各自中位和最长都不超过 1 秒,官方同场照列;第一台换装另加一条,中位不慢于同场官方。官方自己也超过 1 秒时不自行放宽,两边原始数一起报协调者重定。旁听自查落后超过 0.05 秒,或内核报告丢过通知,该遍作废重跑。重灌、撤销分开判,都要过(原来撤销这半也按 1.5 倍判,依据是官方自己要 1.7–1.9 秒,那是量错的,已作废)。瞬断后不得等到平常扫描才补 | 实测复现一次:主机路由缺 6.3 秒,期间对端断开本程序不知道;读代码 | 用例:旁听内核,量每条缺了多久,与官方同场 | sys, ospf, daemon | kernel/ifdown(官方未跑通) | 待核 |
| KRN-028 | 4 | 带 `-R` 接手后第一轮扫描途中,已扫到的路由再更新或撤销,内核必须当场跟上,不能等下一次定期扫描;新增被内核以"已存在"拒绝时,几秒内要核对一遍:是自己的就改对,是别的程序的不动,不能只等扫描。扫完后 5 秒内,内核与路由表逐条相同 | 验收方定;实跑发现 | 单测;整机:全表规模带 `-R` 起来,扫描途中持续更新和撤销,扫描间隔设 600 秒,不等下一次扫描就逐条比;官方、换装两个方向都做;反证用 `5f96c518` | sys | kernel/takeover.only(专有) | 未测 |
| KRN-029 | 2 | `merge paths` 默认关(no,krt.h:48 zeroed):同前缀两条等价候选时,内核只写单下一跳,与官方一致。不写时按默认关生效。**默认那一档必测**:两条等价 BGP 路由(不同 next-hop),内核只有一条 next-hop | 默认值审计;B/sysdep/unix/krt.h:48 | 用例:同前缀两条等价候选,验内核只有单下一跳 | sys | — | 未测 |
| KRN-030 | 1 | 不带 `-R` 起动(强杀之后、换程序都算):内核里本来就对的本机路由不得先删后加;默认路由不得空一段;递归路由不得先写成不可达再改 | 实跑(12-25、12-26):rbird 先删后加几十条,最长 7.6 毫秒;机器忙时默认路由空 214–364 毫秒;官方同场没有 | 用例:旁听内核,平时和忙时各跑,官方删过的不算 | rib, sys | — | 不一致 |
| KRN-031 | 2 | `scan time` 从每次扫描的起点算,与官方相同;扫一遍比间隔还长时怎么办也照官方 | 实跑(12-26):写 60 秒,rbird 约 61 秒一次,官方正好 60 | 用例:大表,量连着十次扫描的起点 | sys | — | 不一致 |

## 11. 进程、信号、日志、systemd

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| LIFE-001 | 1 | `bird -c 配置 -s 套接字 -P pid文件`:转后台,父进程在**初始化完成后**以 0 退出 | 上层系统;B/sysdep/unix/main.c:1050-1090 | 用例 | daemon | daemon/unit | 旧版结果 |
| LIFE-002 | 1 | `-f` 前台;`-d` 前台;`-D 文件` 调试输出写文件、仍转后台。配置里没写 `log` 时:`-d` 的日志到 stderr,`-f` 的只到 syslog、stderr 是空的;写了 `log` 就只按配置走 | 上层系统 | 用例 | daemon | daemon/args | 旧版结果 |
| LIFE-003 | 1 | `-p -c 配置`:只检查。对 0 / 错 1;错误写 stderr,形如 `bird: 文件:行:列 说明` | 上层系统;实跑 | 用例 | daemon, conf | conf/errors | 旧版结果 |
| LIFE-004 | 1 | `--version` 输出到 **stderr**,首行须匹配 `^BIRD( version)? 2\.17\.5(空白\|行尾)`。安装脚本据此判断版本,不匹配会重装 | 上层系统;实跑 | 用例 | daemon | daemon/unit | 旧版结果 |
| LIFE-005 | 1 | 安装位置不变:`/usr/local/sbin/bird`、`/usr/local/sbin/birdc`,两者同目录 | 上层系统 | 部署说明 + 用例 | daemon | cli/nosock<br>daemon/systemd | 旧版结果 |
| LIFE-006 | 1 | pid 文件:内容 `PID\n`,退出时删除;转后台后写的是子进程的 | 上层系统;B/main.c:680-730 | 用例 | daemon | daemon/unit | 旧版结果 |
| LIFE-007 | 1 | 配置文件打不开、语法错时不启动,退出码非 0 | B/main.c:258 | 用例 | daemon | conf/errors<br>daemon/args | 旧版结果 |
| LIFE-008 | 1 | `-u 用户 -g 组` 降权后仍能写内核路由、开特权端口(保留 CAP_NET_ADMIN / NET_BIND_SERVICE / NET_RAW) | B/sysdep/linux/syspriv.h | 用例 | daemon, sys | — | 未测 |
| LIFE-009 | 1 | `-l`(当前目录找配置与套接字)、`-R` | B/main.c:930 起 | 用例 | daemon | daemon/args | 旧版结果 |
| LIFE-010 | 1 | 转后台式的 systemd 单元可用:`Type=forking`、`PIDFile`、`ExecStartPre=bird -p`、`ExecReload=birdc configure`、`ExecStop=birdc down`、`KillMode=process`、`Restart=on-failure`、`RuntimeDirectory=bird` | 上层系统 | 隔离环境里用 systemd 起停 | daemon | daemon/systemd | 旧版结果 |
| LIFE-011 | 1 | 前台式的 systemd 单元可用:`Type=simple`、`-f`、`Restart=on-failure` | 上层系统 | 同上 | daemon | daemon/systemd | 旧版结果 |
| LIFE-012 | 1 | SIGTERM 正常退出(SIGINT 没有接管,前台按 Ctrl-C 直接死、内核路由留着):撤路由、发 NOTIFICATION、删套接字与 pid、退出码 0(systemd 不当成失败重启) | B/main.c:775-830、735 | 用例 | daemon | daemon/args<br>daemon/systemd | 旧版结果 |
| LIFE-013 | 1 | SIGHUP 重载配置;配置错误时只记日志 | B/main.c:270-285 | 用例 | daemon | daemon/unit | 旧版结果 |
| LIFE-014 | 6 | SIGUSR1 转储内部状态 | B/main.c:783 | M6 | daemon | — | 未测 |
| LIFE-015 | 1 | 套接字路径上已有**活着的**另一个实例:不启动,答 `bird: I found another BIRD running.`,退出码 1,不影响原实例。留下的死套接字不妨碍启动 | B/sysdep/unix/io.c test_old_bird;实跑 | 用例 | daemon | daemon/args | 旧版结果 |
| LIFE-016 | 1 | 启动次序:接口还没出现、上游地址还没配上也能起,之后自动生效 | 上层系统 | 用例 | sys, bgp | daemon/late | 旧版结果 |
| LIFE-017 | 1 | `down` 期间 `show status` 等命令的应答(`Shutdown in progress`) | B/nest/cmds.c:41 | 用例 | cli, daemon | daemon/closing | 旧版结果 |
| LIFE-018 | 1 | 关闭耗时:全表时也要在 systemd 默认 90 秒内退出 | 上层系统 | 性能用例 | daemon | — | 待核 |
| LIFE-019 | 1 | 进程或整机停住(8、60、130 秒)再恢复:断开的会话、删掉的内核路由、恢复用时都不比官方差。规则(有意与官方不同,写进兼容说明):本端停顿 ≥ 该会话检测时间且停之前是 up,给一次宽限,BFD 取检测时间与 3 秒中较大的,OSPF 失联取两个 hello 间隔与 3 秒中较大的且不超过失联时间;到期没回来必须断,对端新发的 Down 不重新计时,AdminDown 立即报;回到 up 并稳定一个检测周期后才有下一次;每次都短于检测时间的停顿不触发。本端没停顿时,真掉线一次不漏,用时不比官方差。许多接口时积压没收完不判失联 | B/proto/bgp/bgp.c bgp_hold_timeout、bgp_bfd_notify;实跑 | `compat/cases/load/freeze.py` | bgp, bfd, ospf, daemon | load/frozen(官方未跑通) | 未测 |

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| LOG-001 | 1 | 行格式:文件 / stderr `时间 <级别> 正文`,级别 `<INFO> <WARN> <ERR> <RMT> <TRACE> <AUTH> <FATAL> <BUG> <DBG>` | B/sysdep/unix/log.c | 用例 | daemon | daemon/unit | 旧版结果 |
| LOG-002 | 1 | syslog:标识 `bird`,级别映射;正文不带时间 | 上层系统;B/log.c | 用例(假 /dev/log) | daemon | daemon/unit | 旧版结果 |
| LOG-003 | 1 | 生命周期字样:`Started`、`Reconfiguring`、`Reconfigured`、`Shutting down`、`Shutdown completed`、`Config timeout expired, starting undo`、`Reconfiguration requested by SIGHUP`、排队相关 4 条 | B/conf/conf.c:293-547;实跑 | 用例 | daemon | reconf/undo | 旧版结果 |
| LOG-004 | 1 | 协议字样:`Adding/Removing/Restarting/Enabling/Disabling/Reloading protocol X`、`Channel X.Y changed import/export`(只在 soft 时)、`Reloading channel X.Y` | B/nest/proto.c:897-1420、2185-2252 | 用例 | daemon | cli/write | 旧版结果 |
| LOG-005 | 1 | BGP 错误字样:`X: Received: 说明`、`X: Error: 说明`、`X: Route limit exceeded, shutting down`、`BGP: Unexpected connect from unknown address …` | B/proto/bgp/packets.c:3420、bgp.c:1699、2197 | 用例 | bgp | bgp/session | 旧版结果 |
| LOG-006 | 1 | `debug … { states }` 时:`X: State changed to up`、`X: BGP session established`、`X: BGP session closed`、`X: Initializing` 等 | 上层系统;B/nest/proto.c:70-92 | 用例 | daemon, bgp | ix/rs | 旧版结果 |
| LOG-007 | 1 | 同类日志限速(`log_rl`:超限后先记一行 `...`,之后不再记) | B/sysdep/unix/log.c:312 | 用例 | daemon | daemon/logs | 旧版结果 |
| LOG-008 | 2 | 磁盘满、stderr 管道断开、`/dev/log` 不在:不阻塞、不退出 | DESIGN 1.5 | 用例 | daemon | daemon/logs | 旧版结果 |

## 12. 断链、对端重启、本机重启

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| EXC-001 | 1 | 对端进程被杀(RST):会话立即断,路由撤,重连后全量恢复 | 上层系统 | 用例 | bgp | bgp/ebgp | 旧版结果 |
| EXC-002 | 1 | 对端静默消失(丢包):按 hold time 断开;`Received`/`Error: Hold timer expired` | 上层系统 | 用例 | bgp | bgp/faults | 旧版结果 |
| EXC-003 | 1 | 接口 down/up、改地址、删接口再建同名 | 上层系统 | 用例 | sys, bgp, ospf | ospf/change | 旧版结果 |
| EXC-004 | 1 | 本机进程崩溃重启:会话重建、路由对账、与崩溃前一致 | DESIGN 5.4 | 用例 | daemon | bgp/faults | 旧版结果 |
| EXC-005 | 2 | 一条内部链路断:OSPF 改道,iBGP 下一跳随之更新,会话不断(hold 内) | 上层系统 | 用例:三节点环 | ospf, rib, bgp | cond/announce4 | 旧版结果 |
| EXC-006 | 2 | 长时间抖动(每 2 秒断一次,持续 10 分钟)后状态正确、内存不涨 | DESIGN 1.5 | 用例 | 全部 | load/flapping(官方未跑通) | 未测 |
| EXC-007 | 2 | 对端发乱码、超长报文、半个报文后停住:断会话,进程不受影响 | DESIGN 8 | 用例 + 模糊测试 | bgp, ospf, bfd, rpki | bgp/garbage | 旧版结果 |
| EXC-008 | 3 | 上层系统自己的集成实验在换成 rbird 后结果不变 | 上层系统 | 里程碑 3 | 全部 | — | 未测 |
| EXC-009 | 2 | 系统时钟跳变(前跳、后跳):计时器不受影响 | B/lib/timer.c(单调时钟) | 用例:独立时间命名空间 | daemon | daemon/clock | 旧版结果 |

## 13. 过载与内存保护(DESIGN 第 5 节)

bird 没有对应功能;这里没有"标准答案",按 DESIGN 的文字验收。

**内存和谁比(协调方 12-25 定):** 没有另写的,一律和同一场里的官方比,倍数见 OVL-018;峰值比峰值,停稳后的常驻比停稳后的常驻。比自己上一版或没改的那份涨了,记作已知退步,查清来由、排期去修,但不单独挡收。

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| OVL-001 | 4 | BFD、OSPF hello、keepalive 永远先发:全表收敛 + CPU 被抢占时邻居不掉 | DESIGN 5.1、5.6 | 限 CPU 的 cgroup + 抢占程序 | daemon, bfd, ospf | load/bfdbusy(官方未跑通) | 未测 |
| OVL-002 | 4 | 撤销与下一跳失效先于新增处理 | DESIGN 5.1 | 用例:积压时量撤销延迟 | rib, bgp | daemon/withdraw_prio.only(专有) | 未测 |
| OVL-003 | 4 | 过载时控制口仍可用(见 CMD-080…082) | DESIGN 5.1 | 压力用例 | cli | — | 待核 |
| OVL-004 | 4 | 内存上限取 配置 / cgroup `memory.max` / 物理内存比例 的最小;PSI 与换页计入 | DESIGN 5.2 | 用例:三种来源各一 | daemon | daemon/memlimit.only(专有) | 未测 |
| OVL-005 | 4 | CPU 压力看排队时延,不看使用率:跑满但不排队不算过载 | DESIGN 5.2 | 用例 | daemon | — | 未测 |
| OVL-006 | 4 | 四级:升级立即、降级有延时,不来回跳 | DESIGN 5.2 | 单元测试 + 用例 | daemon | — | 未测 |
| OVL-007 | 4 | "偏高":完整下发 / 重载 / 大查询改成小步慢走,**不完全停**(压力长期偏高时新会话也要能收到路由);归还空闲内存 | DESIGN 5.3 | 用例:一直压在偏高,新建会话最终收全 | daemon, rib | daemon/elevated.only(专有) | 未测 |
| OVL-008 | 4 | "高":每个会话减速。**判据(12-24 协调者改,按效果判)**:发得猛的会话读速降到限速值以内;同时在场的少量更新会话,从收到到下发的时延不超过没压力时的 1.5 倍和 1 秒中较大的那个;全部会话保活不掉。另加一场 20 个以上会话同时猛灌:总用量停在上限内、不被杀,这场不过就按原文字面做改动。备注,原文:"逐会话减速,路由多的先减,keepalive 不受影响,对方不因保持时间断开" | DESIGN 5.3;12-24 协调者改判据 | 用例:三样都写成数判;反证:关掉限速,同场必须判不过 | bgp | load/high.only(专有) | 不一致 |
| OVL-009 | 4 | **任何内存级别,缺省都不拒收、不丢弃、不断会话**;告急只放慢读取,保底速率足够及时处理 keepalive 与撤销。撤销优先只能跨前缀:同一前缀严格按收到的先后处理,"撤销后马上重发"最后必须在表里。拒收新前缀、丢弃、断会话三种动作各有开关,缺省关;打开时日志和 `show status` 写明"表不完整" | 协调方定(业主要求一条都不能丢) | `load/stress.py --squeeze`:逐前缀与对端最后发出的比 | conf, bgp, rib | — | 待核 |
| OVL-010 | 4 | 手工打开丢弃后:只丢 eBGP 收到的,不断会话,不撤我方宣告;没有别的去路就不丢 | DESIGN 5.3、5.5 | 用例 | bgp, rib | — | 未测 |
| OVL-011 | 4 | 有路由因保护动作没进表的,恢复后自动向对端请求重发,直到逐前缀补齐,与没有压力时一致;对端不支持刷新的要一直显示"表不完整" | DESIGN 5.3;协调方定 | 用例:逐条对照 | bgp, rib | load/refused.only(专有) | 旧版结果 |
| OVL-012 | 4 | 升降级、丢弃、恢复都有日志,并有命令可查;新增命令不影响原有命令的输出 | DESIGN 5.3 | 用例 | cli | load/refused.only(专有) | 不一致 |
| OVL-013 | 4 | 慢启动次序:接口、OSPF、BFD → iBGP → eBGP 逐个 | DESIGN 5.4 | 用例:日志次序 | daemon | — | 待核 |
| OVL-014 | 4 | 10 分钟内异常退出 3 次进入保守模式,稳定后自动恢复 | DESIGN 5.4 | 用例 | daemon | daemon/conserve.only(专有)<br>daemon/conserve_feed.only(专有)<br>daemon/conserve_unit.only(专有) | 不一致 |
| OVL-015 | 4 | 所有队列有上限;对端长度字段先校验再分配 | DESIGN 5.5 | 代码审查 + 模糊测试 | 全部 | bgp/garbage | 不一致 |
| OVL-016 | 4 | 阈值只在 `rbird.limits` 或命令行;没有该文件时用默认值;bird 配置语法不扩展 | DESIGN 5.5 | 用例 | conf, daemon | daemon/limits.only(专有) | 旧版结果 |
| OVL-017 | 4 | 全表 + 对端猛发 + 抢内存抢 CPU:不被杀、邻居不掉、会话不断、宣告不变、压力消失后补全 | DESIGN 5.6 | 综合压力用例 | 全部 | — | 待核 |
| OVL-018 | 4 | **空闲 CPU 按合计判(业主 12-26 12:08 认可):平时加定期扫内核表,折成 600 秒,不高于同场官方;单看平时的那部分另立 OVL-052,不挡铺开。** **分两级(业主 12-24 同意):第一台换装,各档位、各核数的 CPU 时间(不挂 perf)和周期(挂 perf)都 ≤ 官方 1.0 倍,常驻内存 ≤ 1.0 倍(含限内存、很多会话同时猛灌);全网铺开之前,仍要达到下面的原线(CPU ≤ 0.9、内存 ≤ 0.4)。**原文:全表常驻内存低于 bird 2.17.5(目标少三成);空闲 CPU 接近 0;1–2 核机器不比 bird 慢;以下按 1、2、4 核各自判定(8 核只作参考);**CPU 低于官方:** 全表在位时同场景比,各档都要过:空闲,CPU 秒与周期都不高于官方;每秒 30、80、500 条零散更新三档,CPU 秒与周期都 ≤ 官方 0.9 倍,两样都判,另加用户态指令 ≤ 0.85 倍(附加条件,光过这一样不算过)。周期含用户态与内核态;2000 条只列出作参考。只认同一台独占机器上交替跑或同场跑出的数。**CPU 秒的量法(12-24 协调者定,在 PGO 正式数出来之前,之后不改):以不挂硬件计数工具(perf)那段每条变化的 CPU 时间为准**,门仍是 0.9 倍,因为真机上没有 perf;挂着量的照报,旧正式数保留并注明"挂 perf 量的",不换算。备注:小表试量里这个改法对攒批开的那份更不利(0.92 → 0.96 倍),不是为了过线。周期只能挂着量,照判:CPU 时间(不挂 perf)和周期(挂 perf)两样都要 ≤ 0.9 倍(协调者确认)。不因绝对值小而放宽(业主要求) | DESIGN 1 | `compat/bench` | 全部 | — | 不一致 |
| OVL-019 | 4 | 模拟崩溃 / 被 OOM 杀死后:内核路由保留,重启对账(KRN-008) | DESIGN 5.4 | 用例 | daemon, sys | load/oom | 旧版结果 |
| OVL-020 | 4 | 限内存(cgroup)下全表 + 对端猛发 + 旁边程序抢内存:进程不被杀(OOM 计数为 0)。同组另有进程先被 OOM 杀时,内核会在它的内存还没从账上减掉的空当里再挑一个,组用量明显低于上限也照杀:官方、本程序都碰到过(限 1 核各 5 遍,官方 3 次、本程序 0 次,另有一遍出过 1 次),单独计数;同一核数下本程序不比官方多才算不是本程序的问题,不同核数的次数不能互相顶。限 1 核、限 2 核各自判,2 核两边各至少 10 遍有效(碰上限超过 100 次),交替跑,另报被杀后能否自己恢复 | DESIGN 5.6 | 压力用例,单独判定 | daemon, rib | — | 待核 |
| OVL-021 | 4 | 同样压力下,BFD 会话与 OSPF 邻居全程不掉(对端日志没有断开记录) | DESIGN 5.6 | 压力用例,单独判定 | bfd, ospf | — | 待核 |
| OVL-022 | 4 | 同样压力下,BGP 会话全程不断(对端看到的建立次数不变) | DESIGN 5.6 | 压力用例,单独判定 | bgp | — | 待核 |
| OVL-023 | 4 | 同样压力下,对外宣告不变:对端收到的我方前缀没有撤销、没有属性变化 | DESIGN 5.6 | 压力用例,单独判定 | bgp, rib | — | 待核 |
| OVL-024 | 4 | 压力消失后路由自动补全:与没有压力的同一套配置逐条对照一致 | DESIGN 5.6 | 压力用例,单独判定 | bgp, rib | — | 待核 |
| OVL-025 | 4 | 限 CPU(cgroup)且有程序抢占时,020–024 同样成立 | DESIGN 5.6 | 压力用例,单独判定 | 全部 | — | 待核 |
| OVL-026 | 4 | 小内存机器(总内存 2 GB,官方在跑时可用只剩约 150 MB)能完成替换与启动灌表:从启动到收敛的**峰值**内存 ≤ 官方同一时刻常驻 + 150 MB,目标不高于官方;不被 OOM 杀,会话不断,不靠换页 | 上层系统的小机器;实跑 | 整机基准放进限额 cgroup | 全部 | — | 待核 |
| OVL-027 | 4 | 核数很多(40 核)时默认设置不开出一堆闲线程:线程数有上限,空闲 CPU 与内存不随核数增长。**40 核未实测**:以 1、2、4、8 核实测加单元测试(默认不按核数开线程)为准,用到更多核的机器替换前在真机上核对线程数 | 上层系统的大机器 | 用例:不同可用核数启动,数线程 | daemon, rib | daemon/threads.only(专有) | 旧版结果 |
| OVL-028 | 4 | 只要有一条路由因保护动作没进表就看得见:按通道计数、日志、控制口都有,外部程序能据此告警;补齐后自动消失。没有缺时不得误报 | 协调方定 | 用例:打开拒收后告急再恢复,全程对照计数与实际缺的条数 | conf, cli | load/refused.only(专有) | 旧版结果 |
| OVL-029 | 4 | 内存真到上限:宁可进程被杀后重启(被杀期间内核路由原样保留,OVL-019;重启后的空档见 KRN-024),不得静默缺路由后继续运行 | 协调方定 | 用例:`load/stress.py --squeeze` 顶到上限,结局只能是逐前缀完整,或被杀后重启补齐 | daemon, rib | load/ceiling.only(专有) | 旧版结果 |
| OVL-030 | 4 | 限速的速率反复变(压力起落、会话进出引起平分变化)时,每个会话仍读得到保底的量,不因此断开;换速率不得白丢已经攒下的时间 | 协调方定 | 单元测试 `crates/bgp/tests/pair.rs` 的 `a_rate_that_keeps_changing_still_reads`(改回旧写法要失败);整机 `load/share.py`,20 个会话同时灌 | conf, bgp | — | 不一致 |
| OVL-031 | 4 | 内存上限只比稳定占用高约 4% 时,长时间持续改路由不得被 OOM 杀:一直改到属性索引真的翻倍(至少换掉 50 万份属性,或改满 10 分钟),进程没死、会话没断、最后与对端发出的逐条相同。只改十几秒、没换够份数的不算过。限速只能推迟翻倍,长期运行迟早会到。另外,换够 50 万份的途中,属性索引记账的占用一秒里最多涨 1 MB(没做索引分块的程序跳 2.5 MB,上限留的空有 9 MB 多,光看死没死分不出) | 协调方定 | `load/steady.py --churn 150 --swaps 500000`,收尾带 OOM 记录;官方同样改 150 秒以上作对照。反证:要有一份会被杀的程序,证明用例抓得到 | rib, conf | — | 待核 |
| OVL-032 | 4 | 长时间反复断线、重灌之后,程序自己没释放的内存(分配器记的已分配字节)没有持续上涨的趋势,或能证明有上限、写明上限是多少。与还没归还给系统的空闲内存分开算 | 协调方定;长跑实测 | 用例:数小时长跑,每轮静止后读已分配字节并按大小分档 | rib, bgp, daemon | — | 待核 |
| OVL-033 | 4 | 反复断线重灌之后,常驻要停在一个水平:至少 20 轮,每轮静止后取数,后 10 轮没有上升趋势(三条都过才算:斜率不到误差的 2 倍;斜率加 2 倍误差推 10 轮不超过均值的 5%;最后 5 轮不超出此前最高值 1% 以上。只有第二条没过的记判不清,加轮数);并给出最高值是官方的几倍。分配器空着没还给系统的内存单独列出(没释放的归 OVL-032) | 协调方定;长跑实测 | 用例:长跑,本程序与官方同场 | conf, daemon | — | 不一致 |
| OVL-034 | 4 | 负载级别升高时,新会话的整表下发与内核协议的首次写入可以让路,但不能慢到不合用:同场对官方,被抢 CPU 或限内存触发 Elevated、High 时,100 万条从会话建立到对端收齐、到内核写齐(整张表写完)≤ 官方的 1.5 倍;Critical 时必须一直在前进、有写明的上限,而且会话不断。排队只高一瞬,不得让整次下发慢 2 秒以上 | 验收方定;读代码发现 | 用例:用真实的抢占和限内存触发各级别,日志核对级别确实升过,记对端收齐与内核写齐 | rib, sys | — | 待核 |
| OVL-035 | 4 | 分片收件箱同时限总字节(消息加它带的属性),满了照旧停读该会话;不得只限条数 | 协调方定(12-25);读代码查出 | 用例:对端每条都带一份大属性时,收件箱占的字节不超过上限;会话不断、最后逐条收齐 | rib | — | 未测 |
| OVL-036 | 4 | 发给解析线程的"盖住下一跳的前缀变了",同一前缀合并成一条 | 协调方定(12-25);读代码查出 | 用例:解析线程抢不到 CPU 时让同一批前缀来回抖,排队条数不随抖动次数涨;最后下一跳都对 | rib | — | 未测 |
| OVL-037 | 4 | 等改动生效的线程,每个控制口连接最多一个 | 协调方定(12-25);读代码查出 | 用例:一个连接反复改了就查,线程数不涨;应答与官方相同 | rib | — | 未测 |
| OVL-038 | 4 | `show route export table` 分批拷出,不得一次拷整张表 | 协调方定(12-25);读代码查出 | 用例:全表时查询途中多占的内存有上限;内容与官方逐条相同;途中别的命令、会话不受影响 | rib | — | 未测 |
| OVL-039 | 4 | BFD 会话请求的队列有上限或合并,BFD 线程停住时不随请求次数一直涨 | 协调方定(12-25);读代码查出 | 用例:停住 BFD 线程,让对端反复触发请求,排队条数不超过上限;恢复后会话都对 | bfd | — | 未测 |
| OVL-040 | 4 | 另几处没有上限的队列加上限或撤掉过期的登记:OSPF 待发报文里的泛洪、重传、确认(邻居一批灌进大量新 LSA 时按条转给其余每条链路;先灌满大 LSA 又一直不确认时,每个邻居每个重传周期约多 8 MB,手算)、反复重启 OSPF 实例时派给计算线程的活、等 OSPF 算完的登记(客户端断开后要撤)、辅助线程的暂存 | 协调方定(12-25);读代码查出 | 用例:计算线程停住时反复重启实例、反复断开等待的客户端,数目不涨;一个邻居一批灌进几十 MB 新 LSA,七条链路,待发字节停在上限,最后各邻居的库齐;灌满之后一直不确认,待发字节同样停在上限,别的邻居不受影响 | ospf, daemon | — | 未测 |
| OVL-041 | 4 | 会话发送队列的余量要扣掉等着撤销的条数;对端不收时,取进来的条数停在上限附近,没取走的留在路由表里按前缀合并,一条不丢 | 协调方定(12-25);读代码查出(官方也没有上限) | 用例:对端停读,全表撤一遍、前缀不断换新各一次,看条数停在上限;恢复收后与对照逐条相同;一次撤销超过 20 万条时,正常对端收齐的用时不比改前慢 | bgp | — | 未测 |
| OVL-042 | 4 | 会话停读期间(分片忙、限速)对端复位连接,收发线程不得空转:停读的连接收到出错或挂断事件,先不再登记,恢复读时再处理 | 读代码查出(12-25);不登记读时出错与挂断事件照样上报 | 用例:停读时让对端复位,量收发线程的 CPU 时间,与没有复位时相当;恢复读之后会话照常判断开、别的会话不受影响 | bgp | — | 未测 |
| OVL-043 | 4 | `rbird.limits` 的 `mode` 可写 `lean`、`balanced`、`performance`、`auto`;不写即 `balanced`,参数与没有模式时相同;写错或写两遍报行号并拒绝启动 | 业主提(12-25);协调方定 | 用例 + 单元测试 | conf, daemon | — | 未测 |
| OVL-044 | 4 | 单项手写的设置优先于模式,与行的先后无关;保守模式叠在上面,每项取更紧的;恢复后回到模式的值 | 业主提(12-25);协调方定 | 用例:单元测试逐项;保守模式整机一次 | daemon | — | 未测 |
| OVL-045 | 4 | `auto` 按可用核数(含各级 CPU 配额)和内存上限选,界线见 `modules/run-modes.md`;读不到时按没有配额并写明;没开放的模式不选 | 业主提(12-25);协调方定 | 用例:单元测试喂各种规格;整机用 cgroup 设 1、2、4 核和 2、4、8 GB | daemon, sys | — | 未测 |
| OVL-046 | 4 | 启动日志、`show status load`、另加的命令行选项写明用了哪种、为什么、每项的值和来源;官方已有命令的输出不变 | 业主提(12-25);协调方定 | 用例 | daemon, cli | — | 未测 |
| OVL-047 | 4 | 运行中不换模式:`configure`、SIGHUP、压力与配额变化都不换;重启会选另一种时只显示 | 业主提(12-25);协调方定 | 用例:运行中改配额,线程数与各项值不变 | daemon | — | 未测 |
| OVL-048 | 4 | 三种模式的内容与次序都与官方相同(`modules/run-modes.md` 第 5 节三样);同一套用例三种都过,不为模式放宽 | 业主提(12-25);协调方定 | 用例:指定目录的用例各跑三种,有故意改坏的一轮 | 全部 | — | 未测 |
| OVL-049 | 4 | 每种模式在对应的机器上过现有的性能线;`lean`、`performance` 还要达到`modules/run-modes.md` 第 6 节写死的门槛(内存低 10%、快 20%),否则不设 | 业主提(12-25);协调方定 | 用例:`modules/run-modes.md` 第 6、7 节的场次 | 全部 | — | 未测 |
| OVL-050 | 4 | 一阵子要用的大块内存(首次灌表时先收下的 ROA、提前生效的那一层)用完放掉之后,要还给系统,不留在进程里;归还那一下不得拖慢写全表和控制口 | 协调方定(12-25);整机实测多留约 36 MB | 用例:同一份输入对关掉提前生效的程序比停稳后的常驻,再量归还前后控制口与写内核的用时。反证:去掉归还,常驻必须见红 | rib, daemon | — | 未测 |
| OVL-051 | 4 | 分片收件箱积压过去之后,多占的内存要收回:取空后容量超过 1024 条就缩回去。现在容量只涨不收:分片卡住时控制消息不受队列上限约束,积压 6 万条时排队那块约 11.5 MB(每条 176 字节),分片恢复后也不还,重启才释放 | 协调方定(12-25);重配置 2000 轮时查出 | 用例:卡住一个分片,连着重配置攒出上万条,放开后量容量和常驻;消息一条不丢、次序不变。反证:不缩回去的程序必须见红 | rib | — | 未测 |
| OVL-052 | 4 | 平时(两次扫内核表之间、没有更新)的 CPU 不高于官方。**不挡铺开(业主 12-26 定,CPU 按合计判,见 OVL-018)** | 实跑(12-26):1.01–1.32 倍,差约每秒 0.1–0.4 毫秒,多在 BFD 线程;另有答 `show route` 时临时起的线程 | 用例:同场交替,各段不少于 300 秒;带查询和不带各一组 | bfd, daemon | — | 不一致 |

## 14. 配置提交与回退(DESIGN 第 6 节)

**替换前必须全部通过。** 除 CMT-010、011、028、052 外 bird 没有对应功能,没有"标准答案",按 DESIGN 的文字判定;这类用例只跑 rbird,不计入"官方 bird 已跑通"。

### 14.1 流程(DESIGN 6.1)

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| CMT-001 | 4 | 检查不通过就停:在跑的配置、版本记录都不变 | DESIGN 6.1 | 用例 | daemon | commit/plan.only(专有) | 旧版结果 |
| CMT-002 | 4 | 列出影响:增、删、改的协议,会重启的会话(含"入过滤器变了而对端不支持路由刷新"的),变了的过滤器。没有变化时如实说没有 | DESIGN 6.1 | 用例:每类一处改动 | daemon, conf | commit/plan.only(专有) | 旧版结果 |
| CMT-003 | 4 | 列出每个会话对外宣告的增减条数。用新过滤器对**现有路由**试算;增、删、改动的协议带来的路由不计入,并写明没有计入,**不改路由表、不发报文**。入过滤器改动的影响写"未计入",没建立的会话写"会话未建立",都不写成没有变化 | DESIGN 6.1 | 用例:与真正应用后的增减相等;试算期间对端收不到报文 | daemon, rib, bgp | commit/plan.only(专有) | 旧版结果 |
| CMT-004 | 4 | 限时内算不完时写"未算完",不得写成没有变化 | DESIGN 6.1 | 用例:大表 + 很短的时限 | daemon, rib | commit/plan.only(专有) | 旧版结果 |
| CMT-005 | 4 | 第一次确认只认 `yes`;其他输入、回车、断开连接都不应用 | DESIGN 6.1 | 用例:伪终端 | cli, daemon | commit/tty.only(专有) | 旧版结果 |
| CMT-006 | 4 | 应用后开始倒计时,默认 300 秒,可指定 | DESIGN 6.1 | 用例 | daemon | commit/plan.only(专有) | 旧版结果 |
| CMT-007 | 4 | 到时没有 `configure confirm`:自动退回应用前的版本,并写日志 | DESIGN 6.1 | 用例 | daemon | commit/plan.only(专有) | 旧版结果 |

### 14.2 两种模式(DESIGN 6.2)

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| CMT-010 | 4 | 默认是 `compat`:没有终端时 `configure` 与 bird 相同,立即应用、不等确认、不会自动退回 | DESIGN 6.2 | 对照用例 | daemon, cli | commit/compat | 旧版结果 |
| CMT-011 | 4 | `compat` 下 SIGHUP 与 bird 相同 | DESIGN 6.2 | 对照用例 | daemon | commit/compat | 旧版结果 |
| CMT-012 | 4 | `strict` 下没有终端的 `configure` 被拒绝(应答码 ≥ 8000),并提示两段式命令;配置不变 | DESIGN 6.2 | 用例 | daemon, cli | commit/strict.only(专有) | 旧版结果 |
| CMT-013 | 4 | `strict` 下 SIGHUP 被拒绝并写日志;配置不变 | DESIGN 6.2 | 用例 | daemon | commit/strict.only(专有) | 旧版结果 |
| CMT-014 | 4 | 有没有终端由客户端在请求里说明;**官方 `birdc` 不说明,即使在终端里也按脚本处理** | DESIGN 6.2 | 用例:伪终端里跑官方 birdc | daemon, cli | commit/tty.only(专有) | 旧版结果 |
| CMT-015 | 4 | rbird 自带的客户端在终端里执行 `configure`:两种模式都要两次确认 | DESIGN 6.2 | 用例:伪终端 | cli, daemon | commit/tty.only(专有) | 旧版结果 |
| CMT-016 | 4 | 模式不写进 bird 配置语法 | DESIGN 6.2 | 用例 | daemon, conf | commit/strict.only(专有) | 旧版结果 |

### 14.3 两段式命令(DESIGN 6.3)

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| CMT-020 | 4 | `configure plan ["文件"]`:只检查和列影响,返回计划编号;不应用。用官方 `birdc` 就能执行 | DESIGN 6.3 | 用例 | daemon, cli | commit/plan.only(专有) | 旧版结果 |
| CMT-021 | 4 | `configure commit <编号> [timeout N]`:应用这份计划并开始倒计时 | DESIGN 6.3 | 用例 | daemon | commit/plan.only(专有) | 旧版结果 |
| CMT-022 | 4 | `configure confirm [编号]`:编号对不上时拒绝,倒计时继续 | DESIGN 6.3 | 用例 | daemon | commit/plan.only(专有) | 旧版结果 |
| CMT-023 | 4 | `configure rollback [版本号]`:不带版本号退回上一个确认过的版本;版本号不存在时报错且配置不变 | DESIGN 6.3 | 用例 | daemon | commit/rollback.only(专有) | 旧版结果 |
| CMT-024 | 4 | `configure history`:编号、时间、来源、内容摘要、是否确认过 | DESIGN 6.3 | 用例 | daemon, cli | commit/rollback.only(专有) | 旧版结果 |
| CMT-025 | 4 | 计划绑定内容:计划之后主配置或**任何一个 include** 变了(改、删、通配目录里新增),`commit` 拒绝并要求重新计划 | DESIGN 6.3 | 用例:四种改法 | daemon, conf | commit/plan.only(专有) | 旧版结果 |
| CMT-026 | 4 | 计划绑定当时运行的版本:之后别人先提交了,`commit` 拒绝 | DESIGN 6.3 | 用例 | daemon | commit/plan.only(专有) | 旧版结果 |
| CMT-027 | 4 | 同一份计划不能提交两次;编号不存在时报错 | DESIGN 6.3 | 用例 | daemon | commit/plan.only(专有) | 旧版结果 |
| CMT-028 | 4 | bird 原有的 `configure`、`timeout`、`confirm`、`undo`、`check`、`status`、`soft`:官方 `birdc` 看到的应答(编号与文字)与 2.17.5 相同 | DESIGN 6.3 | 对照用例:单独与交叉使用 | daemon, cli | commit/compat | 旧版结果 |

### 14.4 回退(DESIGN 6.4)

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| CMT-030 | 4 | 存的是主配置与全部 include 的内容:提交后把磁盘上的文件全删掉,回退仍成功 | DESIGN 6.4 | 用例 | daemon, conf | commit/rollback.only(专有) | 旧版结果 |
| CMT-031 | 4 | 默认留 20 份;清理旧份时不得删掉当前版本和上一个确认过的版本 | DESIGN 6.4 | 用例:连续提交 25 次 | daemon | commit/rollback.only(专有) | 旧版结果 |
| CMT-032 | 4 | 存档目录 0700、文件 0600;密码不进日志,`history` 与影响清单不显示内容 | DESIGN 6.4 | 用例:搜日志与应答里的密码 | daemon | commit/rollback.only(专有) | 旧版结果 |
| CMT-033 | 4 | 回退不要求第一次确认;回退本身也留版本,可以再退回来 | DESIGN 6.4 | 用例 | daemon | commit/rollback.only(专有) | 旧版结果 |
| CMT-034 | 4 | 回退走正常的重配置:只重启真正变了的协议 | DESIGN 6.4 | 用例:其余会话的建立时间不变 | daemon | commit/rollback.only(专有) | 旧版结果 |
| CMT-035 | 4 | 运行的配置与磁盘不一致时,日志总要说明;本次运行中用过新命令、或启动时用的是存档时,`configure status`、`show status` 也说明(最后一行不变),一致后不再提示;重启后"用过新命令"不保留。**只用 bird 原有命令时应答一字不变** | DESIGN 6.4 | 用例 | daemon, cli | commit/rollback.only(专有) | 旧版结果 |
| CMT-036 | 4 | 程序不改写用户的配置文件 | DESIGN 6.4 | 用例:前后比对文件 | daemon | commit/rollback.only(专有) | 旧版结果 |
| CMT-037 | 4 | 倒计时中进程崩溃、被强杀或重启:用**上一个确认过的版本**启动,哪怕磁盘上又成了第三份内容,并写日志。没有未确认的提交时一律读磁盘(例外见 CMT-053) | DESIGN 6.4 | 用例:`kill -9` 后再起 | daemon | commit/crash.only(专有) | 旧版结果 |
| CMT-038 | 4 | 确认过的版本、`compat` 下脚本直接 `configure` 的版本,应用后很快崩溃**不算没确认**:仍用它启动,按 OVL-014 的保守模式处理 | DESIGN 6.4 | 用例:反复 `kill -9` | daemon | commit/crash.only(专有) | 待核 |

### 14.5 硬性规则(DESIGN 6.5)

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| CMT-040 | 4 | 同一时间只有一个未确认的提交;期间两段式的 `commit` 被拒绝,说明在等谁、还剩多久 | DESIGN 6.5 | 用例 | daemon | commit/plan.only(专有) | 旧版结果 |
| CMT-041 | 4 | 倒计时用单调时钟:系统时间前后跳不影响 | DESIGN 6.5 | 在临时虚拟机里验(沙箱不能改时钟) | daemon | daemon/clock | 旧版结果 |
| CMT-042 | 4 | 发起提交的连接断开后,倒计时与回退照常 | DESIGN 6.5 | 用例 | daemon | commit/plan.only(专有) | 旧版结果 |
| CMT-043 | 4 | 过载时回退不推迟 | DESIGN 6.5 | 压力用例 | daemon | — | 待核 |
| CMT-044 | 4 | 存档写不进磁盘(满、只读)时:两段式命令与 `strict` 模式拒绝,配置不变;`compat` 下 bird 原有的命令(含 `configure timeout`)照常执行、仍能 `undo`,并写错误日志 | DESIGN 6.5 | 用例:只读与写满各一 | daemon | commit/rollback.only(专有) | 旧版结果 |
| CMT-045 | 4 | 回退失败时写错误日志并继续运行,不退出进程 | DESIGN 6.5 | 用例:让旧版本里的某个套接字绑不上 | daemon | commit/rollback.only(专有) | 旧版结果 |

### 14.6 验收场景(DESIGN 6.6)

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| CMT-050 | 4 | 应用一份断掉管理通路的配置而不确认:到时自动退回,会话恢复,对外宣告与提交前逐条一致 | DESIGN 6.6 | 用例 | 全部 | commit/rollback.only(专有) | 旧版结果 |
| CMT-051 | 4 | 只改一个过滤器再回退:没有任何会话重启 | DESIGN 6.6 | 用例 | daemon, bgp | commit/rollback.only(专有) | 旧版结果 |
| CMT-052 | 4 | `compat` 下现有的脚本下发流程(检查 → 换文件 → `configure`,失败时 `undo` 或换回旧文件再 `configure`)不改就能用 | DESIGN 6.6 | 对照用例 | daemon | commit/compat | 旧版结果 |
| CMT-053 | 4 | 自动退回之后又重启:磁盘上仍是被退掉的那份内容时继续用存档并说明;磁盘内容一变就读磁盘 | DESIGN 6.4 | 用例:退回后强杀两次,再改磁盘 | daemon | commit/crash.only(专有) | 旧版结果 |
| CMT-054 | 4 | bird 的倒计时中,`configure`(或 SIGHUP)读到**写错的**配置:本次应用失败,同时**倒计时取消、旧配置丢弃**,之后 `confirm`、`undo` 都答 `Nothing to do`,不会再自动退回。`configure check` 不影响倒计时。`compat` 下照此 | B/sysdep/unix/main.c cmd_reconfig 先调 config_free_old;实跑 | 对照用例:命令与 SIGHUP 各一 | daemon | commit/compat | 旧版结果 |
| CMT-055 | 4 | **两段式提交**的倒计时中,普通 `configure`(或 SIGHUP)读到写错的配置:本次失败,倒计时**不取消**,仍可确认、回退,到时照样自动退回。与 bird 自己的 `configure timeout`(CMT-054)不同 | 主线定 | 用例:命令与 SIGHUP 各一 | daemon | commit/plan.only(专有) | 旧版结果 |
| CMT-056 | 4 | `rbird.limits` 写 `config-archive = no` 时存档目录完全不碰:没有就不建,有旧的(含未确认的标记)也不打开、不改,启动一律用磁盘上的配置;bird 原有命令的应答与官方逐字相同;两段式命令拒绝并说明原因;与 `strict` 同时写就不启动 | 协调方定(12-25):第一台必须关 | 用例:目录不存在、缺省位置、有旧存档(inotify 证明没打开过,同一目录开着启动作对照) | daemon | commit/archive.only(专有) | 未测 |
| CMT-057 | 4 | 启动日志说清用的是哪一份:用存档时写明原因、版本、时间、目录;用磁盘而最后确认的那份与它不同时同样写明;不带配置内容 | 协调方定(12-25) | 用例:两种各一,两份相同时不写 | daemon | commit/archive.only(专有) | 未测 |
| CMT-058 | 4 | 存档目录或里面的文件不是运行它的用户自己的,或是符号链接:不写,记错误日志,属主、权限、内容原样留着;bird 原有的命令照常。属主按换用户(`-u`)之后的身份判,自己建的不得判成别人的 | 协调方定(12-25) | 用例:目录属主、文件属主、符号链接各一;带 `-u` 连着启动两次 | daemon, sys | commit/archive.only(专有) | 未测 |

## 15. 里程碑 6:bird 2.17.5 有而上层系统没用到的功能

由脚本从手册、语法文件、过滤器指令表机械提取后减去上面各节已覆盖的,不凭印象。没做之前配置里遇到一律明确报错(CFG-014)。同一选项在 1–14 节已有条目的不再列。

### 15.1 手册(doc/bird.sgml)列出而上层系统没用到的选项

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| M6-opt-debug-channels | 6 | `debug channels all\|off\|{ states\|routes\|filters\|events [, ...] }` | B/doc/bird.sgml:592 | 用例 | conf, daemon | — | 未测 |
| M6-opt-debug-tables | 6 | `debug tables all\|off\|{ states\|routes\|filters\|events [, ...] }` | B/doc/bird.sgml:597 | 用例 | conf, daemon | — | 未测 |
| M6-opt-debug-commands | 6 | `debug commands number` | B/doc/bird.sgml:602 | 用例 | conf, daemon | — | 未测 |
| M6-opt-debug-latency | 6 | `debug latency switch` | B/doc/bird.sgml:607 | 用例 | conf, daemon | — | 未测 |
| M6-opt-debug-latency-limit | 6 | `debug latency limit time` | B/doc/bird.sgml:611 | 用例 | conf, daemon | — | 未测 |
| M6-opt-watchdog-warn | 6 | `watchdog warning time` | B/doc/bird.sgml:615 | 用例 | conf, daemon | — | 未测 |
| M6-opt-watchdog-timeout | 6 | `watchdog timeout time` | B/doc/bird.sgml:619 | 用例 | conf, daemon | — | 未测 |
| M6-opt-mrtdump | 6 | `mrtdump "filename"` | B/doc/bird.sgml:624 | 用例 | conf, daemon | mrt/dump | 旧版结果 |
| M6-opt-mrtdump-protocols | 6 | `mrtdump protocols all\|off\|{ states\|messages [, ...] }` | B/doc/bird.sgml:628 | 用例 | conf, daemon | mrt/dump | 旧版结果 |
| M6-opt-template | 6 | `template rip\|ospf\|bgp\|... [name [from name2]] { protocol options }` | B/doc/bird.sgml:648 | 用例 | conf, daemon | — | 未测 |
| M6-opt-attribute | 6 | `attribute type name` | B/doc/bird.sgml:663 | 用例 | conf, daemon | — | 未测 |
| M6-opt-router-id-from | 6 | `router id from [-] [ "mask" ] [ prefix ] [, ...]` | B/doc/bird.sgml:673 | 用例 | conf, daemon | — | 未测 |
| M6-opt-hostname | 6 | `hostname "name"` | B/doc/bird.sgml:679 | 用例 | conf, daemon | — | 未测 |
| M6-opt-graceful-restart | 6 | `graceful restart wait number` | B/doc/bird.sgml:682 | 用例 | conf, daemon | — | 未测 |
| M6-opt-mpls-domain | 6 | `mpls domain name [ { option; [...] } ]` | B/doc/bird.sgml:722 | 用例 | conf, daemon | — | 未测 |
| M6-table-debug | 6 | `debug all\|off\|{ states\|routes\|filters [, ...] }` | B/doc/bird.sgml:742 | 用例 | rib | — | 未测 |
| M6-rtable-sorted | 6 | `sorted switch` | B/doc/bird.sgml:748 | 用例 | rib | — | 未测 |
| M6-rtable-trie | 6 | `trie switch` | B/doc/bird.sgml:763 | 用例 | rib | — | 未测 |
| M6-rtable-min-settle-time | 6 | `min settle time time` | B/doc/bird.sgml:778 | 用例 | rib | — | 未测 |
| M6-rtable-max-settle-time | 6 | `max settle time time` | B/doc/bird.sgml:784 | 用例 | rib | — | 未测 |
| M6-rtable-gc-threshold | 6 | `gc threshold number` | B/doc/bird.sgml:792 | 用例 | rib | — | 未测 |
| M6-rtable-gc-period | 6 | `gc period time` | B/doc/bird.sgml:796 | 用例 | rib | — | 未测 |
| M6-proto-mrtdump | 6 | `mrtdump all\|off\|{ states\|messages [, ...] }` | B/doc/bird.sgml:841 | 用例 | conf, rib | mrt/dump | 旧版结果 |
| M6-proto-router-id | 6 | `router id number \| IPv4 address` | B/doc/bird.sgml:851 | 用例 | conf, rib | — | 未测 |
| M6-proto-hostname | 6 | `hostname "name"` | B/doc/bird.sgml:855 | 用例 | conf, rib | — | 未测 |
| M6-proto-vrf | 6 | `vrf "text"\|default` | B/doc/bird.sgml:863 | 用例 | conf, rib | — | 未测 |
| M6-proto-tx-class | 6 | `tx class\|dscp number` | B/doc/bird.sgml:935 | 用例 | conf, rib | — | 未测 |
| M6-proto-tx-priority | 6 | `tx priority number` | B/doc/bird.sgml:944 | 用例 | conf, rib | — | 未测 |
| M6-proto-pass-id | 6 | `id number` | B/doc/bird.sgml:968 | 用例 | conf, rib | — | 未测 |
| M6-proto-pass-gen-from | 6 | `generate from "time"` | B/doc/bird.sgml:976 | 用例 | conf, rib | — | 未测 |
| M6-proto-pass-gen-to | 6 | `generate to "time"` | B/doc/bird.sgml:980 | 用例 | conf, rib | — | 未测 |
| M6-proto-pass-accept-from | 6 | `accept from "time"` | B/doc/bird.sgml:983 | 用例 | conf, rib | — | 未测 |
| M6-proto-pass-accept-to | 6 | `accept to "time"` | B/doc/bird.sgml:986 | 用例 | conf, rib | — | 未测 |
| M6-proto-pass-from | 6 | `from "time"` | B/doc/bird.sgml:989 | 用例 | conf, rib | — | 未测 |
| M6-proto-pass-to | 6 | `to "time"` | B/doc/bird.sgml:992 | 用例 | conf, rib | — | 未测 |
| M6-proto-pass-algorithm | 6 | `algorithm ( keyed md5 \| keyed sha1 \| hmac sha1 \| hmac sha256 \| hmac sha384 \| hmac sha` | B/doc/bird.sgml:995 | 用例 | conf, rib | — | 未测 |
| M6-channel-debug | 6 | `debug all\|off\|{ states\|routes\|filters [, ...] }` | B/doc/bird.sgml:1014 | 用例 | conf, rib | — | 未测 |
| M6-proto-import-keep-filtered | 6 | `import keep filtered switch` | B/doc/bird.sgml:1043 | 用例 | conf, rib | — | 未测 |
| M6-proto-receive-limit | 6 | `receive limit [number \| off ] [action warn \| block \| restart \| disable]` | B/doc/bird.sgml:1073 | 用例 | conf, rib | bgp/limitreset(官方未跑通) | 未测 |
| M6-proto-export-limit | 6 | `export limit [ number \| off ] [action warn \| block \| restart \| disable]` | B/doc/bird.sgml:1083 | 用例 | conf, rib | bgp/limitreset(官方未跑通) | 未测 |
| M6-mpls-domain-label-range | 6 | `label range name { start number; length number; [...] }` | B/doc/bird.sgml:1157 | 用例 | rib | — | 未测 |
| M6-mpls-channel-domain | 6 | `domain name` | B/doc/bird.sgml:1172 | 用例 | rib | — | 未测 |
| M6-mpls-channel-label-range | 6 | `label range name` | B/doc/bird.sgml:1176 | 用例 | rib | — | 未测 |
| M6-mpls-channel-label-policy | 6 | `label policy static\|prefix\|aggregate\|vrf` | B/doc/bird.sgml:1180 | 用例 | rib | — | 未测 |
| M6-cli-show-rip-interfaces | 6 | `show rip interfaces [name] ["interface"]` | B/doc/bird.sgml:1325 | 用例 | cli | — | 未测 |
| M6-cli-show-rip-neighbors | 6 | `show rip neighbors [name] ["interface"]` | B/doc/bird.sgml:1328 | 用例 | cli | — | 未测 |
| M6-cli-mrt-dump | 6 | `mrt dump table name\|"pattern" to "filename" [filter f\|where c]` | B/doc/bird.sgml:1394 | 用例 | cli | mrt/dump | 旧版结果 |
| M6-cli-dump | 6 | `dump resources\|sockets\|ao keys\|events\|interfaces\|neighbors\|attributes\|routes\|proto` | B/doc/bird.sgml:1476 | 用例 | cli | — | 未测 |
| M6-type-quad | 6 | `quad` | B/doc/bird.sgml:1617 | 用例 | filter | — | 未测 |
| M6-type-bytestring | 6 | `bytestring` | B/doc/bird.sgml:1632 | 用例 | filter | — | 未测 |
| M6-type-rd | 6 | `rd` | B/doc/bird.sgml:1702 | 用例 | filter | — | 未测 |
| M6-type-ec | 6 | `ec` | B/doc/bird.sgml:1707 | 用例 | filter | — | 未测 |
| M6-type-eclist | 6 | `eclist` | B/doc/bird.sgml:1911 | 用例 | filter | — | 未测 |
| M6-rta-scope | 6 | `enum scope` | B/doc/bird.sgml:2096 | 用例 | filter | — | 未测 |
| M6-rta-from | 6 | `ip from` | B/doc/bird.sgml:2108 | 用例 | filter | — | 未测 |
| M6-rta-ifindex | 6 | `int ifindex` | B/doc/bird.sgml:2141 | 用例 | filter | — | 未测 |
| M6-rta-onlink | 6 | `bool onlink` | B/doc/bird.sgml:2147 | 用例 | filter | — | 未测 |
| M6-rta-weight | 6 | `int weight` | B/doc/bird.sgml:2155 | 用例 | filter | — | 未测 |
| M6-rta-gw-mpls | 6 | `int gw_mpls` | B/doc/bird.sgml:2164 | 用例 | filter | — | 未测 |
| M6-rta-mpls-label | 6 | `int mpls_label` | B/doc/bird.sgml:2179 | 用例 | filter | — | 未测 |
| M6-rta-mpls-policy | 6 | `enum mpls_policy` | B/doc/bird.sgml:2185 | 用例 | filter | — | 未测 |
| M6-rta-mpls-class | 6 | `int mpls_class` | B/doc/bird.sgml:2195 | 用例 | filter | — | 未测 |
| M6-print | 6 | `print\|printn expr [, expr...]` | B/doc/bird.sgml:2223 | 用例 | filter | — | 未测 |
| M6-aggregator-table | 6 | `table table` | B/doc/bird.sgml:2247 | 用例 | M6 协议 | — | 未测 |
| M6-aggregator-export | 6 | `export ...` | B/doc/bird.sgml:2250 | 用例 | M6 协议 | — | 未测 |
| M6-aggregator-rule | 6 | `aggregate on expr \| attribute [, ...]` | B/doc/bird.sgml:2253 | 用例 | M6 协议 | — | 未测 |
| M6-aggregation-merge | 6 | `merge by { filter code }` | B/doc/bird.sgml:2261 | 用例 | M6 协议 | — | 未测 |
| M6-aggregator-import | 6 | `import ...` | B/doc/bird.sgml:2267 | 用例 | M6 协议 | — | 未测 |
| M6-aggregator-peer-table | 6 | `peer table table` | B/doc/bird.sgml:2270 | 用例 | M6 协议 | — | 未测 |
| M6-babel-channel | 6 | `ipv4 \| ipv6 [sadr] channel config` | B/doc/bird.sgml:2372 | 用例 | M6 协议 | — | 未测 |
| M6-babel-random-router-id | 6 | `randomize router id switch` | B/doc/bird.sgml:2375 | 用例 | M6 协议 | — | 未测 |
| M6-babel-type | 6 | `type wired\|wireless\|tunnel` | B/doc/bird.sgml:2384 | 用例 | M6 协议 | — | 未测 |
| M6-babel-rxcost | 6 | `rxcost number` | B/doc/bird.sgml:2395 | 用例 | M6 协议 | — | 未测 |
| M6-babel-limit | 6 | `limit number` | B/doc/bird.sgml:2404 | 用例 | M6 协议 | — | 未测 |
| M6-babel-hello | 6 | `hello interval time s\|ms` | B/doc/bird.sgml:2412 | 用例 | M6 协议 | — | 未测 |
| M6-babel-update | 6 | `update interval time s\|ms` | B/doc/bird.sgml:2416 | 用例 | M6 协议 | — | 未测 |
| M6-babel-port | 6 | `port number` | B/doc/bird.sgml:2420 | 用例 | M6 协议 | — | 未测 |
| M6-babel-tx-class | 6 | `tx class\|dscp\|priority number` | B/doc/bird.sgml:2424 | 用例 | M6 协议 | — | 未测 |
| M6-babel-rx-buffer | 6 | `rx buffer number` | B/doc/bird.sgml:2429 | 用例 | M6 协议 | — | 未测 |
| M6-babel-tx-length | 6 | `tx length number` | B/doc/bird.sgml:2435 | 用例 | M6 协议 | — | 未测 |
| M6-babel-check-link | 6 | `check link switch` | B/doc/bird.sgml:2441 | 用例 | M6 协议 | — | 未测 |
| M6-babel-next-hop-ipv4 | 6 | `next hop ipv4 address` | B/doc/bird.sgml:2449 | 用例 | M6 协议 | — | 未测 |
| M6-babel-next-hop-ipv6 | 6 | `next hop ipv6 address` | B/doc/bird.sgml:2453 | 用例 | M6 协议 | — | 未测 |
| M6-babel-next-hop-prefer | 6 | `next hop prefer native\|ipv6` | B/doc/bird.sgml:2459 | 用例 | M6 协议 | — | 未测 |
| M6-babel-extended-next-hop | 6 | `extended next hop switch` | B/doc/bird.sgml:2467 | 用例 | M6 协议 | — | 未测 |
| M6-babel-rtt-cost | 6 | `rtt cost number` | B/doc/bird.sgml:2473 | 用例 | M6 协议 | — | 未测 |
| M6-babel-rtt-min | 6 | `rtt min time s\|ms` | B/doc/bird.sgml:2486 | 用例 | M6 协议 | — | 未测 |
| M6-babel-rtt-max | 6 | `rtt max time s\|ms` | B/doc/bird.sgml:2490 | 用例 | M6 协议 | — | 未测 |
| M6-babel-rtt-decay | 6 | `rtt decay number` | B/doc/bird.sgml:2494 | 用例 | M6 协议 | — | 未测 |
| M6-babel-send-timestamps | 6 | `send timestamps switch` | B/doc/bird.sgml:2499 | 用例 | M6 协议 | — | 未测 |
| M6-babel-authentication | 6 | `authentication none\|mac [permissive]` | B/doc/bird.sgml:2504 | 用例 | M6 协议 | — | 未测 |
| M6-babel-password | 6 | `password "text"` | B/doc/bird.sgml:2515 | 用例 | M6 协议 | — | 未测 |
| M6-bfd-accept | 6 | `accept [ipv4\|ipv6] [direct\|multihop]` | B/doc/bird.sgml:2668 | 用例 | bfd | — | 未测 |
| M6-bfd-strict-bind | 6 | `strict bind switch` | B/doc/bird.sgml:2676 | 用例 | bfd | — | 未测 |
| M6-bfd-zero-udp6-checksum-rx | 6 | `zero udp6 checksum rx switch` | B/doc/bird.sgml:2683 | 用例 | bfd | — | 未测 |
| M6-bfd-multihop | 6 | `multihop { options }` | B/doc/bird.sgml:2700 | 用例 | bfd | — | 未测 |
| M6-bfd-neighbor | 6 | `neighbor ip [dev "interface"] [local ip] [multihop switch]` | B/doc/bird.sgml:2706 | 用例 | bfd | — | 未测 |
| M6-bfd-interval | 6 | `interval time` | B/doc/bird.sgml:2721 | 用例 | bfd | — | 未测 |
| M6-bfd-idle-tx-interval | 6 | `idle tx interval time` | B/doc/bird.sgml:2740 | 用例 | bfd | — | 未测 |
| M6-bfd-passive | 6 | `passive switch` | B/doc/bird.sgml:2755 | 用例 | bfd | — | 未测 |
| M6-bfd-authentication-none | 6 | `authentication none` | B/doc/bird.sgml:2761 | 用例 | bfd | — | 未测 |
| M6-bfd-authentication-simple | 6 | `authentication simple` | B/doc/bird.sgml:2764 | 用例 | bfd | — | 未测 |
| M6-bfd-authentication-keyed | 6 | `authentication [meticulous] keyed md5\|sha1` | B/doc/bird.sgml:2768 | 用例 | bfd | — | 未测 |
| M6-bfd-password | 6 | `password "text"` | B/doc/bird.sgml:2780 | 用例 | bfd | — | 未测 |
| M6-bgp-dynamic-name | 6 | `dynamic name "text"` | B/doc/bird.sgml:3100 | 用例 | bgp | bgp/dynamic | 旧版结果 |
| M6-bgp-dynamic-name-digits | 6 | `dynamic name digits number` | B/doc/bird.sgml:3105 | 用例 | bgp | bgp/dynamic | 旧版结果 |
| M6-bgp-free-bind | 6 | `free bind switch` | B/doc/bird.sgml:3120 | 用例 | bgp | — | 未测 |
| M6-bgp-check-link | 6 | `check link switch` | B/doc/bird.sgml:3126 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-bfd | 6 | `bfd switch\|graceful\| { options }` | B/doc/bird.sgml:3133 | 用例 | bgp | — | 未测 |
| M6-bgp-ttl-security | 6 | `ttl security switch` | B/doc/bird.sgml:3146 | 用例 | bgp | — | 未测 |
| M6-bgp-setkey | 6 | `setkey switch` | B/doc/bird.sgml:3173 | 用例 | bgp | — | 未测 |
| M6-bgp-keys | 6 | `keys { key { [...] }; [...] }` | B/doc/bird.sgml:3184 | 用例 | bgp | — | 未测 |
| M6-bgp-confederation | 6 | `confederation number` | B/doc/bird.sgml:3237 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-confederation-member | 6 | `confederation member switch` | B/doc/bird.sgml:3246 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-rr-cluster-id | 6 | `rr cluster id number \| IPv4 address` | B/doc/bird.sgml:3256 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-allow-local-pref | 6 | `allow bgp_local_pref switch` | B/doc/bird.sgml:3274 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-allow-med | 6 | `allow bgp_med switch` | B/doc/bird.sgml:3282 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-allow-as-sets | 6 | `allow as sets switch` | B/doc/bird.sgml:3298 | 用例 | bgp | — | 未测 |
| M6-bgp-enforce-first-as | 6 | `enforce first as switch` | B/doc/bird.sgml:3308 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-enable-route-refresh | 6 | `enable route refresh switch` | B/doc/bird.sgml:3317 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-require-route-refresh | 6 | `require route refresh switch` | B/doc/bird.sgml:3329 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-enable-enhanced-route-refresh | 6 | `enable enhanced route refresh switch` | B/doc/bird.sgml:3334 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-require-enhanced-route-refresh | 6 | `require enhanced route refresh switch` | B/doc/bird.sgml:3341 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-graceful-restart-time | 6 | `graceful restart time number` | B/doc/bird.sgml:3360 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-min-graceful-restart-time | 6 | `min graceful restart time number` | B/doc/bird.sgml:3366 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-max-graceful-restart-time | 6 | `max graceful restart time number` | B/doc/bird.sgml:3371 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-require-graceful-restart | 6 | `require graceful restart switch` | B/doc/bird.sgml:3376 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-long-lived-graceful-restart | 6 | `long lived graceful restart switch\|aware` | B/doc/bird.sgml:3381 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-long-lived-stale-time | 6 | `long lived stale time number` | B/doc/bird.sgml:3393 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-min-long-lived-stale-time | 6 | `min long lived stale time number` | B/doc/bird.sgml:3400 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-max-long-lived-stale-time | 6 | `max long lived stale time number` | B/doc/bird.sgml:3405 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-require-long-lived-graceful-restart | 6 | `require long lived graceful restart switch` | B/doc/bird.sgml:3410 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-enable-as4 | 6 | `enable as4 switch` | B/doc/bird.sgml:3426 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-require-as4 | 6 | `require as4 switch` | B/doc/bird.sgml:3434 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-enable-extended-messages | 6 | `enable extended messages switch` | B/doc/bird.sgml:3439 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-require-extended-messages | 6 | `require extended messages switch` | B/doc/bird.sgml:3444 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-capabilities | 6 | `capabilities switch` | B/doc/bird.sgml:3449 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-advertise-hostname | 6 | `advertise hostname switch` | B/doc/bird.sgml:3457 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-require-hostname | 6 | `require hostname switch` | B/doc/bird.sgml:3460 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-disable-after-error | 6 | `disable after error switch` | B/doc/bird.sgml:3464 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-disable-after-cease | 6 | `disable after cease switch\|set-of-flags` | B/doc/bird.sgml:3469 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-min-hold-time | 6 | `min hold time number` | B/doc/bird.sgml:3490 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-startup-hold-time | 6 | `startup hold time number` | B/doc/bird.sgml:3495 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-min-keepalive-time | 6 | `min keepalive time number` | B/doc/bird.sgml:3505 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-send-hold-time | 6 | `send hold time number` | B/doc/bird.sgml:3510 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-connect-delay-time | 6 | `connect delay time number` | B/doc/bird.sgml:3526 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-path-metric | 6 | `path metric switch` | B/doc/bird.sgml:3546 | 用例 | bgp | — | 未测 |
| M6-bgp-med-metric | 6 | `med metric switch` | B/doc/bird.sgml:3550 | 用例 | bgp | — | 未测 |
| M6-bgp-deterministic-med | 6 | `deterministic med switch` | B/doc/bird.sgml:3558 | 用例 | bgp | — | 未测 |
| M6-bgp-igp-metric | 6 | `igp metric switch` | B/doc/bird.sgml:3573 | 用例 | bgp | — | 未测 |
| M6-bgp-prefer-older | 6 | `prefer older switch` | B/doc/bird.sgml:3577 | 用例 | bgp | — | 未测 |
| M6-bgp-default-med | 6 | `default bgp_med number` | B/doc/bird.sgml:3582 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-default-local-pref | 6 | `default bgp_local_pref number` | B/doc/bird.sgml:3586 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-local-role | 6 | `local role role-name` | B/doc/bird.sgml:3593 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-require-roles | 6 | `require roles switch` | B/doc/bird.sgml:3610 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-mandatory | 6 | `mandatory switch` | B/doc/bird.sgml:3664 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-next-hop-address | 6 | `next hop address ip` | B/doc/bird.sgml:3691 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-next-hop-prefer | 6 | `next hop prefer global` | B/doc/bird.sgml:3697 | 用例 | bgp | — | 未测 |
| M6-bgp-link-local-next-hop-format | 6 | `link local next hop format native\|single\|double` | B/doc/bird.sgml:3711 | 用例 | bgp | — | 未测 |
| M6-bgp-gateway | 6 | `gateway direct\|recursive` | B/doc/bird.sgml:3723 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-igp-table | 6 | `igp table name` | B/doc/bird.sgml:3740 | 用例 | bgp | — | 未测 |
| M6-bgp-import-table | 6 | `import table switch` | B/doc/bird.sgml:3746 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-export-table | 6 | `export table switch` | B/doc/bird.sgml:3763 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-secondary | 6 | `secondary switch` | B/doc/bird.sgml:3773 | 用例 | bgp | — | 未测 |
| M6-bgp-validate | 6 | `validate switch` | B/doc/bird.sgml:3782 | 用例 | bgp | — | 未测 |
| M6-bgp-base-table | 6 | `base table name` | B/doc/bird.sgml:3798 | 用例 | bgp | — | 未测 |
| M6-bgp-require-extended-next-hop | 6 | `require extended next hop switch` | B/doc/bird.sgml:3816 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-add-paths | 6 | `add paths switch\|rx\|tx` | B/doc/bird.sgml:3823 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-require-add-paths | 6 | `require add paths switch` | B/doc/bird.sgml:3832 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-aigp | 6 | `aigp switch\|originate` | B/doc/bird.sgml:3840 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-cost | 6 | `cost number` | B/doc/bird.sgml:3863 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-graceful-restart-c | 6 | `graceful restart switch` | B/doc/bird.sgml:3870 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-long-lived-graceful-restart-c | 6 | `long lived graceful restart switch` | B/doc/bird.sgml:3877 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-long-lived-stale-time-c | 6 | `long lived stale time number` | B/doc/bird.sgml:3884 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-min-long-lived-stale-time-c | 6 | `min long lived stale time number` | B/doc/bird.sgml:3890 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bgp-max-long-lived-stale-time-c | 6 | `max long lived stale time number` | B/doc/bird.sgml:3896 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-rta-bgp-med | 6 | `int bgp_med [O]` | B/doc/bird.sgml:4014 | 用例 | filter | — | 未测 |
| M6-rta-bgp-atomic-aggr | 6 | `void bgp_atomic_aggr [O]` | B/doc/bird.sgml:4038 | 用例 | filter | — | 未测 |
| M6-rta-bgp-aggregator | 6 | `void bgp_aggregator [O]` | B/doc/bird.sgml:4043 | 用例 | filter | — | 未测 |
| M6-rta-bgp-ext-community | 6 | `eclist bgp_ext_community [O]` | B/doc/bird.sgml:4059 | 用例 | filter | — | 未测 |
| M6-rta-bgp-originator-id | 6 | `quad bgp_originator_id [I, O]` | B/doc/bird.sgml:4074 | 用例 | filter | — | 未测 |
| M6-rta-bgp-cluster-list | 6 | `clist bgp_cluster_list [I, O]` | B/doc/bird.sgml:4079 | 用例 | filter | — | 未测 |
| M6-rta-bgp-aigp | 6 | `void bgp_aigp [O]` | B/doc/bird.sgml:4083 | 用例 | filter | — | 未测 |
| M6-bgp-otc | 6 | `int bgp_otc [O]` | B/doc/bird.sgml:4088 | 用例 | bgp | bgp/more | 旧版结果 |
| M6-bmp-tx-buffer-limit | 6 | `tx buffer limit number` | B/doc/bird.sgml:4179 | 用例 | M6 协议 | — | 未测 |
| M6-device-preferred | 6 | `preferred ip` | B/doc/bird.sgml:4233 | 用例 | sys | — | 未测 |
| M6-direct-check-link | 6 | `check link switch` | B/doc/bird.sgml:4291 | 用例 | sys | — | 未测 |
| M6-krt-persist | 6 | `persist switch` | B/doc/bird.sgml:4348 | 用例 | sys | — | 未测 |
| M6-krt-learn | 6 | `learn switch\|all` | B/doc/bird.sgml:4356 | 用例 | sys | — | 未测 |
| M6-krt-graceful-restart | 6 | `graceful restart switch` | B/doc/bird.sgml:4379 | 用例 | sys | kernel/bgprestart | 旧版结果 |
| M6-krt-merge-paths | 6 | `merge paths switch [limit number]` | B/doc/bird.sgml:4385 | 用例 | sys | — | 未测 |
| M6-krt-netlink-rx-buffer | 6 | `netlink rx buffer number` | B/doc/bird.sgml:4397 | 用例 | sys | — | 未测 |
| M6-rta-krt-source | 6 | `int krt_source` | B/doc/bird.sgml:4412 | 用例 | filter | — | 未测 |
| M6-rta-krt-metric | 6 | `int krt_metric` | B/doc/bird.sgml:4418 | 用例 | filter | — | 未测 |
| M6-rta-krt-realm | 6 | `int krt_realm` | B/doc/bird.sgml:4428 | 用例 | filter | — | 未测 |
| M6-rta-krt-scope | 6 | `int krt_scope` | B/doc/bird.sgml:4431 | 用例 | filter | — | 未测 |
| M6-l3vpn-route-distinguisher | 6 | `route distinguisher rd` | B/doc/bird.sgml:4533 | 用例 | M6 协议 | — | 未测 |
| M6-l3vpn-rd | 6 | `rd rd` | B/doc/bird.sgml:4537 | 用例 | M6 协议 | — | 未测 |
| M6-l3vpn-import-target | 6 | `import target ec\|ec-set` | B/doc/bird.sgml:4540 | 用例 | M6 协议 | — | 未测 |
| M6-l3vpn-export-target | 6 | `export target ec\|ec-set` | B/doc/bird.sgml:4546 | 用例 | M6 协议 | — | 未测 |
| M6-l3vpn-route-target | 6 | `route target ec\|ec-set` | B/doc/bird.sgml:4551 | 用例 | M6 协议 | — | 未测 |
| M6-mrt-table | 6 | `table name \| "pattern"` | B/doc/bird.sgml:4655 | 用例 | M6 协议 | mrt/dump | 旧版结果 |
| M6-mrt-filter | 6 | `filter { filter commands }` | B/doc/bird.sgml:4660 | 用例 | M6 协议 | mrt/dump | 旧版结果 |
| M6-mrt-where | 6 | `where filter expression` | B/doc/bird.sgml:4665 | 用例 | M6 协议 | mrt/dump | 旧版结果 |
| M6-mrt-filename | 6 | `filename "filename"` | B/doc/bird.sgml:4668 | 用例 | M6 协议 | mrt/dump | 旧版结果 |
| M6-mrt-period | 6 | `period number` | B/doc/bird.sgml:4675 | 用例 | M6 协议 | mrt/dump | 旧版结果 |
| M6-mrt-always-add-path | 6 | `always add path switch` | B/doc/bird.sgml:4679 | 用例 | M6 协议 | mrt/dump | 旧版结果 |
| M6-ospf-rfc1583compat | 6 | `rfc1583compat switch` | B/doc/bird.sgml:4857 | 用例 | ospf | ospf/areas(官方未跑通) | 未测 |
| M6-ospf-rfc5838 | 6 | `rfc5838 switch` | B/doc/bird.sgml:4861 | 用例 | ospf | ospf/areas(官方未跑通) | 未测 |
| M6-ospf-instance-id | 6 | `instance id number` | B/doc/bird.sgml:4868 | 用例 | ospf | ospf/areas(官方未跑通) | 未测 |
| M6-ospf-tick | 6 | `tick number` | B/doc/bird.sgml:4887 | 用例 | ospf | ospf/areas(官方未跑通) | 未测 |
| M6-ospf-ecmp | 6 | `ecmp switch [limit number]` | B/doc/bird.sgml:4893 | 用例 | ospf | ospf/areas(官方未跑通) | 未测 |
| M6-ospf-merge-external | 6 | `merge external switch` | B/doc/bird.sgml:4901 | 用例 | ospf | ospf/areas(官方未跑通) | 未测 |
| M6-ospf-graceful-restart | 6 | `graceful restart switch\|aware` | B/doc/bird.sgml:4909 | 用例 | ospf | — | 未测 |
| M6-ospf-graceful-restart-time | 6 | `graceful restart time number` | B/doc/bird.sgml:4929 | 用例 | ospf | — | 未测 |
| M6-ospf-stub | 6 | `stub` | B/doc/bird.sgml:4939 | 用例 | ospf | ospf/stubarea<br>ospf/areas(官方未跑通) | 未测 |
| M6-ospf-nssa | 6 | `nssa` | B/doc/bird.sgml:4945 | 用例 | ospf | ospf/areas(官方未跑通) | 未测 |
| M6-ospf-summary | 6 | `summary switch` | B/doc/bird.sgml:4953 | 用例 | ospf | ospf/areas(官方未跑通) | 未测 |
| M6-ospf-default-nssa | 6 | `default nssa switch` | B/doc/bird.sgml:4961 | 用例 | ospf | ospf/areas(官方未跑通) | 未测 |
| M6-ospf-default-cost | 6 | `default cost number` | B/doc/bird.sgml:4966 | 用例 | ospf | ospf/areas(官方未跑通) | 未测 |
| M6-ospf-default-cost2 | 6 | `default cost2 number` | B/doc/bird.sgml:4970 | 用例 | ospf | ospf/areas(官方未跑通) | 未测 |
| M6-ospf-translator | 6 | `translator switch` | B/doc/bird.sgml:4976 | 用例 | ospf | ospf/areas(官方未跑通) | 未测 |
| M6-ospf-translator-stability | 6 | `translator stability number` | B/doc/bird.sgml:4983 | 用例 | ospf | ospf/areas(官方未跑通) | 未测 |
| M6-ospf-networks | 6 | `networks { set }` | B/doc/bird.sgml:4988 | 用例 | ospf | ospf/areas(官方未跑通) | 未测 |
| M6-ospf-external | 6 | `external { set }` | B/doc/bird.sgml:4992 | 用例 | ospf | ospf/areas(官方未跑通) | 未测 |
| M6-ospf-virtual-link | 6 | `virtual link id [instance number]` | B/doc/bird.sgml:5025 | 用例 | ospf | — | 未测 |
| M6-ospf-hello | 6 | `hello number` | B/doc/bird.sgml:5039 | 用例 | ospf | ospf/ifopts(官方未跑通) | 未测 |
| M6-ospf-poll | 6 | `poll number` | B/doc/bird.sgml:5044 | 用例 | ospf | ospf/ifopts(官方未跑通) | 未测 |
| M6-ospf-retransmit | 6 | `retransmit number` | B/doc/bird.sgml:5048 | 用例 | ospf | ospf/ifopts(官方未跑通) | 未测 |
| M6-ospf-transmit-delay | 6 | `transmit delay number` | B/doc/bird.sgml:5052 | 用例 | ospf | ospf/ifopts(官方未跑通) | 未测 |
| M6-ospf-priority | 6 | `priority number` | B/doc/bird.sgml:5057 | 用例 | ospf | ospf/ifopts(官方未跑通) | 未测 |
| M6-ospf-wait | 6 | `wait number` | B/doc/bird.sgml:5064 | 用例 | ospf | ospf/ifopts(官方未跑通) | 未测 |
| M6-ospf-dead-count | 6 | `dead count number` | B/doc/bird.sgml:5068 | 用例 | ospf | ospf/ifopts(官方未跑通) | 未测 |
| M6-ospf-dead | 6 | `dead number` | B/doc/bird.sgml:5072 | 用例 | ospf | ospf/ifopts(官方未跑通) | 未测 |
| M6-ospf-rx-buffer | 6 | `rx buffer number` | B/doc/bird.sgml:5077 | 用例 | ospf | ospf/ifopts(官方未跑通) | 未测 |
| M6-ospf-tx-length | 6 | `tx length number` | B/doc/bird.sgml:5084 | 用例 | ospf | ospf/ifopts(官方未跑通) | 未测 |
| M6-ospf-type-nbma | 6 | `type nonbroadcast\|nbma` | B/doc/bird.sgml:5110 | 用例 | ospf | ospf/ifopts(官方未跑通) | 未测 |
| M6-ospf-type-ptmp | 6 | `type pointomultipoint\|ptmp` | B/doc/bird.sgml:5116 | 用例 | ospf | ospf/ifopts(官方未跑通) | 未测 |
| M6-ospf-link-lsa-suppression | 6 | `link lsa suppression switch` | B/doc/bird.sgml:5123 | 用例 | ospf | ospf/ifopts(官方未跑通) | 未测 |
| M6-ospf-strict-nonbroadcast | 6 | `strict nonbroadcast switch` | B/doc/bird.sgml:5130 | 用例 | ospf | ospf/ifopts(官方未跑通) | 未测 |
| M6-ospf-real-broadcast | 6 | `real broadcast switch` | B/doc/bird.sgml:5134 | 用例 | ospf | ospf/ifopts(官方未跑通) | 未测 |
| M6-ospf-check-link | 6 | `check link switch` | B/doc/bird.sgml:5169 | 用例 | ospf | ospf/defaults(官方未跑通)<br>ospf/ifopts(官方未跑通) | 未测 |
| M6-ospf-ttl-security | 6 | `ttl security [switch \| tx only]` | B/doc/bird.sgml:5185 | 用例 | ospf | ospf/ifopts(官方未跑通) | 未测 |
| M6-ospf-tx-class | 6 | `tx class\|dscp\|priority number` | B/doc/bird.sgml:5198 | 用例 | ospf | ospf/ifopts(官方未跑通) | 未测 |
| M6-ospf-ecmp-weight | 6 | `ecmp weight number` | B/doc/bird.sgml:5203 | 用例 | ospf | ospf/ifopts(官方未跑通) | 未测 |
| M6-ospf-auth-none | 6 | `authentication none` | B/doc/bird.sgml:5208 | 用例 | ospf | ospf/ifopts(官方未跑通) | 未测 |
| M6-ospf-auth-simple | 6 | `authentication simple` | B/doc/bird.sgml:5211 | 用例 | ospf | ospf/ifopts(官方未跑通) | 未测 |
| M6-ospf-auth-cryptographic | 6 | `authentication cryptographic` | B/doc/bird.sgml:5216 | 用例 | ospf | ospf/ifopts(官方未跑通) | 未测 |
| M6-ospf-pass | 6 | `password "text"` | B/doc/bird.sgml:5224 | 用例 | ospf | ospf/ifopts(官方未跑通) | 未测 |
| M6-ospf-neighbors | 6 | `neighbors { set }` | B/doc/bird.sgml:5229 | 用例 | ospf | ospf/ifopts(官方未跑通) | 未测 |
| M6-perf-mode | 6 | `mode import\|export` | B/doc/bird.sgml:5359 | 用例 | M6 协议 | — | 未测 |
| M6-perf-repeat | 6 | `repeat number` | B/doc/bird.sgml:5362 | 用例 | M6 协议 | — | 未测 |
| M6-perf-from | 6 | `exp from number` | B/doc/bird.sgml:5365 | 用例 | M6 协议 | — | 未测 |
| M6-perf-to | 6 | `exp to number` | B/doc/bird.sgml:5369 | 用例 | M6 协议 | — | 未测 |
| M6-perf-threshold-min | 6 | `threshold min time` | B/doc/bird.sgml:5372 | 用例 | M6 协议 | — | 未测 |
| M6-perf-threshold-max | 6 | `threshold max time` | B/doc/bird.sgml:5376 | 用例 | M6 协议 | — | 未测 |
| M6-radv-iface | 6 | `interface pattern [, ...] { options }` | B/doc/bird.sgml:5520 | 用例 | M6 协议 | — | 未测 |
| M6-radv-prefix | 6 | `prefix prefix { options }` | B/doc/bird.sgml:5526 | 用例 | M6 协议 | — | 未测 |
| M6-radv-rdnss | 6 | `rdnss { options }` | B/doc/bird.sgml:5540 | 用例 | M6 协议 | — | 未测 |
| M6-radv-dnssl | 6 | `dnssl { options }` | B/doc/bird.sgml:5549 | 用例 | M6 协议 | — | 未测 |
| M6-radv-custom-option | 6 | `custom option type number value bytestring` | B/doc/bird.sgml:5556 | 用例 | M6 协议 | — | 未测 |
| M6-radv-trigger | 6 | `trigger prefix` | B/doc/bird.sgml:5571 | 用例 | M6 协议 | — | 未测 |
| M6-radv-propagate-routes | 6 | `propagate routes switch` | B/doc/bird.sgml:5589 | 用例 | M6 协议 | — | 未测 |
| M6-radv-iface-max-ra-interval | 6 | `max ra interval expr` | B/doc/bird.sgml:5605 | 用例 | M6 协议 | — | 未测 |
| M6-radv-iface-min-ra-interval | 6 | `min ra interval expr` | B/doc/bird.sgml:5610 | 用例 | M6 协议 | — | 未测 |
| M6-radv-iface-min-delay | 6 | `min delay expr` | B/doc/bird.sgml:5615 | 用例 | M6 协议 | — | 未测 |
| M6-radv-solicited-ra-unicast | 6 | `solicited ra unicast switch` | B/doc/bird.sgml:5619 | 用例 | M6 协议 | — | 未测 |
| M6-radv-iface-managed | 6 | `managed switch` | B/doc/bird.sgml:5625 | 用例 | M6 协议 | — | 未测 |
| M6-radv-iface-other-config | 6 | `other config switch` | B/doc/bird.sgml:5629 | 用例 | M6 协议 | — | 未测 |
| M6-radv-iface-link-mtu | 6 | `link mtu expr` | B/doc/bird.sgml:5633 | 用例 | M6 协议 | — | 未测 |
| M6-radv-iface-reachable-time | 6 | `reachable time expr` | B/doc/bird.sgml:5637 | 用例 | M6 协议 | — | 未测 |
| M6-radv-iface-retrans-timer | 6 | `retrans timer expr` | B/doc/bird.sgml:5642 | 用例 | M6 协议 | — | 未测 |
| M6-radv-iface-current-hop-limit | 6 | `current hop limit expr` | B/doc/bird.sgml:5647 | 用例 | M6 协议 | — | 未测 |
| M6-radv-iface-default-lifetime | 6 | `default lifetime expr [sensitive switch]` | B/doc/bird.sgml:5651 | 用例 | M6 协议 | — | 未测 |
| M6-radv-iface-default-preference | 6 | `default preference low\|medium\|high` | B/doc/bird.sgml:5657 | 用例 | M6 协议 | — | 未测 |
| M6-radv-iface-route-lifetime | 6 | `route lifetime expr [sensitive switch]` | B/doc/bird.sgml:5661 | 用例 | M6 协议 | — | 未测 |
| M6-radv-iface-route-preference | 6 | `route preference low\|medium\|high` | B/doc/bird.sgml:5673 | 用例 | M6 协议 | — | 未测 |
| M6-radv-prefix-linger-time | 6 | `prefix linger time expr` | B/doc/bird.sgml:5679 | 用例 | M6 协议 | — | 未测 |
| M6-radv-route-linger-time | 6 | `route linger time expr` | B/doc/bird.sgml:5685 | 用例 | M6 协议 | — | 未测 |
| M6-radv-iface-rdnss-local | 6 | `rdnss local switch` | B/doc/bird.sgml:5691 | 用例 | M6 协议 | — | 未测 |
| M6-radv-iface-dnssl-local | 6 | `dnssl local switch` | B/doc/bird.sgml:5697 | 用例 | M6 协议 | — | 未测 |
| M6-radv-iface-custom-local | 6 | `custom option local switch` | B/doc/bird.sgml:5701 | 用例 | M6 协议 | — | 未测 |
| M6-radv-prefix-skip | 6 | `skip switch` | B/doc/bird.sgml:5709 | 用例 | M6 协议 | — | 未测 |
| M6-radv-prefix-onlink | 6 | `onlink switch` | B/doc/bird.sgml:5716 | 用例 | M6 协议 | — | 未测 |
| M6-radv-prefix-autonomous | 6 | `autonomous switch` | B/doc/bird.sgml:5720 | 用例 | M6 协议 | — | 未测 |
| M6-radv-prefix-valid-lifetime | 6 | `valid lifetime expr [sensitive switch]` | B/doc/bird.sgml:5724 | 用例 | M6 协议 | — | 未测 |
| M6-radv-prefix-preferred-lifetime | 6 | `preferred lifetime expr [sensitive switch]` | B/doc/bird.sgml:5732 | 用例 | M6 协议 | — | 未测 |
| M6-radv-rdnss-ns | 6 | `ns address` | B/doc/bird.sgml:5743 | 用例 | M6 协议 | — | 未测 |
| M6-radv-rdnss-lifetime | 6 | `lifetime [mult] expr` | B/doc/bird.sgml:5748 | 用例 | M6 协议 | — | 未测 |
| M6-radv-dnssl-domain | 6 | `domain address` | B/doc/bird.sgml:5760 | 用例 | M6 协议 | — | 未测 |
| M6-radv-dnssl-lifetime | 6 | `lifetime [mult] expr` | B/doc/bird.sgml:5765 | 用例 | M6 协议 | — | 未测 |
| M6-rta-ra-preference | 6 | `enum ra_preference` | B/doc/bird.sgml:5777 | 用例 | filter | — | 未测 |
| M6-rta-ra-lifetime | 6 | `int ra_lifetime` | B/doc/bird.sgml:5783 | 用例 | filter | — | 未测 |
| M6-rip-infinity | 6 | `infinity number` | B/doc/bird.sgml:5927 | 用例 | M6 协议 | — | 未测 |
| M6-rip-ecmp | 6 | `ecmp switch [limit number]` | B/doc/bird.sgml:5931 | 用例 | M6 协议 | — | 未测 |
| M6-rip-iface | 6 | `interface pattern [, ...] { options }` | B/doc/bird.sgml:5939 | 用例 | M6 协议 | — | 未测 |
| M6-rip-iface-metric | 6 | `metric number` | B/doc/bird.sgml:5949 | 用例 | M6 协议 | — | 未测 |
| M6-rip-iface-mode | 6 | `mode multicast\|broadcast` | B/doc/bird.sgml:5955 | 用例 | M6 协议 | — | 未测 |
| M6-rip-iface-passive | 6 | `passive switch` | B/doc/bird.sgml:5960 | 用例 | M6 协议 | — | 未测 |
| M6-rip-iface-address | 6 | `address ip` | B/doc/bird.sgml:5964 | 用例 | M6 协议 | — | 未测 |
| M6-rip-iface-port | 6 | `port number` | B/doc/bird.sgml:5970 | 用例 | M6 协议 | — | 未测 |
| M6-rip-iface-version | 6 | `version 1\|2` | B/doc/bird.sgml:5974 | 用例 | M6 协议 | — | 未测 |
| M6-rip-iface-version-only | 6 | `version only switch` | B/doc/bird.sgml:5983 | 用例 | M6 协议 | — | 未测 |
| M6-rip-iface-split-horizon | 6 | `split horizon switch` | B/doc/bird.sgml:5988 | 用例 | M6 协议 | — | 未测 |
| M6-rip-iface-poison-reverse | 6 | `poison reverse switch` | B/doc/bird.sgml:5997 | 用例 | M6 协议 | — | 未测 |
| M6-rip-iface-demand-circuit | 6 | `demand circuit switch` | B/doc/bird.sgml:6003 | 用例 | M6 协议 | — | 未测 |
| M6-rip-iface-check-zero | 6 | `check zero switch` | B/doc/bird.sgml:6013 | 用例 | M6 协议 | — | 未测 |
| M6-rip-iface-update-time | 6 | `update time number` | B/doc/bird.sgml:6018 | 用例 | M6 协议 | — | 未测 |
| M6-rip-iface-timeout-time | 6 | `timeout time number` | B/doc/bird.sgml:6022 | 用例 | M6 协议 | — | 未测 |
| M6-rip-iface-garbage-time | 6 | `garbage time number` | B/doc/bird.sgml:6028 | 用例 | M6 协议 | — | 未测 |
| M6-rip-iface-ecmp-weight | 6 | `ecmp weight number` | B/doc/bird.sgml:6035 | 用例 | M6 协议 | — | 未测 |
| M6-rip-iface-auth | 6 | `authentication none\|plaintext\|cryptographic` | B/doc/bird.sgml:6040 | 用例 | M6 协议 | — | 未测 |
| M6-rip-iface-pass | 6 | `password "text"` | B/doc/bird.sgml:6050 | 用例 | M6 协议 | — | 未测 |
| M6-rip-iface-ttl-security | 6 | `ttl security [switch \| tx only]` | B/doc/bird.sgml:6054 | 用例 | M6 协议 | — | 未测 |
| M6-rip-iface-tx-class | 6 | `tx class\|dscp\|priority number` | B/doc/bird.sgml:6072 | 用例 | M6 协议 | — | 未测 |
| M6-rip-iface-rx-buffer | 6 | `rx buffer number` | B/doc/bird.sgml:6077 | 用例 | M6 协议 | — | 未测 |
| M6-rip-iface-tx-length | 6 | `tx length number` | B/doc/bird.sgml:6082 | 用例 | M6 协议 | — | 未测 |
| M6-rip-iface-check-link | 6 | `check link switch` | B/doc/bird.sgml:6087 | 用例 | M6 协议 | — | 未测 |
| M6-rta-rip-metric | 6 | `int rip_metric` | B/doc/bird.sgml:6102 | 用例 | filter | — | 未测 |
| M6-rta-rip-tag | 6 | `int rip_tag` | B/doc/bird.sgml:6108 | 用例 | filter | — | 未测 |
| M6-rpki-local-address | 6 | `local address ip` | B/doc/bird.sgml:6224 | 用例 | rpki | — | 未测 |
| M6-rpki-ignore-max-length | 6 | `ignore max length switch` | B/doc/bird.sgml:6249 | 用例 | rpki | — | 未测 |
| M6-rpki-min-version | 6 | `min version number` | B/doc/bird.sgml:6254 | 用例 | rpki | — | 未测 |
| M6-rpki-max-version | 6 | `max version number` | B/doc/bird.sgml:6259 | 用例 | rpki | — | 未测 |
| M6-rpki-transport-tcp | 6 | `transport tcp { TCP transport options... }` | B/doc/bird.sgml:6264 | 用例 | rpki | — | 未测 |
| M6-rpki-transport-ssh | 6 | `transport ssh { SSH transport options... }` | B/doc/bird.sgml:6268 | 用例 | rpki | — | 未测 |
| M6-rpki-tcp-authentication | 6 | `authentication none\|md5` | B/doc/bird.sgml:6276 | 用例 | rpki | — | 未测 |
| M6-rpki-tcp-password | 6 | `password "text"` | B/doc/bird.sgml:6281 | 用例 | rpki | — | 未测 |
| M6-rpki-ssh-private-key | 6 | `bird private key "/path/to/id_rsa"` | B/doc/bird.sgml:6288 | 用例 | rpki | — | 未测 |
| M6-rpki-ssh-remote-public-key | 6 | `remote public key "/path/to/known_host"` | B/doc/bird.sgml:6292 | 用例 | rpki | — | 未测 |
| M6-rpki-ssh-user | 6 | `user "name"` | B/doc/bird.sgml:6296 | 用例 | rpki | — | 未测 |
| M6-static-check-link | 6 | `check link switch` | B/doc/bird.sgml:6402 | 用例 | rib | — | 未测 |
| M6-static-route-bfd | 6 | `bfd switch` | B/doc/bird.sgml:6459 | 用例 | rib | — | 未测 |
| M6-static-route-mpls | 6 | `mpls number[/number[/number[...]]]` | B/doc/bird.sgml:6477 | 用例 | rib | — | 未测 |
| M6-static-route-weight | 6 | `weight switch` | B/doc/bird.sgml:6489 | 用例 | rib | — | 未测 |
| M6-flow-dst | 6 | `dst inet4` | B/doc/bird.sgml:6533 | 用例 | filter, bgp | — | 未测 |
| M6-flow-src | 6 | `src inet4` | B/doc/bird.sgml:6536 | 用例 | filter, bgp | — | 未测 |
| M6-flow-proto | 6 | `proto numbers-match` | B/doc/bird.sgml:6539 | 用例 | filter, bgp | — | 未测 |
| M6-flow-port | 6 | `port numbers-match` | B/doc/bird.sgml:6542 | 用例 | filter, bgp | — | 未测 |
| M6-flow-dport | 6 | `dport numbers-match` | B/doc/bird.sgml:6546 | 用例 | filter, bgp | — | 未测 |
| M6-flow-sport | 6 | `sport numbers-match` | B/doc/bird.sgml:6549 | 用例 | filter, bgp | — | 未测 |
| M6-flow-icmp-type | 6 | `icmp type numbers-match` | B/doc/bird.sgml:6552 | 用例 | filter, bgp | — | 未测 |
| M6-flow-icmp-code | 6 | `icmp code numbers-match` | B/doc/bird.sgml:6556 | 用例 | filter, bgp | — | 未测 |
| M6-flow-tcp-flags | 6 | `tcp flags bitmask-match` | B/doc/bird.sgml:6560 | 用例 | filter, bgp | — | 未测 |
| M6-flow-length | 6 | `length numbers-match` | B/doc/bird.sgml:6565 | 用例 | filter, bgp | — | 未测 |
| M6-flow-dscp | 6 | `dscp numbers-match` | B/doc/bird.sgml:6568 | 用例 | filter, bgp | — | 未测 |
| M6-flow-fragment | 6 | `fragment fragmentation-type` | B/doc/bird.sgml:6571 | 用例 | filter, bgp | — | 未测 |
| M6-flow6-dst | 6 | `dst inet6 [offset number]` | B/doc/bird.sgml:6609 | 用例 | filter, bgp | — | 未测 |
| M6-flow6-src | 6 | `src inet6 [offset number]` | B/doc/bird.sgml:6613 | 用例 | filter, bgp | — | 未测 |
| M6-flow6-next-header | 6 | `next header numbers-match` | B/doc/bird.sgml:6616 | 用例 | filter, bgp | — | 未测 |
| M6-flow6-label | 6 | `label numbers-match` | B/doc/bird.sgml:6619 | 用例 | filter, bgp | — | 未测 |

### 15.2 语法文件里有、手册没单独列出的命令

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| M6-cmd-dump-resources | 6 | 命令 `dump resources` | B/nest/config.Y:868 | 用例 | cli | — | 未测 |
| M6-cmd-dump-sockets | 6 | 命令 `dump sockets` | B/nest/config.Y:870 | 用例 | cli | — | 未测 |
| M6-cmd-dump-ao-keys | 6 | 命令 `dump ao keys` | B/nest/config.Y:872 | 用例 | cli | — | 未测 |
| M6-cmd-dump-events | 6 | 命令 `dump events` | B/nest/config.Y:874 | 用例 | cli | — | 未测 |
| M6-cmd-dump-interfaces | 6 | 命令 `dump interfaces` | B/nest/config.Y:876 | 用例 | cli | — | 未测 |
| M6-cmd-dump-neighbors | 6 | 命令 `dump neighbors` | B/nest/config.Y:878 | 用例 | cli | — | 未测 |
| M6-cmd-dump-attributes | 6 | 命令 `dump attributes` | B/nest/config.Y:880 | 用例 | cli | — | 未测 |
| M6-cmd-dump-routes | 6 | 命令 `dump routes` | B/nest/config.Y:882 | 用例 | cli | — | 未测 |
| M6-cmd-dump-protocols | 6 | 命令 `dump protocols` | B/nest/config.Y:884 | 用例 | cli | — | 未测 |
| M6-cmd-dump-filter-all | 6 | 命令 `dump filter all` | B/nest/config.Y:886 | 用例 | cli | — | 未测 |
| M6-cmd-mrtdump | 6 | 命令 `mrtdump` | B/nest/config.Y:944 | 用例 | cli | mrt/dump | 旧版结果 |
| M6-cmd-show-mpls-ranges | 6 | 命令 `show mpls ranges` | B/nest/mpls.Y:194 | 用例 | cli | — | 未测 |
| M6-cmd-show-babel-interfaces | 6 | 命令 `show babel interfaces` | B/proto/babel/config.Y:194 | 用例 | cli | — | 未测 |
| M6-cmd-show-babel-neighbors | 6 | 命令 `show babel neighbors` | B/proto/babel/config.Y:197 | 用例 | cli | — | 未测 |
| M6-cmd-show-babel-entries | 6 | 命令 `show babel entries` | B/proto/babel/config.Y:200 | 用例 | cli | — | 未测 |
| M6-cmd-show-babel-routes | 6 | 命令 `show babel routes` | B/proto/babel/config.Y:203 | 用例 | cli | — | 未测 |
| M6-cmd-mrt-dump | 6 | 命令 `mrt dump` | B/proto/mrt/config.Y:53 | 用例 | cli | mrt/dump | 旧版结果 |
| M6-cmd-show-rip-interfaces | 6 | 命令 `show rip interfaces` | B/proto/rip/config.Y:199 | 用例 | cli | — | 未测 |
| M6-cmd-show-rip-neighbors | 6 | 命令 `show rip neighbors` | B/proto/rip/config.Y:202 | 用例 | cli | — | 未测 |
| M6-cmd-graceful-restart | 6 | 命令 `graceful restart` | B/sysdep/unix/config.Y:196 | 用例 | cli | — | 未测 |

### 15.3 过滤器内建函数与方法(filter/f-inst.c)里没用到的

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| M6-fi-multiply | 6 | 过滤器指令 `FI_MULTIPLY` 对应的运算 | B/filter/f-inst.c:296 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-divide | 6 | 过滤器指令 `FI_DIVIDE` 对应的运算 | B/filter/f-inst.c:301 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-ec-construct | 6 | 过滤器指令 `FI_EC_CONSTRUCT` 对应的运算 | B/filter/f-inst.c:338 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-pathmask-construct | 6 | 过滤器指令 `FI_PATHMASK_CONSTRUCT` 对应的运算 | B/filter/f-inst.c:385 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-defined | 6 | 过滤器指令 `FI_DEFINED` 对应的运算 | B/filter/f-inst.c:494 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-for-loop-start | 6 | 过滤器指令 `FI_FOR_LOOP_START` 对应的运算 | B/filter/f-inst.c:562 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-path-for-next | 6 | 过滤器指令 `FI_PATH_FOR_NEXT` 对应的运算 | B/filter/f-inst.c:584 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-clist-for-next | 6 | 过滤器指令 `FI_CLIST_FOR_NEXT` 对应的运算 | B/filter/f-inst.c:593 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-eclist-for-next | 6 | 过滤器指令 `FI_ECLIST_FOR_NEXT` 对应的运算 | B/filter/f-inst.c:602 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-lclist-for-next | 6 | 过滤器指令 `FI_LCLIST_FOR_NEXT` 对应的运算 | B/filter/f-inst.c:611 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-routes-block-for-next | 6 | 过滤器指令 `FI_ROUTES_BLOCK_FOR_NEXT` 对应的运算 | B/filter/f-inst.c:620 | 用例 | filter | — | 未测 |
| M6-fi-print | 6 | 过滤器指令 `FI_PRINT` 对应的运算 | B/filter/f-inst.c:644 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-flush | 6 | 过滤器指令 `FI_FLUSH` 对应的运算 | B/filter/f-inst.c:652 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-net-src | 6 | 过滤器指令 `FI_NET_SRC` 对应的运算 | B/filter/f-inst.c:1005 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-net-dst | 6 | 过滤器指令 `FI_NET_DST` 对应的运算 | B/filter/f-inst.c:1041 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-route-distinguisher | 6 | 过滤器指令 `FI_ROUTE_DISTINGUISHER` 对应的运算 | B/filter/f-inst.c:1100 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-ip-mask | 6 | 过滤器指令 `FI_IP_MASK` 对应的运算 | B/filter/f-inst.c:1281 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-clist-add-int | 6 | 过滤器指令 `FI_CLIST_ADD_INT` 对应的运算 | B/filter/f-inst.c:1306 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-clist-add-ip | 6 | 过滤器指令 `FI_CLIST_ADD_IP` 对应的运算 | B/filter/f-inst.c:1313 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-clist-add-quad | 6 | 过滤器指令 `FI_CLIST_ADD_QUAD` 对应的运算 | B/filter/f-inst.c:1327 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-clist-add-clist | 6 | 过滤器指令 `FI_CLIST_ADD_CLIST` 对应的运算 | B/filter/f-inst.c:1334 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-eclist-add-ec | 6 | 过滤器指令 `FI_ECLIST_ADD_EC` 对应的运算 | B/filter/f-inst.c:1341 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-eclist-add-eclist | 6 | 过滤器指令 `FI_ECLIST_ADD_ECLIST` 对应的运算 | B/filter/f-inst.c:1348 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-lclist-add-lclist | 6 | 过滤器指令 `FI_LCLIST_ADD_LCLIST` 对应的运算 | B/filter/f-inst.c:1362 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-path-delete-int | 6 | 过滤器指令 `FI_PATH_DELETE_INT` 对应的运算 | B/filter/f-inst.c:1369 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-path-delete-set | 6 | 过滤器指令 `FI_PATH_DELETE_SET` 对应的运算 | B/filter/f-inst.c:1376 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-clist-delete-pair | 6 | 过滤器指令 `FI_CLIST_DELETE_PAIR` 对应的运算 | B/filter/f-inst.c:1388 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-clist-delete-int | 6 | 过滤器指令 `FI_CLIST_DELETE_INT` 对应的运算 | B/filter/f-inst.c:1396 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-clist-delete-ip | 6 | 过滤器指令 `FI_CLIST_DELETE_IP` 对应的运算 | B/filter/f-inst.c:1403 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-clist-delete-quad | 6 | 过滤器指令 `FI_CLIST_DELETE_QUAD` 对应的运算 | B/filter/f-inst.c:1417 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-clist-delete-clist | 6 | 过滤器指令 `FI_CLIST_DELETE_CLIST` 对应的运算 | B/filter/f-inst.c:1424 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-eclist-delete-ec | 6 | 过滤器指令 `FI_ECLIST_DELETE_EC` 对应的运算 | B/filter/f-inst.c:1442 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-eclist-delete-eclist | 6 | 过滤器指令 `FI_ECLIST_DELETE_ECLIST` 对应的运算 | B/filter/f-inst.c:1449 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-eclist-delete-set | 6 | 过滤器指令 `FI_ECLIST_DELETE_SET` 对应的运算 | B/filter/f-inst.c:1456 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-lclist-delete-lc | 6 | 过滤器指令 `FI_LCLIST_DELETE_LC` 对应的运算 | B/filter/f-inst.c:1467 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-lclist-delete-lclist | 6 | 过滤器指令 `FI_LCLIST_DELETE_LCLIST` 对应的运算 | B/filter/f-inst.c:1474 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-path-filter-set | 6 | 过滤器指令 `FI_PATH_FILTER_SET` 对应的运算 | B/filter/f-inst.c:1492 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-clist-filter-clist | 6 | 过滤器指令 `FI_CLIST_FILTER_CLIST` 对应的运算 | B/filter/f-inst.c:1503 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-clist-filter-set | 6 | 过滤器指令 `FI_CLIST_FILTER_SET` 对应的运算 | B/filter/f-inst.c:1510 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-eclist-filter-eclist | 6 | 过滤器指令 `FI_ECLIST_FILTER_ECLIST` 对应的运算 | B/filter/f-inst.c:1521 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-eclist-filter-set | 6 | 过滤器指令 `FI_ECLIST_FILTER_SET` 对应的运算 | B/filter/f-inst.c:1528 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-lclist-filter-lclist | 6 | 过滤器指令 `FI_LCLIST_FILTER_LCLIST` 对应的运算 | B/filter/f-inst.c:1539 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-lclist-filter-set | 6 | 过滤器指令 `FI_LCLIST_FILTER_SET` 对应的运算 | B/filter/f-inst.c:1546 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-roa-check-implicit | 6 | 过滤器指令 `FI_ROA_CHECK_IMPLICIT` 对应的运算 | B/filter/f-inst.c:1557 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-aspa-check-explicit | 6 | 过滤器指令 `FI_ASPA_CHECK_EXPLICIT` 对应的运算 | B/filter/f-inst.c:1609 | 用例 | filter | — | 未测 |
| M6-fi-from-hex | 6 | 过滤器指令 `FI_FROM_HEX` 对应的运算 | B/filter/f-inst.c:1625 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-format | 6 | 过滤器指令 `FI_FORMAT` 对应的运算 | B/filter/f-inst.c:1640 | 用例 | filter | filter/ops | 旧版结果 |
| M6-fi-assert | 6 | 过滤器指令 `FI_ASSERT` 对应的运算 | B/filter/f-inst.c:1645 | 用例 | filter | filter/ops | 旧版结果 |
