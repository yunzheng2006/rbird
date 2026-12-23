# 需求清单

rbird 要能完全替代 BIRD 2.17.5:停掉 bird、换上 rbird,上层系统一行不改。这张表逐条列出"上层系统依赖 bird 的什么"。**里程碑 1–4 的条目没有全绿,就不叫能替代。**

<!-- 统计开始 -->
| 里程碑 | 条数 | 有用例(官方 bird 已跑通) | rbird 通过 | 不一致 |
|---|---|---|---|---|
| 1 | 210 | 129 | 0 | 0 |
| 2 | 94 | 4 | 0 | 0 |
| 3 | 1 | 0 | 0 | 0 |
| 4 | 30 | 0 | 0 | 0 |
| 5 | 1 | 0 | 0 | 0 |
| 6 | 421 | 0 | 0 | 0 |
| **1–4 合计(替换前必须全绿)** | 335 | 133 (40%) | 0 | 0 |
| 全部 | 757 | 133 (18%) | 0 | 0 |

用例 13 个已在官方 bird 上跑通且两遍一致。
<!-- 统计结束 -->

## 怎么读

- 每条:编号 | 里程碑 | 要求 | 依据 | 怎么验证 | 负责模块 | 用例 | 状态。编号一旦发布不改义、不复用;作废的写明"作废"。
- "用例"与"状态"两列和上面的统计由 `compat/cases/coverage.py` 生成,不要手改。"有用例"= 已在官方 bird 2.17.5 上跑出稳定的标准答案;"通过"只指 rbird 跑同一用例结果一致。
- 状态:未测 / 通过 / 不一致。发现不一致先写成最小用例再记到这里。
- **要求与官方 bird 的实际行为冲突时,以实际行为为准**,并改这里。
- 依据的缩写:
  - `T/名:行` = 上层 `workers/platform/src/render/birdTemplates.ts` 里名为"名"的模板,行号是把那个字符串展开后的行号
  - `R:` = `render/renderer.ts` 的函数;`IX:行` = `render/ixRenderer.ts`;`IT:行` = `render/ixTemplates.ts`;`P/` = `workers/platform/src/`
  - `A/` = `agent/internal/`;`B/` = bird 2.17.5 源码;"策略 00NN" = 平台迁移里的过滤策略;"实跑" = 在官方 bird 上确认过
  - "真实配置"= 仓库外的参考配置里出现过,只写泛化后的写法
- 允许与 bird 不同的地方(其余一律要一致):
  1. (已取消)`show route` 不同前缀之间的先后也要一致:bird 按前缀哈希升序走,是确定的,见 RIB-011。其余用例比较前仍会按前缀排序,免得一处次序不对让所有用例都红。
  2. `show memory`、`show protocols all` 里的字节数、耗时等数值;字样、列位置、单位格式要一致。
  3. `dump …` 的内容(给开发者看的内部状态)。
  4. 语法错误说明里的内部记号名(如 `CF_SYM_UNDEFINED`)可以不同,但 `syntax error`、文件、行号必须一致,列号尽量一致。

## 没读完或还没确认的来源

- `context.ts`、`profiles.ts` 只核对了渲染进 Bird 配置的取值格式;`profiles.ts` 输出的 JSON 给 agent 用,不进 bird。
- `user_extensions` 当前恒为空;`protocols/custom-*.conf` 由人工或 agent 热补丁写入,内容不受平台约束,按 bird 全语法对待。
- lab 实验脚本对输出的 grep 还没有逐条转成用例(EXC-008)。

## 1. 配置语法与语义

### 1.1 顶层与词法

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| CFG-001 | 1 | `include "相对路径"` 以**所在文件**的目录为基准(同一套文件放 `/etc/bird` 与 `/etc/bird/staging` 都能用) | T/bird.conf:31-37;B/sysdep/unix/main.c cf_open/cf_include | 用例:主文件与子目录 include,换目录再跑 | conf | conf/errors | 未测 |
| CFG-002 | 1 | `include "目录/*.conf"` 通配:按文件名排序展开(glob 的次序);跳过目录;目录存在但没有匹配的文件不算错;**目录不存在则报错**(`Unable to match pattern …`)。没有通配符而文件不存在也报错 | T/bird.conf:36-37;B/conf/cf-lex.l:470-545 | 用例:乱序文件名、空目录 | conf | conf/errors | 未测 |
| CFG-003 | 1 | `#` 行注释与 `/* */`;注释、`description` 字符串里可以有中文等非 ASCII 字节与 `#` | T/protocols 全文、R:presentSession;真实配置 | 用例 | conf | — | 未测 |
| CFG-004 | 1 | `log syslog all;` `log stderr all;` 同时出现;`log "文件" all;` | T/bird.conf:9-10、IX:250 | 用例 + syslog 检查 | conf, daemon | daemon/unit | 未测 |
| CFG-005 | 1 | `router id A.B.C.D;`;没写时按接口地址选(见 B/nest/iface.c:660) | T/node.conf:24、IX:249 | 用例 | conf, daemon | — | 未测 |
| CFG-006 | 1 | `timeformat base/log/protocol/route iso long;`;**不写时**用默认格式(IX 实例没写) | T/bird.conf:23-26、IX 渲染无此行 | 用例:两种格式下 show protocols / show route / 日志 | conf, cli, daemon | cli/show | 未测 |
| CFG-007 | 1 | `ipv4 table 名;` `ipv6 table 名;`,包括**重复声明默认表** `master4` / `master6` | T/bird.conf:12-21 | 用例 | conf, rib | cli/show | 未测 |
| CFG-008 | 2 | `roa4 table` `roa6 table` | T/rpki.conf:7-8、IX:271 | 用例 | conf, rib | — | 未测 |
| CFG-009 | 1 | `define 名 = 表达式;`:整数、前缀集(单行、多行、一条一行) | T/node.conf:26、T/define.conf | 用例 | conf | filter/eval | 未测 |
| CFG-010 | 2 | 几万条的 `define` 前缀集(IRR 生成)能解析,耗时与内存不高于 bird | R:renderIrrPrefixSets、IX:birdSet | 用例:5 万条;计时 | conf, filter | — | 未测 |
| CFG-011 | 2 | `debug protocols { states };` | IX:251 | 用例:日志出现状态变化 | conf, daemon | — | 未测 |
| CFG-012 | 1 | 表与协议可以在使用处**之前或之后**的文件里定义:按 bird 的规则,先用后定义报错的地方也要报错 | B/conf/confbase.Y、cf-lex.l | 用例:正反各一 | conf | conf/errors | 未测 |
| CFG-013 | 1 | 语法错误的报法 `文件:行:列 说明`,行、列、文件名(含 include 进来的文件)与 bird 相同 | A/bird/applier.go:167-175(原样交给平台显示);B/conf/conf.c:560 | 用例:一组错误配置,比较行列;说明文字列差异 | conf | conf/errors | 未测 |
| CFG-014 | 1 | 不支持的语法必须报错并给出行号,不得静默忽略 | DESIGN 2 | 用例:M6 各关键字逐个给 rbird,要么行为一致要么报错 | conf | — | 未测 |
| CFG-015 | 2 | 协议名、过滤器名、函数名允许的字符与长度;协议重名报错;未命名协议自动取名(`direct1` `device1`) | IX:253-254(`protocol direct {` 无名) | 用例 | conf | — | 未测 |
| CFG-016 | 2 | 只有注释的 `sessions/00-empty.conf` 等空文件能 include | R:sessionCount | 用例 | conf | — | 未测 |

### 1.2 协议通用与通道

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| CFG-030 | 1 | `ipv4;` `ipv6;` 空通道与 `ipv4 { … };`;`table`、`import/export all\|none\|filter 名\|filter {…}\|where 表达式` | T/protocols 全文 | 用例 | conf, rib | bgp/ebgp | 未测 |
| CFG-031 | 1 | 默认值:多数协议 `import all; export none`;eBGP 按 RFC 8212 不写即报错(`EBGP requires explicit import policy`) | B/nest/proto.c:763、B/proto/bgp/bgp.c:2625-2640 | 用例:不写 import/export 的 eBGP 报错;iBGP 不报错 | conf, bgp | conf/errors | 未测 |
| CFG-032 | 1 | `preference N;` 在通道里(static 250 / 140) | T/protocols:335、363、585 | 用例:与 direct、BGP 同前缀竞争 | conf, rib | bgp/ebgp | 未测 |
| CFG-033 | 2 | `import limit N action restart;` 与 `action disable;` | T/upstream:45、IX:182 | 用例(见 BGP-040) | conf, rib, bgp | bgp/limit | 未测 |
| CFG-034 | 1 | `description "…";` 出现在 `show protocols all` | T/upstream:28 | 用例 | conf, cli | bgp/ebgp | 未测 |
| CFG-035 | 1 | `interface "模式", -"模式", …;`:shell 通配、否定、先中先得 | T/protocols:24-26 | 用例:真接口列表对照 | conf, sys | — | 未测 |
| CFG-036 | 1 | 单引号串不是平台写法,但 `'名'` 作符号要能解析(CLI 与配置) | B/conf/cf-lex.l | 用例 | conf | — | 未测 |

### 1.3 device / direct / kernel

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| CFG-050 | 1 | `protocol device { scan time 10; }`,可带 `interface "名";` | T/protocols:5、IX:253 | 用例 | sys | static/nexthop | 未测 |
| CFG-051 | 1 | `protocol direct`:接口地址变成 `RTS_DEVICE` 路由,preference 240;地址增删**靠内核通知秒级生效**,不等扫描 | T/protocols:16-39、T/protocols:657-658 注释 | 用例:运行中增删地址,1 秒内出现与消失 | sys, rib | static/nexthop | 未测 |
| CFG-052 | 1 | 两个 direct 协议按接口分工,同一接口被两个匹配时各出一条 | T/protocols:16-39 | 用例 | sys | — | 未测 |
| CFG-053 | 1 | direct 对接口 down / 删除的处理:路由撤掉;同名接口重建(ifindex 变)后重新出现 | A/bird/instance.go:405 | 用例 | sys | static/nexthop | 未测 |
| CFG-054 | 1 | direct 对 IPv6 link-local、对端地址(peer)、/32 与 /128、`noprefixroute` 地址的取舍与 bird 相同 | B/nest/rt-dev.c:29-98 | 用例 | sys | static/nexthop | 未测 |
| CFG-055 | 1 | `protocol kernel`:`kernel table N; scan time N; metric N;`,`ipv4 { table X; import none; export filter {…}; }` | T/protocols:81-155、200-232、283-317 | 用例 | sys | kernel/foreign | 未测 |
| CFG-056 | 1 | 多个 kernel 协议并存:v4、v6 共用一个表号;不同 bird 表写不同内核表;同一张 bird 表挂两个 kernel 报错 | T/protocols:81、200、283;B/sysdep/unix/krt.c:1048 | 用例:正反各一 | sys, conf | conf/errors | 未测 |
| CFG-057 | 1 | `metric` 不写时的默认值(32) | B/sysdep/linux/netlink.c krt_sys_init_config | 用例 | sys | — | 未测 |

### 1.4 static

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| CFG-070 | 1 | `route P via GW;` `route P via "接口";` | T/protocols:340-341 | 用例 | rib, sys | static/nexthop | 未测 |
| CFG-071 | 1 | `route P via GW%接口 onlink;`,网关不在直连网段也生效 | T/protocols:247、339 | 用例 | rib, sys | static/nexthop | 未测 |
| CFG-072 | 1 | `route P reject\|unreachable\|blackhole\|prohibit;`:`reject` 等于 `unreachable` | T/protocols:399、532 | 用例 | rib | cli/show | 未测 |
| CFG-073 | 1 | `route P recursive IP;` + `igp table X;`:按最长匹配解析,取其下一跳;**解析不到时路由留在表里变 unreachable,不撤销** | T/protocols:249、442-461、295 注释;P/services/ownerTableFollow.ts:73;B/nest/rt-table.c:2555-2690 | 用例:可解析 ↔ 不可解析来回切 | rib | static/nexthop | 未测 |
| CFG-074 | 1 | 每条路由带属性块 `{ krt_prefsrc = …; bgp_large_community.add(…); bgp_path.prepend(…); bgp_origin = …; bgp_local_pref = …; }` | T/protocols:186、399、530、588-594 | 用例 | conf, filter, rib | static/nexthop | 未测 |
| CFG-075 | 1 | `via` 网关:所在直连网段的接口 up 才生效,接口 down 撤掉,恢复后自动回来 | B/proto/static/static.c:286-310、443 | 用例 | rib, sys | static/nexthop | 未测 |
| CFG-076 | 1 | 同一 static 里同前缀写多条时的取舍(`static_rte_better` 只比 igp_metric 扩展属性,平手保旧) | T/protocols:438-439 注释;B/proto/static/static.c:481 | 用例 | rib | static/nexthop | 未测 |
| CFG-077 | 2 | 下一跳是"经递归路由才能到"的地址时拒绝解析并告警 | B/nest/rt-table.c:3674 | 用例:日志与结果 | rib | — | 未测 |
| CFG-078 | 1 | recursive 的解析结果随 IGP 表**立即**更新(锚点增删、下一跳变化),不需要重载 | T/protocols:417 | 用例:OSPF 路由变化带动 | rib | static/nexthop | 未测 |
| CFG-079 | 2 | recursive 解析到多下一跳时继承多下一跳 | P/services/ownerTableFollow.ts:80 | 用例 | rib | — | 未测 |

### 1.5 pipe

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| CFG-090 | 1 | `protocol pipe { table A; peer table B; import none; export filter/where …; }`:方向(export = A→B) | T/protocols:160-180、263-282 | 用例 | rib | pipe/island | 未测 |
| CFG-091 | 1 | 经 pipe 的路由保留原协议名、属性、preference、`source`;`show route table B` 的协议名列是**原协议** | A/bird/islandlatch.go:174;B/proto/pipe/pipe.c:47-87 | 用例 | rib, cli | pipe/island | 未测 |
| CFG-092 | 1 | pipe 过滤器只看最优还是全部:与 bird 相同(pipe 默认逐条传 `RA_ANY`) | B/proto/pipe/pipe.c:137 | 用例:同前缀三条路由 | rib | — | 未测 |
| CFG-093 | 1 | 多级 pipe 串联(master→island→islandgate,islandprobe→islandany),变化逐级传到底 | T/protocols:425-453 | 用例:孤岛整套 | rib | pipe/island | 未测 |
| CFG-094 | 1 | `export where dest = RTD_UNICAST`:下一跳从可达变不可达时,**对端表里的路由被撤掉**(属性变化触发重新过滤) | T/protocols:452 | 用例 | rib | pipe/island | 未测 |
| CFG-095 | 2 | 成环的 pipe 不死循环,给出 `Pipe collision detected` 日志 | B/nest/rt-table.c:1331 | 用例 | rib | — | 未测 |

### 1.6 渲染器节点开关(默认关着的也要有用例)

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| SW-001 | 2 | 归属端点表(`endpoint4/6`:pipe + static `endpoint_external_*` + kernel) | T/protocols:156-233 | 用例:照结构造 | 全部 | — | 未测 |
| SW-002 | 2 | 本地出向表(`egress4/6`、每上游一条 `egress_default_*`,recursive 或 via onlink) | T/protocols:234-318 | 用例 | 全部 | — | 未测 |
| SW-003 | 2 | 孤岛撤宣告 v4(4 张表、2 个 pipe、N 个探针、闸门、`island4_*`、kernel 改 dest、eBGP 导出前置行) | T/protocols:412-463、88-90;P/services/islandGuard.ts:219 | 用例:锚点全失 / 部分失 / 闸门关开 | rib, filter, sys | pipe/island | 未测 |
| SW-004 | 2 | 孤岛撤宣告 v6 | T/protocols:464-515 | 同上 | rib, filter, sys | — | 未测 |
| SW-005 | 2 | 归属表跟随(`owner4/6_t*` 表、recursive 默认、按 `ifname` 过滤、`gw = gw` 收成单下一跳、metric 50) | P/services/ownerTableFollow.ts:64-86 | 用例:含等价多路径 | rib, filter, sys | — | 未测 |
| SW-006 | 2 | 底层钉路由(static preference 250)与 iBGP 导出前置 `if proto ~ "underlay_*" then reject;` | T/protocols:320-359;R:41 | 用例 | filter | — | 未测 |
| SW-007 | 2 | 骨干解析钉路由(static preference 140):输给 OSPF(150),OSPF 没了才顶上 | T/protocols:361-385 | 用例 | rib | — | 未测 |
| SW-008 | 2 | 代起源(static 250 + prepend 他人 ASN)压过同前缀 direct(240);iBGP 见 `<客户ASN>`,eBGP 见 `<本ASN> <客户ASN>` | T/protocols:575-619 | 用例:对端收到的路径 | rib, bgp | — | 未测 |
| SW-009 | 2 | IPAM 锚定(blackhole 静态,按 `proto =` 不进内核,但进 iBGP) | T/protocols:551-574、93 | 用例 | filter, sys | — | 未测 |
| SW-010 | 2 | 节点静态路由(via 网关 / via 接口 / 三种特殊类型,带 prefsrc 与团体) | T/protocols:524-549 | 用例 | rib, filter | — | 未测 |
| SW-011 | 2 | OSPF stub router、内部池与服务主机路由作 E1 外部路由导出 | T/protocols:642-666 | 用例(见 OSPF-*) | ospf | — | 未测 |
| SW-012 | 2 | RPKI 开关打开 / 关闭两种渲染;运行中从关切到开 | T/rpki.conf | 用例(见 RPKI-*) | rpki | — | 未测 |
| SW-013 | 2 | 本机 GoBGP 会话:`local 127.0.0.2 as X; neighbor 127.0.0.1 port 1790 as X; multihop;`(绑 lo 的第二地址、非标端口) | T/protocols:720-728 | 用例 | bgp, sys | — | 未测 |
| SW-014 | 2 | 会话的可选项全组合:link-local 邻居(`fe80::…%if` + `interface`)、source address、strict bind、multihop 带 / 不带 TTL、password、graceful restart、extended next hop、allow local as、双栈单会话 | T/upstream、T/peer、T/downstream、T/ibgp、T/route_collector | 用例:每项至少一个会话真的建立 | bgp, sys | — | 未测 |
| SW-015 | 2 | IX 路由服务器实例:整份单文件,含成员双族会话、IRR 集、RPKI、transit 与默认路由起源、loose、非 passive、成员选项 | IX:240-322、IT:全文 | 用例:三成员互通 | bgp, filter, rib | — | 未测 |
| SW-016 | 2 | 同机两个以上进程(主实例 + 每个 IX 实例一份),各自的套接字、端口绑定互不影响(`strict bind`) | A/bird/instance.go:120-131;T/upstream:35 | 用例:两实例同时绑 179 的不同地址 | bgp, sys, daemon | — | 未测 |
| SW-017 | 2 | 热补丁文件(`sessions/*.conf`、`protocols/custom-*.conf`)单个增删后 `configure`,只影响涉及的协议 | A/bird/applier.go:PatchSessionFile | 用例(见 RCF-*) | daemon | — | 未测 |

## 2. 过滤器

过滤器正文的来源:渲染器内置部分、数据库里的策略(迁移 0018、0019、0027、0054、0055、0064、0088)、真实配置里的实际正文(两者有出入,以真实配置出现过的写法为准)。官方自带的 `filter/test.conf` 是另一套标准,见 FLT-090。

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| FLT-001 | 1 | `filter 名 { … }`、匿名 `filter { … }`、`where 表达式`;没走到 accept / reject 就结束时按 bird 的处理(报错并拒绝) | T/upstream:19-25;B/filter/filter.c | 用例 | filter | bgp/ebgp | 未测 |
| FLT-002 | 1 | `function 名(int a) -> bool { … }`、无参、无返回类型、`-> enum roa`;函数里可以 `reject`(`basic()`) | T/function.conf 全文、T/rpki.conf:19 | 用例 | filter | bgp/ebgp | 未测 |
| FLT-003 | 1 | `if … then … else …`、`else if` 链、语句块、`then` 与 `else` 之间允许分号的写法(`if c then a = a; else b = b;`) | IT:48-50;P/services/ownerTableFollow.ts:81 | 用例 | conf, filter | — | 未测 |
| FLT-004 | 1 | `case net.type { NET_IP4: …; NET_IP6: …; }`:没匹配到的往下走 | T/function.conf:6-10、T/rpki.conf:20 | 用例 | filter | bgp/ebgp | 未测 |
| FLT-005 | 1 | `&&` `\|\|` `!` 短路求值与优先级;括号 | T/function.conf:67、123 | 用例:右侧会出错的表达式在短路时不求值 | filter | filter/eval | 未测 |
| FLT-006 | 1 | 比较 `= != < <= > >=`,整数加减 | T/function.conf:7;策略 0027 | 用例 | filter | filter/eval | 未测 |
| FLT-007 | 1 | 前缀集匹配 `net ~ [ … ]`:裸前缀、`+`、`-`、`{a,b}`;`{a,b}` 中 a 小于前缀长度;空集合占位 `0.0.0.0/32{32,32}`、`::/128{128,128}` | T/define.conf 全文 | 用例:边界长度逐个 | filter | filter/eval | 未测 |
| FLT-008 | 1 | 集合里 v4 / v6 混用报错的条件;拿 v6 路由去比 v4 集合得 FALSE 而不是出错 | T/function.conf:62-63(`is_self_net` 不分族) | 用例 | filter | filter/eval | 未测 |
| FLT-009 | 1 | `net = 0.0.0.0/0`:族不同时得 FALSE | T/protocols:268;IX:291 | 用例 | filter | filter/eval | 未测 |
| FLT-010 | 1 | `net.len`、`net.type`、`net.ip` | T/function.conf:7 | 用例 | filter | filter/eval | 未测 |
| FLT-011 | 1 | `source` 与 `RTS_STATIC/RTS_BGP/RTS_DEVICE/RTS_OSPF/RTS_OSPF_IA/RTS_OSPF_EXT1/RTS_OSPF_EXT2` 的比较与 `source ~ [ 枚举集 ]` | T/protocols:104、429 | 用例 | filter | bgp/ebgp | 未测 |
| FLT-012 | 1 | `proto = "名"`、`proto ~ "island*"`(shell 通配);经 pipe 之后仍是原协议名 | T/protocols:89、93、99;R:41 | 用例 | filter | pipe/island | 未测 |
| FLT-013 | 1 | `dest` 读与写:`dest != RTD_UNICAST`、`dest = RTD_UNREACHABLE` 赋值后下一跳清空 | T/protocols:89、296 | 用例:写进内核是 unreachable | filter, sys | kernel/foreign | 未测 |
| FLT-014 | 1 | `ifname = / != / ~ "模式"`;`ifname = ifname;`、`gw = gw;` 赋值会把多下一跳收成一个;`gw = ::` 判断没有网关 | P/services/ownerTableFollow.ts:79-81;T/protocols:661 | 用例:等价多路径 | filter | — | 未测 |
| FLT-015 | 1 | `krt_prefsrc = IP;`、`unset(krt_prefsrc);` | T/protocols:100-114 | 用例:内核 src | filter, sys | kernel/foreign | 未测 |
| FLT-016 | 2 | `ospf_metric1 = 10;` 在导出过滤器里把路由定为 E1 | T/protocols:660 | 用例:对端见 E1 | filter, ospf | — | 未测 |
| FLT-017 | 1 | `bgp_large_community`:`(a,b,c) ~ 列表`(b、c 可以是变量 / 参数)、`.add((a,b,变量))`、`列表 ~ [(a, b, *)]` | T/function.conf:70-82、180;IT:40、46 | 用例 | filter | bgp/ebgp | 未测 |
| FLT-018 | 1 | `bgp_large_community.delete([ … ])`:`(a, b, *)`、`(a, *, *)`、`(a, m..n, *)`、`(a, 6, 201..204)`、`(0..x, *, *)`、单个值、多行 | T/function.conf:133-207;R:importPreamble;IT:29-30 | 用例:每种写法 | filter | bgp/ebgp | 未测 |
| FLT-019 | 1 | `bgp_community`:`(a,b) ~`、`~ [(a, *)]`、`.add((a,b))`、`.delete([(*,*)])`、`.delete([(0, *), (a, *)])`、`.delete([(a,b)])` | IT:45-52;R:importPreamble、communityDeleteLines | 用例 | filter | bgp/ebgp | 未测 |
| FLT-020 | 1 | 对**没有**团体属性的路由做 `~`、`.delete`、`.add`:不出错,语义按空列表 | 全部策略 | 用例 | filter | bgp/ebgp | 未测 |
| FLT-021 | 1 | 重复 `.add` 不产生重复项;输出顺序与 bird 相同 | T/function.conf:180 | 用例:对端收到的原始字节 | filter, bgp | — | 未测 |
| FLT-022 | 1 | `bgp_path ~ [= * N * =]`、`[= * a..b * =]`;32 位 ASN;ASN 0 与 23456 | T/function.conf:64;IT:28 | 用例 | filter | filter/eval | 未测 |
| FLT-023 | 1 | `bgp_path.len / .first / .last / .last_nonaggregated`;空路径时的值 | T/rpki.conf:21;IT:25-26、48 | 用例:空路径、AS_SET 结尾 | filter | filter/eval | 未测 |
| FLT-024 | 1 | `bgp_path.prepend(N)` 与 `bgp_path.prepend(bgp_path.first)` 连续多次;对空路径 prepend | T/function.conf:154;IT:48;T/protocols:590 | 用例 | filter, bgp | filter/eval | 未测 |
| FLT-025 | 1 | `bgp_local_pref` 读、写、相减;没有该属性时读到的值(eBGP 导入时) | 策略 0027 | 用例 | filter | bgp/ebgp | 未测 |
| FLT-026 | 1 | `bgp_next_hop` 比较与赋值;在导出过滤器里赋值后覆盖 `next hop self/keep` 的结果 | IT:27、38;T/function.conf:174 | 用例:对端收到的下一跳 | filter, bgp | — | 未测 |
| FLT-027 | 1 | `bgp_origin = ORIGIN_IGP;` | T/protocols:591 | 用例 | filter | bgp/ebgp | 未测 |
| FLT-028 | 2 | `roa_check(表, net, asn)` 返回 `ROA_VALID/INVALID/UNKNOWN`;表空时 UNKNOWN | T/rpki.conf:21-24;IX:278-286 | 用例:maxlen、多条 ROA、AS0 | filter, rib | — | 未测 |
| FLT-029 | 1 | `net.type = NET_IP4 && !(net ~ 集合)` | T/downstream:17 | 用例 | filter | — | 未测 |
| FLT-030 | 1 | 常量表达式与集合里用已 `define` 的名字 | T/function.conf:28 等 | 用例 | conf, filter | filter/eval | 未测 |
| FLT-034 | 1 | 加载配置时就对常量表达式求值;求值出错(如除零)即配置错误,报 `文件:行:列 filter preevaluation, line N: …` 并拒绝加载 | B/filter/f-inst.c 常量折叠;实跑 | 用例 | conf, filter | — | 未测 |
| FLT-031 | 1 | 类型不符的比较(如 `net.len = "x"`)加载时**不报错**。过滤器运行出错时:日志字样、路由按拒绝处理、进程不退 | B/filter/filter.c | 用例 | filter | — | 未测 |
| FLT-032 | 2 | 过滤器"是否改变"的判断:只改注释、空白、无关函数不触发重载;改了它**调用的函数或引用的 define** 要触发 | B/filter/filter.c filter_same、B/conf/conf.c;A/bird/applier.go:copyTreeChanged 注释 | 用例(见 RCF-010) | filter, daemon | — | 未测 |
| FLT-033 | 2 | 同一批路由过真实结构的全套策略(upstream / peer / downstream / ibgp / 收集器 / IX,import 与 export),逐条结果与 bird 一致 | 真实配置 | 随机路由批量对拍 | filter | — | 未测 |
| FLT-090 | 2 | `filter/test.conf` 里全部 `bt_test_*` 通过(M6 才用到的类型可列例外) | B/filter/test.conf | 官方 `birdtest` 结果为准,rbird 提供等价入口 | filter | — | 未测 |

## 3. 路由表

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| RIB-001 | 1 | 选优总规则:preference 高者优先;同协议类型比协议自己的规则;不同协议同 preference 按 bird 的次序(`rte_better`) | B/nest/rt-table.c:709 | 用例 | rib | bgp/ibgp | 未测 |
| RIB-002 | 1 | 同一前缀多条路由的**排列顺序**与 `*` 标记(`show route` 逐条可见) | B/nest/rt-table.c:1302;P/services/ix/ixObserve.ts:158 | 用例:先后到达次序交换 | rib, cli | pipe/island | 未测 |
| RIB-003 | 1 | 路由更新替换旧路由(同来源),相同则忽略并计入 ignored | B/nest/rt-table.c:1290-1420 | 用例:计数 | rib | — | 未测 |
| RIB-004 | 1 | 递归下一跳(BGP `gateway recursive`):按 IGP 表最长匹配;IGP 度量参与选路;IGP 变化后所有依赖路由更新 | T/ibgp 全文;B/nest/rt-table.c:3632-3740 | 用例:切换与恢复 | rib | bgp/ibgp | 未测 |
| RIB-005 | 1 | 下一跳不可解析的 BGP 路由:留在表里但 `unreachable`,不参与选优的规则与 bird 相同 | B/nest/rt-table.c:709-735 | 用例 | rib | bgp/ibgp | 未测 |
| RIB-006 | 1 | 协议停用 / 会话断开时撤掉它的全部路由,别的协议同前缀的次优立即顶上,内核不出现空档 | A/bird/policyrule.go:4425 | 用例:用 `ip monitor` 看先后 | rib, sys | — | 未测 |
| RIB-007 | 1 | 导出过滤器把已导出的路由从"接受"变"拒绝"时发撤销 | B/nest/rt-table.c:850-1000 | 用例 | rib | — | 未测 |
| RIB-008 | 2 | 百万级路由表下的更新、撤销、遍历不阻塞控制口、OSPF、BFD | DESIGN 3;A/bird/sourceegress_live.go:74 | 性能用例 | rib | — | 未测 |
| RIB-009 | 2 | `show route` 边走边让出,客户端断开后立即停止遍历 | A/bird/livedownstream.go:46-49 | 用例:杀掉 birdc 后 CPU 回落 | cli, rib | — | 未测 |
| RIB-010 | 2 | 无效路由(bogon 前缀如 127/8 长度错误、组播等)`Ignoring bogus prefix … received via …` | B/nest/rt-table.c:1223-1262 | 用例 | rib | — | 未测 |
| RIB-011 | 1 | `show route` 不同前缀之间的先后与 bird 相同(按 32 位前缀哈希升序,同哈希后插入的在前;`show route in` 走 trie 时按前缀次序) | B/nest/rt-fib.c FIB_INSERT、B/lib/net.h;docs/requests/sys.md | 用例:不排序直接比 | rib, cli | cli/order | 未测 |

## 4. BGP

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| BGP-001 | 1 | eBGP 会话建立、收发 IPv4 / IPv6 单播(双栈单会话、v4 邻居发 v6 及反向) | T/upstream | 用例 | bgp | — | 未测 |
| BGP-002 | 1 | iBGP 会话,`multihop;`、loopback 源地址、`next hop keep ibgp; next hop self ebgp;` | T/ibgp:20-47 | 用例:对端收到的下一跳 | bgp | bgp/ibgp | 未测 |
| BGP-003 | 1 | `next hop self;`(eBGP 与收集器) `next hop keep;`(IX transit) | T/upstream:44;IX:232 | 用例 | bgp | bgp/ebgp | 未测 |
| BGP-047 | 1 | IPv6 直连会话宣告的下一跳带本机链路本地地址;该地址在**会话建立时**取定,当时接口还没有就只发全局地址,之后不补 | B/proto/bgp/bgp.c:2363-2375;实跑 | 用例:先起会话后给链路本地地址 | bgp | — | 未测 |
| BGP-004 | 1 | `rr client;`:反射、`originator_id` 与 `cluster_list`、环路丢弃 | T/ibgp:37 | 用例:三节点 | bgp | bgp/ibgp | 未测 |
| BGP-005 | 1 | iBGP 学来的不再发给普通 iBGP 邻居 | B/proto/bgp/attrs.c:1740 | 用例 | bgp | bgp/ibgp | 未测 |
| BGP-006 | 2 | `rs client;`:路径不加自己、下一跳保留、MED 等属性透传;不把路由发回来源(靠过滤器) | IX:173 | 用例 | bgp | — | 未测 |
| BGP-007 | 2 | `interpret communities off;` 与默认开(no-export、no-advertise 在哪些情况下拦截) | IX:176;B/proto/bgp/attrs.c:1740 | 用例:两种设置 | bgp | — | 未测 |
| BGP-008 | 1 | `local as X; neighbor A as Y;`、`local IP as X;`、`source address IP;`、`neighbor A port P as Y;` | T/upstream:29-34、T/protocols:722 | 用例 | bgp | — | 未测 |
| BGP-009 | 1 | `direct;` / 默认 eBGP 直连检查 / `multihop;` / `multihop N;`(发出的 TTL) | T/ibgp:22-23、IX:229 | 用例:抓 TTL | bgp, sys | — | 未测 |
| BGP-010 | 1 | `strict bind;`:只监听自己的地址;不写时监听通配地址;同一地址多个会话共用监听 | T/upstream:35、IX:175 | 用例:`ss -ltn` 对照 | bgp, sys | — | 未测 |
| BGP-011 | 2 | 本地地址还没配上时(strict bind 失败)的行为、日志与之后的恢复 | A/bird/applier.go:186 注释;B/proto/bgp/bgp.c:158-215 | 用例:先起进程后加地址 | bgp, sys | — | 未测 |
| BGP-012 | 2 | link-local 邻居:`neighbor fe80::x%if as Y; interface "if";` | T/upstream:30-33 | 用例 | bgp, sys | — | 未测 |
| BGP-013 | 2 | `password "…";` 与 `authentication md5;`(TCP MD5);密码错时连不上;改密码后的行为 | T/upstream:37、IX:179 | 用例 | bgp, sys | — | 未测 |
| BGP-014 | 2 | `passive on;`:不主动连;`show protocols` 显示 `Passive` | IX:174;B/proto/bgp/bgp.c:2982 | 用例 | bgp, cli | — | 未测 |
| BGP-015 | 1 | 计时器:`hold time` `keepalive time`(协商取小)、默认 240 / 三分之一、`connect retry time`、`error wait time a, b;`(指数退避)、`error forget time` | T/ibgp:28-34、IX:177-178 | 用例:对端停应答,按时断开与重连 | bgp | — | 未测 |
| BGP-016 | 2 | `graceful restart yes;` 与默认(aware):OPEN 能力位;对端重启时保留陈旧路由、超时清掉 | T/upstream:38 | 用例:杀对端再起 | bgp, rib | — | 未测 |
| BGP-017 | 2 | 本端 `graceful restart` 恢复(`-R` 与 `birdc graceful restart`) | B/nest/proto.c:1556-1690 | 用例 | daemon, bgp | — | 未测 |
| BGP-018 | 2 | `allow local as N;`:路径里允许出现自己 N 次;不写时丢弃 | T/upstream:31 | 用例:0/1/2 次 | bgp | — | 未测 |
| BGP-019 | 2 | `extended next hop;`(RFC 8950):v4 路由配 v6 下一跳,写进内核 `via inet6` | T/upstream:42、IX:233 | 用例 | bgp, sys | — | 未测 |
| BGP-020 | 1 | 能力协商:多协议、路由刷新、增强刷新、4 字节 AS、扩展消息(默认关)、GR、LLGR aware 等:默认发哪些、顺序与 bird 相同 | B/proto/bgp/packets.c:230-420 | 用例:抓 OPEN 逐字节 | bgp | — | 未测 |
| BGP-021 | 1 | UPDATE 编码:属性次序、标志位、同属性合并、撤销、MP_REACH / UNREACH、End-of-RIB | B/proto/bgp/attrs.c:1221、packets.c | 用例:抓包比语义 | bgp | — | 未测 |
| BGP-022 | 1 | 未知可选传递属性原样转发并置 partial 位 | B/proto/bgp/attrs.c | 用例 | bgp | — | 未测 |
| BGP-023 | 1 | 出错 UPDATE 按 RFC 7606 处理:按撤销对待、丢属性、断会话三档与 bird 相同 | B/proto/bgp/packets.c、attrs.c | 用例:一组坏报文 | bgp | — | 未测 |
| BGP-024 | 1 | 选路次序:可解析、local_pref、路径长、origin、MED(同邻居 AS)、eBGP 优先、IGP 度量、陈旧、router id / originator、cluster 长、邻居地址 | B/proto/bgp/attrs.c:2015-2160 | 用例:每一步一组 | bgp, rib | — | 未测 |
| BGP-025 | 1 | eBGP 默认 local_pref 100;iBGP 传 local_pref;eBGP 出方向去掉 local_pref 与(非起源的)MED | B/proto/bgp/attrs.c:1814-1985 | 用例 | bgp | bgp/ebgp | 未测 |
| BGP-026 | 1 | 收到路由刷新请求重发;`reload in` 发刷新请求;`reload out` 重发 | A/api/birdreload.go:50 | 用例 | bgp | — | 未测 |
| BGP-027 | 1 | 连接冲突处理(两边同时连) | B/proto/bgp/bgp.c:1690、packets.c | 用例:双向主动 | bgp | — | 未测 |
| BGP-028 | 1 | 断会话的 NOTIFICATION 代码:管理员关闭、重启、配置变更、协议删除、前缀超限各不相同,带说明文字 | B/proto/bgp/bgp.c:2215-2290 | 用例:对端日志 | bgp | — | 未测 |
| BGP-029 | 1 | 收到 NOTIFICATION / 连接被拒 / 对端不可达时 `show protocols` Info 列的字样(`Active        Socket: Connection refused` 等) | A/telemetry/telemetry.go:291;B/proto/bgp/bgp.c:2950-3000 | 用例 | bgp, cli | bgp/ebgp | 未测 |
| BGP-030 | 1 | 状态字样 `Idle Connect Active OpenSent OpenConfirm Established Close Passive Down` | A/api/handlers_s5.go:238、A/bird/policyrule.go:4523、P/services/ix/ixObserve.ts:18;B/bgp.c:2950 | 用例 | bgp, cli | — | 未测 |
| BGP-040 | 1 | `import limit … action restart`:断开后按错误等待时间自动重连;日志 `Protocol X hits route import limit (N), action: restart` | T/upstream:45;B/nest/proto.c:1870 | 用例 | bgp, rib | bgp/limit | 未测 |
| BGP-041 | 1 | `action disable`:协议停在 `down`,Info 列 `Automatic shutdown: Route limit exceeded`,不自动恢复;`enable` 之后重新连 | A/bird/ixwatch.go:31-55;P/services/ix/ixObserve.ts:19 | 用例 | bgp, cli | bgp/limit | 未测 |
| BGP-042 | 1 | 恰好等于上限不触发,多一条才触发;被导入过滤器拒绝的不计入 import limit | B/nest/proto.c:1893 | 用例 | rib | bgp/limit | 未测 |
| BGP-043 | 2 | 邻居地址所在接口 down:会话立即断(`check link` / 直连邻居消失),Info 为 `Neighbor lost` | B/proto/bgp/bgp.c:1815-1870 | 用例 | bgp, sys | — | 未测 |
| BGP-044 | 1 | 邻居从同一地址重连(对端重启):旧会话释放、新会话建立,路由不重复 | B/proto/bgp/bgp.c:1690 | 用例:杀对端 | bgp | — | 未测 |
| BGP-045 | 2 | 与别的实现互通:GoBGP、RouterOS 类(4 字节 AS、MP v4、大团体、hold 300) | T/protocols:720;R:peerIsRouterOS | GoBGP 用例;RouterOS 由上层实验覆盖 | bgp | — | 未测 |
| BGP-046 | 2 | `send hold time`(RFC 9687):对端不收时断开 | B/proto/bgp/bgp.c | 用例:对端停读 | bgp | — | 未测 |

## 5. OSPF

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| OSPF-001 | 2 | `protocol ospf v2` / `v3` 各一,多区域,区域号写成整数或点分 | T/protocols:641、679;真实配置 | 用例 | ospf | — | 未测 |
| OSPF-002 | 2 | `interface "名" { type ptp\|broadcast…; cost N; };` 默认 hello 10 / dead 40 | T/protocols:673 | 用例 | ospf | — | 未测 |
| OSPF-003 | 2 | `ptp netmask yes; ptp address yes;`(v2,与 RouterOS 互通) | T/protocols:673 | 用例:抓 hello 掩码 | ospf | — | 未测 |
| OSPF-004 | 2 | `stub; cost N;` 接口:宣告网段、不发 hello | T/protocols:673 | 用例 | ospf | — | 未测 |
| OSPF-005 | 2 | `stubnet P { cost N; };` | T/protocols:672、706 | 用例 | ospf | — | 未测 |
| OSPF-006 | 2 | `stub router yes;`:router-LSA 度量取最大,自己的网段仍可达,别人不穿它 | T/protocols:644 | 用例:三节点 | ospf | — | 未测 |
| OSPF-007 | 2 | `bfd yes;`:BFD 断立即拆邻居,不等 dead | T/protocols:673 | 用例:计时 | ospf, bfd | — | 未测 |
| OSPF-008 | 2 | 导入过滤器按 `net ~` 拒绝;导出 `none` 或只放主机路由作 E1(`ospf_metric1`) | T/protocols:647-666 | 用例 | ospf, rib | — | 未测 |
| OSPF-009 | 2 | 学到的路由来源区分 `OSPF / OSPF-IA / OSPF-E1 / OSPF-E2`,preference 150,度量与 `show route` 的写法 `(150/20)`、`E1` | T/protocols:104;B/proto/ospf/ospf.c:568 | 用例 | ospf, cli | — | 未测 |
| OSPF-010 | 2 | 等价多路径:默认开,上限 16,写进内核多下一跳 | B/proto/ospf/config.Y;P/services/ownerTableFollow.ts:80 | 用例 | ospf, sys | — | 未测 |
| OSPF-011 | 2 | LSA 老化、刷新、MaxAge 清除、序号处理、自生成旧 LSA(重启后) | B/proto/ospf/lsupd.c、topology.c | 用例:重启节点 | ospf | — | 未测 |
| OSPF-012 | 2 | 链路断、恢复、单向丢包、对端重启:收敛时间与 bird 相当 | 实验 fault.sh | 用例 | ospf | — | 未测 |
| OSPF-013 | 2 | 改 cost 只重发 LSA 不断邻居;加删接口不影响其余邻居 | A/bird/applier.go 注释;B/proto/ospf/ospf.c:675 | 用例(RCF-*) | ospf | — | 未测 |
| OSPF-014 | 2 | 邻居表的 `State`:`Full/PtP` `Full/DR` `Full/BDR` `Full/Other` `Init/…` `Loading/…` | A/bench/watch.go:53;A/telemetry/telemetry.go:546 | 用例 | ospf, cli | — | 未测 |
| OSPF-015 | 2 | 协议 loopback 地址变化(lo 地址增删)后 LSA 更新 | T/protocols:657 | 用例 | ospf, sys | — | 未测 |
| OSPF-016 | 2 | v3 使用 link-local 下一跳;`show route` `via fe80::… on if` | T/protocols:679 | 用例 | ospf | — | 未测 |
| OSPF-017 | 2 | 与官方 bird 混跑:同一区域里一台换成 rbird,数据库与路由一致 | DESIGN 1 | 用例:LSDB 对照 | ospf | — | 未测 |

## 6. BFD

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| BFD-001 | 2 | `protocol bfd { interface "x" { min rx interval N ms; min tx interval N ms; multiplier N; }; }`,按接口取参数 | T/protocols:630-638 | 用例 | bfd | — | 未测 |
| BFD-002 | 2 | 会话由 OSPF 请求建立,邻居没了自动删除;v4 与 v6 link-local 各一个会话 | T/protocols:673 | 用例 | bfd, ospf | — | 未测 |
| BFD-003 | 2 | 检测时间 = 协商间隔 × 倍数;慢启动(未 up 时 1 秒);抖动 | B/proto/bfd/bfd.c:216-260 | 用例:停对端计时 | bfd | — | 未测 |
| BFD-004 | 2 | UDP 3784 / 源端口范围 / TTL 255 检查 / 单跳 | B/proto/bfd/packets.c | 用例:抓包 | bfd, sys | — | 未测 |
| BFD-005 | 2 | 改间隔不断会话(Poll / Final 序列) | B/proto/bfd/bfd.c:279-310、558 | 用例 | bfd | — | 未测 |
| BFD-006 | 2 | 对端管理性关闭(AdminDown)与检测超时的区别 | B/proto/bfd/bfd.c:314-370 | 用例 | bfd | — | 未测 |
| BFD-007 | 2 | 全表收敛、`show route` 大查询、CPU 抢占时不误报断线 | DESIGN 5.6 | 压力用例 | bfd, daemon | — | 未测 |

## 7. RPKI

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| RPKI-001 | 2 | `protocol rpki { roa4 { table r4; }; roa6 { table r6; }; remote "主机名或地址" port N; retry N; refresh N; expire N; }`,主机名要解析 | T/rpki.conf:10-17 | 用例:本地假 RTR 服务 | rpki | — | 未测 |
| RPKI-002 | 2 | 协议版本协商(2→1→0),Serial / Reset Query,增量更新 | B/proto/rpki/packets.c | 用例 | rpki | — | 未测 |
| RPKI-003 | 2 | 服务器断开:`expire` 之前保留 ROA,过期后清空 | B/proto/rpki/rpki.c:512 | 用例 | rpki | — | 未测 |
| RPKI-004 | 2 | 两个以上 rpki 协议共用同一对 ROA 表;一个断开不影响另一个提供的记录 | IX:273-277 | 用例 | rpki, rib | — | 未测 |
| RPKI-005 | 2 | ROA 变化时自动对用了 `roa_check` 的通道重新过滤(默认 `rpki reload on`);重载只改结果变了的路由 | B/nest/proto.c:315-450 | 用例:撤一条 ROA,INVALID 变化 | rib, rpki | — | 未测 |
| RPKI-006 | 2 | `show protocols all` 的 RPKI 段字样 | B/proto/rpki/rpki.c:892-970 | 用例 | rpki, cli | — | 未测 |
| RPKI-007 | 2 | 服务器连不上、返回错误报文、数据不全时:不清已有记录,按 retry 重试 | B/proto/rpki/rpki.c:416-520 | 用例 | rpki | — | 未测 |

## 8. 控制口与命令

agent、守护、平台、实验脚本实际执行的每一条命令。"依赖"写的是解析代码真正看的东西;**就算解析代码只看其中几个词,输出仍按整行逐字比较**(归一化只处理时间与计数)。

### 8.1 连接与协议

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| CMD-001 | 1 | 官方 2.17.5 `birdc` 原样可用:UNIX 流套接字、行协议、4 位应答码 + `-` / 空格、续行以空格开头 | DESIGN 2;B/client/client.c:270-300 | 用例:一律用官方 birdc | cli | cli/show | 未测 |
| CMD-002 | 1 | 欢迎行 `0001 BIRD 2.17.5 ready.`,**恰好三个词**(版本号后不得再有带空格的后缀) | A/bird/sourceegress_live.go:99、253 | 用例 | cli | cli/show | 未测 |
| CMD-003 | 1 | 默认套接字路径 `/run/bird/bird.ctl`:遥测、`/metrics`、`reload in`、测速监视直接执行 `birdc`,**不带 `-s`** | A/telemetry/telemetry.go:309、552;A/api/handlers_s5.go:105、233;A/api/birdreload.go:30、50;A/bench/watch.go:41 | 用例:不带 -s | cli, daemon | daemon/unit | 未测 |
| CMD-004 | 1 | `birdc -r`(先发 `restrict`):回 `Access restricted`;写命令回 `8007 Access denied`,`birdc` 以 1 退出 | A/bird/policyrule.go:4556;实跑 | 用例 | cli | cli/show | 未测 |
| CMD-005 | 1 | 退出码规则由应答码决定:≥8000 → 1。所以每条应答的**编号**也要一致 | B/client/client.c:200;A/bird/sourceegress_live.go:200 | 用例:`birdc -v` 比编号 | cli | cli/show | 未测 |
| CMD-006 | 1 | 套接字权限 0660,`-u/-g` 时属主为指定用户;退出时删除;启动时覆盖残留文件 | B/sysdep/unix/main.c:561-600;A/bird/instance.go:322、459 | 用例 | cli, daemon | daemon/unit | 未测 |
| CMD-007 | 1 | 多个客户端同时连接;一个客户端的大查询不挡别的客户端 | A/bird/livedownstream.go:47;A/guard/selfcheck.go:35 | 用例:并发 | cli | — | 未测 |
| CMD-008 | 1 | 客户端半途被杀:释放资源、停止遍历 | A/bird/livedownstream.go:48 | 用例 | cli | — | 未测 |
| CMD-009 | 1 | 客户端不读(输出堵住):内存不涨,别的客户端不受影响 | B/nest/cli.c | 用例 | cli | — | 未测 |
| CMD-010 | 1 | 命令关键字可缩写到不歧义(`show proto`、`sh ro`)与 `?` 帮助(由 birdc 本地完成) | B/client/commands.c;实验脚本 | 用例 | cli | — | 未测 |
| CMD-011 | 1 | 认不出的命令、语法错误:`9001 syntax error, unexpected …`,退出码 1;agent 用小写匹配 `syntax error` | A/bird/policyrule.go:4566;实跑 | 用例 | cli | cli/show | 未测 |
| CMD-012 | 1 | 套接字不存在 / 没人听:birdc 自己的 `Unable to connect to server control socket`;守护进程崩溃时连接立即断(birdc 报 `Connection closed`),agent 据此重试 | A/bird/birdc.go:95-99 | 用例 | daemon | daemon/unit | 未测 |

### 8.2 查询命令

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| CMD-020 | 1 | `show status`:`BIRD 2.17.5`、`Router ID is`、`Hostname is`、`Current server time is`、`Last reboot on`、`Last reconfiguration on`、`Daemon is up and running` | A/bird/birdc.go:138-150;A/guard/rollback.go:225 | 用例 | cli | cli/show | 未测 |
| CMD-021 | 2 | 重配置没完成时末行为 `Reconfiguration in progress`(平台的收敛接口靠它) | A/api/handlers.go:1128 | 用例:制造慢关闭的会话 | cli, daemon | — | 未测 |
| CMD-022 | 1 | `show protocols`:表头 `Name Proto Table State Since Info`,列宽 10/10/10/6/12;单通道协议显示表名,多通道显示 `---` | A/bird/policyrule.go:4475(按空白分列:0 名 1 类型 3 状态,末列 Info);A/telemetry/telemetry.go:317;A/api/handlers_s5.go:123 | 用例 | cli | cli/show | 未测 |
| CMD-023 | 1 | `Since` 列:`iso long` 时是"日期 时间"两个词;默认格式是一个词(当天 `HH:MM:SS.mmm`,更早只有日期);**Active↔Connect 重试不刷新它** | P/routes/overview.ts:80-96;A/bird/ixwatch.go:44-48 | 用例 | cli, bgp | cli/show | 未测 |
| CMD-024 | 1 | 类型名大小写:`BGP OSPF Static Direct Device Kernel Pipe BFD RPKI`;状态 `up start down stop` | A/guard/selfcheck.go:167;A/bird/ixwatch.go:42 | 用例 | cli | bgp/ebgp | 未测 |
| CMD-025 | 1 | Info 列末词 `Established` 恰为一个词(agent 取最后一列比较) | A/bird/policyrule.go:4523 | 用例 | cli | bgp/ebgp | 未测 |
| CMD-026 | 1 | `show protocols 名`、`show protocols "通配"` | 实验脚本 | 用例 | cli | cli/show | 未测 |
| CMD-027 | 1 | `show protocols all`:BGP 段(`BGP state:` `Neighbor address:` `Neighbor AS:` `Local AS:` `Last error:` 能力、计时器、`Channel ipv4`、`Routes: N imported, N exported, N preferred`、五列统计) | A/api/handlers_s5.go:117-180;A/telemetry/telemetry.go:323;A/bird/instance.go:457-468 | 用例:每种状态一份 | cli, bgp | — | 未测 |
| CMD-028 | 1 | `Routes:` 行**没有** filtered 一段(只有 `import keep filtered` 时才有);agent 正则要求 `imported,` 后直接 `exported` | A/api/handlers_s5.go:117 | 用例 | cli | bgp/ebgp | 未测 |
| CMD-029 | 1 | `show protocols all` 里 pipe、static、kernel、direct、device、ospf、bfd 各段 | B/proto/pipe/pipe.c:208-268、B/nest/proto.c:2098 | 用例 | cli | — | 未测 |
| CMD-030 | 1 | `show route`:`Table 名:` 头、`%-20s` 前缀列、同前缀续行前缀留空、`类型 [协议 时间 from 源] * (优先级/度量) [AS来源i]`、`\tvia X on 接口 [onlink] [weight N]`、`\tdev 接口` | A/bird/policyrule.go:2789-2815(正则取行首前缀;`" * "` 判最优);P/services/ix/ixObserve.ts:165-180;B/nest/rt-show.c:41-100 | 用例 | cli | bgp/ebgp | 未测 |
| CMD-031 | 1 | 目的类型字样:`unicast blackhole unreachable prohibited`(是 `prohibited`,不是 `prohibit`) | 实跑 | 用例 | cli | cli/show | 未测 |
| CMD-032 | 1 | `show route all` 的属性行:`Type: BGP univ`、`BGP.origin: IGP`、`BGP.as_path:`、`BGP.next_hop:`(v6 可两个)、`BGP.local_pref:`、`BGP.med:`、`BGP.community: (a,b)`、`BGP.large_community: (a, b, c)`、`Kernel.prefsrc:`、`OSPF.metric1:` 等,次序与格式 | P/services/ix/ixObserve.ts:172-181;B/nest/rt-attr.c rta_show | 用例:各属性一份 | cli | — | 未测 |
| CMD-033 | 1 | `show route protocol 名 [all]`:只列该协议的路由,不是最优的也列、不带 `*` | A/bird/policyrule.go:945;P/services/ix/ixObserve.ts:209;A/bird/birdc.go:ShowRoute | 用例 | cli | bgp/ebgp | 未测 |
| CMD-034 | 1 | `show route primary protocol X count` → `N of M routes for K networks in table T`,每张表一行;agent 正则按表名末位 4 / 6 分族 | A/bird/sessionlimit.go:935-950 | 用例 | cli | cli/show | 未测 |
| CMD-035 | 1 | `show route 前缀 protocol 协议 primary`:有 → 列出;前缀存在但最优的不是该协议 → 没有路由行;前缀不存在 → `8001 Network not found`,退出码 1 | A/bird/sourceegress_live.go:92-110、199-203 | 用例:三种情况 | cli | cli/show | 未测 |
| CMD-036 | 1 | `show route count` → 每表一行 + `Total: N of M routes for K networks in T tables`;不带 table 时走**每种类型的第一张表**:`master4`、`master6`,开了 RPKI 还有第一张 `roa4` / `roa6` 表(它们也计入 Total) | A/guard/selfcheck.go:181-201;B/nest/rt-show.c:403、B/nest/rt-table.c:2933 | 用例 | cli | cli/show | 未测 |
| CMD-037 | 1 | `show route table 名 count`(单表,无 Total 行) | A/bird/islandlatch.go:75、174 | 用例 | cli | cli/show | 未测 |
| CMD-038 | 1 | `show route where 过滤表达式`(整个表达式作为一个参数传入;`(a, 8, 3) ~ bgp_large_community`) | A/bird/livedownstream.go:155 | 用例 | cli, filter | cli/show | 未测 |
| CMD-039 | 1 | `show route for 前缀\|地址 [all]`:最长匹配 | P/services/ix/ixObserve.ts:222;实验脚本 | 用例 | cli | cli/show | 未测 |
| CMD-040 | 1 | `show route 前缀 all`、`show route all for 前缀`、`show route table T all`、`show route export 协议`、`import/noexport/filtered` 等组合 | 平台诊断接口可传任意 show 参数(A/api/handlers.go:844) | 用例:常用组合 | cli | — | 未测 |
| CMD-041 | 2 | 遍历期间发生重配置:输出到此为止,末行 `8004 Stopped due to reconfiguration` | A/bird/livedownstream.go:201 | 用例 | cli, rib | — | 未测 |
| CMD-042 | 1 | `show interfaces`:`名 up\|down (index=N)`、标志行、`\t地址/长度 (Preferred, scope …)`;平台据此判断并**删地址**,多报、错报会误删 | P/services/gatewayBind.ts:260-280 | 用例:含 dummy、别名地址、peer 地址 | cli, sys | cli/show | 未测 |
| CMD-043 | 1 | `show interfaces summary` | 诊断接口 | 用例 | cli | cli/show | 未测 |
| CMD-044 | 1 | `show memory`(字样与列;数值不比) | A/bird/instance.go:443 | 用例 | cli | — | 未测 |
| CMD-045 | 2 | `show ospf neighbors`(全部实例,每个以 `名:` 开头)与 `show ospf neighbors 协议`:列 `Router ID Pri State DTime Interface Router IP` | A/telemetry/telemetry.go:546-581(以 `:` 结尾的行分族;≥5 列);A/bench/watch.go:54;A/guard/selfcheck.go:168(数 `Full` 出现次数) | 用例 | cli, ospf | — | 未测 |
| CMD-046 | 2 | 没有 OSPF 协议时 `There is no OSPF protocol running`,退出码 1;协议没起来时 `名: is not up` | 实跑;B/proto/ospf/ospf.c:785 | 用例 | cli | cli/show | 未测 |
| CMD-047 | 2 | `show ospf topology 协议`:空行分段,`\trouter R`、`\t\tdistance N`、`\t\trouter R metric N`、`unreachable` | A/bird/sourceegress_live.go:245-277 | 用例 | cli, ospf | — | 未测 |
| CMD-048 | 2 | `show ospf topology all 协议`、`show ospf state [all]`、`show ospf interface`、`show ospf`、`show ospf lsadb` | 实验脚本;诊断接口 | 用例 | cli, ospf | — | 未测 |
| CMD-049 | 2 | `show bfd sessions [协议]`(含表头列宽)与 `all` | 实验脚本;B/proto/bfd/bfd.c:1189-1285 | 用例 | cli, bfd | — | 未测 |
| CMD-050 | 1 | `show static [协议]`、`show symbols` | 诊断接口 | 用例 | cli | cli/show | 未测 |
| CMD-051 | 2 | `eval 表达式` | 诊断接口 | 用例 | cli, filter | filter/eval | 未测 |

### 8.3 写命令

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| CMD-060 | 1 | `configure check "路径"`:成功行 `Reading configuration from …` + `Configuration OK`;**不影响在跑的配置**;失败 `8002 文件:行:列 …` 退出 1 | A/bird/birdc.go:47-56 | 用例 | cli, conf | reconf/undo | 未测 |
| CMD-061 | 1 | `configure`:立即完成答 `0003 Reconfigured`;有协议要等关闭答 `0004 Reconfiguration in progress`;正忙答 `0005 … already in progress, queueing new config`。主实例的 agent 认 `Reconfigur`/`reconfigur`,**IX 实例只认 `Reconfigured`,否则回滚** | A/bird/birdc.go:88、A/bird/instance.go:296、A/guard/rollback.go:241;B/sysdep/unix/main.c:320-335 | 用例:改会话参数 / 删会话 / 加会话各答什么 | cli, daemon | — | 未测 |
| CMD-062 | 1 | `configure "文件"`、`configure soft`、`configure soft "文件" timeout N` 的组合 | DESIGN 2 | 用例 | cli | reconf/undo | 未测 |
| CMD-063 | 1 | `configure timeout N`:`Undo scheduled in N s`;不写 N 时默认 300 | A/bird/birdc.go:62;B/sysdep/unix/main.c:356-372 | 用例 | cli, daemon | reconf/undo | 未测 |
| CMD-064 | 1 | `configure confirm`:有待确认 `Reconfiguration confirmed`;没有 `Nothing to do`(编号 0019,退出码 0) | A/bird/birdc.go:105-123;实跑 | 用例 | cli | reconf/undo | 未测 |
| CMD-065 | 1 | `configure undo`:`Undo requested` + 结果;连着第二次 `Nothing to do` | A/bird/birdc.go:126;B/conf/conf.c:432-490 | 用例 | cli, daemon | reconf/undo | 未测 |
| CMD-066 | 1 | `configure status`:含 `Configuration unconfirmed, undo in N s` | 实跑 | 用例 | cli | reconf/undo | 未测 |
| CMD-067 | 1 | `enable / disable / restart 协议`:`名: enabled`、`already enabled`、`disabled`、`already disabled`、`restarted` | A/bird/policyrule.go:4559;A/bird/ixwatch.go:86 | 用例 | cli, daemon | cli/write | 未测 |
| CMD-068 | 1 | 同上带引号的通配:`disable "island4_*"`(agent 把双引号作为参数的一部分传入),逐个协议回一行 | A/bird/islandlatch.go:160、194 | 用例 | cli | cli/write | 未测 |
| CMD-069 | 1 | 通配无匹配 `8003 No protocols match`;名字不存在 `9001 syntax error, unexpected CF_SYM_UNDEFINED, …`:退出码都是 1 | A/bird/policyrule.go:4566;实跑 | 用例 | cli | cli/write | 未测 |
| CMD-070 | 1 | `reload in 协议`、`reload out 协议`、`reload 协议\|"通配"\|all`:`名: reloading`;协议没 up 时**没有任何输出**、退出码 0 | A/api/birdreload.go:50;实跑 | 用例 | cli, rib | cli/write | 未测 |
| CMD-071 | 1 | `disable static` 协议:路由立即撤、pipe 与内核表同步撤;`enable` 后恢复 | A/bird/policyrule.go:4430-4434 | 用例 | rib, sys | cli/write | 未测 |
| CMD-072 | 1 | `down`:`Shutdown requested`,进程退出(systemd `ExecStop`) | 主单元(见 LIFE-010) | 用例 | daemon | daemon/unit | 未测 |
| CMD-073 | 2 | `debug 协议 all\|off\|{ states, events, … }`、`echo`、`timeformat`、`restrict` | 实验脚本 | 用例 | cli | — | 未测 |
| CMD-074 | 6 | `graceful restart`、`dump …`、`mrtdump …`、`mrt dump` | B/sysdep/unix/config.Y | M6 | daemon | — | 未测 |

### 8.4 响应时限(忙的时候也要做到)

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| CMD-080 | 4 | `show ospf neighbors` 在 1 秒内答完;连续两次超时或 1.5 秒无成功读数会中断测速 | A/bench/watch.go:22-24 | 压力用例 | cli, ospf | — | 未测 |
| CMD-081 | 4 | 单条精确前缀的 `show route P protocol X primary`、`show ospf topology X` 在 2 秒内 | A/bird/sourceegress_live.go:74 | 压力用例 | cli, rib | — | 未测 |
| CMD-082 | 4 | `show protocols`、`show route count` 在 20 秒内(守护自检) | A/guard/selfcheck.go:149 | 压力用例 | cli | — | 未测 |
| CMD-083 | 4 | `show route protocol X`(按会话列源)在 agent 的扫描时限内;全表 `show route where …` 30 秒内 | A/bird/livedownstream.go:56;A/bird/policyrule.go:937 | 压力用例 | cli, rib | — | 未测 |
| CMD-084 | 4 | `configure` 不比 bird 慢(bird 在全表节点 5–13 分钟;调用方上限 25 分钟) | A/hostcmd/hostcmd.go:37;A/guard/snapshot.go:164 | 性能用例 | daemon | — | 未测 |

## 9. 重配置

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| RCF-001 | 1 | 配置没变时 `configure`:一个协议都不重启,BGP 会话不断、路由不重发、内核不动 | A/bird/applier.go:copyTreeChanged | 用例:对端收不到任何 UPDATE,`ip monitor` 无事件 | daemon, 全部 | — | 未测 |
| RCF-002 | 1 | 只重启真正变了的协议;加一个会话不影响别的;日志 `Adding/Removing/Restarting protocol X` | T/protocols:10-14 注释;B/nest/proto.c:1379-1420 | 用例 | daemon | — | 未测 |
| RCF-003 | 1 | 每种协议"可以不重启就改"的项与 bird 相同(BGP:过滤器、描述、limit、preference、部分计时器;OSPF:cost、hello、增删接口;static:路由表;direct:接口模式;pipe:过滤器) | 各协议 `*_reconfigure` | 用例:每项一次,比日志 | 各协议 | — | 未测 |
| RCF-004 | 1 | static 改一条路由:只动那一条 | B/proto/static/static.c:689-770 | 用例 | rib | — | 未测 |
| RCF-005 | 1 | 改不了的必须重启:BGP 换邻居地址 / AS / 源地址 / 密码 / TTL / rr client / strict bind;kernel 换表号、metric、**scan time** 或 learn | B/proto/bgp/bgp.c:2726;B/sysdep/unix/krt.c:1141 | 用例 | bgp, sys | — | 未测 |
| RCF-006 | 1 | 配置错误时 `configure` 报错且**在跑的配置完全不变** | A/bird/birdc.go:79 | 用例 | daemon | reconf/undo | 未测 |
| RCF-007 | 1 | 改 router id:哪些协议重启与 bird 相同 | B/conf/conf.c:255-275、config.Y | 用例 | daemon | — | 未测 |
| RCF-010 | 1 | 导入过滤器变了:自动重新过滤(BGP 靠路由刷新或内部保留),日志 `Channel X.ipv4 changed import`、`Reloading channel X.ipv4` | A/api/birdreload.go:16 注释;B/nest/proto.c:897-910 | 用例:对端支持 / 不支持刷新 | bgp, rib | — | 未测 |
| RCF-011 | 1 | 导出过滤器变了:重新导出,只发有变化的;`changed export` | B/nest/proto.c:900 | 用例 | bgp, rib | — | 未测 |
| RCF-012 | 1 | `configure soft`:过滤器变化不触发重载,新路由用新过滤器 | B/nest/proto.c:1268-1310 | 用例 | daemon | — | 未测 |
| RCF-013 | 1 | **重配置会重新打开被命令 `disable` 的协议**(配置里没写 disabled 的);agent 依赖这一点并在重载后补关 | A/bird/afterreload.go:9;A/bird/islandlatch.go:126-127;B/nest/proto.c:1276 | 用例 | daemon | cli/write | 未测 |
| RCF-014 | 1 | `configure timeout` 到时自动回到旧配置;超时前再 `configure`、`confirm`、`undo` 的效果 | B/conf/conf.c:350-520 | 用例:四种次序 | daemon | reconf/undo | 未测 |
| RCF-015 | 1 | 重配置进行中再来一次:排队,只保留最后一次;`undo` 取消排队的 | B/conf/conf.c:376-400、462-480 | 用例 | daemon | — | 未测 |
| RCF-016 | 1 | 增删 `table`:有协议用着的表随协议一起处理,不泄漏 | B/nest/rt-table.c:3033 | 用例:来回切 20 次看内存 | rib | — | 未测 |
| RCF-017 | 1 | 反复重配置 100 次:内存不涨、描述符不涨 | DESIGN 1.5 | 用例 | 全部 | — | 未测 |
| RCF-018 | 2 | 从旧配置到新配置,内核里没有变化的路由不闪断 | A/bird/policyrule.go:4425 | 用例:`ip monitor route` | sys, rib | — | 未测 |
| RCF-019 | 1 | 通道增删(单族变双栈):BGP 是否重启与 bird 相同 | B/nest/proto.c:925-960 | 用例 | bgp | — | 未测 |

## 10. 内核路由

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| KRN-001 | 1 | 写入的路由:`proto bird`(12)、指定 `metric`、指定表、直连写 `scope link`、经网关写 `scope global` | A/bird/ownerfollow.go:33-48;实跑 | 用例:`ip -N -d route` | sys | static/nexthop | 未测 |
| KRN-002 | 1 | `src`(prefsrc)、`onlink`、多下一跳(`nexthop … weight`)、`unreachable/blackhole/prohibit` 类型 | T/protocols:100-114、247 | 用例 | sys | static/nexthop | 未测 |
| KRN-003 | 1 | v6:替换用"先加后删"还是 replace、metric 相同的并存规则,与 bird 的可见结果一致(不出现重复、不丢) | B/sysdep/linux/netlink.c:1515-1560 | 用例 | sys | — | 未测 |
| KRN-004 | 1 | **只动自己的**:同表里 `proto boot/static` 的 throw、unreachable 默认(metric 4278198272)、metric 100 的静态默认,任何时候都不删不改;同前缀不同 metric 并存 | A/bird/policyrule.go:3143;A/bird/sourceegress_table.go:445-460;A/bird/ownerfollow.go:9-16 | 用例:预先放好这些路由,跑完整个生命周期再比 | sys | kernel/foreign | 未测 |
| KRN-005 | 1 | 别的程序删了自己的路由:下一次扫描(按 `scan time`)补回;补回之前不告警不崩 | T/protocols:78-80;A/bird/sourceegress_table.go:451 | 用例:scan time 2 | sys | kernel/foreign | 未测 |
| KRN-006 | 1 | 表里多出 `proto bird` 但自己没有的路由:扫描时删掉 | B/sysdep/unix/krt.c:633-720 | 用例 | sys | kernel/foreign | 未测 |
| KRN-007 | 1 | **正常退出时清掉自己写的全部路由**(没有 persist);`persist` 时保留 | B/sysdep/unix/krt.c:1117-1140;实跑 | 用例 | sys, daemon | kernel/foreign | 未测 |
| KRN-008 | 1 | 被 `kill -9` 或崩溃后路由留着;重启后对账:相同的不删不重写成空档,多余的删掉 | DESIGN 5.4;B/krt.c:660-700 | 用例:`ip monitor` 无空档 | sys, daemon | — | 未测 |
| KRN-009 | 1 | 启动后第一次扫描前不动内核(`initialized`);首次装入完成前不删旧的 | B/sysdep/unix/krt.c:975、640 | 用例 | sys | — | 未测 |
| KRN-010 | 1 | netlink 写入失败(网关不可达、接口刚删):日志 `Netlink: …`、`show route` 里 `!` 标记、之后扫描重试 | B/sysdep/linux/netlink.c:276、B/nest/rt-show.c:70 | 用例 | sys, cli | — | 未测 |
| KRN-011 | 2 | netlink 通知丢失(缓冲溢出):`Kernel dropped some netlink messages, will resync on next scan.`,之后状态正确 | B/sysdep/linux/netlink.c:2009 | 用例:大量外部改动 | sys | — | 未测 |
| KRN-012 | 1 | 按表扫描(不扫别的表);表里有别的程序的大量路由时不受影响 | P/services/ownerTableFollow.ts:68;B/netlink.c:127 | 用例 | sys | — | 未测 |
| KRN-013 | 1 | 接口 down 时内核自己删了路由:bird 侧对应路由已失效;接口恢复后重新写入 | B/sysdep/unix/krt.c:980 | 用例 | sys | static/nexthop | 未测 |
| KRN-014 | 1 | 目标内核表不存在或为空:直接写,不需要预先建 | 主表 1000 等 | 用例 | sys | kernel/foreign | 未测 |
| KRN-015 | 1 | 默认路由只有过滤器放行时才写(表 1000 拒绝,出向表 / 归属表写) | T/protocols:94、297 | 用例 | sys | kernel/foreign | 未测 |
| KRN-016 | 1 | `krt_prefsrc` 指向的地址不在本机:内核拒绝,记日志,不影响其余 | B/netlink.c | 用例 | sys | — | 未测 |
| KRN-017 | 5 | 使用内核下一跳对象时,`ip route` 的可见输出、`ip route get fibmatch` 仍能被 agent 解析(`via X dev Y`,不是只有 `nhid N`) | A/bird/sourceegress_live.go:115-143 | 用例 | sys | — | 未测 |
| KRN-018 | 1 | 从 bird 换成 rbird、再换回:先停后起,内核路由最终一致,且不残留 | DESIGN 1 | 用例:两个方向 | sys, daemon | — | 未测 |

## 11. 进程、信号、日志、systemd

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| LIFE-001 | 1 | `bird -c 配置 -s 套接字 -P pid文件`:转后台,父进程在**初始化完成后**以 0 退出 | 主单元 `Type=forking`;B/sysdep/unix/main.c:1050-1090 | 用例 | daemon | daemon/unit | 未测 |
| LIFE-002 | 1 | `-f` 前台;`-d` 前台且日志到 stderr;`-D 文件` | A/bird/instance.go:127 | 用例 | daemon | — | 未测 |
| LIFE-003 | 1 | `-p -c 配置`:只检查。对 0 / 错 1;错误写 stderr,形如 `bird: 文件:行:列 说明` | A/bird/instance.go:255;主单元 `ExecStartPre`;实跑 | 用例 | daemon, conf | conf/errors | 未测 |
| LIFE-004 | 1 | `--version` 输出到 **stderr**,首行须匹配 `^BIRD( version)? 2\.17\.5(空白\|行尾)`。不匹配时安装脚本会**重新编译官方 bird 并覆盖二进制** | agent/scripts/install.sh:189-195、agent-self-update.sh:56-62;实跑 | 用例 | daemon | daemon/unit | 未测 |
| LIFE-005 | 1 | 安装位置不变:`/usr/local/sbin/bird`、`/usr/local/sbin/birdc`;IX 实例从 birdc 所在目录找 `bird` | A/bird/instance.go:115-118 | 部署说明 + 用例 | daemon | — | 未测 |
| LIFE-006 | 1 | pid 文件:内容 `PID\n`,退出时删除;转后台后写的是子进程的 | 主单元 `PIDFile`;B/main.c:680-730 | 用例 | daemon | daemon/unit | 未测 |
| LIFE-007 | 1 | 配置文件打不开、语法错时不启动,退出码非 0 | B/main.c:258 | 用例 | daemon | conf/errors | 未测 |
| LIFE-008 | 1 | `-u 用户 -g 组` 降权后仍能写内核路由、开特权端口(保留 CAP_NET_ADMIN / NET_BIND_SERVICE / NET_RAW) | B/sysdep/linux/syspriv.h | 用例 | daemon, sys | — | 未测 |
| LIFE-009 | 1 | `-l`(当前目录找配置与套接字)、`-R` | B/main.c:930 起 | 用例 | daemon | — | 未测 |
| LIFE-010 | 1 | 主单元原样可用:`Type=forking`、`PIDFile`、`ExecStartPre=bird -p`、`ExecReload=birdc configure`、`ExecStop=birdc down`、`KillMode=process`、`Restart=on-failure`、`RuntimeDirectory=bird` | agent/scripts/install.sh:419-445 | 隔离环境里用 systemd 起停 | daemon | — | 未测 |
| LIFE-011 | 1 | IX 单元原样可用:`Type=simple`、`-f`、`Restart=on-failure` | A/bird/instance.go:121-131 | 同上 | daemon | — | 未测 |
| LIFE-012 | 1 | SIGTERM 正常退出(SIGINT 没有接管,前台按 Ctrl-C 直接死、内核路由留着):撤路由、发 NOTIFICATION、删套接字与 pid、退出码 0(systemd 不当成失败重启) | B/main.c:775-830、735 | 用例 | daemon | — | 未测 |
| LIFE-013 | 1 | SIGHUP 重载配置;配置错误时只记日志 | B/main.c:270-285 | 用例 | daemon | daemon/unit | 未测 |
| LIFE-014 | 6 | SIGUSR1 转储内部状态 | B/main.c:783 | M6 | daemon | — | 未测 |
| LIFE-015 | 1 | 套接字路径已有**活着的**另一个实例时的行为(bird 直接 unlink 抢占) | B/main.c:575 | 用例 | daemon | — | 未测 |
| LIFE-016 | 1 | 启动次序:接口还没出现、上游地址还没配上也能起,之后自动生效 | T/upstream:35;真实节点开机 | 用例 | sys, bgp | — | 未测 |
| LIFE-017 | 1 | `down` 期间 `show status` 等命令的应答(`Shutdown in progress`) | B/nest/cmds.c:41 | 用例 | cli, daemon | — | 未测 |
| LIFE-018 | 1 | 关闭耗时:全表时也要在 systemd 默认 90 秒内退出 | A/hostcmd/hostcmd.go:35 | 性能用例 | daemon | — | 未测 |

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| LOG-001 | 1 | 行格式:文件 / stderr `时间 <级别> 正文`,级别 `<INFO> <WARN> <ERR> <RMT> <TRACE> <AUTH> <FATAL> <BUG> <DBG>` | B/sysdep/unix/log.c | 用例 | daemon | daemon/unit | 未测 |
| LOG-002 | 1 | syslog:标识 `bird`,级别映射;正文不带时间 | T/bird.conf:9;B/log.c | 用例(假 /dev/log) | daemon | daemon/unit | 未测 |
| LOG-003 | 1 | 生命周期字样:`Started`、`Reconfiguring`、`Reconfigured`、`Shutting down`、`Shutdown completed`、`Config timeout expired, starting undo`、`Reconfiguration requested by SIGHUP`、排队相关 4 条 | B/conf/conf.c:293-547;实跑 | 用例 | daemon | reconf/undo | 未测 |
| LOG-004 | 1 | 协议字样:`Adding/Removing/Restarting/Enabling/Disabling/Reloading protocol X`、`Channel X.Y changed import/export`、`Reloading channel X.Y` | B/nest/proto.c:897-1420、2185-2252 | 用例 | daemon | cli/write | 未测 |
| LOG-005 | 1 | BGP 错误字样:`X: Received: 说明`、`X: Error: 说明`、`X: Route limit exceeded, shutting down`、`BGP: Unexpected connect from unknown address …` | B/proto/bgp/packets.c:3420、bgp.c:1699、2197 | 用例 | bgp | — | 未测 |
| LOG-006 | 1 | `debug … { states }` 时:`X: State changed to up`、`X: BGP session established`、`X: BGP session closed`、`X: Initializing` 等 | IX:251;B/nest/proto.c:70-92 | 用例 | daemon, bgp | — | 未测 |
| LOG-007 | 1 | 同类日志限速(`log_rl`:超限后先记一行 `...`,之后不再记) | B/sysdep/unix/log.c:312 | 用例 | daemon | — | 未测 |
| LOG-008 | 2 | 磁盘满、stderr 管道断开、`/dev/log` 不在:不阻塞、不退出 | DESIGN 1.5 | 用例 | daemon | — | 未测 |

## 12. 断链、对端重启、本机重启

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| EXC-001 | 1 | 对端进程被杀(RST):会话立即断,路由撤,重连后全量恢复 | 实验 fault.sh | 用例 | bgp | bgp/ebgp | 未测 |
| EXC-002 | 1 | 对端静默消失(丢包):按 hold time 断开;`Received`/`Error: Hold timer expired` | 同上 | 用例 | bgp | — | 未测 |
| EXC-003 | 1 | 接口 down/up、改地址、删接口再建同名 | 同上 | 用例 | sys, bgp, ospf | — | 未测 |
| EXC-004 | 1 | 本机进程崩溃重启:会话重建、路由对账、与崩溃前一致 | DESIGN 5.4 | 用例 | daemon | — | 未测 |
| EXC-005 | 2 | 骨干一条链路断:OSPF 改道,iBGP 下一跳随之更新,会话不断(hold 内) | 实验 | 用例:三节点环 | ospf, rib, bgp | — | 未测 |
| EXC-006 | 2 | 长时间抖动(每 2 秒断一次,持续 10 分钟)后状态正确、内存不涨 | DESIGN 1.5 | 用例 | 全部 | — | 未测 |
| EXC-007 | 2 | 对端发乱码、超长报文、半个报文后停住:断会话,进程不受影响 | DESIGN 8 | 用例 + 模糊测试 | bgp, ospf, bfd, rpki | — | 未测 |
| EXC-008 | 3 | 上层系统现有实验原样通过(把实验里的 bird 换成 rbird) | rbird-ref/lab:test.sh、fault.sh、egress、island、guard-quiesce | 里程碑 3 | 全部 | — | 未测 |
| EXC-009 | 2 | 系统时钟跳变(前跳、后跳):计时器不受影响 | B/lib/timer.c(单调时钟) | 用例:独立时间命名空间 | daemon | — | 未测 |

## 13. 过载与内存保护(DESIGN 第 5 节)

bird 没有对应功能;这里没有"标准答案",按 DESIGN 的文字验收。

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| OVL-001 | 4 | BFD、OSPF hello、keepalive 永远先发:全表收敛 + CPU 被抢占时邻居不掉 | DESIGN 5.1、5.6 | 限 CPU 的 cgroup + 抢占程序 | daemon, bfd, ospf | — | 未测 |
| OVL-002 | 4 | 撤销与下一跳失效先于新增处理 | DESIGN 5.1 | 用例:积压时量撤销延迟 | rib, bgp | — | 未测 |
| OVL-003 | 4 | 过载时控制口仍可用(见 CMD-080…082) | DESIGN 5.1 | 压力用例 | cli | — | 未测 |
| OVL-004 | 4 | 内存上限取 配置 / cgroup `memory.max` / 物理内存比例 的最小;PSI 与换页计入 | DESIGN 5.2 | 用例:三种来源各一 | daemon | — | 未测 |
| OVL-005 | 4 | CPU 压力看排队时延,不看使用率:跑满但不排队不算过载 | DESIGN 5.2 | 用例 | daemon | — | 未测 |
| OVL-006 | 4 | 四级:升级立即、降级有延时,不来回跳 | DESIGN 5.2 | 单元测试 + 用例 | daemon | — | 未测 |
| OVL-007 | 4 | "偏高":暂停完整下发 / 重载 / 大查询,归还空闲内存 | DESIGN 5.3 | 用例 | daemon, rib | — | 未测 |
| OVL-008 | 4 | "高":逐会话减速,路由多的先减,keepalive 不受影响,对方不因保持时间断开 | DESIGN 5.3 | 用例 | bgp | — | 未测 |
| OVL-009 | 4 | "危急":不收 eBGP 新前缀,已有前缀的更新与撤销照常 | DESIGN 5.3 | 用例 | bgp, rib | — | 未测 |
| OVL-010 | 4 | 丢弃只丢 eBGP 收到的,不断会话,不撤我方宣告;没有别的去路就不丢;默认**不允许**丢弃 | DESIGN 5.3、5.5 | 用例 | bgp, rib | — | 未测 |
| OVL-011 | 4 | 恢复后用路由刷新逐会话取回,最终与没有压力时一致 | DESIGN 5.3 | 用例:逐条对照 | bgp, rib | — | 未测 |
| OVL-012 | 4 | 升降级、丢弃、恢复都有日志,并有命令可查;新增命令不影响原有命令的输出 | DESIGN 5.3 | 用例 | cli | — | 未测 |
| OVL-013 | 4 | 慢启动次序:接口、OSPF、BFD → iBGP → eBGP 逐个 | DESIGN 5.4 | 用例:日志次序 | daemon | — | 未测 |
| OVL-014 | 4 | 10 分钟内异常退出 3 次进入保守模式,稳定后自动恢复 | DESIGN 5.4 | 用例 | daemon | — | 未测 |
| OVL-015 | 4 | 所有队列有上限;对端长度字段先校验再分配 | DESIGN 5.5 | 代码审查 + 模糊测试 | 全部 | — | 未测 |
| OVL-016 | 4 | 阈值只在 `rbird.limits` 或命令行;没有该文件时用默认值;bird 配置语法不扩展 | DESIGN 5.5 | 用例 | conf, daemon | — | 未测 |
| OVL-017 | 4 | 全表 + 对端猛发 + 抢内存抢 CPU:不被杀、邻居不掉、会话不断、宣告不变、压力消失后补全 | DESIGN 5.6 | 综合压力用例 | 全部 | — | 未测 |
| OVL-018 | 4 | 全表常驻内存低于 bird 2.17.5(目标少三成);空闲 CPU 接近 0;1–2 核机器不比 bird 慢 | DESIGN 1 | `compat/bench` | 全部 | — | 未测 |
| OVL-019 | 4 | 模拟崩溃 / 被 OOM 杀死后:内核路由保留,重启对账(KRN-008) | DESIGN 5.4 | 用例 | daemon, sys | — | 未测 |
| OVL-020 | 4 | 限内存(cgroup)下全表 + 对端猛发 + 旁边程序抢内存:进程不被杀(OOM 计数为 0) | DESIGN 5.6 | 压力用例,单独判定 | daemon, rib | — | 未测 |
| OVL-021 | 4 | 同样压力下,BFD 会话与 OSPF 邻居全程不掉(对端日志没有断开记录) | DESIGN 5.6 | 压力用例,单独判定 | bfd, ospf | — | 未测 |
| OVL-022 | 4 | 同样压力下,BGP 会话全程不断(对端看到的建立次数不变) | DESIGN 5.6 | 压力用例,单独判定 | bgp | — | 未测 |
| OVL-023 | 4 | 同样压力下,对外宣告不变:对端收到的我方前缀没有撤销、没有属性变化 | DESIGN 5.6 | 压力用例,单独判定 | bgp, rib | — | 未测 |
| OVL-024 | 4 | 压力消失后路由自动补全:与没有压力的同一套配置逐条对照一致 | DESIGN 5.6 | 压力用例,单独判定 | bgp, rib | — | 未测 |
| OVL-025 | 4 | 限 CPU(cgroup)且有程序抢占时,020–024 同样成立 | DESIGN 5.6 | 压力用例,单独判定 | 全部 | — | 未测 |

## 14. 里程碑 6:bird 2.17.5 有而上层系统没用到的功能

由脚本从手册、语法文件、过滤器指令表机械提取后减去上面各节已覆盖的,不凭印象。没做之前配置里遇到一律明确报错(CFG-014)。同一选项在 1–13 节已有条目的不再列。

### 14.1 手册(doc/bird.sgml)列出而上层系统没用到的选项

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| M6-opt-debug-channels | 6 | `debug channels all\|off\|{ states\|routes\|filters\|events [, ...] }` | B/doc/bird.sgml:592 | 用例 | conf, daemon | — | 未测 |
| M6-opt-debug-tables | 6 | `debug tables all\|off\|{ states\|routes\|filters\|events [, ...] }` | B/doc/bird.sgml:597 | 用例 | conf, daemon | — | 未测 |
| M6-opt-debug-commands | 6 | `debug commands number` | B/doc/bird.sgml:602 | 用例 | conf, daemon | — | 未测 |
| M6-opt-debug-latency | 6 | `debug latency switch` | B/doc/bird.sgml:607 | 用例 | conf, daemon | — | 未测 |
| M6-opt-debug-latency-limit | 6 | `debug latency limit time` | B/doc/bird.sgml:611 | 用例 | conf, daemon | — | 未测 |
| M6-opt-watchdog-warn | 6 | `watchdog warning time` | B/doc/bird.sgml:615 | 用例 | conf, daemon | — | 未测 |
| M6-opt-watchdog-timeout | 6 | `watchdog timeout time` | B/doc/bird.sgml:619 | 用例 | conf, daemon | — | 未测 |
| M6-opt-mrtdump | 6 | `mrtdump "filename"` | B/doc/bird.sgml:624 | 用例 | conf, daemon | — | 未测 |
| M6-opt-mrtdump-protocols | 6 | `mrtdump protocols all\|off\|{ states\|messages [, ...] }` | B/doc/bird.sgml:628 | 用例 | conf, daemon | — | 未测 |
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
| M6-proto-mrtdump | 6 | `mrtdump all\|off\|{ states\|messages [, ...] }` | B/doc/bird.sgml:841 | 用例 | conf, rib | — | 未测 |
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
| M6-proto-receive-limit | 6 | `receive limit [number \| off ] [action warn \| block \| restart \| disable]` | B/doc/bird.sgml:1073 | 用例 | conf, rib | — | 未测 |
| M6-proto-export-limit | 6 | `export limit [ number \| off ] [action warn \| block \| restart \| disable]` | B/doc/bird.sgml:1083 | 用例 | conf, rib | — | 未测 |
| M6-mpls-domain-label-range | 6 | `label range name { start number; length number; [...] }` | B/doc/bird.sgml:1157 | 用例 | rib | — | 未测 |
| M6-mpls-channel-domain | 6 | `domain name` | B/doc/bird.sgml:1172 | 用例 | rib | — | 未测 |
| M6-mpls-channel-label-range | 6 | `label range name` | B/doc/bird.sgml:1176 | 用例 | rib | — | 未测 |
| M6-mpls-channel-label-policy | 6 | `label policy static\|prefix\|aggregate\|vrf` | B/doc/bird.sgml:1180 | 用例 | rib | — | 未测 |
| M6-cli-show-rip-interfaces | 6 | `show rip interfaces [name] ["interface"]` | B/doc/bird.sgml:1325 | 用例 | cli | — | 未测 |
| M6-cli-show-rip-neighbors | 6 | `show rip neighbors [name] ["interface"]` | B/doc/bird.sgml:1328 | 用例 | cli | — | 未测 |
| M6-cli-mrt-dump | 6 | `mrt dump table name\|"pattern" to "filename" [filter f\|where c]` | B/doc/bird.sgml:1394 | 用例 | cli | — | 未测 |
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
| M6-bgp-dynamic-name | 6 | `dynamic name "text"` | B/doc/bird.sgml:3100 | 用例 | bgp | — | 未测 |
| M6-bgp-dynamic-name-digits | 6 | `dynamic name digits number` | B/doc/bird.sgml:3105 | 用例 | bgp | — | 未测 |
| M6-bgp-free-bind | 6 | `free bind switch` | B/doc/bird.sgml:3120 | 用例 | bgp | — | 未测 |
| M6-bgp-check-link | 6 | `check link switch` | B/doc/bird.sgml:3126 | 用例 | bgp | — | 未测 |
| M6-bgp-bfd | 6 | `bfd switch\|graceful\| { options }` | B/doc/bird.sgml:3133 | 用例 | bgp | — | 未测 |
| M6-bgp-ttl-security | 6 | `ttl security switch` | B/doc/bird.sgml:3146 | 用例 | bgp | — | 未测 |
| M6-bgp-setkey | 6 | `setkey switch` | B/doc/bird.sgml:3173 | 用例 | bgp | — | 未测 |
| M6-bgp-keys | 6 | `keys { key { [...] }; [...] }` | B/doc/bird.sgml:3184 | 用例 | bgp | — | 未测 |
| M6-bgp-confederation | 6 | `confederation number` | B/doc/bird.sgml:3237 | 用例 | bgp | — | 未测 |
| M6-bgp-confederation-member | 6 | `confederation member switch` | B/doc/bird.sgml:3246 | 用例 | bgp | — | 未测 |
| M6-bgp-rr-cluster-id | 6 | `rr cluster id number \| IPv4 address` | B/doc/bird.sgml:3256 | 用例 | bgp | — | 未测 |
| M6-bgp-allow-local-pref | 6 | `allow bgp_local_pref switch` | B/doc/bird.sgml:3274 | 用例 | bgp | — | 未测 |
| M6-bgp-allow-med | 6 | `allow bgp_med switch` | B/doc/bird.sgml:3282 | 用例 | bgp | — | 未测 |
| M6-bgp-allow-as-sets | 6 | `allow as sets switch` | B/doc/bird.sgml:3298 | 用例 | bgp | — | 未测 |
| M6-bgp-enforce-first-as | 6 | `enforce first as switch` | B/doc/bird.sgml:3308 | 用例 | bgp | — | 未测 |
| M6-bgp-enable-route-refresh | 6 | `enable route refresh switch` | B/doc/bird.sgml:3317 | 用例 | bgp | — | 未测 |
| M6-bgp-require-route-refresh | 6 | `require route refresh switch` | B/doc/bird.sgml:3329 | 用例 | bgp | — | 未测 |
| M6-bgp-enable-enhanced-route-refresh | 6 | `enable enhanced route refresh switch` | B/doc/bird.sgml:3334 | 用例 | bgp | — | 未测 |
| M6-bgp-require-enhanced-route-refresh | 6 | `require enhanced route refresh switch` | B/doc/bird.sgml:3341 | 用例 | bgp | — | 未测 |
| M6-bgp-graceful-restart-time | 6 | `graceful restart time number` | B/doc/bird.sgml:3360 | 用例 | bgp | — | 未测 |
| M6-bgp-min-graceful-restart-time | 6 | `min graceful restart time number` | B/doc/bird.sgml:3366 | 用例 | bgp | — | 未测 |
| M6-bgp-max-graceful-restart-time | 6 | `max graceful restart time number` | B/doc/bird.sgml:3371 | 用例 | bgp | — | 未测 |
| M6-bgp-require-graceful-restart | 6 | `require graceful restart switch` | B/doc/bird.sgml:3376 | 用例 | bgp | — | 未测 |
| M6-bgp-long-lived-graceful-restart | 6 | `long lived graceful restart switch\|aware` | B/doc/bird.sgml:3381 | 用例 | bgp | — | 未测 |
| M6-bgp-long-lived-stale-time | 6 | `long lived stale time number` | B/doc/bird.sgml:3393 | 用例 | bgp | — | 未测 |
| M6-bgp-min-long-lived-stale-time | 6 | `min long lived stale time number` | B/doc/bird.sgml:3400 | 用例 | bgp | — | 未测 |
| M6-bgp-max-long-lived-stale-time | 6 | `max long lived stale time number` | B/doc/bird.sgml:3405 | 用例 | bgp | — | 未测 |
| M6-bgp-require-long-lived-graceful-restart | 6 | `require long lived graceful restart switch` | B/doc/bird.sgml:3410 | 用例 | bgp | — | 未测 |
| M6-bgp-enable-as4 | 6 | `enable as4 switch` | B/doc/bird.sgml:3426 | 用例 | bgp | — | 未测 |
| M6-bgp-require-as4 | 6 | `require as4 switch` | B/doc/bird.sgml:3434 | 用例 | bgp | — | 未测 |
| M6-bgp-enable-extended-messages | 6 | `enable extended messages switch` | B/doc/bird.sgml:3439 | 用例 | bgp | — | 未测 |
| M6-bgp-require-extended-messages | 6 | `require extended messages switch` | B/doc/bird.sgml:3444 | 用例 | bgp | — | 未测 |
| M6-bgp-capabilities | 6 | `capabilities switch` | B/doc/bird.sgml:3449 | 用例 | bgp | — | 未测 |
| M6-bgp-advertise-hostname | 6 | `advertise hostname switch` | B/doc/bird.sgml:3457 | 用例 | bgp | — | 未测 |
| M6-bgp-require-hostname | 6 | `require hostname switch` | B/doc/bird.sgml:3460 | 用例 | bgp | — | 未测 |
| M6-bgp-disable-after-error | 6 | `disable after error switch` | B/doc/bird.sgml:3464 | 用例 | bgp | — | 未测 |
| M6-bgp-disable-after-cease | 6 | `disable after cease switch\|set-of-flags` | B/doc/bird.sgml:3469 | 用例 | bgp | — | 未测 |
| M6-bgp-min-hold-time | 6 | `min hold time number` | B/doc/bird.sgml:3490 | 用例 | bgp | — | 未测 |
| M6-bgp-startup-hold-time | 6 | `startup hold time number` | B/doc/bird.sgml:3495 | 用例 | bgp | — | 未测 |
| M6-bgp-min-keepalive-time | 6 | `min keepalive time number` | B/doc/bird.sgml:3505 | 用例 | bgp | — | 未测 |
| M6-bgp-send-hold-time | 6 | `send hold time number` | B/doc/bird.sgml:3510 | 用例 | bgp | — | 未测 |
| M6-bgp-connect-delay-time | 6 | `connect delay time number` | B/doc/bird.sgml:3526 | 用例 | bgp | — | 未测 |
| M6-bgp-path-metric | 6 | `path metric switch` | B/doc/bird.sgml:3546 | 用例 | bgp | — | 未测 |
| M6-bgp-med-metric | 6 | `med metric switch` | B/doc/bird.sgml:3550 | 用例 | bgp | — | 未测 |
| M6-bgp-deterministic-med | 6 | `deterministic med switch` | B/doc/bird.sgml:3558 | 用例 | bgp | — | 未测 |
| M6-bgp-igp-metric | 6 | `igp metric switch` | B/doc/bird.sgml:3573 | 用例 | bgp | — | 未测 |
| M6-bgp-prefer-older | 6 | `prefer older switch` | B/doc/bird.sgml:3577 | 用例 | bgp | — | 未测 |
| M6-bgp-default-med | 6 | `default bgp_med number` | B/doc/bird.sgml:3582 | 用例 | bgp | — | 未测 |
| M6-bgp-default-local-pref | 6 | `default bgp_local_pref number` | B/doc/bird.sgml:3586 | 用例 | bgp | — | 未测 |
| M6-bgp-local-role | 6 | `local role role-name` | B/doc/bird.sgml:3593 | 用例 | bgp | — | 未测 |
| M6-bgp-require-roles | 6 | `require roles switch` | B/doc/bird.sgml:3610 | 用例 | bgp | — | 未测 |
| M6-bgp-mandatory | 6 | `mandatory switch` | B/doc/bird.sgml:3664 | 用例 | bgp | — | 未测 |
| M6-bgp-next-hop-address | 6 | `next hop address ip` | B/doc/bird.sgml:3691 | 用例 | bgp | — | 未测 |
| M6-bgp-next-hop-prefer | 6 | `next hop prefer global` | B/doc/bird.sgml:3697 | 用例 | bgp | — | 未测 |
| M6-bgp-link-local-next-hop-format | 6 | `link local next hop format native\|single\|double` | B/doc/bird.sgml:3711 | 用例 | bgp | — | 未测 |
| M6-bgp-gateway | 6 | `gateway direct\|recursive` | B/doc/bird.sgml:3723 | 用例 | bgp | — | 未测 |
| M6-bgp-igp-table | 6 | `igp table name` | B/doc/bird.sgml:3740 | 用例 | bgp | — | 未测 |
| M6-bgp-import-table | 6 | `import table switch` | B/doc/bird.sgml:3746 | 用例 | bgp | — | 未测 |
| M6-bgp-export-table | 6 | `export table switch` | B/doc/bird.sgml:3763 | 用例 | bgp | — | 未测 |
| M6-bgp-secondary | 6 | `secondary switch` | B/doc/bird.sgml:3773 | 用例 | bgp | — | 未测 |
| M6-bgp-validate | 6 | `validate switch` | B/doc/bird.sgml:3782 | 用例 | bgp | — | 未测 |
| M6-bgp-base-table | 6 | `base table name` | B/doc/bird.sgml:3798 | 用例 | bgp | — | 未测 |
| M6-bgp-require-extended-next-hop | 6 | `require extended next hop switch` | B/doc/bird.sgml:3816 | 用例 | bgp | — | 未测 |
| M6-bgp-add-paths | 6 | `add paths switch\|rx\|tx` | B/doc/bird.sgml:3823 | 用例 | bgp | — | 未测 |
| M6-bgp-require-add-paths | 6 | `require add paths switch` | B/doc/bird.sgml:3832 | 用例 | bgp | — | 未测 |
| M6-bgp-aigp | 6 | `aigp switch\|originate` | B/doc/bird.sgml:3840 | 用例 | bgp | — | 未测 |
| M6-bgp-cost | 6 | `cost number` | B/doc/bird.sgml:3863 | 用例 | bgp | — | 未测 |
| M6-bgp-graceful-restart-c | 6 | `graceful restart switch` | B/doc/bird.sgml:3870 | 用例 | bgp | — | 未测 |
| M6-bgp-long-lived-graceful-restart-c | 6 | `long lived graceful restart switch` | B/doc/bird.sgml:3877 | 用例 | bgp | — | 未测 |
| M6-bgp-long-lived-stale-time-c | 6 | `long lived stale time number` | B/doc/bird.sgml:3884 | 用例 | bgp | — | 未测 |
| M6-bgp-min-long-lived-stale-time-c | 6 | `min long lived stale time number` | B/doc/bird.sgml:3890 | 用例 | bgp | — | 未测 |
| M6-bgp-max-long-lived-stale-time-c | 6 | `max long lived stale time number` | B/doc/bird.sgml:3896 | 用例 | bgp | — | 未测 |
| M6-rta-bgp-med | 6 | `int bgp_med [O]` | B/doc/bird.sgml:4014 | 用例 | filter | — | 未测 |
| M6-rta-bgp-atomic-aggr | 6 | `void bgp_atomic_aggr [O]` | B/doc/bird.sgml:4038 | 用例 | filter | — | 未测 |
| M6-rta-bgp-aggregator | 6 | `void bgp_aggregator [O]` | B/doc/bird.sgml:4043 | 用例 | filter | — | 未测 |
| M6-rta-bgp-ext-community | 6 | `eclist bgp_ext_community [O]` | B/doc/bird.sgml:4059 | 用例 | filter | — | 未测 |
| M6-rta-bgp-originator-id | 6 | `quad bgp_originator_id [I, O]` | B/doc/bird.sgml:4074 | 用例 | filter | — | 未测 |
| M6-rta-bgp-cluster-list | 6 | `clist bgp_cluster_list [I, O]` | B/doc/bird.sgml:4079 | 用例 | filter | — | 未测 |
| M6-rta-bgp-aigp | 6 | `void bgp_aigp [O]` | B/doc/bird.sgml:4083 | 用例 | filter | — | 未测 |
| M6-bgp-otc | 6 | `int bgp_otc [O]` | B/doc/bird.sgml:4088 | 用例 | bgp | — | 未测 |
| M6-bmp-tx-buffer-limit | 6 | `tx buffer limit number` | B/doc/bird.sgml:4179 | 用例 | M6 协议 | — | 未测 |
| M6-device-preferred | 6 | `preferred ip` | B/doc/bird.sgml:4233 | 用例 | sys | — | 未测 |
| M6-direct-check-link | 6 | `check link switch` | B/doc/bird.sgml:4291 | 用例 | sys | — | 未测 |
| M6-krt-persist | 6 | `persist switch` | B/doc/bird.sgml:4348 | 用例 | sys | — | 未测 |
| M6-krt-learn | 6 | `learn switch\|all` | B/doc/bird.sgml:4356 | 用例 | sys | — | 未测 |
| M6-krt-graceful-restart | 6 | `graceful restart switch` | B/doc/bird.sgml:4379 | 用例 | sys | — | 未测 |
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
| M6-mrt-table | 6 | `table name \| "pattern"` | B/doc/bird.sgml:4655 | 用例 | M6 协议 | — | 未测 |
| M6-mrt-filter | 6 | `filter { filter commands }` | B/doc/bird.sgml:4660 | 用例 | M6 协议 | — | 未测 |
| M6-mrt-where | 6 | `where filter expression` | B/doc/bird.sgml:4665 | 用例 | M6 协议 | — | 未测 |
| M6-mrt-filename | 6 | `filename "filename"` | B/doc/bird.sgml:4668 | 用例 | M6 协议 | — | 未测 |
| M6-mrt-period | 6 | `period number` | B/doc/bird.sgml:4675 | 用例 | M6 协议 | — | 未测 |
| M6-mrt-always-add-path | 6 | `always add path switch` | B/doc/bird.sgml:4679 | 用例 | M6 协议 | — | 未测 |
| M6-ospf-rfc1583compat | 6 | `rfc1583compat switch` | B/doc/bird.sgml:4857 | 用例 | ospf | — | 未测 |
| M6-ospf-rfc5838 | 6 | `rfc5838 switch` | B/doc/bird.sgml:4861 | 用例 | ospf | — | 未测 |
| M6-ospf-instance-id | 6 | `instance id number` | B/doc/bird.sgml:4868 | 用例 | ospf | — | 未测 |
| M6-ospf-tick | 6 | `tick number` | B/doc/bird.sgml:4887 | 用例 | ospf | — | 未测 |
| M6-ospf-ecmp | 6 | `ecmp switch [limit number]` | B/doc/bird.sgml:4893 | 用例 | ospf | — | 未测 |
| M6-ospf-merge-external | 6 | `merge external switch` | B/doc/bird.sgml:4901 | 用例 | ospf | — | 未测 |
| M6-ospf-graceful-restart | 6 | `graceful restart switch\|aware` | B/doc/bird.sgml:4909 | 用例 | ospf | — | 未测 |
| M6-ospf-graceful-restart-time | 6 | `graceful restart time number` | B/doc/bird.sgml:4929 | 用例 | ospf | — | 未测 |
| M6-ospf-stub | 6 | `stub` | B/doc/bird.sgml:4939 | 用例 | ospf | — | 未测 |
| M6-ospf-nssa | 6 | `nssa` | B/doc/bird.sgml:4945 | 用例 | ospf | — | 未测 |
| M6-ospf-summary | 6 | `summary switch` | B/doc/bird.sgml:4953 | 用例 | ospf | — | 未测 |
| M6-ospf-default-nssa | 6 | `default nssa switch` | B/doc/bird.sgml:4961 | 用例 | ospf | — | 未测 |
| M6-ospf-default-cost | 6 | `default cost number` | B/doc/bird.sgml:4966 | 用例 | ospf | — | 未测 |
| M6-ospf-default-cost2 | 6 | `default cost2 number` | B/doc/bird.sgml:4970 | 用例 | ospf | — | 未测 |
| M6-ospf-translator | 6 | `translator switch` | B/doc/bird.sgml:4976 | 用例 | ospf | — | 未测 |
| M6-ospf-translator-stability | 6 | `translator stability number` | B/doc/bird.sgml:4983 | 用例 | ospf | — | 未测 |
| M6-ospf-networks | 6 | `networks { set }` | B/doc/bird.sgml:4988 | 用例 | ospf | — | 未测 |
| M6-ospf-external | 6 | `external { set }` | B/doc/bird.sgml:4992 | 用例 | ospf | — | 未测 |
| M6-ospf-virtual-link | 6 | `virtual link id [instance number]` | B/doc/bird.sgml:5025 | 用例 | ospf | — | 未测 |
| M6-ospf-hello | 6 | `hello number` | B/doc/bird.sgml:5039 | 用例 | ospf | — | 未测 |
| M6-ospf-poll | 6 | `poll number` | B/doc/bird.sgml:5044 | 用例 | ospf | — | 未测 |
| M6-ospf-retransmit | 6 | `retransmit number` | B/doc/bird.sgml:5048 | 用例 | ospf | — | 未测 |
| M6-ospf-transmit-delay | 6 | `transmit delay number` | B/doc/bird.sgml:5052 | 用例 | ospf | — | 未测 |
| M6-ospf-priority | 6 | `priority number` | B/doc/bird.sgml:5057 | 用例 | ospf | — | 未测 |
| M6-ospf-wait | 6 | `wait number` | B/doc/bird.sgml:5064 | 用例 | ospf | — | 未测 |
| M6-ospf-dead-count | 6 | `dead count number` | B/doc/bird.sgml:5068 | 用例 | ospf | — | 未测 |
| M6-ospf-dead | 6 | `dead number` | B/doc/bird.sgml:5072 | 用例 | ospf | — | 未测 |
| M6-ospf-rx-buffer | 6 | `rx buffer number` | B/doc/bird.sgml:5077 | 用例 | ospf | — | 未测 |
| M6-ospf-tx-length | 6 | `tx length number` | B/doc/bird.sgml:5084 | 用例 | ospf | — | 未测 |
| M6-ospf-type-nbma | 6 | `type nonbroadcast\|nbma` | B/doc/bird.sgml:5110 | 用例 | ospf | — | 未测 |
| M6-ospf-type-ptmp | 6 | `type pointomultipoint\|ptmp` | B/doc/bird.sgml:5116 | 用例 | ospf | — | 未测 |
| M6-ospf-link-lsa-suppression | 6 | `link lsa suppression switch` | B/doc/bird.sgml:5123 | 用例 | ospf | — | 未测 |
| M6-ospf-strict-nonbroadcast | 6 | `strict nonbroadcast switch` | B/doc/bird.sgml:5130 | 用例 | ospf | — | 未测 |
| M6-ospf-real-broadcast | 6 | `real broadcast switch` | B/doc/bird.sgml:5134 | 用例 | ospf | — | 未测 |
| M6-ospf-check-link | 6 | `check link switch` | B/doc/bird.sgml:5169 | 用例 | ospf | — | 未测 |
| M6-ospf-ttl-security | 6 | `ttl security [switch \| tx only]` | B/doc/bird.sgml:5185 | 用例 | ospf | — | 未测 |
| M6-ospf-tx-class | 6 | `tx class\|dscp\|priority number` | B/doc/bird.sgml:5198 | 用例 | ospf | — | 未测 |
| M6-ospf-ecmp-weight | 6 | `ecmp weight number` | B/doc/bird.sgml:5203 | 用例 | ospf | — | 未测 |
| M6-ospf-auth-none | 6 | `authentication none` | B/doc/bird.sgml:5208 | 用例 | ospf | — | 未测 |
| M6-ospf-auth-simple | 6 | `authentication simple` | B/doc/bird.sgml:5211 | 用例 | ospf | — | 未测 |
| M6-ospf-auth-cryptographic | 6 | `authentication cryptographic` | B/doc/bird.sgml:5216 | 用例 | ospf | — | 未测 |
| M6-ospf-pass | 6 | `password "text"` | B/doc/bird.sgml:5224 | 用例 | ospf | — | 未测 |
| M6-ospf-neighbors | 6 | `neighbors { set }` | B/doc/bird.sgml:5229 | 用例 | ospf | — | 未测 |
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

### 14.2 语法文件里有、手册没单独列出的命令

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
| M6-cmd-mrtdump | 6 | 命令 `mrtdump` | B/nest/config.Y:944 | 用例 | cli | — | 未测 |
| M6-cmd-show-mpls-ranges | 6 | 命令 `show mpls ranges` | B/nest/mpls.Y:194 | 用例 | cli | — | 未测 |
| M6-cmd-show-babel-interfaces | 6 | 命令 `show babel interfaces` | B/proto/babel/config.Y:194 | 用例 | cli | — | 未测 |
| M6-cmd-show-babel-neighbors | 6 | 命令 `show babel neighbors` | B/proto/babel/config.Y:197 | 用例 | cli | — | 未测 |
| M6-cmd-show-babel-entries | 6 | 命令 `show babel entries` | B/proto/babel/config.Y:200 | 用例 | cli | — | 未测 |
| M6-cmd-show-babel-routes | 6 | 命令 `show babel routes` | B/proto/babel/config.Y:203 | 用例 | cli | — | 未测 |
| M6-cmd-mrt-dump | 6 | 命令 `mrt dump` | B/proto/mrt/config.Y:53 | 用例 | cli | — | 未测 |
| M6-cmd-show-rip-interfaces | 6 | 命令 `show rip interfaces` | B/proto/rip/config.Y:199 | 用例 | cli | — | 未测 |
| M6-cmd-show-rip-neighbors | 6 | 命令 `show rip neighbors` | B/proto/rip/config.Y:202 | 用例 | cli | — | 未测 |
| M6-cmd-graceful-restart | 6 | 命令 `graceful restart` | B/sysdep/unix/config.Y:196 | 用例 | cli | — | 未测 |

### 14.3 过滤器内建函数与方法(filter/f-inst.c)里没用到的

| 编号 | 里 | 要求 | 依据 | 验证 | 模块 | 用例 | 状态 |
|---|---|---|---|---|---|---|---|
| M6-fi-multiply | 6 | 过滤器指令 `FI_MULTIPLY` 对应的运算 | B/filter/f-inst.c:296 | 用例 | filter | — | 未测 |
| M6-fi-divide | 6 | 过滤器指令 `FI_DIVIDE` 对应的运算 | B/filter/f-inst.c:301 | 用例 | filter | — | 未测 |
| M6-fi-ec-construct | 6 | 过滤器指令 `FI_EC_CONSTRUCT` 对应的运算 | B/filter/f-inst.c:338 | 用例 | filter | — | 未测 |
| M6-fi-pathmask-construct | 6 | 过滤器指令 `FI_PATHMASK_CONSTRUCT` 对应的运算 | B/filter/f-inst.c:385 | 用例 | filter | — | 未测 |
| M6-fi-defined | 6 | 过滤器指令 `FI_DEFINED` 对应的运算 | B/filter/f-inst.c:494 | 用例 | filter | — | 未测 |
| M6-fi-for-loop-start | 6 | 过滤器指令 `FI_FOR_LOOP_START` 对应的运算 | B/filter/f-inst.c:562 | 用例 | filter | — | 未测 |
| M6-fi-path-for-next | 6 | 过滤器指令 `FI_PATH_FOR_NEXT` 对应的运算 | B/filter/f-inst.c:584 | 用例 | filter | — | 未测 |
| M6-fi-clist-for-next | 6 | 过滤器指令 `FI_CLIST_FOR_NEXT` 对应的运算 | B/filter/f-inst.c:593 | 用例 | filter | — | 未测 |
| M6-fi-eclist-for-next | 6 | 过滤器指令 `FI_ECLIST_FOR_NEXT` 对应的运算 | B/filter/f-inst.c:602 | 用例 | filter | — | 未测 |
| M6-fi-lclist-for-next | 6 | 过滤器指令 `FI_LCLIST_FOR_NEXT` 对应的运算 | B/filter/f-inst.c:611 | 用例 | filter | — | 未测 |
| M6-fi-routes-block-for-next | 6 | 过滤器指令 `FI_ROUTES_BLOCK_FOR_NEXT` 对应的运算 | B/filter/f-inst.c:620 | 用例 | filter | — | 未测 |
| M6-fi-print | 6 | 过滤器指令 `FI_PRINT` 对应的运算 | B/filter/f-inst.c:644 | 用例 | filter | — | 未测 |
| M6-fi-flush | 6 | 过滤器指令 `FI_FLUSH` 对应的运算 | B/filter/f-inst.c:652 | 用例 | filter | — | 未测 |
| M6-fi-net-src | 6 | 过滤器指令 `FI_NET_SRC` 对应的运算 | B/filter/f-inst.c:1005 | 用例 | filter | — | 未测 |
| M6-fi-net-dst | 6 | 过滤器指令 `FI_NET_DST` 对应的运算 | B/filter/f-inst.c:1041 | 用例 | filter | — | 未测 |
| M6-fi-route-distinguisher | 6 | 过滤器指令 `FI_ROUTE_DISTINGUISHER` 对应的运算 | B/filter/f-inst.c:1100 | 用例 | filter | — | 未测 |
| M6-fi-ip-mask | 6 | 过滤器指令 `FI_IP_MASK` 对应的运算 | B/filter/f-inst.c:1281 | 用例 | filter | — | 未测 |
| M6-fi-clist-add-int | 6 | 过滤器指令 `FI_CLIST_ADD_INT` 对应的运算 | B/filter/f-inst.c:1306 | 用例 | filter | — | 未测 |
| M6-fi-clist-add-ip | 6 | 过滤器指令 `FI_CLIST_ADD_IP` 对应的运算 | B/filter/f-inst.c:1313 | 用例 | filter | — | 未测 |
| M6-fi-clist-add-quad | 6 | 过滤器指令 `FI_CLIST_ADD_QUAD` 对应的运算 | B/filter/f-inst.c:1327 | 用例 | filter | — | 未测 |
| M6-fi-clist-add-clist | 6 | 过滤器指令 `FI_CLIST_ADD_CLIST` 对应的运算 | B/filter/f-inst.c:1334 | 用例 | filter | — | 未测 |
| M6-fi-eclist-add-ec | 6 | 过滤器指令 `FI_ECLIST_ADD_EC` 对应的运算 | B/filter/f-inst.c:1341 | 用例 | filter | — | 未测 |
| M6-fi-eclist-add-eclist | 6 | 过滤器指令 `FI_ECLIST_ADD_ECLIST` 对应的运算 | B/filter/f-inst.c:1348 | 用例 | filter | — | 未测 |
| M6-fi-lclist-add-lclist | 6 | 过滤器指令 `FI_LCLIST_ADD_LCLIST` 对应的运算 | B/filter/f-inst.c:1362 | 用例 | filter | — | 未测 |
| M6-fi-path-delete-int | 6 | 过滤器指令 `FI_PATH_DELETE_INT` 对应的运算 | B/filter/f-inst.c:1369 | 用例 | filter | — | 未测 |
| M6-fi-path-delete-set | 6 | 过滤器指令 `FI_PATH_DELETE_SET` 对应的运算 | B/filter/f-inst.c:1376 | 用例 | filter | — | 未测 |
| M6-fi-clist-delete-pair | 6 | 过滤器指令 `FI_CLIST_DELETE_PAIR` 对应的运算 | B/filter/f-inst.c:1388 | 用例 | filter | — | 未测 |
| M6-fi-clist-delete-int | 6 | 过滤器指令 `FI_CLIST_DELETE_INT` 对应的运算 | B/filter/f-inst.c:1396 | 用例 | filter | — | 未测 |
| M6-fi-clist-delete-ip | 6 | 过滤器指令 `FI_CLIST_DELETE_IP` 对应的运算 | B/filter/f-inst.c:1403 | 用例 | filter | — | 未测 |
| M6-fi-clist-delete-quad | 6 | 过滤器指令 `FI_CLIST_DELETE_QUAD` 对应的运算 | B/filter/f-inst.c:1417 | 用例 | filter | — | 未测 |
| M6-fi-clist-delete-clist | 6 | 过滤器指令 `FI_CLIST_DELETE_CLIST` 对应的运算 | B/filter/f-inst.c:1424 | 用例 | filter | — | 未测 |
| M6-fi-eclist-delete-ec | 6 | 过滤器指令 `FI_ECLIST_DELETE_EC` 对应的运算 | B/filter/f-inst.c:1442 | 用例 | filter | — | 未测 |
| M6-fi-eclist-delete-eclist | 6 | 过滤器指令 `FI_ECLIST_DELETE_ECLIST` 对应的运算 | B/filter/f-inst.c:1449 | 用例 | filter | — | 未测 |
| M6-fi-eclist-delete-set | 6 | 过滤器指令 `FI_ECLIST_DELETE_SET` 对应的运算 | B/filter/f-inst.c:1456 | 用例 | filter | — | 未测 |
| M6-fi-lclist-delete-lc | 6 | 过滤器指令 `FI_LCLIST_DELETE_LC` 对应的运算 | B/filter/f-inst.c:1467 | 用例 | filter | — | 未测 |
| M6-fi-lclist-delete-lclist | 6 | 过滤器指令 `FI_LCLIST_DELETE_LCLIST` 对应的运算 | B/filter/f-inst.c:1474 | 用例 | filter | — | 未测 |
| M6-fi-path-filter-set | 6 | 过滤器指令 `FI_PATH_FILTER_SET` 对应的运算 | B/filter/f-inst.c:1492 | 用例 | filter | — | 未测 |
| M6-fi-clist-filter-clist | 6 | 过滤器指令 `FI_CLIST_FILTER_CLIST` 对应的运算 | B/filter/f-inst.c:1503 | 用例 | filter | — | 未测 |
| M6-fi-clist-filter-set | 6 | 过滤器指令 `FI_CLIST_FILTER_SET` 对应的运算 | B/filter/f-inst.c:1510 | 用例 | filter | — | 未测 |
| M6-fi-eclist-filter-eclist | 6 | 过滤器指令 `FI_ECLIST_FILTER_ECLIST` 对应的运算 | B/filter/f-inst.c:1521 | 用例 | filter | — | 未测 |
| M6-fi-eclist-filter-set | 6 | 过滤器指令 `FI_ECLIST_FILTER_SET` 对应的运算 | B/filter/f-inst.c:1528 | 用例 | filter | — | 未测 |
| M6-fi-lclist-filter-lclist | 6 | 过滤器指令 `FI_LCLIST_FILTER_LCLIST` 对应的运算 | B/filter/f-inst.c:1539 | 用例 | filter | — | 未测 |
| M6-fi-lclist-filter-set | 6 | 过滤器指令 `FI_LCLIST_FILTER_SET` 对应的运算 | B/filter/f-inst.c:1546 | 用例 | filter | — | 未测 |
| M6-fi-roa-check-implicit | 6 | 过滤器指令 `FI_ROA_CHECK_IMPLICIT` 对应的运算 | B/filter/f-inst.c:1557 | 用例 | filter | — | 未测 |
| M6-fi-aspa-check-explicit | 6 | 过滤器指令 `FI_ASPA_CHECK_EXPLICIT` 对应的运算 | B/filter/f-inst.c:1609 | 用例 | filter | — | 未测 |
| M6-fi-from-hex | 6 | 过滤器指令 `FI_FROM_HEX` 对应的运算 | B/filter/f-inst.c:1625 | 用例 | filter | — | 未测 |
| M6-fi-format | 6 | 过滤器指令 `FI_FORMAT` 对应的运算 | B/filter/f-inst.c:1640 | 用例 | filter | — | 未测 |
| M6-fi-assert | 6 | 过滤器指令 `FI_ASSERT` 对应的运算 | B/filter/f-inst.c:1645 | 用例 | filter | — | 未测 |
