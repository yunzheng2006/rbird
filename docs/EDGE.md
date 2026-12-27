# 边缘节点上线必需的条目

由 `compat/cases/coverage.py` 生成,不要手改。边缘节点:多上游全表 eBGP、iBGP 反射、OSPF v2/v3 加 BFD、RPKI、多张内核表。
里程碑 1–4 里不需要的列在 `compat/cases/edge.txt` 并写明理由,其余都必需。

**必需 412 条:绿 0,红 28,待核 55,旧版结果 284,有用例无有效结果 34,没有用例 11**。全绿才可以上线。"绿"只算当前候选程序跑出来的;以前别的程序过的、没记是哪个程序的,都算"旧版结果"。

另有逐台门槛:替换某一台之前,用它的真实配置分别跑官方与 rbird,`compat/bestdiff.py` 逐条比各表最优与内核表,有任何不同就不上;`compat/bestdiff.py check` 报出阻断的警告(BGP-051)也不上。

## 第一台换装的挡路项(30)

全绿才可以换第一台:不一致 11,待核 11,没有有效结果 5,没有用例 3。
跑测的人和改程序的人不能是同一个;带 † 的是同一组,验收要重跑一遍或核过原始数据才能绿。只有定稿候选跑出来的算数,之前的只当预跑。

| 编号 | 现状 | 跑测 | 改程序 | 怎么测 |
|---|---|---|---|---|
| CFG-010 | 不一致 | conf † | conf | load/bigconf.py 三臂,5 万条和首台两档,耗时、内存都不高于官方;反证 --redproof |
| RIB-014 | 不一致 | rib † | rib | load/refilter.py 三臂,只改导入;单核,被抢与不被抢两格,≤官方 1.2 倍;另跑首台形状 load/edge.py |
| RIB-015 | 没有用例 | rib † | rib | load/refilter.py 三臂,只改导出;判法、格子与 RIB-014 同,同一场跑 |
| RIB-016 | 没有用例 | rib † | rib | load/refilter.py 三臂,导入导出在一次 configure 里一起改;判法、格子与 RIB-014 同,同一场跑 |
| RIB-021 | 待核 | rib † | rib | load/swap.py --out --kernel:一、两、五路,换属性、断线重连六种,各 3 遍中位≤官方 1.1 倍 |
| BGP-007 | 待核 | bgp † | bgp | 补第三方节点:带 NO_EXPORT 的不转给 eBGP、照发 iBGP;反证:关掉开关时会转出 |
| OSPF-003 | 待核 | igp † | igp | 抓 hello 核掩码,ptp netmask 写 yes、写 no、不写三档都与官方比 |
| OSPF-020 | 没有有效结果 | bgp | igp | 两种造出来的报文各量应答字节、常驻峰值,合计上限比的是各邻居应答之和;约 130 条和十倍于此的 LSDB,7 个邻居同时初次同步都不碰上限;这两档用时≤同场官方加一个重传周期;另一个邻居的 hello、BFD 不受影响;反证:去掉去重与上限的程序,repeat、old、distinct、合计四段各自必须判不过,换装前要补齐;没有上限也该过的正常同步那段,用上限改小的程序证 |
| RPKI-011 | 不一致 | igp | rib | 整机放进 2 GB、单核的组,真实全表加真实规模的 ROA 同时启动,两边各 ≥5 遍,拒收名单逐条比,rbird 一条不得少,官方没拒的也一条不得多拒;对照:ROA 先收齐时两边逐条相同 |
| CMD-083 | 待核 | sys | rib | 先查上层系统会不会敲这两种命令;会,就在满表单核上各敲多遍,≤8 秒、≤30 秒 |
| CMD-084 | 不一致 | sys | conf | 满表单核热 configure,分别记命令返回和生效两个时刻,与官方同场;冷启动只作参考 |
| CMD-089 | 待核 | sys | rib | load/ask.py 五路同时重连途中敲三样命令,中位差≤0.1 秒、最长≤0.5 秒;反证用第四批程序 |
| KRN-026 | 不一致 | igp、sys | igp | 第一台按三个前提判,缺一就挡:连不上的 4 条会话保留;整机带 -R 换装,OSPF 首次算完远早于恢复期结束,记三个时刻;旁听内核,起点里有的路由一条没被撤。改好的程序先到就直接用它,按清单的用例验。另要自然接手时改写下一跳的次数,两边单侧 Fisher,p<0.05 也挡 |
| KRN-027 | 待核 | sys † | sys | 首台形状下单独一条和几千条末条(load/firstkrt.py):各量中位、最长,都≤1 秒,且中位不慢于同场官方;另跑 kernel/ifdown |
| EXC-008 | 没有用例 | 平台 | 谁的问题谁改 | 三步:渲染出的配置过 `rbird -p`;平台现有测试换程序双跑,结果相同;推送、重载、失败回滚、遥测整条走一遍,与官方相同。内容与判定由验收定 |
| OVL-002 | 没有有效结果 | igp | rib | 撤销:一端灌全表途中,另一端发真的撤销报文(不用 birdc),量到内核里消失,1 条、5000 条两档,各 5 遍,≤同场官方;下一跳失效:灌表途中断开下一跳所在接口,同样量;对照:不灌表的基线 |
| OVL-004 | 没有有效结果 | bgp | conf | daemon/memlimit.only:配置、控制组、物理内存三种来源各一次,再验 PSI、换页计入 |
| OVL-007 | 没有有效结果 | bgp | rib | daemon/elevated.only:一直压在偏高,新建会话最终收全;要从日志证明确实到了偏高 |
| OVL-008 | 不一致 | igp | conf | load/high.only 加 load/firstmem.py(首台形状)、load/crowd.py(24 会话);反证:关掉限速必须不过 |
| OVL-014 | 不一致 | bgp | conf | 默认配置下,数值取自程序实际在用的量和对端收表用时,不看日志:杀 1、2 次与平常相同,第 3 次起一轮读取量、完整下发快慢、在途批数都收紧;同一进程稳定满窗口后数值回到平常;每次跑 8 秒再杀、窗口 20 秒也要能进(按退出时刻数);还要在真 systemd 单元下跑一遍(`Type=forking`、`RuntimeDirectory=bird`、`Restart=on-failure`),强杀 3 次由 systemd 拉起,必须进;反证:去掉收紧的程序必须不过 |
| OVL-015 | 不一致 | igp、rib互测 | rib、igp | 收件箱等几项第七批才改。本候选上:首台形状实测的队列峰值与估算的约 180 MB 相符、OVL-026 也过,验收才在 results.json 里改记,第一台不再挡;OSPF 待发报文那项见 OSPF-020 |
| OVL-018 | 不一致 | igp | bgp、rib、sys | bench/turns.py、idle.py:空闲(平时加定期扫内核表,折成 600 秒合计)和每秒 30、80、500 条四档,1、2、4 核,CPU 时间(不挂 perf)、周期、常驻都≤官方 1.0 倍 |
| OVL-020 | 待核 | igp | conf、rib | load/stress.py --squeeze:限 1 核、2 核各≥10 遍有效,与官方交替跑,数 OOM 次数、能否自己恢复;每遍碰上限要超过 100 次才算测到 |
| OVL-025 | 待核 | igp | conf、rib | load/memory.py --cpus 加抢占:020 到 024 五条逐条判,同场官方;020 过了再跑 |
| OVL-026 | 待核 | igp | rib | bench 整机放进 2 GB、单核的组,按首台实测条数重跑换装和灌表,量峰值、OOM 数、断线数;不许换页;另量断开重连、整表重过滤两种情形下各队列占的字节峰值,与估算的约 180 MB 对照(取数办法由 rib 提供,igp 跑) |
| OVL-030 | 不一致 | igp | bgp | load/rateflip.py 20 会话 60 秒,一个不断、都读得到保底;反证 --freeze 必须不过;加 pair.rs 那条单测 |
| OVL-032 | 待核 | igp | rib | bench/soak.py --live:≥20 轮断线重灌,每轮静止后读已分配字节,看斜率 |
| OVL-033 | 不一致 | igp | conf | 同一场长跑读常驻,后 10 轮按条目写的三条判,官方同场;空闲未还的内存另列 |
| OVL-034 | 待核 | igp | rib、sys | 单核,抢 CPU、限内存各触发 Elevated、High,100 万条到对端收齐、内核写齐≤官方 1.5 倍;Critical 要一直前进;日志证明到了级别 |
| CMT-056 | 没有有效结果 | 验收 | conf | commit/archive.only:关着存档时目录不存在、缺省位置、留有旧存档各一场,inotify 盯着不许打开,同一目录开着作对照;原有命令的应答与官方逐字相同 |

## 红(28)

| 编号 | 归谁 | 要求 | 用例 |
|---|---|---|---|
| CFG-010 | conf | 几万条的 `define` 前缀集(IRR 生成)能解析,耗时与内存不高于 bird | — |
| CFG-097 | rib | 同一次 `configure` 里既换 pipe 的过滤器、又删或改静态路由:先做完配置里的删改再重灌,对端表里不得短暂出现已经删掉的路由,也不得通知出去 | pipe/refeed(官方未跑通) |
| CFG-098 | conf, rib | pipe 的 `import limit`、`export limit` 四种动作都要生效:写日志、停或重启 pipe、`[HIT]` 显示,与官方相同 | pipe/limit(官方未跑通) |
| CFG-099 | conf, daemon | 几万条静态路由全改时,`configure` 的用时随条数线性增长,不高于官方;期间控制口和 BFD 不受影响 | static/many(官方未跑通) |
| RIB-014 | rib | 改**导入**过滤器,没开 `import table`,请对端重发(路由刷新)后全表重算完:≤ 官方的 1.2 倍;1、2、4 核,不抢占与被抢占都要达到(8 核只作参考)。从 … | — |
| BGP-058 | rib | 同一次 `configure` 既删路由、又把 `export limit` 调到旧条数以下:删完不超的不得误报超限,会话不得因此停掉;真超的一定报,只报一次。对端一直不收时,核之… | bgp/outlimit(官方未跑通)<br>bgp/outpaths(官方未跑通)<br>bgp/outstuck(官方未跑通) |
| BGP-059 | conf, rib | 每次 `configure`,接收、导入、导出上限的状态都从头算,再按现有条数核一遍;`block` 挡住以后,条数降下来或把上限抬高再 `configure`,后来的路由要进得来… | bgp/limitreset(官方未跑通) |
| BGP-009 | bgp, sys | `direct;` / 默认 eBGP 直连检查 / `multihop;` / `multihop N;`(发出的 TTL) | bgp/options |
| OSPF-021 | ospf | 故意造的、碰得到 OSPF-020 那道上限的大库(约 8 MB、约 20 MB,七个邻居同时初次同步):每个重传周期必须有进展,总用时不超过同场官方加"大库字节 ÷ 单个邻居上限… | — |
| OSPF-022 | ospf, conf | 协议里写 `graceful restart yes`:要能接受,不得拒绝整份配置;带 `-R` 起来时占住恢复期,等首次算完才放开(与 KRN-026 同一套等待,上限也同)。停… | — |
| RPKI-011 | rib | 启动时 ROA 与上游全表同时灌入、没有配 `import table on`:最后收下的无效路由不得比官方多,有效的路由也不得比官方多拒。判错的一条不会自动重判(RPKI-005… | rpki/stall(官方未跑通) |
| RPKI-015 | rpki, conf | 在线改 RPKI 的 `min version`、`max version`、`ignore max length`、三个时间:连着时 ROA 一条不少,不整个重启;断着时要降版本… | — |
| RPKI-017 | rpki, rib | 主机位不为 0 的 ROA 前缀:忽略并记 `Ignoring bogus prefix … received via …`,计入收到和无效两个计数;撤销这种前缀不写日志 | — |
| CMD-050 | cli | `show static [协议]`、`show symbols`。**有意差异(协调方定):** `show symbols` 不同名字之间的先后可以不同;每行格式、内容、条数必… | cli/show<br>cli/symbols<br>static/pin |
| CMD-073 | conf | `debug 协议 all\|off\|{ states, events, … }`、`echo`、`timeformat`、`restrict`(12-26 查出:pipe 的 … | bgp/updlog<br>cli/states<br>daemon/chanlog<br>daemon/lifelog<br>pipe/log |
| CMD-084 | conf | `configure` 不比 bird 慢 | — |
| CMD-090 | cli, rib | `show route` 的前缀可以是 ROA:`show route <前缀> max N as 号码 table <ROA 表>`(v4、v6),`for`、`in` 后面能写… | — |
| KRN-026 | igp | 带 `-R` 接手、平滑重启放开那一刻,内核里已有的路由不得被撤掉,也不得先改写成别的下一跳再改回来。恢复期要等 OSPF 首次算出来的结果和下一跳重算都落定,再放开写内核、清掉没… | ospf/grwait.only(专有) |
| KRN-030 | rib, sys | 不带 `-R` 起动(强杀之后、换程序都算):内核里本来就对的本机路由不得先删后加;默认路由不得空一段;递归路由不得先写成不可达再改 | — |
| KRN-031 | sys | `scan time` 从每次扫描的起点算,与官方相同;扫一遍比间隔还长时怎么办也照官方 | — |
| OVL-008 | conf | "高":每个会话减速。**判据(12-24 协调者改,按效果判)**:发得猛的会话读速降到限速值以内;同时在场的少量更新会话,从收到到下发的时延不超过没压力时的 1.5 倍和 1 … | load/high.only(专有) |
| OVL-012 | conf | 升降级、丢弃、恢复都有日志,并有命令可查;新增命令不影响原有命令的输出 | load/refused.only(专有) |
| OVL-014 | conf | 10 分钟内异常退出 3 次进入保守模式,稳定后自动恢复 | daemon/conserve.only(专有)<br>daemon/conserve_feed.only(专有)<br>daemon/conserve_unit.only(专有) |
| OVL-015 | rib、igp | 所有队列有上限;对端长度字段先校验再分配 | bgp/garbage |
| OVL-018 | bgp、rib、sys | **空闲 CPU 按合计判(业主 12-26 12:08 认可):平时加定期扫内核表,折成 600 秒,不高于同场官方;单看平时的那部分另立 OVL-052,不挡铺开。** **分… | — |
| OVL-030 | bgp | 限速的速率反复变(压力起落、会话进出引起平分变化)时,每个会话仍读得到保底的量,不因此断开;换速率不得白丢已经攒下的时间 | — |
| OVL-033 | conf | 反复断线重灌之后,常驻要停在一个水平:至少 20 轮,每轮静止后取数,后 10 轮没有上升趋势(三条都过才算:斜率不到误差的 2 倍;斜率加 2 倍误差推 10 轮不超过均值的 5… | — |
| OVL-052 | bfd, daemon | 平时(两次扫内核表之间、没有更新)的 CPU 不高于官方。**不挡铺开(业主 12-26 定,CPU 按合计判,见 OVL-018)** | — |

## 待核(55)

| 编号 | 归谁 | 要求 | 用例 |
|---|---|---|---|
| CFG-001 | conf | `include "相对路径"` 以**所在文件**的目录为基准(同一套文件放 `/etc/bird` 与 `/etc/bird/staging` 都能用) | conf/errors |
| CFG-002 | conf | `include "目录/*.conf"` 通配:按文件名排序展开(glob 的次序);跳过目录;目录存在但没有匹配的文件不算错;**目录不存在则报错**(… | conf/errors |
| FLT-090 | filter | `filter/test.conf` 里全部 `bt_test_*` 通过(M6 才用到的类型可列例外) | — |
| RIB-008 | rib | 百万级路由表下的更新、撤销、遍历不阻塞控制口、OSPF、BFD | — |
| RIB-009 | cli, rib | `show route` 边走边让出,客户端断开后立即停止遍历 | — |
| RIB-021 | rib | 整表变化的收敛时间不差于官方:一路、两路、五路全表对端,分别做整表换属性、断线重连。终点是内核和对端都与源头一致。同场各 3 遍,中位数 ≤ 官方的 1.1 倍 | — |
| RIB-022 | rib | 三家来源不同的真实全表同时在时,与官方逐条相同:每个前缀的全部路由(含落选的)及全部属性、内核、发给对端的内容;v4、v6 都比,1 分片和 4 分片各一遍;断开其中一路后、接回后… | — |
| BGP-004 | bgp | `rr client;`:反射、`originator_id` 与 `cluster_list`、环路丢弃 | bgp/ibgp<br>bgp/edges(官方未跑通) |
| BGP-005 | bgp | iBGP 学来的不再发给普通 iBGP 邻居 | bgp/edges(官方未跑通) |
| BGP-007 | bgp | `interpret communities off;` 与默认开(no-export、no-advertise 在哪些情况下拦截)。默认 `yes`(config.Y:75),不… | bgp/options |
| BGP-008 | bgp | `local as X; neighbor A as Y;`、`local IP as X;`、`source address IP;`、… | bgp/options<br>bgp/edges(官方未跑通) |
| BGP-013 | bgp, sys | `password "…";` 与 `authentication md5;`(TCP MD5);密码错时连不上;改密码后的行为 | bgp/options<br>bgp/edges(官方未跑通) |
| BGP-015 | bgp | 计时器:`hold time` `keepalive time`(协商取小)、默认 240 / 三分之一、`connect retry time`(默认 120,config.Y:… | bgp/session |
| BGP-021 | bgp | UPDATE 编码:属性次序、标志位、同属性合并、撤销、MP_REACH / UNREACH、End-of-RIB | bgp/open<br>bgp/edges(官方未跑通) |
| BGP-022 | bgp | 未知可选传递属性原样转发并置 partial 位 | bgp/wire0<br>bgp/wire1<br>bgp/wire2<br>bgp/edges(官方未跑通) |
| BGP-025 | bgp | eBGP 默认 local_pref 100(config.Y:77);iBGP 传 local_pref;eBGP 出方向去掉 local_pref 与(非起源的)MED。选路算… | bgp/ebgp<br>bgp/edges(官方未跑通) |
| BGP-027 | bgp | 连接冲突处理(两边同时连) | bgp/edges(官方未跑通) |
| BGP-030 | bgp, cli | 状态字样 `Idle Connect Active OpenSent OpenConfirm Established Close Passive Down` | bgp/words(官方未跑通) |
| BGP-045 | bgp | 与别的实现互通:GoBGP、RouterOS(4 字节 AS、MP v4、大团体、hold 300) | bgp/gobgp |
| OSPF-001 | ospf | `protocol ospf v2` / `v3` 各一,多区域,区域号写成整数或点分 | ospf/basic<br>ospf/areas(官方未跑通) |
| OSPF-002 | ospf | `interface "名" { type ptp\|broadcast…; cost N; };` 默认 hello 10 / dead 40 | ospf/broadcast<br>ospf/defaults(官方未跑通) |
| OSPF-003 | igp | `ptp netmask yes; ptp address yes;`(v2,与 RouterOS 互通) | ospf/ptpopts(官方未跑通) |
| OSPF-004 | ospf | `stub; cost N;` 接口:宣告网段、不发 hello | ospf/basic |
| OSPF-011 | ospf | LSA 老化、刷新、MaxAge 清除、序号处理、自生成旧 LSA(重启后) | ospf/restart<br>ospf/refresh(官方未跑通) |
| OSPF-014 | ospf, cli | 邻居表的 `State`:`Full/PtP` `Full/DR` `Full/BDR` `Full/Other` `Init/…` `Loading/…` | ospf/basic<br>ospf/broadcast<br>ospf/nbrstate(官方未跑通) |
| OSPF-015 | ospf, sys | 协议 loopback 地址变化(lo 地址增删)后 LSA 更新 | ospf/loaddr(官方未跑通) |
| OSPF-018 | igp | 停机(`down`、`graceful restart`、SIGTERM,不论 OSPF 写在配置里哪个位置)时当场通知邻居断开,不让邻居等满 dead 时间还往这里送流量;断开之… | ospf/stopext<br>ospf/defaults(官方未跑通) |
| CMD-042 | cli, sys | `show interfaces`:`名 up\|down (index=N)`、标志行、`\t地址/长度 (Preferred, scope …)`;调用方据此判断地址去留,不得… | cli/show<br>cli/ifaces(官方未跑通) |
| CMD-080 | conf | `show ospf neighbors` 在 1 秒内答完 | — |
| CMD-081 | conf | 单条精确前缀的 `show route P protocol X primary`、`show ospf topology X` 在 2 秒内 | — |
| CMD-082 | cli | `show protocols`、`show route count` 在 20 秒内 | — |
| CMD-083 | rib | `show route protocol X`(按会话列源)在 8 秒内;全表 `show route where …` 30 秒内 | — |
| CMD-088 | rib | `show route exported 协议`(以及 `export`、`noexport`、`preexport`)对管道协议也列出实际的路由,与官方逐条相同 | — |
| CMD-089 | rib | 会话重开、整表正在下发时,`show route`、`show route count`、`show protocols all` 不得空等:从敲下到答完,中位与官方差不超过 0.… | — |
| RCF-017 | 全部 | 反复重配置:描述符不涨;内存不漏,也不比官方涨得快。内存的判法见本节末"反复重配置的内存" | reconf/queue |
| KRN-003 | sys | v6:替换用"先加后删"还是 replace、metric 相同的并存规则,与 bird 的可见结果一致(不出现重复、不丢) | kernel/restart<br>kernel/samekey(官方未跑通) |
| KRN-007 | sys, daemon | **正常退出时清掉自己写的全部路由**(没有 persist);`persist` 时保留 | kernel/foreign<br>kernel/persist(官方未跑通) |
| KRN-027 | sys | 接口断开又恢复后,内核自己删掉的那些路由(尤其去 iBGP 邻居的主机路由)重新写回要多久,不比官方差:平时、整表正在重灌或大批撤销时各测;断 1 秒和瞬断(断开与恢复的通知落在同… | kernel/ifdown(官方未跑通) |
| LIFE-018 | daemon | 关闭耗时:全表时也要在 systemd 默认 90 秒内退出 | — |
| OVL-003 | conf | 过载时控制口仍可用(见 CMD-080…082) | — |
| OVL-009 | conf | **任何内存级别,缺省都不拒收、不丢弃、不断会话**;告急只放慢读取,保底速率足够及时处理 keepalive 与撤销。撤销优先只能跨前缀:同一前缀严格按收到的先后处理,"撤销后马… | — |
| OVL-013 | daemon | 慢启动次序:接口、OSPF、BFD → iBGP → eBGP 逐个 | — |
| OVL-017 | conf | 全表 + 对端猛发 + 抢内存抢 CPU:不被杀、邻居不掉、会话不断、宣告不变、压力消失后补全 | — |
| OVL-020 | conf、rib | 限内存(cgroup)下全表 + 对端猛发 + 旁边程序抢内存:进程不被杀(OOM 计数为 0)。同组另有进程先被 OOM 杀时,内核会在它的内存还没从账上减掉的空当里再挑一个,组… | — |
| OVL-021 | conf | 同样压力下,BFD 会话与 OSPF 邻居全程不掉(对端日志没有断开记录) | — |
| OVL-022 | conf | 同样压力下,BGP 会话全程不断(对端看到的建立次数不变) | — |
| OVL-023 | conf | 同样压力下,对外宣告不变:对端收到的我方前缀没有撤销、没有属性变化 | — |
| OVL-024 | conf | 压力消失后路由自动补全:与没有压力的同一套配置逐条对照一致 | — |
| OVL-025 | conf、rib | 限 CPU(cgroup)且有程序抢占时,020–024 同样成立 | — |
| OVL-026 | rib | 小内存机器(总内存 2 GB,官方在跑时可用只剩约 150 MB)能完成替换与启动灌表:从启动到收敛的**峰值**内存 ≤ 官方同一时刻常驻 + 150 MB,目标不高于官方;不被… | — |
| OVL-031 | rib | 内存上限只比稳定占用高约 4% 时,长时间持续改路由不得被 OOM 杀:一直改到属性索引真的翻倍(至少换掉 50 万份属性,或改满 10 分钟),进程没死、会话没断、最后与对端发出… | — |
| OVL-032 | rib | 长时间反复断线、重灌之后,程序自己没释放的内存(分配器记的已分配字节)没有持续上涨的趋势,或能证明有上限、写明上限是多少。与还没归还给系统的空闲内存分开算 | — |
| OVL-034 | rib、sys | 负载级别升高时,新会话的整表下发与内核协议的首次写入可以让路,但不能慢到不合用:同场对官方,被抢 CPU 或限内存触发 Elevated、High 时,100 万条从会话建立到对端… | — |
| CMT-038 | daemon | 确认过的版本、`compat` 下脚本直接 `configure` 的版本,应用后很快崩溃**不算没确认**:仍用它启动,按 OVL-014 的保守模式处理 | commit/crash.only(专有) |
| CMT-043 | daemon | 过载时回退不推迟 | — |

## 有用例,还没有有效结果(34)

| 编号 | 归谁 | 要求 | 用例 |
|---|---|---|---|
| CFG-008 | conf, rib | `roa4 table` `roa6 table` | rpki/rtr<br>rpki/reconf(官方未跑通) |
| CFG-014 | conf | 不支持的语法必须报错并给出行号,不得静默忽略 | conf/options.only(专有)<br>filter/aspa.only(专有) |
| CFG-076 | rib | 同一 static 里同前缀写多条时的取舍(`static_rte_better` 只比 igp_metric 扩展属性,平手保旧) | static/nexthop<br>static/metric(官方未跑通) |
| FLT-028 | filter, rib | `roa_check(表, net, asn)` 返回 `ROA_VALID/INVALID/UNKNOWN`;表空时 UNKNOWN | rpki/rtr<br>filter/evalroa(官方未跑通) |
| BGP-014 | bgp, cli | `passive on;`:不主动连;`show protocols` 显示 `Passive` | ix/rs<br>bgp/words(官方未跑通) |
| BGP-029 | bgp, cli | 收到 NOTIFICATION / 连接被拒 / 对端不可达时 `show protocols` Info 列的字样(… | bgp/ebgp<br>bgp/words(官方未跑通) |
| BGP-043 | bgp, sys | 邻居地址所在接口 down:会话立即断(`check link` / 直连邻居消失),Info 为 `Neighbor lost`。默认 `check link` = auto(c… | bgp/session<br>bgp/ifdown(官方未跑通) |
| BGP-044 | bgp | 邻居从同一地址重连(对端重启):旧会话释放、新会话建立,路由不重复 | bgp/session<br>bgp/edges(官方未跑通) |
| OSPF-006 | ospf | `stub router yes;`:router-LSA 度量取最大,自己的网段仍可达,别人不穿它 | ospf/stubrouter(官方未跑通) |
| OSPF-010 | ospf, sys | 等价多路径:默认开(rt_default_ecmp=16,netlink.c:34),上限 16,写进内核多下一跳。**默认那一档必测**:不写 ecmp 时确实等价且写多下一跳 | ospf/basic<br>ospf/defaults(官方未跑通) |
| OSPF-012 | ospf | 链路断、恢复、单向丢包、对端重启:收敛时间与 bird 相当 | ospf/linkloss.only(专有)<br>ospf/restart<br>ospf/stopext |
| OSPF-019 | ospf, sys | OSPF `check link` 默认 yes(config.Y:479):接口 down 时立即撤邻居与路由,不等 dead timer。测法:拔链路(对端 veth down… | ospf/defaults(官方未跑通) |
| OSPF-020 | igp | 一个邻居发来的请求不得让待发报文无限攒大:同一批报文里对同一邻居重复要的同一条 LSA 只答一次;数据库应答的字节有上限:每个邻居按整库大小的若干倍、且不低于一个固定下限(建议 1… | ospf/flood.only(专有) |
| OSPF-025 | ospf | v3 一个接口有两个链路本地地址:只启用先来的,别的停在 Down;在用的撤掉由排第一的接上,撤掉又加回的排到最后;加删没在用的不影响已 Full 的邻居 | ospf/twoll(官方未跑通) |
| BFD-007 | bfd, daemon | 全表收敛、`show route` 大查询、CPU 抢占时不误报断线 | load/bfdbusy(官方未跑通) |
| RPKI-002 | rpki | 协议版本协商(2→1→0),Serial / Reset Query,增量更新 | rpki/rtr<br>rpki/reconf(官方未跑通)<br>rpki/refuse(官方未跑通) |
| RPKI-005 | rib, rpki | ROA 变化后,**没有配 `import table on` 的 BGP 通道不会自动重新过滤**:会话建立时记一条 … | rpki/rtr<br>rpki/stall(官方未跑通) |
| RPKI-007 | rpki | 服务器连不上、返回错误报文、数据不全时:不清已有记录,按 retry 重试 | rpki/life<br>rpki/refuse(官方未跑通) |
| RPKI-012 | rpki, daemon | 一台 ROA 服务器只发不收、又不停发空刷新时:没发出去的查询占的内存有上限,只留最新的一个;别的 ROA 服务器照常生效;它肯收以后收到的查询个个完整,不等重试计时器就重新收齐 | rpki/deaf.only(专有) |
| RPKI-013 | rib, rpki, bgp | 首次 ROA 收齐后本机重判一次(RPKI-005 的例外):没有 `import table`、导入过滤器用到 `roa_check` 的 BGP 通道,把首次灌 ROA 期间判… | rpki/half.only(专有)<br>rpki/late.only(专有)<br>rpki/recheck.only(专有)<br>rpki/twosrc.only(专有)<br>rpki/twotab.only(专有)<br>bgp/longstale(官方未跑通)<br>rpki/family(官方未跑通) |
| CMD-051 | cli, filter | `eval 表达式` | filter/eval<br>filter/evalroa(官方未跑通) |
| CMD-087 | conf | **有意差异(协调方定):** 客户端发来的原文不保存、不外传。`debug commands` 的日志与"最慢一次"只写固定命令名,解析不了的写 … | cli/verbatim.only(专有) |
| RCF-003 | 各协议 | 每种协议"可以不重启就改"的项与 bird 相同(BGP:过滤器、描述、limit、preference、部分计时器;OSPF:cost、hello、增删接口;static:路由表… | reconf/igp<br>reconf/rules<br>bgp/limitreset(官方未跑通)<br>static/many(官方未跑通) |
| KRN-009 | sys | 启动后第一次扫描前不动内核(`initialized`);首次装入完成前不删旧的。扫描途中可以动已经扫到的那条(官方收到一条就当场换或删),还没扫到的不许动 | kernel/swap<br>kernel/firstscan(官方未跑通) |
| KRN-028 | sys | 带 `-R` 接手后第一轮扫描途中,已扫到的路由再更新或撤销,内核必须当场跟上,不能等下一次定期扫描;新增被内核以"已存在"拒绝时,几秒内要核对一遍:是自己的就改对,是别的程序的不… | kernel/takeover.only(专有) |
| LIFE-019 | igp | 进程或整机停住(8、60、130 秒)再恢复:断开的会话、删掉的内核路由、恢复用时都不比官方差。规则(有意与官方不同,写进兼容说明):本端停顿 ≥ 该会话检测时间且停之前是 up,… | load/frozen(官方未跑通) |
| EXC-006 | igp | 长时间抖动(每 2 秒断一次,持续 10 分钟)后状态正确、内存不涨 | load/flapping(官方未跑通) |
| OVL-001 | daemon, bfd, ospf | BFD、OSPF hello、keepalive 永远先发:全表收敛 + CPU 被抢占时邻居不掉 | load/bfdbusy(官方未跑通) |
| OVL-002 | rib | 撤销与下一跳失效先于新增处理 | daemon/withdraw_prio.only(专有) |
| OVL-004 | conf | 内存上限取 配置 / cgroup `memory.max` / 物理内存比例 的最小;PSI 与换页计入 | daemon/memlimit.only(专有) |
| OVL-007 | rib | "偏高":完整下发 / 重载 / 大查询改成小步慢走,**不完全停**(压力长期偏高时新会话也要能收到路由);归还空闲内存 | daemon/elevated.only(专有) |
| CMT-056 | conf | `rbird.limits` 写 `config-archive = no` 时存档目录完全不碰:没有就不建,有旧的(含未确认的标记)也不打开、不改,启动一律用磁盘上的配置;bir… | commit/archive.only(专有) |
| CMT-057 | daemon | 启动日志说清用的是哪一份:用存档时写明原因、版本、时间、目录;用磁盘而最后确认的那份与它不同时同样写明;不带配置内容 | commit/archive.only(专有) |
| CMT-058 | daemon, sys | 存档目录或里面的文件不是运行它的用户自己的,或是符号链接:不写,记错误日志,属主、权限、内容原样留着;bird 原有的命令照常。属主按换用户(`-u`)之后的身份判,自己建的不得判… | commit/archive.only(专有) |

## 没有用例(11)

| 编号 | 归谁 | 要求 | 用例 |
|---|---|---|---|
| RIB-015 | rib | 改**导出**过滤器,本地重放,全表重新下发完:≤ 官方的 1.2 倍;1、2、4 核,不抢占与被抢占都要达到(8 核只作参考)。从 `configure` 到对端收齐全部新属性,… | — |
| RIB-016 | rib | 导入、导出过滤器**一起改**,全部重算并下发完:≤ 官方的 1.2 倍;1、2、4 核,不抢占与被抢占都要达到(8 核只作参考)。从 `configure` 到对端收齐全部新属性… | — |
| OSPF-023 | ospf, daemon | 两个 v3 协议写了同一个接口、同一个实例号(v2 还要网段地址相同):先起的启用,后来的停在 Down;先起的停掉或撤下接口后由后来的接上。没有用例,读代码得出:rbird 两个… | — |
| OSPF-024 | ospf, daemon | 校时(墙上时间跳变,往前往回都算)之后,口令的有效期从下一个收发的报文起就按新时间判;v2 认证序号只在接口头一次发包时取墙上时间,之后只递增,校时不回头改 | — |
| BFD-008 | bfd, daemon | 校时(往前往回都算)之后,BFD 口令的有效期从下一个收发的报文起就按新时间判 | — |
| RPKI-014 | rpki, daemon | RTR 服务器不认识我们的版本时要能连上:回错误码 4 的用报文里的版本马上重连(与官方相同);收到查询就断开、一个字节不回的,降一版马上再连;一直不回的,每等满 `retry` … | — |
| RPKI-016 | rpki, rib, daemon | 首次收齐之前收过一部分 ROA 又重新全量收的,收齐后清掉没再出现的;清掉过的要写警告,写明靠它们放行的路由没有重判、怎么办 | — |
| RPKI-018 | rpki | RTR 致命协议错误之后隔 1 秒再连 | — |
| CMD-091 | cli, rib | `show route` 直接写 VPN、flowspec、SADR、MPLS、ASPA 前缀的写法,能查什么、报什么错,与官方逐字相同 | — |
| KRN-029 | sys | `merge paths` 默认关(no,krt.h:48 zeroed):同前缀两条等价候选时,内核只写单下一跳,与官方一致。不写时按默认关生效。**默认那一档必测**:两条等价… | — |
| EXC-008 | 谁的问题谁改 | 上层系统自己的集成实验在换成 rbird 后结果不变 | — |

## 旧版结果(284)

以前过了,要用当前候选重跑:CFG-003、CFG-004、CFG-005、CFG-006、CFG-007、CFG-009、CFG-011、CFG-012、CFG-013、CFG-015、CFG-016、CFG-030、CFG-031、CFG-032、CFG-033、CFG-034、CFG-035、CFG-036、CFG-050、CFG-051、CFG-052、CFG-053、CFG-054、CFG-055、CFG-056、CFG-057、CFG-070、CFG-071、CFG-072、CFG-073、CFG-074、CFG-075、CFG-077、CFG-078、CFG-079、CFG-090、CFG-091、CFG-092、CFG-094、CFG-095、SW-001、SW-002、SW-005、SW-006、SW-007、SW-008、SW-009、SW-010、SW-011、SW-012、SW-013、SW-014、SW-017、FLT-001、FLT-002、FLT-003、FLT-004、FLT-005、FLT-006、FLT-007、FLT-008、FLT-009、FLT-010、FLT-011、FLT-012、FLT-013、FLT-014、FLT-015、FLT-016、FLT-017、FLT-018、FLT-019、FLT-020、FLT-021、FLT-022、FLT-023、FLT-024、FLT-025、FLT-026、FLT-027、FLT-029、FLT-030、FLT-034、FLT-031、FLT-032、FLT-033、RIB-001、RIB-002、RIB-003、RIB-004、RIB-005、RIB-006、RIB-007、RIB-010、RIB-012、RIB-013、RIB-018、RIB-019、RIB-020、BGP-001、BGP-002、BGP-003、BGP-047、BGP-050、BGP-051、BGP-052、BGP-053、BGP-054、BGP-055、BGP-056、BGP-057、BGP-010、BGP-011、BGP-016、BGP-017、BGP-018、BGP-019、BGP-020、BGP-023、BGP-024、BGP-026、BGP-028、BGP-040、BGP-041、BGP-042、BGP-046、OSPF-005、OSPF-007、OSPF-008、OSPF-009、OSPF-013、OSPF-016、OSPF-017、BFD-001、BFD-002、BFD-003、BFD-004、BFD-005、BFD-006、RPKI-001、RPKI-003、RPKI-004、RPKI-006、CMD-001、CMD-002、CMD-003、CMD-004、CMD-005、CMD-006、CMD-007、CMD-008、CMD-009、CMD-010、CMD-011、CMD-012、CMD-020、CMD-021、CMD-022、CMD-023、CMD-024、CMD-025、CMD-026、CMD-027、CMD-028、CMD-029、CMD-030、CMD-031、CMD-032、CMD-033、CMD-034、CMD-035、CMD-036、CMD-037、CMD-038、CMD-039、CMD-040、CMD-041、CMD-043、CMD-044、CMD-045、CMD-046、CMD-047、CMD-048、CMD-049、CMD-060、CMD-061、CMD-062、CMD-063、CMD-064、CMD-065、CMD-066、CMD-067、CMD-068、CMD-069、CMD-070、CMD-071、CMD-072、CMD-075、CMD-085、CMD-086、RCF-001、RCF-002、RCF-004、RCF-005、RCF-006、RCF-007、RCF-010、RCF-011、RCF-012、RCF-013、RCF-014、RCF-015、RCF-016、RCF-018、RCF-019、KRN-001、KRN-002、KRN-004、KRN-005、KRN-006、KRN-008、KRN-010、KRN-011、KRN-012、KRN-013、KRN-014、KRN-015、KRN-016、KRN-018、KRN-019、KRN-020、KRN-021、KRN-022、KRN-023、KRN-024、KRN-025、LIFE-001、LIFE-002、LIFE-003、LIFE-004、LIFE-005、LIFE-006、LIFE-007、LIFE-009、LIFE-010、LIFE-012、LIFE-013、LIFE-015、LIFE-016、LIFE-017、LOG-001、LOG-002、LOG-003、LOG-004、LOG-005、LOG-006、LOG-007、LOG-008、EXC-001、EXC-002、EXC-003、EXC-004、EXC-005、EXC-007、EXC-009、OVL-011、OVL-016、OVL-019、OVL-027、OVL-028、OVL-029、CMT-010、CMT-011、CMT-028、CMT-031、CMT-032、CMT-035、CMT-036、CMT-037、CMT-041、CMT-044、CMT-052、CMT-053、CMT-054。

## 第一台不挡、以后要做的(17)

| 编号 | 归谁 | 要求 | 什么时候 | 现状 |
|---|---|---|---|---|
| OVL-035 | rib | 分片收件箱同时限总字节(消息加它带的属性),满了照旧停读该会话;不得只限条数 | 第七批做;有下游客户或 IX 会话的节点换之前必须做完 | 未测 |
| OVL-036 | rib | 发给解析线程的"盖住下一跳的前缀变了",同一前缀合并成一条 | 第七批做;有下游客户或 IX 会话的节点换之前必须做完 | 未测 |
| OVL-037 | rib | 等改动生效的线程,每个控制口连接最多一个 | 第七批做;有下游客户或 IX 会话的节点换之前必须做完 | 未测 |
| OVL-038 | rib | `show route export table` 分批拷出,不得一次拷整张表 | 第七批做;有下游客户或 IX 会话的节点换之前必须做完 | 未测 |
| OVL-039 | bfd | BFD 会话请求的队列有上限或合并,BFD 线程停住时不随请求次数一直涨 | 第七批做;有下游客户或 IX 会话的节点换之前必须做完 | 未测 |
| OVL-040 | ospf, daemon | 另几处没有上限的队列加上限或撤掉过期的登记:OSPF 待发报文里的泛洪、重传、确认(邻居一批灌进大量新 LSA 时按条转给其余每条链路;先灌满大 LSA 又一直不确认时,每个邻居每个重传周期约多 8 MB,手算)、反复重启 OSPF 实例时派给计算线程的活、等 OSPF 算完的登记(客户端断开后要撤)、辅助线程的暂存 | 第七批做;只有本机的命令和 OSPF 邻居能撑大它,客户与 IX 不跑 OSPF,不挡换装 | 未测 |
| OVL-041 | bgp | 会话发送队列的余量要扣掉等着撤销的条数;对端不收时,取进来的条数停在上限附近,没取走的留在路由表里按前缀合并,一条不丢 | 第七批做;有下游客户或 IX 会话的节点换之前必须做完 | 未测 |
| OVL-042 | bgp | 会话停读期间(分片忙、限速)对端复位连接,收发线程不得空转:停读的连接收到出错或挂断事件,先不再登记,恢复读时再处理 | 第七批做;有下游客户或 IX 会话的节点换之前必须做完。只多占 CPU,不丢路由;RPKI-011 若改成"等 ROA 生效再读",停读变多,要一起做 | 未测 |
| OVL-043 | conf, daemon | `rbird.limits` 的 `mode` 可写 `lean`、`balanced`、`performance`、`auto`;不写即 `balanced`,参数与没有模式时相同;写错或写两遍报行号并拒绝启动 | 运行模式,第一台换装后、铺开前做;没有它也能完全替代官方 | 未测 |
| OVL-044 | daemon | 单项手写的设置优先于模式,与行的先后无关;保守模式叠在上面,每项取更紧的;恢复后回到模式的值 | 运行模式,第一台换装后、铺开前做;没有它也能完全替代官方 | 未测 |
| OVL-045 | daemon, sys | `auto` 按可用核数(含各级 CPU 配额)和内存上限选,界线见 `modules/run-modes.md`;读不到时按没有配额并写明;没开放的模式不选 | 运行模式,第一台换装后、铺开前做;没有它也能完全替代官方 | 未测 |
| OVL-046 | daemon, cli | 启动日志、`show status load`、另加的命令行选项写明用了哪种、为什么、每项的值和来源;官方已有命令的输出不变 | 运行模式,第一台换装后、铺开前做;没有它也能完全替代官方 | 未测 |
| OVL-047 | daemon | 运行中不换模式:`configure`、SIGHUP、压力与配额变化都不换;重启会选另一种时只显示 | 运行模式,第一台换装后、铺开前做;没有它也能完全替代官方 | 未测 |
| OVL-048 | 全部 | 三种模式的内容与次序都与官方相同(`modules/run-modes.md` 第 5 节三样);同一套用例三种都过,不为模式放宽 | 运行模式,第一台换装后、铺开前做;没有它也能完全替代官方 | 未测 |
| OVL-049 | 全部 | 每种模式在对应的机器上过现有的性能线;`lean`、`performance` 还要达到`modules/run-modes.md` 第 6 节写死的门槛(内存低 10%、快 20%),否则不设 | 运行模式,第一台换装后、铺开前做;没有它也能完全替代官方 | 未测 |
| OVL-050 | rib, daemon | 一阵子要用的大块内存(首次灌表时先收下的 ROA、提前生效的那一层)用完放掉之后,要还给系统,不留在进程里;归还那一下不得拖慢写全表和控制口 | 已知退步,放下一个候选修;现在的常驻仍低于官方,不挡收、不挡首台 | 未测 |
| OVL-051 | rib | 分片收件箱积压过去之后,多占的内存要收回:取空后容量超过 1024 条就缩回去。现在容量只涨不收:分片卡住时控制消息不受队列上限约束,积压 6 万条时排队那块约 11.5 MB(每条 176 字节),分片恢复后也不还,重启才释放 | 已知项,放下一个候选修;平时重配置 2000 轮只多约 5.5 kB,来源已查明,不挡首台 | 未测 |

## 不需要的(47)

| 编号 | 理由 |
|---|---|
| SW-003 | 不做条件宣告;首台:导出过滤器里没有按前缀集条件宣告的逻辑 |
| SW-004 | 不做条件宣告;首台:同 SW-003 |
| CFG-093 | 只有条件宣告用到三级以上的 pipe;首台:配置里 pipe 嵌套不超过两级 |
| SW-015 | 不做路由服务器;首台:没有路由服务器协议实例 |
| SW-016 | 同机只有一个进程;首台:只运行一个 bird 实例 |
| BGP-006 | 不做路由服务器;首台:没有路由服务器协议实例 |
| BGP-012 | 不用链路本地邻居;首台:所有 BGP 邻居用全局地址 |
| RIB-011 | 不同前缀的列出次序,没有调用方依赖;首台:上层系统不解析 show route 的列出次序 |
| LIFE-008 | 主进程以 root 运行;首台:systemd 单元不设 User=,即 root |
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
| CMT-033 | 版本存档与回退(CMT-036/037/041/043/044 移回必需);首台:上层系统不调用配置版本存档或回退 API |
| CMT-034 | 版本存档与回退(CMT-036/037/041/043/044 移回必需);首台:上层系统不调用配置版本存档或回退 API |
| CMT-040 | 版本存档与回退;首台:同 CMT-030 |
| CMT-042 | 版本存档与回退;首台:同 CMT-030 |
| CMT-045 | 版本存档与回退;首台:同 CMT-030 |
| CMT-050 | 版本存档与回退;首台:同 CMT-030 |
| CMT-051 | 版本存档与回退;首台:同 CMT-030 |
| CMT-055 | plan/commit/rollback 式两段提交;首台:同 CMT-001 |
| OVL-005 | 过载分级的内部判断:只影响快慢,缺省不丢路由(OVL-009 必需);首台:分级判断仅影响内部优先级排序,不改变路由收发结果 |
| OVL-006 | 过载分级的内部判断:只影响快慢,缺省不丢路由(OVL-009 必需);首台:分级判断仅影响内部优先级排序,不改变路由收发结果 |
| OVL-010 | 只在 rbird.limits 里手工打开 shed-received-routes 时才有,缺省关;程序里有实现,没有用例。打开它之前要先补用例 |
| BGP-048 | 现有配置都不设 bgp_med;首台:配置里没有 bgp_med 相关属性 |
| BGP-049 | 现有配置都不设 bgp_med;首台:同 BGP-048 |
| RIB-017 | 现网没有一处开 import table;首台:配置里没有 import table 语句 |
| RPKI-010 | 现网没有一处开 import table,BGP 通道本来就不自动重判;首台:配置里没有 import table,RPKI 变更不触发 BGP 自动重判 |
| CFG-096 | 有意不同:配置与过滤器表达式报错末尾的 expecting 一段,不影响退出码和位置;首台:有意行为差异,退出码和错误位置一致 |
