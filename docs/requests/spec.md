# 验收方要请别人立刻知道的事

需求清单在 `docs/REQUIREMENTS.md`。下面几条最容易做错、一错就会触发上层系统的重试、回滚或重装,动手前先看:

## 控制口、装配(系统)

1. `bird --version` 输出到 **stderr**,首行必须匹配 `^BIRD( version)? 2\.17\.5(空白|行尾)`(LIFE-004)。安装脚本据此判断版本,不匹配会重装并**覆盖二进制**。rbird 自己的版本号只能放在第二行以后或别的选项里。
2. 欢迎行 `0001 BIRD 2.17.5 ready.` 恰好三个词(CMD-002),不能写成 `BIRD 2.17.5 (rbird 0.1) ready.`。
3. 不带 `-s` 的 `birdc` 也在用,默认套接字是 `/run/bird/bird.ctl`(CMD-003)。
4. 应答码 ≥ 8000 时 birdc 以 1 退出(CMD-005),所以编号本身就是接口。已实测:`Access denied` 8007、`No protocols match` 8003、`Network not found` 8001、语法错 9001 都是退出码 1;`Nothing to do` 0019 是 0;对没 up 的协议 `reload in` **什么都不输出**、退出码 0。
5. 有的调用方在 `configure` 后只认 `Reconfigured`,否则当成失败(CMD-061)。bird 在有协议要等关闭时答的是 `Reconfiguration in progress`;rbird 不能比 bird 更常答后者。
6. 重配置要重新打开被 `birdc disable` 关掉的协议(RCF-013)。
7. `show route` 里 prohibit 的字样是 `prohibited`(CMD-031);`Routes:` 行没有 filtered 一段(CMD-028)。
8. kernel 协议改 `scan time` 也要重启(RCF-005),bird 如此。
9. 不带 `table` 的 `show route` / `show route count` 走"每种类型的第一张表",开了 RPKI 时包括 ROA 表(CMD-036)。

## 路由表

1. `recursive` 静态路由与 BGP 下一跳解析不到时,路由**留在表里变 unreachable**,不撤销(CFG-073、RIB-005)。
2. 过滤器里 `gw = gw` / `ifname = ifname` 会把多下一跳收成一个(FLT-014)。
3. 经 pipe 过去的路由仍显示原协议名(CFG-091)。

## 运行框架(系统)

对照用例用系统负责人的 `compat/run.py`,放在 `compat/cases/**/*.case.py`,顶部写 `COVERS = [需求编号]`。覆盖率由 `compat/cases/coverage.py` 统计。

## 配置提交与回退(DESIGN 第 6 节):用例依赖的写法

DESIGN 没有写死下面这些,用例需要一个确定的写法。集中写在 `compat/cases/commitlib.py`,要改只改那一处。官方 `birdc` 会把 `configure plan / commit / rollback / history` 原样发给守护进程,不用改客户端就能用。

| 项目 | 提案 |
|---|---|
| 设置 | 放在 `rbird.limits`:`config-mode = compat|strict`、`state-dir = 路径`、`config-history = 20`、`plan-time = 毫秒`(试算时限) |
| 应答码 | 拒绝一律 ≥ 8000,成功 < 8000。脚本靠 `birdc` 的退出码判断 |
| `configure plan` | 一行 `Plan <编号>`;宣告增减写成 `会话.通道: +增 -减`;没算完写 `not finished`;入过滤器改动写 `import filter: not counted`;没建立的会话写 `会话.通道: session down`;会重启的会话写 `restart` |
| `configure history` | 每个版本一行,行首是版本号;行里有 `confirmed` / `unconfirmed`,当前版本带 `current` |
| 与磁盘不一致 | 日志总是写,含 `differs from`;应答里只在本次运行用过新命令、或启动时用的是存档时才加,且加在 `show status` 最后一行之前 |
| 客户端 | rbird 自带的客户端与守护进程同目录,叫 `birdc`;提示里含 `yes` |
| 不带版本号的 `rollback` | 退到"内容与当前不同的、最近一个确认过的版本"。这样连做两次能退回来 |

## 配置提交与回退:已定的边界情形(DESIGN 6.4、6.5)

1. 自动退回之后重启:磁盘仍是被退掉的那份就继续用存档,一变就读磁盘(CMT-053)。
2. 存档写不进:两段式命令与 `strict` 拒绝;`compat` 下 bird 原有的命令照常执行并写错误日志(CMT-044)。
3. 确认过的、`compat` 下直接 `configure` 的版本,很快崩溃不算没确认(CMT-038)。
4. 没建立的会话写"会话未建立",入过滤器改动写"未计入"。

## 对 rbird 的首轮结果(基于主干 9f0a639)

主干的选路错误修好之前,一致的**不记为通过**,修好后全套重跑。没有 OSPF、BFD、RPKI 的 24 个用例里 17 个一致,7 个不一致:

| 用例 | 差异 | 负责 |
|---|---|---|
| reconf/rules、bgp/refresh | 日志少 `Cannot reconfigure channel X`、`Cannot add channel X`;pipe 的通道名是空的(应为 `pp.pri`);`import table` 还不支持 | 系统 |
| bgp/bind、reconf/rules | 监听失败时应写 `名: Socket error: bind: 原因`,rbird 写成 `BGP: Cannot open listening socket: …` | 系统 |
| bgp/options | 配置告警的列号后少一个冒号 | 系统 |
| daemon/args | `--help` 里默认配置路径与缩进不同;选项写错时开头应是完整的 argv[0] | 系统 |
| daemon/closing | 清表期间 rbird 直接断开控制口;可能只是退得快,**待查** | 系统 |
| cli/clients | 一行超过上限时 bird 断开连接,rbird 答 `9000 Command too long`;建议接受,**待主线定** | 控制口 |

## 要主线定的

1. 两段式 `configure commit … timeout` 的倒计时中,普通 `configure` 读到写错的配置怎么办。bird 自己的倒计时会因此取消(CMT-054);建议两段式的不取消。定之前不写用例。
2. 上表 cli/clients 那条能不能接受。
