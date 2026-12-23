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

## 配置提交与回退:DESIGN 里要先定的几处

1. **退回之后再重启,用哪份?** 6.4 只说"有没确认的提交时用上一个确认过的版本"。但自动退回已经完成后,磁盘上仍是那份坏配置;这时进程重启,按现有文字会读磁盘,坏配置又生效。建议:只要上次运行的版本是退回得来的、磁盘内容仍是被退掉的那份,就继续用存档。**待定**,没有写进用例。
2. **存档写不进时的 `configure timeout N`。** 6.5 说需要确认的提交要拒绝,6.2 又说 `compat` 下 bird 原有命令不变。两条冲突。建议:`compat` 下照 bird 执行(内存里仍留着旧配置,能退),同时写错误日志;`strict` 下拒绝。
3. **应用后短时间内崩溃(CMT-038)。** 对已经确认的、以及 `compat` 下脚本直接 `configure` 的版本算不算"没确认"?如果算,磁盘是新的、跑的却是旧的,调用方会以为新配置在跑。"短时间"是多久也没写。定下来之前这条不写用例。
4. (已定)没建立的会话写"会话未建立",入过滤器改动写"未计入"。
