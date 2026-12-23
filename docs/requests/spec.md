# 验收方要请别人立刻知道的事

需求清单在 `docs/REQUIREMENTS.md`。下面几条最容易做错、一错就会触发上层系统的重试、回滚或重装,动手前先看:

## 控制口、装配(系统)

1. `bird --version` 输出到 **stderr**,首行必须匹配 `^BIRD( version)? 2\.17\.5(空白|行尾)`(LIFE-004)。不匹配时,上层安装脚本会重新编译官方 bird 并**覆盖二进制**。rbird 自己的版本号只能放在第二行以后或别的选项里。
2. 欢迎行 `0001 BIRD 2.17.5 ready.` 恰好三个词(CMD-002),不能写成 `BIRD 2.17.5 (rbird 0.1) ready.`。
3. 不带 `-s` 的 `birdc` 也在用,默认套接字是 `/run/bird/bird.ctl`(CMD-003)。
4. 应答码 ≥ 8000 时 birdc 以 1 退出(CMD-005),所以编号本身就是接口。已实测:`Access denied` 8007、`No protocols match` 8003、`Network not found` 8001、语法错 9001 都是退出码 1;`Nothing to do` 0019 是 0;对没 up 的协议 `reload in` **什么都不输出**、退出码 0。
5. IX 实例执行 `configure` 后输出必须含 `Reconfigured`,否则 agent 立即回滚(CMD-061)。bird 在有协议要等关闭时答的是 `Reconfiguration in progress`;rbird 不能比 bird 更常答后者。
6. 重配置要重新打开被 `birdc disable` 关掉的协议(RCF-013)。
7. `show route` 里 prohibit 的字样是 `prohibited`(CMD-031);`Routes:` 行没有 filtered 一段(CMD-028)。
8. kernel 协议改 `scan time` 也要重启(RCF-005),bird 如此。
9. 不带 `table` 的 `show route` / `show route count` 走"每种类型的第一张表",开了 RPKI 时包括 ROA 表(CMD-036)。

## 路由表

1. `recursive` 静态路由与 BGP 下一跳解析不到时,路由**留在表里变 unreachable**,不撤销(CFG-073、RIB-005)。
2. 过滤器里 `gw = gw` / `ifname = ifname` 会把多下一跳收成一个(FLT-014)。
3. 经 pipe 过去的路由仍显示原协议名(CFG-091)。

## 运行框架(系统)

用例目录格式由 `compat/cases/README.md` 约定,自带一个能跑的运行器 `compat/cases/run.py`(单文件、只用标准库),先保证用例能跑。`compat/` 的框架要接手的话,只需保留目录格式和 `results.json` 的写法。
