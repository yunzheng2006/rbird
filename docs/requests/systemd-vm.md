# 需要 systemd 的验收条目与环境

沙箱里没有 systemd(进程由运行器直接起),下面这些只能在一台临时虚拟机里验。**环境由主线安排,这里不自行创建。**

## 环境要求

- 一台一次性的虚拟机(KVM),Debian 13,systemd 257,2 核 2 GB 内存、8 GB 盘;验完删除。
- **不接任何生产网络。** 只要一块仅与宿主机通信的网卡(或只用串口 / vsock),能传进文件、能取回结果即可;不需要访问外网。
- 预装:`iproute2 socat python3`;官方 bird 2.17.5 的 `/usr/local/sbin/bird`、`birdc`(从构建机复制),rbird 的静态可执行文件。
- 有 root。验证 `MemoryMax` 与 OOM 的条目要能用 cgroup v2;验"断电重启"要能从外面强制重启它。
- 要被测的两种单元:转后台式(`Type=forking` + `PIDFile`)和前台式模板单元(`Type=simple` + `-f`),内容由主线提供。

## 条目

| 编号 | 要做的 | 判断 |
|---|---|---|
| LIFE-010 | 转后台式单元:`start` / `reload` / `restart` / `stop` / `enable` 后重启虚拟机 | 每步状态正确;`Type=forking` + `PIDFile` 能认出主进程;`stop` 不报超时;官方与 rbird 二进制互换各做一遍 |
| LIFE-011 | 前台式模板单元的两份实例同时起停 | 互不影响;一份 `stop` 后另一份会话不断 |
| LIFE-012(部分) | `systemctl stop` 与 `kill -TERM` | 单元状态是 inactive 而不是 failed,`Restart=on-failure` 不触发 |
| LIFE-018 | 灌入 100 万条路由后 `stop` | 90 秒内退出 |
| LIFE-004(部分) | 跑安装脚本里的版本判断 | 判断为"已是 2.17.5",不进入重新编译 |
| EXC-004 | `kill -SEGV` 主进程 | 按单元设置自动拉起,内核路由在这段时间保留,拉起后对账 |
| CMD-012(部分) | 崩溃到拉起之间反复执行 `birdc configure` | 报错字样让调用方能识别并重试 |
| LOG-002(部分) | 真的 journald | `journalctl -u bird` 有内容,标识是 `bird` |
| CMT-037(部分) | 倒计时期间强制断电重启虚拟机 | 用上一个确认过的版本启动 |
| OVL-014 | 10 分钟内让它异常退出 3 次 | 进入保守模式,稳定后自动恢复 |
| OVL-020、025 | 单元里设 `MemoryMax` / `CPUQuota`,旁边跑抢占程序 | 不被杀;`memory.events` 的 `oom_kill` 为 0 |
| CMT-041 | 倒计时期间把系统时间往前、往后各拨 1 小时 | 仍按实际经过的时间退回 |
| SW-016(部分) | 两种单元同机 | 各绑各的地址,谁先起都行 |

其余过载条目只需要 cgroup,沙箱里先试 `systemd-run` 给的限额,不够再并进来。

预计在虚拟机里全部跑完约半小时;脚本我先写好放 `compat/systemd/`,环境有了直接跑。
