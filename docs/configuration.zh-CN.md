# 配置与调优

[English](configuration.md) | 简体中文

rbird 有两个配置文件：

- `bird.conf`：路由配置，BIRD 2 的语法。以 [BIRD 手册](https://bird.nic.cz/doc/)为准，例外见[兼容性说明](compatibility.zh-CN.md)。
- `rbird.limits`：只有 rbird 才有的设置，可以不写。默认值适合大多数路由器。

## 命令行

选项与 BIRD 相同：

| 选项 | 含义 |
|---|---|
| `-c <文件>` | 配置文件（默认 `/etc/bird.conf`） |
| `-p` | 检查配置后退出 |
| `-f` | 留在前台 |
| `-d`、`-D <文件>` | 调试信息写到标准错误或文件 |
| `-s <控制口>` | 控制口路径 |
| `-P <文件>` | 写进程号文件 |
| `-u <用户>`、`-g <组>` | 降低权限 |
| `-R` | 平滑重启后恢复 |
| `-l` | 在当前目录找配置文件和控制口 |

另加两个：`--limits <文件>` 指定 limits 文件；`--rbird-version` 打印 rbird 自己的版本。

## 安全地改配置

脚本里调用 `birdc configure` 与 BIRD 一样。下面的命令多了预览和自动退回。

| 命令 | 作用 |
|---|---|
| `configure plan ["文件"]` | 检查文件，列出受影响的协议、每个 BGP 通道增减多少路由，给出计划编号。不应用 |
| `configure commit <n> [timeout <秒>]` | 应用计划 `n`。300 秒（或指定的时间）内不确认就退回 |
| `configure [soft] ["文件"] -r <秒>` | **0.3.1 起才有。** 立即应用，到时不确认就自动退回。是 BIRD 的 `timeout <秒>` 的短写法；`configure commit <n>` 后面也能用 |
| `configure confirm [n]` | 确认保留 |
| `configure rollback [版本]` | 回到上一个内容不同的已确认版本，或指定的版本 |
| `configure history` | 列出存过的版本 |

- 0.3.0 没有 `-r`，请写 `timeout <秒>`。`-r` 后面必须写秒数，至少是 1。在 shell 里这样敲，要用 rbird 自带的 `birdc`。官方的 `birdc` 会把命令行上的 `-r` 都当成它自己的只读选项，命令会被拒绝；用它时请写 `timeout <秒>`。
- 计划绑定全部文件的内容。之后有任何一个改过，`commit` 就拒绝。
- 确认之前程序重启了，会用上一个确认过的版本启动，不用磁盘上的文件。
- 版本存在 `/var/lib/rbird` 下，里面可能有会话密码，所以只有属主能读。
- 设了 `config-mode = strict` 之后，脚本里的 `configure` 和 `SIGHUP` 都会被拒绝，只能走计划与提交。

## `rbird.limits`

放在 `bird.conf` 旁边，或用 `--limits` 指定。每行一个 `名字 = 值`，`#` 起注释。只在启动时读一次；写错会报行号并拒绝启动。

单位：大小用 `K` `M` `G`，时间用 `us` `ms` `s` `min`，比例用 `%`。

### 线程

| 设置 | 默认 | 含义 |
|---|---|---|
| `shards` | `1` | 路由表分片数，最多 16 |
| `bgp-threads` | `1` | BGP 会话线程数，最多 64 |
| `direct-updates` | `64` | 不超过这么多条的更新由会话线程直接处理；`0` 是总交给分片 |
| `realtime` | `yes` | OSPF、BFD 线程用实时调度 |
| `reserve-cores` | `1` | 给这些线程留几个核 |
| `worker-nice` | `0` | 工作线程的 nice 值 |

大多数路由器各用一个就好，零散更新几乎不用切换线程。至少 4 核，而且要收几路全表或重载过滤器很慢时，可以试 `shards = 2` 加 `bgp-threads = 2`，两项一起调。1 到 2 核的机器调高没有好处，每多一个分片还多占内存。

### 内存与过载

| 设置 | 默认 | 含义 |
|---|---|---|
| `memory-limit` | 无 | 内存上限。取它、cgroup 上限、`ram-share` 三者最小 |
| `ram-share` | `80%` | 最多用物理内存的多少 |
| `memory-elevated`、`memory-high`、`memory-critical` | `70%`、`85%`、`95%` | 压力级别，每升一级读取再放慢一些 |
| `memory-stall-some`、`memory-stall-full` | `10%`、`10%` | 内核内存停顿的阈值 |
| `cpu-stall` | `50%` | 内核 CPU 停顿的阈值 |
| `queue-delay-elevated`、`queue-delay-high` | `200ms`、`1s` | 排队时延的阈值 |
| `recover-hold` | `10s` | 压力下去多久才降级 |
| `refuse-new-routes` | `no` | 内存危急时不收 eBGP 新前缀 |
| `shed-received-routes` | `no` | 还可以丢掉另有去路的 eBGP 路由；同时打开上一项 |
| `dynamic-neighbors` | `1000` | `neighbor range` 最多生成多少个会话 |
| `lock-memory` | `critical` | 锁住关键线程的内存（`critical`）、全部（`all`）或不锁（`off`） |
| `huge-pages` | `no` | 允许透明大页 |

两个收路由的开关都关着时，rbird 不会为省内存丢任何路由。打开以后，`show status` 会写明，并给出缺了几条。

### 内核路由

| 设置 | 默认 | 含义 |
|---|---|---|
| `kernel-share` | `25%` | 有别的程序在等内核路由锁时，写路由最多占多少时间 |
| `kernel-batch-time` | `2ms` | 每批的目标时长 |
| `kernel-gather-time` | `0` | 零散变化很频繁时，攒多久再写 |
| `kernel-lag-warning` | `10s` | 写内核落后这么久就告警 |

### 配置版本、起源校验、崩溃

| 设置 | 默认 | 含义 |
|---|---|---|
| `config-mode` | `compat` | `strict` 只接受计划与提交 |
| `config-archive` | `yes` | 保存版本；`no` 时计划、提交、回退、历史都不能用 |
| `config-history` | `20` | 保留几个版本 |
| `state-dir` | `/var/lib/rbird` 下 | 存在哪里 |
| `plan-time` | `3000` | 算路由增减最多用多久，单位毫秒（不写单位） |
| `roa-recheck-memory` | 可用内存的十分之一 | 首次收齐 ROA 后重判路由用的内存；`0` 是关掉 |
| `crash-count`、`crash-window` | `3`、`600s` | 这段时间内崩溃这么多次，下次以更保守的方式启动；`crash-count = 0` 是关掉。这时给对端发整表约慢四成：`show status load` 里的 `Feed pace: 1/2` 只管从路由表取路由那一步，打包和发送不放慢 |

## 查看状态

| 命令 | 看什么 |
|---|---|
| `show status` | 版本、运行时间、配置状态 |
| `show status load` | 压力级别与原因、内存、排队时延、最长停顿 |
| `show status kernel` | 有多少路由等着写进内核，等了多久 |

会话显示 `Established`，不等于路由已经写进内核。脚本要靠这一点判断时，请看 `show status kernel`。
