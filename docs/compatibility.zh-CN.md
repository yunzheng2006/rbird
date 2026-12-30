# 与 BIRD 的兼容性

[English](compatibility.md) | 简体中文

对照的是 **BIRD 2.17.5**。每个测试在两个程序上跑同样的场景，比较路由、属性、内核路由表、对端收到的内容和 `birdc` 的输出。

## 不支持

配置里出现下面任何一项，都会报错并指出行号，拒绝启动：

- 协议：RIP、Babel、RAdv、BMP、Perf、Aggregator
- OSPF 虚链路
- BGP：TCP-AO、`disable rx`、VPN 组播通道
- static、kernel、BGP、L3VPN 以外的协议里的 MPLS 通道
- `ipv6 sadr` 表和 EVPN 表
- `watchdog timeout` 写 0 以外的值

没有 LDP，BIRD 2 也没有。不支持用信号转存状态。

下面这些选项可以写，但不起作用，会给一条警告：`gc threshold`、`gc period`、`debug latency`、`watchdog warning`、`netlink rx buffer`、`setkey`。

## 换过来之前先看

- **RPKI 从 RTR 版本 2 开始问。** 遇到不认识的版本就断开的缓存服务器，会再试一次，然后降低版本。写 `max version 1` 可以跳过。
- **RPKI 走 SSH 时会核对服务器。** `remote public key` 的文件不存在，或里面没有这个服务器，rbird 就不连。BIRD 只告警。
- **只写 `-u` 不写 `-g`** 时，会换到该用户的主组；BIRD 仍留在 root 组。要指定就写 `-g`。
- **有密码的会话**只接受自己监听地址上来的连接。
- **动态邻居**最多 1000 个（`rbird.limits` 的 `dynamic-neighbors`）。
- **`show status`** 多一行 rbird 的版本。
- **会话建立不等于路由已写入。** 写内核在单独的线程里，会话可能先于内核路由就绪，请看 `show status kernel`。

## 其他有意的差异

**路由**

- 首次收齐 ROA 后，之前收到的路由会再判一次。之后 ROA 再变，与 BIRD 相同。
- 几个静态协议给出同一前缀、同一优先级时，启动按声明次序定，并给警告；BIRD 按到达先后定。
- 通道上限的动作是 `disable` 时，即使会话刚好自己断了也照样停用。
- 用 `learn` 时，网关是本机地址的内核路由照学；BIRD 报错并跳过。
- 首次下发途中，累计的更新次数可以不同，现存的路由条数相同。

**RPKI**

- 主机名有几个地址时都会试（最多 16 个），不只用第一个。
- 版本对不上时，保留已收到的 ROA，不清空。
- 连接失败会写成警告日志。

**配置语言**

- 语法错误只说 `unexpected X`，不列 BIRD 那串候选词。文件名、行号、退出码相同。
- 与关键字同名的函数照常执行，并给警告；BIRD 不声不响地什么也不做。
- 过滤器运行过久会报错中止，不会卡住整个程序。

**控制口**

- 命令太长时答一条错误；BIRD 直接断开。
- 查询名额占满、又有人在等时，30 秒不收输出的客户端会被断开。

**MRT**

- 由单独的线程写文件。磁盘跟不上时丢弃记录并在日志里计数，不影响路由。

更多细节见[各模块说明](modules/)。
