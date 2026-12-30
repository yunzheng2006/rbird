# rbird

**用 Rust 写的多线程路由守护进程，直接使用你的 BIRD 2 配置。**

[![Release](https://img.shields.io/github/v/release/yunzheng2006/rbird)](https://github.com/yunzheng2006/rbird/releases/latest)
[![License: GPL-2.0-or-later](https://img.shields.io/badge/license-GPL--2.0--or--later-blue)](LICENSE)
![Platform: Linux x86_64](https://img.shields.io/badge/platform-Linux%20x86__64-lightgrey)

[English](README.md) | 简体中文

rbird 读同一份 `bird.conf`，用同一个 `birdc` 控制，并与 BIRD 2.17.5 逐项对照测试。OSPF、BFD、BGP、路由表和写内核各有自己的线程，重收全表时不会耽误 hello。

## 为什么用 rbird

- **配置不用改。** 语法、过滤器、控制协议都相同，官方 `birdc` 可以直接连。不支持的选项会报错并指出行号，不会悄悄忽略。
- **再忙邻居也不掉。** OSPF 和 BFD 在独立的高优先级线程里，与路由表的工作分开。
- **改配置更安全。** `configure plan` 先列出哪些会话会重启、每个对端增减多少条路由；`configure commit` 之后不确认就自动退回；`configure rollback` 回到存过的版本。
- **照顾小机器。** 内存不够之前先放慢读取，默认不丢路由、不断会话。
- **一启动就有起源校验。** ROA 收齐之前到的路由，收齐后会再判一次。

## 安装

从 [Releases](https://github.com/yunzheng2006/rbird/releases/latest) 下载，然后：

```sh
sha256sum -c --ignore-missing SHA256SUMS
tar xzf rbird-0.3.0-linux-x86_64.tar.gz
cd rbird-0.3.0-linux-x86_64
sudo install -m 755 rbird birdc /usr/local/sbin/
```

需要 x86_64 的 Linux，glibc 2.35 或更新。RPKI 走 SSH 时还要系统装有 `libssh`，其余功能不需要。

## 快速开始

检查现有的 BIRD 配置，不会启动任何东西：

```sh
rbird -p -c /etc/bird/bird.conf
```

在前台运行（先停掉 BIRD，两者用同一个控制口和同一批内核路由）：

```sh
sudo rbird -f -c /etc/bird/bird.conf
sudo birdc show protocols
```

还没有配置？从 [`examples/bird.conf`](examples/bird.conf) 开始。

改配置，并留好退路：

```text
birdc configure plan               # 看会改什么，给出计划编号
birdc configure commit 1           # 应用；300 秒内不确认就自动退回
birdc configure confirm            # 确认保留
birdc configure rollback           # 或者回到上一个版本
```

## 支持哪些功能

| 方面 | 支持 |
|---|---|
| BGP | IPv4 / IPv6、路由反射、路由服务器、add-path、平滑重启与长期平滑重启、动态邻居、TCP MD5、flowspec、带标签单播、VPNv4 / VPNv6 |
| IGP | OSPFv2、OSPFv3、BFD |
| RPKI | RTR 版本 0 到 2，走 TCP 或 SSH；ROA 与 ASPA |
| MPLS | 标签域与标签表、静态标签路由、内核标签路由、L3VPN |
| 其他 | static、direct、kernel、pipe、VRF、MRT 转存、BIRD 过滤器语言 |
| **不支持** | RIP、Babel、RAdv、BMP、Perf、Aggregator、EVPN、VPN 组播、LDP、OSPF 虚链路、TCP-AO |

完整清单和有意的差异见 [docs/compatibility.md](docs/compatibility.md)（英文）。

## 性能

一台全表边缘路由器（IPv4 加 IPv6 约 135 万条路径），从 BIRD 2.17.5 换成**早先一版 rbird**，各一次：

| 从启动到路由表稳定 | BIRD 2.17.5 | rbird |
|---|---|---|
| 写齐内核路由表 | 55.1 秒 | 27.1 秒 |
| CPU 时间 | 45.2 秒 | 16.8 秒 |
| 常驻内存（全表重收之后） | 359 MB | 214 MB |

不是样样都快：两次扫描内核表之间，平时的 CPU 是 BIRD 的 1.0 到 1.3 倍；列出整张全表约慢一倍。这些数没有用 0.3.0 重新量过，你的机器上结果会不同。

## 现状

rbird 还很年轻。早先的版本已在少量全表路由器上承载生产流量；**0.3.0 通过了对照测试，但还没有在生产环境跑过。** 请先在出了问题也不要紧的路由器上试，并保留 BIRD：停掉一个、启动另一个就能换回去。

## 文档

- [配置与调优](docs/configuration.md)（英文）：命令行、`rbird.limits`、计划与提交
- [与 BIRD 的兼容性](docs/compatibility.md)（英文）：哪些不同、哪些没有
- [更新说明](CHANGELOG.md)（英文）
- 开发者文档：[设计](docs/DESIGN.md)、[各模块](docs/modules/)、[对拍框架](docs/modules/compat.md)

## 从源码编译

需要 Git、C 编译工具和 [rustup](https://rustup.rs)，Rust 版本固定在 `rust-toolchain.toml`。

```sh
git clone https://github.com/yunzheng2006/rbird.git
cd rbird
tools/release.sh        # 程序在 target/formal/release/ 下
```

工作区有改动时脚本会拒绝编译；编完打印两个程序的 SHA-256。`cargo test --workspace` 跑单元测试。对照测试需要专用虚拟机，**不要在路由器上跑**。

## 参与

欢迎报告问题。请附上 `rbird --version`、能复现的最小配置，以及 BIRD 在同样输入下的表现。先去掉密码和真实地址。

## 许可证

[GPL-2.0-or-later](LICENSE)。行为和部分算法参照 [BIRD Internet Routing Daemon](https://bird.nic.cz/)（版权归其作者所有，同为 GPL）。rbird 是独立项目，与 CZ.NIC 无关。
