# rbird

用 Rust 写的路由守护进程,配置文件和控制命令兼容 BIRD 2,目标是多核并行、更省内存、切换更快。

**现在的状态:开发中,不能用于生产。** 和 BIRD 比哪些更快、哪些更慢,以及进度,见 [docs/STATUS.md](docs/STATUS.md),设计见 [docs/DESIGN.md](docs/DESIGN.md)。

- 直接读 BIRD 2 的配置文件,`birdc` 可以直接连上
- 路由表按前缀分片,可以开多个分片并行处理(默认一个);OSPF、BFD 在独立线程,全表翻动时邻居不掉
- 协议:BGP(含反射、路由服务器、flowspec、带标签单播、VPNv4 / VPNv6)、L3VPN、OSPFv2 / v3、BFD、RPKI-RTR(含 ASPA、SSH)、static、direct、kernel(含 MPLS)、pipe
- 计划中:内核下一跳对象、LDP
- 各版本改了什么:[docs/CHANGES.md](docs/CHANGES.md)

## 编译正式版

```sh
tools/release.sh
```

正式程序只用这个脚本编,不要手敲 cargo 命令。工作区有没提交的改动、工具链版本不对、有额外的 cargo 配置时,它会拒绝编译。编完打印提交号、工具链版本、rbird 和 birdc 的 sha256,程序在 `target/formal/release/` 下。

脚本用 `--remap-path-prefix` 改写了源码目录和依赖缓存的路径,所以同一个提交换个目录编,sha256 不变。验证过的:不同的源码目录、不同的并行度、重新下载依赖的空缓存目录。没验证过的:换一台机器。编译会用到系统的链接器和 C 库,脚本会打印它们的版本,换机器后对不上时先比这一行。

## 许可证

GPL-2.0-or-later。行为和部分算法参照 BIRD Internet Routing Daemon(版权归其作者所有,同为 GPL)。
