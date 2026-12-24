# rbird

用 Rust 写的路由守护进程,配置文件和控制命令兼容 BIRD 2,目标是多核并行、更省内存、切换更快。

**现在的状态:开发中,不能用于生产。** 和 BIRD 比哪些更快、哪些更慢,以及进度,见 [docs/STATUS.md](docs/STATUS.md),设计见 [docs/DESIGN.md](docs/DESIGN.md)。

- 直接读 BIRD 2 的配置文件,`birdc` 可以直接连上
- 路由表按前缀分片,可以开多个分片并行处理(默认一个);OSPF、BFD 在独立线程,全表翻动时邻居不掉
- 协议:BGP(含反射、路由服务器)、OSPFv2 / v3、BFD、RPKI-RTR、static、direct、kernel、pipe
- 计划中:内核下一跳对象、MPLS、BGP L3VPN、LDP

## 许可证

GPL-2.0-or-later。行为和部分算法参照 BIRD Internet Routing Daemon(版权归其作者所有,同为 GPL)。
