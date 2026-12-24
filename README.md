# rbird

用 Rust 写的路由守护进程,配置文件和控制命令兼容 BIRD 2,目标是多核并行、更省内存、切换更快。

**现在的状态:开发中,不能用于生产。** 和 BIRD 比哪些更快、哪些更慢,以及进度,见 [docs/STATUS.md](docs/STATUS.md),设计见 [docs/DESIGN.md](docs/DESIGN.md)。

- 直接读 BIRD 2 的配置文件,`birdc` 可以直接连上
- 路由表按前缀分片,可以开多个分片并行处理(默认一个);OSPF、BFD 在独立线程,全表翻动时邻居不掉
- 协议:BGP(含反射、路由服务器)、OSPFv2 / v3、BFD、RPKI-RTR、static、direct、kernel、pipe
- 计划中:内核下一跳对象、MPLS、BGP L3VPN、LDP

## 编译正式版

在干净的检出里执行,工具链版本由 `rust-toolchain.toml` 定死:

```sh
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
unset CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_TARGET
RUSTFLAGS="--remap-path-prefix=$PWD=/rbird --remap-path-prefix=$CARGO_HOME=/cargo" \
  cargo build --locked --release --bin rbird --bin birdc
sha256sum target/release/rbird target/release/birdc
```

两个 `--remap-path-prefix` 不能省。不加的话,源码目录和依赖缓存的绝对路径会写进程序:同一个提交换个目录编,sha256 就不一样,还会把编译机的目录名带出去。

## 许可证

GPL-2.0-or-later。行为和部分算法参照 BIRD Internet Routing Daemon(版权归其作者所有,同为 GPL)。
