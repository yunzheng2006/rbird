# 对拍框架

`compat/run.py` 对每个用例跑两遍:一遍官方 bird 2.17.5,一遍 rbird,逐项比较。不落盘存标准答案。

**只在专用的虚拟机里跑,用 root。** 不得在有别的路由程序的机器上跑:建拆命名空间、写内核路由要占整机共用的内核锁,命名空间和资源限额都隔离不了。同机有别的路由守护进程时 `run.py` 会拒绝启动。

虚拟机要求:Debian 13、`python3 iproute2 nftables tcpdump socat util-linux`、`/usr/local/sbin/` 下的官方 `bird` 与 `birdc` 2.17.5。编译可以在别处做,把 `rbird` 放进 `$CARGO_TARGET_DIR/release/` 或用 `RBIRD=` 指定。

```
python3 -B compat/run.py -j 6 [片段 …]
```

| 选项 | 用途 |
|---|---|
| `--twice` | 官方 bird 跑两遍,证明用例本身稳定。新用例先过这一关 |
| `--mutate` | 第二遍按用例的 `MUTATE` 改坏被测配置,必须比出差异,防止空过 |
| `--impl bird -v` | 看记录下来的内容 |
| `-j N` | 同时跑 N 个用例。8 核的机器用 6 |
| `--json 文件` | 每个用例的 pass / fail / error |
| `KEEP=1` | 失败时保留现场 |

用例写法见 `compat/run.py` 开头和 `compat/smoke/m1.py`。节点是独立的网络、挂载、主机名命名空间,各有空的 `/run`;`t.dut(节点, 配置, unit=True)` 像主服务那样启动(默认控制口、`-P`、转后台)。

比较前只抹掉:时刻逐位换 0(列宽和格式仍比较)、剩余计时、报文与字节计数、不同前缀之间的先后。
