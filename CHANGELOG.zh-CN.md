# 更新说明

[English](CHANGELOG.md) | 简体中文

只写用的人看得出来的变化。与 BIRD 的差异见[兼容性说明](docs/compatibility.zh-CN.md)。

## 未发布

**新功能**

- `configure -r 60`：应用新配置，60 秒内不敲 `configure confirm` 就自动退回。等于 `configure timeout 60`；`soft`、文件名、`configure commit <n>` 后面也能这样写。

## 0.3.0（2026-12-30）

首次公开发布。

**新功能**

- MPLS:`mpls domain`、`mpls table`、`mpls` 通道,三种标签分配策略;把标签路由写进内核;静态标签路由。
- BGP 带标签单播、VPNv4、VPNv6;`protocol l3vpn`。
- flowspec:`flow4`、`flow6` 的表、通道、静态路由,`validate`、`base table`。
- ASPA:`aspa table`、RPKI-RTR 版本 2 的 ASPA 报文、`aspa_check`。
- RPKI 走 SSH(`transport ssh`),用系统的 libssh,没装时只有用到它的协议报错。

**行为变了的,升级前看一眼**

- **RPKI 开始连时问的是配置允许的最高版本,现在最高是 2。** 不认识版本 2、直接断开的服务器,同一版再试一次才降,所以多连一次;想和原来一样就写 `max version 1`。
- RPKI 收齐过以后,服务器不回答不再当成"不认识这个版本"而降级;版本对不上时留着手里的 ROA,不再清空。连上就断的服务器,两次等满 `retry` 之间最多不等就重连 4 次。
- 重新加载配置时,协议要不要开关只看它现在开没开。原来配置里写着 `disabled`、用命令打开以后,把那行去掉再加载,会把好着的协议重起一次;`configure plan` 的影响清单也有同样的错。
- BGP:路由在发给对端之前就撤掉的,不再多发一条撤销;对端收得慢时排着的撤销有了上限。
- 通道上限的 `warn`:几个分片同时顶到上限时只告警一次。
- 日志里对端给的控制字符一律转义。

**改进**

- OSPF:邻居要整库时,几个邻居轮着发、轮到才做包。库大、机器忙时收齐快得多,认证的序号也不会因为排队而被当成重放。
- 发布程序编译时不分块,灌表、换表的指令数少约 1%。

**已知限制**

- RPKI 猜着降了版本又收齐的,断线重连不会从最高版本重试。ROA 不受影响,ASPA 要等协议重起才有。

## 0.2.0

没有单独发布。

- 写了 `vrf` 的 direct、static、OSPF、BFD 只用这个 VRF 的接口。
- OSPF 本机平滑重启(`graceful restart yes`)。
- `show status`、`--version`、启动日志报出是 rbird 和它自己的版本。
- 两边同时互连时,刚建好的 BGP 会话不再自己断掉。
- `worker-nice` 缺省改成 0。
