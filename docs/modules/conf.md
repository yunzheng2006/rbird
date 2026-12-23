# rbird-conf、rbird-filter

## 接口

```rust
rbird_conf::parse(path) -> Result<Config, ConfigError>              // 第一次
rbird_conf::parse_with(path, Some(&old)) -> Result<Config, …>       // 重配置:编号按名字沿用,没变的大集合共用
rbird_filter::compile(&cfg, 通道.in_filter) -> Arc<dyn RouteFilter>
rbird_filter::set_logger(f)                                         // print 与运行时错误的去处,启动时一次
```

- `ConfigError` 的显示格式是 `文件:行:列 说明`,与 BIRD 相同;`line == 0` 时只有说明。
- `Config` 里模板已展开、`*_postconfig` 的检查和默认值都已做完,协议模块不用再查一遍。
- 编号:协议、通道、表按名字跨配置稳定;`FilterId` 只在本配置内有效。`FILTER_ACCEPT`(0)、`FILTER_REJECT`(1)是固定的。
- 过滤器运行时要问外面的(接口、邻居、ROA 表)都从 `FilterCtx::env` 取。协议名先查配置里的名字表,动态会话才问环境。
- 静态路由后面 `{ … }` 里的语句也是过滤器(`StaticRoute::cmds`),执行后总是 `Accept`,改动总是保留。
- `rbird_conf::diff::proto_diff(旧配置, 旧协议, 新配置, 新协议)` 给出 相同 / 原地换(每个通道要不要重载入、出方向)/ 重启。
- `rbird_conf::iface::iface_match`:接口匹配,direct / device / OSPF / BFD / `router id from` 共用。
- 控制口:`rbird_conf::cli::{parse_filter, eval, symbols}`。

## 过滤器的执行上限

配置写错时不能把进程拖死,超限按运行时错误处理(等于拒绝)并记日志。

| 上限 | 值 | BIRD 2.17.5 实测 |
|---|---|---|
| 调用深度 | 4096 | 执行栈 4096 层但不检查;`1 + f(x-1)` 递归 1360 层可用,2000 层段错误 |
| 值栈 | 8192 | 4096,同样不检查 |
| 工作量(调用、循环各算 1,整条列表的操作按元素数算) | 1 亿 | 无,会一直算下去 |
| 单个路径 / 团体列表 | 1 MiB | 无 |

凡是 BIRD 能跑完的递归这里都能跑完。

工作量上限不会碰到正常配置:普通 BGP 报文(4 KB)最多约一千个 ASN 或团体,扩展报文(64 KB)约一万六千个;
就算过滤器里有五千处对整条列表的检查,乘起来也只有 8000 万。`case`、前缀集合、团体集合是二分或查树,
多大都不计入。`for` 遍历每步常数时间;BIRD 遍历路径时每步要从头数段(`as_path_walk`),段很多时是平方级。
