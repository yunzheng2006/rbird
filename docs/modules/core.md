# rbird-core

公共类型。只有路由表负责人改;要改请在 `docs/requests/` 提。

## 路由

- 路由表的键是 `(net, src)`。`RouteSrc` 是**最初产生路由的协议** + 协议内部编号,经 pipe 不变;
  `Route::sender` 才是把它送进这张表的通道。`global` 由路由表分配(1 起),add-path 发送时作 path id。
- 优先级在 `RouteAttrs::preference`(BIRD 的 `rta.pref`)。协议提交时填通道的默认值。
- 建属性用 `RouteAttrs::new(source, dest, preference)`,别的 crate 不写全字段字面量。

## 扩展属性(`ext.rs`)

一份属性的所有扩展属性在一整块内存里,读是借用,改是整块重建。

| 用途 | 用哪个 |
|---|---|
| 过滤器赋值 / 删除 | `RouteAttrs::set(code, flags, &value)` / `unset(code)` |
| 协议放属性(解码、改写) | `put(code, flags, AttrRef)`;一次放很多用 `ExtBuilder` |
| 读 | `get` / `get_u32` / `entry`(带标志)/ `ext.iter()` |
| 借用转自有 | `AttrRef::to_value()`,反过来 `AttrValue::as_ref()` |

标志语义照 BIRD `ea_do_prune()`:过滤器赋值时"原来就有"(含先 unset 再 set)沿用原来的
`ORIGINATED`,原来没有才置;`FRESH` 总是置,进表时清掉。**调用方不用自己处理这两位。**

## 递归下一跳

协议只填 `recursive`(表、地址、可选的本地链路地址、标签),不管 `dest` / `igp_metric`。
过滤器运行前,导入句柄把当时的解析结果填进这两个字段,所以过滤器读得到。
过滤器改 `gw` / `dest` / `ifname` 时要把 `recursive` 清成 `None`。

经 pipe 进别的表的副本 `recursive` 也是 `None`(BIRD `pipe.c`:`a->hostentry = NULL`),
源表解析结果变化时会重新通知,pipe 跟着更新。它**不会**自己按原来的 IGP 表再解析。

IGP 开销未知是 `IGP_METRIC_UNKNOWN`(0x80000000);地址解析不到时是 0,与 BIRD 相同。

## 选路接入(`select.rs`)

每个 `ProtoClass` 注册一份 `RouteOps`。看下一跳和 IGP 开销用 `RouteView::dest` /
`igp_metric`,**不要**看 `attrs` 里的同名字段。BGP 会话参数从 `attrs.bgp` 取。

跨类别比较用 `ProtoClass::rank()`:BIRD 比的是协议描述结构的地址,次序取自官方 2.17.5 二进制。

## 导出事件

`ExportEvent` 是已经过出方向过滤器的结果。事件里不带旧路由,只说"之前宣告过没有"(`replaces`);
需要旧属性的(内核按 metric 删除)自己记。`path` 只在 `Any` 模式(add-path)下有。对端慢时同一前缀的多次变化会合并。`FeedEnd` 是所有分片都发完才给一次。

## 过载保护(`pressure.rs`)

- `Pressure::level()`:一次无锁读,热路径可用。只有监视线程调 `set()`。降级有延时。
- `Pressure::now()`:此刻内存、CPU 各自的级别,没有降级延时,只给放慢读取用。限速只看内存。监视线程每次采样都要调 `set_now()`。
- `Pressure::account(name)`:登记一本内存账;释放后自动消失。
- `Pressure::report_delay(us)`:队列的消费者报告排队时延,监视线程用 `take_max_delay()` 取。

## 接口与口令

- `Iface` / `IfaceAddr` / `IfaceFlags`:标志已按 BIRD 的 `nl_parse_link` 换算。`IfaceAddr::new(ip, plen, peer)`
  推出 `prefix`、`kind`、`scope`,其余自己填。点对点看 `kind`,不要看 `peer` 是否有值(/30 的另一头也在 `peer`)。
- `Secret`:口令统一用它,打印只显示 `(set)` / `(unset)`。
