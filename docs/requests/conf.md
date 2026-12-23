# 配置 / 过滤器对公共类型的需求(给 `crates/core` 负责人)

1. **`FilterCtx` 用不上。** 过滤器里的 `proto` 是路由的来源协议(`route.origin.proto`),不是当前协议;接口名、邻居、ROA 等通过 `rbird_filter::FilterEnv` 取。`run` 的签名先不动。
2. **属性标志**(与 BGP 的第 1 条相同):过滤器赋值时 `FRESH` 必置;`ORIGINATED` 只在这个属性原来没有时才置,原来有就沿用原值(`nest/rt-attr.c` 的 `ea_do_prune` 取最旧那份)。先删再赋值也算"原来有"。请由 `RouteAttrs` 的 set / unset 统一实现。
3. **`scope` 没有地方存。** BIRD 的路由有 `scope`(默认 universe),语言里可读可写。现在写了只在这一次过滤器执行内有效,不进路由。现网配置没用到。
4. **`Prefix6` 的显示和 BIRD 差一处:** 前 96 位全零、第 7 组不为零时 BIRD 写成 `::192.0.2.0/120`,标准库写成 `::c000:200/120`。
5. **RD 的显示:** 类型 2 且 ASN 小于 65536 时 BIRD 带前缀 `2:`(`2:1000:1000`),其他类型写成 `X:%08x:%08x`。`Rd` 的 `Display` 现在不是这样。`rbird_conf::lang::net::{fmt_ip6, fmt_rd}` 是对的,可以搬过去。
