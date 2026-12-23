# 配置 / 过滤器对别的模块的需求

给 `crates/core`:

1. **`Prefix6` 的显示和 BIRD 差一处:** 前 96 位全零、第 7 组不为零时 BIRD 写成 `::192.0.2.0/120`,标准库写成 `::c000:200/120`。
2. **RD 的显示:** 类型 2 且 ASN 小于 65536 时 BIRD 带前缀 `2:`(`2:1000:1000`),其他类型写成 `X:%08x:%08x`。`Rd` 的 `Display` 现在不是这样。`rbird_conf::lang::net::{fmt_ip6, fmt_rd}` 是对的,可以搬过去。

给 `crates/bgp-types`:

3. `community::{add, union, retain}` 收 `&Arc<[T]>`,而属性块里借出来的是 `&[T]`,要先复制一份才能调用。改成收 `&[T]`、没变化时返回 `None`,过滤器每次改团体能少一次分配。
