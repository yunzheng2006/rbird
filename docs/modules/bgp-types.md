# rbird-bgp-types

BGP 数据的底层函数,只依赖 `rbird-core`。过滤器、路由表、控制口和 BGP 协议共用。所有函数接受任意输入,不 panic。

| 模块 | 内容 |
|---|---|
| `aspath` | AS 路径(线路格式、4 字节 ASN,就是 `AttrValue::AsPath` 里的字节):`segments` / `asns` 遍历;`format`;`length`、`first`、`last`、`last_nonaggregated`、`first_regular`;`contains`、`match_set`、`match_mask`(路径掩码,含 `+`);`prepend`、`retain`(`filter` / `delete`)、`compare`;`validate` 与 2 / 4 字节换算 |
| `community` | 三种团体共用 `add` / `retain` / `union` / `prepend` / `sorted`;`ec_as` / `ec_ip4` / `ec_generic` 拼扩展团体;`format_*` 单项,`format_all` 整个集合,`format_part` 按 BIRD 的断行规则分段(`show route all`) |
| `attr` | 属性编号(`code(id)` 得到 `AttrCode`)、名字、标准标志、origin / aggregator / AIGP 的显示 |
| `af` | 地址族编号与名字 |
| `select` | `BgpOps`:注册给路由表的 `RouteOps`(优劣、合并、`deterministic med`、LLGR);`total_aigp`、`neighbor_as` |
| `util` | 测试用随机数、快速哈希 |

过滤器对应关系:

| 过滤器写法 | 函数 |
|---|---|
| `bgp_path.len` | `aspath::length` |
| `bgp_path.first` / `.last` / `.last_nonaggregated` | 同名函数;`None` 时过滤器取 0 |
| `bgp_path.prepend(x)` | `aspath::prepend` |
| `bgp_path.delete(x)` / `.filter(set)` | `aspath::retain` |
| `bgp_path ~ [= ... =]` | `aspath::match_mask`,集合的判断用闭包传入 |
| `x ~ bgp_path` | `aspath::contains(p, x, 1)` |
| `clist.add / delete / filter` | `community::add` / `union` / `retain` |

和 BIRD 不一样的地方:`format` 不截断(BIRD 的缓冲区写满时以 `...` 结尾)。
