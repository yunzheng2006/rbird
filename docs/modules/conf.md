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
- 过滤器拒绝或出错时,`route.attrs` 也带着此前的改动:`import keep filtered` 要存改过的,其余场合由调用方丢弃。
- 静态路由后面 `{ … }` 里的语句也是过滤器(`StaticRoute::cmds`),执行后总是 `Accept`,改动总是保留。
- `rbird_conf::diff::proto_diff(旧配置, 旧协议, 新配置, 新协议)` 给出 相同 / 原地换(每个通道要不要重载入、出方向)/ 重启。
- `rbird_conf::iface::iface_match`:接口匹配,direct / device / OSPF / BFD / `router id from` 共用。
- `Config::sources`:这次解析实际读到的全部文件和通配的展开结果;`parse_sources(&s, prev)` 只凭它重新解析,
  不碰磁盘;`Sources::changed_on_disk()` 找出之后改过的。内容可能含口令,`Debug` 只写文件名和字节数。
- `diff::filter_same(新配置, 新编号, 旧配置, 旧编号)`:常量和集合按值比(编译时已代入),被调函数一层层比进去;
  具名过滤器或函数改名算变化,与 BIRD 相同;引用的 ROA 表只比表名,不看表里的内容。
- `static_ties(&cfg)`:同表、同前缀、同优先级、来自不同静态协议的路由,按声明次序列出有关协议;`certain` 为假表示只是可能。
- `cfg.program.assigns(过滤器, 属性编号)`:给某个属性赋值的每一处(文件、行、列、所在函数),含间接调用的;静态路由的附加语句也能查。
- `rbird_conf::KEYWORDS`、`is_keyword`:全部关键字。
- 控制口:`rbird_conf::cli::{parse_filter, eval, symbols}`。

## 过滤器的执行上限

配置写错时不能把进程拖死,超限按运行时错误处理(等于拒绝)并记日志。

| 上限 | 值 | BIRD 2.17.5 实测 |
|---|---|---|
| 调用深度 | 4096 | 执行栈 4096 层但不检查;`1 + f(x-1)` 递归 1360 层可用,2000 层段错误 |
| 值栈 | 8192 | 4096,同样不检查 |
| 工作量(每条指令算 1,整条列表的操作再按元素数加) | 2000 万 | 无,会一直算下去 |
| 单个路径 / 团体列表 | 1 MiB | 无 |

凡是 BIRD 能跑完的递归这里都能跑完。

工作量上限的依据(正式构建,构建机上实测;`bench runaway`、`check` 两个例子可重跑):

- 失控的过滤器(三重循环套各种循环体,路径和团体各 16000 个):最慢 0.48 秒停下,多数在 0.4 秒内。慢一半的机器约 1 秒。
- 没有循环和递归的过滤器可以静态算出上界(`Program::worst_steps`):所有分支都当作会走到,每个列表都当作占满整个报文。
  手头十份在用的配置都没有循环,上界最大是普通报文(4 KB)31 万、扩展报文(64 KB)479 万,离上限分别有 65 倍和 4 倍。
- 自己写循环的过滤器没有静态保证,但普通报文最多约一千个元素:两重循环、每次执行十几条指令也在上限以内。
  只有三重循环或在循环里反复处理长列表才会超。超限的路由按过滤器出错处理(拒绝),不影响别的路由。

`case`、前缀集合、团体集合是二分或查树,几乎与大小无关,只算一条指令。`for` 遍历每步常数时间;
BIRD 遍历路径时每步要从头数段(`as_path_walk`),段很多时是平方级。

内存:五十万条前缀的集合(10 MB 文本)解析后峰值 31 MB,新旧两份同在 52 MB;官方 `bird -p` 是 89 MB。

## 执行为什么快

一条路由过一遍过滤器,按下面的次序省:

1. **沿用上一次的结果**(`lang/memo.rs`)。结果只取决于程序、属性、来源协议,以及执行中关于前缀的每个提问的答案
   (集合查找、长度、类型、ROA)。执行时把提问和答案记下来;下一条路由的属性是同一块内存时只重问一遍,
   答案全同就直接用上次的判定和属性,连改过的属性都是同一份。打印、出错、问接口和邻居、动态会话名一律不沿用。
   调用方要得到好处,**内容相同的属性就要传同一个 `Arc`**;拿到结果后也可以按地址认出"和上一条一样"。
   每个线程最多留 64 个结果,单份属性超过 2 KB 的不留。
2. **解析完把字节码整理一遍**(`lang/opt.rs`):小函数内联,常量参数算掉;连续的 `add` 合成一条;
   条件算完一步跳到最终去处;IPv4 路由、IPv6 路由各用一份代码,`case net.type` 全部提前算掉。
   真实的上游入方向过滤器从每条路由约 70 条指令降到约 20 条。重配置比较仍按被调函数的名字和内容来。
3. **不搬动数据**:读到的列表直接借用路由里的;团体列表连着改时摊开就地改;改过的属性最后一次写成。

`tests/equiv.rs` 拿随机拼的过滤器,比较整理后的代码与不整理、逐条重算的结果(`RBIRD_EQUIV=个数` 多跑)。
改动执行引擎后另用 `examples/dump.rs` 对照:改动前后各跑一遍,两个输出文件必须完全相同
(随机拼的过滤器加给出的配置,每条路由比较判定、属性、日志)。

## 与 BIRD 2.17.5 不一样的地方

有意不同:

- **名字恰好是关键字的函数照常执行。** 例如 `function show(…)`、`function info(…)`:BIRD 把函数体记到了
  关键字的符号上,调用时什么也不做、也不报错(OSPF 的 `tag` 也是关键字,`function tag(…)` 很容易写到;`filter/config.Y` 的 `function_def` 用了 `$2`,
  应为 `this_function`)。我们执行函数体,并给一条警告。
- 控制口的片段里不能 `include` 文件。
- 执行上限见上一节。
- 语法错误只说 `unexpected X`,不列后面的 `, expecting …`(那是 BIRD 语法分析表的副产品)。控制口命令里的过滤器表达式
  也是这样;命令本身的语法错误照 BIRD 列出来。错误码、退出码、文件名、行号和前半句都相同,
  脚本要判断就看这些。已定为有意不同,不再改解析器。
- 语义错误的列号有时比 BIRD 靠前几列。行号一致。
- 解析期求值的运行时错误,除了 BIRD 的那句话,还带上具体原因。
- 口令、密钥不进错误信息、警告和 `Debug` 输出(`tests/secret.rs`)。控制口的 `eval` 仍能打印
  放在 `define` 里的口令,与 BIRD 相同。
- `IPv4 地址.mask(n)` 的 n 超过 32 时按 32 算;BIRD 移位越界,结果随机器而定(x86 上 33 得 128.0.0.0)。
- `print;`(没有参数)打印空行;BIRD 会把上一次的内容再打一遍。

- 接受但不起作用的选项会给一条警告(标准错误,带位置和选项名;`-p` 的退出码不变):表的 `gc threshold` / `gc period`、
  `debug latency`、`watchdog warning`、`netlink rx buffer`、`setkey`(Linux 版 BIRD 也不用它)。
- 不支持、写了就报错的选项:`disable rx`、`watchdog timeout`(写 0 可以)。

已知的小差别:

- 密钥的生效时间按 UTC 解释,BIRD 按本地时区。
- 静态路由后面的语句把列表设成空的,随后在同一通道的入方向过滤器里 `defined()` 为真,BIRD 为假
  (它看的是指针;路由进表再出来后也变成真)。
- `show symbols` 的次序:符号很多、BIRD 的哈希表扩容过之后,同一个桶里的先后不保证相同。

不支持,遇到会报错并给出行号:rip、babel、radv、perf、bmp、aggregator 协议,
SADR 的表和通道(这些类型的字面量和运算在过滤器里可用)。

## MPLS 与 L3VPN

配置侧齐全,写法、默认值、报错都与官方逐例对比过;能不能真的用取决于守护进程,接上之前它会拒绝并说明。

- `Config::mpls_domains`:按出现的次序。每个域的 `ranges[0]` 是 static(16 起 984 个),`[1]` 是 dynamic(1000 起 9000 个),
  其余是自定的;在域里改写 `label range static { … }` 改的仍是那一段。没定义域就用了 `mpls` 通道时建一个默认的并警告。
- `ChannelConfig::mpls`:`domain` 是上面的下标,`range` 是域内的下标,`policy` 是标签策略。不是 `mpls` 通道就是 `None`。
- 静态路由:`StaticRoute::mpls_label` 是写死的入标签(要有 `mpls` 通道),每个下一跳的 `labels` 是压上去的标签栈。
- `ProtoKind::L3vpn`:RD、收进和送出的路由目标(排好序的段)。路由目标写成范围时,官方送出时只取下界。
  通道默认两个方向都放行,IP 表的优先级 80、VPN 表的 120。RD 变了要重启,路由目标变了原地换、重新下发。

## 测试

| 位置 | 内容 |
|---|---|
| `crates/conf/tests/cases.rs` | 870 份小配置,逐份与官方对比接受与否、行号、说明 |
| `crates/conf/tests/l3vpn.rs` | L3VPN 解析出的值、改了什么要重启 |
| `crates/conf/tests/secret.rs` | 口令不外泄 |
| `crates/conf/tests/sources.rs` | 存档重新解析、发现磁盘上的改动 |
| `crates/conf/tests/diff.rs` | 重配置的判断、编号沿用 |
| `crates/conf/tests/fuzz.rs` | 随机改坏的配置不得 panic;`RBIRD_FUZZ=次数` 多跑 |
| `crates/filter/tests/suite.rs` | 语言求值与官方逐行对比;`RBIRD_TEST_CONF` 指向 BIRD 自带的 `filter/test.conf` 时一并跑 |
| `crates/filter/tests/route.rs` | 过滤器读写路由属性,与官方实际运行的日志逐行对比 |
| `crates/filter/tests/limits.rs` | 执行上限、耗时随长度线性增长 |
| `crates/filter/tests/configs.rs` | `compat/configs` 的样例 |

官方结果用 `crates/conf/tests/data/golden.sh`、`compat/filter/golden.sh` 重新生成,不手改。
速度:`cargo run --release -p rbird-filter --example bench [线程数]`;`bench conf 配置 [协议名]` 用某份配置的过滤器跑,`GROUP=1` 让每条路由的属性都不同。
