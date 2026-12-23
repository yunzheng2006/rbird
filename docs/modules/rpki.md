# rbird-rpki

RPKI-RTR 客户端(RFC 6810、8210),不碰套接字。版本默认从 2 协商起,向下兼容 1、0(与 BIRD 2.17.5 相同)。

- 输入:`start`、`connected`、`closed`、`recv`、`timeout`(时刻由 `next_timeout()` 给)、`shutdown`、`reconfigure`。
- 输出:`poll()` 取 `Output`。`Connect` 时按 `config()` 连接:有 `ip` 用它,否则解析 `host`;
  解析失败调 `closed(sock, "原因")`。`Close` 前先尽量把 `Send` 的字节写出去(里面可能是 Error 报文)。
- `State(Down)`:清掉两个通道的路由,没被停用就马上再 `start`。`Up` 变回 `Start` 是断线重连,路由留着。
- 路由写进 ROA 表:`Route(通道, Net::Roa4 / Roa6, 属性)`,来源编号 0;`Channel(op)` 与它保序。
- 配置先过 `RpkiConfig::check()`;三个时间的范围检查单独给出(`check_refresh` 等),报错要带行号的在解析时调。
- 显示:`status()` 是 info 栏;`show()` 是 `show protocols all` 里通道之前的部分。

上限:只缓存不足一条的报文,长度先校验(8 到 65536 字节),超出就清空缓冲(同 BIRD)。

## 测试

- `cargo test -p rbird-rpki`:对着假服务器跑,含随机坏报文。
- `tests/interop/rtr.py <examples/rtr 程序> <stayrtr> <rtrtr>`:与两种真实缓存服务器互通,官方 bird 连同一个
  服务器作对照。版本上限 0 / 1 / 2 各跑全量、增量、断线留数据、重启换会话号,ROA 集合与状态都与 bird 一致。

## 和 BIRD 不一样的地方

- 不支持 SSH 传输和 ASPA 表:配置里出现要报错。版本 2 会话里收到的 ASPA 报文忽略。
- 致命协议错误后隔 1 秒再连。BIRD 立刻重连,碰上每次都回坏数据的服务器会不停循环。
- 主机位不为 0 的前缀直接忽略并记日志。
