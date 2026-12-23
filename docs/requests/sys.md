# 总装对各模块的需求

## 路由表(rib)

1. (作废)遍历次序:验收允许不同前缀之间的先后不同。
2. **分批遍历。** 给一个可以续的游标:一次取几百条就让出分片;客户端读得慢时不占着分片。取的时候要能带条件(前缀相等 / 最长匹配 / 在内 / 某协议 / 只要最优),`count` 在分片里数完只回数字。
3. **查询过滤。** `show route where …`、`export <协议>`、`noexport`、`preexport` 需要在分片里跑一个临时过滤器或通道的出方向过滤器。
4. **每条路由要带**:是否最优、是否 `filtered`、是否已导出给某通道(`exported`)。
5. **通道统计。** `show protocols all` 的那张表:imported / filtered / exported / preferred,以及四行 received / rejected / filtered / ignored / accepted;限额命中状态。
6. **谁跑什么。** 我的理解:非 BGP 协议的入、出方向过滤器、限额、统计都由通道做,协议只管提交和接收。不对请告诉我。

## 配置(conf)

1. 语义树要能让我判断"变没变":协议、通道的配置实现 `PartialEq`(过滤器用 `RouteFilter::same`)。
2. **命令行片段解析**:用当前配置的符号表解析 `where <表达式>`、`filter {…}`、`filter 名字`、`eval <表达式>`,错误文字与 BIRD 一致(`syntax error, unexpected …`)。
3. 按名字列符号(`show symbols`):名字、类别,次序同 BIRD 的哈希表遍历。
4. 错误要有文件、行、列,对应 `%s:%d:%d %s`。
5. 接口匹配(`iface_patt_match`)做成公用函数,OSPF、direct、device、`router id from` 都要。

## 公共类型(core)

已完成:接口类型、口令类型都在 core。

## OSPF / BFD(igp)、BGP

1. 线程和套接字由我建,协议逻辑保持"输入事件 → 输出动作"。请在 `docs/modules/` 写明:输入、输出两个枚举,以及 `show …` 各命令的输出函数(传入一个写行的闭包:`(应答编号, 文字)`)。
2. BFD 状态变化走 `Mailbox::set_flag`(不加锁)。
