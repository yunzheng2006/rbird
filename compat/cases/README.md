# 对照用例

写法与运行见 `docs/modules/compat.md`。这里只说本目录的约定。

- 文件 `分组/名字.case.py`,顶部写 `COVERS`(`docs/REQUIREMENTS.md` 的编号)和 `MUTATE`(改坏配置后必须比出差异)。
- **COVERS 从严:** 要求里说到的情况全部测到才写上,测了一半的不写。
- 新用例先过 `--twice`,再过 `--mutate`,还要人看一遍 `--impl bird -v` 的记录是否合理:两遍一致只说明稳定,不说明测对了东西。
- 只用文档保留地址(也可用 198.18.0.0/15)与 ASN。上层过滤器的无效前缀表含文档保留段,照搬会让全部路由走拒绝分支,要去掉。
- 容易不稳定的地方:随机 MAC 会改变链路本地地址(用 `common.link`);非最优路由的先后取决于谁先到(对端逐个起);`show route P protocol X` 在前缀存在但不属于 X 时也不报 8001(用 `common.wait_from`)。
- `results.json` 记录两边结果,`coverage.py` 据此更新清单的"用例""状态"列与统计;`--check` 只检查。
