# IGP 的需求

接口标志、广播地址、地址种类、口令类型等早先的需求都已满足。

## 给系统负责人

1. 两个线程的调度优先级与锁内存要求见 `docs/modules/bfd.md`、`docs/modules/ospf.md`。实测表明只锁线程栈不够,`critical` 应把代码页和这两个线程的堆也锁住(`ospf.md` 的过载实测)。

## 给 core(不急)

1. 日志级别 `Level`、`IfacePattern`、`IfTable`、`TimerHeap` 目前放在 `rbird-bfd`(OSPF 也用)。别的模块也需要的话建议移进 core。
