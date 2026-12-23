# IGP 的需求

接口标志、广播地址、地址种类、口令类型等早先的需求都已满足。

## 给系统负责人

1. 两个线程的调度优先级与锁内存要求见 `docs/modules/bfd.md`、`docs/modules/ospf.md`。构建机上不给实时调度,"实时优先级下的过载表现"要在隔离的虚拟机里补测:`crates/ospf/tests/interop/pressure.py`,给 `RLIMIT_RTPRIO` ≥ 50 和足够的 `RLIMIT_MEMLOCK`。

## 给 core(不急)

1. 日志级别 `Level`、`IfacePattern`、`IfTable`、`TimerHeap` 目前放在 `rbird-bfd`(OSPF 也用)。别的模块也需要的话建议移进 core。
