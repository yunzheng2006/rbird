//! 路由计算任务(占位,实现随后补上)。

/// 一次路由计算的输入与结果。可以送到别的线程执行。
#[derive(Debug, Default)]
pub struct SpfJob(());

impl SpfJob {
    pub fn run(&mut self) {}
}
