//! 锁和条件变量。用 `--cfg loom` 编译时换成 loom 的,穷举线程交错。

#[cfg(loom)]
pub(crate) use loom::sync::{Condvar, Mutex, MutexGuard};
#[cfg(not(loom))]
pub(crate) use std::sync::{Condvar, Mutex, MutexGuard};

/// 拿不到就算了,不等。
pub(crate) fn try_lock<T>(m: &Mutex<T>) -> Option<MutexGuard<'_, T>> {
    match m.try_lock() {
        Ok(g) => Some(g),
        Err(std::sync::TryLockError::Poisoned(e)) => Some(e.into_inner()),
        Err(std::sync::TryLockError::WouldBlock) => None,
    }
}

/// 不理会毒化:持锁期间不跑会 panic 的外部代码,而且发布版 panic 就是退出进程。
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    taken::add();
    match m.lock() {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    }
}

/// 读写锁只护着短小的查表,不参加 loom 的穷举。
pub(crate) fn read<T>(l: &std::sync::RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    taken::add();
    l.read().unwrap_or_else(std::sync::PoisonError::into_inner)
}
pub(crate) fn write<T>(l: &std::sync::RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    taken::add();
    l.write().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(not(test))]
mod taken {
    #[inline(always)]
    pub fn add() {}
}
/// 本线程拿过几次锁,给测试数"常走的路上碰不碰共用的东西"。
#[cfg(test)]
pub(crate) mod taken {
    use std::cell::Cell;
    thread_local!(static N: Cell<u64> = const { Cell::new(0) });
    pub fn add() {
        // 线程退出途中也可能拿锁
        let _ = N.try_with(|n| n.set(n.get() + 1));
    }
    pub fn get() -> u64 {
        N.with(Cell::get)
    }
}
