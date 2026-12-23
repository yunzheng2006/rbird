//! 口令。全仓库只用这一种,免得哪处调试输出把它带进日志。

use std::fmt;

/// 内容只能用 [`expose`](Self::expose) 取;`Debug` / `Display` 只说有没有设。
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Secret(Vec<u8>);

impl Secret {
    pub fn new(v: impl Into<Vec<u8>>) -> Self {
        Self(v.into())
    }
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_empty() {
            "(unset)"
        } else {
            "(set)"
        })
    }
}
impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_printed() {
        let s = Secret::new("abc");
        assert_eq!(
            format!("{s} {s:?} {:?}", Secret::default()),
            "(set) (set) (unset)"
        );
        assert_eq!(s.expose(), b"abc");
    }
}
