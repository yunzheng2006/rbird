//! 编号类型。都是稠密小整数,重配置后同名对象沿用原编号。

macro_rules! id {
    ($(#[$m:meta])* $n:ident) => {
        $(#[$m])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Default)]
        pub struct $n(pub u32);
        impl $n {
            #[inline]
            pub fn index(self) -> usize {
                self.0 as usize
            }
        }
    };
}

id!(
    /// 协议实例。
    ProtoId
);
id!(
    /// 协议的一个通道(协议 × 路由表)。
    ChannelId
);
id!(
    /// 路由表。
    TableId
);
id!(
    /// 过滤器或函数。
    FilterId
);
id!(
    /// 路由来源:同一协议内区分多条到同一前缀的路由(add-path 的 path id、邻居等)。
    SrcId
);

/// 内核接口编号。0 表示没有。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Default)]
pub struct IfIndex(pub u32);

/// 路由器号,按点分十进制显示。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct RouterId(pub u32);

impl std::fmt::Display for RouterId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::net::Ipv4Addr::from(self.0).fmt(f)
    }
}
impl std::fmt::Debug for RouterId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}
