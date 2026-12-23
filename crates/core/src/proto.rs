//! 协议与通道的状态,字样与 `birdc show protocols` 一致。

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProtoState {
    Down,
    Start,
    Up,
    Stop,
}

impl ProtoState {
    pub fn as_str(self) -> &'static str {
        match self {
            ProtoState::Down => "down",
            ProtoState::Start => "start",
            ProtoState::Up => "up",
            ProtoState::Stop => "stop",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ChannelState {
    Down,
    Start,
    Up,
    Flushing,
}

impl ChannelState {
    pub fn as_str(self) -> &'static str {
        match self {
            ChannelState::Down => "DOWN",
            ChannelState::Start => "START",
            ChannelState::Up => "UP",
            ChannelState::Flushing => "FLUSHING",
        }
    }
}

/// 协议类别。数值与 BIRD 的 `enum protocol_class` 相同,扩展属性编号的高字节用它。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(u8)]
pub enum ProtoClass {
    None = 0,
    Bfd = 3,
    Bgp = 4,
    Bmp = 5,
    Device = 6,
    Direct = 7,
    Kernel = 8,
    L3vpn = 9,
    Ospf = 10,
    Mrt = 11,
    Pipe = 13,
    Rpki = 16,
    Static = 17,
}

impl ProtoClass {
    /// 不同类别的协议优先级配成一样时,次序高的赢。
    ///
    /// BIRD 比的是 `struct protocol` 的**地址**(`nest/rt-table.c`:`rte_better()`),
    /// 即链接次序;这里的次序取自官方 2.17.5 二进制的符号表。
    pub const fn rank(self) -> u8 {
        match self {
            // MRT、BMP 不产生路由,比不到它们
            Self::None | Self::Mrt | Self::Bmp => 0,
            Self::Device => 1,
            Self::Pipe => 2,
            Self::Bgp => 3,
            Self::Bfd => 5,
            Self::L3vpn => 7,
            Self::Ospf => 9,
            Self::Rpki => 13,
            Self::Static => 14,
            Self::Direct => 15,
            Self::Kernel => 16,
        }
    }
    /// `show protocols` 里的类别名,也是默认协议名的前缀来源。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Bfd => "BFD",
            Self::Bgp => "BGP",
            Self::Bmp => "BMP",
            Self::Device => "Device",
            Self::Direct => "Direct",
            Self::Kernel => "Kernel",
            Self::L3vpn => "L3VPN",
            Self::Ospf => "OSPF",
            Self::Mrt => "MRT",
            Self::Pipe => "Pipe",
            Self::Rpki => "RPKI",
            Self::Static => "Static",
        }
    }
}
