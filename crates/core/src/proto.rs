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
