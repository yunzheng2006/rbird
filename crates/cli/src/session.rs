//! 一个控制口连接的收发格式,对照 BIRD 的 `nest/cli.c`。

use std::collections::VecDeque;

/// 命令最长 4096 字节(`CLI_RX_BUF_SIZE`),含结尾。
const RX_MAX: usize = 4096 - 2;
/// 一行应答最长 512 字节(`CLI_LINE_SIZE`)。
const LINE_MAX: usize = 512;
/// 异步消息(`echo`)的编号。
pub const ASYNC: u16 = 10000;

/// 从字节流里切出来的一条命令。
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Input {
    Line(String),
    TooLong,
}

/// 客户端读得慢时,积压超过这么多就先别再生成(分批的大输出用)。
pub const TX_HIGH: usize = 64 * 1024;

#[derive(Default)]
pub struct Session {
    rx: Vec<u8>,
    overflow: bool,
    /// 已收到、还没处理的命令。BIRD 处理完一条才读下一条。
    lines: VecDeque<Input>,
    tx: VecDeque<u8>,
    last_reply: u16,
    /// 还有分批的输出没做完,不处理下一条命令。
    pub busy: bool,
    pub restricted: bool,
    /// 等着送出去的日志(`echo`)。
    ring: VecDeque<String>,
    ring_bytes: usize,
    ring_size: usize,
    echo_mask: u32,
    lost: u32,
}

/// 流水线发来的命令最多攒这么多,再多就先不读套接字。
const MAX_PENDING: usize = 64;

impl Input {
    /// 前三个词,写日志、统计用;后面的参数可能很长。
    pub fn first_words(&self) -> String {
        match self {
            Input::Line(l) => l.split_whitespace().take(3).collect::<Vec<_>>().join(" "),
            Input::TooLong => "overlong command".into(),
        }
    }
}

impl Session {
    /// `restricted` 是配置里 `cli … { restrict; }` 的监听口。
    pub fn new(restricted: bool) -> Self {
        let mut s = Self {
            restricted,
            ..Default::default()
        };
        s.reply(1, &format!("BIRD {} ready.", crate::VERSION));
        s
    }

    /// 收到的字节。`\r` 忽略,`\n` 是一条命令的结尾。
    pub fn feed(&mut self, data: &[u8]) {
        for &b in data {
            match b {
                b'\r' => {}
                b'\n' => {
                    let rx = std::mem::take(&mut self.rx);
                    self.lines.push_back(if std::mem::take(&mut self.overflow) {
                        Input::TooLong
                    } else {
                        Input::Line(String::from_utf8_lossy(&rx).into_owned())
                    });
                }
                _ if self.rx.len() >= RX_MAX => self.overflow = true,
                _ => self.rx.push(b),
            }
        }
    }
    pub fn wants_input(&self) -> bool {
        self.lines.len() < MAX_PENDING
    }
    /// 上一条的应答全部送完才给下一条。
    pub fn next_command(&mut self) -> Option<Input> {
        if self.busy || !self.tx.is_empty() {
            return None;
        }
        self.lines.pop_front()
    }

    /// 最后一行应答(`cli_msg(正数, …)`)。
    pub fn reply(&mut self, code: u16, msg: &str) {
        self.line(&format!("{code:04} "), msg, true);
        self.last_reply = 0;
    }
    /// 就此打住:没送完的只留到当前这一行,换成一句说明。
    pub fn cut_short(&mut self, code: u16, msg: &str) {
        let line = self.tx.iter().position(|b| *b == b'\n');
        self.tx.truncate(line.map_or(0, |n| n + 1));
        self.lines.clear();
        self.reply(code, msg);
    }
    /// 后面还有的应答行(`cli_msg(负数, …)`)。同编号的后续行只以空格开头。
    pub fn more(&mut self, code: u16, msg: &str) {
        let head = if code == self.last_reply {
            " ".into()
        } else {
            format!("{code:04}-")
        };
        self.last_reply = code;
        self.line(&head, msg, false);
    }
    fn line(&mut self, head: &str, msg: &str, last: bool) {
        // 与 BIRD 相同:超长的行换成一条错误
        if head.len() + msg.len() >= LINE_MAX - 1 {
            if last {
                self.tx.extend(b"8000 <line overflow>\n");
            } else if self.last_reply == 8000 {
                self.tx.extend(b" <line overflow>\n");
            } else {
                self.last_reply = 8000;
                self.tx.extend(b"8000-<line overflow>\n");
            }
            return;
        }
        self.tx.extend(head.as_bytes());
        self.tx.extend(msg.as_bytes());
        self.tx.push_back(b'\n');
    }
    /// 不属于任何命令的消息(`cli_printf(c, CLI_ASYNC_CODE, …)`)。
    pub fn async_msg(&mut self, msg: &str) {
        self.tx.push_back(b'+');
        self.tx.extend(msg.as_bytes());
        self.tx.push_back(b'\n');
        self.last_reply = ASYNC;
    }

    /// `echo`:`mask` 为 0 关闭。
    pub fn set_echo(&mut self, mask: u32, size: usize) {
        self.ring.clear();
        self.ring_bytes = 0;
        self.lost = 0;
        self.echo_mask = mask;
        self.ring_size = size;
    }
    pub fn echo_mask(&self) -> u32 {
        self.echo_mask
    }
    /// 一条日志。缓冲满了就丢并计数;剩余不到八分之一时先丢低级别的。
    pub fn echo(&mut self, class: u32, msg: &str) {
        if self.echo_mask & (1 << class) == 0 {
            return;
        }
        const INFO: u32 = 3;
        let free = (self.ring_size).saturating_sub(self.ring_bytes + 1);
        let len = msg.len() + 1;
        if len > free || (free < self.ring_size / 8 && class < INFO) {
            self.lost += 1;
            return;
        }
        self.ring_bytes += len;
        self.ring.push_back(msg.to_owned());
        self.flush_echo();
    }
    fn flush_echo(&mut self) {
        while self.tx.len() < 4096 && (self.lost > 0 || !self.ring.is_empty()) {
            if self.lost > 0 {
                self.tx
                    .extend(format!("<{} messages lost>\n", self.lost).as_bytes());
                self.lost = 0;
            }
            if let Some(m) = self.ring.pop_front() {
                self.ring_bytes -= m.len() + 1;
                self.async_msg(&m);
            }
        }
    }

    /// 要发的字节(可能分两段,先取第一段)。
    pub fn output(&self) -> &[u8] {
        self.tx.as_slices().0
    }
    pub fn sent(&mut self, n: usize) {
        self.tx.drain(..n.min(self.tx.len()));
        if self.tx.is_empty() {
            // 大输出之后把内存还回去
            if self.tx.capacity() > 4 * TX_HIGH {
                self.tx = VecDeque::new();
            }
            self.flush_echo();
        }
    }
    pub fn pending(&self) -> usize {
        self.tx.len()
    }
    pub fn has_room(&self) -> bool {
        self.tx.len() < TX_HIGH
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drain(s: &mut Session) -> String {
        let mut v = Vec::new();
        while !s.output().is_empty() {
            let b = s.output().to_vec();
            s.sent(b.len());
            v.extend(b);
        }
        String::from_utf8(v).unwrap()
    }

    #[test]
    fn framing_matches_bird() {
        let mut s = Session::new(false);
        assert_eq!(drain(&mut s), "0001 BIRD 2.17.5 ready.\n");
        s.more(1007, "a");
        s.more(1007, "b");
        s.more(1008, "\tc");
        s.more(1007, "d");
        s.reply(0, "");
        s.more(1007, "e");
        assert_eq!(
            drain(&mut s),
            "1007-a\n b\n1008-\tc\n1007-d\n0000 \n1007-e\n"
        );
    }

    #[test]
    fn commands_wait_for_previous_reply() {
        let mut s = Session::new(false);
        s.feed(b"show st");
        s.feed(b"atus\r\nfoo\n");
        assert_eq!(s.next_command(), None);
        drain(&mut s);
        assert_eq!(s.next_command(), Some(Input::Line("show status".into())));
        s.busy = true;
        assert_eq!(s.next_command(), None);
        s.busy = false;
        assert_eq!(s.next_command(), Some(Input::Line("foo".into())));
    }

    #[test]
    fn cut_short_keeps_lines_whole() {
        let mut s = Session::new(false);
        drain(&mut s);
        s.more(1007, "first");
        s.more(1007, "second");
        s.sent(7);
        s.cut_short(8015, "bye");
        assert_eq!(drain(&mut s), "rst\n8015 bye\n");
        s.cut_short(8015, "bye");
        assert_eq!(drain(&mut s), "8015 bye\n");
    }

    #[test]
    fn oversized_input_and_lines() {
        let mut s = Session::new(false);
        drain(&mut s);
        s.feed(&vec![b'x'; 100_000]);
        s.feed(b"\nok\n");
        assert!(s.rx.capacity() <= 2 * RX_MAX);
        assert_eq!(s.next_command(), Some(Input::TooLong));
        assert_eq!(s.next_command(), Some(Input::Line("ok".into())));
        s.more(1007, &"y".repeat(600));
        s.reply(13, &"y".repeat(600));
        assert_eq!(
            drain(&mut s),
            "8000-<line overflow>\n8000 <line overflow>\n"
        );
    }

    #[test]
    fn echo_ring_drops_and_counts() {
        let mut s = Session::new(false);
        s.set_echo(!0, 64);
        // 还有应答没送完时不插队到无限长
        s.tx.extend(std::iter::repeat_n(b'z', 5000));
        for i in 0..10 {
            s.echo(3, &format!("message {i} ......"));
        }
        let t = drain(&mut s);
        assert!(
            t.contains("<7 messages lost>\n") && t.contains("+message 0 ......\n"),
            "{t}"
        );
        s.set_echo(1 << 6, 64);
        s.echo(3, "no");
        s.echo(6, "yes");
        assert_eq!(drain(&mut s), "+yes\n");
    }
}
