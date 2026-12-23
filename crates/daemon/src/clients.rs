//! 控制口的监听与连接。命令的执行在 `commands`。

use crate::route::RouteShow;
use rbird_cli::Session;
use rbird_conf::TimeFormat;
use rbird_sys::sock::{UnixListener, UnixStream};
use rbird_sys::{log, Interest, Reactor, Token};
use std::collections::HashMap;
use std::path::PathBuf;

/// 连接的编号从这里起;监听口在 `LISTEN_BASE` 之后。
pub const CLIENT_BASE: u64 = 1 << 40;
pub const LISTEN_BASE: u64 = 1 << 36;
/// 同时最多多少个控制连接:防止漏关的客户端耗尽描述符。
const MAX_CLIENTS: usize = 256;

pub struct Client {
    pub s: Session,
    stream: UnixStream,
    interest: Interest,
    pub tf: Option<TimeFormat>,
    /// 还没输出完的 `show route`。
    pub cont: Option<Box<RouteShow>>,
    /// 正在等内核写完。
    pub wait: Option<crate::settled::Wait>,
    /// 等着"自动回退"通知的那个连接。
    wants_undo: bool,
    closed: bool,
}

struct Listen {
    path: PathBuf,
    sock: UnixListener,
    token: u64,
    restricted: bool,
    /// 命令行 `-s` 给的,不随配置变。
    main: bool,
}

#[derive(Default)]
pub struct Clients {
    listen: Vec<Listen>,
    pub list: HashMap<u64, Client>,
    next: u64,
}

impl Clients {
    pub fn listen<M>(
        &mut self,
        r: &Reactor<M>,
        path: &str,
        restricted: bool,
        main: bool,
    ) -> std::io::Result<()> {
        // 上次异常退出留下的套接字文件
        let _ = std::fs::remove_file(path);
        let sock = UnixListener::bind(path.as_ref())?;
        std::os::unix::fs::chown(path, None, None).ok();
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o660);
        std::fs::set_permissions(path, mode)?;
        self.next += 1;
        let token = LISTEN_BASE + self.next;
        r.register(&sock, Token(token), Interest::READ)?;
        self.listen.push(Listen {
            path: path.into(),
            sock,
            token,
            restricted,
            main,
        });
        Ok(())
    }

    /// 配置里的 `cli "路径" { restrict; }`。
    pub fn reconcile<M>(&mut self, r: &Reactor<M>, want: &[rbird_conf::CliConfig]) {
        self.listen.retain(|l| {
            let keep = l.main || want.iter().any(|w| l.path.as_os_str() == w.path.as_str());
            if !keep {
                let _ = std::fs::remove_file(&l.path);
            }
            keep
        });
        for w in want {
            match self
                .listen
                .iter_mut()
                .find(|l| l.path.as_os_str() == w.path.as_str())
            {
                Some(l) => l.restricted = w.restricted,
                None => {
                    if let Err(e) = self.listen(r, &w.path, w.restricted, false) {
                        let e = rbird_sys::process::strerror(&e);
                        log!(Err, "Cannot create control socket {}: {e}", w.path);
                    }
                }
            }
        }
    }

    pub fn close_all(&mut self) {
        for l in self.listen.drain(..) {
            let _ = std::fs::remove_file(&l.path);
        }
    }

    pub fn accept<M>(&mut self, r: &Reactor<M>, token: Token) {
        let Some(l) = self.listen.iter().find(|l| l.token == token.0) else {
            return;
        };
        while let Ok(stream) = l.sock.accept() {
            if self.list.len() >= MAX_CLIENTS {
                log!(Warn, "Too many control connections, dropping a new one");
                continue;
            }
            self.next += 1;
            let id = CLIENT_BASE + self.next;
            if r.register(&stream, Token(id), Interest::READ).is_err() {
                continue;
            }
            let c = Client {
                s: Session::new(l.restricted),
                stream,
                interest: Interest::READ,
                tf: None,
                cont: None,
                wait: None,
                wants_undo: false,
                closed: false,
            };
            self.list.insert(id, c);
        }
    }

    pub fn read(&mut self, id: u64) {
        let Some(c) = self.list.get_mut(&id) else {
            return;
        };
        let mut buf = [0; 4096];
        while c.s.wants_input() {
            match c.stream.read(&mut buf) {
                Ok(0) => c.closed = true,
                Ok(n) => {
                    c.s.feed(buf.get(..n).unwrap_or(&[]));
                    continue;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => c.closed = true,
            }
            break;
        }
    }

    /// 把积着的输出写出去,并按需要改登记。返回假:连接已关。
    pub fn flush<M>(&mut self, r: &Reactor<M>, id: u64) -> bool {
        let Some(c) = self.list.get_mut(&id) else {
            return false;
        };
        while !c.s.output().is_empty() && !c.closed {
            match c.stream.write(c.s.output()) {
                Ok(n) => c.s.sent(n),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => c.closed = true,
            }
        }
        if c.closed {
            self.list.remove(&id);
            self.update_echo();
            return false;
        }
        let want = Interest {
            read: c.s.wants_input(),
            write: c.s.pending() > 0,
        };
        if want != c.interest && r.modify(&c.stream, Token(id), want).is_ok() {
            c.interest = want;
        }
        true
    }

    /// 尽力把剩下的应答送完(关机前)。
    pub fn finish<M>(&mut self, r: &Reactor<M>) {
        let ids: Vec<_> = self.list.keys().copied().collect();
        for id in ids {
            self.flush(r, id);
        }
    }

    pub fn wants_undo(&mut self, id: u64) {
        for (i, c) in &mut self.list {
            c.wants_undo = *i == id;
        }
    }
    pub fn undo_notice(&mut self) {
        for c in self.list.values_mut().filter(|c| c.wants_undo) {
            c.s.async_msg("Config timeout expired, starting undo");
        }
    }

    pub fn echo(&mut self, class: u32, text: &str) {
        for c in self.list.values_mut() {
            c.s.echo(class, text);
        }
    }
    pub fn update_echo(&self) {
        let m = self.list.values().fold(0, |a, c| a | c.s.echo_mask());
        rbird_sys::log::set_echo_mask(m);
    }
}
