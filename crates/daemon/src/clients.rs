//! 控制口的监听与连接。命令的执行在 `commands`。

use crate::commands::{Held, KernelAsk};
use crate::route::{Queued, Room, Running, Slot, Stream};
use rbird_cli::Session;
use rbird_conf::TimeFormat;
use rbird_core::BTime;
use rbird_sys::sock::{UnixListener, UnixStream};
use rbird_sys::{log, Interest, Reactor, Token};
use std::collections::HashMap;
use std::path::PathBuf;

/// 连接的编号从这里起;监听口在 `LISTEN_BASE` 之后。
pub const CLIENT_BASE: u64 = 1 << 40;
pub const LISTEN_BASE: u64 = 1 << 36;
/// 同时最多多少个控制连接:防止漏关的客户端耗尽描述符和内存。满了就先不接,新来的在
/// 内核的监听队列里等,有人走了再接。
const MAX_CLIENTS: usize = 512;
/// 其中受限口最多占几个,主控制口总连得上。
const MAX_RESTRICTED: usize = 384;
/// 接不下新连接的警告至少隔这么久(微秒)。
const WARN_GAP: i64 = 60_000_000;

/// 丢掉就叫停。
pub struct Stop(pub std::sync::Arc<std::sync::atomic::AtomicBool>);
impl Drop for Stop {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

pub struct Client {
    pub s: Session,
    stream: UnixStream,
    interest: Interest,
    pub tf: Option<TimeFormat>,
    // 下面几样每个连接至多一份,连接断开时一起丢掉,不会越积越多。
    /// 等着开始的 `show route`。
    pub queued: Option<Queued>,
    /// 等前面的改动生效。
    pub held: Option<Held>,
    /// 等内核线程回答。
    pub ask: Option<KernelAsk>,
    /// 还没输出完的 `show route`;客户端断开时随之丢掉,查询线程就停了。
    pub cont: Option<Stream>,
    /// 正在等内核写完。
    pub wait: Option<crate::settled::Wait>,
    /// 正在把表写成文件;连接断了就停。
    pub dump: Option<Stop>,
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
    /// 登记里现在有没有关掉读。关着时新连接在内核里等。
    paused: bool,
    /// 上次 `accept` 出错(多半是描述符用完),过一会儿再试。
    failed: bool,
}

#[derive(Default)]
pub struct Clients {
    listen: Vec<Listen>,
    pub list: HashMap<u64, Client>,
    next: u64,
    warned: Option<BTime>,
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
            paused: false,
            failed: false,
        });
        // 连接已经满着时,新开的监听口也要先停
        self.listening(r);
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
        self.listening(r);
    }

    pub fn close_all(&mut self) {
        for l in self.listen.drain(..) {
            let _ = std::fs::remove_file(&l.path);
        }
    }

    fn full(&self, restricted: bool) -> bool {
        let locked = || self.list.values().filter(|c| c.s.restricted).count();
        self.list.len() >= MAX_CLIENTS || restricted && locked() >= MAX_RESTRICTED
    }

    /// 返回假:出错了,过一会儿要叫 [`Self::retry_accept`]。
    pub fn accept<M>(&mut self, r: &Reactor<M>, token: Token) -> bool {
        use std::io::ErrorKind as E;
        let Some(at) = self.listen.iter().position(|l| l.token == token.0) else {
            return true;
        };
        let mut why = None;
        while let Some(l) = self.listen.get_mut(at) {
            let restricted = l.restricted;
            if self.full(restricted) {
                why = Some("Too many control connections, new ones have to wait".into());
                break;
            }
            let Some(l) = self.listen.get_mut(at) else {
                break;
            };
            let stream = match l.sock.accept() {
                Ok(s) => s,
                Err(e) if e.kind() == E::WouldBlock => break,
                Err(e) if matches!(e.kind(), E::Interrupted | E::ConnectionAborted) => continue,
                Err(e) => {
                    // 连接还在队列里,不停下来就会一直空转
                    l.failed = true;
                    let e = rbird_sys::process::strerror(&e);
                    why = Some(format!("Cannot accept a control connection: {e}"));
                    break;
                }
            };
            self.next += 1;
            let id = CLIENT_BASE + self.next;
            if r.register(&stream, Token(id), Interest::READ).is_err() {
                continue;
            }
            let c = Client {
                s: Session::new(restricted),
                stream,
                interest: Interest::READ,
                tf: None,
                queued: None,
                held: None,
                ask: None,
                cont: None,
                wait: None,
                dump: None,
                wants_undo: false,
                closed: false,
            };
            self.list.insert(id, c);
        }
        if let Some(w) = why {
            let now = BTime::now();
            if self.warned.is_none_or(|t| now.0 - t.0 > WARN_GAP) {
                self.warned = Some(now);
                log!(Warn, "{w}");
            }
        }
        self.listening(r);
        self.listen.get(at).is_none_or(|l| !l.failed)
    }

    pub fn retry_accept<M>(&mut self, r: &Reactor<M>) {
        for l in &mut self.listen {
            l.failed = false;
        }
        self.listening(r);
    }

    /// 按现在要不要接新连接,改监听口的登记。连接数、监听口有变化就要叫。
    fn listening<M>(&mut self, r: &Reactor<M>) {
        let full = [self.full(false), self.full(true)];
        for l in &mut self.listen {
            let pause = l.failed || full[usize::from(l.restricted)];
            let want = Interest {
                read: !pause,
                write: false,
            };
            if pause != l.paused && r.modify(&l.sock, Token(l.token), want).is_ok() {
                l.paused = pause;
            }
        }
    }

    fn drop_client<M>(&mut self, r: &Reactor<M>, id: u64) {
        self.list.remove(&id);
        self.update_echo();
        self.listening(r);
    }

    /// `slot` 有人在等:占着这种名额、让查询停着等它收输出累计超过 `limit` 的,断开一个。
    /// 先断受限口的,再断管理口的;同类里断最久的。
    pub fn evict_stalled<M>(
        &mut self,
        r: &Reactor<M>,
        slot: Slot,
        room: Room,
        running: &Running,
        limit: i64,
    ) {
        let now = BTime::now();
        let same =
            |s: Slot| s.single == slot.single && (room != Room::NoRestricted || s.restricted);
        let live = || {
            self.list
                .iter()
                .filter_map(|(i, c)| Some((c.cont.as_ref()?, *i)))
                .filter(|c| same(c.0.slot))
        };
        let taken: usize = [false, true]
            .map(|restricted| Slot { restricted, ..slot })
            .into_iter()
            .filter(|s| same(*s))
            .map(|s| running.of(s))
            .sum();
        // 有线程正在收尾,名额马上就空出来,不必再断一个
        if live().count() < taken {
            return;
        }
        let Some((restricted, _, id)) = live()
            .map(|(s, i)| (s.slot.restricted, s.stalled(now), i))
            .filter(|x| x.1 >= limit)
            .max()
        else {
            return;
        };
        // 受限口里也有正拖着的,只是还没到时限:等它到了断它,先不动管理口的
        if !restricted && live().any(|(s, _)| s.slot.restricted && s.blocked.is_some()) {
            return;
        }
        log!(
            Warn,
            "Control client reads its output too slowly while others wait, closing it"
        );
        if let Some(c) = self.list.get_mut(&id) {
            // 对方的缓冲区多半是满的,送得到就送,送不到也不等
            c.s.cut_short(8015, "Output read too slowly while others wait, closing");
            while let Ok(n) = c.stream.write(c.s.output()) {
                c.s.sent(n);
                if n == 0 || c.s.output().is_empty() {
                    break;
                }
            }
        }
        self.drop_client(r, id);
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
            self.drop_client(r, id);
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
