//! 控制口的监听与连接。命令的执行在 `commands`。

use crate::commands::{Held, KernelAsk};
use crate::route::{Queued, Room, Running, Slot, Stream};
use rbird_cli::session::Input;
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
    /// 每次要往套接字里写之前先叫它:让对方恰好在这个空当里收。
    #[cfg(test)]
    gap: Option<Box<dyn FnMut()>>,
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

    /// 把积着的写出去,再按写完后的样子决定下一步:有地方就让查询接着出;全送完了就给下一条命令,
    /// 执行完要再来一次,直到没有。
    ///
    /// 判断之后不能再写。对方随时会收,先判断"没地方"、后来又全写完的话,可写的登记已经取消,
    /// 查询和排着的命令都没人叫,要等到别的事碰巧弄醒主线程。
    pub fn advance<M>(&mut self, r: &Reactor<M>, id: u64) -> Option<Input> {
        if !self.flush(r, id) {
            return None;
        }
        let c = self.list.get_mut(&id)?;
        if c.s.has_room() {
            if let Some(s) = &mut c.cont {
                s.resume();
            }
        }
        c.s.next_command()
    }

    /// 把积着的输出写出去,并按需要改登记。返回假:连接已关。
    fn flush<M>(&mut self, r: &Reactor<M>, id: u64) -> bool {
        let Some(c) = self.list.get_mut(&id) else {
            return false;
        };
        while !c.s.output().is_empty() && !c.closed {
            #[cfg(test)]
            if let Some(f) = &mut self.gap {
                f();
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route::Stream;
    use rbird_sys::ReactorSize;
    use std::cell::RefCell;
    use std::io::{Read, Write};
    use std::rc::Rc;
    use std::sync::mpsc::Receiver;

    const ROWS: usize = 5;

    /// 对方:套接字、收到的字节数、最后几个字节。只在被叫到时收。
    struct Peer(std::os::unix::net::UnixStream, usize, Vec<u8>);
    impl Peer {
        /// 收一段。
        fn some(&mut self) {
            self.upto(1);
        }
        /// 收空。
        fn take(&mut self) {
            self.upto(usize::MAX);
        }
        fn upto(&mut self, times: usize) {
            let mut b = [0; 65536];
            for _ in 0..times {
                let Ok(n) = self.0.read(&mut b) else { return };
                assert!(n > 0, "连接断了");
                self.1 += n;
                self.2 = b[n.saturating_sub(8)..n].to_vec();
            }
        }
    }

    /// 接下来每个岔口怎么走;走完了一律走 0。
    #[derive(Default)]
    struct Plan {
        way: Vec<usize>,
        /// 每个岔口有几条路。
        arity: Vec<usize>,
    }
    impl Plan {
        fn pick(&mut self, n: usize) -> usize {
            let at = self.arity.len();
            self.arity.push(n);
            self.way.get(at).copied().unwrap_or(0)
        }
        /// 换到下一种走法。都走过了返回假。
        fn next(&mut self) -> bool {
            let mut w = self.way.clone();
            w.resize(self.arity.len(), 0);
            while let Some(x) = w.pop() {
                if x + 1 < self.arity[w.len()] {
                    w.push(x + 1);
                    (self.way, self.arity) = (w, Vec::new());
                    return true;
                }
            }
            false
        }
    }

    struct Rig {
        r: Reactor<()>,
        c: Clients,
        id: u64,
        peer: Rc<RefCell<Peer>>,
        more: Receiver<()>,
    }

    /// 一个连上来的客户端,正在收 `show route`,后面还排着一条命令。
    fn rig(name: &str) -> Rig {
        let path = std::env::temp_dir().join(format!("rbird-cl-{}-{name}", std::process::id()));
        let (r, _mb) = Reactor::new(ReactorSize::default()).unwrap();
        let mut c = Clients::default();
        c.listen(&r, path.to_str().unwrap(), false, true).unwrap();
        let mut p = std::os::unix::net::UnixStream::connect(&path).unwrap();
        assert!(c.accept(&r, Token(c.listen[0].token)));
        c.close_all();
        p.write_all(b"show route\nshow status\n").unwrap();
        p.set_nonblocking(true).unwrap();
        let id = *c.list.keys().next().unwrap();
        c.read(id);
        assert!(matches!(c.advance(&r, id), Some(Input::Line(l)) if l == "show route"));
        let (s, more) = Stream::idle(1);
        let x = c.list.get_mut(&id).unwrap();
        x.s.busy = true;
        x.cont = Some(s);
        let peer = Rc::new(RefCell::new(Peer(p, 0, Vec::new())));
        Rig {
            r,
            c,
            id,
            peer,
            more,
        }
    }

    impl Rig {
        /// 查询出了一批,够写满套接字还剩下不少。
        fn rows(&mut self, last: bool) {
            let x = self.c.list.get_mut(&self.id).unwrap();
            for _ in 0..400 {
                x.s.more(1007, &"x".repeat(400));
            }
            let q = x.cont.as_mut().unwrap();
            q.owed += 1;
            if last {
                x.cont = None;
                x.s.busy = false;
                x.s.reply(0, "");
            }
        }
        /// 登记着可写:对方一收就会有事件。
        fn waits(&self) -> bool {
            self.c.list[&self.id].interest.write
        }
    }

    /// 头一次写满之后、下一次写之前,对方恰好收空:查询和排着的命令都不能落下。
    #[test]
    fn a_reader_that_drains_between_two_writes_is_not_forgotten() {
        let mut g = rig("gap");
        while g.more.try_recv().is_ok() {}
        // 写满:剩下的超过上限,不再要
        while g.c.list[&g.id].s.has_room() {
            g.rows(false);
            assert!(g.c.advance(&g.r, g.id).is_none());
        }
        while g.more.try_recv().is_ok() {}
        g.rows(false);
        // 从现在起,每次写之前对方都收空,只有这一轮的头一次例外
        let (p, mut n) = (g.peer.clone(), 0);
        g.c.gap = Some(Box::new(move || {
            n += 1;
            if n > 1 {
                p.borrow_mut().take();
            }
        }));
        assert!(g.c.advance(&g.r, g.id).is_none());
        g.peer.borrow_mut().take();
        assert!(g.more.try_recv().is_ok() || g.waits(), "没人叫查询接着出");
    }

    /// 对方在任何一次写之前不收、收一段或收空、查询和可写事件谁先到,全部走一遍:都要走到底。
    #[test]
    fn every_interleaving_reaches_the_end() {
        let plan = Rc::new(RefCell::new(Plan::default()));
        let mut runs = 0;
        loop {
            one(&plan);
            runs += 1;
            if !plan.borrow_mut().next() {
                break;
            }
        }
        assert!(runs > 100, "岔口没走开:{runs}");
        println!("走了 {runs} 种");
    }

    fn one(plan: &Rc<RefCell<Plan>>) {
        let mut g = rig("all");
        let (p, w) = (g.peer.clone(), plan.clone());
        g.c.gap = Some(Box::new(move || match w.borrow_mut().pick(3) {
            0 => {}
            1 => p.borrow_mut().some(),
            _ => p.borrow_mut().take(),
        }));
        let (mut left, mut may, mut status) = (ROWS, 0, false);
        for _ in 0..200 {
            may += g.more.try_iter().count();
            let rows = may > 0 && left > 0;
            let write = g.waits();
            if status && !write {
                break;
            }
            // 查询的一批到了,还是对方收空、内核报可写
            if rows && (!write || plan.borrow_mut().pick(2) == 0) {
                (may, left) = (may - 1, left - 1);
                g.rows(left == 0);
            } else {
                g.peer.borrow_mut().take();
                assert!(write, "停住了:还差 {left} 批,走法 {:?}", plan.borrow().way);
            }
            if let Some(i) = g.c.advance(&g.r, g.id) {
                assert!(matches!(i, Input::Line(l) if l == "show status"));
                status = true;
            }
        }
        g.peer.borrow_mut().take();
        assert!(left == 0 && status, "没走到底,走法 {:?}", plan.borrow().way);
        assert!(g.peer.borrow().2.ends_with(b"0000 \n"));
        let hello = format!("0001 BIRD {} ready.\n", rbird_cli::VERSION).len();
        assert_eq!(g.peer.borrow().1, hello + ROWS * 400 * 402 + 4 + 6);
    }
}
