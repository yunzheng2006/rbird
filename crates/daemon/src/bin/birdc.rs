//! 控制口的命令行客户端。参数、输出和退出码与官方 `birdc` 相同;多做一件事:
//! 在终端里 `configure` 时先列出影响,输入 yes 才应用,之后还要 `configure confirm`。

use std::io::{BufRead, IsTerminal, Read, Write};
use std::os::unix::net::UnixStream;
use std::process::exit;

use rbird_sys::process::strerror;

/// 套接字路径连同结尾的 0 最多这么长(`sun_path`)。
const SUN_PATH: usize = 108;

/// 可以缩写的命令词。缩写在哪一层有歧义,就报错并列出候选。
const COMMANDS: &[&str] = &[
    "configure",
    "configure check",
    "configure commit",
    "configure confirm",
    "configure history",
    "configure plan",
    "configure rollback",
    "configure soft",
    "configure status",
    "configure timeout",
    "configure undo",
    "debug",
    "disable",
    "down",
    "dump",
    "echo",
    "enable",
    "eval",
    "exit",
    "graceful restart",
    "help",
    "mrtdump",
    "quit",
    "reload",
    "reload in",
    "reload out",
    "restart",
    "restrict",
    "show bfd sessions",
    "show interfaces",
    "show interfaces summary",
    "show memory",
    "show ospf",
    "show ospf interface",
    "show ospf lsadb",
    "show ospf neighbors",
    "show ospf state",
    "show ospf topology",
    "show protocols",
    "show protocols all",
    "show route",
    "show static",
    "show status",
    "show status kernel",
    "show status kernel wait",
    "show status load",
    "show symbols",
    "timeformat",
];

/// 把开头的缩写换成全词,后面的参数原样留着(`cmd_expand`)。
fn expand(line: &str) -> Result<String, String> {
    let mut done: Vec<&str> = Vec::new();
    let mut rest = line.trim_start();
    while !rest.is_empty() {
        let w = rest.split_whitespace().next().unwrap_or("");
        let mut hit: Vec<&str> = COMMANDS
            .iter()
            .filter_map(|c| {
                let v: Vec<&str> = c.split(' ').collect();
                v.starts_with(&done).then(|| v.get(done.len()).copied())?
            })
            .filter(|c| c.starts_with(w))
            .collect();
        hit.sort_unstable();
        hit.dedup();
        if hit.contains(&w) {
            hit = vec![w];
        }
        match hit[..] {
            [one] => {
                done.push(one);
                rest = rest.get(w.len()..).unwrap_or("");
                let next = rest.trim_start();
                if next.is_empty() {
                    break;
                }
                // 后面是参数就停下,参数里的空白不动
                let more = COMMANDS.iter().any(|c| {
                    c.split(' ').take(done.len()).eq(done.iter().copied())
                        && c.split(' ').count() > done.len()
                });
                if !more {
                    break;
                }
                rest = next;
            }
            [] => break,
            _ => {
                let mut t = String::from("Ambiguous command, possible expansions are:");
                for h in hit {
                    t += &format!("\n{} {h}", done.join(" "));
                }
                return Err(t);
            }
        }
    }
    let cmd = done.join(" ");
    if !COMMANDS.contains(&cmd.as_str()) {
        return Err("No such command. Press `?' for help.".into());
    }
    let rest = rest.trim_start();
    Ok(if rest.is_empty() {
        cmd
    } else {
        format!("{cmd} {rest}")
    })
}

/// 与官方相同:原话写到标准错误,前面不带程序名。
fn die(m: impl std::fmt::Display) -> ! {
    eprintln!("{m}");
    exit(1)
}

struct Server {
    s: UnixStream,
    buf: Vec<u8>,
    verbose: bool,
}

impl Server {
    fn line(&mut self) -> String {
        loop {
            if let Some(n) = self.buf.iter().position(|b| *b == b'\n') {
                let l: Vec<u8> = self.buf.drain(..=n).collect();
                let l = l.strip_suffix(b"\n").unwrap_or(&l);
                return String::from_utf8_lossy(l).into_owned();
            }
            let mut b = [0; 4096];
            match self.s.read(&mut b) {
                Ok(0) => die("Connection closed by server"),
                Ok(n) => self.buf.extend(b.get(..n).unwrap_or(&[])),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => die(format_args!("Server read error: {}", strerror(&e))),
            }
        }
    }

    /// 打印一条应答,返回最后的编号和全部文字。
    fn reply(&mut self) -> (u16, Vec<String>) {
        let mut out = std::io::stdout().lock();
        let mut all = Vec::new();
        let mut put = |t: &str| {
            // 管道另一头关了(比如 `| head`)就结束
            if writeln!(out, "{t}").is_err() {
                exit(1);
            }
        };
        loop {
            let l = self.line();
            if let Some(t) = l.strip_prefix('+') {
                put(&format!(">>> {t}"));
                continue;
            }
            if let Some(t) = l.strip_prefix(' ') {
                put(&format!("{}{t}", if self.verbose { "     " } else { "" }));
                all.push(t.to_string());
                continue;
            }
            let code = l.get(..4).and_then(|c| c.parse::<u16>().ok());
            let (Some(code), Some(sep), Some(t)) = (code, l.as_bytes().get(4), l.get(5..)) else {
                put(&format!("??? <{l}>"));
                continue;
            };
            if code != 0 {
                put(if self.verbose { &l } else { t });
            }
            all.push(t.to_string());
            if *sep == b' ' {
                return (code, all);
            }
        }
    }

    fn ask(&mut self, cmd: &str) -> (u16, Vec<String>) {
        if let Err(e) = self.s.write_all(format!("{cmd}\n").as_bytes()) {
            die(format_args!("Server write error: {}", strerror(&e)));
        }
        self.reply()
    }

    /// 执行一条已展开的命令,返回应答编号。
    fn run(&mut self, cmd: &str, tty: bool) -> u16 {
        match cmd
            .strip_prefix("configure")
            .and_then(two_steps)
            .filter(|_| tty)
        {
            Some(q) => self.configure(&q),
            None => self.ask(cmd).0,
        }
    }

    fn configure(&mut self, q: &Request) -> u16 {
        let soft = if q.soft { " soft" } else { "" };
        let (code, text) = self.ask(&format!("configure plan{soft}{}", q.file));
        if code >= 8000 {
            return code;
        }
        let Some(plan) = text.iter().find_map(|l| l.strip_prefix("Plan ")) else {
            die("Server did not return a plan");
        };
        print!("Apply this configuration? Type `yes' to continue: ");
        let _ = std::io::stdout().flush();
        let mut l = String::new();
        let n = std::io::stdin().lock().read_line(&mut l).unwrap_or(0);
        // 只认完整的 yes;连接断了、直接回车都算不同意
        if n == 0 || l.trim_end_matches(['\n', '\r']) != "yes" {
            println!("Not applied");
            return 8011;
        }
        let r = self.ask(&format!("configure commit {plan}{}", q.timeout)).0;
        if r < 8000 {
            println!("Use `configure confirm' to keep it, otherwise it will be undone");
        }
        r
    }
}

/// 会直接应用的 `configure`,拆成两段要用的部分。
struct Request {
    soft: bool,
    file: String,
    timeout: String,
}

fn two_steps(rest: &str) -> Option<Request> {
    let mut rest = rest.trim();
    let mut q = Request {
        soft: false,
        file: String::new(),
        timeout: String::new(),
    };
    if let Some(r) = rest.strip_prefix("soft") {
        q.soft = true;
        rest = r.trim_start();
    }
    if rest.starts_with('"') {
        let end = rest.get(1..)?.find('"')? + 2;
        q.file = format!(" {}", rest.get(..end)?);
        rest = rest.get(end..)?.trim_start();
    }
    if let Some(r) = rest.strip_prefix("timeout") {
        if !r.trim().is_empty() {
            q.timeout = format!(" timeout {}", r.trim());
        }
        rest = "";
    } else if let Some(n) = rest
        .strip_prefix("-r ")
        .map(str::trim)
        .filter(|n| seconds(n))
    {
        q.timeout = format!(" timeout {n}");
        rest = "";
    }
    // 其余的(check、undo、写错的)原样交给守护进程
    rest.is_empty().then_some(q)
}

/// `-r` 后面的秒数:只认写全的数字,0 也不算(交给守护进程报错)。
fn seconds(n: &str) -> bool {
    n.bytes().all(|b| b.is_ascii_digit()) && n.bytes().any(|b| b != b'0')
}

/// 命令行上写到这里,后面的 `-r 秒数` 是不是 `configure` 的(换上后不确认就退回),而不是客户端自己的只读选项。
/// 只认 `configure [soft] ["文件"]` 和 `configure commit <编号>` 之后:去掉 `-r` 剩下的那个数,官方在这里必定报错。
fn takes_undo(words: &[String]) -> bool {
    let Ok(c) = expand(&words.join(" ")) else {
        return false;
    };
    let Some(rest) = c.strip_prefix("configure") else {
        return false;
    };
    match rest.trim().strip_prefix("commit ") {
        Some(plan) => plan.split_whitespace().count() == 1,
        None => !rest.contains("timeout") && two_steps(rest).is_some(),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Args {
    path: String,
    verbose: bool,
    restricted: bool,
    /// 命令行上给的命令;一个普通词都没有就是 `None`。
    cmd: Option<String>,
}

/// 与官方所用的 `getopt` 相同:选项可以夹在命令中间,`--` 之后不再认;
/// `strict`(环境变量 `POSIXLY_CORRECT`)时遇到第一个普通词就停。
fn parse(args: impl Iterator<Item = String>, strict: bool) -> Result<Args, String> {
    let mut r = Args {
        path: "/run/bird/bird.ctl".into(),
        verbose: false,
        restricted: false,
        cmd: None,
    };
    let (mut words, mut given, mut end) = (Vec::new(), false, false);
    let mut args = args.peekable();
    while let Some(a) = args.next() {
        if a == "-r" && args.peek().is_some_and(|n| seconds(n)) && takes_undo(&words) {
            words.push(a);
            words.extend(args.next());
            continue;
        }
        if end || a.len() < 2 || !a.starts_with('-') {
            words.push(a);
            end |= strict;
            continue;
        }
        if a == "--" {
            end = true;
            continue;
        }
        let mut c = a.chars().skip(1);
        while let Some(o) = c.next() {
            match o {
                'v' => r.verbose = true,
                'r' => r.restricted = true,
                'l' => {
                    if !given {
                        r.path = "bird.ctl".into();
                    }
                }
                's' => {
                    let v: String = c.by_ref().collect();
                    r.path = match v.is_empty() {
                        true => args.next().ok_or("option requires an argument -- 's'")?,
                        false => v,
                    };
                    given = true;
                }
                _ => return Err(format!("invalid option -- '{o}'")),
            }
        }
    }
    if !words.is_empty() {
        r.cmd = Some(words.join(" "));
    }
    Ok(r)
}

fn main() {
    let mut args = std::env::args_os().map(|a| a.to_string_lossy().into_owned());
    let me = args.next().unwrap_or_default();
    let strict = std::env::var_os("POSIXLY_CORRECT").is_some();
    let Args {
        path,
        verbose,
        restricted,
        cmd,
    } = parse(args, strict).unwrap_or_else(|why| {
        // 前一行是 getopt 自己写的
        eprintln!("{me}: {why}\nUsage: {me} [-s <control-socket>] [-v] [-r] [-l]");
        exit(1)
    });
    if path.len() >= SUN_PATH {
        die("server_connect: path too long");
    }
    let s = UnixStream::connect(&path).unwrap_or_else(|e| {
        let e = strerror(&e);
        die(format_args!(
            "Unable to connect to server control socket ({path}): {e}"
        ))
    });
    let mut srv = Server {
        s,
        buf: Vec::new(),
        verbose,
    };
    // 两头都是终端才算有人看着
    let tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    srv.reply();
    if restricted {
        srv.ask("restrict");
    }
    if let Some(cmd) = cmd {
        let c = expand(&cmd).unwrap_or_else(|e| {
            println!("{e}");
            exit(1)
        });
        exit(i32::from(srv.run(&c, tty) >= 8000));
    }
    loop {
        if tty {
            print!("bird> ");
            let _ = std::io::stdout().flush();
        }
        let mut l = String::new();
        if std::io::stdin().lock().read_line(&mut l).unwrap_or(0) == 0 {
            exit(0);
        }
        let l = l.trim();
        if l.is_empty() {
            continue;
        }
        if l == "?" {
            println!("{}", COMMANDS.join("\n"));
            continue;
        }
        match expand(l) {
            Ok(c) if c.starts_with("exit") || c.starts_with("quit") => exit(0),
            Ok(c) if c.starts_with("help") => println!("Type `?' for the list of commands."),
            Ok(c) => {
                srv.run(&c, tty);
            }
            Err(e) => println!("{e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_mix_with_words_like_getopt() {
        let go = |l: &str, strict| parse(l.split(' ').map(Into::into), strict);
        let cmd = |l: &str, strict| go(l, strict).unwrap().cmd.unwrap();
        let a = go("show -v status -s /x -r", false).unwrap();
        assert_eq!(
            (a.path.as_str(), a.verbose, a.restricted),
            ("/x", true, true)
        );
        assert_eq!(a.cmd.as_deref(), Some("show status"));
        assert_eq!(cmd("show -v status", true), "show -v status");
        assert_eq!(cmd("show -- -v status --", false), "show -v status --");
        // 选项的参数不管长什么样都照收
        assert_eq!(go("-s -- show", false).unwrap().path, "--");
        assert_eq!(cmd("a - b", false), "a - b");
        for (l, e) in [
            ("show --all", "invalid option -- '-'"),
            ("x = -1", "invalid option -- '1'"),
            ("show -s", "option requires an argument -- 's'"),
        ] {
            assert_eq!(go(l, false).unwrap_err(), e, "{l}");
        }
    }

    #[test]
    fn undo_after_belongs_to_configure() {
        let go = |l: &str| parse(l.split(' ').map(Into::into), false).unwrap();
        for l in [
            "configure -r 60",
            "conf -r 60",
            "configure soft -r 60",
            "configure \"/etc/x.conf\" -r 60",
            "configure soft \"/etc/x.conf\" -r 60",
            "configure commit 3 -r 60",
        ] {
            let a = go(l);
            assert_eq!((a.restricted, a.cmd.as_deref()), (false, Some(l)), "{l}");
        }
        // 其余的 -r 仍是只读选项,与官方相同
        for (l, cmd) in [
            ("-r configure", "configure"),
            ("configure -r", "configure"),
            ("configure -r 0", "configure 0"),
            ("configure -r timeout 60", "configure timeout 60"),
            ("configure timeout -r 60", "configure timeout 60"),
            ("configure check -r", "configure check"),
            ("configure confirm -r 60", "configure confirm 60"),
            ("configure commit -r 60", "configure commit 60"),
            ("show route -r 60", "show route 60"),
            ("-r 60 configure", "60 configure"),
        ] {
            let a = go(l);
            assert_eq!((a.restricted, a.cmd.as_deref()), (true, Some(cmd)), "{l}");
        }
        let a = go("-r configure -r 60");
        assert_eq!(
            (a.restricted, a.cmd.as_deref()),
            (true, Some("configure -r 60"))
        );
    }

    #[test]
    fn abbreviations() {
        let x = |s: &str| expand(s).unwrap();
        assert_eq!(x("sh pro all up1"), "show protocols all up1");
        assert_eq!(x("conf"), "configure");
        assert_eq!(x("configure \"a  b\""), "configure \"a  b\"");
        assert_eq!(x("sh ro where  net = 1"), "show route where  net = 1");
        assert_eq!(x("disable up1"), "disable up1");
        assert_eq!(x("show interfaces"), "show interfaces");
        assert!(expand("res").is_err(), "restart 还是 restrict");
        assert!(expand("nonsense").unwrap_err().starts_with("No such"));
        assert!(expand("show").is_err());
    }

    #[test]
    fn only_applying_forms_are_asked_twice() {
        let q = two_steps(" soft \"/a b\" timeout 5").unwrap();
        assert!(q.soft);
        assert_eq!((&*q.file, &*q.timeout), (" \"/a b\"", " timeout 5"));
        assert!(two_steps("").is_some());
        assert_eq!(two_steps(" soft -r 60").unwrap().timeout, " timeout 60");
        for c in [
            "check", "undo", "confirm", "status", "plan", "\"x", "-r", "-r 0", "-r x",
        ] {
            assert!(two_steps(c).is_none(), "{c}");
        }
    }
}
