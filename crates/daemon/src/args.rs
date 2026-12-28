//! 命令行参数,与 BIRD 2.17.5 相同(`sysdep/unix/main.c` 的 `parse_args`)。
//! 多出来的只有长参数:`--rbird-version`、`--limits`。

use std::path::Path;

pub const DEFAULT_CONFIG: &str = "/etc/bird.conf";
pub const DEFAULT_SOCKET: &str = "/run/bird/bird.ctl";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Args {
    pub config: String,
    pub socket: String,
    pub pid_file: Option<String>,
    pub user: Option<String>,
    pub group: Option<String>,
    /// `-d` 是空串(写到标准错误),`-D 文件`。
    pub debug: Option<String>,
    pub foreground: bool,
    pub parse_only: bool,
    pub gr_recovery: bool,
    /// 过载保护的阈值文件;没给就找配置文件旁边的 `rbird.limits`。
    pub limits: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    Run(Box<Args>),
    /// 打到标准错误,以这个码退出。
    Exit(String, i32),
}

fn usage(name: &str) -> String {
    format!("Usage: {name} [--version] [--help] [-c <config-file>] [OPTIONS]\n")
}

fn help(name: &str) -> String {
    usage(name)
        + "\n\
Options: \n\
\x20 -c <config-file>     Use given configuration file instead of\n\
\x20                      /etc/bird.conf\n\
\x20 -d                   Enable debug messages and run bird in foreground\n\
\x20 -D <debug-file>      Log debug messages to given file instead of stderr\n\
\x20 -f                   Run bird in foreground\n\
\x20 -g <group>           Use given group ID\n\
\x20 -h, --help           Display this information\n\
\x20 -l                   Look for a configuration file and a control socket\n\
\x20                      in the current working directory\n\
\x20 -p                   Test configuration file and exit without start\n\
\x20 -P <pid-file>        Create a PID file with given filename\n\
\x20 -R                   Apply graceful restart recovery after start\n\
\x20 -s <control-socket>  Use given filename for a control socket\n\
\x20 -u <user>            Drop privileges and use given user ID\n\
\x20 --version            Display version of BIRD\n"
}

fn base(p: &str) -> String {
    Path::new(p)
        .file_name()
        .map_or(p.into(), |f| f.to_string_lossy().into_owned())
}

pub fn parse(argv: &[String]) -> Parsed {
    let name = argv
        .first()
        .map(|a| base(a))
        .filter(|a| !a.is_empty())
        .unwrap_or("bird".into());
    if let [_, a] = argv {
        match a.as_str() {
            // 上层的安装脚本按首行判断版本,开头必须是这样、后面跟空格,不匹配就重装官方 bird
            "--version" => {
                let (bird, own) = (rbird_cli::VERSION, rbird_cli::OWN_VERSION);
                return Parsed::Exit(format!("BIRD version {bird} (rbird {own})\n"), 0);
            }
            "--rbird-version" => {
                return Parsed::Exit(format!("rbird {}\n", rbird_cli::OWN_VERSION), 0)
            }
            "--help" => return Parsed::Exit(help(&name), 0),
            _ => {}
        }
    }
    let mut a = Args {
        config: DEFAULT_CONFIG.into(),
        socket: DEFAULT_SOCKET.into(),
        pid_file: None,
        user: None,
        group: None,
        debug: None,
        foreground: false,
        parse_only: false,
        gr_recovery: false,
        limits: None,
    };
    // getopt 报错用完整的 argv[0]
    let full = argv.first().cloned().unwrap_or_else(|| name.clone());
    let bad = |m: String| Parsed::Exit(format!("{full}: {m}\n\n{}", usage(&name)), 1);
    let (mut config_set, mut socket_set) = (false, false);
    let mut it = argv.iter().skip(1);
    while let Some(arg) = it.next() {
        if arg == "--limits" {
            match it.next() {
                Some(v) => a.limits = Some(v.clone()),
                None => return bad("option requires an argument -- 'limits'".into()),
            }
            continue;
        }
        let Some(flags) = arg.strip_prefix('-').filter(|f| !f.is_empty() && *f != "-") else {
            return Parsed::Exit(usage(&name), 1);
        };
        let mut rest = flags;
        while let Some(c) = rest.chars().next() {
            rest = rest.get(c.len_utf8()..).unwrap_or("");
            if "cDsPug".contains(c) {
                let v = if rest.is_empty() {
                    it.next().cloned()
                } else {
                    Some(std::mem::take(&mut rest).to_string())
                };
                let Some(v) = v else {
                    return bad(format!("option requires an argument -- '{c}'"));
                };
                match c {
                    'c' => (a.config, config_set) = (v, true),
                    's' => (a.socket, socket_set) = (v, true),
                    'D' => a.debug = Some(v),
                    'P' => a.pid_file = Some(v),
                    'u' => a.user = Some(v),
                    _ => a.group = Some(v),
                }
                continue;
            }
            match c {
                'd' => (a.debug, a.foreground) = (Some(String::new()), true),
                'f' => a.foreground = true,
                'p' => a.parse_only = true,
                'R' => a.gr_recovery = true,
                // BIRD 接受但什么都不做
                'b' => {}
                'l' => {
                    if !config_set {
                        a.config = base(&a.config);
                    }
                    if !socket_set {
                        a.socket = base(&a.socket);
                    }
                }
                'h' => return Parsed::Exit(help(&name), 0),
                c => return bad(format!("invalid option -- '{c}'")),
            }
        }
    }
    Parsed::Run(Box::new(a))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Parsed {
        parse(&s.split(' ').map(String::from).collect::<Vec<_>>())
    }
    fn run(s: &str) -> Args {
        match p(s) {
            Parsed::Run(a) => *a,
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn version_line_is_what_installers_look_for() {
        assert_eq!(
            p("/usr/local/sbin/bird --version"),
            Parsed::Exit(
                format!(
                    "BIRD version 2.17.5 (rbird {})\n",
                    env!("CARGO_PKG_VERSION")
                ),
                0
            )
        );
        assert!(matches!(p("bird --rbird-version"), Parsed::Exit(t, 0) if t.starts_with("rbird ")));
        assert!(matches!(p("bird -h"), Parsed::Exit(t, 0) if t.contains("-P <pid-file>")));
    }

    #[test]
    fn options() {
        let a = run("bird -f -c /etc/x.conf -s/run/y.ctl -P /run/p -u bird -g bird -R");
        assert_eq!(
            (a.config.as_str(), a.socket.as_str()),
            ("/etc/x.conf", "/run/y.ctl")
        );
        assert!(a.foreground && a.gr_recovery && !a.parse_only);
        assert_eq!(a.pid_file.as_deref(), Some("/run/p"));
        let a = run("bird -pc x");
        assert!(a.parse_only && a.config == "x");
        let a = run("bird -d -l");
        assert_eq!(
            (a.config.as_str(), a.socket.as_str()),
            ("bird.conf", "bird.ctl")
        );
        assert_eq!(a.debug.as_deref(), Some(""));
        assert!(matches!(p("bird extra"), Parsed::Exit(_, 1)));
        assert!(matches!(p("bird -x"), Parsed::Exit(_, 1)));
        assert!(matches!(p("bird -c"), Parsed::Exit(_, 1)));
    }
}
