"""按转后台式 systemd 单元的方式起停:版本、转后台、pid 文件、默认控制口、syslog、SIGHUP、birdc down、SIGTERM。"""
import os
import re
import signal
import stat
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import norm  # noqa: E402
from common import exits, head  # noqa: E402

COVERS = ["CMD-003", "CMD-006", "CMD-012", "CMD-072", "LIFE-001", "LIFE-004", "LIFE-006", "LIFE-013", "LOG-001", "LOG-002", "CFG-004"]
MUTATE = ("log syslog all;", "")
EMPTY_OK = {"版本": "返回 0、写在标准错误上,标准输出是空的", "ExecStartPre": "检查通过就是 0"}

CONF = "log syslog all;\nlog stderr all;\n" + head() + "protocol static s1 { ipv4; route 198.51.100.0/24 unreachable; }\n"
VERSION = r"^BIRD( version)? 2\.17\.5([ \t]|$)"  # 安装脚本常用的判断


def run(t):
    import lab

    a = t.lab.node("a")
    a.ask(op="spawn", argv=["socat", "-u", "UNIX-RECV:/run/systemd/journal/dev-log", "CREATE:/run/syslog"], cwd="/run", output="/dev/null")
    lab.wait_until("syslog 套接字", lambda: os.path.exists(a.path("/run/systemd/journal/dev-log")))
    d = t.dut(a, CONF, unit=True, start=False)
    r = a.run([os.path.abspath(d.bin), "--version"])
    t.rec("版本", (r["rc"], r["out"], bool(re.match(VERSION, r["err"].split("\n")[0]))))
    t.rec("ExecStartPre", a.run([os.path.abspath(d.bin), "-p", "-c", d.conf_path])["rc"])
    d.start()
    pid = d.pid()
    with open(a.path(d.pid_file)) as f:
        t.rec("pid 文件写法", bool(re.fullmatch(r"\d+\n", f.read())))
    t.rec("转后台后是另一个进程", pid not in (None, d.spawned))
    t.rec("控制口权限", oct(stat.S_IMODE(os.stat(a.path(d.sock)).st_mode)))
    exits(t, d, ("show", "protocols"), ("-r", "show", "route"))
    d.write(CONF.replace("198.51.100.0/24", "198.51.101.0/24"))
    d.signal(signal.SIGHUP)
    d.wait_route("198.51.101.0/24")
    d.write("bogus\n")
    d.signal(signal.SIGHUP)
    lab.wait_until("报错", lambda: "syntax error" in d.log())
    exits(t, d, ("show", "route"), ("down",))
    lab.wait_until("退出", lambda: d.pid() is None and not os.path.exists(a.path(d.pid_file)))
    t.rec("控制口已删", not os.path.exists(a.path(d.sock)))
    exits(t, d, ("show", "status"))
    # 用最后确认过的那份:换别的,本程序会多记一行"与最后确认的不同",官方没有这回事
    d.write(CONF.replace("198.51.100.0/24", "198.51.101.0/24"))
    d.start()
    d.stop(signal.SIGTERM)
    t.rec("SIGTERM 之后", (os.path.exists(a.path(d.sock)), os.path.exists(a.path(d.pid_file))))
    t.times("日志", re.sub(r"CF_\w+", "<记号>", d.log().replace(d.dir, "<目录>")))
    with open(a.path("/run/syslog"), errors="replace") as f:
        s = f.read()
    # <优先级>月 日 时:分:秒 标识: 正文;记录之间没有换行
    t.rec("syslog", norm.own("\n".join(x for x in re.sub(r"CF_\w+", "<记号>", re.sub(r"(<\d+>)\w{3} [ \d]\d \d\d:\d\d:\d\d ", r"\n\1", s).replace(d.dir, "<目录>")).split("\n") if x)))
