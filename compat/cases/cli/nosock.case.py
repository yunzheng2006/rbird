"""客户端自己报的错:控制口不存在、没人听、没有权限、路径太长、连上就断、选项写错;选项夹在命令中间怎么认。
官方的客户端对官方的,rbird 的对 rbird 的;退出码、标准输出、标准错误分开比,一字不差。"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["CMD-012", "LIFE-005"]
MUTATE = None  # 不经过被测配置
# 接一个连接,什么都不说就关掉;死掉时留下没人听的套接字文件
SHUT = "import socket; s = socket.socket(socket.AF_UNIX); s.bind('/run/shut'); s.listen(9); print(1, flush=True)\nwhile 1: s.accept()[0].close()"
DEAD = "import socket; s = socket.socket(socket.AF_UNIX); s.bind('/run/dead'); s.listen(9)"


def run(t):
    import lab

    a = t.lab.node("a")
    d = t.dut(a, head() + "protocol static s1 { ipv4; route 198.18.1.0/24 unreachable; }\n")
    own = lab.BIRDC if t.impl == "bird" else os.path.join(os.path.dirname(os.path.abspath(d.bin)), "birdc")
    # 用同一个名字调:用法说明里会带程序名
    a.sh(["mkdir", "-p", "/run/bin"])
    a.sh(["cp", own, "/run/bin/birdc"])
    a.sh(["python3", "-c", DEAD])
    a.ask(op="spawn", argv=["python3", "-c", SHUT], cwd="/", output="/dev/null")
    lab.wait_until("听上", lambda: os.path.exists(a.path("/run/shut")), 10)

    cut = []

    def say(name, *args, who=()):
        r = a.run([*who, "/run/bin/birdc", *args], timeout=20)
        out = r["out"]
        if any("net.len" in x for x in args):
            # 有意不同(docs/modules/conf.md):过滤器表达式的语法错误不列候选。只抹这一段,别的照比
            out, n = re.subn(r"(syntax error, unexpected [^,\n]+), expecting [^\n]*", r"\1", out)
            cut.extend([name] * n)
        t.times(name, f"退出码 {r['rc']}\n标准输出:{out!r}\n标准错误:{r['err']!r}".replace(d.dir, "<目录>"))

    for cmd in ((), ("show", "status"), ("nonsense",)):
        k = " ".join(cmd) or "不带命令"
        say(f"不存在:{k}", "-s", "/run/none", *cmd)
        say(f"没人听:{k}", "-s", "/run/dead", *cmd)
    say("默认路径没有", "show", "status")
    say("当前目录没有", "-l", "show", "status")
    say("目录不存在", "-s", "/none/x", "show", "status")
    say("不是套接字", "-s", "/etc/passwd", "show", "status")
    say("没有权限", "-s", d.sock, "show", "status", who=("setpriv", "--reuid", "65534", "--clear-groups"))
    say("空路径", "-s", "", "show", "status")
    for n in (107, 108, 300):
        say(f"路径长 {n}", "-s", "/" + "x" * (n - 1), "show", "status")
    say("连上就断", "-s", "/run/shut", "show", "status")
    say("选项不认识", "-x")
    say("选项缺参数", "-s")
    say("不带参数的命令写错", "-s", d.sock, "show", "status", "nonsense")
    # 选项写在哪里:设不设 POSIXLY_CORRECT 各来一遍
    k, one = ("-s", d.sock), "198.18.1.0/24"
    for env, who in (("", ()), ("POSIXLY_CORRECT ", ("env", "POSIXLY_CORRECT=1"))):
        for args in (
            (*k, "show", "route", one, "-v"),
            (*k, "show", "-v", "route", one),
            ("show", "route", one, *k),
            ("show", *k, "route", one, "-v"),
            (*k, "-v", "-v", "show", "route", one),
            (*k, "-vv", "show", "route", one),
            (*k, "-vr", "show", "route", one),
            (*k, "configure", "check", "-r"),
            ("-s", "/run/none", *k, "show", "route", one),
            (*k, "-s", "/run/none", "show", "route", one),
            ("-s" + d.sock, "show", "route", one),
            ("-l", *k, "show", "route", one),
            (*k, "-l", "show", "route", one),
            (*k, "--", "show", "route", one),
            (*k, "show", "--", "route", one, "-v"),
            (*k, "show", "route", one, "--"),
            (*k, "--", "show", "route", one, "--"),
            (*k, "show", "route", "where", "net.len", "=", "-1"),
            (*k, "show", "route", "where", "net.len = -1"),
            (*k, "--", "show", "route", "where", "net.len", "=", "-1"),
            (*k, "show", "route", "--all"),
            (*k, "show", "route", "-"),
            (*k, "-", "show"),
            (*k, "show", "route", one, "-x"),
            (*k, "show", "route", one, "-s"),
            (*k, "show", "route", one, "-vs"),
            ("-s", "--", "show", "status"),
            (*k, "-xv", "show"),
            (*k, ""),
            (*k, " "),
            (*k, "", "show", "route", one),
            (*k, "show  route", one),
        ):
            say(env + " ".join(x.replace(d.sock, "<口>") or "''" for x in args), *args, who=who)
    print(f"{t.impl}:抹掉 “, expecting …” {len(cut)} 处:{cut}")
