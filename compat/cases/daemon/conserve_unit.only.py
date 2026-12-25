"""真 systemd 单元下的保守模式(OVL-014):崩溃由 systemd 自己拉起,次数不能丢。只跑 rbird。

单元与 systemd.case.py 那份转后台式的相同,写了 RuntimeDirectory=bird:服务一停,systemd 就把 /run/bird 整个删掉,
计数要是放在那里,每次拉起都从零数起。用例自己拉起进程的那几档测不出来。

- 先 `systemctl restart` 三次:正常停,不得进
- 再强杀三次,每次等 systemd 自己拉起:前两次不得进,第三次之后必须进
窗口和次数用程序的缺省值(600 秒、3 次)。

"进没进"先看线程数(限额里各要 3 个,保守时各剩 1 个),再看 show status load 里三样实际数值:
旧程序没有后面那几行,先看它的话,旧程序会因为认不出而判不过,证明不了这一档抓得到。
"""
import os
import shutil
import signal
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402
from conservelib import look, shown, threads, tight, usual  # noqa: E402

COVERS = ["OVL-014"]
ALONE = True  # 用到整机的 systemd 与 /run/bird、/run/rbird,不能与别的用例同时跑
U, NAME = "/run/systemd/system", "compat-conserve.service"
CONF = "log syslog all;\n" + head() + "protocol static s1 { ipv4; route 198.18.1.0/24 unreachable; }\n"


def ctl(*a):
    r = subprocess.run(["systemctl", *a], capture_output=True, text=True, timeout=120)
    return r.returncode, r.stdout.strip()


class Unit:
    """单元里的那个守护进程,给 conservelib 用:执行命令、问进程号。它的 /run 是整机的,不是节点的。"""

    def __init__(self, birdc):
        self.birdc = birdc

    def __call__(self, cmd):
        r = subprocess.run([self.birdc, *cmd.split()], capture_output=True, text=True, timeout=30)
        return type("Reply", (), {"text": r.stdout, "rc": r.returncode})

    def pid(self):
        return int(ctl("show", NAME, "-p", "MainPID", "--value")[1] or 0)


def run(t):
    import lab

    a = t.lab.node("a")
    d = a.daemon("rbird", CONF, start=False)  # 只借它的目录;进程由 systemd 起
    with open(f"{d.dir}/rbird.limits", "a") as f:
        f.write("shards = 3\nbgp-threads = 3\n")
    exe = f"{d.dir}/sbin"
    os.makedirs(exe)
    shutil.copy(d.bin, f"{exe}/bird")
    own = os.path.join(os.path.dirname(os.path.abspath(d.bin)), "birdc")
    shutil.copy(own if os.path.exists(own) else lab.BIRDC, f"{exe}/birdc")
    s = Unit(f"{exe}/birdc")
    since = time.strftime("%Y-%m-%d %H:%M:%S")

    def ready(old):
        """换了进程,而且能答话、表里有路由。"""
        lab.wait_until("新进程起来", lambda: s.pid() not in (0, old) and "198.18.1.0/24" in s("show route").text, 30, 0.1)
        return s.pid()

    try:
        if ctl("is-active", "bird")[1] == "active":
            raise lab.Fail("这台机器上有在跑的 bird 服务,不能跑这一份")
        shutil.rmtree("/run/rbird", ignore_errors=True)  # 上一场留下的次数
        with open(f"{U}/{NAME}", "w") as f:
            f.write(f"""[Unit]
StartLimitIntervalSec=0
[Service]
Type=forking
PIDFile=/run/bird/bird.pid
RuntimeDirectory=bird
NetworkNamespacePath=/proc/{a.p.pid}/ns/net
ExecStartPre={exe}/bird -p -c {d.conf_path}
ExecStart={exe}/bird -c {d.conf_path} -P /run/bird/bird.pid
ExecReload={exe}/birdc configure
ExecStop={exe}/birdc down
KillMode=process
Restart=on-failure
RestartSec=1
SyslogIdentifier=bird
""")
        ctl("daemon-reload")
        if ctl("start", NAME)[0]:
            raise lab.Fail("单元起不来")
        pid = ready(0)
        if threads(s) != (3, 3):
            raise AssertionError(f"配了 3 个分片、3 个会话线程,实际 {threads(s)}")
        for k in range(1, 4):
            if ctl("restart", NAME)[0]:
                raise AssertionError(f"第 {k} 次 systemctl restart 失败")
            pid = ready(pid)
            if threads(s) != (3, 3):
                raise AssertionError(f"systemctl restart {k} 次就进了保守模式:线程 {threads(s)}")
        t.rec("systemctl restart 三次之后的线程", threads(s))
        plain = s("show status load").text  # 留着后面比;旧程序没有那几行,先不认

        for k in range(1, 4):
            n = int(ctl("show", NAME, "-p", "NRestarts", "--value")[1])
            os.kill(pid, signal.SIGKILL)
            pid = ready(pid)
            if int(ctl("show", NAME, "-p", "NRestarts", "--value")[1]) != n + 1:
                raise lab.Fail(f"第 {k} 次强杀之后不是 systemd 自己拉起的")
            got = threads(s)
            t.rec(f"强杀 {k} 次之后的线程", got)
            if got != ((3, 3) if k < 3 else (1, 1)):
                raise AssertionError(f"强杀 {k} 次,{'提前进了' if k < 3 else '没有进'}保守模式:线程 {got}")
        base = look(lambda _: type("Reply", (), {"text": plain}))
        now = look(s)
        t.rec("restart 三次之后", shown(base))
        t.rec("强杀三次之后", shown(now))
        if not usual(base, base[3]) or base[1]:
            raise AssertionError(f"正常停也算进去了:{base}")
        if now[1] != 3 or not tight(now, base[3]):
            raise AssertionError(f"强杀三次没有收紧:平时 {base},现在 {now}")
    finally:
        j = subprocess.run(["journalctl", "-u", NAME, "--since", since, "-o", "cat", "--no-pager"], capture_output=True, text=True).stdout
        print("journald 里的保守模式警告:", [x for x in j.split("\n") if "conservative" in x] or "没有", flush=True)
        ctl("stop", NAME)
        ctl("reset-failed", NAME)
        if os.path.exists(f"{U}/{NAME}"):
            os.unlink(f"{U}/{NAME}")
        ctl("daemon-reload")
        shutil.rmtree("/run/rbird", ignore_errors=True)
