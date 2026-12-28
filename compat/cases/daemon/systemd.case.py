"""真的由 systemd 起停:转后台式单元(PIDFile、ExecReload、ExecStop)与前台式模板单元;崩溃自动拉起、正常退出不拉起;journald。

单元只放 /run/systemd/system(重启即没),服务跑在本节点的网络命名空间里,跑完全部清掉。
"""
import os
import re
import shutil
import signal
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

EMPTY_OK = {
    "start": "systemctl 或 birdc 的退出码,成功就是 0",
    "birdc 默认控制口": "systemctl 或 birdc 的退出码,成功就是 0",
    "reload": "systemctl 或 birdc 的退出码,成功就是 0",
    "再 start": "systemctl 或 birdc 的退出码,成功就是 0",
    "restart": "systemctl 或 birdc 的退出码,成功就是 0",
    "stop": "systemctl 或 birdc 的退出码,成功就是 0",
    "模板 x start": "systemctl 或 birdc 的退出码,成功就是 0",
    "模板 y start": "systemctl 或 birdc 的退出码,成功就是 0",
    "stop 之后": "停了:没有主进程的内核路由,控制口文件也没了",
}
COVERS = ["LIFE-005", "LIFE-010", "LIFE-011", "LIFE-012"]
MUTATE = None
ALONE = True  # 用到整机的 systemd 与 /run/bird,不能与别的用例同时跑
U = "/run/systemd/system"
MAIN, TPL = "compat-main.service", "compat-side@.service"
CONF = "log syslog all;\n" + head() + """protocol static s { ipv4; route 198.18.1.0/24 blackhole; }
protocol kernel k { ipv4 { export all; }; kernel table 3100; scan time 5; }
"""


def ctl(*a, check=False):
    r = subprocess.run(["systemctl", *a], capture_output=True, text=True, timeout=120)
    if check and r.returncode:
        raise AssertionError(f"systemctl {a}: {r.stderr}")
    return r.returncode, r.stdout.strip()


def run(t):
    import lab

    a = t.lab.node("a")
    d = t.dut(a, CONF, start=False)  # 只借它的目录;进程由 systemd 起
    exe = f"{d.dir}/sbin"
    os.makedirs(exe)
    shutil.copy(d.bin, f"{exe}/bird")
    own = os.path.join(os.path.dirname(os.path.abspath(d.bin)), "birdc")
    shutil.copy(own if os.path.exists(own) else lab.BIRDC, f"{exe}/birdc")
    ns = f"NetworkNamespacePath=/proc/{a.p.pid}/ns/net"
    kern = lambda: a.routes(3100)
    KEYS = ("ActiveState", "SubState", "Result", "NRestarts")

    def show(u):
        """systemctl 按自己的次序输出,按名字取。"""
        v = dict(x.split("=", 1) for x in ctl("show", u, "-p", ",".join(KEYS))[1].split("\n"))
        return [v[k] for k in KEYS]

    since = time.strftime("%Y-%m-%d %H:%M:%S")
    try:
        with open(f"{U}/{MAIN}", "w") as f:
            f.write(f"""[Unit]
StartLimitIntervalSec=0
[Service]
Type=forking
PIDFile=/run/bird/bird.pid
RuntimeDirectory=bird
{ns}
ExecStartPre={exe}/bird -p -c {d.conf_path}
ExecStart={exe}/bird -c {d.conf_path} -P /run/bird/bird.pid
ExecReload={exe}/birdc configure
ExecStop={exe}/birdc down
KillMode=process
Restart=on-failure
RestartSec=1
SyslogIdentifier=bird
""")
        with open(f"{U}/{TPL}", "w") as f:
            f.write(f"""[Service]
Type=simple
{ns}
ExecStart={exe}/bird -f -c {d.dir}/%i.conf -s {d.dir}/%i.ctl
ExecReload={exe}/birdc -s {d.dir}/%i.ctl configure
Restart=on-failure
RestartSec=1
""")
        ctl("daemon-reload", check=True)
        t.rec("start", ctl("start", MAIN)[0])
        lab.wait_until("写进内核", lambda: "198.18.1.0" in kern())
        pid = lambda: int(ctl("show", MAIN, "-p", "MainPID", "--value")[1])
        with open("/run/bird/bird.pid") as f:
            t.rec("主进程认对了", (show(MAIN), int(f.read()) == pid()))
        t.rec("birdc 默认控制口", subprocess.run([f"{exe}/birdc", "show", "protocols", "s"], capture_output=True, text=True).returncode)
        d.write(CONF.replace("198.18.1.0/24", "198.18.2.0/24"))
        t.rec("reload", ctl("reload", MAIN)[0])
        lab.wait_until("新配置生效", lambda: "198.18.2.0" in kern() and "198.18.1.0" not in kern())
        d.write("bogus\n")
        t.rec("reload 写错的配置", (ctl("reload", MAIN)[0], show(MAIN)[:2], "198.18.2.0" in kern()))
        d.write(CONF)
        # 崩溃:自动拉起,期间内核路由留着
        p0 = pid()
        os.kill(p0, signal.SIGABRT)
        lab.wait_until("主进程没了", lambda: pid() != p0, 10, 0.02)
        t.rec("崩溃后内核路由还在", "198.18.2.0" in kern())
        lab.wait_until("拉起来了", lambda: pid() not in (0, p0) and show(MAIN)[0] == "active", 15)
        lab.wait_until("读的是新文件", lambda: "198.18.1.0" in kern() and "198.18.2.0" not in kern(), 15)
        t.rec("拉起的次数", show(MAIN)[3])
        # 正常退出
        p0 = pid()
        os.kill(p0, signal.SIGTERM)
        lab.wait_until("主进程没了", lambda: pid() != p0, 15, 0.02)
        # 主进程自己退出后 systemd 仍会执行 ExecStop(birdc down),连不上就算失败,再按 on-failure 拉起来
        time.sleep(6)
        t.rec("SIGTERM 之后", (show(MAIN), "198.18.1.0" in kern()))
        ctl("stop", MAIN)
        t.rec("再 start", ctl("start", MAIN)[0])
        lab.wait_until("写进内核", lambda: "198.18.1.0" in kern())
        t0 = time.monotonic()
        t.rec("restart", ctl("restart", MAIN)[0])
        lab.wait_until("写进内核", lambda: "198.18.1.0" in kern())
        t.rec("stop", ctl("stop", MAIN)[0])
        t.rec("restart 加 stop 不超过 10 秒", time.monotonic() - t0 < 10)
        t.rec("stop 之后", (show(MAIN)[:3], kern(), os.path.exists("/run/bird/bird.ctl")))
        d.write("bogus\n")
        t.rec("配置有错时 start", (ctl("start", MAIN)[0] != 0, show(MAIN)[0] != "active"))
        ctl("stop", MAIN)
        j = subprocess.run(["journalctl", "-u", MAIN, "--since", since, "-o", "short", "--no-pager"], capture_output=True, text=True).stdout
        t.rec("journald 里标识是 bird", bool(re.search(r" bird(\[\d+\])?: .*Started", j)))
        # 模板单元两份
        for i, n in (("x", 1), ("y", 2)):
            with open(f"{d.dir}/{i}.conf", "w") as f:
                f.write(f'log "{d.dir}/{i}.log" all;\nrouter id 192.0.2.{n};\nprotocol device {{ }}\nprotocol static s {{ ipv4; route 198.18.1{n}.0/24 blackhole; }}\nprotocol kernel k {{ ipv4 {{ export all; }}; kernel table 310{n}; }}\n')
            t.rec(f"模板 {i} start", ctl("start", f"compat-side@{i}")[0])
        both = lambda: ("198.18.11.0" in a.routes(3101), "198.18.12.0" in a.routes(3102))
        lab.wait_until("两份都写了", lambda: both() == (True, True))
        ctl("stop", "compat-side@x")
        t.rec("停一份,另一份不受影响", (both(), show("compat-side@x")[:3], show("compat-side@y")[:3]))
        q = int(ctl("show", "compat-side@y", "-p", "MainPID", "--value")[1])
        os.kill(q, signal.SIGKILL)
        lab.wait_until("另一份自动拉起", lambda: ctl("show", "compat-side@y", "-p", "MainPID", "--value")[1] not in ("0", str(q)), 15)
        lab.wait_until("路由仍在", lambda: both() == (False, True))
        t.rec("模板单元强杀后", both())
    finally:
        for u in (MAIN, "compat-side@x", "compat-side@y"):
            ctl("stop", u)
            ctl("reset-failed", u)
        for u in (MAIN, TPL):
            if os.path.exists(f"{U}/{u}"):
                os.unlink(f"{U}/{u}")
        ctl("daemon-reload")
