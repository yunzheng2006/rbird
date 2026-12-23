"""内核通知丢失:守护进程停住时外部改了几万条,接收缓冲溢出;要有那句日志,之后靠扫描把状态全部纠正。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["KRN-011"]
MUTATE = ("kernel table 3100;", "kernel table 3100; metric 77;")
N = 20000
CONF = head() + """protocol direct { ipv4; }
protocol static s1 { ipv4; route 203.0.113.0/24 via 192.0.2.2; route 203.0.114.0/24 unreachable; route 203.0.115.0/24 blackhole; }
protocol kernel k4 { ipv4 { import all; export where source = RTS_STATIC; }; kernel table 3100; learn; scan time 5; }
"""


def run(t):
    import signal

    import lab

    a = t.lab.node("a")
    a.dummy("eth0", "192.0.2.1/24")
    d = t.dut(a, CONF)
    own = lambda: a.routes(3100)
    lab.wait_until("写完", lambda: own().count("203.0.11") == 3)
    first = own()
    t.rec("开始", first)
    name = lambda i: f"198.{18 + (i >> 16)}.{i >> 8 & 255}.{i & 255}/32"
    with open(f"{a.dir}/add", "w") as f:
        f.writelines(f"route add {name(i)} via 192.0.2.9 table 3100 proto 99\n" for i in range(N))
    with open(f"{a.dir}/del", "w") as f:
        f.writelines(f"route del {name(i)} table 3100 proto 99\n" for i in range(0, N, 2))
    learned = lambda: next((x for x in d("show route protocol k4 count").text.split("\n") if "master4" in x or " of " in x), "")

    def burst(w, batch, want):
        n = len(d.log())
        d.signal(signal.SIGSTOP)
        try:
            a.ip(f"-batch {a.dir}/{batch}", timeout=60)
            a.ip("route del 203.0.113.0/24 table 3100", check=False)
            a.ip("route replace unreachable 203.0.115.0/24 table 3100 proto bird metric 32", check=False)
        finally:
            d.signal(signal.SIGCONT)
        lab.wait_until(w, lambda: learned().startswith(f"{want} of") and own() == first, 40)
        # 通知丢了多少次取决于时机,只看有没有
        t.rec(w + ":日志", "\n".join(sorted({re.sub(r"^\S+ \S+ ", "", x) for x in d.log()[n:].split("\n") if re.search("<(WARN|ERR|BUG)>", x)})))
        t.rec(w + ":学到的条数", learned())
        t.rec(w + ":自己的路由", own())

    burst("停住时加两万条", "add", N)
    burst("停住时删一半", "del", N // 2)
    t.routes("抽一条", d(f"show route {name(N - 1)} all").raw)
    t.cmd(d, f"show route {name(0)}")
