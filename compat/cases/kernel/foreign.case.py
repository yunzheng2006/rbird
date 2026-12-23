"""别的程序的路由一条不动;自己的被删会补;多余的会清;退出清干净;被强杀后对账。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import exits, head  # noqa: E402, F401

COVERS = ["CFG-055", "KRN-004", "KRN-005", "KRN-006", "KRN-007", "KRN-014", "KRN-015", "FLT-013", "FLT-015"]
MUTATE = ("dest = RTD_UNREACHABLE", "dest = RTD_BLACKHOLE")

CONF = head() + """
protocol static s1 {
  ipv4;
  route 0.0.0.0/0 via 192.0.2.9;
  route 198.51.100.0/24 via 192.0.2.9 { krt_prefsrc = 192.0.2.1; };
  route 203.0.113.0/24 via 192.0.2.9;
  route 198.18.0.0/24 via 192.0.2.9;
}
protocol kernel k4 {
  kernel table 1000; scan time 2; metric 2000;
  ipv4 { import none; export filter {
    if net = 0.0.0.0/0 then reject;
    if net ~ [ 203.0.113.0/24 ] then dest = RTD_UNREACHABLE;
    if net ~ [ 198.18.0.0/24 ] then unset(krt_prefsrc); else krt_prefsrc = 192.0.2.1;
    accept;
  }; };
}
"""


def run(t):
    import signal
    import lab
    import time
    a = t.lab.node("a")
    a.dummy("eth0", "192.0.2.1/24")
    for r in ("unreachable default metric 4278198272", "default via 192.0.2.3 metric 100", "throw 198.51.100.0/24 metric 5",
              "198.51.100.0/24 via 192.0.2.4 metric 3000 proto static", "203.0.113.0/24 via 192.0.2.4 metric 7 proto 99"):
        a.ip(f"route add {r} table 1000")
    a.ip("route add 198.51.200.0/24 via 192.0.2.4 metric 2000 proto bird table 1000")

    def snap(what, wait=3.5):
        time.sleep(wait)
        t.rec(what, a.sh(["ip", "-N", "-d", "route", "show", "table", "1000"]))

    d = t.dut(a, CONF)
    snap("装入后(多余的 proto bird 已清)")
    t.cmd(d, "show route")
    a.ip("route del 198.51.100.0/24 metric 2000 table 1000")
    snap("外部删掉一条之后")
    a.ip("route replace 198.18.0.0/24 via 192.0.2.5 metric 2000 proto bird table 1000")
    snap("外部改掉一条之后")
    d.kill()
    lab.wait_until("退出", lambda: d.pid() is None)
    snap("强杀之后", 0.2)
    d.write(CONF.replace("  route 198.18.0.0/24 via 192.0.2.9;\n", ""))
    d.start()
    snap("重启对账之后")
    t.rec("退出码", d.stop(signal.SIGTERM))
    snap("正常退出之后", 0.2)
    t.rec("套接字还在", os.path.exists(d.sock))
