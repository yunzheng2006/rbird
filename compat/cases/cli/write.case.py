"""enable / disable / restart / reload 的应答,以及对路由与内核的影响。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import exits, head  # noqa: E402, F401

COVERS = ["CMD-067", "CMD-068", "CMD-069", "CMD-070", "CMD-071", "LOG-004", "RCF-013"]
MUTATE = ("cond4_2 {", "condx4_2 {")
EMPTY_OK = {"内核 1 条": "剩下的这条内核路由没有附加标志,flags 是空表;条数、目的、类型都量到了"}

CONF = head() + """
ipv4 table peer4;
protocol static cond4_1 { ipv4; route 198.51.100.0/24 unreachable; }
protocol static cond4_2 { ipv4; route 203.0.113.0/24 unreachable; }
protocol static other { ipv4; route 198.18.0.0/24 unreachable; }
protocol pipe p1 { table master4; peer table peer4; import none; export all; }
protocol kernel k4 { kernel table 3100; scan time 600; metric 640; ipv4 { export all; }; }
protocol bgp idle1 { local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; ipv4 { import all; export all; }; }
"""


def run(t):
    a = t.lab.node("a")
    a.dummy("eth0", "192.0.2.1/24")
    d = t.dut(a, CONF)

    def kernel(n):
        import lab
        lab.wait_until(f"内核 {n} 条", lambda: len(a.routes(3100).splitlines()) == n)
        t.rec(f"内核 {n} 条", a.routes(3100))

    kernel(3)
    exits(t, d, ("disable", '"cond4_*"'), ("disable", '"cond4_*"'))
    kernel(1)
    t.cmd(d, "show route table all")
    t.cmd(d, "show protocols")
    exits(t, d, ("enable", '"cond4_*"'), ("enable", '"cond4_*"'))
    kernel(3)
    exits(t, d, ("disable", '"none_*"'), ("disable", "nosuch"), ("disable", "other"))
    kernel(2)
    exits(t, d, ("configure",))
    kernel(3)
    t.cmd(d, "show protocols other")
    exits(t, d, ("restart", "other"), ("reload", "in", "idle1"), ("reload", "in", "other"), ("reload", "out", "k4"),
          ("reload", '"cond4_*"'), ("reload", "all"))
    t.times("日志", d.log())
