"""`stub router yes;`:别人不再穿过它,自己的网段仍可达。

b–c 直连写成 100,平时 b 到 c 经 a(10+20)更近;a 成为 stub router 后必须改走直连。
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from ospfnet import *  # noqa: E402, F403
from ospfcap import must  # noqa: E402

COVERS = ["OSPF-006"]
BREAKS = [
    ("stub router:点到点链路度量", "stub router yes;", ""),
    ("stub router:b 到 c", "stub router yes;", ""),
    ("stub router:b 到 a 的 loopback", "stubnet 198.18.255.1/32 { cost 10; };", ""),
]
MUTATE = ("cost 20;", "cost 21;")


def dut(extra=""):
    return head(1) + KERN + ospf("a", {"to-b": PTP.format(10), "to-c": PTP.format(20)}, extra=extra)


def run(t):
    ns = build(t)
    b = t.peer(ns["b"], head(2) + ospf("b", {"to-a": PTP.format(10), "to-c": PTP.format(100)}))
    c = t.peer(ns["c"], head(3) + ospf("c", {"to-a": PTP.format(20), "to-b": PTP.format(100)}))
    d = t.dut(ns["a"], dut())

    def way(net):
        r = b(f"show route {net}").text
        dev, cost = re.search(r"\bon (\S+)", r), re.search(r"\(150/(\d+)\)", r)
        return f"{dev[1]} {cost[1]}" if dev and cost else "无"

    def look(w, metrics, to_c):
        mine = re.search(r"^\trouter 192\.0\.2\.1\n((?:\t\t.*\n)+)", d("show ospf state core4").text, re.M)[1]
        must(t, w + ":点到点链路度量", [int(x) for x in re.findall(r"\trouter \S+ metric (\d+)", mine)], metrics)
        t.rec(w + ":a 自己的一段", mine)
        must(t, w + ":b 到 c", way(LO4["c"] + "/32"), to_c)
        must(t, w + ":b 到 a 的 loopback", way(LO4["a"] + "/32"), "to-a 20")
        t.rec(w + ":v3 b 到 c", way(LO6["c"] + "/128"))

    up = lambda: all(full(q, i, 2) for q in (d, b, c) for i in ("core4", "core6"))
    settle(t, d, "收敛", up)
    look("平时", [10, 20], "to-a 40")
    d.write(dut("stub router yes;"))
    t.rec("应答", d("configure").raw.replace(d.dir, "<目录>"))
    settle(t, d, "stub router 收敛", lambda: up() and "metric 65535" in d("show ospf state core4").text or t.mutate and up(), quiet=10)
    look("stub router", [65535, 65535], "to-c 110")
