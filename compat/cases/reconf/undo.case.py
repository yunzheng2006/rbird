"""configure check / timeout / confirm / undo / status 的应答与时序。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import exits, head  # noqa: E402, F401

COVERS = ["CMD-060", "CMD-061", "CMD-062", "CMD-063", "CMD-064", "CMD-065", "CMD-066", "RCF-006", "RCF-014", "LOG-003"]
MUTATE = ("198.51.100.0/24", "198.51.99.0/24")

A = head() + "protocol static s1 { ipv4; route 198.51.100.0/24 unreachable; }\n"
B = A.replace("unreachable; }", "unreachable; route 203.0.113.0/24 blackhole; }")
BAD = A.replace("route 198", "rout 198")


def run(t):
    import lab
    d = t.dut(t.lab.node("a"), A)
    d.wait_route("198.51.100.0/24")
    d.write(B, "b.conf")
    d.write(BAD, "bad.conf")
    route = ("show", "route")
    exits(t, d, ("configure", "check", f'"{d.dir}/b.conf"'), ("configure", "check", f'"{d.dir}/bad.conf"'),
          ("configure", "check", f'"{d.dir}/none.conf"'), route, ("configure", f'"{d.dir}/bad.conf"'), route,
          ("configure", "confirm"), ("configure", "undo"))
    exits(t, d, ("configure", f'"{d.dir}/b.conf"'), route, ("configure", "undo"), route, ("configure", "undo"))
    exits(t, d, ("configure", f'"{d.dir}/b.conf"', "timeout", "2"), ("configure", "status"), route)
    lab.wait_until("超时回退", lambda: d("show route 203.0.113.0/24").code == 8001, 6)
    exits(t, d, route, ("configure", "status"), ("configure", "timeout", "60"), ("configure", "confirm"), ("configure", "status"),
          ("configure", "timeout"), ("configure", "undo"), ("configure", "soft"), ("configure", "soft", f'"{d.dir}/b.conf"', "timeout", "30"), route)
    t.times("日志", d.log())
