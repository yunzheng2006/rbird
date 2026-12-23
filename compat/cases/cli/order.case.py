"""show route 不同前缀的先后:不排序,直接比。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import exits, head  # noqa: E402, F401

COVERS = ["RIB-011"]
MUTATE = ("198.51.100.0/24", "198.51.101.0/24")

R4 = "\n".join(f"  route 198.51.{100 + i}.0/24 unreachable;\n  route 203.0.{i}.{(i * 37) % 256}/32 unreachable;" for i in range(150))
R6 = "\n".join(f"  route 2001:db8:{i:x}::/{48 + i % 17} unreachable;" for i in range(150))
CONF = head() + f"protocol static s4 {{ ipv4;\n{R4}\n}}\nprotocol static s6 {{ ipv6;\n{R6}\n}}\n"


def run(t):
    d = t.dut(t.lab.node("a"), CONF)
    d.wait_route("2001:db8:95::/61", timeout=5) if False else d.wait_route("198.51.249.0/24")
    for c in ("show route", "show route in 198.51.96.0/19", "show route in 2001:db8::/32"):
        t.times(c, d(c).raw)
