"""协议名、表名恰好是命令里的关键字时:命令按名字认,原来的关键字用法随之失效。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["CMD-085"]
MUTATE = ("198.18.1.0/24", "198.18.2.0/24")
CONF = head() + """ipv4 table count;
protocol static off { ipv4; route 198.18.1.0/24 unreachable; }
protocol static table1 { ipv4 { table count; }; route 198.18.3.0/24 unreachable; }
protocol static primary { ipv4; route 198.18.4.0/24 unreachable; }
"""


def run(t):
    d = t.dut(t.lab.node("a"), CONF)
    for c in ("show protocols off", "show protocols all off", "show route protocol off", "show route table count", "show route count", "show route primary", "show route protocol primary", "show route protocol primary primary",
              "disable off", "enable off", "restart off", "debug off all", "debug off off", "echo off", "echo all", "configure check"):
        t.cmd(d, c)
