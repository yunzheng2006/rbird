"""两个协议连同一个对端:先起来的占着,后一个等它停下才接手;中途改配置删掉占着的那个也一样。"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cases"))
from common import first_feed, growth, head, link  # noqa: E402

MUTATE = ("neighbor 192.0.2.2 as 64501; # b", "neighbor 192.0.2.3 as 64501;")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
B = "protocol bgp {0} {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; # {0}\n " + T.replace("{", "{{") + " ipv4 {{ import all; export none; }}; }}\n"
DUT = head(1) + "debug protocols { states };\n" + B.format("a") + B.format("b")
PEER = head(2) + f"""
protocol static s {{ ipv4; route 198.51.100.0/24 unreachable; }}
protocol bgp d {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; passive; {T} ipv4 {{ import all; export all; }}; }}
"""


def run(t):
    from lab import wait_until

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    d = t.dut(a, DUT)
    p = t.peer(b, PEER)
    est = lambda n: "Established" in d(f"show protocols {n}").text

    def look(what, n):
        wait_until(what, lambda: est(n) and "198.51.100.0/24" in d("show route").text, 30)
        time.sleep(1.5)
        t.rec("步骤", what)
        t.cmd(d, "show protocols")
        for n in "ab":
            # 会话刚建立时,收进来的那条与首次下发谁先谁后不定,首轮的导出累计不比
            t.times(f"show protocols all {n}", first_feed(d(f"show protocols all {n}").raw))
        t.cmd(d, "show route")

    look("a 先起来", "a")
    t.cmd(d, "disable a")
    look("停 a,b 接手", "b")
    t.cmd(d, "enable a")
    look("a 再启用,等着", "b")
    # 稳定之后的增量必须一致
    growth(t, d, "ab", [("对端撤掉", lambda: p("disable s")), ("对端再宣告", lambda: p("enable s")), ("重新导入", lambda: d("reload in b"))])
    d.write(DUT.replace(B.format("b"), ""))
    t.cmd(d, "configure")
    wait_until("a 接手", lambda: est("a") and "198.51.100.0/24" in d("show route").text, 30)
    time.sleep(1.5)
    t.cmd(d, "show protocols")
    t.cmd(d, "show route")
