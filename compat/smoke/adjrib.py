"""导入表与导出表:两张表的内容、改过滤器后从表里重放(不向对端要路由)、撤销、会话断开后清空。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cases"))
from common import counters, first_feed, head, link  # noqa: E402

MUTATE = ("import table;", "")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
F = "filter imp { if net ~ [ 198.51.100.0/24+ ] then reject; bgp_local_pref = 150; accept; }"
DUT = head(1) + F + f"""
protocol static own {{ ipv4; route 203.0.113.0/24 unreachable; }}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; enable route refresh off; {T}
  ipv4 {{ import table; export table; import filter imp; export where source = RTS_STATIC; }}; }}
"""
PEER = head(2) + f"""
protocol static s {{ ipv4; route 198.51.100.0/25 unreachable; route 198.51.101.0/24 unreachable; }}
protocol bgp d {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; passive; enable route refresh off; {T}
  ipv4 {{ import all; export where source = RTS_STATIC; }}; }}
"""


def run(t):
    from lab import wait_until

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    d, p = t.dut(a, DUT), t.peer(b, PEER)
    est = lambda: "Established" in d("show protocols up").text

    was = {}

    def look(what):
        t.rec("步骤", what)
        for c in ("show route all protocol up", "show route all import table up.ipv4", "show route all export table up.ipv4",
                  "show route count import table up.ipv4", "show route import table up.ipv4 198.51.100.0/25", "show route filtered"):
            t.cmd(d, c)
        # 被拒的路由再来一次:官方表里还留着没回收的空前缀时多记一次“忽略的撤销”,早晚由回收时机定,不比这一格
        x = re.sub(r"(Import withdraws: +\d+ +\d+ +--- +)\d+", r"\1?", d("show protocols all up").raw)
        # 首次下发途中导出的累计次数可以不同(CMD-029):遮掉累计,改比每一步之间的增量
        t.times("协议", first_feed(x))
        now = counters(d, ["up"])
        if was:
            t.rec("计数增量", "\n".join(" ".join(k) + ": " + " ".join(b if b == "---" else str(int(b) - int(a)) for a, b in zip(was[k], now[k])) for k in now if k in was and "Import withdraws" not in k))
        was.update(now)

    wait_until("建立", lambda: est() and "198.51.101.0/24" in d("show route protocol up").text and "203.0.113.0/24" in p("show route").text, 30)
    look("建立")
    # 路由刷新关着:只有从导入表重放才能看到新结果
    d.write(DUT.replace("198.51.100.0/24+", "198.51.101.0/24+").replace("= 150", "= 170"))
    t.cmd(d, "configure")
    wait_until("重放", lambda: "198.51.100.0/25" in d("show route protocol up").text, 10)
    time.sleep(1)
    look("改导入过滤器")
    t.cmd(d, "reload in up")
    t.cmd(d, "reload out up")
    time.sleep(1)
    look("重放导入与导出")
    p.write(PEER.replace("route 198.51.100.0/25 unreachable;", ""))
    p("configure")
    wait_until("撤销", lambda: "198.51.100.0/25" not in d("show route import table up.ipv4").text, 10)
    look("对端撤销一条")
    p("disable d")
    wait_until("断开", lambda: not est(), 10)
    time.sleep(1)
    t.cmd(d, "show route import table up.ipv4")
    t.cmd(d, "show route export table up.ipv4")
    t.cmd(d, "show route protocol up")
    p("enable d")
    wait_until("重建", lambda: est() and "198.51.101.0/24" in d("show route import table up.ipv4").text, 30)
    time.sleep(1)
    t.cmd(d, "show route import table up.ipv4")
    t.cmd(d, "show route export table up.ipv4")
