"""故障:对端静默消失(hold time 到期)、接口断开与恢复、改地址、删掉接口再建同名、本机崩溃后重起。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link, wait_from  # noqa: E402

COVERS = ["EXC-002", "EXC-004"]
MUTATE = ("kernel table 3100;", "kernel table 3100; metric 77;")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
DUT = head(1) + f"""debug protocols {{ states }};
protocol kernel k4 {{ ipv4 {{ export where proto = "up"; }}; kernel table 3100; }}
protocol static s1 {{ ipv4; route 203.0.113.0/24 unreachable; }}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; hold time 6; {T} ipv4 {{ import all; export where proto = "s1"; }}; }}
"""
PEER = head(2) + f"""protocol static s1 {{ ipv4; route 198.51.100.0/24 unreachable; route 198.51.101.0/24 unreachable; }}
protocol bgp d {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; hold time 6; {T} ipv4 {{ import all; export all; }}; }}
"""


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    d, p = t.dut(a, DUT), t.peer(b, PEER)
    kern = lambda: a.routes(3100)

    def settled(w):
        wait_from(d, "up", "198.51.101.0/24")
        p.wait_route("203.0.113.0/24")
        lab.wait_until("内核", lambda: "198.51.101" in kern())
        t.routes(w + ":路由", d("show route all protocol up").raw)
        t.rec(w + ":内核", kern())

    def gone(w, timeout=20):
        lab.wait_until(w, lambda: "Established" not in d("show protocols up").text, timeout)
        lab.wait_until("内核撤掉", lambda: "198.51.10" not in kern())

    def errors(size):
        return "\n".join(re.sub(r"^\S+ \S+ ", "", x) for x in d.log()[size:].split("\n") if re.search(r"<(RMT|ERR|WARN|INFO)> up", x))

    settled("初始")
    # 静默消失:两边都丢包
    size, t0 = len(d.log()), time.monotonic()
    b.sh(["sh", "-c", "nft add table inet x; nft 'add chain inet x i { type filter hook input priority 0; policy drop; }'; nft 'add chain inet x o { type filter hook output priority 0; policy drop; }'"])
    gone("保持时间到期")
    dt = time.monotonic() - t0
    t.rec("到期用时在 3 到 9 秒之间", 3 <= dt <= 9)
    t.rec("到期:日志", errors(size))
    t.times("到期:最近错误", "\n".join(x for x in d("show protocols all up").raw.split("\n") if "Last error" in x))
    b.sh(["nft", "delete", "table", "inet", "x"])
    settled("丢包恢复")
    # 接口断开再恢复
    a.ip("link set eth0 down")
    gone("接口断开")
    a.ip("link set eth0 up")
    settled("接口恢复")
    # 本机地址没了再加回来
    a.ip("addr del 192.0.2.1/30 dev eth0")
    gone("地址删掉")
    a.ip("addr add 192.0.2.1/30 dev eth0")
    settled("地址加回")
    # 删掉接口再建同名:接口编号变了
    a.ip("link del eth0")
    gone("接口删掉")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"], 2)
    settled("同名接口重建")
    # 本机崩溃:内核路由留着,重起后对账,最终一致
    before = kern()
    d.kill()
    lab.wait_until("没了", lambda: d.pid() is None)
    t.rec("崩溃后内核路由不变", kern() == before)
    d.start()
    settled("崩溃重起")
    t.rec("重起后与崩溃前相同", kern() == before)
