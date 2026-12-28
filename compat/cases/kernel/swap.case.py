"""换程序:官方 bird → 被测 → 官方 bird,同一份配置。正常停再起、强杀再起各一遍:内核路由最后一致、不残留;强杀换过去时没变的路由不断。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link, wait_from  # noqa: E402

EMPTY_OK = {
    "正常停,官方换成被测:停着时内核": "正常停要把自己写的清掉",
    "正常停,被测换回官方:停着时内核": "正常停要把自己写的清掉",
    "强杀,官方换成被测:静态路由被删过吗": "没变的路由换过去时不许删",
    "强杀,被测换回官方:静态路由被删过吗": "没变的路由换过去时不许删",
    "最后都停掉:不残留": "都停了就该是空的",
    "别人写的还在": "路由在,只有标志位 flags 一栏是空的",
}
COVERS = ["KRN-018", "KRN-009"]
MUTATE = ("metric 640;", "metric 641;")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
CONF = head(1) + f"""
protocol direct {{ ipv4; ipv6; }}
protocol static s4 {{ ipv4; route 198.18.1.0/24 via 192.0.2.2; route 198.18.2.0/24 blackhole; route 198.18.3.0/24 via 192.0.2.2 via 192.0.2.3 weight 2; route 198.18.4.0/24 via 192.0.2.2 {{ krt_prefsrc = 192.0.2.1; }}; }}
protocol static s6 {{ ipv6; route 2001:db8:1::/48 via 2001:db8::2; route 2001:db8:2::/48 unreachable; }}
protocol kernel k4 {{ ipv4 {{ export where source != RTS_DEVICE; }}; kernel table 3100; metric 640; scan time 5; }}
protocol kernel k6 {{ ipv6 {{ export where source != RTS_DEVICE; }}; kernel table 3100; metric 640; scan time 5; }}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import all; export none; }}; }}
"""
PEER = head(2) + f"""protocol static s {{ ipv4; route 203.0.113.0/24 unreachable; route 203.0.113.128/25 unreachable; }}
protocol bgp d {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import none; export all; }}; }}
"""


def run(t):
    import lab
    import routemon

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24", "2001:db8::1/64"], ["192.0.2.2/24", "192.0.2.3/24", "2001:db8::2/64"])
    t.peer(b, PEER)
    mine = t.dut(a, CONF, name="mine", start=False)
    ref = a.daemon("bird", CONF, name="ref", start=False)
    kern = lambda: a.routes(3100)

    def up(d):
        d.start()
        wait_from(d, "up", "203.0.113.128/25")
        lab.wait_until("写完", lambda: "203.0.113.128" in kern() and "198.18.4.0" in kern() and "2001:db8:2::" in kern(), 20)
        time.sleep(6)  # 至少再扫描一次

    up(ref)
    t.rec("官方起来后的内核", kern())
    t.rec("别人写的路由不动", a.ip("route add 198.18.99.0/24 via 192.0.2.9 table 3100 proto static") or "加上")
    # 正常停再换
    for w, x, y in (("官方换成被测", ref, mine), ("被测换回官方", mine, ref)):
        x.stop()
        t.rec(f"正常停,{w}:停着时内核", kern())
        up(y)
        t.rec(f"正常停,{w}:起来后内核", kern())
    # 强杀再换:停着时路由都在;新程序对账,没变的不许断(v4)
    for w, x, y in (("官方换成被测", ref, mine), ("被测换回官方", mine, ref)):
        before = kern()
        m = routemon.Mon(a)
        x.kill()
        lab.wait_until("没了", lambda: x.pid() is None)
        t.rec(f"强杀,{w}:停着时内核不变", kern() == before)
        up(y)
        gone = sorted(n for n in m.stop().gone(table=3100) if n.startswith("198.18."))
        t.rec(f"强杀,{w}:静态路由被删过吗", gone)
        t.rec(f"强杀,{w}:起来后内核", kern())
    ref.stop()
    t.rec("最后都停掉:不残留", kern())
    t.rec("别人写的还在", a.routes(3100, "static"))
