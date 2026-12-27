"""内核协议写了 `persist`:正常退出(`down`、SIGTERM 各一次)之后,自己写的路由一条不少,停的途中也一条没删过;再起来以后与官方逐条相同(KRN-007)。

没写 persist 时要全部清掉,那一半在 kernel/foreign。这里有静态的,也有 BGP 学来的:停的时候会话先断、路由从表里撤掉,
这些撤销不许写进内核。v4、v6 都有。另有一条别人写的,自始至终不许动。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import every, head, link, wait_from  # noqa: E402

COVERS = ["KRN-007"]
MUTATE = ("persist; ", "")
EMPTY_OK = {
    "down:退出码": "正常退出就是 0", "SIGTERM:退出码": "正常退出就是 0",
    "down:停的途中删过的": "要的就是一条没删;停之前九条都在旁听的那张表里,另有一项核对", "SIGTERM:停的途中删过的": "同上",
    "别人写的还在": "有内容,里头的 flags 本来就是空的", "日志里的告警": "正常起停没有告警",
}
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
CONF = head(1) + f"""protocol static s4 {{ ipv4; route 198.18.1.0/24 via 192.0.2.2; route 198.18.2.0/24 blackhole; route 198.18.3.0/24 via 192.0.2.2 via 192.0.2.3; }}
protocol static s6 {{ ipv6; route 2001:db8:1::/48 via 2001:db8::2; route 2001:db8:2::/48 unreachable; }}
protocol kernel k4 {{ persist; kernel table 3100; metric 640; scan time 3; ipv4 {{ export where source != RTS_DEVICE; }}; }}
protocol kernel k6 {{ persist; kernel table 3100; metric 640; scan time 3; ipv6 {{ export where source != RTS_DEVICE; }}; }}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import all; export none; }}; ipv6 {{ import all; export none; }}; }}
"""
PEER = head(2) + f"""protocol static p4 {{ ipv4; route 203.0.113.0/25 unreachable; route 203.0.113.128/25 unreachable; }}
protocol static p6 {{ ipv6; route 2001:db8:a::/48 unreachable; route 2001:db8:b::/48 unreachable; }}
protocol bgp d {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T}
  ipv4 {{ import none; export all; next hop self; }}; ipv6 {{ import none; export all; next hop self; }}; }}
"""
# 该在内核里的,静态的、BGP 的各一半多
WANT = ["198.18.1.0/24", "198.18.2.0/24", "198.18.3.0/24", "203.0.113.0/25", "203.0.113.128/25", "2001:db8:1::/48", "2001:db8:2::/48", "2001:db8:a::/48", "2001:db8:b::/48"]


def run(t):
    import lab
    import routemon

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24", "2001:db8::1/64"], ["192.0.2.2/24", "192.0.2.3/24", "2001:db8::2/64"])
    a.ip("route add 198.18.99.0/24 via 192.0.2.9 table 3100 proto static")
    d = t.dut(a, CONF)
    t.peer(b, PEER)
    kern = lambda: a.routes(3100)

    def ready(w):
        wait_from(d, "up", "203.0.113.128/25", 40)
        wait_from(d, "up", "2001:db8:b::/48", 40)
        lab.wait_until("写齐", lambda: every(WANT, lambda x: f'"{x}"' in kern(), len(WANT)), 20)
        time.sleep(4)  # 至少再扫描一次
        t.rec(w + ":内核", kern())
        t.routes(w + ":路由表", d("show route all").raw)

    ready("起来")
    for how, stop in (("down", lambda: d("down")), ("SIGTERM", lambda: d.signal(15))):
        whole, mon = kern(), routemon.Mon(a)
        stop()
        lab.wait_until(f"{how}:退出", lambda: d.pid() is None, 20)
        time.sleep(1)
        r = mon.stop()  # 听漏了,或与前后两张整表对不上,都会抛
        t.rec(f"{how}:退出码", d.rc())
        t.rec(f"{how}:停的途中删过的", sorted(r.gone(table=3100)))
        # 停之前这九条真的在听到的那张表里,"没删过"才作数
        had = {k[2] for k in r.before if k[1] == 3100}
        t.rec(f"{how}:停之前都在", every(WANT, lambda x: x in had, len(WANT)))
        t.rec(f"{how}:停着时与停之前相同", kern() == whole)
        t.rec(f"{how}:停着时内核", kern())
        d.start()
        ready(f"{how} 之后再起来")
    t.rec("别人写的还在", a.routes(3100, "static"))
    t.rec("日志里的告警", "\n".join(sorted({re.sub(r"^\S+ \S+ ", "", x) for x in d.log().split("\n") if re.search("<(WARN|ERR|BUG)>", x)})))
