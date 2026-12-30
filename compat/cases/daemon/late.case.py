"""先起进程,接口、地址、对端之后才出现:都自己生效,不用重启。启动后没对完账之前不动内核里原有的。"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link, wait_from  # noqa: E402

COVERS = ["LIFE-016"]
MUTATE = ("import all;", "import where net.len = 32;")
EMPTY_OK = {"什么都没有:内核": "这条内核路由没有附加标志,flags 是空表;目的、类型、metric 都量到了"}
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
CONF = head(1) + f"""
protocol direct {{ ipv4; ipv6; interface "eth*", "dum*"; }}
protocol static s {{ ipv4; route 198.18.1.0/24 via 192.0.2.2; route 198.18.2.0/24 via "dum0"; route 198.18.3.0/24 via 203.0.113.1%dum0 onlink; route 198.18.4.0/24 recursive 192.0.2.2; }}
protocol static s6 {{ ipv6; route 2001:db8:1::/48 via 2001:db8::2; route 2001:db8:2::/48 via fe80::1%dum0; }}
protocol kernel k4 {{ ipv4 {{ export where source != RTS_DEVICE; }}; kernel table 3100; scan time 600; }}
protocol kernel k6 {{ ipv6 {{ export where source != RTS_DEVICE; }}; kernel table 3100; scan time 600; }}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import all; export where source = RTS_STATIC; }}; }}
protocol bgp any1 {{ local as 64500; neighbor 192.0.2.6 as 64502; {T} ipv4 {{ import all; export none; }}; }}
"""


def run(t):
    import lab

    a, b, c = (t.lab.node(x) for x in "abc")
    t.peer(b, head(2) + f"protocol static s {{ ipv4; route 203.0.113.0/24 unreachable; }}\nprotocol bgp d {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import all; export where source = RTS_STATIC; }}; }}\n")
    t.peer(c, head(3) + f"protocol static s {{ ipv4; route 203.0.114.0/24 unreachable; }}\nprotocol bgp d {{ local as 64502; neighbor 192.0.2.5 as 64500; {T} ipv4 {{ import all; export where source = RTS_STATIC; }}; }}\n")
    d = t.dut(a, CONF)
    time.sleep(3)

    def snap(w):
        time.sleep(2)
        t.routes(w + ":路由", d("show route").raw)
        t.rec(w + ":内核", a.routes(3100))
        t.rec(w + ":协议", "\n".join(" ".join(x.split()[:4]) for x in d("show protocols").text.split("\n")[1:] if x.split() and x.split()[0] not in ("up", "any1")))

    snap("什么都没有")
    a.dummy("dum0", "198.18.5.1/24")
    snap("dum0 出现")
    link(a, b, "eth0", "eth0", [], ["192.0.2.2/30", "2001:db8::2/64"], 1)
    snap("eth0 出现,还没有地址")
    a.ip("addr add 192.0.2.1/30 dev eth0")
    a.ip("addr add 2001:db8::1/64 dev eth0 nodad")
    wait_from(d, "up", "203.0.113.0/24", 40)
    snap("地址配上")
    link(a, c, "eth1", "eth0", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)
    wait_from(d, "any1", "203.0.114.0/24", 40)
    snap("第二条线")
