"""本机静态:/32 物理口上裸 via 不生效且没有提示,带接口 onlink 才生效;
反射器自己的本机静态成为最优且被拒绝导出后,客户端上该前缀消失。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link, wait_from  # noqa: E402

COVERS = ["SW-006", "CMD-050"]
MUTATE = ("preference 245", "preference 90")
EMPTY_OK = {
    "n1 不再导出本机静态:n2 内核": "只剩网段那一条,整行被当成一个字典,里头的 flags 本来就是空的;这一步看的是该前缀从客户端消失",
    "n2 日志里没有提示": "裸 via 不生效时官方什么也不写,记的就是没有",
}

EP = "198.51.100.7/32"
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"


def n2(pin):
    return head(2) + f"""
protocol direct {{ ipv4; }}
protocol static pin_v4 {{ ipv4 {{ preference 245; }}; route {EP} via {pin}; }}
protocol kernel k {{ kernel table 3100; metric 640; scan time 600; ipv4 {{ import none; export where source != RTS_DEVICE; }}; }}
protocol bgp int_n1 {{ local 192.0.2.6 as 64500; neighbor 192.0.2.5 as 64500; {T} ipv4 {{ import all; export none; }}; }}
"""


def n1(guard, pin=True):
    g = 'if proto ~ "pin_*" then reject;' if guard else ""
    return head(1) + f"""
protocol direct {{ ipv4; }}
protocol static pin_v4 {{ {"" if pin else "disabled;"} ipv4 {{ preference 245; }}; route {EP} via 192.0.2.10; }}
protocol bgp n2 {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64500; rr client; {T} ipv4 {{ import all; export filter {{ {g} bgp_large_community.add((64500, 21, 1)); accept; }}; }}; }}
protocol bgp n3 {{ local 192.0.2.9 as 64500; neighbor 192.0.2.10 as 64500; rr client; {T} ipv4 {{ import all; export none; }}; }}
"""


def run(t):
    import time
    a, b, c = (t.lab.node(x) for x in ("n1", "n2", "n3"))
    link(a, b, "tun2", "tun1", ["192.0.2.5/30"], ["192.0.2.6/30"], 1)
    link(a, c, "tun3", "tun1", ["192.0.2.9/30"], ["192.0.2.10/30"], 2)
    # 物理口是 /32,网关不在任何接口网段内
    b.dummy("eth0", "203.0.113.2/32")
    p3 = t.peer(c, head(3) + f"protocol static s {{ ipv4; route {EP} unreachable; }}\nprotocol bgp n1 {{ local 192.0.2.10 as 64500; neighbor 192.0.2.9 as 64500; {T} ipv4 {{ import all; export where source = RTS_STATIC; next hop self; }}; }}\n")
    d1 = t.dut(a, n1(False))
    d2 = t.dut(b, n2("203.0.113.1"))
    wait_from(d2, "int_n1", EP)
    wait_from(d1, "n3", EP)

    def snap(w):
        time.sleep(1.5)
        for name, d in (("n1", d1), ("n2", d2)):
            t.routes(f"{w}:{name}", d(f"show route {EP} all").raw)
            t.times(f"{w}:{name} 静态", d("show static pin_v4").raw)
        t.rec(w + ":n2 协议", d2("show protocols pin_v4").text.split("\n")[1].split()[3])
        t.rec(w + ":n2 内核", b.routes(3100))

    snap("裸 via:不生效")
    d1.write(n1(True))
    d1("configure")
    snap("n1 不再导出本机静态")
    d2.write(n2("203.0.113.1%eth0 onlink"))
    d2("configure")
    snap("带接口 onlink")
    d1.write(n1(True, pin=False))
    d1("configure")
    snap("n1 没有本机静态:反射 n3 的")
    t.times("n2 日志里没有提示", "\n".join(x for x in d2.log().split("\n") if "pin_v4" in x))
    del p3
