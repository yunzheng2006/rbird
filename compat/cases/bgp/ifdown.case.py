"""接口断开时谁该断(BGP-043):直连会话立即断;多跳会话不跟着断,包括没写 multihop、默认就是多跳的 iBGP。

a 与 b 有两条线。eth0 是 192.0.2.0/29,三个会话的对端地址都在这个网段里;eth1 是绕行的路。
  x   直连 eBGP:对端 192.0.2.2,在 b 的 eth0 上
  m   多跳 eBGP:对端 192.0.2.3,在 b 的 lo 上
  ib  iBGP,不写 multihop:对端 192.0.2.4,在 b 的 lo 上
断两种:自己这头关掉 eth0(邻居没了);对端那头关掉,这头只剩没有载波(只有 check link 看得出)。
多跳的"没断"看三样:一直是 Established、建立时刻没变、断开之后对端新加的路由照样收得到。最后一样证明会话真的通着,不是状态没更新。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link, settle  # noqa: E402

COVERS = ["BGP-043"]
# 只改直连那条:没有载波时不再断,第二种断法必须比得出来
MUTATE = ("hold time 90;", "hold time 90; check link no;")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
DUT = head(1) + f"""debug protocols {{ states, events }};
protocol bgp x {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; hold time 90; {T} ipv4 {{ import all; export none; }}; }}
protocol bgp m {{ local 192.0.2.9 as 64500; neighbor 192.0.2.3 as 64501; multihop; {T} ipv4 {{ import all; export none; }}; }}
protocol bgp ib {{ local 192.0.2.9 as 64500; neighbor 192.0.2.4 as 64500; {T} ipv4 {{ import all; export none; }}; }}
"""
MULTI = ("m", "ib")


def far(nets):
    r = " ".join(f"route 203.0.{n}.0/24 unreachable;" for n in nets)
    return head(2) + f"""protocol static s1 {{ ipv4; {r} }}
protocol bgp x {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import none; export where source = RTS_STATIC; }}; }}
protocol bgp m {{ local 192.0.2.3 as 64501; neighbor 192.0.2.9 as 64500; multihop; {T} ipv4 {{ import none; export where source = RTS_STATIC; }}; }}
protocol bgp ib {{ local 192.0.2.4 as 64500; neighbor 192.0.2.9 as 64500; {T} ipv4 {{ import none; export where source = RTS_STATIC; }}; }}
"""


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/29"], ["192.0.2.2/29"], 1)
    link(a, b, "eth1", "eth1", ["192.0.2.9/30"], ["192.0.2.10/30"], 2)
    b.up("lo", "192.0.2.3/32", "192.0.2.4/32")
    # 没有载波时内核默认照样走那条直连路由,多跳会话就跟着不通,看不出是谁断的
    for i in ("all", "eth0"):
        a.sysctl(f"net.ipv4.conf.{i}.ignore_routes_with_linkdown", 1)
    a.ip("route add 192.0.2.0/29 via 192.0.2.10 metric 500")
    d = t.dut(a, DUT)
    nets = [113]
    p = t.peer(b, far(nets))

    def line(n):
        """[状态, 建立日期, 时刻, Info…]"""
        return d(f"show protocols {n}").text.split("\n")[1].split()[3:]

    up = lambda n: line(n)[3:] == ["Established"]
    has = lambda n, k: f"203.0.{k}.0/24" in d(f"show route protocol {n}").text
    for n in ("x", *MULTI):
        lab.wait_until(f"{n} 建立并收到路由", lambda: up(n) and has(n, 113), 40)
    for n in MULTI:
        t.rec(f"{n} 是不是多跳", re.findall(r"^\s+Session: +(.*)", d(f"show protocols all {n}").text, re.M))

    for k, (what, node) in enumerate((("自己关掉接口", a), ("对端关掉、这头没有载波", b)), 114):
        since = {n: line(n)[1:3] for n in MULTI}
        node.ip("link set eth0 down")
        t0 = time.monotonic()
        settle("直连的断开", lambda: not up("x"), 10)
        took = time.monotonic() - t0
        print(f"{t.impl} {what}:直连会话 {took:.2f} 秒后断开", flush=True)
        t.rec(f"{what}:直连的 2 秒内断开", took < 2)
        t.rec(f"{what}:直连的说明", re.findall(r"Last error: +(.*)", d("show protocols all x").text))
        t.rec(f"{what}:断后直连的路由还在不在", has("x", 113))
        nets.append(k)
        p.write(far(nets))
        p("configure")
        for n in MULTI:
            settle(f"{n} 收到断后新加的路由", lambda: has(n, k), 15)
            t.rec(f"{what}:{n} 还是同一次会话", (up(n), line(n)[1:3] == since[n]))
            t.rec(f"{what}:{n} 收到断后新加的路由", has(n, k))
        node.ip("link set eth0 up")
        if node is a:
            # 接口关掉时内核把它的路由清了,绕行那条在 eth1 上,还在
            lab.wait_until("绕行的路还在", lambda: "192.0.2.10" in a.ip("route show 192.0.2.0/29 metric 500"), 5)
        lab.wait_until("直连的重新建立", lambda: up("x") and has("x", k), 40)
        t.rec(f"{what}:恢复后多跳的还是同一次会话", [line(n)[1:3] == since[n] for n in MULTI])
