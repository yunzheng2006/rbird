"""会话选项叠在一起用:多跳不写跳数、源地址、密码、平滑重启、allow local as、双栈单会话、链路本地、严格绑定、TTL 检查。每条都要真的建立并收发路由,重启后还能再建立。

严格绑定的两条用另一个端口:同一端口上别的会话占着通配地址时,再绑具体地址会冲突,官方也建立不了。"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["SW-014"]
MUTATE = ("allow local as 2;", "allow local as 0;")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
V4, V6 = "ipv4 { import all; export where source = RTS_STATIC; %s };", "ipv6 { import all; export where source = RTS_STATIC; %s };"


def side(me):
    o = "b" if me == "a" else "a"
    m, y = (64500, 64501) if me == "a" else (64501, 64500)
    s = "" if me == "a" else "passive;"
    n = {"a": 1, "b": 2}
    lo = lambda w, k: f"198.18.255.{k}{n[w]}"
    ll = lambda w: f"fe80::ff:fe00:10{n[w]}"
    v6 = lambda w: f"2001:db8:1::{n[w]}"
    return f"""
protocol bgp far {{ {s} neighbor {lo(o, 1)} as {y}; local as {m}; source address {lo(me, 1)}; multihop; password "one two"; graceful restart yes; allow local as 2; {T} {V4 % ""} {V6 % f"next hop address {v6(me)};"} }}
protocol bgp far3 {{ {s} local {lo(me, 2)} port 1180 as {m}; neighbor {lo(o, 2)} port 1180 as {y}; multihop 3; strict bind; long lived graceful restart; add paths; {T} {V4 % "add paths; next hop self;"} }}
protocol bgp ll {{ {s} local {ll(me)} as {m}; neighbor {ll(o)}%eth0 as {y}; password "three"; graceful restart; {T} {V4 % "extended next hop;"} {V6 % ""} }}
protocol bgp near {{ {s} local {v6(me)} port 1180 as {m}; neighbor {v6(o)} port 1180 as {y}; interface "eth0"; strict bind; ttl security; password "four"; enforce first as; allow local as; {T} {V6 % "next hop self;"} {V4 % f"next hop address 192.0.2.{n[me]};"} }}
protocol bgp inner {{ {s} local {lo(me, 3)} as 64500; neighbor {lo(o, 3)} as 64500; {"rr client;" if me == "a" else ""} multihop 5; graceful restart yes; password "five"; {T} {V4 % "next hop self; extended next hop; import limit 50 action restart;"} {V6 % f"next hop address {v6(me)};"} }}
""".replace("add paths; connect", "connect")


NAMES = ("far", "far3", "ll", "near", "inner")


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30", "2001:db8:1::1/64"], ["192.0.2.2/30", "2001:db8:1::2/64"])
    for n, k in ((a, 1), (b, 2)):
        n.dummy("dum0", *(f"198.18.255.{x}{k}/32" for x in (1, 2, 3)))
        for x in (1, 2, 3):
            n.ip(f"route add 198.18.255.{x}{3 - k}/32 via 192.0.2.{3 - k}")
    st = lambda n4, n6: f"protocol static s4 {{ ipv4; route {n4} unreachable; route {n4.replace('.0/24', '.0/25')} unreachable {{ bgp_path.prepend(64500); }}; }}\nprotocol static s6 {{ ipv6; route {n6} unreachable; }}\n"
    d = t.dut(a, head(1) + st("198.51.100.0/24", "2001:db8:a::/48") + side("a"))
    p = t.peer(b, head(2) + st("203.0.113.0/24", "2001:db8:b::/48") + side("b"))
    est = lambda n: "Established" in d(f"show protocols {n}").text

    def snap(w):
        for n in NAMES:
            lab.wait_until(f"{w}:{n} 建立", lambda: est(n), 60)
        time.sleep(2.5)
        for n in NAMES:
            t.routes(f"{w}:{n} 收到", d(f"show route all protocol {n}").raw)
            t.routes(f"{w}:{n} 对端收到", p(f"show route all protocol {n}").raw)
            keep = [x for x in d(f"show protocols all {n}").raw.split("\n") if not any(y in x for y in ("timer", "pdates:", "ithdraws:", "messages"))]
            t.times(f"{w}:{n} 详情", "\n".join(keep))

    snap("开始")
    # 逐条重启:先后固定,非最优路由的次序才可比
    for n in NAMES:
        d(f"restart {n}")
        time.sleep(1)
        lab.wait_until(f"重启后 {n}", lambda: est(n), 60)
        time.sleep(1)
    snap("重启后")
