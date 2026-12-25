"""开了 packets 调试时收发 UPDATE 各写一行,全部会话合起来每秒 1 条、最多攒 5 条,被限的头一条写成 `...`。

两条会话,一口气各收发 8 条 UPDATE(属性各不相同,并不成一条);只比总数,落在哪条会话上取决于先后。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import every, head, link, wait_from  # noqa: E402

COVERS = ["CMD-073"]
MUTATE = ("debug protocols { packets };", "debug protocols { states };")
EMPTY_OK = {
    "只发*": "只发不收时 Got UPDATE 为 0、单条不触发限流,含 0 是正确的",
    "只收*": "只收不发时 Sending UPDATE 为 0、单条不触发限流,含 0 是正确的",
    "一口气发*": "只发不收时 Got UPDATE 为 0 是正确的",
    "一口气收*": "只收不发时 Sending UPDATE 为 0 是正确的",
}
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"


def routes(net, ks):
    """每条带不同的团体,各占一条 UPDATE。"""
    return "".join(f"route {net}.{k}.0/24 unreachable {{ bgp_community.add((64500, {k})); }}; " for k in ks)


def dut(ks):
    s = lambda n, a, asn: f"protocol bgp {n} {{ local 192.0.2.{a} as 64500; neighbor 192.0.2.{a + 1} as {asn}; {T} ipv4 {{ import all; export where proto = \"own\"; }}; }}\n"
    return head() + f"debug protocols {{ packets }};\nprotocol static own {{ ipv4; {routes('10.1', ks)} }}\n" + s("x1", 1, 64501) + s("x2", 5, 64502)


def peer(n, a, ks):
    return head(n) + f"""protocol static s {{ ipv4; {routes(f"10.{n}", ks)} }}
protocol bgp p {{ local 192.0.2.{a} as {64499 + n}; neighbor 192.0.2.{a - 1} as 64500; {T} ipv4 {{ import all; export where source = RTS_STATIC; }}; }}
"""


def run(t):
    import lab
    a, b, c = (t.lab.node(x) for x in "abc")
    link(a, b, "e1", "e1", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
    link(a, c, "e2", "e2", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)
    d = t.dut(a, dut([0]))
    pb, pc = t.peer(b, peer(2, 2, [0])), t.peer(c, peer(3, 6, [0]))
    wait_from(d, "x1", "10.2.0.0/24")
    wait_from(d, "x2", "10.3.0.0/24")
    lab.wait_until("两边都收到", lambda: all("10.1.0.0/24" in p("show route protocol p").text for p in (pb, pc)))

    def count(what, act, done):
        time.sleep(7)  # 两个桶都攒满
        n = len(d.log())
        act()
        lab.wait_until(what, done)
        time.sleep(0.3)
        rows = [re.sub(r"^\S+ \S+ ", "", x) for x in d.log()[n:].split("\n")]
        k = {w: sum(x.endswith(f": {w}") for x in rows) for w in ("Sending UPDATE", "Got UPDATE")}
        t.rec(what, {**k, "被限": sum(x == "<TRACE> ..." for x in rows)})

    def ours(ks):
        # 运行器只改坏启动时那份配置,重写时要自己跟上
        d.write(dut(ks).replace(*t.mutate) if t.mutate else dut(ks))
        d("configure")

    def theirs(ks):
        for p, x in ((pb, peer(2, 2, ks)), (pc, peer(3, 6, ks))):
            p.write(x)
            p("configure")

    sent = lambda k: lambda: all(f"10.1.{k}.0/24" in p("show route protocol p").text for p in (pb, pc))
    got = lambda k: lambda: all(f"10.{n}.{k}.0/24" in d(f"show route protocol x{n - 1}").text for n in (2, 3))
    count("只发一条", lambda: ours([0, 1]), sent(1))
    count("一口气发八条", lambda: ours(range(10)), lambda: every(range(2, 10), lambda k: sent(k)(), 8))
    count("只收一条", lambda: theirs([0, 1]), got(1))
    count("一口气收八条", lambda: theirs(range(10)), lambda: every(range(2, 10), lambda k: got(k)(), 8))
    t.rec("最后的表", len(d("show route where source = RTS_BGP").text.split("\n")) > 20)
