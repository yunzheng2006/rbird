"""几条要翻完大表的查询在跑,同时有会话重启、接口增删:机器并不忙,不能判成过载(判到高就会给 eBGP 限速)。
查询还在主线程里跑、又把主线程的排队时延算进判级的版本,这里会判到高。只跑 rbird。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cases"))
from common import head, link  # noqa: E402

MANY = "\n".join(f"route {20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 unreachable;" for i in range(300000))
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
CONF = head() + f"""ipv4 table big;
protocol static many {{ ipv4 {{ table big; }}; {MANY} }}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import all; export none; }}; }}
"""
PEER = head(2) + f"""protocol static s {{ ipv4; route 198.51.100.0/24 unreachable; }}
protocol bgp d {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import none; export all; }}; }}
"""


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    d, p = t.dut(a, CONF), t.peer(b, PEER)
    d.wait_proto("up")
    level = lambda: re.search(r"CPU level: *(\w+)", d("show status load").text)[1]
    lab.wait_until("收齐", lambda: "300000 of" in d("show route table big count").text, 90)
    # 灌表时偏高是真的忙,等它过去(级别要稳住 10 秒才降)
    lab.wait_until("平静", lambda: level() == "normal", 60)
    n, cs, seen, codes = len(d.log()), [d.ctl() for _ in range(3)], set(), set()
    for _ in range(8):
        for c in cs:
            c.send("show route table big where net.len = 25")
        p("restart d")
        a.ip("link add dm0 type dummy")
        time.sleep(0.3)
        a.ip("link del dm0")
        for c in cs:
            codes.add(c.read().code)
        seen.add(level())
        time.sleep(0.2)
    lines = [x for x in d.log()[n:].split("\n") if "Load level" in x]
    assert seen == {"normal"} and not lines, (seen, lines)
    assert codes == {0}, codes
    t.rec("八轮大查询撞上口和会话变化", f"级别 {sorted(seen)};过载日志 {len(lines)} 行;查询的应答码 {sorted(codes)}")
