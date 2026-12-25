"""系统时钟前跳、后跳一小时:BGP、OSPF、BFD 不掉,`configure timeout` 仍按真正经过的时间退回。改的是整台机器的时间,跑完改回。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import every, head, link, wait_from  # noqa: E402

COVERS = ["EXC-009", "CMT-041"]
MUTATE = ("hold time 9;", "hold time 9; disabled;")
ALONE = True
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"


def conf(n, o, extra=""):
    return head(n) + f"""debug protocols {{ states, events }};
protocol static s {{ ipv4; route 198.18.{n}.0/24 unreachable; {extra} }}
protocol bfd {{ interface "eth0" {{ min rx interval 200 ms; min tx interval 200 ms; multiplier 5; }}; }}
protocol ospf v2 o4 {{ ipv4 {{ import all; export none; }}; area 0 {{ stubnet 198.18.255.{n}/32; interface "eth0" {{ type ptp; hello 2; dead 8; bfd; }}; }}; }}
protocol bgp up {{ local 192.0.2.{n} as 6450{n}; neighbor 192.0.2.{o} as 6450{o}; hold time 9; {T} ipv4 {{ import all; export where source = RTS_STATIC; }}; }}
"""


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    d, p = t.dut(a, conf(1, 2)), t.peer(b, conf(2, 1))
    wait_from(d, "up", "198.18.2.0/24", 30)
    wait_from(d, "o4", "198.18.255.2/32", 40)
    time.sleep(2)
    real, mono = time.time(), time.monotonic()
    since = lambda q: [x.split()[-1] for x in q("show protocols up").text.split("\n")[1:2]] + ["Full" in q("show ospf neighbors o4").text, "Up" in q("show bfd sessions").text]
    CUT = {"BGP": r"up: (Hold timer expired|BGP session closed)", "OSPF": r"o4: Neighbor .* changed state from Full", "BFD": r"Session to \S+ changed state from Up"}
    cuts = lambda n, m: {k: [bool(re.search(v, x)) for x in (d.log()[n:], p.log()[m:])] for k, v in CUT.items()}
    try:
        for w, off in (("前跳一小时", 3600), ("再后跳两小时", -3600), ("回到原处", 0)):
            n, m = len(d.log()), len(p.log())
            d.write(conf(1, 2, "route 203.0.113.0/24 unreachable;"))
            t0 = time.monotonic()
            d("configure timeout 6")
            time.sleep(1)
            time.clock_settime(time.CLOCK_REALTIME, real + time.monotonic() - mono + off)
            time.sleep(2)
            t.rec(w + ":3 秒时还没退回", d("show route 203.0.113.0/24").code != 8001)
            lab.wait_until("退回", lambda: d("show route 203.0.113.0/24").code == 8001, 15)
            t.rec(w + ":在 5 到 8 秒之间退回", 5 <= time.monotonic() - t0 <= 8)
            time.sleep(12)  # 超过全部保持时间
            t.rec(w + ":会话都在", (since(d), since(p)))
            t.rec(w + ":期间没有断过", cuts(n, m))
            d.write(conf(1, 2))
            d("configure")
        # 靠"日志里没有"来判:真断一次,两头三种都必须看得到,否则上面不算数
        n, m = len(d.log()), len(p.log())
        a.sh(["nft", "add table inet z; add chain inet z i { type filter hook input priority 0; policy drop; }; add chain inet z o { type filter hook output priority 0; policy drop; }"])
        lab.wait_until("真断时日志里都看得到", lambda: every(cuts(n, m).values(), lambda v: every(v, bool, 2), len(CUT)), 30)
    finally:
        time.clock_settime(time.CLOCK_REALTIME, real + time.monotonic() - mono)
