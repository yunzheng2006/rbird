"""首次下发途中就超过上限:import / receive / export limit 各配四种动作,对端一建立就送来 40 条(上限 10)。

累计的更新次数可以因合并而不同,上限的判定不行:日志条数、留下几条、会话怎么断、对端看到什么,都要相同。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cases"))
from common import every, head, link  # noqa: E402

MUTATE = ("limit 10", "limit 60")
# 原因只写官方那一遍实际记下的
EMPTY_OK = {
    "import warn:对端日志": "官方记录:空;官方在 restart、disable 两种动作下这一项有内容",
    "import block:对端日志": "官方记录:空;官方在 restart、disable 两种动作下这一项有内容",
    "receive warn:对端日志": "官方记录:空;官方在 restart、disable 两种动作下这一项有内容",
    "receive block:对端日志": "官方记录:空;官方在 restart、disable 两种动作下这一项有内容",
    "export warn:对端日志": "官方记录:空;官方在 restart、disable 两种动作下这一项有内容",
    "export block:对端日志": "官方记录:空;官方在 restart、disable 两种动作下这一项有内容",
}
KINDS, ACTS = ("import", "receive", "export"), ("warn", "block", "restart", "disable")
T = "connect delay time 1; connect retry time 1; error wait time 30, 60;"
CASES = [(k, a) for k in KINDS for a in ACTS]


def nets(n, base):
    return " ".join(f"route 198.{base}.{i}.0/24 unreachable;" for i in range(n))


def dut():
    s = head(1) + f"protocol static own {{ ipv4; {nets(40, 18)} }}\n"
    for i, (k, act) in enumerate(CASES):
        s += f"""ipv4 table t{i};
protocol bgp {k[0]}{act} {{ local 192.0.2.{4 * i + 1} as 64500; neighbor 192.0.2.{4 * i + 2} as {64600 + i}; {T}
  ipv4 {{ {"" if k == "export" else f"table t{i};"} import all; export {"where source = RTS_STATIC" if k == "export" else "none"}; {k} limit 10 action {act}; }}; }}
"""
    return s


def peer(i, k):
    ex = "none" if k == "export" else "where source = RTS_STATIC"
    return head(100 + i) + f"""protocol static s {{ ipv4; {nets(40, 19)} }}
protocol bgp d {{ local 192.0.2.{4 * i + 2} as {64600 + i}; neighbor 192.0.2.{4 * i + 1} as 64500; {T} ipv4 {{ import all; export {ex}; }}; }}
"""


def run(t):
    from lab import wait_until

    a = t.lab.node("a")
    ps = []
    for i, (k, act) in enumerate(CASES):
        b = t.lab.node(f"p{i}")
        link(a, b, f"eth{i}", "eth0", [f"192.0.2.{4 * i + 1}/30"], [f"192.0.2.{4 * i + 2}/30"], i + 1)
        ps.append(t.peer(b, peer(i, k)))
    d = t.dut(a, dut())
    hits = lambda n: [x for x in d.log().split("\n") if f"{n}: " in x or f" {n} " in x or f"{n}.ipv4" in x]
    wait_until("都碰到上限", lambda: every(CASES, lambda c: any("hits route" in x for x in hits(f"{c[0][0]}{c[1]}")), 2), 40)
    time.sleep(4)
    keep = re.compile(r"limit|hits|Received|Error|Automatic")
    clean = lambda x: re.sub(r"^\S+ \S+ ", "", x)
    for i, (k, act) in enumerate(CASES):
        n = f"{k[0]}{act}"
        t.rec(f"{k} {act}:日志", "\n".join(clean(x) for x in hits(n) if keep.search(x)))
        x = d(f"show protocols all {n}").text.split("\n")
        # 现存条数、上限状态照比;累计次数不比
        t.times(f"{k} {act}:状态", "\n".join(y for y in x if re.search(r"limit|Routes:|BGP state|Last error|Action", y) or y.startswith(n)))
        t.rec(f"{k} {act}:表里几条", d(f"show route table {'master4' if k == 'export' else f't{i}'} protocol {n} count").text)
        # 收到多少条取决于断开前送出去几个报文,只有不断开的才比
        if act in ("warn", "block"):
            t.rec(f"{k} {act}:对端收到几条", ps[i]("show route protocol d count").text)
        t.rec(f"{k} {act}:对端日志", "\n".join(clean(y) for y in ps[i].log().split("\n") if "<RMT>" in y))
