"""add-path 导出时同一次 configure 里删掉大半路由、又调低导出上限:核的是剩几条路径,删完没超就不该算超。

每个前缀 4 条路径。排着没发的一个前缀会撤掉 4 条:拿"发着的条数减排着的个数"当至少还剩的,就会误报。
under 四个动作各一个会话,剩 20 条、上限 50,不该超;over 上限 10,该超一次。来回许多遍。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["BGP-058"]
EMPTY_OK = {
    "under_block:10 遍里报超几次": "删完并没有超,该是 0;换成改之前的程序会变成 8 到 10",
    "under_disable:10 遍里报超几次": "删完并没有超,该是 0;换成改之前的程序会变成 8 到 10",
    "under_restart:10 遍里报超几次": "删完并没有超,该是 0;换成改之前的程序会变成 8 到 10",
    "under_warn:10 遍里报超几次": "删完并没有超,该是 0;换成改之前的程序会变成 8 到 10",
}
MUTATE = ("export limit 50 action block", "export limit 5 action block")

B = "error wait time 1, 2; connect retry time 1; connect delay time 1;"
N, PATHS, LEFT, ROUNDS = 1500, 4, 5, 10
LIMIT = {"under": 50, "over": 10}
ALL = [f"{w}_{a}" for w in LIMIT for a in ("block", "warn", "restart", "disable")]


def at(i):
    return f"192.0.2.{4 * i + 1}", f"192.0.2.{4 * i + 2}"


def dut(few, low):
    n = LEFT if few else N
    out = [head(1)]
    for p in range(PATHS):
        out.append(f"protocol static s{p} {{ ipv4 {{ preference {200 + p}; }}; " + " ".join(f"route 10.{i >> 8}.{i & 255}.0/24 unreachable {{ bgp_med = {p + 1}; }};" for i in range(n)) + " }\n")
    for i, x in enumerate(ALL):
        (me, him), (kind, act) = at(i), x.split("_")
        limit = f"export limit {LIMIT[kind] if low else 50000} action {act};"
        out.append(f"protocol bgp {x} {{ local {me} as 64500; neighbor {him} as 64501; {B} ipv4 {{ import none; export where source = RTS_STATIC; add paths tx; {limit} }}; }}\n")
    return "".join(out)


def peer():
    out = [head(2)]
    for i, x in enumerate(ALL):
        me, him = at(i)
        out.append(f"protocol bgp {x} {{ local {him} as 64501; neighbor {me} as 64500; {B} ipv4 {{ import all; export none; add paths rx; }}; }}\n")
    return "".join(out)


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", [f"{at(i)[0]}/30" for i in range(len(ALL))], [f"{at(i)[1]}/30" for i in range(len(ALL))])
    d = t.dut(a, dut(False, False))
    t.peer(b, peer())

    def put(text):
        # 上限是后来才调低的,改坏也要在这里改
        if t.mutate:
            text, t.mutated = text.replace(*t.mutate), True
        d.write(text)

    def exported(x):
        m = re.search(r"(\d+) exported", d(f"show protocols all {x}").text)
        return int(m[1]) if m else -1

    hits, left = {x: 0 for x in ALL}, {x: set() for x in ALL}
    for _ in range(ROUNDS):
        lab.wait_until("每条路径都发齐了", lambda: all(exported(x) == N * PATHS for x in ALL), 60)
        k = len(d.log())
        put(dut(True, True))
        d("configure")
        time.sleep(1.5)
        log = d.log()[k:]
        for x in ALL:
            hits[x] += log.count(f"Protocol {x} hits route export limit")
            left[x].add(exported(x))
        for few in (True, False):
            put(dut(few, False))
            d("configure")
            time.sleep(0.5)
    for x in ALL:
        # 超了就重启的,重启之后可能又超,停在哪一步也没有定数:只核报过没有
        again = x == "over_restart"
        t.rec(f"{x}:{ROUNDS} 遍里报超几次", hits[x] >= ROUNDS if again else hits[x])
        if not again:
            t.rec(f"{x}:换完之后还发着的条数", " ".join(map(str, sorted(left[x]))))
