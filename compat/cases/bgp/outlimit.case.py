"""同一次 configure 里既删掉大半路由、又给会话设上比原来条数小的导出上限:删完没超就不该算超。

静态协议写在会话前面的,核上限时路由已经撤掉;写在后面的,核的时候还没撤,该算超。
只设上限、不删路由的作对照:一定超。原来就有上限、这次降到旧条数以下的(lower)单独一格,该和没有上限时一样。来回许多遍:快慢碰巧时才分得出。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["BGP-058"]
EMPTY_OK = {
    "before_block:10 遍里算超的": "删完并没有超,该是 0;换成改之前的程序会变成 8 到 10",
    "before_disable:10 遍里算超的": "删完并没有超,该是 0;换成改之前的程序会变成 8 到 10",
    "before_restart:10 遍里算超的": "删完并没有超,该是 0;换成改之前的程序会变成 8 到 10",
    "before_warn:10 遍里算超的": "删完并没有超,该是 0;换成改之前的程序会变成 8 到 10",
    "lower_block:10 遍里算超的": "删完并没有超,该是 0;换成改之前的程序会变成 8 到 10",
    "lower_disable:10 遍里算超的": "删完并没有超,该是 0;换成改之前的程序会变成 8 到 10",
    "lower_restart:10 遍里算超的": "删完并没有超,该是 0;换成改之前的程序会变成 8 到 10",
    "lower_warn:10 遍里算超的": "删完并没有超,该是 0;换成改之前的程序会变成 8 到 10",
}
MUTATE = ("export limit 50 action block", "export limit 5000 action block")

B = "error wait time 1, 2; connect retry time 1; connect delay time 1;"
N, LEFT, ROUNDS = 2000, 5, 10
# 会话名:路由从哪个静态协议来
ALL = {f"{w}_{a}": s for w, s in (("before", "first"), ("lower", "first"), ("after", "last"), ("same", "keep")) for a in ("block", "warn", "restart", "disable")}


def at(i):
    return f"192.0.2.{4 * i + 1}", f"192.0.2.{4 * i + 2}"


def static(name, k, n):
    return f"protocol static {name} {{ ipv4; " + " ".join(f"route 10.{k + (i >> 8)}.{i & 255}.0/24 unreachable;" for i in range(n)) + " }\n"


def dut(few, low):
    n = LEFT if few else N
    out = [head(1), static("first", 0, n), static("keep", 32, N)]
    for i, (x, src) in enumerate(ALL.items()):
        me, him = at(i)
        limit = f"export limit 50 action {x.split('_')[1]};" if low else f"export limit 5000 action {x.split('_')[1]};" if x.startswith("lower") else ""
        out.append(f'protocol bgp {x} {{ local {me} as 64500; neighbor {him} as 64501; {B} ipv4 {{ import none; export where proto = "{src}"; {limit} }}; }}\n')
    return "".join(out) + static("last", 64, n)


def peer():
    out = [head(2)]
    for i, x in enumerate(ALL):
        me, him = at(i)
        out.append(f"protocol bgp {x} {{ local {him} as 64501; neighbor {me} as 64500; {B} ipv4 {{ import all; export none; }}; }}\n")
    return "".join(out)


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", [f"{at(i)[0]}/30" for i in range(len(ALL))], [f"{at(i)[1]}/30" for i in range(len(ALL))])
    d = t.dut(a, dut(False, False))
    t.peer(b, peer())

    def put(text):
        # 上限是后来才写进配置的,改坏也要在这里改
        if t.mutate:
            text, t.mutated = text.replace(*t.mutate), True
        d.write(text)

    def exported(x):
        m = re.search(r"(\d+) exported", d(f"show protocols all {x}").text)
        return int(m[1]) if m else -1

    def full():
        return all(exported(x) == N for x in ALL)

    hits, left = {x: 0 for x in ALL}, {x: set() for x in ALL}
    for _ in range(ROUNDS):
        lab.wait_until("都发齐了", full, 40)
        k = len(d.log())
        put(dut(True, True))
        d("configure")
        time.sleep(1.5)
        log = d.log()[k:]
        for x in ALL:
            hits[x] += f"Protocol {x} hits route export limit" in log
            left[x].add(exported(x))
        # 先去掉上限再加回路由:一起改的话,写在会话前面的那批还按旧上限挡着,之后不会补发
        for few in (True, False):
            put(dut(few, False))
            d("configure")
            time.sleep(0.5)
    for x in ALL:
        t.rec(f"{x}:{ROUNDS} 遍里算超的", hits[x])
        # 超了就重启的,停在哪一步没有定数
        if x not in ("after_restart", "same_restart"):
            t.rec(f"{x}:换完之后还发着的条数", " ".join(map(str, sorted(left[x]))))
