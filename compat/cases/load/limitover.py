#!/usr/bin/env python3
"""贴着 block 上限边灌边 configure,最多多收几条(BGP-059 的已知差异)。只在独占的虚拟机里跑。

  python3 -B compat/cases/load/limitover.py [--routes 300000] [--limit 50000] [--rounds 10] bird 名字=程序 …

两种灌法,每种换配置 1 次和 20 次各量一遍,每遍重起:
  猛灌  对端一口气发完,configure 落在条数到上限前后
  到顶  先灌到上限挡住,再边 configure 边让对端撤一批、换另一批来
量的是 imported 比上限多出的条数。官方应当总是 0。
另记换配置之后又撞了几次上限:每次复位之后还有路由来才会再撞。一次也没有,说明路由早灌完了,等于没量到。
"""
import argparse
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from common import head, link  # noqa: E402

T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"


def nets(k, n):
    return " ".join(f"route {k + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 unreachable;" for i in range(n))


def dut(o, note=0):
    return head(1) + f"# {note}\nprotocol bgp x {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import all; export none; import limit {o.limit} action block; }}; }}\n"


def peer(o):
    return head(2) + f"""protocol static one {{ disabled; ipv4; {nets(20, o.routes)} }}
protocol static two {{ disabled; ipv4; {nets(60, o.routes // 4)} }}
protocol bgp x {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import none; export where source = RTS_STATIC; }}; }}
"""


def once(o, impl, how, times):
    with lab.Lab() as l:
        a, b = l.node("a"), l.node("b")
        link(a, b, "eth0", "eth0", ["192.0.2.1/24"], ["192.0.2.2/24"])
        d, p = a.daemon(impl, dut(o)), b.daemon("bird", peer(o))
        d.wait_proto("x")
        have = lambda: int((re.search(r"(\d+) imported", d("show protocols all x").text) or [0, 0])[1])
        top, k = 0, 0

        def conf():
            nonlocal k, top
            k += 1
            d.write(dut(o, k))
            d("configure")
            top = max(top, have())

        hits = lambda: d.log().count("hits route")
        p("enable one")
        lab.wait_until("开始收", lambda: have() > (o.limit // 2 if how == "猛灌" else o.limit - 1), 60, 0.002)
        was = hits()
        for _ in range(times):
            if how == "到顶":
                p("disable two" if k % 2 else "enable two")
            conf()
            time.sleep(0.005)
        end = time.monotonic() + 4
        while time.monotonic() < end:
            top = max(top, have())
            time.sleep(0.02)
        return top - o.limit, hits() - was


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--routes", type=int, default=300000)
    ap.add_argument("--limit", type=int, default=50000)
    ap.add_argument("--rounds", type=int, default=10)
    ap.add_argument("impls", nargs="+")
    o = ap.parse_args()
    bad = False
    for how in ("猛灌", "到顶"):
        for times in (1, 20):
            for x in o.impls:
                name, _, path = x.partition("=")
                if path:
                    os.environ["RBIRD"] = path
                got = [once(o, "rbird" if path else "bird", how, times) for _ in range(o.rounds)]
                over, again = [x[0] for x in got], [x[1] for x in got]
                bad |= not path and max(over) > 0
                print(f"{how},configure {times} 次,{name}:多出 {over},最多 {max(over)};之后又撞上限 {again} 次", flush=True)
    sys.exit(bad)


if __name__ == "__main__":
    main()
