#!/usr/bin/env python3
"""静态路由几万条全部改掉的那一次 configure,主线程连续占住多久、BFD 会不会抖。只在独占的虚拟机里跑。

  python3 -B compat/cases/load/staticbusy.py [--routes 60000] [--rounds 5] bird 名字=程序 …

另开一条控制连接,每 50 毫秒查一次,记每次等了多久;最长的那次就是主线程没空应答的时间(最多少算一个间隔)。
BFD 每 100 毫秒一个报文、丢 3 个算断;断没断从对端(永远是官方)的日志数。
"""
import argparse
import os
import re
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from common import head, link  # noqa: E402

BFD = 'protocol bfd b { interface "eth0" { min rx interval 100 ms; min tx interval 100 ms; multiplier 3; }; }'
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"


def dut(n, tag, own):
    body = (lambda i: f" {{ bgp_med = {i + tag}; bgp_path.prepend({i + 1}); }}") if own else (lambda i: "")
    kind = "unreachable" if tag % 2 or own else "blackhole"
    rows = "\n".join(f"route {30 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 {kind}{body(i)};" for i in range(n))
    return head(1) + f"""{BFD}
protocol static s {{ ipv4;
{rows}
}}
protocol bgp x {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; bfd on; {T} ipv4 {{ import none; export none; }}; }}
"""


def once(o, impl, own):
    with lab.Lab() as l:
        a, b = l.node("a"), l.node("b")
        link(a, b, "eth0", "eth0", ["192.0.2.1/24"], ["192.0.2.2/24"])
        d = a.daemon(impl, dut(o.routes, 100001, own))
        p = b.daemon("bird", head(2) + BFD + f"\nprotocol bgp x {{ debug {{ states }}; local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; bfd on; {T} ipv4 {{ import none; export none; }}; }}\n")
        d.wait_proto("x")
        lab.wait_until("BFD 起来", lambda: re.search(r"192\.0\.2\.1\s+\S+\s+Up", p("show bfd sessions").text), 20)
        time.sleep(2)
        k, waits, stop = len(p.log()), [], threading.Event()
        c = d.ctl()

        def ask():
            while not stop.is_set():
                t0 = time.monotonic()
                try:
                    c("show status")
                except TimeoutError:
                    waits.append(30.0)
                    return
                waits.append(time.monotonic() - t0)
                time.sleep(max(0, 0.05 - waits[-1]))

        th = threading.Thread(target=ask)
        th.start()
        time.sleep(0.5)
        calm = max(waits)
        d.write(dut(o.routes, 100002, own))
        t0 = time.monotonic()
        try:
            d("configure")
        except TimeoutError:
            stop.set()
            th.join()
            raise
        while "up and running" not in d("configure status").text:
            time.sleep(0.01)
        took = time.monotonic() - t0
        time.sleep(1.5)
        stop.set()
        th.join()
        up = re.search(r"192\.0\.2\.1\s+\S+\s+Up", p("show bfd sessions").text) is not None
        flap = len(re.findall(r"\bx: (?:State changed to|BGP session closed|Error:|Neighbor)", p.log()[k:]))
        return took, max(waits), calm, flap + (not up)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--routes", type=int, default=60000)
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("impls", nargs="+")
    o = ap.parse_args()
    for own in (True, False):
        for x in o.impls:
            name, _, path = x.partition("=")
            if path:
                os.environ["RBIRD"] = path
            r, late = [], 0
            for _ in range(o.rounds):
                try:
                    r.append(once(o, "rbird" if path else "bird", own))
                except TimeoutError:
                    late += 1  # 控制口 30 秒没应答
            if late:
                print(f"{'各带附加语句' if own else '不带'} {o.routes} 条,{name}:{late} 遍里控制口 30 秒没有应答", flush=True)
            if not r:
                continue
            f = lambda i: " ".join(f"{v[i]:.3f}" for v in r)
            print(f"{'各带附加语句' if own else '不带'} {o.routes} 条,{name}:总用时 {f(0)};查询最长等 {f(1)}(平时 {f(2)});对端见到的断开 {[v[3] for v in r]}", flush=True)


if __name__ == "__main__":
    main()
