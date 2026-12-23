#!/usr/bin/env python3
"""开着 BMP 多花多少:同一套配置开与不开交替跑,官方与 rbird 都跑;灌表、平时的零散改动各记 CPU 秒,停稳后记常驻内存。

  python3 -B compat/cases/load/bmpcost.py [--routes 500000] [--rounds 3] [--secs 20]
官方要用编进 BMP 的那份(BIRD=…)。监控站一直在收;每遍核对站上收到的条数与表里一致,对不上那遍作废。CPU 只认独占的 VM1。
"""
import argparse
import importlib.util
import json
import os
import statistics
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from common import head, link  # noqa: E402

spec = importlib.util.spec_from_file_location("slow", os.path.join(HERE, "../bmp/slow.only.py"))
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
CONF = head(1) + "protocol bgp full { local 198.18.9.1 as 64500; neighbor 198.18.9.2 as 64501; hold time 90; ipv4 { import all; export none; }; }\n"
BMP = "protocol bmp mon { station address ip 192.0.2.2 port 1790; local address 192.0.2.1; monitoring rib in post_policy yes; tx buffer limit 256; }\n"


def once(impl, on, o):
    with lab.Lab() as l:
        a, b, f = (l.node(x) for x in "abf")
        link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
        link(a, f, "f0", "f0", ["198.18.9.1/24"], ["198.18.9.2/24"], 2)
        out, state = f"{b.dir}/bmp", f"{f.dir}/inj"
        b.ask(op="spawn", argv=["python3", "-B", f"{HERE}/../bmp/station.py", "192.0.2.2", "1790", out], cwd="/", output=f"{b.dir}/station")
        time.sleep(0.5)
        d = a.daemon(impl, CONF + (BMP if on else ""))
        if on:
            lab.wait_until("站连上", lambda: "Established" in d("show protocols mon").text, 40)
        with open(state + ".cmd", "w") as fh:
            fh.write("quiet")
        c0 = d.cpu_seconds()
        f.ask(op="spawn", argv=["python3", "-B", f"{HERE}/inject.py", "198.18.9.2", "64501", "198.18.9.1", str(o.routes), state], cwd="/", output=f"{f.dir}/err")
        count = lambda: d("show route protocol full count").text.split(" ")[0]
        lab.wait_until("表齐", lambda: count() == str(o.routes), 120, 1)
        settle = lambda: (d.cpu_seconds(), time.sleep(3), d.cpu_seconds())
        while (x := settle())[2] - x[0] > 0.05:
            pass
        r = {"灌表 CPU 秒": x[2] - c0, "停稳常驻 MB": d.rss_kb() / 1024}
        with open(state + ".cmd", "w") as fh:
            fh.write("churn")
        read = lambda: json.load(open(state))
        n0, c1 = read()["ann"], d.cpu_seconds()
        time.sleep(o.secs)
        with open(state + ".cmd", "w") as fh:
            fh.write("quiet")
        lab.wait_until("停了", lambda: read()["phase"] == "quiet" and not read().get("unsent"), 60)
        while (x := settle())[2] - x[0] > 0.05:
            pass
        r["每百万条改动 CPU 秒"] = (x[2] - c1) / max(1, read()["ann"] - n0) * 1e6
        r["改动后常驻 MB"] = d.rss_kb() / 1024
        if on:
            peers, _ = S.table(f"{out}.1")
            assert len(peers.get(S.FULL, {})) == o.routes, f"站上 {[len(v) for v in peers.values()]} 条"
        assert read()["drops"] == 0, "会话断了"
        return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--routes", type=int, default=500000)
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--secs", type=int, default=20)
    o = ap.parse_args()
    got = {}
    for _ in range(o.rounds):
        for impl in ("bird", "rbird"):
            for on in (False, True):
                for k, v in once(impl, on, o).items():
                    got.setdefault(k, {}).setdefault((impl, on), []).append(v)
    for k, v in got.items():
        print(k)
        for (impl, on), x in v.items():
            print(f"  {impl:<6}{'开 BMP' if on else '不开  '} 中位 {statistics.median(x):8.2f}  {[round(y, 2) for y in x]}")
        more = {i: statistics.median(v[i, True]) - statistics.median(v[i, False]) for i in ("bird", "rbird")}
        print(f"  开着多出来:官方 {more['bird']:.2f},rbird {more['rbird']:.2f}")


main()
