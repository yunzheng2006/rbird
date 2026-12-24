#!/usr/bin/env python3
"""会话刚重开、整张表还在往外发的时候敲命令,多久才答(CMD-089)。

  python3 -B compat/cases/load/ask.py [--peers 5] [--routes 300000] [--times 5] bird 名字=程序 …
几路对端各发一张表,逐路重启;重新建立那一刻起连着敲三样命令,敲够 --secs 秒,每次记从敲下到答完的时间。
几份程序轮着跑,同一份输入。每次重启之前先把被测压到 5% 核一会儿,同时让另一路换一遍表,逼它排起队来:
负载级别高的时候整表下发会放慢,那时才看得出命令是不是在陪着等。官方同样压。

判据:每样命令的中位与同场官方差不超过 0.1 秒,最长不超过 0.5 秒;敲之前已经收下的路由必须查得到:先看会话说
收了多少条,紧接着数那一路的路由,不能更少;改完配置马上查,新加的那条必须在。
每份 rbird 都要从日志里看到级别升到过偏高,没升过就是没测到,不算过。
反证:先等分片全部闲下来才答的那版必须不过。用时只在允许取性能数字的那台上算数。
"""
import argparse
import json
import os
import re
import statistics
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from common import head, link  # noqa: E402
from memory import Boxed, Group  # noqa: E402

ASK = {"show route": "show route {net}", "show route count": "show route count", "show protocols all": "show protocols all s0"}


runs = 0


def once(o, impl, prog):
    global runs
    runs += 1
    g = Group(f"ask{runs}")
    try:
        return run(o, impl, prog, g)
    finally:
        for _ in range(100):
            try:
                os.rmdir(g.path)
                break
            except OSError:
                time.sleep(0.1)


def run(o, impl, prog, g):
    os.environ["RBIRD"] = prog
    took, bad = {k: [] for k in ASK}, []
    with lab.Lab() as l:
        a, f = l.node("a"), l.node("f")
        ips = [f"192.0.2.{i + 10}" for i in range(o.peers)]
        link(a, f, "f0", "f0", ["192.0.2.1/24"], [x + "/24" for x in ips], 1)
        conf = head(1) + "".join(f"protocol bgp s{i} {{ local 192.0.2.1 as 64500; neighbor {ips[i]} as {64510 + i}; hold time 240; error wait time 1, 2; connect retry time 1; connect delay time 1; ipv4 {{ import all; export none; }}; }}\n" for i in range(o.peers))
        d = a.daemon(impl, conf, start=False)
        d.__class__ = Boxed
        d.inside(g)
        d.start()
        states = [f"{f.dir}/s{i}" for i in range(o.peers)]
        load = lambda i: json.load(open(states[i])) if os.path.exists(states[i]) else {"sent": {}, "ups": 0}
        for i, s in enumerate(states):
            f.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "swap.py"), "sender", ips[i], str(64510 + i), "192.0.2.1", str(o.routes), s], cwd="/", output=f"{f.dir}/err{i}")
        want = o.peers * o.routes

        def full():
            return f"{want} of {want} routes" in d("show route count").text

        def squeeze(j):
            """压一下:第 j 路换一遍表,这期间只给 5% 的核。"""
            v = load(j).get("ready", 1)
            g.set("cpu.max", "5000 100000")
            with open(states[j] + ".cmd.new", "w") as fh:
                fh.write(str(v))
            os.rename(states[j] + ".cmd.new", states[j] + ".cmd")
            time.sleep(1.5)
            g.set("cpu.max", "max 100000")

        lab.wait_until("表装好", full, 240, 0.2)
        lab.wait_until("备好下一版", lambda: all("ready" in load(i) for i in range(o.peers)), 60, 0.1)
        for i in range(o.peers):
            squeeze((i + 1) % o.peers)
            ups = load(i)["ups"]
            d(f"restart s{i}")
            lab.wait_until("重新建立", lambda: load(i)["ups"] > ups, 60, 0.005)
            end = time.monotonic() + o.secs
            while time.monotonic() < end:
                for name, c in ASK.items():
                    c = c.format(net="1.0.0.0/24")
                    t = time.monotonic()
                    d(c)
                    took[name].append(time.monotonic() - t)
                x = re.search(r"Routes:\s+(\d+) imported", d(f"show protocols all s{i}").text)
                y = re.search(r"^(\d+) of \d+ routes", d(f"show route count protocol s{i}").text, re.M)
                if x and y and int(y[1]) < int(x[1]):
                    bad.append(f"s{i} 说收了 {x[1]} 条,只查到 {y[1]}")
            lab.wait_until("又装好", full, 240, 0.2)
        # 重开一路,马上加一条静态路由再查
        for k in range(5):
            ups = load(0)["ups"]
            d("restart s0")
            lab.wait_until("重新建立", lambda: load(0)["ups"] > ups, 60, 0.005)
            d.write(conf + f"protocol static x {{ ipv4; route 198.51.100.{k}/32 unreachable; }}\n")
            d("configure")
            if f"198.51.100.{k}/32" not in d(f"show route 198.51.100.{k}/32").text:
                bad.append(f"第 {k + 1} 次改完配置查不到新路由")
            lab.wait_until("又装好", lambda: f"{want + 1} of {want + 1} routes" in d("show route count").text, 240, 0.2)
        high = len(re.findall(r"Load level (?:elevated|high|critical)", d.log()))
        d.stop(timeout=60)
    return took, bad, high


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--peers", type=int, default=5)
    ap.add_argument("--routes", type=int, default=300000)
    ap.add_argument("--times", type=int, default=5)
    ap.add_argument("--secs", type=float, default=3)
    ap.add_argument("progs", nargs="+")
    o = ap.parse_args()
    progs = [("bird", "") if x == "bird" else tuple(x.split("=", 1)) for x in o.progs]
    all_, ok, high = {n: {k: [] for k in ASK} for n, _ in progs}, True, dict.fromkeys((n for n, _ in progs), 0)
    for t in range(o.times):
        for n, p in progs[::-1] if t % 2 else progs:
            took, bad, up = once(o, "rbird" if p else "bird", p)
            high[n] += up
            for k, v in took.items():
                all_[n][k] += v
            show = {k: f"{len(v)} 次,中位 {statistics.median(v):.3f},最长 {max(v):.3f}" for k, v in took.items()}
            print(f"第 {t + 1} 遍 {n} 级别升过 {up} 次", json.dumps(show, ensure_ascii=False), *bad, flush=True)
            if bad and p:
                ok = False
    for n, p in progs:
        if p and not high[n]:
            ok = False
            print("没测到", n, "级别一次也没升过")
        for k, v in all_[n].items():
            m, w = statistics.median(v), max(v)
            good = not p or (w <= 0.5 and m <= statistics.median(all_["bird"][k]) + 0.1)
            ok &= good
            print("达标" if good else "不达标", f"{n} {k}:中位 {m:.3f} 秒,最长 {w:.3f} 秒,超过半秒 {sum(x > 0.5 for x in v)}/{len(v)}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
