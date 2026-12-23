#!/usr/bin/env python3
"""内存一直"危急"时,很多 eBGP 会话同时灌路由:合计读入速率不超过上限,各会话进度相近,都不断,最后逐条齐全。

  python3 -B compat/cases/load/share.py [--sessions 20] [--routes 200000] [--json 文件]
用 rbird.limits 的 memory-limit 造出"危急"(只影响判级,不会真的被杀);余量是零,所以不会放开。先不限跑一遍作对照。只测 rbird:官方不限速。
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from common import head, link  # noqa: E402

TOTAL = 4 << 20
HOLD = 30


def conf(n):
    one = lambda i: f'protocol bgp s{i} {{ local 192.0.2.1 as 64500; neighbor 192.0.2.{i + 10} as {64510 + i}; hold time {HOLD}; ipv4 {{ import all; export none; }}; }}\n'
    return head(1) + "".join(one(i) for i in range(n)) + "protocol bgp safe { local 192.0.2.1 as 64500; neighbor 192.0.2.250 as 64499; passive; ipv4 { import all; receive limit 100 action warn; export none; }; }\n"


def digest(d, proto):
    p = subprocess.Popen([lab.BIRDC, "-r", "-s", d.sock, "show", "route", "all", "protocol", proto], stdout=subprocess.PIPE, text=True)
    n, h = 0, hashlib.blake2b(digest_size=16)
    rows, cur = [], None
    for x in p.stdout:
        if m := re.match(r"(\d+\.\d+\.\d+\.\d+/\d+) ", x):
            cur = [m[1]]
            rows.append(cur)
        elif cur and (m := re.match(r"\s+(BGP\.\w+: .*)", x)):
            cur.append(m[1])
    p.wait()
    for r in sorted("|".join(r) for r in rows):
        h.update(r.encode())
        n += 1
    return n, h.hexdigest()


def once(o, squeeze):
    info, ok = {}, {}
    with lab.Lab() as l:
        a, f = l.node("a"), l.node("f")
        link(a, f, "f0", "f0", ["192.0.2.1/24"], [f"192.0.2.{i + 10}/24" for i in range(o.sessions)], 1)
        d = a.daemon("rbird", conf(o.sessions), start=False)
        if squeeze:
            with open(f"{d.dir}/rbird.limits", "a") as fh:
                fh.write("memory-limit = 4M\n")
        d.start()
        if squeeze:
            lab.wait_until("危急", lambda: "critical" in d("show status load").text.split("\n")[0], 20)
        states = [f"{f.dir}/inj{i}" for i in range(o.sessions)]
        for i, s in enumerate(states):
            with open(s + ".cmd", "w") as fh:
                fh.write("quiet")
            f.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "inject.py"), f"192.0.2.{i + 10}", str(64510 + i), "192.0.2.1", str(o.routes), s], cwd="/", output=f"{f.dir}/err{i}")
        # /sys/class/net 看到的是整台机器的网卡,/proc/net 才是这个命名空间的
        rx = lambda: int(re.search(r"f0: *(\d+)", a.sh(["cat", "/proc/net/dev"]))[1])
        def got():
            # 一条命令取全部会话的计数,是同一刻的;逐个 show route count 每次都要扫一遍几百万条,又慢又错开
            n, at = {}, None
            for x in d("show protocols all").text.split("\n"):
                if m := re.match(r"(\S+) +BGP ", x):
                    at = m[1]
                elif at and (m := re.match(r"\s+Routes: +(\d+) imported", x)):
                    n[at] = int(m[1])
            return [n.get(f"s{i}", 0) for i in range(o.sessions)]

        lab.wait_until("都建立", lambda: d("show protocols").text.count("Established") == o.sessions, 60)
        t0, samples, spread = time.monotonic(), [], []
        while time.monotonic() - t0 < 600:
            n = got()
            samples.append((time.monotonic() - t0, rx()))
            if min(n) >= o.routes:
                break
            if max(n) > o.routes // 5:
                spread.append((min(n), max(n)))
            time.sleep(1)
        info["收齐秒数"] = round(time.monotonic() - t0, 1)
        # 开头几秒是各套接字的接收缓冲在装,不算;线上字节含 TCP/IP 头,留一成
        mid = [x for x in samples if x[0] > 5][:-1]
        rate = max(((y[1] - x[1]) / (y[0] - x[0]) for x, y in zip(mid, mid[5:])), default=0)
        info["采样次数"] = len(samples)
        info["合计最快 KB/秒"] = round(rate / 1024)
        info["进度(最慢, 最快)"] = spread[len(spread) // 2] if spread else None
        st = [json.load(open(s)) for s in states]
        load = d("show status load").text
        with open(d.log_path) as fh:
            hint = [x.split(" ", 2)[2].strip() for x in fh if "without receive or import limit" in x]
        info["提示"] = hint
        ok["收齐"] = min(got()) == o.routes
        ok["会话没断"] = all(s["drops"] == 0 and s["notify"] is None for s in st)
        ok["提示只有一条,有名单,设了上限的不在内"] = len(hint) == 1 and "s0, s1" in hint[0] and "more" in hint[0] and "safe" not in load and load.count("No route limit:") == o.sessions
        d("configure")
        time.sleep(1)
        with open(d.log_path) as fh:
            ok["重载不重复提示"] = fh.read().count("without receive or import limit") == 1
        if squeeze:
            ok["一直是危急"] = "memory critical" in d.log() and "critical" in load.split("\n")[0]
            ok["合计速率不超过上限"] = len(mid) > 6 and rate <= TOTAL * 1.1
            # 从开始收到一半的那几次看:最慢的不能落下太多
            lo, hi = info["进度(最慢, 最快)"] or (0, 1)
            ok["没有饿着的会话"] = lo >= hi * 0.6
        info["摘要"] = [digest(d, f"s{i}") for i in range(o.sessions)]
        if d.pid():
            d.stop(timeout=60)
    return info, ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sessions", type=int, default=20)
    ap.add_argument("--routes", type=int, default=200000)
    ap.add_argument("--json")
    o = ap.parse_args()
    free, ok0 = once(o, False)
    slow, ok = once(o, True)
    ok["逐条与不限速时相同"] = free["摘要"] == slow["摘要"]
    for n, i, k in (("不限", free, ok0), ("危急", slow, ok)):
        print(n, json.dumps({x: y for x, y in i.items() if x != "摘要"}, ensure_ascii=False))
        for x, y in k.items():
            print("  " + ("达标" if y else "不达标"), x)
    if o.json:
        with open(o.json, "w") as fh:
            json.dump([free, slow], fh, ensure_ascii=False)
    sys.exit(0 if all(ok0.values()) and all(ok.values()) else 1)


if __name__ == "__main__":
    main()
