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
from common import every, head, link  # noqa: E402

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
            f.ask(op="spawn", argv=["env", f"INJECT_GROUP={o.group}", "python3", "-B", os.path.join(HERE, "inject.py"), f"192.0.2.{i + 10}", str(64510 + i), "192.0.2.1", str(o.routes), s], cwd="/", output=f"{f.dir}/err{i}")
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
        t0, samples = time.monotonic(), []
        while time.monotonic() - t0 < 600:
            n = got()
            samples.append((time.monotonic() - t0, n))
            if min(n) >= o.routes:
                break
            time.sleep(0.3)
        info["收齐秒数"], info["采样次数"] = round(samples[-1][0], 1), len(samples)
        # 读进来多少按进表的条数折算。网卡上的字节数不行:几十 MB 都在内核的接收缓冲里等着,还没读
        each = sum(json.load(open(s))["out_mb"] for s in states) * 1e6 / o.routes / o.sessions
        info["每条路由字节"] = round(each, 1)
        fast, fair = [], []
        for a, (t, n) in enumerate(samples):
            # 至少隔 3 秒的下一次;每个会话都还有得收的那些段才看快慢是否相近
            nxt = next((x for x in samples[a:] if x[0] - t >= 3), None)
            if not nxt:
                break
            step = [y - x for x, y in zip(n, nxt[1])]
            fast.append(sum(step) * each / (nxt[0] - t))
            if t > 1 and max(nxt[1]) < o.routes:
                fair.append((round(min(step) / max(max(step), 1), 2), fast[-1]))
        rate = max(fast, default=0)
        info["合计最快 KB/秒"] = round(rate / 1024)
        info["都在收时,最慢的是最快的几成"] = min((x[0] for x in fair), default=None)
        info["这样的段数"] = len(fair)
        busy = sorted(x[1] for x in fair)
        info["都在收时合计 KB/秒,中位"] = round(busy[len(busy) // 2] / 1024) if busy else None
        st = [json.load(open(s)) for s in states]
        load = d("show status load").text
        with open(d.log_path) as fh:
            hint = [x.split(" ", 2)[2].strip() for x in fh if "without receive or import limit" in x]
        info["提示"] = hint
        ok["收齐"] = min(got()) == o.routes
        ok["会话没断"] = every(st, lambda s: s["drops"] == 0 and s["notify"] is None, o.sessions)
        ok["提示只有一条,有名单,设了上限的不在内"] = len(hint) == 1 and "s0, s1" in hint[0] and "more" in hint[0] and "safe" not in load and load.count("No route limit:") == o.sessions
        d("configure")
        time.sleep(1)
        with open(d.log_path) as fh:
            ok["重载不重复提示"] = fh.read().count("without receive or import limit") == 1
        if squeeze:
            ok["一直是危急"] = "memory critical" in d.log() and "critical" in load.split("\n")[0]
            # 一开始各给八分之一秒的量,份额按上一刻等着的人数分,留两成
            ok["合计速率不超过上限"] = len(fast) > 5 and rate <= TOTAL * 1.2
            # 上限是配置里划的线,整机内存宽裕:再低也不该比这慢。每段 3 秒多一点,按 3 秒折算,留一成五
            ok["不低于 4 MB/秒"] = bool(busy) and busy[len(busy) // 2] >= TOTAL * 0.85
            ok["限速真的在管"] = rate > 0 and info["收齐秒数"] >= o.sessions * o.routes * each / TOTAL * 0.7
            ok["没有饿着的会话"] = len(fair) > 3 and info["都在收时,最慢的是最快的几成"] >= 0.6
        info["摘要"] = [digest(d, f"s{i}") for i in range(o.sessions)]
        if d.pid():
            d.stop(timeout=60)
    return info, ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sessions", type=int, default=20)
    ap.add_argument("--routes", type=int, default=200000)
    ap.add_argument("--group", type=int, default=3, help="每条 UPDATE 几个前缀;少一些报文就多,限速的那段才够长")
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
    sys.exit(0 if every(ok0.values(), bool, 4) and every(ok.values(), bool, 10) else 1)


if __name__ == "__main__":
    main()
