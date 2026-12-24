#!/usr/bin/env python3
"""没有控制组上限,整机内存却快没了(别的程序占着):要慢下来、不能被杀,收齐后一条不差。

  python3 -B compat/cases/load/hostmem.py [--peers 5] [--routes 300000] [--left 25]
先在内存宽裕时跑一遍,记下稳定占用;再让占内存的进程把整机可用的压到 占用 + --left MB,从头收。
占内存的、灌路由的都不许被系统挑去杀,要杀只会杀被测的。独占整台虚拟机跑。
"""
import argparse
import importlib.util
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "../../harness"), os.path.join(HERE, "..")]
import lab  # noqa: E402
from common import head, link  # noqa: E402

spec = importlib.util.spec_from_file_location("share", os.path.join(HERE, "share.py"))
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
SAFE = "echo -1000 > /proc/self/oom_score_adj; exec "
# 一直补到只剩这么多;拿到的不还
HOG = """import mmap,sys,time
want=int(sys.argv[1]); keep=[]
def avail():
    return next(int(x.split()[1]) for x in open('/proc/meminfo') if x.startswith('MemAvailable'))//1024
while (a:=avail())>want+2:
    n=max(1,min(64,(a-want)//2)); m=mmap.mmap(-1,n<<20); m.write(b'x'*(n<<20)); keep.append(m)
open(sys.argv[2],'w').write('ok')
time.sleep(1e6)
"""


def meminfo(k):
    with open("/proc/meminfo") as f:
        return next(int(x.split()[1]) for x in f if x.startswith(k + ":")) / 1024


def killed():
    with open("/proc/vmstat") as f:
        return next(int(x.split()[1]) for x in f if x.startswith("oom_kill "))


def once(o, target):
    info = {}
    with lab.Lab() as l:
        a, f = l.node("a"), l.node("f")
        link(a, f, "f0", "f0", ["192.0.2.1/24"], [f"192.0.2.{i + 10}/24" for i in range(o.peers)], 1)
        conf = head(1) + "".join(f"protocol bgp s{i} {{ local 192.0.2.1 as 64500; neighbor 192.0.2.{i + 10} as {64510 + i}; hold time 90; connect retry time 2; ipv4 {{ import all; export none; }}; }}\n" for i in range(o.peers))
        d = a.daemon("rbird", conf, start=False)
        states = [f"{f.dir}/inj{i}" for i in range(o.peers)]
        for i, s in enumerate(states):
            with open(s + ".cmd", "w") as fh:
                fh.write("quiet")
            cmd = f"{SAFE}python3 -B {HERE}/inject.py 192.0.2.{i + 10} {64510 + i} 192.0.2.1 {o.routes} {s}"
            f.ask(op="spawn", argv=["sh", "-c", cmd], cwd="/", output=f"{f.dir}/err{i}")
        time.sleep(12)  # 等它们把前缀都造好,之后占的内存就不大变了
        k0 = killed()
        if target:
            flag = f"{f.dir}/hog.ok"
            with open(f"{f.dir}/hog.py", "w") as fh:
                fh.write(HOG)
            f.ask(op="spawn", argv=["sh", "-c", f"{SAFE}python3 -B {f.dir}/hog.py {target} {flag}"], cwd="/", output=f"{f.dir}/hog")
            lab.wait_until("占住内存", lambda: os.path.exists(flag), 120)
        info["起动前可用 MB"] = round(meminfo("MemAvailable"))
        d.start()
        t0, low = time.monotonic(), 1e9
        count = lambda: sum(int(x) for x in re.findall(r"Routes: +(\d+) imported", d("show protocols all").text))
        n, seen = 0, []
        while time.monotonic() - t0 < o.most and d.pid():
            low = min(low, meminfo("MemAvailable"))
            try:
                n = count()
            except OSError:
                break
            if n >= o.routes * o.peers:
                break
            if not seen or time.monotonic() - t0 - seen[-1][0] >= 10:
                # 收了几万条、整机还剩多少、自己占多少:收不齐时看是慢还是停了
                seen.append((round(time.monotonic() - t0), n // 10000, round(meminfo("MemAvailable")), round(d.rss_kb() / 1024)))
            time.sleep(0.3)
        info["途中(秒, 万条, 可用 MB, 占用 MB)"] = seen[:: max(1, len(seen) // 25)]
        info["收齐秒数"] = round(time.monotonic() - t0, 1) if n >= o.routes * o.peers else None
        time.sleep(5)
        info["途中可用最少 MB"], info["被杀次数"] = round(low), killed() - k0
        info["活着"] = bool(d.pid())
        log = d.log()
        info["级别"] = re.findall(r"Load level \w+: memory \w+ \([^)]*\)", log)[-6:]
        info["提示"] = re.findall(r"Low memory: reading .*", log)
        info["占用 MB"] = round(d.rss_kb() / 1024, 1) if info["活着"] else None
        if info["活着"]:
            info["会话断过"] = sum(json.load(open(s))["drops"] for s in states)
            info["摘要"] = [S.digest(d, f"s{i}") for i in range(o.peers)]
            d.stop(timeout=60)
    return info


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--peers", type=int, default=5)
    ap.add_argument("--routes", type=int, default=300000)
    ap.add_argument("--left", type=int, default=25)
    ap.add_argument("--most", type=int, default=420, help="收不齐最多等多少秒")
    o = ap.parse_args()
    assert meminfo("SwapTotal") == 0, "有换页空间,压不出整机没内存的情形"
    free = once(o, None)
    show = lambda n, i: print(n, json.dumps({k: v for k, v in i.items() if k != "摘要"}, ensure_ascii=False), flush=True)
    show("宽裕", free)
    slow = once(o, round(free["占用 MB"]) + o.left)
    show("整机紧", slow)
    ok = {
        "没被杀": slow["活着"] and slow["被杀次数"] == 0,
        "真的因整机内存到了危急": any("critical (system memory)" in x for x in slow["级别"]),
        "收齐": bool(slow["收齐秒数"]),
        "慢下来了": bool(slow["收齐秒数"]) and slow["收齐秒数"] > free["收齐秒数"] * 2,
        "写明可能超过对端等待时间,只写一条": len(slow["提示"]) == 1 and "withdraw our routes" in slow["提示"][0],
        "宽裕时不写": not free["提示"],
        "会话没断": slow.get("会话断过") == 0,
        "逐条相同": slow.get("摘要") == free["摘要"],
    }
    for k, v in ok.items():
        print("达标" if v else "不达标", k)
    sys.exit(0 if all(ok.values()) else 1)


if __name__ == "__main__":
    main()
