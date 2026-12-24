#!/usr/bin/env python3
"""几个程序轮流跑同一份负载,比每条前缀变化花多少 CPU。怎么量、怎么报见同目录 README.md。

  python3 compat/bench/turns.py <配置目录> <mrt_feed> <数据目录> 名字=程序[@limits] … [选项]     只在专用实验机里跑
     bird=/usr/local/sbin/bird  old=…/rbird  new=…/rbird@shards=1,bgp-threads=1

环境与 `shape.py` 相同,每个程序各搭一份,同时装着全表;一次只让一个干活,干完一段换下一个。
共用的宿主上同一个程序每段能差两倍,先跑完一个再跑另一个,比出来的多半是宿主的忙闲。

  --plan 500:A8*5,60:A12*3,0:A12*3,500:C4*3     每秒多少条:量什么、几秒 * 几段
     A 周期与指令,B 末级缓存与数据页表,C 一级缓存,D 分支与指令页表,S 系统调用次数;L 延迟(一段至少 25 秒,hello 要能抓到间隔):控制口用时、OSPF hello 与 BFD 发包晚了多少;I、J、K 按函数采样一级指令缓存不命中、用户态周期、末级缓存缺失(要 --rec)
  --cpus 2        各程序都只用前两个核;对端和本脚本用其余的
  --rec 前缀      采样写到 <前缀>.<名字>.<I|J>;同名 .txt 是按函数的占比

先输出各程序装全表的用时,最后是每档的中位数 [最小-最大],单位是每条前缀变化(0 那一档是每秒),
以及逐轮对第一个程序的倍数(CPU 时间、周期、用户态指令);第一个通常放官方。
装全表时也量延迟。从头到尾掉过一次线,或者最后真断一次却数不到,整场不算数。每分钟一次的内核表扫描会让赶上的那一段高出几倍,段数别太少。
"""
import argparse
import glob
import json
import os
import re
import signal
import statistics
import subprocess
import sys
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
import full  # noqa: E402
import shape  # noqa: E402

GROUPS = {
    # 硬件计数器一次最多四个:多了会轮流复用,低负载时严重失真
    "A": ["cycles:u", "instructions:u", "cycles:k", "instructions:k", "context-switches", "cpu-migrations"],
    "B": ["cache-references:u", "cache-misses:u", "dTLB-load-misses:u"],
    "C": ["L1-dcache-load-misses:u", "L1-icache-load-misses:u"],
    "D": ["branch-misses:u", "iTLB-load-misses:u", "cache-misses:k"],
    # 系统调用次数:走跟踪点,不占硬件计数器;本身有开销,别和计时的段混着看
    "S": ["raw_syscalls:sys_enter"] + ["syscalls:sys_enter_" + x for x in "epoll_wait epoll_pwait2 recvfrom recvmsg recvmmsg sendto sendmsg sendmmsg read write writev futex".split()],
}
SAMPLE = {"I": ("L1-icache-load-misses:u", 211), "J": ("cycles:u", 20011), "K": ("cache-misses:u", 101)}


class Count:
    """一小段里的计数或采样。"""

    def __init__(self, pid, g, rec):
        self.rec = None
        if g in SAMPLE:
            ev, every = SAMPLE[g]
            self.rec = f"{rec}.{g}"
            c = ["perf", "record", "-q", "-e", ev, "-c", str(every), "-p", str(pid), "-o", self.rec]
        else:
            c = ["perf", "stat", "-x", ",", "-e", ",".join(GROUPS[g]), "-p", str(pid)]
        self.p = shape.spawn(c, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        time.sleep(0.4)

    def stop(self):
        self.p.send_signal(signal.SIGINT)
        err = self.p.communicate()[1]
        if self.rec:
            t = subprocess.run(["perf", "report", "-i", self.rec, "--stdio", "--no-children", "-g", "none", "--percent-limit", "0.05", "--sort", "dso,symbol", "-F", "overhead,dso,symbol"], capture_output=True, text=True).stdout
            with open(self.rec + ".txt", "w") as f:
                f.writelines(x + "\n" for x in t.splitlines() if "%" in x)
            return {}
        out = {}
        for l in err.splitlines():
            f = l.split(",")
            if len(f) > 4 and f[0].isdigit():
                if f[4] not in ("", "100.00") and ":" in f[2]:
                    sys.exit(f"计数器不够用,{f[2]} 只数了 {f[4]}% 的时间")
                out[f[2]] = int(f[0])
        return out


def cpu(pid):
    """{线程名: 在 CPU 上的微秒}。"""
    out = defaultdict(float)
    for t in glob.glob(f"/proc/{pid}/task/*"):
        try:
            out[open(t + "/comm").read().strip()] += int(open(t + "/schedstat").read().split()[0]) / 1000
        except OSError:
            pass
    return out


def split(pid):
    """用户态、内核态各占多少。内核按精确的在 CPU 时间摊这两项,所以只取比例。"""
    f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    return int(f[11]), int(f[12])


class Ask(threading.Thread):
    """隔 0.2 秒问一次控制口,记每次多少毫秒。问本身要花被测的 CPU,不能和计时的段混着用。"""

    def __init__(self, r):
        super().__init__(daemon=True)
        self.r, self.ms, self.go = r, [], True
        self.start()

    def run(self):
        while self.go:
            t = time.monotonic()
            shape.ctl(self.r.sock, "show status")
            self.ms.append((time.monotonic() - t) * 1000)
            time.sleep(0.2)

    def stop(self):
        self.go = False
        self.join()
        return {"控制口中位": round(statistics.median(self.ms), 2), "控制口最慢": round(max(self.ms), 2)}


def late(r, must=True):
    """上次问过之后,OSPF hello 与 BFD 最多晚了多少毫秒、各抓到几个间隔。一个都没抓到不能写成 0:那是没量到。"""
    n = {k: len(v) for k, v in r.sniff.late.items()}
    ms = r.sniff.take()
    if must and not all(n.values()):
        sys.exit(f"段太短,没抓到间隔:{n}")
    return {f"{k} 最多晚毫秒": ms[k] if n[k] else None for k in ms} | {f"{k} 个数": v for k, v in n.items()}


def finish(rigs, first):
    """整场有没有掉过线;再真断一次,证明掉线数得到。各份同时做。`first`:起好之后各掉过几次。"""
    drops = {n: {k: v - first[n][k] for k, v in r.drops().items()} for n, r in rigs.items()}
    print(json.dumps({"drops": drops}), flush=True)
    bad = {n: r.down() for n, r in rigs.items() if r.down() or not r.full()}
    with ThreadPoolExecutor(len(rigs)) as ex:
        print(json.dumps({"drops_proved": dict(zip(rigs, ex.map(lambda r: r.prove_drops(), rigs.values())))}), flush=True)
    if bad or any(v for d in drops.values() for v in d.values()):
        sys.exit(f"会话掉过,这场不算数:{drops} {bad}")


def step(r, rate, g, secs, rec):
    """让一个程序干一段活,返回每条变化(没有变化时每秒)的各项开销。"""
    sent = lambda: sum(r.feeds[k].count()[2] for k, _ in r.src)
    r.rate(rate)
    time.sleep(3 if rate else 1)
    if g == "L":
        late(r, False)
        ask = Ask(r)
        time.sleep(secs)
        out = {**ask.stop(), **late(r), "by": {}}
        r.rate(0)
        time.sleep(0.5)
        return out
    c = Count(r.pid, g, rec)
    n, a, s = sent(), cpu(r.pid), split(r.pid)
    time.sleep(secs)
    n, b = sent() - n, cpu(r.pid)
    u, k = (y - x for x, y in zip(s, split(r.pid)))
    hw = c.stop()
    r.rate(0)
    time.sleep(0.5)
    if rate and not n:
        sys.exit(f"要每秒 {rate} 条,却一条都没发:配置里没有写 share 的对端")
    per = n or secs
    by = {k: (v - a.get(k, 0)) / per for k, v in b.items()}
    all = sum(by.values())
    # 段短时刻度(10 毫秒)偏粗:看多段的中位数
    return {"CPU 微秒": all, "用户态": all * u / ((u + k) or 1), "内核态": all * k / ((u + k) or 1), **{k: v / per for k, v in hw.items()}, "by": by}


def table(got, first, vs=(), noise=""):
    def med(v):
        n = 0 if max(v) >= 100 else 2
        return f"{statistics.median(v):.{n}f} [{min(v):.{n}f}-{max(v):.{n}f}]"

    for (rate, g, name), v in got.items():
        if g in SAMPLE:
            continue
        keys = [k for k in v[0] if k != "by"]
        print(f"{rate}/秒 {name} {len(v)} 段:", ", ".join(f"{k} {med([x[k] for x in v if k in x])}" for k in keys))
        if g == "A":
            # 同一轮里挨着跑的两段,宿主忙闲相近:先逐轮求比值再取中位数,比两个中位数相除稳
            for to in dict.fromkeys([first, *vs]):
                if name == to:
                    continue
                cost = {"CPU 时间": lambda x: x["CPU 微秒"], "周期": lambda x: x["cycles:u"] + x["cycles:k"], "用户态指令": lambda x: x["instructions:u"]}
                ratio = {k: [f(x) / f(y) for x, y in zip(v, got[rate, g, to])] for k, f in cost.items()}
                print(f"    逐轮对 {to} 的倍数:", ", ".join(f"{k} {med(x)}" for k, x in ratio.items()))
                if noise and to in vs and name not in (first, noise):
                    # 同一程序装了两份:它们逐轮之差就是这一场的波动
                    for k in ("CPU 时间", "周期"):
                        same = [cost[k](x) / cost[k](y) for x, y in zip(got[rate, g, noise], got[rate, g, to])]
                        m, w = statistics.median(ratio[k]), abs(statistics.median(same) - 1)
                        up = sum(x > 1 for x in ratio[k])
                        worse = m - 1 > w and up * 4 >= 3 * len(v)
                        print(f"      {k}:中位 {m:.3f},波动 {w:.3f}({noise} 对 {to}),{up}/{len(v)} 轮更高 → {'变差' if worse else '没有变差'}")
            by = {k: statistics.median(x["by"].get(k, 0) for x in v) for k in v[0]["by"]}
            print("    各线程微秒:", ", ".join(f"{k} {x:.4g}" for k, x in sorted(by.items(), key=lambda x: -x[1])[:8]))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("conf")
    p.add_argument("feed")
    p.add_argument("data")
    p.add_argument("dut", nargs="+")
    p.add_argument("--plan", default="500:A8*5,60:A12*3,0:A12*3,500:C4*3")
    p.add_argument("--cpus", type=int, default=2)
    p.add_argument("--rec", default="")
    p.add_argument("--vs", default="", help="另外对这一份也算逐轮倍数")
    p.add_argument("--noise", default="", help="和 --vs 是同一程序的另一份,拿它们之差当波动;中位超出波动、而且至少四分之三的轮次更高,才算变差")
    a = p.parse_args()
    plan = [(int(r), g, float(s), int(n or 1)) for r, g, s, n in (re.fullmatch(r"(\d+):([A-DIJKLS])([\d.]+)(?:\*(\d+))?", x).groups() for x in a.plan.split(","))]
    if any(g in SAMPLE for _, g, _, _ in plan) and not a.rec:
        sys.exit("采样要写 --rec")
    cores = sorted(os.sched_getaffinity(0))
    pre = ["taskset", "-c", ",".join(map(str, cores[: a.cpus]))]
    os.sched_setaffinity(0, cores[a.cpus :])
    rigs, first = {}, {}
    try:
        for x in a.dut:
            name, path = x.split("=", 1)
            path, _, limits = path.partition("@")
            r = shape.Rig(argparse.Namespace(conf=a.conf, feed=a.feed, data=a.data, dut=path, set=limits, dump="", keep=""), pre)
            rigs[name], first[name] = r, r.drops()
            r.sniff = shape.Sniff(r.net)
            r.sniff.start()
            c, u, t = full.Count(r.pid), sum(cpu(r.pid).values()), time.monotonic()
            i = c.now()
            ask = Ask(r)
            r.announce()
            took = shape.quiet(r.pid) - t
            print(json.dumps({"load": name, "secs": round(took, 1), "cpu_s": round((sum(cpu(r.pid).values()) - u) / 1e6, 1), "ginst": c.since(i, c.now())[0], **shape.rss(r.pid), **ask.stop(), **late(r, False)}, ensure_ascii=False), flush=True)
            c.p.kill()
        got = defaultdict(list)
        # 各档也交错开,别让某一档全落在宿主忙的时候
        for k in range(max(n for *_, n in plan)):
            for rate, g, secs, n in plan:
                # 每轮换一个打头的,免得先跑后跑的影响总落在同一份上
                names = list(rigs)[k % len(rigs) :] + list(rigs)[: k % len(rigs)]
                for name, r in [(x, rigs[x]) for x in names] if k < n else ():
                    got[rate, g, name].append(step(r, rate, g, secs, f"{a.rec}.{name}"))
                    print(json.dumps({"rate": rate, "group": g, "dut": name, **got[rate, g, name][-1]}, ensure_ascii=False), flush=True)
        table(got, next(iter(rigs)), [a.vs] if a.vs else [], a.noise)
        finish(rigs, first)
    finally:
        for r in rigs.values():
            r.close()


if __name__ == "__main__":
    main()
