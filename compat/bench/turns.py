#!/usr/bin/env python3
"""几个程序轮流跑同一份负载,比每条前缀变化花多少 CPU。怎么量、怎么报见同目录 README.md。

  python3 compat/bench/turns.py <配置目录> <mrt_feed> <数据目录> 名字=程序[@limits] … [选项]     只在专用实验机里跑
     bird=/usr/local/sbin/bird  old=…/rbird  new=…/rbird@shards=1,bgp-threads=1

环境与 `shape.py` 相同,每个程序各搭一份,同时装着全表;一次只让一个干活,干完一段换下一个。
共用的宿主上同一个程序每段能差两倍,先跑完一个再跑另一个,比出来的多半是宿主的忙闲。

  --plan 500:A8*5,60:A12*3,0:A12*3,500:C4*3     每秒多少条:量什么、几秒 * 几段
     A 周期与指令,B 末级缓存与数据页表,C 一级缓存,D 分支与指令页表,S 系统调用次数,P 不挂计数器只量 CPU 时间(挂着时 perf 在线程切换上的开销会算进去);L 延迟(一段至少 25 秒,hello 要能抓到间隔):控制口用时、OSPF hello 与 BFD 发包晚了多少;W 写内核:每条变化让内核写了几次、其中几次真变了、探针从对端发出到进内核几毫秒(数次数和旁听都会让写内核变贵,别拿这段的 CPU 去比);I、J、K、N 按函数采样一级指令缓存不命中、用户态周期、末级缓存缺失、用户态指令(要 --rec)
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
import socket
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

sys.path.append(os.path.join(shape.HERE, "../cases"))  # 放最后:不要盖掉本目录的同名模块
from common import every  # noqa: E402

GROUPS = {
    # 硬件计数器一次最多四个:多了会轮流复用,低负载时严重失真
    "A": ["cycles:u", "instructions:u", "cycles:k", "instructions:k", "context-switches", "cpu-migrations"],
    "B": ["cache-references:u", "cache-misses:u", "dTLB-load-misses:u"],
    "C": ["L1-dcache-load-misses:u", "L1-icache-load-misses:u"],
    "D": ["branch-misses:u", "iTLB-load-misses:u", "cache-misses:k"],
    # 系统调用次数:走跟踪点,不占硬件计数器;本身有开销,别和计时的段混着看
    "S": ["raw_syscalls:sys_enter"] + ["syscalls:sys_enter_" + x for x in "epoll_wait epoll_pwait2 recvfrom recvmsg recvmmsg sendto sendmsg sendmmsg read write writev futex".split()],
}
SAMPLE = {"I": ("L1-icache-load-misses:u", 211), "J": ("cycles:u", 20011), "K": ("cache-misses:u", 101), "N": ("instructions:u", 20011)}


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
    if must and not every(n.values(), bool, 2):
        sys.exit(f"段太短,没抓到间隔:{n}")
    return {f"{k} 最多晚毫秒": ms[k] if n[k] else None for k in ms} | {f"{k} 个数": v for k, v in n.items()}


class Walk(threading.Thread):
    """一遍接一遍地翻整表,边收边丢:不收的话对方写满缓冲就停,量到的就不是遍历了。"""

    def __init__(self, r):
        super().__init__(daemon=True)
        self.r, self.go, self.runs = r, True, []
        self.start()

    def run(self):
        while self.go:
            t, n, tail = time.monotonic(), 0, b""
            with socket.socket(socket.AF_UNIX) as c:
                c.settimeout(120)
                c.connect(self.r.sock)
                c.recv(4096)  # 问候
                c.sendall(b"show route\n")
                while not re.search(rb"(?:^|\n)[089]\d{3} [^\n]*\n$", tail):
                    d = c.recv(1 << 20)
                    if not d:
                        return
                    n += d.count(b"\n")
                    tail = (tail + d)[-400:]
            self.runs.append((time.monotonic() - t, n))

    def stop(self):
        self.go = False
        self.join()
        if not self.runs or self.runs[0][1] < 1000000:
            sys.exit(f"没翻完过整表:{self.runs}")
        return {"翻整表遍数": len(self.runs), "每遍秒": [round(t, 1) for t, _ in self.runs][:8], "每遍行数": [n for _, n in self.runs][:8]}


def burst(r):
    """撤掉最大的那一路全表,同时一遍接一遍翻整表,看挡不挡控制口、OSPF、BFD(RIB-008)。"""
    k = max((k for k in r.feeds if r.c.bgp[k]["af"] == "4"), key=lambda k: r.feeds[k].total)
    late(r, False)
    walk, ask, t = Walk(r), Ask(r), time.monotonic()
    time.sleep(1)
    with r.feeds[k].cv:  # 灌表时的回执还留着,不清掉会当成这次的
        r.feeds[k].lines[:] = [l for l in r.feeds[k].lines if l and l[0] != "sent"]
    r.feeds[k].cmd("withdraw")
    if r.feeds[k].want("sent", 300)[1] != "true" or r.feeds[k].total < 1000000:
        sys.exit(f"没撤成整路全表:{r.feeds[k].total}")
    time.sleep(max(0, 25 - (time.monotonic() - t)))
    out = {"撤回条数": r.feeds[k].total, **walk.stop(), **ask.stop(), "撤完停稳秒": round(shape.quiet(r.pid) - t, 1), **late(r)}
    left = shape.ctl(r.sock, f"show route protocol {k} count").split("\n")[0]
    if not left.startswith("0 of "):
        sys.exit(f"撤完还有:{left}")
    return {**out, "撤后这一路还剩": left}


THP = "/sys/kernel/mm/transparent_hugepage/"


def pages(rigs):
    """每份的常驻、其中的大页(MiB),以及内核让不让它用大页。"""
    out = {}
    for n, r in rigs.items():
        with open(f"/proc/{r.pid}/smaps_rollup") as f:
            m = dict(re.findall(r"^(\w+):\s+(\d+) kB", f.read(), re.M))
        with open(f"/proc/{r.pid}/status") as f:
            on = re.search(r"^THP_enabled:\s+(\d)", f.read(), re.M)
        out[n] = {"常驻": int(m["Rss"]) >> 10, "大页": int(m["AnonHugePages"]) >> 10, "可用大页": on and int(on[1])}
    return out


def collapse(rigs):
    """真机跑久了,后台早把能合的大页合好了;默认每 10 秒只扫 16 MiB,四份要扫十几分钟。先临时调快,合到不再变,再恢复默认才计时。"""
    # 要不到整块内存时后台默认歇 60 秒,看着像合完了,所以也调短;并先把零碎内存归整
    fast = {"pages_to_scan": "262144", "scan_sleep_millisecs": "200", "alloc_sleep_millisecs": "200"}

    def level():
        """能用大页的几份:都占常驻七成以上,彼此相差不超过 32 MiB。"""
        v = [(x["大页"], x["常驻"]) for x in pages(rigs).values() if x["可用大页"]]
        # 一份能用大页的都没有就抛 Short:合不合得成无从谈起,不必等满十分钟
        return every(v, lambda x: x[0] >= 0.7 * x[1], 1) and max(v)[0] - min(v)[0] <= 32
    show = lambda: {k: open(THP + k).read().strip() for k in ("enabled", "defrag", *("khugepaged/" + x for x in ("max_ptes_none", *fast)))}
    was, before = {k: open(THP + "khugepaged/" + k).read() for k in fast}, pages(rigs)
    try:
        for k, v in fast.items():
            with open(THP + "khugepaged/" + k, "w") as f:
                f.write(v)
        last, still, end, tick = None, 0, time.monotonic() + 600, 0
        while (still < 4 or not level()) and time.monotonic() < end:
            if tick % 6 == 0:
                with open("/proc/sys/vm/compact_memory", "w") as f:
                    f.write("1")
            tick += 1
            time.sleep(5)
            now = [x["大页"] for x in pages(rigs).values()]
            still, last = still + 1 if now == last else 0, now
    finally:
        for k, v in was.items():
            with open(THP + "khugepaged/" + k, "w") as f:
                f.write(v)
    print(json.dumps({"大页设置": show(), "合成前": before, "合成后": pages(rigs), "合稳了": still >= 4 and level()}, ensure_ascii=False), flush=True)
    if not level():
        sys.exit("大页没合到位,这场不跑")


def finish(rigs, first):
    """整场有没有掉过线;再真断一次,证明掉线数得到。各份同时做。`first`:起好之后各掉过几次。"""
    drops = {n: {k: v - first[n][k] for k, v in r.drops().items()} for n, r in rigs.items()}
    print(json.dumps({"drops": drops}), flush=True)
    bad = {n: r.down() for n, r in rigs.items() if r.down() or not r.full()}
    with ThreadPoolExecutor(len(rigs)) as ex:
        print(json.dumps({"drops_proved": dict(zip(rigs, ex.map(lambda r: r.prove_drops(), rigs.values())))}), flush=True)
    if bad or any(v for d in drops.values() for v in d.values()):
        sys.exit(f"会话掉过,这场不算数:{drops} {bad}")


MINE = set()  # 被测独占的核,`main` 填
PROBE = ""  # 探针的地址,`main` 填


def taken():
    """被测那几个核至今被宿主拿走的微秒。内核没开 PARAVIRT_TIME_ACCOUNTING 时,进程的 CPU 时间里含着它。"""
    with open("/proc/stat") as f:
        return sum(int(x[8]) for x in map(str.split, f) if x and x[0] in MINE) * 1e6 / os.sysconf("SC_CLK_TCK")


TRACE = "/sys/kernel/tracing/kprobe_events"
CALLS = {"new4": "inet_rtm_newroute", "new6": "inet6_rtm_newroute", "del4": "inet_rtm_delroute", "del6": "inet6_rtm_delroute"}


def probes(lines):
    # 只能追加,覆盖会清掉别人的;这个文件又不许移动位置,open(…, "a") 打不开
    fd = os.open(TRACE, os.O_WRONLY | os.O_APPEND)
    for l in lines:
        os.write(fd, l.encode() + b"\n")
    os.close(fd)


def writes(r, rate, secs):
    """量一段写内核:被测让内核写了几次、探针走了多久。

    次数在内核入口数,不能数通知:v4 换上一模一样的路由时内核照样干活,却不发通知。通知只用来看探针。
    两样都只在这一段里开,免得别的段替它付钱。
    """
    probes(f"p:rbench/{k} {v}" for k, v in CALLS.items())
    try:
        return counted(r, rate, secs)
    finally:
        probes(f"-:rbench/{k}" for k in CALLS)


def counted(r, rate, secs):
    sent = lambda: sum(r.feeds[k].count()[2] for k, _ in r.src)
    src = next(r.feeds[k] for k, _ in r.src if r.c.bgp[k]["af"] == "4")
    krt = shape.Krt(r.net.d, PROBE, 0x440)
    krt.start()
    r.rate(rate)
    time.sleep(3)
    hw = shape.spawn(["perf", "stat", "-x", ",", "-e", ",".join("rbench:" + k for k in CALLS), "-p", str(r.pid)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    time.sleep(0.4)
    n, w, ms, each, lost, end = sent(), dict(krt.n), [], [], 0, time.monotonic() + secs
    while time.monotonic() < end:
        src.cmd(f"probe {PROBE}")
        _, on, at = src.want("probe")
        q, stop = krt.at[24 if on == "1" else 25], time.monotonic() + 5
        while not (q and q[-1] >= float(at)) and time.monotonic() < stop:
            time.sleep(0.002)
        hit = [x for x in q if x >= float(at)]
        if hit:
            ms.append((hit[0] - float(at)) * 1000)
            each.append([on, round(ms[-1], 2)])
        lost += not hit
        time.sleep(0.4)
    n, w = sent() - n, sum(krt.n[k] - w[k] for k in (24, 25))
    hw.send_signal(signal.SIGINT)
    c = {f[2].split(":")[1]: int(f[0]) for f in (l.split(",") for l in hw.communicate()[1].splitlines()) if len(f) > 4 and f[0].isdigit()}
    if set(c) != set(CALLS):
        sys.exit(f"没数到写内核的次数:{c}")
    krt.go = False  # 下一条通知到了就退,套接字随之关掉
    src.cmd(f"probe {PROBE}")
    src.want("probe")
    krt.join(5)
    if krt.is_alive():
        sys.exit("旁听没停下来,后面的段会替它付钱")
    r.rate(0)
    time.sleep(0.5)
    if krt.lost or rate and not n or not ms:
        sys.exit(f"旁听丢了 {krt.lost} 次通知,发了 {n} 条,探针到了 {len(ms)} 个:这段不算数")
    n = n or secs
    return {"每条写入": (c["new4"] + c["new6"]) / n, "每条删除": (c["del4"] + c["del6"]) / n, "内核真变": w / n, "探针中位毫秒": statistics.median(ms), "探针最长毫秒": max(ms), "探针个数": len(ms), "探针没到": lost, "by": {}, "每个探针 1 宣告 0 撤销": each}


def step(r, rate, g, secs, rec):
    """让一个程序干一段活,返回每条变化(没有变化时每秒)的各项开销。"""
    sent = lambda: sum(r.feeds[k].count()[2] for k, _ in r.src)
    if g == "W":
        return writes(r, rate, secs)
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
    # P 段不挂计数器,只读 CPU 时间:perf 每次线程切换都要存取计数器,这份开销会算进被测的 CPU 时间,切换越多加得越多
    c = Count(r.pid, g, rec) if g != "P" else None
    n, a, s, w = sent(), cpu(r.pid), split(r.pid), taken()
    time.sleep(secs)
    n, b, w = sent() - n, cpu(r.pid), taken() - w
    u, k = (y - x for x, y in zip(s, split(r.pid)))
    hw = c.stop() if c else {}
    r.rate(0)
    time.sleep(0.5)
    if rate and not n:
        sys.exit(f"要每秒 {rate} 条,却一条都没发:配置里没有写 share 的对端")
    per = n or secs
    by = {k: (v - a.get(k, 0)) / per for k, v in b.items()}
    all = sum(by.values())
    # 段短时刻度(10 毫秒)偏粗:看多段的中位数
    return {"CPU 微秒": all, "被拿走": w / per, "用户态": all * u / ((u + k) or 1), "内核态": all * k / ((u + k) or 1), **{k: v / per for k, v in hw.items()}, "by": by}


def table(got, first, vs=(), noise=""):
    def med(v):
        n = 0 if max(v) >= 100 else 2
        return f"{statistics.median(v):.{n}f} [{min(v):.{n}f}-{max(v):.{n}f}]"

    for (rate, g, name), v in got.items():
        if g in SAMPLE:
            continue
        keys = [k for k in v[0] if k != "by" and not isinstance(v[0][k], list)]
        print(f"{rate}/秒 {name} {len(v)} 段:", ", ".join(f"{k} {med([x[k] for x in v if k in x])}" for k in keys))
        if g in ("A", "P"):
            # 同一轮里挨着跑的两段,宿主忙闲相近:先逐轮求比值再取中位数,比两个中位数相除稳
            for to in dict.fromkeys([first, *vs]):
                if name == to:
                    continue
                full_cost = {"CPU 时间": lambda x: x["CPU 微秒"], "扣掉被拿走": lambda x: max(x["CPU 微秒"] - x["被拿走"], 1), "周期": lambda x: x["cycles:u"] + x["cycles:k"], "用户态指令": lambda x: x["instructions:u"]}
                cost = full_cost if g == "A" else dict(list(full_cost.items())[:2])
                ratio = {k: [f(x) / f(y) for x, y in zip(v, got[rate, g, to])] for k, f in cost.items()}
                print(f"    逐轮对 {to} 的倍数:", ", ".join(f"{k} {med(x)}" for k, x in ratio.items()))
                if noise and to in vs and name not in (first, noise):
                    # 同一程序装了两份:它们逐轮之差就是这一场的波动
                    for k in ("CPU 时间", "周期")[: 2 if g == "A" else 1]:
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
    p.add_argument("--burst", action="store_true", help="计时的都做完后,各份轮流撤掉整路全表、同时翻整表,量控制口与 hello、BFD 晚多少")
    p.add_argument("--thp", action="store_true", help="计时之前先让后台把透明大页合成到位(临时调快,合完恢复),比开不开大页时用")
    p.add_argument("--vs", default="", help="另外对这一份也算逐轮倍数")
    p.add_argument("--keep", default="", help="结束时把各份的日志拷到这个目录")
    p.add_argument("--noise", default="", help="和 --vs 是同一程序的另一份,拿它们之差当波动;中位超出波动、而且至少四分之三的轮次更高,才算变差")
    a = p.parse_args()
    global PROBE
    PROBE = shape.spare(a.data)
    plan = [(int(r), g, float(s), int(n or 1)) for r, g, s, n in (re.fullmatch(r"(\d+):([A-DIJKNLPSW])([\d.]+)(?:\*(\d+))?", x).groups() for x in a.plan.split(","))]
    if any(g in SAMPLE for _, g, _, _ in plan) and not a.rec:
        sys.exit("采样要写 --rec")
    cores = sorted(os.sched_getaffinity(0))
    pre = ["taskset", "-c", ",".join(map(str, cores[: a.cpus]))]
    os.sched_setaffinity(0, cores[a.cpus :])
    MINE.update(f"cpu{c}" for c in cores[: a.cpus])
    rigs, first = {}, {}
    try:
        for x in a.dut:
            name, path = x.split("=", 1)
            path, _, limits = path.partition("@")
            r = shape.Rig(argparse.Namespace(conf=a.conf, feed=a.feed, data=a.data, dut=path, set=limits, dump="", keep=a.keep and os.path.join(a.keep, name + ".log")), pre)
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
        if a.thp:
            collapse(rigs)
        got = defaultdict(list)
        # 各档也交错开,别让某一档全落在宿主忙的时候
        for k in range(max(n for *_, n in plan)):
            # 各种段也逐轮倒个次序:挂计数器的(A)和不挂的(P)谁先谁后不固定
            for rate, g, secs, n in plan[:: -1 if k % 2 else 1]:
                # 每轮换一个打头的,免得先跑后跑的影响总落在同一份上
                names = list(rigs)[k % len(rigs) :] + list(rigs)[: k % len(rigs)]
                for name, r in [(x, rigs[x]) for x in names] if k < n else ():
                    t = time.time()
                    x = step(r, rate, g, secs, f"{a.rec}.{name}")
                    # 起止时刻用来对宿主那边的忙闲;大页每段都看一眼(都用列表,汇总时不当成开销)
                    x["起止"], x["大页兆"] = [round(t, 3), round(time.time(), 3)], [v["大页"] for v in pages({name: r}).values()]
                    got[rate, g, name].append(x)
                    print(json.dumps({"rate": rate, "group": g, "dut": name, **got[rate, g, name][-1]}, ensure_ascii=False), flush=True)
        table(got, next(iter(rigs)), [a.vs] if a.vs else [], a.noise)
        print(json.dumps({"计时之后": pages(rigs)}, ensure_ascii=False), flush=True)
        for name, r in rigs.items() if a.burst else ():
            print(json.dumps({"burst": name, **burst(r)}, ensure_ascii=False), flush=True)
        finish(rigs, first)
    finally:
        for r in rigs.values():
            r.close()


if __name__ == "__main__":
    main()
