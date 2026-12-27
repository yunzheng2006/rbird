#!/usr/bin/env python3
"""几小时长跑:整机形状下轮换三种状态,看内存、句柄、线程、计数会不会慢慢变。

  python3 compat/bench/soak.py <配置目录> <mrt_feed> <数据目录> <被测程序> [--hours 4] [--phase 300] [--limit 100000]
     [--rate 500] [--live memlive.so]     只在专用实验机里跑;环境与参数见 shape.py

每一轮:
- calm:什么都不做
- churn:重放真实更新,每秒 --rate 条
- flap:每 3 秒弄坏一样再恢复:断一个 OSPF 口的线、断一个 BGP 会话,轮着来
- 复原:全部会话断开重连、重新灌一遍,停稳。这时的状态应当与第一轮完全一样

每 30 秒输出一行采样。每轮复原后存一份路由表、内核、各对端手里的路由,与第一轮逐条比;不同就记下来。
`--limit` 限每个对端的条数:要的是跑得久、断得多,不是表大。
`--live` 给一个预加载库(写 MEMLIVE 指定的文件),直接数没释放的字节,不受分配器缓存影响。

判断看每轮 calm 末尾的值:去掉前两轮(各种缓冲长到够用),对其余的做直线拟合,给出每小时涨多少。
返回 1:进程没了、有会话恢复不了、句柄或线程数变了、复原后与第一轮不同。内存只报数,由人对照官方来判。
"""
import argparse
import collections
import glob
import json
import os
import random
import re
import statistics
import subprocess
import sys
import tempfile
import time

import shape  # 导入时就换进独立的网络命名空间,不是专用实验机直接退出

sys.path.append(os.path.join(shape.HERE, "../cases"))  # 放最后:不要盖掉本目录的同名模块
from common import every  # noqa: E402


def sample(r, live):
    pid = r.pid
    st = open(f"/proc/{pid}/status").read()
    g = lambda k: int(re.search(rf"{k}:\s+(\d+)", st)[1])
    fds = collections.Counter(re.sub(r"\d+", "N", os.readlink(p)) for p in glob.glob(f"/proc/{pid}/fd/*") if os.path.islink(p))
    d = {"rss": g("VmRSS"), "anon": g("RssAnon"), "hwm": g("VmHWM"), "threads": g("Threads"), "fds": sum(fds.values()), "maps": sum(1 for _ in open(f"/proc/{pid}/maps"))}
    if live and os.path.exists(live):
        x = open(live).read().strip().split("\n")[-1].split("|")
        if len(x) == 2 and len(x[0].split()) == 4:
            d["calls"], d["live"], d["blocks"] = map(int, x[0].split()[1:])
            d["grew"] = x[1].split()[:12]
    return d, fds


def counts(r):
    """停稳后应当每轮都一样的数。"""
    t = shape.ctl(r.sock, "show protocols all")
    routes = {}
    for k in r.c.bgp:
        m = re.search(rf"^{k} .*?(?=^\S|\Z)", t, re.M | re.S)
        routes[k] = re.findall(r"Routes:\s+(.*)", m[0]) if m else None
    return {"routes": routes, "tables": shape.ctl(r.sock, "show route count").strip().split("\n"), "kernel": shape.kernel(r.pid)}


def settle(r, t=300):
    shape.until("OSPF 恢复", r.full, t)
    shape.until("BGP 恢复", lambda: not r.down(), t)
    shape.quiet(r.pid)


def feed(r, say, only=None):
    """灌表并确认真的写进了连接;没写成的等一等再来,仍不成就停。"""
    for k, f in r.feeds.items():
        if not f.total or (only and k != only):
            continue
        for n in range(4):
            with f.cv:
                f.lines[:] = [x for x in f.lines if x[:1] != ["sent"]]
            f.cmd("announce")
            if f.want("sent", 300)[1] == "true":
                break
            say(resend=k, times=n + 1)
            time.sleep(3)
        else:
            raise SystemExit(f"{k}:表送不出去")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("conf")
    p.add_argument("feed")
    p.add_argument("data")
    p.add_argument("dut")
    p.add_argument("--hours", type=float, default=4)
    p.add_argument("--phase", type=float, default=300)
    p.add_argument("--limit", type=int, default=100000)
    p.add_argument("--rate", type=int, default=500)
    p.add_argument("--live", default="")
    p.add_argument("--set", default="")
    p.add_argument("--keep", default="")
    a = p.parse_args()
    a.dump = "yes"  # 让对端记下收到的每条路由
    out = tempfile.mkdtemp(prefix="soak-")
    live, env = "", ()
    if a.live:
        live = out + "/live"
        # 只给被测本身装上,别的子进程不带
        env = (("LD_PRELOAD", a.live), ("MEMLIVE", live), ("MEMLIVE_SECS", "10"), ("MEMLIVE_BASE", str(int(3 * a.phase))))
    r = shape.Rig(a, limit=a.limit, env=env)
    say = lambda **x: print(json.dumps(x, ensure_ascii=False), flush=True)
    bad, calm, first, rnd = [], [], None, random.Random(3)
    try:
        t0 = time.monotonic()
        hours = lambda: round((time.monotonic() - t0) / 3600, 3)
        feed(r, say)
        settle(r)
        base_fd = None
        cycle = 0
        ports = sorted(r.c.ospf)
        while hours() < a.hours:
            for phase in ("calm", "churn", "flap"):
                r.rate(a.rate if phase == "churn" else 0)
                end, shown, n, gone = time.monotonic() + a.phase, 0, 0, set()
                while time.monotonic() < end:
                    if phase == "flap":
                        if n % 2:
                            k = rnd.choice([k for k in r.feeds if k not in gone] or list(r.feeds))
                            with r.feeds[k].cv:
                                r.feeds[k].lines.clear()
                            r.feeds[k].cmd("drop")
                            r.feeds[k].want("dropped")
                            gone.add(k)
                        else:
                            i = rnd.choice(ports)
                            r.net.d.sh(f"ip link set {i} down; sleep 1; ip link set {i} up")
                        n += 1
                    time.sleep(3)
                    # 连回来的对端照真的来:重新把表发一遍
                    for k in [k for k in gone if any(l[:1] == ["connected"] for l in list(r.feeds[k].lines))]:
                        gone.discard(k)
                        if r.feeds[k].total:
                            feed(r, say, k)
                    if r.dut.poll() is not None:
                        raise SystemExit(f"进程没了:退出码 {r.dut.returncode}\n{open(r.log).read()[-3000:]}")
                    if time.monotonic() - shown >= 30:
                        shown = time.monotonic()
                        s, _ = sample(r, live)
                        say(h=hours(), cycle=cycle, phase=phase, flaps=n, **s)
                # 对端那头读到的事件不用留着
                for f in r.feeds.values():
                    with f.cv:
                        f.lines.clear()
                if phase == "calm":
                    s, fds = sample(r, live)
                    calm.append((hours(), s))
                    now = (s["threads"], dict(fds))
                    if cycle == 1:
                        base_fd = now
                    elif base_fd and now != base_fd:
                        bad.append(f"第 {cycle} 轮:线程或句柄变了 {base_fd} -> {now}")
                        say(bad=bad[-1])
            r.rate(0)
            settle(r)
            for f in r.feeds.values():
                f.cmd("drop")
                f.want("dropped")
            time.sleep(5)
            settle(r)
            feed(r, say)
            settle(r)
            to = f"{out}/{'first' if first is None else 'now'}"
            r.dump(to)
            c = counts(r)
            if first is None:
                first = c
            else:
                x = subprocess.run([sys.executable, os.path.join(shape.HERE, "../bestdiff.py"), "diff", out + "/first", to], capture_output=True, text=True)
                read = lambda f: open(f).read()
                was = sorted(glob.glob(out + "/first/to-*"))
                # 第一轮没存全、或存下的全是空的,逐份比也是"没有不同"
                if len(was) != len(r.feeds) or not any([read(f) for f in was]):
                    raise SystemExit(f"第一轮各对端手里的路由没存全:{len(was)} 份,该有 {len(r.feeds)} 份,或全是空的")
                diff = [os.path.basename(f) for f in was if read(f) != read(f"{to}/{os.path.basename(f)}")]
                same = {k: c[k] == first[k] for k in c}
                say(h=hours(), cycle=cycle, back=x.stdout.strip().split("\n")[-1], peers_differ=diff, same=same)
                alike = every(same.values(), bool, 3)
                if x.returncode or diff or not alike:
                    bad.append(f"第 {cycle} 轮复原后与第一轮不同:{x.stdout[:1500]} {diff} {same}")
                    if not alike:
                        say(first=first, now=c)
            cycle += 1
        rest = calm[2:]
        if len(rest) > 2:
            t = [h for h, _ in rest]
            slope = lambda k: round(statistics.linear_regression(t, [s[k] for _, s in rest]).slope, 1)
            keys = [k for k in ("rss", "anon", "live", "blocks") if k in rest[0][1]]
            say(per_hour={k: slope(k) for k in keys}, first={k: rest[0][1][k] for k in keys}, last={k: rest[-1][1][k] for k in keys}, unit="rss、anon 是 KiB,live 是字节", grew=calm[-1][1].get("grew"))
        log = open(r.log).read()
        say(cycles=cycle, bug=len(re.findall("<(?:BUG|FATAL)>", log)), log_bytes=len(log), bad=bad)
    finally:
        r.close()
    sys.exit(bool(bad))


main()
