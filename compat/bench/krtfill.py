#!/usr/bin/env python3
"""整表在内核里清空、补全各要多久,旁边的程序改路由最长等多久;另记日常更新时各线程的 CPU 和内存。

  unshare -n python3 krtfill.py <mrt_feed> <数据目录> <编号> <被测程序> [--set rbird.limits 的内容,逗号分行]

只在实验机里跑(要建网卡、写内核路由、建内存组)。一路全表;停用内核协议是清空,再启用是补全。
`memory.peak` 算的是整个内存组,含内核替它记的路由表,和进程常驻不是一回事。
最后核对内核里的内容和开始时逐条相同,不同就报错。
"""
import argparse
import glob
import json
import os
import signal
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import full

LINKS = """ip link set lo up; ip link add d0 type dummy; ip link set d0 up; ip addr add 198.51.100.254/24 dev d0
ip -6 addr add 2001:db8::ff/64 dev d0 nodad"""


def links():
    full.sh(LINKS)
    for i in (1, 10, 11, 20, 21):
        full.sh(f"ip addr replace 192.0.2.{i}/32 dev lo")


def content():
    """内核里两族路由各自的校验。"""
    q = "ip {} route show table 100 | sort | sha256sum"
    return [subprocess.run(q.format(v), shell=True, capture_output=True, text=True).stdout[:16] for v in ("", "-6")]


def main():
    p = argparse.ArgumentParser()
    for n in ("feed", "data", "peer", "dut"):
        p.add_argument(n)
    p.add_argument("--set", default="")
    p.add_argument("--rounds", type=int, default=3)
    p.add_argument("--rate", type=int, default=500, help="日常那一段每秒改多少条;0 不做")
    p.add_argument("--secs", type=int, default=60)
    p.add_argument("--max", type=int, default=0, help="只灌这么多条,试通脚本用")
    p.add_argument("--name", default="")
    a = p.parse_args()
    full.guard()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    links()
    d = tempfile.mkdtemp()
    with open(d + "/b.conf", "w") as f:
        f.write(full.CONF % {"kernel": full.KERNEL})
    extra = []
    if a.set:
        with open(d + "/limits", "w") as f:
            f.write(a.set.replace(",", "\n"))
        extra = ["--limits", d + "/limits"]

    group = f"/sys/fs/cgroup/krtfill-{os.getpid()}"
    os.mkdir(group)
    exe = os.path.abspath(a.dut)
    name = a.name or os.path.basename(exe)
    start = f"{d}/{name}"
    with open(start, "w") as f:
        f.write(f'#!/bin/sh\necho $$ > {group}/cgroup.procs || exit 9\nexec {exe} "$@"\n')
    os.chmod(start, 0o755)

    more = [f"max={a.max}", "churn=1"] if a.max else []
    feed = full.Feed(a.feed, "peer", "192.0.2.10:179", 64496, "46", "203.0.113.1", "2001:db8:f::1", f"file={a.data}/{a.peer}", "lp=100", *more)
    x = full.Dut(start, d, "", extra, True)
    probe = full.Probe()

    def say(what, **k):
        print(name, what, json.dumps(k, ensure_ascii=False), flush=True)

    def mem():
        m, g = x.mem(), lambda n: int(open(f"{group}/{n}").read()) >> 20
        return {"rss": m["VmRSS"] >> 10, "hwm": m["VmHWM"] >> 10, "group": g("memory.current"), "group_peak": g("memory.peak")}

    def threads():
        r = {}
        for t in glob.glob(f"/proc/{x.pid}/task/*"):
            try:
                k = open(t + "/comm").read().strip()
                r[k] = r.get(k, 0) + int(open(t + "/schedstat").read().split()[0]) / 1e9
            except OSError:
                pass
        return r

    def announce():
        feed.cmd("announce")
        feed.want("sent", 300)
        x.settle(quiet=2)

    def sent():
        feed.cmd("count")
        return int(feed.want("count")[3])

    def step(what, cmds, done):
        probe.take()
        c, t = x.cpu(), time.time()
        for q in cmds:
            x.ctl(q)
        while not done(full.kernel()):
            if time.time() - t > 180:
                raise SystemExit(f"{what} 等不到:{full.kernel()}")
            time.sleep(0.02)
        took = round(time.time() - t, 2)
        x.settle(quiet=1.0)
        say(what, s=took, cpu_s=round(x.cpu() - c, 2), kernel=full.kernel(), probe_ms=probe.take(), **mem())

    try:
        feed.want("connected", 60)
        x.settle()
        c = x.cpu()
        announce()
        if group.rsplit("/", 1)[1] not in open(f"/proc/{x.pid}/cgroup").read():
            raise SystemExit("被测不在内存组里")
        time.sleep(12)  # 等闲时的收拾做完
        say("灌完", kernel=full.kernel(), cpu_s=round(x.cpu() - c, 2), **mem())
        if a.rate:
            probe.take()
            was, c, n, t = threads(), x.cpu(), sent(), time.time()
            feed.cmd(f"rate {a.rate}")
            feed.want("rate")
            time.sleep(a.secs)
            feed.cmd("rate 0")
            feed.want("rate")
            took, n = time.time() - t, sent() - n
            use = {k: round(v - was.get(k, 0), 3) for k, v in threads().items() if v - was.get(k, 0) > 0.001}
            if n < a.rate * took * 0.8:
                raise SystemExit(f"更新没放够:{took:.0f} 秒 {n} 条")
            say("日常", secs=round(took, 1), sent=n, cpu_s=round(x.cpu() - c, 2), threads=use, probe_ms=probe.take(), **mem())
            announce()  # 更新改过属性,重新宣告一遍
        n, was = full.kernel(), content()
        for _ in range(a.rounds):
            step("清空", ["disable k4", "disable k6"], lambda k: k[0] < 10)
            step("补全", ["enable k4", "enable k6"], lambda k: k[0] >= n[0] and k[1] >= n[1])
        if full.kernel() != n or content() != was:
            raise SystemExit(f"内核内容变了:{full.kernel()},原来 {n}")
        say("内核内容没变", sum=was, **mem())
    except BaseException:
        print(open(d + "/out").read()[-1500:], file=sys.stderr)
        raise
    finally:
        x.p.terminate()
        x.p.wait(120)
        feed.p.kill()
        probe.p.kill()
        try:
            os.rmdir(group)
        except OSError:
            pass


if __name__ == "__main__":
    main()
