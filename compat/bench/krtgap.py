#!/usr/bin/env python3
"""内核里缺一大块时带 `-R` 接手:等收齐再对账,把缺的补上。看补得多快、旁边的程序最长等多久。

  unshare -n python3 krtgap.py <mrt_feed> <数据目录> <编号> <被测程序> [--set rbird.limits 的内容,逗号分行]

只在实验机里跑。先灌全表写进内核,强杀进程(路由留着),清掉几大片地址,再带 `-R` 起来。
两件事必须成立,否则报错:收齐之前没有动内核;补完之后和原来逐条相同。
"""
import argparse
import json
import multiprocessing
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import full
from krtfill import content, links

GAPS = ["ip route flush table 100 root 64.0.0.0/2", "ip route flush table 100 root 192.0.0.0/3", "ip -6 route flush table 100 root 2a00::/8"]


class Watch:
    """旁听内核路由通知:加、换、删各几条,途中最少剩几条。丢了通知就作废。"""

    def __init__(self):
        self.c, child = multiprocessing.Pipe()
        self.p = multiprocessing.Process(target=self.loop, args=(child,), daemon=True)
        self.p.start()
        if self.c.recv() != "ready":
            raise SystemExit("旁听没起来")

    @staticmethod
    def loop(c):
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
        s.setsockopt(socket.SOL_SOCKET, 33, 512 << 20)  # SO_RCVBUFFORCE
        s.bind((0, 0x40 | 0x400))  # IPv4、IPv6 路由
        s.settimeout(0.2)
        c.send("ready")
        add = new = gone = now = low = lost = 0
        while True:
            try:
                b = s.recv(1 << 16)
            except TimeoutError:
                b = b""
                if c.poll():
                    if c.recv() == "stop":
                        return
                    c.send({"added": add, "replaced": new, "deleted": gone, "lowest": low, "lost": lost})
                    add = new = gone = now = low = lost = 0
                continue
            except OSError:
                lost += 1
                continue
            i = 0
            while i + 28 <= len(b):
                n, kind, flags = struct.unpack_from("=IHH", b, i)
                if b[i + 20] == 100:
                    if kind == 25:
                        gone, now = gone + 1, now - 1
                        low = min(low, now)
                    elif flags & 0x100:
                        new += 1
                    else:
                        add, now = add + 1, now + 1
                i += (n + 3) & ~3

    def take(self):
        self.c.send("take")
        return self.c.recv()


def conf():
    c = full.CONF % {"kernel": full.KERNEL}
    for old, new in (
        ("template bgp core {\n", "template bgp core {\n  graceful restart on;\n"),
        ("protocol kernel k4 {", "protocol kernel k4 { graceful restart on;"),
        ("protocol kernel k6 {", "protocol kernel k6 { graceful restart on;"),
        ("router id 192.0.2.1;\n", "router id 192.0.2.1;\ngraceful restart wait 120;\n"),
    ):
        if c.count(old) != 1:
            raise SystemExit("full.py 里的配置换过了")
        c = c.replace(old, new)
    # 只留一个会话:没人应答的会让恢复一直等到超时
    skip = ("protocol bgp core1", "protocol bgp peer")
    return "\n".join(l for l in c.split("\n") if not l.startswith(skip))


def main():
    p = argparse.ArgumentParser()
    for n in ("feed", "data", "peer", "dut"):
        p.add_argument(n)
    p.add_argument("--set", default="")
    p.add_argument("--rounds", type=int, default=2)
    p.add_argument("--max", type=int, default=0, help="只灌这么多条,试通脚本用")
    p.add_argument("--name", default="")
    a = p.parse_args()
    full.guard()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    links()
    d, name = tempfile.mkdtemp(), a.name or os.path.basename(a.dut)
    with open(d + "/b.conf", "w") as f:
        f.write(conf())
    extra = []
    if a.set:
        with open(d + "/limits", "w") as f:
            f.write(a.set.replace(",", "\n"))
        extra = ["--limits", d + "/limits"]
    more = [f"max={a.max}"] if a.max else []
    feed = full.Feed(a.feed, "peer", "192.0.2.10:179", 64496, "46", "203.0.113.1", "2001:db8:f::1", f"file={a.data}/{a.peer}", "lp=100", "gr=1", *more)
    probe, watch, x = full.Probe(), Watch(), None

    def start(*o):
        x = full.Dut(os.path.abspath(a.dut), d, "", [*extra, *o], True)
        feed.want("connected", 60)
        return x

    def announce():
        feed.cmd("announce")
        feed.want("sent", 300)

    try:
        x = start()
        x.settle()
        announce()
        x.settle(quiet=2)
        n, was = full.kernel(), content()
        print(name, "灌完", n, *was, flush=True)
        for _ in range(a.rounds):
            x.p.kill()
            x.p.wait(60)
            if full.kernel() != n:
                raise SystemExit(f"强杀之后内核变了:{full.kernel()}")
            for q in GAPS:
                full.sh(q)
            left = full.kernel()
            probe.take()
            watch.take()
            x = start("-R")
            time.sleep(1)
            if full.kernel() != left:
                raise SystemExit("没等收齐就动了内核")
            t, first = time.time(), None
            announce()
            while (k := full.kernel())[0] < n[0] or k[1] < n[1]:
                if first is None and k[0] > left[0]:
                    first = time.time() - t
                if time.time() - t > 170:
                    raise SystemExit(f"补不齐:{k},应为 {n}")
                time.sleep(0.02)
            took = time.time() - t
            x.settle(quiet=1.5)
            r = {"left": left, "first_s": round(first or took, 1), "full_s": round(took, 1), "cpu_s": round(x.cpu(), 1), "probe_ms": probe.take(), "missing": n[0] + n[1] - left[0] - left[1], "routes": watch.take()}
            print(name, "接手", json.dumps(r), flush=True)
            if r["routes"]["lost"]:
                raise SystemExit("旁听丢了通知,这场不算数")
            if content() != was:
                raise SystemExit("补完和原来不同")
    except BaseException:
        print(open(d + "/out").read()[-1500:], file=sys.stderr)
        raise
    finally:
        if x:
            x.p.terminate()
            x.p.wait(120)
        feed.p.kill()
        probe.p.kill()
        watch.p.kill()


main()
