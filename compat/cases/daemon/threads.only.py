"""核再多,默认也不开出一堆线程:线程数与核数无关,空闲时的 CPU 和内存也不随核数增长。只跑 rbird。

先绑核再启动,从 1 核到整机全部核,逐档数线程、量空闲。默认固定一个会话线程、一个分片,要多开得在 `rbird.limits` 里写。
"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["OVL-027"]
CONF = head() + "protocol static s { ipv4; route 198.18.1.0/24 unreachable; }\n"


def run(t):
    got = []
    cpus = sorted(os.sched_getaffinity(0))
    for n in sorted({1, 2, 4, 8, len(cpus)}):
        if n > len(cpus):
            continue
        a = t.lab.node(f"a{n}")
        whole = os.sched_getaffinity(a.p.pid)
        os.sched_setaffinity(a.p.pid, cpus[:n])
        d = t.dut(a, CONF)
        os.sched_setaffinity(a.p.pid, whole)
        pid = d.pid()
        d("show protocols")
        time.sleep(3)

        def used():
            v = [open(f"/proc/{pid}/task/{x}/schedstat").read().split() for x in os.listdir(f"/proc/{pid}/task")]
            return sum(int(x[0]) for x in v) / 1e6

        names = sorted(open(f"/proc/{pid}/task/{x}/comm").read().strip() for x in os.listdir(f"/proc/{pid}/task"))
        c0 = used()
        time.sleep(20)
        ms = (used() - c0) / 20
        got.append((n, len(names), ms, d.rss_kb()))
        print(f"{n} 核:{len(names)} 个线程,空闲每秒用 CPU {ms:.2f} 毫秒,常驻 {d.rss_kb() / 1024:.1f} MB;{' '.join(names)}")
        d.stop()
    assert len(got) > 1, "只有一个核,没有可比的"
    one = got[0]
    for n, th, ms, rss in got[1:]:
        assert th == one[1], f"{n} 核开了 {th} 个线程,1 核 {one[1]} 个"
        assert ms < one[2] * 1.5 + 0.5, f"{n} 核空闲每秒用 {ms:.2f} 毫秒,1 核 {one[2]:.2f}"
        assert rss < one[3] + 6144, f"{n} 核常驻 {rss} kB,1 核 {one[3]}"
    t.rec("线程数", "通过")
