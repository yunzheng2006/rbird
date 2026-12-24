"""全表内核扫描不能留下一堆临时内存:内核里 50 万条,每 6 秒扫一遍,看扫描前后和途中的常驻内存。只跑 rbird。

扫描线程比写入线程快,不限住在途的批数,临时内存就一直堆到队列满,用完散在堆里还不回去。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cases"))
from common import head  # noqa: E402

COVERS = []
N, SCAN, ROUNDS = 500000, 6, 6
LIMIT = float(os.environ.get("LIMIT", "4"))
CONF = head() + f"""protocol static s {{ ipv4;
include "routes.inc";
}}
protocol kernel k4 {{ kernel table 3100; scan time {SCAN}; ipv4 {{ export all; }}; }}
"""


def run(t):
    import lab

    a = t.lab.node("a")
    a.dummy("eth0", "192.0.2.1/24")
    d = t.dut(a, CONF, files={"rbird.limits": "kernel-share = 100%\n", "routes.inc": "".join(f"route {20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 via 192.0.2.2;\n" for i in range(N))})
    pid = d.pid()
    lab.wait_until("写齐", lambda: int(a.sh(["sh", "-c", "ip route show table 3100 | wc -l"])) == N, 120, 2)
    rss = lambda: int(re.search(r"VmRSS:\s+(\d+)", open(f"/proc/{pid}/status").read())[1]) / 1024
    tid = next(x for x in os.listdir(f"/proc/{pid}/task") if open(f"/proc/{pid}/task/{x}/comm").read() == "krt-scan\n")

    # 平时扫描线程不干活,一轮里它用了 CPU 就是扫过一遍
    def spent():
        x = open(f"/proc/{pid}/task/{tid}/stat").read().rsplit(")", 1)[1].split()
        return (int(x[11]) + int(x[12])) / os.sysconf("SC_CLK_TCK")

    time.sleep(SCAN + 4)
    base, worst, n, c0, cpu0 = rss(), 0.0, 0, spent(), d.cpu_seconds()
    rests = []
    for _ in range(ROUNDS):
        end, top, c = time.monotonic() + SCAN, 0.0, spent()
        while time.monotonic() < end:
            top = max(top, rss())
            time.sleep(0.01)
        rests.append((round(rss() - base, 1), round(top - base, 1)))
        worst = max(worst, top - base)
        n += spent() - c > 0.05
    print(f"扫 {n} 次;各轮末比开头多 / 途中最多多出(MiB):{rests};起点 {base:.0f} MiB;"
          f"扫描线程 {(spent() - c0) / max(n, 1):.2f} 秒/次,整个进程 {(d.cpu_seconds() - cpu0) / max(n, 1):.2f} 秒/次", flush=True)
    assert n >= ROUNDS - 1, "没扫够,这次不算"
    assert worst <= LIMIT, f"途中多出 {worst:.1f} MiB"
