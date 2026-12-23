"""开着 `learn` 的内核协议在扫描途中反复停掉又起来:学来的路由最后一条不缺,转给 BGP 邻居的也一条不缺。

表里放十万条别人写的路由,扫一遍要些时间;随机隔 0 到 200 毫秒重启一次,旧的一轮多半还没扫完。
重启本身会让学来的路由撤一次,官方也一样;不同的只许是时间。
"""
import os
import random
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["KRN-008"]
MUTATE = ("learn;", "")
N = 100000
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
CONF = head(1) + f"""protocol kernel k4 {{ kernel table 3100; scan time 1000; learn; ipv4 {{ import all; export none; }}; }}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import none; export where proto = "k4"; }}; }}
"""
PEER = head(2) + f"protocol bgp d {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import all; export none; }}; }}\n"


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    # 网关不能是邻居自己,否则它不收
    a.dummy("dum0", "198.51.100.1/24")
    cmds = "".join(f"route add {20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 via 198.51.100.2 proto static table 3100\n" for i in range(N))
    subprocess.run(["nsenter", "-t", str(a.p.pid), "-n", "ip", "-batch", "-"], input=cmds, text=True, check=True)
    d, p = t.dut(a, CONF), t.peer(b, PEER)
    want = 0 if t.mutate else N

    def count(x, q=""):
        m = re.search(r"(\d+) of (\d+) routes", x("show route count" + q).text)
        return int(m[1])

    lab.wait_until("第一次学全", lambda: count(d) == want and count(p) == want, 60, 0.2)
    rnd, slow = random.Random(7), []
    for k in range(12):
        for _ in range(rnd.randint(1, 4)):
            d("restart k4")
            time.sleep(rnd.random() * 0.2)
        t0, parts = time.monotonic(), []
        while True:
            n = count(d)
            if not parts or parts[-1] != n:
                parts.append(n)
            if n == want:
                break
            assert time.monotonic() - t0 < 30, f"第 {k} 次重启后 30 秒还缺 {want - n} 条"
            time.sleep(0.01)
        slow.append(round(time.monotonic() - t0, 2))
        lab.wait_until("邻居收齐", lambda: count(p) == want, 30, 0.1)
        time.sleep(0.5)
        t.rec(f"第 {k} 次:停稳后", (count(d), count(p)))
        print(f"{t.impl} 第 {k} 次:{slow[-1]} 秒学全,途中看到的条数 {parts[:12]}")
    t.rec("路由表里的", len(set(re.findall(r"(\S+/24) ", d("show route protocol k4").text))))
