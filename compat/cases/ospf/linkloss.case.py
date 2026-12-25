"""断线与恢复各要多久:邻居撤掉、内核里的路由改走另一条、恢复之后回到原来那条。v2、v3 同时量,与同场官方比。

    a ──10── b      量的是 a 去 b 的环回地址:平时走 to-b,断了改走 to-c
    └──20── c ──10── b
五种断法:对端那头掉线、本机接口停用、两个方向都静默丢包、只有 b→a 丢包(单向)、没有 BFD 时静默丢包。
路由的时刻由旁听内核得到:断开之后这两条前缀最后一次变动。界按配置推:hello 1 秒、dead 4 秒、BFD 100 毫秒 × 3,
每秒调度一次;同一条 LSA 5 秒内不重发,所以每次之前都先静 7 秒。
"""
import json
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from ospfcap import must  # noqa: E402
from ospfnet import *  # noqa: E402, F403

import lab  # noqa: E402
import routemon  # noqa: E402

COVERS = ["OSPF-012"]
MUTATE = ("cost 20;", "cost 5;")
ROUNDS = 3
BFD = 'protocol bfd { interface "*" { min rx interval 100 ms; min tx interval 100 ms; multiplier 3; }; }\n'
NETS = {f"{LO4['b']}/32", f"{LO6['b']}/128"}


def dut(bfd):
    b = " bfd yes;" if bfd else ""
    return head(1) + BFD + KERN + ospf("a", {"to-b": PTP.format(10) + b, "to-c": PTP.format(20) + b})


def run(t):
    ns = build(t)
    a, b = ns["a"], ns["b"]
    for n, i in ((a, "to-b"), (b, "to-a")):
        n.sysctl(f"net.ipv6.conf.{i}.keep_addr_on_down", 1)
    ps = peers(t, ns, bfd="yes")
    d = t.dut(a, dut(True))

    def via():
        """{前缀: 出接口};等价多路径时没有 dev,记 None。"""
        r = [json.loads(x) for x in a.routes(3100).splitlines()]
        return {k: x.get("dev") for x in r for k in [x["dst"] if "/" in x["dst"] else x["dst"] + ("/128" if ":" in x["dst"] else "/32")] if k in NETS}

    on = lambda dev: via() == dict.fromkeys(NETS, dev)
    nbr = lambda i: "to-b" in d(f"show ospf neighbors {i}").text
    fulls = lambda n: all(full(d, i, n) for i in ("core4", "core6"))
    bfd_up = lambda: d("show bfd sessions").text.count("Up") >= 4

    def quiet(dev, n):
        settle(t, d, f"静下来({dev})", lambda: fulls(n) and on(dev), quiet=7, timeout=90)

    def cut(node, dev, yes):
        node.sh(["nft", f'add table netdev f; add chain netdev f i {{ type filter hook ingress device "{dev}" priority 0; policy drop; }}'] if yes else ["nft", "delete", "table", "netdev", "f"])

    def both(yes):
        cut(a, "to-b", yes)
        cut(b, "to-a", yes)

    took = {}

    def timed(w, act, dev, n, limit):
        """做一件事,等路由都改到 dev、Full 的邻居数到 n,记两个用时。"""
        mon = routemon.Mon(a, links=True, table=3100, tight=0.2)
        t0, gone = time.time(), None
        act()
        while not (gone and on(dev)):
            if gone is None and (fulls(n) if n == 2 else not any(map(nbr, ("core4", "core6")))):
                gone = time.time() - t0
            if time.time() - t0 > limit + 30:
                raise lab.Timeout(f"{w}:邻居或路由一直没变过来:{via()}")
            time.sleep(0.01)
        time.sleep(1)
        r = mon.stop()
        moved = [e.at - t0 for e in r.pick(table=3100, since=t0, nets=NETS)]
        if not moved:
            raise lab.Fail(f"{w}:路由变了却没听到通知")
        _, first, last = r.short(NETS, 3100, since=t0)
        # 内核里一条都没有的那段;关本机接口时内核自己先删,不发通知,量不到开头
        hole = 0.0 if first is None else (last or time.time()) - first
        took.setdefault(w, []).append((gone, max(moved), hole))

    quiet("to-b", 2)
    lab.wait_until("BFD 起来", bfd_up, 20)
    cases = [
        ("对端那头掉线", lambda: b.ip("link set to-a down"), lambda: b.ip("link set to-a up"), 2),
        ("本机接口停用", lambda: a.ip("link set to-b down"), lambda: a.ip("link set to-b up"), 2),
        ("两个方向都丢包", lambda: both(True), lambda: both(False), 2.5),
        ("只有一个方向丢包", lambda: cut(a, "to-b", True), lambda: cut(a, "to-b", False), 2.5),
        ("没有 BFD 时两个方向都丢包", lambda: both(True), lambda: both(False), 6),
    ]
    limits = {}
    for w, down, up, limit in cases:
        if w.startswith("没有"):
            d.write(dut(False))
            d("configure")
            lab.wait_until("撤掉 BFD", lambda: "Up" not in d("show bfd sessions").text, 20)
            # 对端的会话随后超时,它会断开邻居再建一次;静下来之后才开始量
            quiet("to-b", 2)
        limits[w], limits[w + ",恢复"] = limit, 9
        for _ in range(ROUNDS):
            timed(w, down, "to-c", 1, limit)
            quiet("to-c", 1)
            if len(took[w]) == 1:
                t.rec(w + ":断开后的内核", a.routes(3100))
            timed(w + ",恢复", up, "to-b", 2, 9)
            quiet("to-b", 2)
            if not w.startswith("没有"):
                lab.wait_until("BFD 回来", bfd_up, 20)
        t.rec(w + ":恢复后的内核", a.routes(3100))
    for w, v in took.items():
        for i, what in enumerate(("邻居", "路由改完", "缺路由")):
            x = [y[i] for y in v]
            print(f"{t.impl} {w} {what}:中位 {statistics.median(x):.3f},最长 {max(x):.3f} 秒,{len(x)} 次", flush=True)
        must(t, f"{w}:{limits[w]} 秒之内", [sum(y[i] <= limits[w] for y in v) for i in (0, 1)], [ROUNDS, ROUNDS])
