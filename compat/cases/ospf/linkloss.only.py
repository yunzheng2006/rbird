"""断线与恢复各要多久,与同场官方比(OSPF-012):邻居撤掉、内核里的路由改走另一条、恢复之后回到原来那条。v2、v3 同时量。

    a ──10── b      量的是 a 去 b 的环回地址:平时走 to-b,断了改走 to-c
    └──20── c ──10── b
官方与 rbird 各有一套这样的网,一起开着;每次先量一套再量另一套,单双次换先后。没轮到的那套只有 hello,不占机器。
五种断法:对端那头掉线、本机接口停用、两个方向都静默丢包、只有 b→a 丢包(单向)、没有 BFD 时静默丢包。

判三样,哪样不过都算不过:
  一 绝对界,按配置推:hello 1 秒、dead 4 秒、BFD 100 毫秒 × 3、每秒调度一次。官方自己超了界是环境不对,作废
  二 "邻居"和"路由改完"的中位,不慢于官方 1 秒以上(调度一次的间隔)
  三 "缺路由"(内核里一条都没有的那段,真断流)最长的一次,不比官方最长的多 0.05 秒以上
     本机接口停用时除外:内核自己当场删路由又不发通知,缺多久就等于"路由改完"那个数,随调度的相位在 0 到 1 秒之间,归第二条判
同一条 LSA 5 秒内不重发,所以每次之前都先静 7 秒。

反证:LINKLOSS_SLOW=1 把 rbird 的调度间隔改成 5 秒,必须判不过。
"""
import json
import os
import statistics
import sys
import time
import types

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from ospfnet import *  # noqa: E402, F403

from common import every  # noqa: E402

import lab  # noqa: E402
import routemon  # noqa: E402

COVERS = ["OSPF-012"]
ALONE = True
ROUNDS = 3
SLOWER, HOLE = 1.0, 0.05
SLOW = "tick 5;" if os.environ.get("LINKLOSS_SLOW") else ""
BFD = 'protocol bfd { interface "*" { min rx interval 100 ms; min tx interval 100 ms; multiplier 3; }; }\n'
NETS = {f"{LO4['b']}/32", f"{LO6['b']}/128"}
INST = ("core4", "core6")
LOCAL = "本机接口停用"
WHAT = ("邻居", "路由改完", "缺路由")


def dut(impl, bfd):
    b = " bfd yes;" if bfd else ""
    return head(1) + BFD + KERN + ospf("a", {"to-b": PTP.format(10) + b, "to-c": PTP.format(20) + b}, extra=SLOW if impl == "rbird" else "")


class Net:
    """一套网和里面的被测。"""

    def __init__(self, t, impl):
        self.t, self.impl, self.took, self.kernel = t, impl, {}, {}
        # 两套网的节点名前面加一个字母,别的都一样
        self.ns = build(types.SimpleNamespace(lab=types.SimpleNamespace(node=lambda n: t.lab.node(impl[0] + n))))
        self.a, self.b = self.ns["a"], self.ns["b"]
        for n, i in ((self.a, "to-b"), (self.b, "to-a")):
            n.sysctl(f"net.ipv6.conf.{i}.keep_addr_on_down", 1)
        peers(t, self.ns, bfd="yes")
        self.d = self.a.daemon(impl, dut(impl, True))

    def via(self):
        """{前缀: 出接口}"""
        out = {}
        for r in map(json.loads, self.a.routes(3100).splitlines()):
            n = r["dst"] if "/" in r["dst"] else r["dst"] + ("/128" if ":" in r["dst"] else "/32")
            if n in NETS:
                out[n] = r.get("dev")
        return out

    def on(self, dev):
        return self.via() == dict.fromkeys(NETS, dev)

    def fulls(self, n):
        return every(INST, lambda i: full(self.d, i, n), 2)

    def lost(self):
        return every(INST, lambda i: "to-b" not in self.d(f"show ospf neighbors {i}").text, 2)

    def quiet(self, dev, n):
        settle(self.t, self.d, f"{self.impl} 静下来({dev})", lambda: self.fulls(n) and self.on(dev), quiet=7, timeout=90)

    def bfd_up(self):
        lab.wait_until(f"{self.impl} 的 BFD 起来", lambda: self.d("show bfd sessions").text.count("Up") >= 4, 20)

    def cut(self, yes, sides="ab"):
        for s in sides:
            n, dev = (self.a, "to-b") if s == "a" else (self.b, "to-a")
            n.sh(["nft", f'add table netdev f; add chain netdev f i {{ type filter hook ingress device "{dev}" priority 0; policy drop; }}'] if yes else ["nft", "delete", "table", "netdev", "f"])

    def timed(self, w, act, dev, n, limit):
        """做一件事,等路由都改到 dev、Full 的邻居数到 n,记三个用时。"""
        mon = routemon.Mon(self.a, links=True, table=3100, tight=0.05)
        t0, gone = time.time(), None
        act()
        while not (gone and self.on(dev)):
            if gone is None and (self.fulls(2) if n == 2 else self.lost()):
                gone = time.time() - t0
            if time.time() - t0 > limit + 30:
                raise AssertionError(f"{self.impl} {w}:邻居或路由一直没变过来:{self.via()}")
            time.sleep(0.01)
        time.sleep(1)
        r = mon.stop()
        moved = [e.at - t0 for e in r.pick(table=3100, since=t0, nets=NETS)]
        if not moved:
            raise lab.Fail(f"{self.impl} {w}:路由变了却没听到通知")
        _, first, last = r.short(NETS, 3100, since=t0)
        hole = 0.0 if first is None else (last or time.time()) - first
        self.took.setdefault(w, []).append((gone, max(moved), hole))


def run(t):
    nets = {i: Net(t, i) for i in ("bird", "rbird")}
    both = list(nets.values())
    for x in both:
        x.quiet("to-b", 2)
        x.bfd_up()
    # (断法, 断, 恢复, 界)
    cases = [
        ("对端那头掉线", lambda x: x.b.ip("link set to-a down"), lambda x: x.b.ip("link set to-a up"), 2),
        (LOCAL, lambda x: x.a.ip("link set to-b down"), lambda x: x.a.ip("link set to-b up"), 2),
        ("两个方向都丢包", lambda x: x.cut(True), lambda x: x.cut(False), 2.5),
        ("只有一个方向丢包", lambda x: x.cut(True, "a"), lambda x: x.cut(False, "a"), 2.5),
        ("没有 BFD 时两个方向都丢包", lambda x: x.cut(True), lambda x: x.cut(False), 6),
    ]
    limits = {}
    for w, down, up, limit in cases:
        bfd = not w.startswith("没有")
        if not bfd:
            for x in both:
                x.d.write(dut(x.impl, False))
                x.d("configure")
                lab.wait_until("撤掉 BFD", lambda: "Up" not in x.d("show bfd sessions").text, 20)
            # 对端的会话随后超时,它会断开邻居再建一次;静下来之后才开始量
            for x in both:
                x.quiet("to-b", 2)
        for k in range(ROUNDS):
            order = both if k % 2 == 0 else both[::-1]
            for what, act, dev, n, most in ((w, down, "to-c", 1, limit), (w + ",恢复", up, "to-b", 2, 9)):
                limits[what] = most
                for x in order:
                    x.timed(what, lambda: act(x), dev, n, most)
                for x in order:
                    x.quiet(dev, n)
                    x.kernel.setdefault(what, set()).add(x.a.routes(3100))
            if bfd:
                for x in both:
                    x.bfd_up()

    bad = []
    o, m = nets["bird"], nets["rbird"]
    for w, most in limits.items():
        for i, what in enumerate(WHAT):
            v = {x.impl: [y[i] for y in x.took[w]] for x in both}
            if min(map(len, v.values())) < ROUNDS:
                raise lab.Short(f"{w}:没量满 {ROUNDS} 次:{v}")
            mid, top = ({k: f(x) for k, x in v.items()} for f in (statistics.median, max))
            print(f"{w} {what}:官方中位 {mid['bird']:.3f}、最长 {top['bird']:.3f},rbird 中位 {mid['rbird']:.3f}、最长 {top['rbird']:.3f} 秒", flush=True)
            if i < 2:
                if top["bird"] > most:
                    raise lab.Fail(f"{w} {what}:官方自己用了 {top['bird']:.3f} 秒,超过 {most} 秒,环境不对,这遍作废")
                if top["rbird"] > most:
                    bad.append(f"{w} {what}:rbird 最长 {top['rbird']:.3f} 秒,界 {most} 秒")
                if mid["rbird"] > mid["bird"] + SLOWER:
                    bad.append(f"{w} {what}:rbird 中位 {mid['rbird']:.3f} 秒,官方 {mid['bird']:.3f} 秒,慢了 {SLOWER} 秒以上")
            elif w != LOCAL and top["rbird"] > top["bird"] + HOLE:
                bad.append(f"{w} {what}:rbird 最长断流 {top['rbird']:.3f} 秒,官方 {top['bird']:.3f} 秒")
        if len(o.kernel[w]) != 1:
            raise lab.Fail(f"{w}:官方自己几次静下来的内核路由就不一样,环境不对,这遍作废:{o.kernel[w]}")
        if o.kernel[w] != m.kernel[w]:
            bad.append(f"{w}:静下来之后的内核路由不同:官方 {o.kernel[w]},rbird {m.kernel[w]}")
    if bad:
        raise AssertionError("\n".join(bad))
    t.rec(f"{len(limits)} 种断法与恢复:都在界内,不比官方慢过一次调度,断流不比官方长", True)
