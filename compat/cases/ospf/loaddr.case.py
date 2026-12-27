"""被测节点自己的地址增删之后,LSA 跟着变:对端的数据库和路由多久更新。v2、v3 各看两种挂法:

  lo   地址挂在环回口,环回口写在区里(`interface "lo" { stub; }`):进 Router-LSA(v3 是 Prefix-LSA)
  svc  地址挂在普通网卡,经 direct 引入:是 E1 外部 LSA
v3 只在有链路本地地址的接口上运行,环回口没有,所以先给它配一个。

每轮加、删各一次,隔 6.5 秒:同一条 LSA 5 秒内不重发,隔够了量到的才是本来的快慢。
3 秒的界:两边每 1 秒调度一次,本机最多等一次、对端最多等一次,另留 1 秒。
"""
import os
import re
import statistics
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402
from ospfcap import must  # noqa: E402
from ospfnet import full  # noqa: E402

import lab  # noqa: E402

COVERS = ["OSPF-015"]
BREAKS = [
    ("lo 加地址:3 秒内对端的库和路由都有", 'interface "lo"', 'interface "lx"'),
    ("lo 加地址:对端看到的来源与度量", 'interface "lo"', 'interface "lx"'),
    ("svc 加地址:3 秒内对端的库和路由都有", 'ifname ~ "svc"', 'ifname ~ "svx"'),
    ("svc 加地址:对端看到的来源与度量", "ospf_metric1 = 10", "ospf_metric1 = 11"),
]
MUTATE = BREAKS[0][1:]
ROUNDS = 5
GAP = 6.5
LIMIT = 3
LINK = 'interface "to-%s" { type ptp; cost 100; hello 1; dead 4; };'
# {挂在哪: [(实例, 地址, 数据库里的写法, 对端应看到的)]}
ADDR = {
    "lo": [("core4", "198.18.255.1/32", "stubnet", "I (150/100)"), ("core6", "2001:db8:ffff::1/128", "stubnet", "I (150/100)")],
    "svc": [("core4", "198.18.83.1/32", "external", "E1 (150/110)"), ("core6", "2001:db8:83::1/128", "external", "E1 (150/110)")],
}
NEXT = [("core4", "198.18.255.77/32", "stubnet"), ("core6", "2001:db8:ffff::77/128", "stubnet")]


def conf(n, area, export="none", more=""):
    out = head(n) + more
    for ver, v in (("v2", 4), ("v3", 6)):
        out += f"protocol ospf {ver} core{v} {{ ipv{v} {{ import all; export {export}; }}; area 0 {{ {area} }}; }}\n"
    return out


DUT = conf(1, LINK % "b" + ' interface "lo" { stub; cost 7; };', "filter own", """
protocol direct { ipv4; ipv6; interface "svc"; }
filter own { if source = RTS_DEVICE && ifname ~ "svc" then { ospf_metric1 = 10; accept; } reject; }
""")


def run(t):
    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "to-b", "to-a", ["192.0.2.1/30", "2001:db8:1::1/64"], ["192.0.2.2/30", "2001:db8:1::2/64"], 1)
    a.up("lo", "fe80::9/64")
    a.dummy("svc")
    p = t.peer(b, conf(2, LINK % "a"))
    d = t.dut(a, DUT)

    def indb(inst, net, how):
        return bool(re.search(rf"^\s+{how} {re.escape(net)} ", p(f"show ospf state {inst}").text, re.M))

    def seen(net):
        m = re.search(r"\s(I|IA|E1|E2) (\([0-9/]+\))", p(f"show route {net}").text)
        return " ".join(m.groups()) if m else "无"

    def change(op, items):
        """一起增删,回 {地址: (数据库变了, 路由变了) 各用了几秒};等不到记 None。"""
        ip = "; ".join(f"ip addr {op} {net} dev {dev}" + (" nodad" if op == "add" and ":" in net else "") for dev, _, net, _ in items)
        t0 = time.monotonic()
        a.sh(["sh", "-ec", ip])
        got = {net: [None, None] for _, _, net, _ in items}
        while time.monotonic() - t0 < 10 and any(None in x for x in got.values()):
            for _, inst, net, how in items:
                x = got[net]
                if x[0] is None and indb(inst, net, how) == (op == "add"):
                    x[0] = time.monotonic() - t0
                if x[1] is None and (seen(net) != "无") == (op == "add"):
                    x[1] = time.monotonic() - t0
            time.sleep(0.01)
        return got

    def seqs():
        """a 的 Router-LSA(v2)与 Prefix-LSA(v3)的序号。"""
        out = {}
        for inst, ty in (("core4", "0001"), ("core6", "2009")):
            m = re.findall(rf"^\s*{ty}\s+\S+\s+192\.0\.2\.1\s+([0-9a-f]{{8}})\s", p(f"show ospf lsadb {inst}").text, re.M)
            if len(m) != 1:
                raise lab.Fail(f"{inst}:应有一条 {ty},得到 {m}")
            out[inst] = int(m[0], 16)
        return out

    lab.wait_until("邻居都到 Full", lambda: all(full(q, i, 1) for q in (d, p) for i in ("core4", "core6")), 60, 0.2)
    # 到 Full 时可能还欠一次重发,要等上一次满 5 秒才发出;发出之后再过 5 秒,第一次改动才不会被压住
    time.sleep(13)
    items = [(dev, inst, net, how) for dev, l in ADDR.items() for inst, net, how, _ in l]
    must(t, "开始时都没有", [(indb(i, net, how), seen(net)) for _, i, net, how in items], [(False, "无")] * 4)

    was, took = seqs(), {}
    for k in range(ROUNDS):
        for op in ("add", "del"):
            for net, x in change(op, items).items():
                took.setdefault((op, net), []).append(x)
            if k == 0 and op == "add":
                for dev, l in ADDR.items():
                    must(t, f"{dev} 加地址:对端看到的来源与度量", [seen(net) for _, net, _, _ in l], [w for *_, w in l])
                for i in ("core4", "core6"):
                    t.cmd(d, f"show ospf state {i}")
            time.sleep(GAP)
    for dev, l in ADDR.items():
        for op, zh, end in (("add", "加", "都有"), ("del", "删", "都没了")):
            for _, net, _, _ in l:
                v = took[op, net]
                for i, what in enumerate(("数据库", "路由")):
                    x = [99 if y[i] is None else y[i] for y in v]
                    print(f"{t.impl} {dev} {zh} {net} {what}:中位 {statistics.median(x):.3f},最长 {max(x):.3f} 秒,逐次 {[round(z, 3) for z in x]}", flush=True)
            must(t, f"{dev} {zh}地址:3 秒内对端的库和路由{end}",
                 {net: [sum(y[i] is not None and y[i] <= LIMIT for y in took[op, net]) for i in (0, 1)] for _, net, _, _ in l},
                 {net: [ROUNDS, ROUNDS] for _, net, _, _ in l})
    # 一次变动只该发一份新的
    now = seqs()
    must(t, "环回口的 LSA 换了几次", {i: now[i] - was[i] for i in was}, {i: 2 * ROUNDS for i in was})

    # 紧挨着改:第二次落在 5 秒的最短间隔里,要推迟,但最后必须是新的样子
    old = [("lo", i, net, how) for i, net, how, _ in ADDR["lo"]]
    new = [("lo", *x) for x in NEXT]
    change("add", old)
    a.sh(["sh", "-ec", "; ".join([f"ip addr del {x[2]} dev lo" for x in old] + [f"ip addr add {x[2]} dev lo" for x in new])])
    t0 = time.monotonic()
    end = lambda: [[(indb(i, net, how), seen(net) != "无") for _, i, net, how in l] for l in (old, new)]
    want = [[(False, False)] * 2, [(True, True)] * 2]
    while end() != want and time.monotonic() - t0 < 12:
        time.sleep(0.02)
    print(f"{t.impl} 紧挨着换地址:{time.monotonic() - t0:.3f} 秒", flush=True)
    time.sleep(7)
    must(t, "紧挨着换地址:最后只剩新的", end(), want)
    must(t, "邻居没断过", [full(p, i, 1) for i in ("core4", "core6")], [True, True])
