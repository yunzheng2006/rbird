"""OSPFv2 / v3:邻居、接口、拓扑、状态、数据库、路由来源与度量、等价多路径、内核。"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from ospfnet import *  # noqa: E402, F403

from common import exits  # noqa: E402
from ospfcap import Cap, must  # noqa: E402

COVERS = ["OSPF-001", "OSPF-004", "OSPF-005", "OSPF-008", "OSPF-009", "OSPF-010", "OSPF-014", "OSPF-016", "CMD-045", "CMD-046", "CMD-047", "CMD-048", "FLT-016"]
MUTATE = ("cost 20;", "cost 21;")
# (该红的条目, 原文, 改坏)
BREAKS = [
    ("OSPF-004 dmz 口发出的 OSPF 报文数为零", "stub; cost 3;", "type ptp; hello 1; cost 3;"),
    ("OSPF-004 dmz 网段", "stub; cost 3;", "stub; cost 4;"),
    ("OSPF-004 b 到 dmz 网段", "stub; cost 3;", "stub; cost 4;"),
    ("OSPF-005 stubnet", "stubnet 198.18.255.1/32 { cost 10; }", "stubnet 198.18.255.1/32 { cost 11; }"),
    ("OSPF-005 b 到 stubnet", "stubnet 198.18.255.1/32 { cost 10; }", "stubnet 198.18.255.9/32 { cost 10; }"),
    ("OSPF-008 导入拒绝的网段在 a", "net ~ [ 192.0.2.16/30 ]", "net ~ [ 192.0.2.99/32 ]"),
    ("OSPF-008 b 收到 198.18.7.7/32", "ospf_metric1 = 10", "ospf_metric2 = 10"),
    ("OSPF-008 b 收到 198.18.8.0/24", "net.len ~ [ 32, 128 ]", "net.len ~ [ 24, 32, 128 ]"),
]


DUT = head(1) + KERN + """
protocol direct { ipv4; ipv6; interface "edge*"; }
filter imp { if net ~ [ 192.0.2.16/30 ] then reject; accept; }
filter exp { if source = RTS_DEVICE && ifname ~ "edge*" && net.len ~ [ 32, 128 ] then { ospf_metric1 = 10; accept; } reject; }
""" + ospf("a", {"to-b": PTP.format(10) + " ptp netmask yes; ptp address yes;", "to-c": PTP.format(20) + " ptp netmask yes; ptp address yes;", "dmz": "stub; cost 3;"}, imp="filter imp", exp="filter exp")


def asserts(t, ns, d, ps, cap):
    """OSPF-004 / 005 / 008:每条都有期望值,BREAKS 里各有一处专门改坏它。"""
    def seen(q, net):
        """一条路由的来源与度量,如 'E1 (150/20)';没有这条返回 '无'。"""
        m = re.search(r"\s(I|IA|E1|E2) (\([0-9/]+\))", q(f"show route {net}").text)
        return " ".join(m.groups()) if m else "无"

    state = d("show ospf state core4").text
    mine = re.search(r"^\trouter 192\.0\.2\.1\n((?:\t\t.*\n)+)", state, re.M)[1]
    net = lambda p: (re.findall(rf"stubnet {re.escape(p)} metric \d+", mine) or ["无"])[0]
    index = {n: int(ns["a"].sh(["ip", "-o", "link", "show", "dev", n]).split(":")[0]) for n in ("dmz", "to-b")}
    sent = lambda n: sum(1 for i, out, _, _ in cap.packets() if out and i == index[n])
    must(t, "OSPF-004 抓包有效(to-b 口有报文)", sent("to-b") > 0, True)
    must(t, "OSPF-004 dmz 口发出的 OSPF 报文数为零", sent("dmz") == 0, True)
    must(t, "OSPF-004 dmz 网段", net("203.0.113.0/24"), "stubnet 203.0.113.0/24 metric 3")
    must(t, "OSPF-004 b 到 dmz 网段", seen(ps["b"], "203.0.113.0/24"), "I (150/13)")
    must(t, "OSPF-005 stubnet", net("198.18.255.1/32"), "stubnet 198.18.255.1/32 metric 10")
    must(t, "OSPF-005 b 到 stubnet", seen(ps["b"], "198.18.255.1/32"), "I (150/20)")
    # 对照:同一条在没有过滤的 c 上有,在 a 上没有
    must(t, "OSPF-008 导入拒绝的网段在 c", seen(ps["c"], "192.0.2.16/30"), "IA (150/15)")
    must(t, "OSPF-008 导入拒绝的网段在 a", seen(d, "192.0.2.16/30"), "无")
    must(t, "OSPF-008 b 收到 198.18.7.7/32", seen(ps["b"], "198.18.7.7/32"), "E1 (150/20)")
    must(t, "OSPF-008 b 收到 198.18.8.0/24", seen(ps["b"], "198.18.8.0/24"), "无")


def run(t):
    ns = build(t)
    ns["a"].dummy("dmz", "203.0.113.1/24", "2001:db8:d::1/64")
    ns["a"].dummy("edge0", "198.18.7.7/32", "198.18.8.1/24", "2001:db8:7::7/128")
    ps = peers(t, ns)
    cap = Cap(ns["a"])
    d = t.dut(ns["a"], DUT)
    settle(t, d, "收敛", lambda: full(d, "core4", 2) and full(d, "core6", 2) and "198.51.101.0/24" in d("show route").text and "2001:db8:101::/48" in d("show route").text)
    asserts(t, ns, d, ps, cap)
    for c in ("show ospf neighbors", "show ospf neighbors core4", "show ospf neighbors core6 \"to-b\"", "show ospf interface core4", "show ospf interface core6",
              "show ospf topology core4", "show ospf topology core6", "show ospf topology all core4", "show ospf state core4", "show ospf state all core6",
              "show ospf core4", "show ospf core6", "show route where source != RTS_DEVICE", "show protocols"):
        t.cmd(d, c)
    # 更新条数取决于 LSA 到达的分批,不比那几行
    t.times("协议详情", "\n".join(x for x in d("show protocols all core4").raw.split("\n") if "pdates:" not in x))
    t.routes("路由属性", d("show route all where source != RTS_DEVICE").raw)
    for v in ("core4", "core6"):
        t.rec("数据库 " + v, lsadb(d("show ospf lsadb " + v).raw))
        t.rec("自己的 " + v, lsadb(d("show ospf lsadb self " + v).raw))
    t.rec("内核", ns["a"].routes(3100))
    # 广播口上的 DR / BDR / Other 字样由对端之间看;对端看到的被测节点
    for n, p in ps.items():
        t.routes(f"{n} 的路由", p("show route where source != RTS_DEVICE && source != RTS_STATIC").raw)
    t.rec("b 看 a", "\n".join(x for x in ps["b"]("show ospf neighbors core4").text.split("\n") if "to-a" in x).replace("\t", "|").split("|")[2])
    t.cmd(d, "disable core6")
    exits(t, d, ("show", "ospf", "neighbors"), ("show", "ospf", "topology", "core6"), ("show", "ospf", "neighbors", "nosuch"))
