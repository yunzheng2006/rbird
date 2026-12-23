"""OSPFv2 / v3:邻居、接口、拓扑、状态、数据库、路由来源与度量、等价多路径、内核。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from ospfnet import *  # noqa: E402, F403

from common import exits  # noqa: E402

COVERS = ["OSPF-001", "OSPF-003", "OSPF-004", "OSPF-005", "OSPF-008", "OSPF-009", "OSPF-010", "OSPF-014", "OSPF-016", "CMD-045", "CMD-046", "CMD-047", "CMD-048", "FLT-016"]
MUTATE = ("cost 20;", "cost 21;")

DUT = head(1) + KERN + """
protocol direct { ipv4; ipv6; interface "edge*"; }
filter imp { if net ~ [ 192.0.2.16/30 ] then reject; accept; }
filter exp { if source = RTS_DEVICE && ifname ~ "edge*" && net.len ~ [ 32, 128 ] then { ospf_metric1 = 10; accept; } reject; }
""" + ospf("a", {"to-b": PTP.format(10) + " ptp netmask yes; ptp address yes;", "to-c": PTP.format(20) + " ptp netmask yes; ptp address yes;", "dmz": "stub; cost 3;"}, imp="filter imp", exp="filter exp")


def run(t):
    ns = build(t)
    ns["a"].dummy("dmz", "203.0.113.1/24", "2001:db8:d::1/64")
    ns["a"].dummy("edge0", "198.18.7.7/32", "198.18.8.1/24", "2001:db8:7::7/128")
    ps = peers(t, ns)
    d = t.dut(ns["a"], DUT)
    settle(t, d, "收敛", lambda: full(d, "core4", 2) and full(d, "core6", 2) and "198.51.101.0/24" in d("show route").text and "2001:db8:101::/48" in d("show route").text)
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
