"""反射:客户、非客户、eBGP 来源;下一跳 keep ibgp / self ebgp;递归下一跳随 IGP 切换。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import exits, head, link, wait_from  # noqa: E402, F401

COVERS = ["BGP-002", "BGP-004", "BGP-005", "RIB-001", "RIB-004", "RIB-005"]
MUTATE = ("next hop self ebgp", "next hop keep ebgp")

T = "error wait time 1, 2; connect retry time 1; connect delay time 1;"
CH = "ipv4 { import all; export where source = RTS_BGP; next hop keep ibgp; next hop self ebgp; };"
DUT = head(1) + f"""
protocol direct {{ ipv4; }}
protocol static igp1 {{ ipv4 {{ preference 150; }}; route 198.18.255.2/32 via 192.0.2.2; route 198.18.255.3/32 via 192.0.2.6; }}
protocol static igp2 {{ ipv4 {{ preference 140; }}; route 198.18.255.2/32 via 192.0.2.6; }}
protocol bgp cli2 {{ local 198.18.255.1 as 64500; neighbor 198.18.255.2 as 64500; multihop; rr client; {T} {CH} }}
protocol bgp non3 {{ local 198.18.255.1 as 64500; neighbor 198.18.255.3 as 64500; multihop; {T} {CH} }}
protocol bgp ext4 {{ local 192.0.2.9 as 64500; neighbor 192.0.2.10 as 64510; {T} ipv4 {{ import all; export all; }}; }}
"""


def peer(n, gw, asn, local, remote, extra):
    return head(n) + f"""
protocol static igp {{ ipv4 {{ preference 140; }}; route 198.18.255.0/24 via {gw}; }}
protocol static own {{ ipv4; route 198.51.{n}.0/24 unreachable; route 203.0.113.0/24 unreachable; }}
protocol bgp dut {{ local {local} as {asn}; neighbor {remote} as 64500; {extra} {T} ipv4 {{ import all; export where proto = "own"; next hop self; }}; }}
"""


def run(t):
    import time
    a, b, c, e = (t.lab.node(x) for x in "abce")
    a.up("lo", "198.18.255.1/32")
    b.up("lo", "198.18.255.2/32")
    c.up("lo", "198.18.255.3/32")
    link(a, b, "e2", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
    link(a, c, "e3", "eth0", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)
    link(a, e, "e4", "eth0", ["192.0.2.9/30"], ["192.0.2.10/30"], 3)
    for n, dst, gw in ((a, "198.18.255.2", "192.0.2.2"), (a, "198.18.255.3", "192.0.2.6"), (b, "198.18.255.0/24", "192.0.2.1"), (c, "198.18.255.0/24", "192.0.2.5")):
        n.ip(f"route add {dst} via {gw}")
    d = t.dut(a, DUT)
    # 逐个起:同一前缀里非最优路由的先后取决于谁先到
    ps = []
    for node, conf, name in ((b, peer(2, "192.0.2.1", 64500, "198.18.255.2", "198.18.255.1", "multihop;"), "cli2"),
                             (c, peer(3, "192.0.2.5", 64500, "198.18.255.3", "198.18.255.1", "multihop;"), "non3"),
                             (e, peer(4, "192.0.2.9", 64510, "192.0.2.10", "192.0.2.9", ""), "ext4")):
        ps.append(t.peer(node, conf))
        wait_from(d, name, "203.0.113.0/24")
    for c_ in ("开始", "disable igp1", "disable igp2", "enable igp1"):
        if c_ != "开始":
            d(c_)
        time.sleep(2.5)
        t.routes(c_ + ":本机", d("show route all where source = RTS_BGP").raw)
        for i, p in enumerate(ps):
            t.routes(f"{c_}:对端 {i + 2}", p("show route all protocol dut").raw)
