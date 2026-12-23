"""孤岛撤宣告整套:多级 pipe、嵌套探针、递归、dest 过滤。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import exits, head  # noqa: E402, F401

COVERS = ["CFG-090", "CFG-091", "CFG-093", "CFG-094", "SW-003", "FLT-012", "RIB-002"]
MUTATE = ("export where dest = RTD_UNICAST", "export all")

CONF = head() + """
ipv4 table island4;
ipv4 table islandgate4;
ipv4 table islandprobe4;
ipv4 table islandany4;
protocol static ospf_a { ipv4 { preference 150; }; route 198.18.1.1/32 via 192.0.2.11; }
protocol static ospf_b { ipv4 { preference 150; }; route 198.18.1.2/32 via 192.0.2.12; }
protocol static pin { ipv4 { preference 140; }; route 198.18.1.1/32 via 192.0.2.9; route 0.0.0.0/0 via 192.0.2.9; }
protocol pipe island_pipe4 { table master4; peer table island4; import none; export where net ~ [ 198.18.1.1/32, 198.18.1.2/32 ] && proto ~ "ospf_*"; }
protocol pipe island_gate4 { table island4; peer table islandgate4; import none; export all; }
protocol static islandprobe4_1 { igp table islandgate4; ipv4 { table islandprobe4; }; route 192.0.2.0/32 recursive 198.18.1.1; }
protocol static islandprobe4_2 { igp table islandgate4; ipv4 { table islandprobe4; }; route 192.0.2.0/31 recursive 198.18.1.2; }
protocol pipe island_any4 { table islandprobe4; peer table islandany4; import none; export where dest = RTD_UNICAST; }
protocol static island4_1 { igp table islandany4; ipv4; route 203.0.113.0/24 recursive 192.0.2.0 { bgp_large_community.add((64500, 6, 201)); }; }
protocol kernel k4 { kernel table 1000; scan time 600; metric 2000; ipv4 { import none; export filter {
  if proto ~ "island*" then dest = RTD_UNREACHABLE;
  if net ~ [ 0.0.0.0/0 ] then reject;
  accept; }; }; }
"""


def run(t):
    import time
    a = t.lab.node("a")
    a.dummy("eth0", "192.0.2.1/24")
    d = t.dut(a, CONF)
    time.sleep(1.5)
    for c in (None, "disable ospf_a", "disable ospf_b", "enable ospf_b", "disable island_gate4", "enable island_gate4", "enable ospf_a"):
        if c:
            t.cmd(d, c)
            time.sleep(1.2)
        t.routes(f"{c or '开始'}:全部表", d("show route table all all").raw)
        t.rec(f"{c or '开始'}:内核", a.routes(1000))
        t.cmd(d, "show route table island4 count")
