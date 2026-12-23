"""静态路由的下一跳:网关、接口、onlink、递归;接口断开恢复;递归来回切。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import exits, head  # noqa: E402, F401

COVERS = ["CFG-050", "CFG-051", "CFG-053", "CFG-054", "CFG-070", "CFG-071", "CFG-073", "CFG-074", "CFG-075", "CFG-076", "CFG-078", "KRN-001", "KRN-002", "KRN-013"]
MUTATE = ("recursive 203.0.113.9", "recursive 203.0.113.200")

CONF = head() + """
ipv4 table igp4;
protocol direct d1 { ipv4; ipv6; }
protocol static anchor { ipv4 { table igp4; }; route 203.0.113.0/25 via 192.0.2.7; }
protocol static anchor2 { ipv4 { table igp4; }; route 203.0.113.0/24 via 192.0.2.8; }
protocol static s1 {
  ipv4 { preference 250; };
  route 198.51.100.0/27 via 192.0.2.9;
  route 198.51.100.32/27 via "eth1";
  route 198.51.100.64/27 via 192.0.2.200%eth1 onlink;
  route 198.51.100.96/27 via 192.0.2.9 { krt_prefsrc = 192.0.2.1; bgp_large_community.add((64500, 1, 2)); bgp_path.prepend(64501); bgp_origin = ORIGIN_IGP; bgp_local_pref = 300; };
  route 198.51.100.128/27 via 192.0.2.9 via 192.0.2.10 weight 3;
  route 198.51.100.224/28 blackhole;
  route 198.51.100.240/29 prohibit;
  route 198.51.100.248/29 unreachable;
  route 198.51.100.160/27 via 192.0.2.77;
  route 198.51.100.160/27 via 192.0.2.78;
}
protocol static rec { igp table igp4; ipv4; route 198.51.100.192/27 recursive 203.0.113.9; }
protocol static s6 { ipv6; route 2001:db8:1::/48 via fe80::9%eth0; route 2001:db8:2::/48 via 2001:db8::9; }
protocol kernel k4 { kernel table 1000; scan time 600; metric 2000; ipv4 { export all; }; }
protocol kernel k6 { kernel table 1000; scan time 600; metric 2000; ipv6 { export all; }; }
"""


def run(t):
    import time
    a = t.lab.node("a")
    a.ip("link add eth0 address 02:00:00:00:00:01 type dummy")
    a.ip("link add eth1 address 02:00:00:00:00:02 type dummy")
    a.up("eth0", "192.0.2.1/24", "192.0.2.65/32", "2001:db8::1/64")
    a.up("eth1", "198.18.0.1/31")
    d = t.dut(a, CONF)

    def snap(what):
        time.sleep(1.5)
        t.routes(what, d("show route all").raw)
        t.rec(what + ":内核", a.routes(1000))

    snap("开始")
    for c in ("disable anchor", "disable anchor2", "enable anchor", "enable anchor2"):
        d(c)
        snap(c)
    a.ip("link set eth1 down")
    snap("eth1 断")
    a.ip("link set eth1 up")
    snap("eth1 恢复")
    a.ip("addr add 198.18.7.1/24 dev eth0")
    snap("加地址")
    a.ip("addr del 198.18.7.1/24 dev eth0")
    a.ip("link del eth1")
    snap("删地址、删 eth1")
    a.ip("link add eth1 address 02:00:00:00:00:02 type dummy")
    a.up("eth1", "198.18.0.1/31")
    snap("重建 eth1")
