"""查询命令的应答编号、字样、列宽与退出码。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import re  # noqa: E402

import norm  # noqa: E402
from common import exits, head  # noqa: E402, F401

COVERS = ["CMD-001", "CMD-002", "CMD-004", "CMD-005", "CMD-011", "CMD-020", "CMD-022", "CMD-026", "CMD-031",
          "CMD-034", "CMD-035", "CMD-036", "CMD-037", "CMD-042", "CMD-043", "CMD-046", "CMD-050", "CFG-072", "CFG-006", "CFG-007", "CMD-023", "CMD-038", "CMD-039"]
MUTATE = ("198.51.100.0/24 reject", "198.51.101.0/24 reject")

CONF = head() + """
ipv4 table extra4;
protocol direct d1 { ipv4; ipv6; interface "eth*"; }
protocol static s1 {
  ipv4;
  route 198.51.100.0/24 reject;
  route 203.0.113.0/26 blackhole;
  route 203.0.113.64/26 prohibit;
  route 203.0.113.128/26 via 192.0.2.9;
  route 203.0.113.192/26 via "eth0";
}
protocol static s2 { ipv4 { table extra4; }; route 198.51.100.0/25 unreachable; }
roa4 table r4;
protocol static sr { roa4 { table r4; }; route 198.51.100.0/24 max 25 as 64500; }
protocol static s6 { ipv6; route 2001:db8:1::/48 unreachable; }
"""


def run(t):
    a = t.lab.node("a")
    a.ip("link add eth0 address 02:00:00:00:00:01 type dummy")
    a.up("eth0", "192.0.2.1/24", "2001:db8::1/64")
    d = t.dut(a, CONF)
    d.wait_route("192.0.2.0/24")
    d.wait_route("2001:db8::/64")
    t.rec("欢迎行", d.ctl().hello.raw)
    for c in ("show protocols", "show protocols s1", 'show protocols "s*"', "show protocols all s1", "show protocols all d1",
              "show route", "show route all", "show route table extra4", "show route table all", "show route count",
              "show route table extra4 count", "show route primary protocol s1 count", "show route protocol s1",
              "show route 198.51.100.0/24 protocol s1 primary", "show route 192.0.2.0/24 protocol s1 primary",
              "show route for 203.0.113.70", "show route in 203.0.113.0/24", "show route where dest = RTD_PROHIBIT",
              "show interfaces", "show interfaces summary", "show static", "show static s1", "show nosuch"):
        t.cmd(d, c)
    # 规整会抹掉时刻的写法,这里只把数字换成 0,列宽与格式照比
    for conf in (CONF, CONF.replace("timeformat", "# timeformat")):
        d.write(conf)
        d("configure")
        for c in ("show protocols", "show status", "show route protocol s1"):
            t.rec("格式:" + c, re.sub(r"\d", "0", norm.own(d(c).text)))
    exits(t, d, ("-r", "show", "route", "198.51.77.0/24"), ("-r", "disable", "s1"), ("-r", "show", "ospf", "neighbors"),
          ("show", "route", "table", "nosuch"), ("-r", "show", "protocols"), ("nosuch",))
