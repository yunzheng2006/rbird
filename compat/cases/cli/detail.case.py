"""查看命令:各种协议的 show protocols all、属性行、show route 的各种组合、show memory、缩写与帮助。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import exits, first_feed, growth, head, link, wait_from  # noqa: E402

COVERS = ["CMD-010", "CMD-040", "CMD-044"]
MUTATE = ("bgp_med = 9;", "bgp_med = 8;")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"

CONF = head() + f"""
ipv4 table side;
ipv6 table side6;
protocol direct d1 {{ ipv4; ipv6; interface "eth0"; }}
protocol static s1 {{ description "静态"; ipv4 {{ import limit 10 action warn; }}; route 198.18.1.0/24 unreachable {{ bgp_med = 9; }}; route 198.18.1.128/25 blackhole; route 198.18.2.0/24 via 192.0.2.2 {{ krt_prefsrc = 192.0.2.1; krt_mtu = 1400; }}; }}
protocol static s2 {{ disabled; ipv6 {{ table side6; }}; route 2001:db8:9::/48 unreachable; }}
protocol pipe pp {{ table master4; peer table side; import none; export where net.len = 24; }}
protocol kernel k4 {{ ipv4 {{ export where source = RTS_STATIC; }}; kernel table 3100; }}
protocol bgp up {{ description "上游"; local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; hold time 60; {T}
  ipv4 {{ import where net.len < 25; import keep filtered; import limit 50 action block; receive limit 100 action disable; export limit 20 action warn; export where source = RTS_STATIC && net.len = 24; }}; }}
protocol bgp idle1 {{ local 192.0.2.1 as 64500; neighbor 192.0.2.9 as 64509; passive; ipv4 {{ import all; export none; }}; }}
protocol bgp off1 {{ disabled; local 192.0.2.1 as 64500; neighbor 192.0.2.10 as 64510; ipv4 {{ import all; export none; }}; }}
"""
PEER = head(2) + f"""protocol static s {{ ipv4;
  route 203.0.113.0/24 unreachable {{ bgp_community.add((64501, 5)); bgp_community.add((65535, 65281)); bgp_ext_community.add((rt, 64501, 7)); bgp_large_community.add((64501, 1, 2)); bgp_med = 3; bgp_path.prepend(65010); }};
  route 203.0.113.128/25 unreachable; route 198.18.2.0/24 unreachable; }}
protocol bgp x {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import all; export where source = RTS_STATIC; }}; }}
"""
ROUTE = ["show route 198.18.1.0/24 all", "show route all for 198.18.1.200", "show route for 198.18.1.5", "show route for 198.18.1.0/26", "show route for 8.8.8.8", "show route table side all",
         "show route table side6", "show route table nope", "show route export up", "show route noexport up", "show route exported up", "show route preexport up", "show route export up all", "show route filtered",
         "show route filtered protocol up", "show route protocol up", "show route protocol s2", "show route primary", "show route primary all", "show route stats", "show route count", "show route table all count",
         "show route export pp", "show route export k4", "show route where net.len = 25", "show route where proto = \"s1\" primary", "show route filter {{ if net.len = 24 then accept; reject; }}".replace("{{", "{").replace("}}", "}"),
         "show route in 198.18.0.0/16", "show route 198.18.0.0/16", "show route table master4 table side", "show route import table up", "show route export table up", "show route table up.ipv4",
         "show route all", "show route nonsense", "show route 1.2.3.4/33"]
ABBR = [("show", "proto"), ("sh", "ro", "count"), ("sh", "st"), ("s", "p"), ("show", "r", "for", "198.18.1.1"), ("show", "protocols", "?"), ("show", "?"), ("conf", "check"), ("xyz",), ("show",), ("dis", "nope"), ("show", "x")]


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24", "2001:db8::1/64"], ["192.0.2.2/24", "2001:db8::2/64"])
    d = t.dut(a, CONF)
    d.wait_route("198.18.1.0/24")
    time.sleep(1)
    p = t.peer(b, PEER)
    wait_from(d, "up", "203.0.113.0/24")
    wait_from(p, "x", "198.18.1.0/24")
    time.sleep(1)
    for c in ROUTE:
        t.cmd(d, c)
    # 计时与报文数不比;其余逐字比
    drop = re.compile(r"messages|update elapsed|bytes|Connect delay|Hold timer|Keepalive timer|Send hold")
    for n in ("s1", "s2", "pp", "k4", "d1", "device1", "up", "idle1", "off1"):
        t.times(f"show protocols all {n}", first_feed("\n".join(x for x in d(f"show protocols all {n}").raw.split("\n") if not drop.search(x))))
    t.rec("计时行的字样", "\n".join(re.sub(r"[\d.]+", "N", x) for x in d("show protocols all up").raw.split("\n") if drop.search(x)))
    mem = d("show memory").raw
    t.rec("show memory", re.sub(r" +", " ", re.sub(r"[\d.]+ +[kMG]?B", "N B", mem)))
    exits(t, d, *ABBR)
    for c in ("show interfaces", "show interfaces summary", "show static", "show static s1", "show symbols table", "show symbols protocol", "show symbols filter", "show symbols nope"):
        r = d(c).raw
        t.rec(c, "\n".join(sorted(r.split("\n"))) if "symbols" in c else r)
    growth(t, d, ("s1", "pp", "k4", "d1", "up"), [
        ("对端撤掉再宣告", lambda: (p("disable s"), time.sleep(1.5), p("enable s"))),
        ("本机静态停用再启用", lambda: (d("disable s1"), time.sleep(1.5), d("enable s1"))),
        ("重新导出", lambda: d("reload out up")),
        ("重新导入", lambda: d("reload in up")),
    ])
