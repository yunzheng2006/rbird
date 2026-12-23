"""show protocols all 的每种协议、BGP 的每种状态;show route all 的各种属性行;debug / echo / timeformat / restrict;遍历途中重配置。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import first_feed, growth, head, link, wait_from  # noqa: E402

COVERS = ["CMD-027", "CMD-029", "CMD-032", "CMD-041", "CMD-073"]
MUTATE = ("bgp_med = 7;", "bgp_med = 8;")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
CONF = head() + f"""
protocol direct {{ ipv4; ipv6; }}
protocol bfd fast {{ interface "eth0" {{ min rx interval 300 ms; min tx interval 300 ms; multiplier 5; }}; }}
protocol ospf v2 core4 {{ ipv4 {{ import all; export filter {{ if net = 198.18.61.0/24 then {{ ospf_metric1 = 5; ospf_tag = 77; accept; }} if net = 198.18.62.0/24 then {{ ospf_metric2 = 9; accept; }} reject; }}; }}; area 0 {{ interface "eth0" {{ type ptp; cost 10; hello 1; dead 5; bfd yes; }}; stubnet 198.18.255.1/32 {{ cost 1; }}; }}; }}
protocol ospf v3 core6 {{ ipv6 {{ import all; export none; }}; area 0 {{ interface "eth0" {{ type ptp; cost 10; hello 1; dead 5; }}; }}; }}
protocol static s1 {{ ipv4; route 198.18.65.0/24 recursive 203.0.113.1; route 198.18.61.0/24 unreachable; route 198.18.62.0/24 unreachable; route 198.18.63.0/24 via 192.0.2.7 {{ krt_prefsrc = 192.0.2.1; krt_mtu = 1400; krt_window = 65535; krt_realm = 5; krt_advmss = 1360; bgp_community.add((65535, 65281)); }};
  route 198.18.64.0/24 via 192.0.2.7 {{ bgp_origin = ORIGIN_EGP; bgp_path.prepend(65001); bgp_path.prepend(4200000009); bgp_next_hop = 192.0.2.9; bgp_med = 7; bgp_local_pref = 333; bgp_community.add((1, 2)); bgp_ext_community.add((rt, 1, 2)); bgp_ext_community.add((ro, 4200000001, 3)); bgp_large_community.add((1, 2, 3)); igp_metric = 44; preference = 222; }}; }}
protocol kernel k4 {{ ipv4 {{ export where source ~ [ RTS_BGP, RTS_STATIC ]; }}; kernel table 3100; learn; }}
protocol bgp up {{ description "两族"; local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; bfd on; graceful restart on; add paths; {T} ipv4 {{ import all; export where source = RTS_STATIC; add paths on; }}; ipv6 {{ import all; export none; next hop address 2001:db8::1; }}; }}
protocol bgp refused {{ local 192.0.2.1 as 64500; neighbor 192.0.2.3 as 64503; {T} ipv4 {{ import all; export none; }}; }}
protocol bgp silent {{ local 192.0.2.1 as 64500; neighbor 192.0.2.9 as 64509; {T} ipv4 {{ import all; export none; }}; }}
protocol bgp waiting {{ local 192.0.2.1 as 64500; neighbor 192.0.2.4 as 64504; passive; ipv4 {{ import all; export none; }}; }}
protocol bgp wrong {{ local 192.0.2.1 as 64500; neighbor 192.0.2.5 as 64999; {T} ipv4 {{ import all; export none; }}; }}
protocol bgp far {{ local 192.0.2.1 as 64500; neighbor 203.0.113.9 as 64510; {T} ipv4 {{ import all; export none; }}; }}
protocol bgp resting {{ disabled; local 192.0.2.1 as 64500; neighbor 192.0.2.6 as 64511; ipv4 {{ import all; export none; }}; }}
""".replace("add paths; ", "")
PEER = head(2) + f"""
protocol bfd {{ interface "*" {{ min rx interval 300 ms; min tx interval 300 ms; multiplier 5; }}; }}
protocol ospf v2 core4 {{ ipv4 {{ import all; export filter {{ if source = RTS_STATIC then {{ ospf_metric2 = 20; ospf_tag = 0x10; accept; }} reject; }}; }}; area 0 {{ interface "eth0" {{ type ptp; cost 10; hello 1; dead 5; bfd yes; }}; stubnet 198.18.255.2/32 {{ cost 1; }}; }}; area 1 {{ stubnet 198.18.254.0/24; }}; }}
protocol ospf v3 core6 {{ ipv6 {{ import all; export none; }}; area 0 {{ interface "eth0" {{ type ptp; cost 10; hello 1; dead 5; }}; stubnet 2001:db8:ffff::2/128 {{ cost 1; }}; }}; }}
protocol static s {{ ipv4; route 203.0.113.0/24 unreachable {{ bgp_community.add((64501, 5)); bgp_med = 3; }}; }}
protocol static s6 {{ ipv6; route 2001:db8:7::/48 unreachable; }}
protocol bgp x {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; bfd on; graceful restart on; {T} ipv4 {{ import all; export where proto = "s"; add paths on; }}; ipv6 {{ import all; export where proto = "s6"; next hop address 2001:db8::2; }}; }}
protocol bgp y {{ local 192.0.2.5 as 64505; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import all; export none; }}; }}
"""


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24", "2001:db8::1/64"], ["192.0.2.2/24", "192.0.2.3/24", "192.0.2.5/24", "2001:db8::2/64"])
    b.sh(["sh", "-c", "nft add table inet x; nft 'add chain inet x i { type filter hook input priority 0; }'; nft add rule inet x i ip daddr 192.0.2.3 tcp dport 179 reject with tcp reset"])
    d = t.dut(a, CONF)
    p = t.peer(b, PEER)
    wait_from(d, "up", "203.0.113.0/24", 30)
    wait_from(d, "core4", "198.18.254.0/24", 30)
    wait_from(p, "x", "198.18.64.0/24", 30)
    lab.wait_until("wrong 出过错", lambda: "Bad peer AS" in d.log(), 20)
    lab.wait_until("refused 出过错", lambda: "Connection refused" in d("show protocols refused").text, 20)
    time.sleep(3)
    drop = re.compile(r"messages|update elapsed|bytes")
    num = lambda x: re.sub(r"(timer:\s+)[\d.]+", r"\1N", x)
    # 反复连的几个状态在变:只取字段名和错误,不取当时的状态
    for n in ("device1", "direct1", "fast", "core4", "core6", "s1", "k4", "up", "waiting", "resting"):
        t.times(f"show protocols all {n}", first_feed("\n".join(num(x) for x in d(f"show protocols all {n}").raw.split("\n") if not drop.search(x))))
    for n in ("refused", "silent", "wrong", "far"):
        x = d(f"show protocols all {n}").raw.split("\n")
        t.times(f"show protocols all {n}", "\n".join(num(y) for y in x[2:] if not re.search(r"BGP state|timer|State:|messages|(?:Connect delay|Error wait|Idle|Start delay):", y)))
    for q in ("198.18.63.0/24", "198.18.64.0/24", "203.0.113.0/24", "198.18.254.0/24", "198.18.255.2/32", "192.0.2.0/24", "2001:db8:7::/48", "2001:db8:ffff::2/128"):
        t.routes(f"属性:{q}", d(f"show route {q} all").raw)
    t.routes("对端看到的外部路由", p("show route protocol core4 all").raw)
    growth(t, d, ("direct1", "core4", "core6", "s1", "k4", "up"), [
        ("对端撤掉再宣告", lambda: (p("disable s"), time.sleep(1.5), p("enable s"))),
        ("本机静态停用再启用", lambda: (d("disable s1"), time.sleep(1.5), d("enable s1"))),
        ("重新导出", lambda: d("reload out up")),
        ("重新导入", lambda: d("reload in up")),
    ])
    # 设置类命令只影响这一条连接
    c = d.ctl()
    for x in ("timeformat protocol iso short", "timeformat route \"%H\"", "show protocols s1", "timeformat nope", "echo off", "echo { info }", "echo all 80", "debug s1 { states, routes }", "show protocols s1", "debug \"s*\" all", "debug s1 off", "debug tables all", "debug nope all",
              "debug s1 { nope }", "restrict", "show protocols s1", "disable s1", "configure", "debug s1 off", "down"):
        r = c(x).raw
        t.times(f"设置类:{x}", re.sub(r"\d\d:\d\d(:\d\d)?(\.\d+)?|\d{4}-\d\d-\d\d", "时刻", r) if x.startswith("show") else r)
    c.close()
    # 遍历途中重配置:输出到此为止
    many = "protocol static many { ipv4; " + " ".join(f"route {20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 unreachable;" for i in range(150000)) + " }\n"
    d.write(CONF + many)
    d("configure")
    lab.wait_until("装满", lambda: "150000 of" in d("show route protocol many count").text, 40)
    c = d.ctl()
    c.send("show route protocol many all")
    time.sleep(0.05)
    d.write(CONF + many + "# 变一下\nprotocol static one { ipv4; route 198.18.99.0/24 unreachable; }\n")
    d("configure")
    r = c.read()
    t.rec("遍历途中重配置:最后一行", (r[-1], sum("unreachable" in x[1] for x in r) < 150000))
