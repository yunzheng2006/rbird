"""两个 VRF 与一台对端 PE:路由从 IP 表进 VPN 表(RD、路由目标、标签策略)、从 VPN 表进另一个 VRF、经 BGP 的 vpn4 / vpn6 mpls 来回;
没有网关的、黑洞的改成到本机再查 VRF;换收进目标、送出目标、RD、标签策略,停一个再起,对端断开。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["M6-l3vpn-route-distinguisher", "M6-l3vpn-rd", "M6-l3vpn-import-target", "M6-l3vpn-export-target", "M6-l3vpn-route-target", "M6-mpls-channel-label-policy"]
MUTATE = ("import target [(rt, 64500, 1), (rt, 64500, 2)];", "import target [(rt, 64500, 2)];")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
TABLES = "mpls domain d; mpls table mt; vpn4 table v4t; vpn6 table v6t; " + " ".join(f"ipv{f} table {v}{f};" for v in "ab" for f in (4, 6)) + "\n"


def vpn(name, v, vrf, rd, targets, policy):
    return f"""protocol l3vpn {name} {{ {vrf} ipv4 {{ table {v}4; }}; ipv6 {{ table {v}6; }}; vpn4 {{ table v4t; }}; vpn6 {{ table v6t; }};
  mpls {{ label policy {policy}; }}; {rd} {targets} }}
"""


CONF = head(1) + TABLES + f"""
protocol direct {{ ipv4; ipv6; }}
protocol static sa4 {{ ipv4 {{ table a4; }};
  route 198.51.100.0/26 via 192.0.2.9 {{ bgp_ext_community.add((rt, 64500, 99)); bgp_ext_community.add((ro, 64500, 5)); bgp_med = 5; }};
  route 198.51.100.64/26 via 192.0.2.9; route 198.51.100.128/26 blackhole; route 198.51.100.192/26 via "eth9";
  route 198.51.101.0/24 via 192.0.2.9 via 192.0.2.10 weight 2; }}
protocol static sa6 {{ ipv6 {{ table a6; }}; route 2001:db8:a::/48 via 2001:db8:9::9; route 2001:db8:b::/48 unreachable; }}
protocol static sb4 {{ ipv4 {{ table b4; }}; route 198.51.102.0/24 via 192.0.2.11; }}
""" + vpn("va", "a", 'vrf "vrfa";', "rd 64500:1;", "route target [(rt, 64500, 1)];", "vrf") + vpn(
    "vb", "b", "", "route distinguisher 64500:2;", "import target [(rt, 64500, 1), (rt, 64500, 2)]; export target [(rt, 64500, 2), (rt, 64500, 3)];", "prefix") + f"""
protocol bgp pe {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64500; {T} mpls {{ label policy aggregate; }};
  vpn4 mpls {{ table v4t; import all; export where source = RTS_L3VPN; next hop self; }}; vpn6 mpls {{ table v6t; import all; export where source = RTS_L3VPN; next hop address 2001:db8::1; }}; }}
"""
PEER = head(2) + TABLES + f"""protocol direct {{ ipv4; ipv6; }}
protocol static sa4 {{ ipv4 {{ table a4; }}; route 203.0.113.0/25 via 192.0.2.13; route 203.0.113.128/25 via 192.0.2.13; route 198.51.100.0/26 via 192.0.2.13; }}
protocol static sa6 {{ ipv6 {{ table a6; }}; route 2001:db8:c::/48 via 2001:db8:d::9; }}
""" + vpn("va", "a", "", "rd 64500:3;", "import target [(rt, 64500, 1), (rt, 64500, 3)]; export target [(rt, 64500, 1)];", "prefix") + f"""
protocol bgp pe {{ local 192.0.2.2 as 64500; neighbor 192.0.2.1 as 64500; {T} mpls {{ label policy prefix; }};
  vpn4 mpls {{ table v4t; import all; export where source = RTS_L3VPN; next hop self; }}; vpn6 mpls {{ table v6t; import all; export where source = RTS_L3VPN; next hop address 2001:db8::2; }}; }}
"""


def owners(texts):
    """本机标签 → 用它的前缀。号码按路由到达的先后分,放掉再取时两边也不同(官方当场就还),所以比的是谁和谁共用、指到哪里。"""
    m = {}
    for x in texts:
        for net, n in re.findall(r"(?m)^1007 (\S+ \S+/\d+) mpls (\d+) ", x):
            m.setdefault(n, set()).add(net)
    return {n: "<" + ",".join(sorted(v)) + ">" for n, v in m.items()}


def rename(x, own, far):
    """本机标签和发给对方的标签都换成名字;没人用的号码照原样留着,看得出来。"""
    x = re.sub(r"(?m)^(1007 \S+ \S+/\d+ mpls )(\d+) ", lambda m: m[1] + own.get(m[2], m[2]) + " ", x)
    x = re.sub(r"(mpls_label: )(\d+)", lambda m: m[1] + own.get(m[2], m[2]), x)
    x = re.sub(r"(?m)^(1007 )(\d+)( +)unicast", lambda m: m[1] + own.get(m[2], m[2]) + " unicast", x)
    return re.sub(r"(on eth0 mpls |BGP\.mpls_label_stack: )(\d+)", lambda m: m[1] + far.get(m[2], m[2]), x)


def run(t):
    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30", "2001:db8::1/64"], ["192.0.2.2/30", "2001:db8::2/64"])
    a.dummy("eth9", "192.0.2.12/29", "2001:db8:9::1/64")
    b.dummy("eth9", "192.0.2.14/30", "2001:db8:d::1/64")
    a.ip("link add vrfa type vrf table 1001")
    a.ip("link set vrfa up")
    a.ip("link set eth9 master vrfa")
    p = t.peer(b, PEER)
    d = t.dut(a, CONF)
    d.wait_proto("pe")

    def snap(what, wait=3):
        time.sleep(wait)
        mine = {tab: d(f"show route table {tab} all").raw for tab in ("v4t", "v6t", "a4", "a6", "b4", "b6", "mt")}
        peer = {tab: p(f"show route table {tab} all").raw for tab in ("v4t", "v6t", "a4", "a6")}
        a, b = (owners(x[k] for k in ("v4t", "v6t")) for x in (mine, peer))
        for tab, x in mine.items():
            t.routes(f"{what}:{tab}", rename(x, a, b))
        for tab, x in peer.items():
            t.routes(f"{what}:对端 {tab}", rename(x, b, a))
        # 末列是用过的最大号码,同样看先后
        t.rec(what + ":标签段", re.sub(r"(?m)(dynamic .*\d) +\d+$", r"\1", d("show mpls ranges").raw))

    snap("开始")
    for c in ("va", "vb"):
        # 首次下发途中的累计次数可以与官方不同(docs/compatibility.md),现存条数必须一样
        x = d("show protocols all " + c).raw
        t.times(c + " 的状态", "\n".join(y for y in x.split("\n") if not re.search("(Import|Export) (updates|withdraws):", y)))
    for c in ("show protocols", "show route export va.vpn4 table v4t", "show route protocol vb table v4t all"):
        t.cmd(d, c)
    now = CONF

    def change(what, *pairs):
        nonlocal now
        for old, new in pairs:
            assert old in now, old
            now = now.replace(old, new)
        d.write(now)
        t.cmd(d, "configure")
        snap(what)

    change("换收进目标", ("import target [(rt, 64500, 1), (rt, 64500, 2)];", "import target [(rt, 64500, 2)];"))
    change("换回,写成范围", ("import target [(rt, 64500, 2)];", "import target [(rt, 64500, 1..5)];"))
    change("换送出目标", ("route target [(rt, 64500, 1)];", "import target [(rt, 64500, 1)]; export target [(rt, 64500, 7), (rt, 64500, 3)];"))
    change("换 RD", ("route distinguisher 64500:2;", "rd 64500:22;"))
    change("换标签策略", ("label policy vrf", "label policy prefix"))
    change("加过滤器", ("ipv4 { table b4; };", "ipv4 { table b4; import filter { preference = 90; accept; }; };"))
    d("disable va")
    snap("停一个")
    d("enable va")
    snap("再起")
    d("disable sa4")
    snap("源没了")
    d("enable sa4")
    snap("源回来")
    d("disable pe")
    snap("对端断开")
    t.cmd(d, "show protocols")
