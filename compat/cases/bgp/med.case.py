"""发给 eBGP 的 bgp_med:在静态路由里、导入过滤器里、pipe 过滤器里、导出过滤器里设的,以及别人发来的,各自带不带。

有意差异:不在导出过滤器里设、而路由又没有别的属性时,官方会发(内部标记漏清);rbird 一律不发并给警告。这几条不比 MED,由 med.only 验。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link, wait_from  # noqa: E402

COVERS = ["BGP-048"]
MUTATE = ("bgp_med = 5;", "bgp_med = 6;")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
DUT = head() + f"""ipv4 table side;
protocol direct {{ ipv4 {{ import filter {{ bgp_med = 11; accept; }}; }}; interface "dum0"; }}
protocol static s1 {{ ipv4; route 198.18.1.0/24 unreachable {{ bgp_med = 5; }}; route 198.18.2.0/24 unreachable; route 198.18.3.0/24 unreachable {{ bgp_med = 5; }}; route 198.18.8.0/24 unreachable {{ bgp_med = 5; bgp_community.add((1, 1)); }}; route 198.18.9.0/24 unreachable {{ bgp_community.add((1, 1)); bgp_med = 5; }}; }}
protocol static s2 {{ ipv4 {{ import filter {{ bgp_med = 12; accept; }}; }}; route 198.18.4.0/24 unreachable; }}
protocol static s3 {{ ipv4 {{ table side; }}; route 198.18.5.0/24 unreachable; route 198.18.6.0/24 unreachable {{ bgp_med = 5; }}; }}
protocol pipe pp {{ table side; peer table master4; import none; export filter {{ if net = 198.18.5.0/24 then bgp_med = 13; accept; }}; }}
protocol bgp upstream {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import filter {{ if net = 203.0.113.0/24 then bgp_med = 14; accept; }}; export none; }}; }}
filter out {{ if net = 198.18.2.0/24 then bgp_med = 15; if net = 198.18.3.0/24 then unset(bgp_med); if net = 203.0.115.0/24 then bgp_med = bgp_med; accept; }}
protocol bgp strict {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64502; {T} ipv4 {{ import all; export filter out; }}; }}
protocol bgp loose {{ local 192.0.2.9 as 64500; neighbor 192.0.2.10 as 64503; {T} allow bgp_med; ipv4 {{ import all; export filter out; }}; }}
protocol bgp inner {{ local 192.0.2.13 as 64500; neighbor 192.0.2.14 as 64500; {T} ipv4 {{ import all; export filter out; next hop self; }}; }}
"""
PEERS = [(2, 64501), (6, 64502), (10, 64503), (14, 64500)]


ODD = [f"198.18.{i}.0/24" for i in (1, 4, 5, 6, 7)]


def tidy(raw):
    """去掉那几条的 MED 行。"""
    out, net = [], ""
    for x in raw.split("\n"):
        net = m[1] if (m := re.match(r"\d{4} (\d\S*/\d+) ", x)) else net
        if not (net in ODD and "BGP.med:" in x):
            out.append(x)
    return "\n".join(out)


def run(t):
    a = t.lab.node("a")
    a.dummy("dum0", "198.18.7.1/24")
    ps = []
    nodes = [t.lab.node(f"p{k}") for k in range(4)]
    for k, (h, _) in enumerate(PEERS):
        link(a, nodes[k], f"eth{k}", "eth0", [f"192.0.2.{h - 1}/30"], [f"192.0.2.{h}/30"], k + 1)
    d = t.dut(a, DUT)
    for k, (h, asn) in enumerate(PEERS):
        src = "protocol static s { ipv4; route 203.0.113.0/24 unreachable { bgp_med = 3; }; route 203.0.114.0/24 unreachable; route 203.0.115.0/24 unreachable; }\n" if k == 0 else ""
        exp = "export filter { bgp_med = 3; accept; }" if k == 0 else "export none"
        ps.append(t.peer(nodes[k], head(k + 2) + src + f"protocol bgp x {{ local 192.0.2.{h} as {asn}; neighbor 192.0.2.{h - 1} as 64500; {T} ipv4 {{ import all; {exp}; }}; }}\n"))
    for p in ps[1:]:
        wait_from(p, "x", "203.0.115.0/24")
        wait_from(p, "x", "198.18.6.0/24")
    time.sleep(1)
    t.routes("本机", d("show route all").raw)
    for w, p in zip(("默认", "allow bgp_med", "iBGP"), ps[1:]):
        x = p("show route protocol x all").raw
        t.routes(w + "的对端", tidy(x) if w == "默认" else x)
    # 重载与重启会话之后也一样
    d("reload out strict")
    ps[1]("restart x")
    time.sleep(1)
    wait_from(ps[1], "x", "198.18.6.0/24")
    time.sleep(1)
    t.routes("会话重建后", tidy(ps[1]("show route protocol x all").raw))
