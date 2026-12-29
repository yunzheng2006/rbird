"""L3VPN 从头到尾真转发:两台 PE(被测、官方)各接一台客户机,路由和标签写进内核,客户机之间互相 ping。
直连网段(到本机再查 VRF)和有网关的网段(直接送出去)两种都走;另一个路由目标的 VRF 通不了;换标签策略、停一个再起、程序重启。

内核要有 mpls_router、mpls_iptunnel、vrf 三个模块(运行前在虚拟机里加载)。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["M6-l3vpn-route-target", "M6-l3vpn-rd", "M6-mpls-channel-label-policy"]
MUTATE = ("route target (rt, 64500, 1);", "import target (rt, 64500, 1); export target (rt, 64500, 9);")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"


def pe(n, gw4, gw6, target):
    m = 3 - n
    return head(n) + f"""mpls domain d; mpls table mt; vpn4 table v4t; vpn6 table v6t; ipv4 table a4; ipv6 table a6;
protocol direct core {{ ipv4; ipv6; interface "eth0"; }}
protocol direct {{ vrf "vrfa"; ipv4 {{ table a4; }}; ipv6 {{ table a6; }}; }}
protocol static s4 {{ vrf "vrfa"; ipv4 {{ table a4; }}; route 203.0.113.{128 * (n - 1)}/25 via {gw4}; }}
protocol static s6 {{ vrf "vrfa"; ipv6 {{ table a6; }}; route 2001:db8:{n}0::/48 via {gw6}; }}
protocol kernel ka4 {{ vrf "vrfa"; scan time 5; kernel table 1001; ipv4 {{ table a4; export where source != RTS_DEVICE; }}; }}
protocol kernel ka6 {{ vrf "vrfa"; scan time 5; kernel table 1001; ipv6 {{ table a6; export where source != RTS_DEVICE; }}; }}
protocol kernel km {{ scan time 5; mpls {{ table mt; export all; }}; }}
protocol l3vpn va {{ vrf "vrfa"; ipv4 {{ table a4; }}; ipv6 {{ table a6; }}; vpn4 {{ table v4t; }}; vpn6 {{ table v6t; }};
  mpls {{ label policy prefix; }}; rd 64500:{n}; route target {target}; }}
protocol bgp pe {{ local 192.0.2.{n} as 64500; neighbor 192.0.2.{m} as 64500; {T} mpls {{ label policy prefix; }};
  vpn4 mpls {{ table v4t; import all; export where source = RTS_L3VPN; next hop self; }};
  vpn6 mpls {{ table v6t; import all; export where source = RTS_L3VPN; next hop self; next hop address 2001:db8::{n}; }}; }}
"""


CONF = pe(1, "198.51.100.2", "2001:db8:c1::2", "(rt, 64500, 1)")
PEER = pe(2, "198.51.100.6", "2001:db8:c2::2", "(rt, 64500, 1)")


def run(t):
    a, b, c, e = (t.lab.node(x) for x in "abce")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30", "2001:db8::1/64"], ["192.0.2.2/30", "2001:db8::2/64"], 1)
    for n in (a, b):
        n.ip("link add vrfa type vrf table 1001")
        n.ip("link set vrfa up")
    link(a, c, "eth1", "eth0", ["198.51.100.1/30", "2001:db8:c1::1/64"], ["198.51.100.2/30", "2001:db8:c1::2/64"], 2)
    link(b, e, "eth1", "eth0", ["198.51.100.5/30", "2001:db8:c2::1/64"], ["198.51.100.6/30", "2001:db8:c2::2/64"], 3)
    for n in (a, b):
        n.ip("link set eth1 master vrfa")
        for k, v in (("mpls.platform_labels", 100000), ("mpls.conf.eth0.input", 1), ("ipv4.ip_forward", 1), ("ipv6.conf.all.forwarding", 1), ("ipv4.conf.all.rp_filter", 0), ("ipv4.conf.eth0.rp_filter", 0)):
            n.sh(["sysctl", "-qw", f"net.{k}={v}"])
    # 进 VRF 时 IPv6 地址会被清掉,补回来
    a.ip("-6 addr replace 2001:db8:c1::1/64 dev eth1 nodad")
    b.ip("-6 addr replace 2001:db8:c2::1/64 dev eth1 nodad")
    c.dummy("lan", "203.0.113.1/25", "2001:db8:10::1/48")
    e.dummy("lan", "203.0.113.129/25", "2001:db8:20::1/48")
    c.ip("route add default via 198.51.100.1")
    e.ip("route add default via 198.51.100.5")
    c.ip("-6 route add default via 2001:db8:c1::1")
    e.ip("-6 route add default via 2001:db8:c2::1")
    p = t.peer(b, PEER)
    d = t.dut(a, CONF)
    d.wait_proto("pe")

    ways = [(c, "去", x) for x in ("198.51.100.6", "203.0.113.129", "2001:db8:c2::2", "2001:db8:20::1")] + [(e, "回", x) for x in ("198.51.100.2", "203.0.113.1", "2001:db8:c1::2", "2001:db8:10::1")]

    def snap(what, wait=5):
        time.sleep(wait)
        got = []
        for n, way, x in ways:
            r = n.sh(["ping", "-n", "-c", "3", "-i", "0.2", "-W", "1", x], check=False)
            m = re.search(r"(\d+) received", r)
            got.append(f"{way} {x}: {m[1] + '/3' if m else '发不出去'}")
        t.rec(what + ":通不通", "\n".join(got))
        # 号码看先后,不比;比有几条、各指到哪里
        r = a.sh(["ip", "-N", "-M", "route", "show"])
        t.rec(what + ":标签路由", "\n".join(sorted(re.sub(r"^\d+ ", "N ", x) for x in r.split("\n"))))
        r = a.sh(["ip", "-N", "route", "show", "table", "1001"]) + a.sh(["ip", "-N", "-6", "route", "show", "table", "1001"])
        t.rec(what + ":VRF 表", "\n".join(sorted(re.sub(r"mpls +\d+", "mpls N", x) for x in r.split("\n") if "proto 12" in x)))

    snap("开始", 8)
    now = CONF
    for what, old, new in [
        ("整个 VRF 一个标签", "va { vrf", None),
        ("换了路由目标,不通", "route target (rt, 64500, 1);", "route target (rt, 64500, 2);"),
        ("换回来", "route target (rt, 64500, 2);", "route target (rt, 64500, 1);"),
    ]:
        if new is None:
            old, new = "mpls { label policy prefix; }; rd", "mpls { label policy vrf; }; rd"
        assert old in now, old
        now = now.replace(old, new)
        d.write(now)
        t.cmd(d, "configure")
        snap(what)
    d("disable va")
    snap("停掉")
    d("enable va")
    snap("再起")
    import lab
    d.kill()
    lab.wait_until("退出", lambda: d.pid() is None)
    d.start()
    d.wait_proto("pe")
    snap("强杀再起", 10)
    assert p.pid() is not None
