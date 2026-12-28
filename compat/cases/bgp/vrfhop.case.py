"""发布下一跳时看 `vrf`:BGP 收来的,收、发两个会话都写了 `vrf` 又不是同一个,就改成自己;别处来的,网关的接口不在本会话的 VRF 里也改成自己。
没写 `vrf` 的一边不管。来源:red 里的 eBGP、没写 VRF 的 eBGP、两个 VRF 里各一条静态;去处:默认、没写、red 三个 iBGP 邻居。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["M6-proto-vrf"]
MUTATE = ('dd { vrf default;', "dd {")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
# 名字: (VRF, 对端 AS, 链路号)
SESS = {"sr": ('vrf "red";', 64501, 1), "su": ("", 64502, 2), "dd": ("vrf default;", 64500, 3), "du": ("", 64500, 4), "dr": ('vrf "red";', 64500, 5)}
OUT = 'ipv4 { import none; export where proto != "direct1"; }; ipv6 { import none; export where proto != "direct2"; };'
IN = "ipv4 { import all; export none; }; ipv6 { import all; export none; };"
CONF = head(1) + "".join(f"""protocol bgp {n} {{ {v} local 192.0.2.{4 * k + 1} as 64500; neighbor 192.0.2.{4 * k + 2} as {asn}; {T} {IN if n[0] == "s" else OUT} }}
""" for n, (v, asn, k) in SESS.items()) + """
protocol direct { ipv4; }
protocol direct { ipv6; }
protocol static { ipv4; route 203.0.113.128/26 via 192.0.2.6; route 203.0.113.192/26 via 192.0.2.10; }
protocol static { ipv6; route 2001:db8:c::/48 via 2001:db8:1::2; route 2001:db8:d::/48 via 2001:db8:2::2; }
"""


def run(t):
    a = t.lab.node("a")
    a.ip("link add red type vrf table 1001")
    a.ip("link set red up")
    peers = {}
    for n, (v, asn, k) in SESS.items():
        x = t.lab.node(n)
        link(a, x, f"eth{k}", "eth0", [f"192.0.2.{4 * k + 1}/30", f"2001:db8:{k}::1/64"], [f"192.0.2.{4 * k + 2}/30", f"2001:db8:{k}::2/64"], k)
        if "red" in v:
            a.ip(f"link set eth{k} master red")
            a.ip(f"-6 addr replace 2001:db8:{k}::1/64 dev eth{k} nodad")
        if n[0] == "s":
            body = f"protocol static {{ ipv4; route 203.0.113.{64 * k - 64}/26 unreachable; }} protocol static {{ ipv6; route 2001:db8:{k + 9:x}::/48 unreachable; }}"
            chans = 'ipv4 { import none; export where source = RTS_STATIC; }; ipv6 { import none; export where source = RTS_STATIC; };'
        else:
            body, chans = "", IN
        peers[n] = t.peer(x, head(k + 1) + f"""protocol direct {{ ipv4; ipv6; }}
{body}
protocol bgp dut {{ local 192.0.2.{4 * k + 2} as {asn}; neighbor 192.0.2.{4 * k + 1} as 64500; {T} {chans} }}
""")
    d = t.dut(a, CONF)

    def snap(what, many=4):
        time.sleep(3)
        for n in ("dd", "du", "dr"):
            for f in "46":
                x = peers[n](f"show route table master{f} protocol dut all").raw
                got = {}
                for y in x.split("\n"):
                    m = re.match(r"1007 (\S+/\d+)", y)
                    if m:
                        net = m[1]
                    if "BGP.next_hop" in y:
                        got[net] = re.sub(r" fe80::\S+", " <链路地址>", y.split("next_hop: ")[1].strip())
                assert len(got) == many, (n, f, x)
                t.rec(f"{what}:{n} v{f}", "\n".join(f"{k} 下一跳 {v}" for k, v in sorted(got.items())))

    for n in SESS:
        d.wait_proto(n)
    snap("开始")
    d.write(CONF.replace("export where proto != \"direct1\"; };", "export where proto != \"direct1\"; next hop keep; };"))
    t.cmd(d, "configure")
    for n in SESS:
        d.wait_proto(n)
    snap("写了 next hop keep")
    d.write(CONF)
    d("configure")
    # 静态路由的网关所在的接口搬进 red:默认的那边改成自己,red 那边改成照用网关。没写 VRF 的 su 断了,少一条
    a.ip("link set eth2 master red")
    a.ip("-6 addr replace 2001:db8:2::1/64 dev eth2 nodad")
    time.sleep(4)
    snap("eth2 搬进 red", 3)
