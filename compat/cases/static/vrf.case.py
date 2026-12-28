"""`protocol direct`、`protocol static` 写了 `vrf`:只收这个 VRF 的接口网段,直连下一跳只在它的接口里找;点名了接口的不限。
两个 VRF 里有重叠的网段。接口搬进搬出、VRF 设备后来才出现、删掉重建换了编号。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["M6-proto-vrf"]
MUTATE = ('static sred { vrf "red";', 'static sred { vrf "blue";')
KINDS = {"any": "", "def": "vrf default;", "red": 'vrf "red";', "blue": 'vrf "blue";'}
CONF = head(1) + "".join(f"""ipv4 table {k}4; ipv6 table {k}6;
protocol direct d{k} {{ {v} ipv4 {{ table {k}4; }}; ipv6 {{ table {k}6; }}; }}
protocol static s{k} {{ {v} ipv4 {{ table {k}4; }};
  route 203.0.113.0/26 via 192.0.2.20; route 203.0.113.64/26 via 192.0.2.100; route 203.0.113.128/26 via 198.51.100.9;
  route 203.0.113.192/27 via 192.0.2.20%eth0; route 203.0.113.224/27 via "eth1"; }}
protocol static t{k} {{ {v} ipv6 {{ table {k}6; }}; route 2001:db8:f::/48 via 2001:db8:1::9; route 2001:db8:e::/48 via 2001:db8::9; }}
""" for k, v in KINDS.items())


def run(t):
    a = t.lab.node("a")

    def vrf(name, table):
        a.ip(f"link add {name} type vrf table {table}")
        a.ip(f"link set {name} up")

    vrf("red", 1001)
    a.dummy("eth0", "192.0.2.1/24", "2001:db8::1/64")
    for n in ("eth1", "eth2"):
        a.dummy(n)
        a.ip(f"link set {n} master red")
    a.ip("addr add 198.51.100.1/24 dev eth1")
    a.ip("-6 addr add 2001:db8:1::1/64 dev eth1 nodad")
    # 比 eth0 的网段更细:不限 VRF 就会选到这里
    a.ip("addr add 192.0.2.17/28 dev eth2")
    d = t.dut(a, CONF)

    def snap(what):
        time.sleep(1.5)
        for k in KINDS:
            for f in "46":
                x = d(f"show route table {k}{f}").raw
                if (what, k) == ("red 重建", "def"):
                    # eth1 从默认搬进 red,点名它的路由:官方早先忽略过它一次变化,把邻居丢出了链表,从此收不到下线,一直留着。
                    # 我们照搬出 VRF 的通例停用
                    x = re.sub(r"1007 203\.0\.113\.224/27.*\n1007 \tdev eth1\n", "", x)
                t.routes(f"{what}:{k}{f}", x)

    snap("开始")
    t.cmd(d, "show protocols all dred")
    vrf("blue", 1002)
    snap("blue 出现")
    a.ip("link set eth2 master blue")
    a.ip("addr replace 192.0.2.17/28 dev eth2")
    snap("eth2 搬到 blue")
    a.ip("link set eth2 nomaster")
    a.ip("addr replace 192.0.2.17/28 dev eth2")
    snap("eth2 搬回默认")
    a.ip("link del red")
    snap("red 删了")
    vrf("red", 1001)
    a.ip("link set eth1 master red")
    a.ip("addr replace 198.51.100.1/24 dev eth1")
    a.ip("-6 addr replace 2001:db8:1::1/64 dev eth1 nodad")
    snap("red 重建")
