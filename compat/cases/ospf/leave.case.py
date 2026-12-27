"""路由与路由器在不在的四种状态,`show ospf topology` 要能区分。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import every, head, link  # noqa: E402
from ospfnet import settle  # noqa: E402

COVERS = ["CMD-035", "CMD-047"]
MUTATE = ('interface "to-b"', 'interface "to-x"')


def conf(n, lo, *ifs):
    out = head(n) + "".join(f"protocol static keep{v} {{ ipv{v} {{ preference 135; }}; route {p} unreachable; }}\n" for v, p in ((4, "198.18.255.9/32"),) if n == 1)
    for ver, name, v, net in (("v2", "core4", 4, f"198.18.255.{n}/32"), ("v3", "core6", 6, f"2001:db8:ffff::{n}/128")):
        out += f"protocol ospf {ver} {name} {{ ipv{v} {{ import all; export none; }}; area 0 {{\n" + (f"  stubnet {net} {{ cost 10; }};\n" if lo else "")
        out += "".join(f'  interface "{i}" {{ type ptp; cost 100; hello 1; dead 4; retransmit 2; }};\n' for i in ifs) + "}; }\n"
    return out


def run(t):
    a, b, o = (t.lab.node(x) for x in "abo")
    link(a, b, "to-b", "to-a", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
    link(b, o, "to-o", "to-b", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)
    d = t.dut(a, conf(1, True, "to-b"))
    t.peer(b, conf(2, True, "to-a", "to-o"))
    po = t.peer(o, conf(9, True, "to-b"))
    Q = (("core4", "198.18.255.9/32"), ("core6", "2001:db8:ffff::9/128"))

    def expect(what, route, router):
        def ok():
            return every(Q, lambda x: (f"[{x[0]} " in d(f"show route {x[1]} protocol {x[0]} primary").text) == route and ("router 192.0.2.9\n" in d(f"show ospf topology {x[0]}").text) == router, 2)

        settle(t, d, what, ok)
        for p, n in Q:
            t.cmd(d, f"show ospf topology {p}")
            t.cmd(d, f"show ospf topology all {p}")
            rc, out = d.birdc("-r", "show", "route", n, "protocol", p, "primary")
            t.routes(f"{what}:{p}", f"[{rc}]\n{out}")

    expect("都在", True, True)
    po.write(conf(9, False, "to-b"))
    po("configure")
    expect("不再宣告 loopback", False, True)
    po.write(conf(9, True, "to-b"))
    po("configure")
    expect("恢复宣告", True, True)
    o.ip("link set to-b down")
    expect("远端节点断开", False, False)
