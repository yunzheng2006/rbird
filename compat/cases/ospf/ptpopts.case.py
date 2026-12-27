"""`ptp netmask` 与 `ptp address`:yes / no / 不写三档,在 /30 编号口与对端型地址(/32 peer)上各一遍。

一条链路一种组合,共 18 条,名字是 l<30|32><netmask><address>,y / n / u(不写)。对端写相反的值(不写对不写)。
期望值出自官方源码:hello.c 里 PtP 口 ptp_netmask 为假发 0,为真发接口掩码;不写时编号口为真、对端型为假。
ospf_iface_get_data:ptp_address 为假写接口号,为真写地址;不写时(没有开 graceful restart)一律为真。
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import every, head, link  # noqa: E402
from ospfcap import Cap, ip4, must  # noqa: E402

import lab  # noqa: E402

COVERS = ["OSPF-003"]
WORD = {"y": "yes", "n": "no"}
FLIP = {"y": "n", "n": "y", "u": "u"}
LINKS = [(k, m, a) for k in ("30", "32") for m in "ynu" for a in "ynu"]


def opts(m, a):
    return (f"ptp netmask {WORD[m]}; " if m != "u" else "") + (f"ptp address {WORD[a]}; " if a != "u" else "")


def conf(n, f):
    ifs = "".join(f'    interface "l{k}{m}{a}" {{ {opts(f(m), f(a))}type ptp; hello 1; dead 5; retransmit 2; }};\n' for k, m, a in LINKS)
    return head(n) + "protocol ospf v2 o {\n  ipv4 { import all; export none; };\n  area 0 {\n" + ifs + "  };\n}\n"


DUT = conf(1, lambda x: x)


def broke(name, old, new, item):
    head_ = f'interface "{name}" {{ '
    return (item.format(name), head_ + old, head_ + new)


BREAKS = [broke(f"l{k}{m}u", opts(m, "u"), opts(to, "u"), "{} hello 掩码") for k in ("30", "32") for m, to in (("y", "n"), ("n", "y"), ("u", "n" if k == "30" else "y"))] \
    + [broke(f"l{k}u{a}", opts("u", a), opts("u", to), "{} 链路数据") for k in ("30", "32") for a, to in (("y", "n"), ("n", "y"), ("u", "n"))]
MUTATE = BREAKS[0][1:]


def run(t):
    a, b = t.lab.node("a"), t.lab.node("b")
    ip = {}
    for i, (k, m, d) in enumerate(LINKS):
        n = f"l{k}{m}{d}"
        if k == "30":
            x, y = f"192.0.2.{4 * i + 1}", f"192.0.2.{4 * i + 2}"
            link(a, b, n, n, [x + "/30"], [y + "/30"], i + 1)
        else:
            x, y = f"198.51.100.{2 * i + 1}", f"198.51.100.{2 * i + 2}"
            link(a, b, n, n, [f"{x} peer {y}/32"], [f"{y} peer {x}/32"], i + 1)
        ip[n] = x
    cap = Cap(a)
    p = t.peer(b, conf(2, FLIP.get))
    d = t.dut(a, DUT)
    full = lambda q: q("show ospf neighbors o").text.count("Full/PtP")
    lab.wait_until("18 条邻居两边都到 Full", lambda: full(d) == full(p) == len(LINKS), 60)

    def lsa():
        got = {x[2]: x for x in cap.router_lsa("192.0.2.1") if x[0] == 1}
        return got if len(got) == len(LINKS) else None
    links = lab.wait_until("router-LSA 里 18 条点到点链路", lsa, 60)
    # hello 每秒一个:等到最后一条邻居起来之后的那一个
    lab.wait_until("hello 里都带上对端", lambda: every(ip.values(), lambda x: (h := cap.hello(x)) and h[44:48] == b"\xc0\x00\x02\x02", len(LINKS)), 20)
    for i, (k, m, ad) in enumerate(LINKS):
        n = f"l{k}{m}{ad}"
        h = cap.hello(ip[n])
        real = "255.255.255.252" if k == "30" else "255.255.255.255"
        must(t, f"{n} hello 掩码", ip4(h[24:28]), real if m == "y" or m == "u" and k == "30" else "0.0.0.0")
        t.rec(f"{n} hello 全文", h.hex())
        index = int(a.sh(["ip", "-o", "link", "show", "dev", n]).split(":")[0])
        want = f"0.0.0.{index}" if ad == "n" else ip[n]
        must(t, f"{n} 链路数据", next((x[2] for x in links.values() if x[2] == want), "没有 " + want), want)
    t.rec("router-LSA 全部链路", "\n".join(map(str, cap.router_lsa("192.0.2.1"))))
    for who, q in (("a", d), ("b", p)):
        must(t, f"{who} 看到的 Full/PtP 条数", full(q), len(LINKS))
