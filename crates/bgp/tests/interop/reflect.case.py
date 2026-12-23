"""反射混合:两个非客户、两个客户、一个外部邻居。最优在它们之间换来换去,该撤的要撤,
三种导出查询和每个邻居的导出计数逐步对照。

开始时谁都不带路由,连上以后再一步步加:没有首次下发的先后问题,累计计数可以逐字比。
"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../../../compat/cases"))
from common import head, link  # noqa: E402

COVERS = ["BGP-004", "BGP-005"]
MUTATE = ("rr client; # c1", "")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
# 名字: (地址段里的编号, AS, 选项, 发过来的本地优先级)
PEERS = {
    "n1": (1, 64500, "", 200),
    "n2": (2, 64500, "", 150),
    "c1": (3, 64500, "rr client; # c1", 300),
    "c2": (4, 64500, "rr client;", 120),
    "e1": (5, 64510, "", None),
}
DUT = head(1) + "ipv4 table side;\n" + "".join(
    f"protocol bgp {n} {{ local 192.0.2.{4 * k + 1} as 64500; neighbor 192.0.2.{4 * k + 2} as {asn}; {opt}\n"
    f"  {T} ipv4 {{ import all; export all; next hop self; }}; }}\n"
    for n, (k, asn, opt, _) in PEERS.items()
)


def peer(k, asn, pref):
    lp = f"bgp_local_pref = {pref};" if pref else ""
    return head(k + 1) + f"""
protocol static both {{ disabled; ipv4; route 203.0.113.0/24 unreachable; }}
protocol static own {{ disabled; ipv4; route 198.51.{100 + k}.0/24 unreachable; }}
protocol bgp dut {{ local 192.0.2.{4 * k + 2} as {asn}; neighbor 192.0.2.{4 * k + 1} as 64500; {T}
  ipv4 {{ import all; export filter {{ if source != RTS_STATIC then reject; {lp} accept; }}; }}; }}
"""


def run(t):
    a = t.lab.node("a")
    nodes = {}
    for n, (k, _, _, _) in PEERS.items():
        nodes[n] = t.lab.node(n)
        link(a, nodes[n], n, "eth0", [f"192.0.2.{4 * k + 1}/30"], [f"192.0.2.{4 * k + 2}/30"], k)
    d = t.dut(a, DUT)
    ps = {n: t.peer(nodes[n], peer(k, asn, lp)) for n, (k, asn, _, lp) in PEERS.items()}
    for n in PEERS:
        d.wait_proto(n)

    def step(name, who=None, cmd=None):
        if who:
            ps[who](cmd)
        time.sleep(1.5)
        t.rec("步骤", name)
        t.cmd(d, "show route all")
        for n in PEERS:
            for how in ("export", "noexport", "preexport"):
                t.cmd(d, f"show route {how} {n}")
            t.cmd(d, f"show protocols all {n}")
            t.routes(f"{name}:{n} 收到", ps[n]("show route all protocol dut").raw)

    step("都没有路由")
    step("外部邻居先有:发给所有内部邻居", "e1", "enable both")
    step("n2 的当选:n1 要撤,客户照发", "n2", "enable both")
    step("n1 的当选:n2 要撤,n1 自己的不发回", "n1", "enable both")
    step("c1 的当选:又能发给所有人", "c1", "enable both")
    step("n1 原样重发,不当选", "n1", "reload out dut")
    step("c1 撤了,回到 n1", "c1", "disable both")
    step("c2 的不当选", "c2", "enable both")
    step("n1 撤了,回到 n2", "n1", "disable both")
    step("n1 独有的一条", "n1", "enable own")
    step("c2 独有的一条", "c2", "enable own")
    d("reload out n2")
    step("重新下发给 n2")
    # 改成客户要重启会话:之前挡着的都要发出去
    d.write(DUT.replace("as 64500; \n", "as 64500; rr client;\n", 1))
    t.cmd(d, "configure")
    time.sleep(3)
    d.wait_proto("n1")
    t.rec("改成客户后 n1 收到", "")
    t.routes("改成客户后 n1", ps["n1"]("show route all protocol dut").raw)
    t.cmd(d, "show route export n1")
