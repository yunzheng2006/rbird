"""import limit:恰好到上限不动,超一条才触发;restart 与 disable 的字样;enable 后恢复。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import exits, head, link, wait_from  # noqa: E402, F401

COVERS = ["CFG-033", "BGP-040", "BGP-041", "BGP-042"]
MUTATE = ("import limit 2 action disable", "import limit 3 action disable")

B = "error wait time 1, 2; connect retry time 1; connect delay time 1;"
DUT = head(1) + f"""
protocol device d0 {{ }}
protocol bgp m1 {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {B} ipv4 {{ import limit 2 action disable; import where net.len = 24; export none; }}; }}
protocol bgp m2 {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64501; {B} ipv4 {{ import limit 2 action restart; import all; export none; }}; }}
""".replace("protocol device d0 { }\n", "")
PEER = head(2) + f"""
protocol static base {{ ipv4; route 198.51.100.0/24 unreachable; route 198.51.101.0/24 unreachable; }}
protocol static drop {{ ipv4; route 198.51.103.0/25 unreachable; }}
protocol static more {{ disabled; ipv4; route 198.51.102.0/24 unreachable; }}
protocol bgp m1 {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {B} ipv4 {{ import all; export all; }}; }}
protocol bgp m2 {{ local 192.0.2.6 as 64501; neighbor 192.0.2.5 as 64500; {B} ipv4 {{ import all; export where net.len = 24; }}; }}
"""


def run(t):
    import lab
    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30", "192.0.2.5/30"], ["192.0.2.2/30", "192.0.2.6/30"])
    d, p = t.dut(a, DUT), t.peer(b, PEER)
    for n in ("m1", "m2"):
        d.wait_proto(n)
        wait_from(d, n, "198.51.101.0/24")
    t.cmd(d, "show route count")
    t.cmd(d, "show protocols")
    p("enable more")
    lab.wait_until("m1 停住", lambda: "Route limit" in d("show protocols m1").text)
    t.cmd(d, "show protocols m1")
    t.cmd(d, "show protocols all m1")
    lab.wait_until("m2 触发", lambda: "m2 hits route import limit" in d.log())
    p("disable more")
    d.wait_proto("m2")
    t.cmd(d, "show protocols m1")
    exits(t, d, ("enable", "m1"))
    d.wait_proto("m1")
    wait_from(d, "m1", "198.51.101.0/24")
    wait_from(d, "m2", "198.51.101.0/24")
    t.cmd(d, "show route count")
    t.rec("日志", "\n".join(sorted({l.split(" ", 2)[2] for l in d.log().splitlines() if "limit" in l.lower()})))
    # 对端说的断开原因
    t.rec("对端日志", "\n".join(sorted({l.split(" ", 2)[2] for l in p.log().splitlines() if "m1: Received" in l})))
