"""reload 与改导入过滤器:对端支持 / 不支持路由刷新两种。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import exits, head, link, wait_from  # noqa: E402

COVERS = ["CMD-075", "RCF-010", "BGP-026"]
MUTATE = ("import where net.len = 24", "import where net.len >= 24")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"


def dut(flt):
    s = lambda n, a, asn: f"protocol bgp {n} {{ local 192.0.2.{a} as 64500; neighbor 192.0.2.{a + 1} as {asn}; {T} ipv4 {{ import where {flt}; export where proto = \"own\"; }}; }}\n"
    return head() + "protocol static own { ipv4; route 203.0.113.0/24 unreachable; }\n" + s("yes1", 1, 64501) + s("no1", 5, 64502)


def peer(n, a, asn, opt):
    return head(n) + f"""debug protocols {{ packets }};
protocol static s {{ ipv4; route 198.51.{n}.0/24 unreachable; route 198.51.{n + 100}.0/25 unreachable; }}
protocol bgp p {{ local 192.0.2.{a} as {asn}; neighbor 192.0.2.{a - 1} as 64500; {opt} {T} ipv4 {{ import all; export where source = RTS_STATIC; }}; }}
"""


def run(t):
    import lab
    a, b, c = (t.lab.node(x) for x in "abc")
    link(a, b, "e1", "e1", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
    link(a, c, "e2", "e2", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)
    d = t.dut(a, dut("net.len = 24"))
    t.peer(b, peer(2, 2, 64501, ""))
    t.peer(c, peer(3, 6, 64502, "enable route refresh off; enable enhanced route refresh off;"))

    def ready():
        wait_from(d, "yes1", "198.51.2.0/24")
        wait_from(d, "no1", "198.51.3.0/24")

    ready()
    caps = lambda n: d(f"show protocols all {n}").text.split("Neighbor capabilities")[1].split("Session:")[0]
    t.rec("对端能力里有没有刷新", ("Route refresh" in caps("yes1"), "Route refresh" in caps("no1")))
    exits(t, d, ("reload", "in", "yes1"), ("reload", "in", "no1"), ("reload", "no1"), ("reload", "out", "no1"), ("reload", "in", "all"))
    t.cmd(d, "show route where source = RTS_BGP")
    t.times("reload 的日志", "\n".join(x for x in d.log().split("\n") if "eload" in x))
    # 改导入过滤器:支持的重新过滤、会话不断;不支持的重启会话
    n = len(d.log())
    d.write(dut("net.len = 25"))
    exits(t, d, ("configure",))
    wait_from(d, "yes1", "198.51.102.0/25")
    wait_from(d, "no1", "198.51.103.0/25")
    lab.wait_until("旧的没了", lambda: "198.51.2.0/24" not in d("show route protocol yes1").text and "198.51.3.0/24" not in d("show route protocol no1").text)
    t.cmd(d, "show route where source = RTS_BGP")
    t.times("改过滤器的日志", d.log()[n:].replace(d.dir, "<目录>"))
