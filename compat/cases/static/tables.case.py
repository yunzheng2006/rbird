"""多张表:旁路表、单独的出向表、各类静态混写、只进 iBGP 的黑洞、压过直连的静态、pipe 逐条传、pipe 成环。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link, wait_from  # noqa: E402

COVERS = ["CFG-077", "CFG-092", "CFG-095", "SW-001", "SW-002", "SW-008", "SW-009", "SW-010"]
MUTATE = ("preference 244", "preference 100")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"

DUT = head(1) + f"""
ipv4 table bypass;
ipv4 table exits;
ipv4 table exits_out;
ipv4 table loop_a;
ipv4 table loop_b;
ipv4 table many;
protocol direct {{ ipv4; interface "eth*", "dum*"; }}
protocol static s1 {{ ipv4 {{ preference 244; }};
  route 198.18.1.0/24 unreachable {{ bgp_path.prepend(64999); }};
  route 198.18.20.0/24 via 192.0.2.2 {{ krt_prefsrc = 198.18.1.1; bgp_large_community.add((64500, 27, 5)); }};
  route 198.18.21.0/24 via "dum0"; route 198.18.22.0/24 blackhole; route 198.18.23.0/24 prohibit; route 198.18.24.0/24 unreachable;
  route 198.18.25.0/24 via 192.0.2.2 via 192.0.2.6 weight 3; }}
protocol static hidden {{ ipv4; route 198.18.30.0/24 blackhole; }}
protocol static rec {{ ipv4; route 198.18.40.0/24 recursive 198.18.41.9; route 198.18.41.0/24 recursive 192.0.2.2; route 198.18.42.0/24 recursive 192.0.2.2; }}
protocol static e1 {{ ipv4 {{ table exits; preference 210; }}; route 0.0.0.0/0 via 192.0.2.2; }}
protocol static e2 {{ ipv4 {{ table exits; preference 205; }}; igp table master4; route 0.0.0.0/0 recursive 192.0.2.6; }}
protocol static e3 {{ ipv4 {{ table exits; preference 200; }}; route 0.0.0.0/0 via 203.0.113.77%dum0 onlink; }}
protocol pipe px {{ table exits; peer table exits_out; import none; export where dest = RTD_UNICAST; }}
protocol kernel kx {{ ipv4 {{ table exits_out; export all; }}; kernel table 3109; metric 35; }}
protocol pipe pb {{ table master4; peer table bypass; import none; export where net ~ [ 198.18.20.0/22+ ]; }}
protocol static sb {{ ipv4 {{ table bypass; }}; route 203.0.113.128/25 unreachable; }}
protocol kernel kb {{ ipv4 {{ table bypass; export all; }}; kernel table 3110; }}
protocol kernel km {{ ipv4 {{ export where proto != "hidden"; }}; kernel table 3100; }}
protocol static m1 {{ ipv4 {{ preference 10; }}; route 198.18.50.0/24 unreachable; }}
protocol static m2 {{ ipv4 {{ preference 30; }}; route 198.18.50.0/24 blackhole; }}
protocol static m3 {{ ipv4 {{ preference 20; }}; route 198.18.50.0/24 prohibit; }}
protocol pipe pm {{ table master4; peer table many; import none; export where net = 198.18.50.0/24 && proto != "m2"; }}
protocol static la {{ ipv4 {{ table loop_a; }}; route 198.18.60.0/24 unreachable; }}
protocol pipe p1 {{ table loop_a; peer table loop_b; import all; export all; }}
protocol pipe p2 {{ table loop_a; peer table loop_b; import all; export all; }}
protocol bgp inner {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64500; {T} ipv4 {{ import all; export where source ~ [ RTS_STATIC, RTS_DEVICE ]; next hop self; }}; }}
protocol bgp outer {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64501; {T} ipv4 {{ import all; export where source ~ [ RTS_STATIC, RTS_DEVICE ] && proto != "hidden"; }}; }}
"""


def run(t):
    import lab

    a, b, c = (t.lab.node(x) for x in "abc")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
    link(a, c, "eth1", "eth0", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)
    a.dummy("dum0", "198.18.1.1/24")
    d = t.dut(a, DUT)
    pb = t.peer(b, head(2) + f"protocol bgp x {{ local 192.0.2.2 as 64500; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import all; export none; }}; }}\n")
    pc = t.peer(c, head(3) + f"protocol bgp x {{ local 192.0.2.6 as 64501; neighbor 192.0.2.5 as 64500; {T} ipv4 {{ import all; export none; }}; }}\n")
    wait_from(pb, "x", "198.18.1.0/24")
    wait_from(pc, "x", "198.18.1.0/24")

    def snap(w):
        time.sleep(1.5)
        t.routes(w + ":全部表", d("show route table all all").raw)
        t.rec(w + ":内核", "\n".join(f"[{x}] {a.routes(x)}" for x in (3100, 3109, 3110)))
        t.routes(w + ":iBGP 对端", pb("show route all").raw)
        t.routes(w + ":eBGP 对端", pc("show route all").raw)

    snap("开始")
    warn = lambda text: sorted({re.sub(r"^\S+ \S+ ", "", x) for x in text.split("\n") if re.search("<(WARN|ERR|BUG)>", x)})
    # 启动时"成环"那句报不报,取决于路由先到还是第二条 pipe 先开;起来之后再走一遍,每条都要一样
    t.rec("告警", "\n".join(x for x in warn(d.log()) if "Pipe loop" not in x))
    n = len(d.log())
    d("disable la")
    time.sleep(1)
    d("enable la")
    time.sleep(1.5)
    t.rec("成环的路由撤掉再来:告警", "\n".join(warn(d.log()[n:])))
    a.ip("link set eth0 down")
    snap("第一条出口断")
    a.ip("link set eth1 down")
    snap("第二条也断")
    a.ip("link set eth0 up")
    a.ip("link set eth1 up")
    lab.wait_until("会话恢复", lambda: d("show protocols").text.count("Established") == 2, 40)
    wait_from(pb, "x", "198.18.1.0/24")
    wait_from(pc, "x", "198.18.1.0/24")
    snap("恢复")
    # pipe 逐条传:最优的那条被过滤,其余两条照样过去;删掉一条只少一条
    d("disable m3")
    time.sleep(1)
    t.routes("少一条", d("show route table many all").raw)
