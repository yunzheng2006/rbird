"""关闭期间的控制口:路由多时清表要一会儿,此时各命令的应答;重复 down。"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

# 不要靠写大量内核路由来拖慢关闭:内核改路由的锁是全机共用的,会拖住同机的其他路由程序
COVERS = ["LIFE-017"]
MUTATE = ("198.51.100.0/24 unreachable", "198.51.100.0/25 unreachable")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
MANY = "\n".join(f"route {20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 unreachable;" for i in range(400000))
CONF = head() + f"""protocol static many {{ ipv4 {{ preference 90; }}; {MANY} }}
protocol static s1 {{ ipv4; route 198.51.100.0/24 unreachable; }}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import all; export where proto = "s1"; }}; }}
"""
PEER = head(2) + f"protocol bgp d {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import all; export all; }}; }}\n"


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    d, p = t.dut(a, CONF), t.peer(b, PEER)
    d.wait_proto("up")
    p.wait_route("198.51.100.0/24")
    # 一条连接里连着发:down 之后的命令落在关闭过程中
    c = d.ctl()
    out = []
    for cmd in ("show status", "down", "down", "show status", "configure", "configure status", "disable up", "show protocols up"):
        try:
            r = c(cmd)
            out.append(f"{cmd} => {r.raw.replace(d.dir, '<目录>')}")
        except (OSError, EOFError, lab.Fail) as e:
            out.append(f"{cmd} => 连接断开 {type(e).__name__}")
            break
    t.times("关闭期间", "\n".join(out))
    lab.wait_until("退出", lambda: d.pid() is None, 60)
    t.rec("退出码", d.rc())
    lab.wait_until("对端撤路由", lambda: p("show route 198.51.100.0/24").code == 8001, 10)
    time.sleep(0.5)
    t.rec("对端看到的断开原因", [x.split("d: ")[1] for x in p.log().split("\n") if "<RMT> d: " in x or "<ERR> d: " in x][:1])
