"""关闭期间的控制口:要撤掉很多内核路由时关闭要一会儿,此时各命令的应答;重复 down。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

# 写大量内核路由会长时间占住整机共用的内核锁:只能在专用虚拟机里跑(框架会检查)
COVERS = ["LIFE-017"]
MUTATE = ("198.51.100.0/24 unreachable", "198.51.100.0/25 unreachable")
EMPTY_OK = {"退出码": "正常退出就是 0", "内核路由撤干净": "撤干净就是 0 条;关之前等到写满过"}
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
N = 20000
MANY = "\n".join(f"route {20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24 unreachable;" for i in range(N))
CONF = head() + f"""protocol kernel k {{ ipv4 {{ export where proto = "many"; }}; }}
protocol static many {{ ipv4 {{ preference 90; }}; {MANY} }}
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
    lab.wait_until("写完内核", lambda: int(a.sh(["sh", "-c", "ip route show proto bird | wc -l"])) >= N, 60)
    # 每条命令单独起停一次,与 down 一起发出去:谁关得快都会落在关闭过程中
    ready = lambda: (d.wait_proto("up"), p.wait_route("198.51.100.0/24"), lab.wait_until("写完内核", lambda: int(a.sh(["sh", "-c", "ip route show proto bird | wc -l"])) >= N, 60))
    cmds = ("show status", "down", "configure", "configure status", "disable up", "show protocols up")
    for i, cmd in enumerate(cmds):
        c = d.ctl()
        c.s.sendall(f"down\n{cmd}\n".encode())
        out = c.read().raw
        try:
            r = c.read().raw
            out += "\n" + r.replace(d.dir, "<目录>")
        except (OSError, EOFError, lab.Fail) as e:
            out += f"\n连接断开 {type(e).__name__}"
        # "rbird 版本 (提交)"那行是有意多报的,去掉再比
        out = re.sub(r"(?m)^1000 rbird \S+ \(\w+\)\n", "", out)
        t.times(f"down 之后立刻 {cmd}", out)
        c.close()
        if i < len(cmds) - 1:
            lab.wait_until("退出", lambda: d.pid() is None, 60)
            d.start()
            ready()
    lab.wait_until("退出", lambda: d.pid() is None, 60)
    t.rec("退出码", d.rc())
    t.rec("内核路由撤干净", a.sh(["sh", "-c", "ip route show proto bird | wc -l"]).strip())
    lab.wait_until("对端撤路由", lambda: p("show route 198.51.100.0/24").code == 8001, 10)
    time.sleep(0.5)
    t.rec("对端看到的断开原因", [x.split("d: ")[1] for x in p.log().split("\n") if "<RMT> d: " in x or "<ERR> d: " in x][:1])
