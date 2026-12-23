"""唯一的区是 stub:不许配导出;不导出时,路由算协议拒绝而不是过滤器拒绝,换来换去也一样。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["M6-ospf-stub"]
MUTATE = ("stub;", "nssa;")


def conf(i, export, more=""):
    return head(i) + f"""protocol static own {{ ipv4; route 198.51.100.0/24 unreachable; route 198.51.101.0/24 unreachable; }}
protocol static more {{ {more} ipv4; route 198.51.102.0/24 unreachable; }}
protocol ospf v2 o {{ ipv4 {{ import all; export {export}; }}; area 1 {{ stub; stubnet 203.0.113.{i}/32; interface "eth0" {{ type ptp; hello 1; dead 4; }}; }}; }}
"""


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    p = t.peer(b, conf(2, "none"))
    d = t.dut(a, conf(1, "none"))
    ready = lambda: "Full" in d("show ospf neighbors o").text and "203.0.113.2/32" in d("show route").text and "203.0.113.1/32" in p("show route").text
    lab.wait_until("邻居建立", ready, 40)

    def look(what):
        x = d("show protocols all o").text.split("\n")
        t.rec(what, "\n".join(l for l in x if l.lstrip().startswith(("Routes:", "Export "))))

    look("起来之后")
    t.cmd(d, "disable more")
    look("静态撤掉一条")
    t.cmd(d, "enable more")
    look("又回来")
    t.routes("对端的路由", p("show route protocol o").raw)
    # 有导出就不许只有一个 stub 区:照旧跑老配置
    d.write(conf(1, 'where proto = "own"'))
    t.cmd(d, "configure check")
    t.cmd(d, "configure")
    look("新配置被拒之后")
