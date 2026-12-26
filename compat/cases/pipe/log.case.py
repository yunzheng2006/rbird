"""pipe 两头通道的状态日志:起动、三种 reload、改一头的过滤器、软重配置、重启。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["CMD-073"]
MUTATE = ("debug { states };", "debug { events };")
# 只开了 states。静态协议重启,pipe 自己的两头状态不变,也不重灌;路由过没过新过滤器看紧接着的表
EMPTY_OK = {"软之后重来的": "重启的是 s1,pp 的状态没有变,states 这一档本来就没有行"}
CONF = head() + """ipv4 table side;
protocol static s1 { ipv4; route 198.51.100.0/24 unreachable; route 203.0.113.0/24 unreachable; }
protocol static s2 { ipv4 { table side; }; route 192.0.2.0/24 unreachable; }
protocol pipe pp { debug { states }; table master4; peer table side; import where net.len = 24; export where net.len < 25; }
"""


def run(t):
    d = t.dut(t.lab.node("a"), CONF)
    at = [0]

    def snap(w):
        time.sleep(1)
        x = d.log()
        part, at[0] = x[at[0]:], len(x)
        t.rec(w, "\n".join(re.sub(r"^\S+ \S+ ", "", y) for y in part.split("\n") if re.search(r"> (?:.* )?pp[.:]|pp$", y)))

    snap("起动")
    for c in ("reload pp", "reload in pp", "reload out pp", "restart pp"):
        d(c)
        snap(c)
    a = CONF.replace("export where net.len < 25", "export where net.len < 24")
    b = a.replace("import where net.len = 24", "import where net.len > 24")
    for w, c, cmd in (("改 export", a, "configure"), ("改 import", b, "configure"), ("两个都改", CONF, "configure"), ("没改", CONF, "configure"), ("软", a, "configure soft")):
        d.write(c)
        d(cmd)
        snap(w)
        t.cmd(d, "show route table side")
    # 软重配置之后才来的走新过滤器,`reload` 之后全部跟上
    d("restart s1")
    snap("软之后重来的")
    t.cmd(d, "show route table side")
    d.write(CONF)
    d("configure soft")
    d("reload pp")
    snap("软之后 reload")
    t.cmd(d, "show route table side")
    t.cmd(d, "show protocols all pp")
