"""平滑重启:默认(只配合)与 `graceful restart yes` 的能力位;对端猝死时保留路由、按时清掉、回来后换成新的;本机用 -R 与 birdc graceful restart 恢复。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link, wait_from  # noqa: E402

EMPTY_OK = {
    "对端正常停:内核": "正常停发了 NOTIFICATION,路由当场撤,该空",
    "对端正常停:能力": "会话断了,没有对方的能力可显示",
}
COVERS = ["BGP-016", "BGP-017"]
MUTATE = ("graceful restart yes;", "graceful restart off;")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"


def dut(gr="yes"):
    return head(1) + f"""graceful restart wait 10;
protocol static own {{ ipv4; route 198.51.100.0/24 unreachable; }}
protocol kernel k {{ persist; ipv4 {{ export where source = RTS_BGP; }}; kernel table 3100; scan time 5; }}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; graceful restart {gr}; graceful restart time 8; {T} ipv4 {{ import all; export where source = RTS_STATIC; }}; }}
"""


def peer(n, gr="yes"):
    r = " ".join(f"route 203.0.{i}.0/24 unreachable;" for i in range(n))
    # routes:撤路由要写进日志,下面靠它判断
    return head(2) + f"""debug protocols {{ routes }};
graceful restart wait 10;
protocol static own {{ ipv4; {r} }}
protocol kernel k {{ persist; ipv4 {{ export where source = RTS_BGP; }}; kernel table 3100; scan time 5; }}
protocol bgp d {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; graceful restart {gr}; graceful restart time 8; {T} ipv4 {{ import all; export where source = RTS_STATIC; }}; }}
"""


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    d, p = t.dut(a, dut()), t.peer(b, peer(3))
    up = lambda: lab.wait_until("建立", lambda: "Established" in d("show protocols up").text, 40)
    kern = lambda: a.routes(3100)
    caps = lambda x, n: "\n".join(y for y in x(f"show protocols all {n}").raw.split("\n") if re.search(r"raceful|estart|AF (sup|pres)|capab|Session|LLGR", y) and "timer" not in y)

    def snap(w):
        t.routes(w + ":路由", d("show route protocol up all").raw)
        t.rec(w + ":内核", kern())
        t.times(w + ":能力", caps(d, "up"))

    up()
    wait_from(d, "up", "203.0.2.0/24")
    time.sleep(1)
    snap("建立")
    # 对端猝死:路由留着(标记陈旧),回来后少一条
    p.kill()
    lab.wait_until("断开", lambda: "Established" not in d("show protocols up").text, 20)
    time.sleep(0.5)
    snap("对端猝死")
    p.write(peer(2))
    p.start()
    up()
    lab.wait_until("少的那条撤掉", lambda: "203.0.2.0" not in d("show route protocol up").text, 20)
    time.sleep(1)
    snap("回来之后")
    # 猝死后不回来:到时清掉
    p.kill()
    lab.wait_until("断开", lambda: "Established" not in d("show protocols up").text, 20)
    t0 = time.monotonic()
    lab.wait_until("到时清掉", lambda: not kern(), 30)
    t.rec("清掉用时在 6 到 14 秒之间", 6 <= time.monotonic() - t0 <= 14)
    # 对端是正常停:不留
    p.start()
    up()
    wait_from(d, "up", "203.0.1.0/24")
    p.stop()
    lab.wait_until("断开", lambda: "Established" not in d("show protocols up").text, 20)
    time.sleep(0.5)
    snap("对端正常停")
    p.start()
    up()
    wait_from(p, "d", "198.51.100.0/24")
    time.sleep(1)

    # 只认会话 d 收到的那条,不认对端自己的静态路由
    cut = lambda n: bool(re.search(r"\bd\.ipv4 > removed(?! \[replaced\])", p.log()[n:]))

    # 本机重启:内核与对端的路由都不断
    def restart(w, stop):
        n = len(p.log())
        stop()
        lab.wait_until("本机没了", lambda: d.pid() is None, 20)
        t.rec(w + ":停着时内核", kern())
        t.routes(w + ":停着时对端", p("show route protocol d").raw)
        d.args = ["-R"]
        d.start()
        t.rec(w + ":状态", [x for x in d("show status").text.split("\n") if "raceful" in x or "aiting" in x])
        up()
        lab.wait_until("恢复完", lambda: "raceful" not in d("show status").text, 40)
        time.sleep(1)
        snap(w + ":恢复后")
        t.rec(w + ":对端期间撤过路由吗", cut(n))
        d.args = []

    restart("强杀后 -R", d.kill)
    restart("birdc graceful restart", lambda: d("graceful restart"))
    # 上面靠"日志里没有"来判:真撤一次,必须看得到,否则那几项不算数
    n = len(p.log())
    d("disable own")
    lab.wait_until("真撤路由时对端日志里看得到", lambda: cut(n), 10)
    d("enable own")
    wait_from(p, "d", "198.51.100.0/24")
    # 默认:只配合,不自称能重启
    d.write(dut().replace("graceful restart yes; graceful restart time 8;", ""))
    d("configure")
    up()
    time.sleep(1)
    snap("默认(只配合)")
