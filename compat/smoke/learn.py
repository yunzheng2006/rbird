"""内核协议的 `learn` 与 `learn all`:启动时已有的、之后增删改的、接口关掉的、换过滤器重学、停用后清掉。

被测程序不在时别人写的路由,和它运行时别人写的,都要出现在路由表里,而且不会被它从内核里删掉。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cases"))
from common import head  # noqa: E402

MUTATE = ("learn;", "")
CONF = head(1) + """
filter imp { if net = 198.51.103.0/24 then reject; accept; }
ipv4 table t2;
ipv4 table t3;
protocol static s { ipv4; route 203.0.113.0/24 unreachable; }
protocol kernel k4 { kernel table 3100; scan time 1000; learn; ipv4 { import filter imp; export where source = RTS_STATIC; }; }
protocol kernel kall { kernel table 3101; scan time 1000; learn all; ipv4 { table t3; import all; export none; }; }
protocol kernel k6 { kernel table 3100; scan time 1000; learn; ipv6 { import all; export none; }; }
"""


def run(t):
    from lab import wait_until

    a = t.lab.node("a")
    a.dummy("dum0", "192.0.2.1/24", "2001:db8::1/64")
    a.dummy("dum1", "192.0.3.1/24")
    r = lambda x: a.ip("route " + x + " table 3100")
    r("add 198.51.100.0/24 via 192.0.2.2 proto static metric 20")
    r("add 198.51.100.0/24 via 192.0.2.3 proto boot metric 10")
    r("add 198.51.101.0/24 dev dum0 proto static mtu 1400 src 192.0.2.1")
    a.ip("route add 198.51.102.0/24 table 3100 proto static nexthop via 192.0.2.2 weight 3 nexthop via 192.0.2.4")
    r("add 198.51.103.0/24 via 192.0.2.2 proto static")
    r("add unreachable 198.51.104.0/24 proto static")
    r("add 198.51.105.0/24 dev dum0 proto kernel")
    r("add 198.51.106.0/24 via 192.0.3.2 proto static")
    a.ip("route add 198.51.105.0/24 dev dum0 proto kernel table 3101")
    a.ip("route add 198.51.107.0/24 via 192.0.2.2 proto static table 3101")
    a.ip("-6 route add 2001:db8:1::/48 via 2001:db8::2 proto static table 3100")
    d = t.dut(a, CONF)
    has = lambda n, tb="master4": n in d(f"show route table {tb}").text

    def look(what):
        time.sleep(0.5)
        t.rec("步骤", what)
        for c in ("show route all table master4", "show route all table master6", "show route all table t3", "show route filtered"):
            t.cmd(d, c)
        t.rec("内核", "\n".join(sorted((a.ip("route show table 3100") + a.ip("route show table 3101")).split("\n"))))

    wait_until("学到", lambda: has("198.51.100.0/24") and has("198.51.105.0/24", "t3") and has("2001:db8:1::/48", "master6") and "203.0.113" in a.routes(3100), 15)
    look("启动")
    # 被拒的路由:官方解析时就在表里建了空前缀,多记一次“忽略的撤销”,不比这一格
    t.times("协议", re.sub(r"(Import withdraws: +\d+ +\d+ +--- +)\d+", r"\1?", d("show protocols all k4").raw))

    # 扫描间隔是 1000 秒:下面都只能靠内核通知
    r("add 198.51.110.0/24 via 192.0.2.2 proto static")
    r("del 198.51.101.0/24")
    r("del 198.51.100.0/24 metric 10")
    r("replace 198.51.104.0/24 via 192.0.2.9 proto static")
    wait_until("通知", lambda: has("198.51.110.0/24") and not has("198.51.101.0/24") and "192.0.2.9" in d("show route").text, 5)
    look("运行时的增删改")

    a.ip("link set dum1 down")
    wait_until("接口关掉", lambda: not has("198.51.106.0/24"), 10)
    look("接口关掉")

    d.write(CONF.replace("net = 198.51.103.0/24", "net = 198.51.102.0/24"))
    t.cmd(d, "configure")
    wait_until("重学", lambda: has("198.51.103.0/24") and not has("198.51.102.0/24"), 10)
    look("换导入过滤器")
    t.cmd(d, "reload in k4")
    time.sleep(1)
    look("重学一遍")

    t.cmd(d, "disable k4")
    wait_until("停用", lambda: not has("198.51.103.0/24"), 10)
    look("停用")
    t.cmd(d, "enable k4")
    wait_until("再启用", lambda: has("198.51.103.0/24") and "203.0.113" in a.routes(3100), 15)
    look("再启用")
