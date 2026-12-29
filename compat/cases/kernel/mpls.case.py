"""标签路由与带标签的 IP 路由:下发、外部改动后补回、别的程序的标签路由不动、强杀后对账、退出清干净。

内核要有 mpls_router、mpls_iptunnel 两个模块(运行前在虚拟机里加载)。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import exits, head  # noqa: E402

COVERS = ["M6-static-route-mpls", "M6-mpls-channel-domain", "M6-cmd-show-mpls-ranges"]
MUTATE = ("route mpls 101 via 192.0.2.9 mpls 201/301", "route mpls 101 via 192.0.2.9 mpls 201/302")

EMPTY_OK = {"退出码": "正常退出就是 0", "正常退出之后:IP": "退出时都清掉了"}

CONF = head() + """
mpls domain dom1 { label range r1 { start 5000; length 100; }; };
mpls domain dom2;
mpls table mtab;
ipv4 table igp4;
protocol static anchor { ipv4 { table igp4; }; route 203.0.113.0/24 via 192.0.2.8; }
protocol static m1 {
  igp table igp4;
  mpls { domain dom1; table mtab; label policy static; };
  route mpls 100 via 192.0.2.9;
  route mpls 101 via 192.0.2.9 mpls 201/301;
  route mpls 102 via 192.0.2.9 mpls 202 via 192.0.2.10 mpls 203 weight 3;
  route mpls 103 via "eth0";
  route mpls 104 via 2001:db8::9 mpls 204;
  route mpls 105 recursive 203.0.113.9 mpls 205;
}
protocol static s4 {
  igp table igp4;
  ipv4;
  route 198.51.100.0/25 via 192.0.2.9 mpls 400;
  route 198.51.100.128/26 via 192.0.2.9 mpls 401/402 via 192.0.2.10 mpls 403;
  route 198.51.100.192/26 recursive 203.0.113.9 mpls 404;
}
protocol static s6 { ipv6; route 2001:db8:1::/48 via 2001:db8::9 mpls 405; }
protocol kernel km { scan time 2; mpls { domain dom1; table mtab; export all; }; }
protocol kernel k4 { kernel table 3100; scan time 2; metric 640; ipv4 { export all; }; }
protocol kernel k6 { kernel table 3100; scan time 2; metric 640; ipv6 { export all; }; }
"""


def run(t):
    import signal
    import time

    import lab

    a = t.lab.node("a")
    a.sh(["sysctl", "-qw", "net.mpls.platform_labels=10000"])
    a.dummy("eth0", "192.0.2.1/24", "2001:db8::1/64")
    # 别的程序的标签路由,一条不能动;残留的 proto bird 要清掉
    a.ip("-M route add 700 via inet 192.0.2.4 dev eth0 proto static")
    a.ip("-M route add 701 as 801 via inet 192.0.2.4 dev eth0 proto 99")
    a.ip("-M route add 702 via inet 192.0.2.4 dev eth0 proto bird")

    def snap(what, wait=3.5):
        time.sleep(wait)
        t.rec(what + ":标签", "\n".join(sorted(a.sh(["ip", "-N", "-M", "route", "show"]).split("\n"))))
        t.rec(what + ":IP", a.sh(["ip", "-N", "-d", "route", "show", "table", "3100"]) + a.sh(["ip", "-N", "-6", "-d", "route", "show", "table", "3100"]))

    d = t.dut(a, CONF)
    snap("装入后")
    for c in ("show route table mtab all", "show route all", "show static m1", "show static s4", "show mpls ranges", "show protocols all m1", "show protocols km"):
        t.cmd(d, c)
    for c in ("dom2", "r1", "dom1 r1", "dom1 static", "dynamic", "static dynamic", "dom1 dom2", "dom2 r1", "m1", "nonsense", "all", "5"):
        t.cmd(d, "show mpls ranges " + c)
    exits(t, d, "show mpls ranges", "show mpls")
    a.ip("-M route del 100")
    a.ip("-M route replace 101 as 999 via inet 192.0.2.5 dev eth0 proto bird")
    snap("外部删一条、改一条之后")
    d("disable anchor")
    snap("递归的下一跳没了")
    d("enable anchor")
    snap("递归的下一跳回来")
    d.write(CONF.replace("  route mpls 100 via 192.0.2.9;\n", "").replace("mpls 201/301", "mpls 209").replace("mpls 400", "mpls 499"))
    t.cmd(d, "configure")
    snap("改配置之后")
    d.kill()
    lab.wait_until("退出", lambda: d.pid() is None)
    snap("强杀之后", 0.2)
    d.start()
    snap("重启对账之后")
    t.rec("退出码", d.stop(signal.SIGTERM))
    snap("正常退出之后", 0.2)
