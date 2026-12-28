"""内核写入的麻烦:网关不可达、接口刚删、大量外部改动把通知队列冲满;扫描把状态纠正回来。日志限速。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

EMPTY_OK = {
    "扫描纠正:日志": "悄悄纠正,不记告警",
    "接口删建:日志": "悄悄补上,不记告警",
    "停掉 k4": "剩下的是 IPv6 那条,只有标志位 flags 一栏是空的",
}
COVERS = ["KRN-010"]
MUTATE = ("scan time 4;", "scan time 4; metric 77;")
CONF = head() + """protocol direct { ipv4; }
protocol static s1 { ipv4; route 198.18.1.0/24 via 192.0.2.2; route 198.18.2.0/24 via "eth1"; route 198.18.3.0/24 via 203.0.113.9%eth0 onlink; }
protocol static s6 { ipv6; route 2001:db8:1::/48 via 2001:db8::2; }
protocol kernel k4 { ipv4 { export where source = RTS_STATIC; }; kernel table 3100; scan time 4; }
protocol kernel k6 { ipv6 { export where source = RTS_STATIC; }; kernel table 3100; scan time 4; }
"""


def run(t):
    import lab

    a = t.lab.node("a")
    a.dummy("eth0", "192.0.2.1/24", "2001:db8::1/64")
    a.dummy("eth1", "192.0.2.129/25")
    d = t.dut(a, CONF)
    kern = lambda: a.routes(3100)
    good = lambda: all(x in kern() for x in ("198.18.1.0", "198.18.2.0", "198.18.3.0", "2001:db8:1::"))
    lab.wait_until("写完", good)
    time.sleep(1)
    t.rec("开始", kern())
    logs = lambda n: "\n".join(sorted({re.sub(r"^\S+ \S+ ", "", x) for x in d.log()[n:].split("\n") if re.search("<(WARN|ERR|BUG)>", x)}))
    # 内核里被别人删掉、改掉:下次扫描补回
    n = len(d.log())
    a.ip("route del 198.18.1.0/24 table 3100")
    a.ip("route replace 198.18.3.0/24 via 192.0.2.77 table 3100 proto bird metric 32")
    lab.wait_until("扫描纠正", lambda: good() and "192.0.2.77" not in kern(), 12)
    t.rec("扫描纠正后", kern())
    t.rec("扫描纠正:日志", logs(n))
    # 接口删掉再建同名
    n = len(d.log())
    a.ip("link del eth1")
    lab.wait_until("随接口消失", lambda: "198.18.2.0" not in kern())
    time.sleep(1.5)
    t.rec("接口没了", kern())
    t.cmd(d, "show route 198.18.2.0/24")
    a.dummy("eth1", "192.0.2.129/25")
    lab.wait_until("接口回来后补上", good, 12)
    t.rec("接口回来", kern())
    t.rec("接口删建:日志", logs(n))
    # 停协议再启:撤干净、写回来
    d("disable k4")
    lab.wait_until("撤干净", lambda: "198.18" not in kern())
    t.rec("停掉 k4", kern())
    d("enable k4")
    lab.wait_until("写回来", good, 12)
    t.rec("再启用", kern())
