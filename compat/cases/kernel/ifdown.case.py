"""接口真断了、没恢复:经它的路由不得写回内核,有兜底的一直用兜底。断开、恢复、又断开合并成一次到的也一样(KRN-027)。

恢复后会照账本补写经那个接口的路由;这里防它补过头。扫描间隔 600 秒,用例里没有定期扫描帮忙纠正。
逐步与官方比内核里的路由和告警;另外旁听内核,断着的时候一条经那个接口的都不许写。
"""
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

EMPTY_OK = {
    "断开:告警": "这一步不该有告警;日志里有别的内容,不是没读到",
    "恢复:告警": "这一步不该有告警;日志里有别的内容,不是没读到",
    "再恢复:告警": "这一步不该有告警;日志里有别的内容,不是没读到",
    "断开、恢复合并到:告警": "这一步不该有告警;日志里有别的内容,不是没读到",
    "断开、恢复、又断开,不停进程:告警": "这一步不该有告警;日志里有别的内容,不是没读到",
    "第三次恢复:告警": "这一步不该有告警;日志里有别的内容,不是没读到",
    "接口删掉:告警": "这一步不该有告警;日志里有别的内容,不是没读到",
    "断着的时候经它写过的": "断着就不该写;每次恢复都断言听得到补写,查法是灵的",
}
COVERS = ["KRN-027"]
MUTATE = ("preference 100;", "preference 300;")
CONF = head() + """protocol direct { ipv4; ipv6; }
protocol static main4 { ipv4 { preference 200; }; route 198.18.1.0/24 via 192.0.2.2; route 198.18.2.0/24 via 192.0.2.2; route 198.18.3.1/32 via "eth0"; route 198.18.4.0/24 via 192.0.2.2 via 198.51.100.2; }
protocol static back4 { ipv4 { preference 100; }; route 198.18.1.0/24 via 198.51.100.2; route 198.18.3.1/32 via 198.51.100.2; }
protocol static main6 { ipv6 { preference 200; }; route 2001:db8:1::/48 via 2001:db8::2; route 2001:db8:2::/48 via 2001:db8::2; }
protocol static back6 { ipv6 { preference 100; }; route 2001:db8:1::/48 via 2001:db8:ff::2; }
protocol kernel k4 { ipv4 { export where source = RTS_STATIC; }; kernel table 3100; scan time 600; }
protocol kernel k6 { ipv6 { export where source = RTS_STATIC; }; kernel table 3100; scan time 600; }
"""


def run(t):
    import lab
    import routemon

    a = t.lab.node("a")
    for i in ("eth0", "eth1"):
        a.ip(f"link add {i} type dummy")
        a.sysctl(f"net.ipv6.conf.{i}.keep_addr_on_down", 1)
    a.up("eth0", "192.0.2.1/24", "2001:db8::1/64")
    a.up("eth1", "198.51.100.1/24", "2001:db8:ff::1/64")
    index = json.loads(a.ip("-j link show eth0"))[0]["ifindex"]
    d = t.dut(a, CONF)
    kern = lambda: a.routes(3100)
    lab.wait_until("写完", lambda: len(kern().split("\n")) == 6)
    whole, bad = kern(), []
    t.rec("开始", whole)

    def step(name, cmds, down, hold=False):
        """hold:停住进程再动接口,几次变化就一定合并成一次到。"""
        n, mon = len(d.log()), routemon.Mon(a, links=True, table=3100)
        if hold:
            os.kill(d.pid(), 19)
        for c in cmds:
            a.ip(c)
        at = mon.mark()
        if hold:
            os.kill(d.pid(), 18)
        if not down:
            lab.wait_until(f"{name}:都回来", lambda: kern() == whole, 10)
        time.sleep(3)
        t.rec(name, kern())
        if not (down and hold):  # 官方逐条处理,中间那次恢复会去写、被内核拒了记几行;被测只看到最后是断的,不去写
            t.rec(name + ":告警", "\n".join(sorted({re.sub(r"^\S+ \S+ ", "", x) for x in d.log()[n:].split("\n") if re.search("<(WARN|ERR|BUG)>", x)})))
        ev = [e for e in mon.stop().events if e.table == 3100 and e.op != "del" and any(h[2] == index for h in e.hops)]
        # 恢复时一定有补写,抓不到就说明这个查法不灵,断着时"没写过"也不可信
        assert down or ev, f"{name}:没听到经它的补写"
        if down:
            bad.extend(f"{name}:{e.op} {e.net}" for e in ev if e.at >= at)

    off, on = "link set eth0 down", "link set eth0 up"
    step("断开", [off], True)
    step("恢复", [on], False)
    step("断开、恢复、又断开合并到", [off, on, off], True, True)
    step("再恢复", [on], False)
    step("断开、恢复合并到", [off, on], False, True)
    step("断开、恢复、又断开,不停进程", [off, on, off], True)
    step("第三次恢复", [on], False)
    step("接口删掉", ["link del eth0"], True)
    t.rec("断着的时候经它写过的", "\n".join(bad))
