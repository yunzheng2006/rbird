"""内核对账:强杀后路由留着,重起后相同的不动、多余的删、缺的补,全程旁听内核通知看有没有空档;v6 替换;写入失败与重试;重配置不闪断。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["KRN-003", "KRN-008", "KRN-010", "KRN-016", "RCF-018", "RIB-006"]
MUTATE = ("route 198.18.1.0/24 via 192.0.2.2;", "route 198.18.1.0/24 via 192.0.2.3;")

EMPTY_OK = {
    "强杀后原样重起:变动": "配置没变,重起后内核里一条都不该动;同一份旁听在后面几步看得到变动",
    "正常停:之后": "正常停要把自己写的路由全撤掉,表里不该剩",
}

def conf(extra="", gone=False, second=True, pfx="192.0.2.2"):
    return head() + f"""
protocol static s1 {{ ipv4; route 198.18.1.0/24 via 192.0.2.2; route 198.18.2.0/24 via {pfx}; {"" if gone else "route 198.18.3.0/24 blackhole;"} {extra} }}
protocol static s6 {{ ipv6; route 2001:db8:1::/48 via 2001:db8::2; route 2001:db8:2::/48 via 2001:db8::{"2" if pfx.endswith(".2") else "3"}; {"" if gone else "route 2001:db8:3::/48 blackhole;"} }}
{"protocol static s2 { ipv4 { preference 150; }; route 198.18.1.0/24 via 192.0.2.3; }" if second else ""}
protocol kernel k4 {{ ipv4 {{ export all; }}; kernel table 3100; scan time 3; }}
protocol kernel k6 {{ ipv6 {{ export all; }}; kernel table 3100; scan time 3; }}
"""


def run(t):
    import lab
    import routemon

    a = t.lab.node("a")
    a.dummy("eth0", "192.0.2.1/24", "2001:db8::1/64")
    d = t.dut(a, conf())
    kern = lambda: a.routes(3100)
    lab.wait_until("写进内核", lambda: "198.18.1.0/24" in kern() and "2001:db8:1::/48" in kern())
    time.sleep(1)
    t.rec("开始", kern())

    def seen(w, f, wait=2.5):
        """f 期间内核路由的变动,逐条按先后;不同前缀之间的先后不比。"""
        m = routemon.Mon(a)
        f()
        time.sleep(wait)
        r = m.stop()  # 听漏了就抛错,这次不算
        x = r.pick(table=3100)
        # 重起时没变过的 v6 路由,bird 会重写一遍(黑洞还先删后加,有空档),rbird 不动它,更合要求(KRN-008):这种重写不比
        same = {k[2] for k, v in r.before.items() if k[0] == 6 and k[1] == 3100 and r.after.get(k) == v}
        if "强杀" in w:
            # 官方的重写不比,本程序自己不许动它们:一删一加就是空档
            moved = [f"{e.op} {e.net}" for e in x if e.net in same]
            assert t.impl != "rbird" or same and not moved, (w, sorted(same), moved)
            x = [e for e in x if e.net not in same]
        t.rec(w + ":变动", "\n".join(f"{e.op} {e.net} metric {e.metric} proto {e.proto} {sorted(e.hops)}" for e in sorted(x, key=lambda e: e.net)))
        t.rec(w + ":之后", kern())

    def crash(new=None, between=None):
        def f():
            d.kill()
            lab.wait_until("没了", lambda: d.pid() is None)
            if between:
                between()
            if new:
                d.write(new)
            d.start()
        return f

    seen("强杀后原样重起", crash(), 5)
    seen("强杀期间少了一条、多了一条、改了一条", crash(between=lambda: [a.ip("route del 198.18.1.0/24 table 3100"), a.ip("route add 198.18.77.0/24 via 192.0.2.9 table 3100 proto bird metric 32"),
         a.ip("route replace 198.18.2.0/24 via 192.0.2.9 table 3100 proto bird metric 32"), a.ip("route add 198.18.78.0/24 via 192.0.2.9 table 3100 proto static")]), 5)
    a.ip("route del 198.18.78.0/24 table 3100")
    seen("强杀期间换了配置", crash(conf(gone=True, pfx="192.0.2.3")), 5)
    d.write(conf())
    d("configure")
    time.sleep(2)

    def configure(new):
        return lambda: (d.write(new), d("configure"))

    seen("重配置:只多一条", configure(conf("route 198.18.9.0/24 unreachable;")))
    seen("重配置:换下一跳", configure(conf(pfx="192.0.2.3")))
    seen("重配置:回来", configure(conf()))
    seen("最优的协议停用,次优顶上", lambda: d("disable s1"))
    seen("再启用", lambda: d("enable s1"))
    # 内核拒绝的:源地址不在本机。其余不受影响,日志有话,`show route` 有标记
    n = len(d.log())
    d.write(conf("route 198.18.50.0/24 via 192.0.2.2 { krt_prefsrc = 203.0.113.9; }; route 198.18.51.0/24 via 192.0.2.2;"))
    d("configure")
    time.sleep(5)
    t.rec("写入失败:内核", kern())
    t.rec("写入失败:路由", d("show route 198.18.50.0/24").raw.replace(time.strftime("%Y"), "Y")[:60])
    # 上面那条只截到日期,标记在它后面,要单独看;没写成的有,写成了的没有
    t.rec("写入失败:带 ! 标记", [bool(re.search(r"^(?:\d{4}.)?\S+ +unicast \[s1 [^]]*\] .*!", d(f"show route 198.18.{k}.0/24").raw, re.M)) for k in (50, 51)])
    t.rec("写入失败:日志", "\n".join(sorted({re.sub(r"^\S+ \S+ ", "", x) for x in d.log()[n:].split("\n") if re.search("<(WARN|ERR)>", x)})))
    a.ip("addr add 203.0.113.9/32 dev lo")
    lab.wait_until("源地址有了之后扫描补上", lambda: "198.18.50.0/24" in kern(), 10)
    t.rec("补上之后", kern())
    seen("正常停", lambda: d.stop())
