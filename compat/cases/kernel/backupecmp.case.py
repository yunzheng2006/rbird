"""写内核兜底首跳,到 c 有两条等价路时:比每一步停稳之后的路由与内核、有没有删过。

途中走不走多路径只打印,但要判两样:任何时刻都没有缺过一条;写过的下一跳只能是当时通的那几个。
"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from igpnet import GW, OSPF, Watch, dut, kern, start, wrong  # noqa: E402
from ospfnet import LO4, LO6, full, settle  # noqa: E402

COVERS = []
B, C = ({GW[4][n], GW[6][n]} for n in "bc")
# 101 只有 b 宣告:b 不在 OSPF 里时用配置里写的兜底,仍指向 b。b 退出时先断的可能是 a、b 之间,这时经 c 还到得了 b,
# 所以途中经 c 也算对(官方就这样写过)。102 的下一跳哪里都解析不出
ONLY_B = ("198.51.101.0/24", "2001:db8:101::/48")
MUTATE = ("gw = 192.0.2.6;", "gw = 192.0.2.10;")


def run(t):
    ns, d, ps = start(t, dut(kern=kern(), ac=20), ac=20)
    a, both = ns["a"], lambda k: all(full(d, i, k) for i in OSPF)
    two = lambda: both(2) and all("weight" in d(f"show route {x} primary all").text for x in (f"{LO4['c']}/32", f"{LO6['c']}/128"))
    settle(t, d, "到 c 有两条等价路", two)
    snap = Watch(t, ns, d, between=False)
    snap("开始")
    a.sh(["nft", "add table inet x; add chain inet x i { type filter hook input priority 0; }; add rule inet x i iifname to-b meta l4proto ospf drop"])
    settle(t, d, "a、b 之间断", lambda: both(1))
    snap("a、b 之间断,只剩一条", {"": C})
    a.sh(["nft", "delete table inet x"])
    settle(t, d, "恢复", two)
    snap("恢复成两条", {"": B | C})
    for i in OSPF:
        ps["b"]("disable " + i)
    settle(t, d, "b 退出 OSPF", lambda: both(1))
    snap("b 退出 OSPF,用兜底", {"": C} | dict.fromkeys(ONLY_B, B | C))
    for i in OSPF:
        ps["b"]("enable " + i)
    settle(t, d, "b 回来", two)
    snap("b 回来", {"": B | C})
    # 反证:手工删一条、手工改错一条,上面两样判断都要报出来
    for what, do, want in (("缺", ["route del 198.51.103.0/24 table 3100 proto bird", "route add 198.51.103.0/24 via 192.0.2.10 metric 640 table 3100 proto bird"], "最多同时缺 1 条"),
                           ("错", ["route replace 198.51.103.0/24 via 192.0.2.6 metric 640 table 3100 proto bird"], "198.51.103.0/24 写成 经 192.0.2.6")):
        for c in do:
            a.ip(c)
        time.sleep(0.2)
        got = wrong(snap.mon.stop(), {"": C})
        if got != [want]:
            raise AssertionError(f"反证「{what}」没报对:{got}")
        snap.mon = snap.new(a)
