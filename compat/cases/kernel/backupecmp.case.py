"""写内核兜底首跳,到 c 有两条等价路时:比每一步停稳之后的路由与内核、有没有删过。

途中走不走多路径只打印,但要判两样:任何时刻都没有缺过一条;写过的下一跳只能是当时通的那几个。
"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import every  # noqa: E402
from igpnet import B, C, ONLY_B, OSPF, Watch, dut, kern, start, wrong  # noqa: E402
from ospfnet import LO4, LO6, full, settle  # noqa: E402

EMPTY_OK = {
    "开始:期间删过的": "换路走原地替换,不该先删;旁听漏了、或与前后整表对不上会直接报错",
    "开始:最多同时缺几条": "没删过,自然一条都没缺过",
    "a、b 之间断,只剩一条:期间删过的": "换路走原地替换,不该先删;旁听漏了、或与前后整表对不上会直接报错",
    "a、b 之间断,只剩一条:最多同时缺几条": "没删过,自然一条都没缺过",
    "a、b 之间断,只剩一条:途中不该有的": "没写过不该有的下一跳就是空的,有就直接报错。判法灵不灵,最后手工删一条、改一条做了反证",
    "恢复成两条:期间删过的": "换路走原地替换,不该先删;旁听漏了、或与前后整表对不上会直接报错",
    "恢复成两条:最多同时缺几条": "没删过,自然一条都没缺过",
    "恢复成两条:途中不该有的": "没写过不该有的下一跳就是空的,有就直接报错。判法灵不灵,最后手工删一条、改一条做了反证",
    "b 退出 OSPF,用兜底:期间删过的": "换路走原地替换,不该先删;旁听漏了、或与前后整表对不上会直接报错",
    "b 退出 OSPF,用兜底:最多同时缺几条": "没删过,自然一条都没缺过",
    "b 退出 OSPF,用兜底:途中不该有的": "没写过不该有的下一跳就是空的,有就直接报错。判法灵不灵,最后手工删一条、改一条做了反证",
    "b 回来:期间删过的": "换路走原地替换,不该先删;旁听漏了、或与前后整表对不上会直接报错",
    "b 回来:最多同时缺几条": "没删过,自然一条都没缺过",
    "b 回来:途中不该有的": "没写过不该有的下一跳就是空的,有就直接报错。判法灵不灵,最后手工删一条、改一条做了反证",
}
COVERS = []
MUTATE = ("gw = 192.0.2.6;", "gw = 192.0.2.10;")


def run(t):
    ns, d, ps = start(t, dut(kern=kern(), ac=20), ac=20)
    a, both = ns["a"], lambda k: every(OSPF, lambda i: full(d, i, k), 2)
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
