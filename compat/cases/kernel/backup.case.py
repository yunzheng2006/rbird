"""下一跳解析不出时内核用兜底首跳:换路、退出 OSPF、OSPF 重启、对端没了,逐步比路由表与内核,全程旁听内核有没有删过。

两条路开销错开:等价时官方自己重起对端那一步 7 次里有 1 次途中写过等价多路径,途中走法比不了。
等价的情形在 backupecmp,只比停稳之后。
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from igpnet import OSPF, Watch, dut, kern, start  # noqa: E402
from ospfnet import full, settle  # noqa: E402

COVERS = ["RIB-020", "KRN-023"]
MUTATE = ("gw = 192.0.2.6;", "gw = 192.0.2.10;")


def run(t):
    ns, d, ps = start(t, dut(kern=kern()))
    a, both = ns["a"], lambda k: all(full(d, i, k) for i in OSPF)
    settle(t, d, "收敛", lambda: both(2))
    snap = Watch(t, ns, d)  # 起动途中先写成什么样,取决于各会话谁先到,不比
    snap("开始")
    a.sh(["nft", "add table inet x; add chain inet x i { type filter hook input priority 0; }; add rule inet x i iifname to-b meta l4proto ospf drop"])
    settle(t, d, "a、b 之间断", lambda: both(1))
    snap("a、b 之间断,改经 c")
    a.sh(["nft", "delete table inet x"])
    settle(t, d, "恢复", lambda: both(2))
    snap("恢复")
    for i in OSPF:
        ps["b"]("disable " + i)
    settle(t, d, "b 退出 OSPF", lambda: both(1))
    snap("b 退出 OSPF,用兜底")
    for i in OSPF:
        ps["b"]("enable " + i)
    settle(t, d, "b 回来", lambda: both(2))
    snap("b 回来")
    for i in OSPF:
        d("restart " + i)
    settle(t, d, "本机重启 OSPF", lambda: both(2))
    snap("本机重启 OSPF")
    ps["b"].kill()
    settle(t, d, "b 没了", lambda: both(1) and "Established" not in d("show protocols one").text)
    snap("b 没了")
    ps["b"].start()
    d.wait_proto("one")
    d.wait_proto("old")
    settle(t, d, "b 重起", lambda: both(2))
    snap("b 重起")
