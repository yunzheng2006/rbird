"""下一跳解析不出时内核用兜底首跳:换路、退出 OSPF、OSPF 重启、对端没了,逐步比路由表与内核,全程旁听内核有没有删过。

两条路开销错开:等价时官方自己重起对端那一步 7 次里有 1 次途中写过等价多路径,途中走法比不了。b 回来、重起时先跟谁建好邻接也决定途中走法,所以两种先后各定死跑一遍。
等价的情形在 backupecmp,只比停稳之后。
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import every  # noqa: E402
from igpnet import B, C, ONLY_B, OSPF, First, Watch, dut, kern, start  # noqa: E402
from ospfnet import full, settle  # noqa: E402

EMPTY_OK = {
    "开始:期间写过的": "起动前表里已经写好;原样重写的不算",
    "开始:期间删过的": "换路走原地替换,不该先删;旁听漏了、或与前后整表对不上会直接报错",
    "开始:最多同时缺几条": "没删过,自然一条都没缺过",
    "a、b 之间断,改经 c:期间删过的": "换路走原地替换,不该先删;旁听漏了、或与前后整表对不上会直接报错",
    "a、b 之间断,改经 c:最多同时缺几条": "没删过,自然一条都没缺过",
    "恢复:期间删过的": "换路走原地替换,不该先删;旁听漏了、或与前后整表对不上会直接报错",
    "恢复:最多同时缺几条": "没删过,自然一条都没缺过",
    "本机重启 OSPF:期间删过的": "换路走原地替换,不该先删;旁听漏了、或与前后整表对不上会直接报错",
    "本机重启 OSPF:最多同时缺几条": "没删过,自然一条都没缺过",
    "b 先跟 a 建邻接,b 退出 OSPF,用兜底:期间删过的": "换路走原地替换,不该先删;旁听漏了、或与前后整表对不上会直接报错",
    "b 先跟 a 建邻接,b 退出 OSPF,用兜底:最多同时缺几条": "没删过,自然一条都没缺过",
    "b 先跟 a 建邻接,b 退出 OSPF,用兜底:途中不该有的": "没写过不该有的下一跳就是空的,有就直接报错",
    "b 先跟 a 建邻接,b 回来:期间删过的": "换路走原地替换,不该先删;旁听漏了、或与前后整表对不上会直接报错",
    "b 先跟 a 建邻接,b 回来:最多同时缺几条": "没删过,自然一条都没缺过",
    "b 先跟 a 建邻接,b 重起:期间删过的": "换路走原地替换,不该先删;旁听漏了、或与前后整表对不上会直接报错",
    "b 先跟 a 建邻接,b 重起:最多同时缺几条": "没删过,自然一条都没缺过",
    "b 先跟 c 建邻接,b 退出 OSPF,用兜底:期间删过的": "换路走原地替换,不该先删;旁听漏了、或与前后整表对不上会直接报错",
    "b 先跟 c 建邻接,b 退出 OSPF,用兜底:最多同时缺几条": "没删过,自然一条都没缺过",
    "b 先跟 c 建邻接,b 退出 OSPF,用兜底:途中不该有的": "没写过不该有的下一跳就是空的,有就直接报错",
    "b 先跟 c 建邻接,b 回来:期间删过的": "换路走原地替换,不该先删;旁听漏了、或与前后整表对不上会直接报错",
    "b 先跟 c 建邻接,b 回来:最多同时缺几条": "没删过,自然一条都没缺过",
    "b 先跟 c 建邻接,b 重起:期间删过的": "换路走原地替换,不该先删;旁听漏了、或与前后整表对不上会直接报错",
    "b 先跟 c 建邻接,b 重起:最多同时缺几条": "没删过,自然一条都没缺过",
}
COVERS = ["RIB-020", "KRN-023"]
PAIR = True
MUTATE = ("gw = 192.0.2.6;", "gw = 192.0.2.10;")


def run(t):
    ns, d, ps = start(t, dut(kern=kern()))
    a, both = ns["a"], lambda k: every(OSPF, lambda i: full(d, i, k), 2)
    settle(t, d, "收敛", lambda: both(2))
    snap = Watch(t, ns, d)  # 起动途中先写成什么样,取决于各会话谁先到,不比
    snap("开始", back=True)  # 官方有时把 v6 原样重写一遍,首跳没变
    a.sh(["nft", "add table inet x; add chain inet x i { type filter hook input priority 0; }; add rule inet x i iifname to-b meta l4proto ospf drop"])
    settle(t, d, "a、b 之间断", lambda: both(1))
    snap("a、b 之间断,改经 c")
    a.sh(["nft", "delete table inet x"])
    settle(t, d, "恢复", lambda: both(2))
    snap("恢复")
    for i in OSPF:
        d("restart " + i)
    settle(t, d, "本机重启 OSPF", lambda: both(2))
    snap("本机重启 OSPF")
    for who in "ac":
        w = f"b 先跟 {who} 建邻接,"
        first = lambda: First(ns, d, ps, who)
        for i in OSPF:
            ps["b"]("disable " + i)
        settle(t, d, "b 退出 OSPF", lambda: both(1))
        # a、c 谁先知道 b 退出定不住:a 先知道时到 b 会先经 c 再用兜底,官方两种都有。只查没写错、没缺过
        snap(w + "b 退出 OSPF,用兜底", {"": C} | dict.fromkeys(ONLY_B, B | C))
        with first():
            for i in OSPF:
                ps["b"]("enable " + i)
        settle(t, d, "b 回来", lambda: both(2))
        # b 自己的旧 LSA 还在别人库里:有时先照旧的算通,等它 5 秒后重发才又断又通,100 就在 b、c 之间多来回一趟。
        # 正好没算到中间那下就没有这一趟,官方也时有时无
        snap(w + "b 回来", back=True)
        ps["b"].kill()
        settle(t, d, "b 没了", lambda: both(1) and "Established" not in d("show protocols one").text)
        snap(w + "b 没了")
        with first():
            ps["b"].start()
            d.wait_proto("one")
            d.wait_proto("old")
        settle(t, d, "b 重起", lambda: both(2))
        snap(w + "b 重起", back=True)
