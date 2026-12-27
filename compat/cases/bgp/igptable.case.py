"""iBGP 的下一跳只在指定的表里解析:各会话各用各的表,逐条加上、去掉;表由只收 OSPF 主机路由的管道供给,改它的过滤器。"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from igpnet import SESS, dut, start, ups  # noqa: E402
from common import every  # noqa: E402
from ospfnet import full, settle  # noqa: E402

COVERS = ["BGP-055", "RIB-019"]
MUTATE = ("igp table hosts4;", "")
OSPF = ("core4", "core6")


def run(t):
    import lab

    ns, d, ps = start(t, dut())

    def snap(w):
        time.sleep(2)
        t.rec(w + ":各会话起来过几次", ups(d))
        t.routes(w + ":BGP 路由", d("show route all where source = RTS_BGP").raw)
        for v in (4, 6):
            t.routes(f"{w}:单独的表 v{v}", d(f"show route table hosts{v}").raw)

    def change(w, conf):
        d.write(conf)
        t.rec(w + ":应答", d("configure").text.replace(d.dir, "<目录>"))
        time.sleep(1)
        lab.wait_until(w + ":会话都在", lambda: every(SESS, lambda n: "Established" in d(f"show protocols {n}").text, 2), 30)
        settle(t, d, w, lambda: True, quiet=3)
        snap(w)

    settle(t, d, "收敛", lambda: every(OSPF, lambda i: full(d, i, 2), 2))
    snap("开始")
    # OSPF 没了:one、two 不可达,old 用主表里的兜底
    for i in OSPF:
        ps["b"]("disable " + i)
    settle(t, d, "b 退出 OSPF", lambda: every(OSPF, lambda i: full(d, i, 1), 2))
    snap("b 退出 OSPF")
    change("old 加上单独的表", dut({"old": True}))
    change("one 去掉", dut({"old": True, "one": False}))
    change("还原", dut())
    for i in OSPF:
        ps["b"]("enable " + i)
    settle(t, d, "b 回来", lambda: every(OSPF, lambda i: full(d, i, 2), 2))
    snap("b 回来")
    # 只改管道的过滤器:下一跳是静态的那条能解析了,谁都不重连
    change("管道多收一个静态协议", dut(more=' || proto = "extra{}"'))
    change("管道改回", dut())
