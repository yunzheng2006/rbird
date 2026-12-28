"""对端只超一点就立刻断开(两件事挤在一次收包里),动作是停用:每一遍都必须停用。

有意比官方严:官方的停用安排在下一轮循环,会话先停下时安排被清掉,之后会自动重连。这里只查被测,不与官方比。
"""
import importlib.util
import os

s = importlib.util.spec_from_file_location("limitgone", os.path.join(os.path.dirname(os.path.abspath(__file__)), "limitgone.case.py"))
L = importlib.util.module_from_spec(s)
s.loader.exec_module(L)
COVERS = ["BGP-053"]


def run(t):
    bad, _ = L.rounds(t, 15, 12, False)
    t.rec("15 遍里超了限、没停用的会话", f"{len(bad)} 个")
    if bad:
        raise AssertionError("没停用:\n" + "\n".join(bad))
