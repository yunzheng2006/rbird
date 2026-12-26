"""同一次 configure 里既换 pipe 的导出过滤器、又把静态路由删光:重灌要排在删除后面,对端表里一下都不该出现那些路由。

新过滤器放行的正是要删的那些。重灌抢先的话,会先送过去、再撤掉,对端表的用户(内核、BGP)都会跟着动。
pipe 写在静态协议前面,来回换许多遍:快慢碰巧时才出现。
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["PIPE-REFEED"]
EMPTY_OK = {"不该送过去的,送了几条": "重灌在删除之后,一条都不该有;听得见由最后只换过滤器那一次证明"}
N, ROUNDS = 1000, 30
GONE = [f"198.{18 + (k >> 8 & 1)}.{k & 255}.0/24" for k in range(500)] + [f"10.{k >> 8}.{k & 255}.0/24" for k in range(N - 500)]


def conf(size, on):
    body = " ".join(f"route {p} unreachable;" for p in GONE) if on else ""
    return head(1) + f"""ipv4 table side;
protocol pipe pp {{ debug {{ routes }}; table master4; peer table side; import none; export where net.len = {size}; }}
protocol static s1 {{ ipv4; {body} route 192.0.2.128/25 unreachable; }}
"""


def run(t):
    import lab

    d = t.dut(t.lab.node("a"), conf(25, True))
    count = lambda table: int(re.search(r"(\d+) of", d(f"show route table {table} count").text)[1])
    lab.wait_until("开始", lambda: count("master4") == N + 1 and count("side") == 1, 10)
    seen = lambda: len(re.findall(r"added.* (?:198|10)\.\d+\.\d+\.0/24", d.log()))
    for _ in range(ROUNDS):
        # 换过滤器,同时删光;再换回来,同时加上
        for size, on, main, side in ((24, False, 1, 0), (25, True, N + 1, 1)):
            d.write(conf(size, on))
            d("configure")
            lab.wait_until("换完", lambda: count("master4") == main and count("side") == side, 10, 0.02)
    t.rec("不该送过去的,送了几条", seen())
    # 只换过滤器、不删:这次就该都送过去,也证明上面的 0 不是没听见
    d.write(conf(24, True))
    d("configure")
    lab.wait_until("都送过去", lambda: count("side") == N, 10)
    t.rec("只换过滤器时送了几条", min(seen(), N))
