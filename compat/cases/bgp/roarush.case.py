"""ROA 变化不能漏:会话正在建立的当口改 ROA,反复许多遍,最后每条路由都要按新的 ROA 判。

"ROA 变了"和"会话已建立"可能由不同线程报告;会话刚起来就漏掉重判的话,该拒的路由会一直留着。
只有开了 import table 的 BGP 通道才自动重判(没开的,官方也不重判,见 RPKI-005);安定时间 1 到 20 秒。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

EMPTY_OK = {"没按新 ROA 判的": "列的是超时还没判完的那几遍,一遍都不该有;每遍都先等会话建立、再等条数变成该有的数"}
COVERS = ["RPKI-010"]
MUTATE = ("= ROA_INVALID then reject", "= ROA_VALID then reject")
T = "connect delay time 1; connect retry time 1; error wait time 1, 1; error forget time 1;"
N, ROUNDS = 12, 10
nets = lambda i: [f"198.{18 + i // 8}.{i % 8 * 32 + x}.0/24" for x in range(20)]


def conf(bad):
    """bad:ROA 里登记成别的 AS,全部无效;否则登记对的 AS。"""
    s = head(1) + "roa4 table r4;\nprotocol static roas { roa4 { table r4; }; "
    s += " ".join(f"route {p} max 24 as {64999 if bad else 64600 + i};" for i in range(N) for p in nets(i)) + " }\n"
    s += "filter imp { if roa_check(r4, net, bgp_path.last) = ROA_INVALID then reject; accept; }\n"
    for i in range(N):
        s += f"protocol bgp x{i} {{ local 192.0.2.1 as 64500; neighbor 192.0.2.{i + 10} as {64600 + i}; {T} ipv4 {{ import table on; import filter imp; export none; }}; }}\n"
    return s


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24"], [f"192.0.2.{i + 10}/24" for i in range(N)])
    p = head(2)
    for i in range(N):
        p += f"protocol static s{i} {{ ipv4; {' '.join(f'route {x} unreachable;' for x in nets(i))} }}\nprotocol bgp y{i} {{ local 192.0.2.{i + 10} as {64600 + i}; neighbor 192.0.2.1 as 64500; passive; {T} ipv4 {{ import none; export where proto = \"s{i}\"; }}; }}\n"
    t.peer(b, p)
    d = t.dut(a, conf(False))
    up = lambda: d("show protocols").text.count("Established") == N
    count = lambda: d("show route where source = RTS_BGP count").text.split("\n")[0]
    lab.wait_until("开始", lambda: up() and count().startswith(f"{N * 20} of"), 30)
    wrong = []
    for r in range(ROUNDS):
        bad = r % 2 == 0
        d('restart "x*"')
        # 会话要一秒多才建立;逐遍挪动时刻,让改 ROA 落在建立前后的不同位置
        time.sleep(0.9 + r * 0.04)
        d.write(conf(bad))
        d("configure")
        lab.wait_until("都建立", up, 30, 0.05)
        want = "0 of" if bad else f"{N * 20} of"
        try:
            lab.wait_until("按新 ROA 判完", lambda: count().startswith(want), 25, 0.1)
        except lab.Timeout:
            left = re.findall(r"\[(x\d+) ", d("show route where source = RTS_BGP").text)
            wrong.append(f"第 {r + 1} 遍({'全部无效' if bad else '全部有效'}):{count()},{sorted(set(left))[:6]}")
    t.rec("没按新 ROA 判的", wrong)
