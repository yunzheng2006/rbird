"""偏高:完整下发、大查询改成小步慢走,不完全停;压力长期偏高时新会话也要能收到路由(OVL-007)。只跑 rbird。

做法:用低阈值让 rbird 一启动就在"偏高"级别,已有会话有路由,新建一个会话,验证它最终收全。
同时验证查询能跑完(不被拒绝)。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["OVL-007"]
N = 5000  # 路由数
# 生产环境一般用 memory-limit = 80M、memory-elevated = 10% 之类的大限额,
# 但 rbird 基础 RSS 仅 ~7 MB,在 80M/10%=8 MB 下刚好不到阈值——用例要验的
# 恰恰是偏高级别的行为,所以刻意用 9M/70% 让它一加载路由就过 elevated:
#   7 MB(基础) + 5000 路由 ~0.5 MB ≈ 7.5 MB / 9 MB = 83% → elevated(70%) 且 < high(85%)
# 将来 rbird 基础 RSS 显著增长,这组阈值需要跟着调。
LIMITS = "memory-limit = 9M\nmemory-elevated = 70%\nmemory-high = 85%\nmemory-critical = 95%\n"
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
CONF = head() + f"""protocol bgp src {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import all; export all; }}; }}
protocol bgp dst {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64502; {T} ipv4 {{ import none; export where proto = "src"; }}; }}
"""
PEER = head(2) + f"""protocol static many {{ ipv4; {chr(10).join(f"route {20 + (i >> 8)}.{i & 255}.0.0/16 unreachable;" for i in range(N))} }}
protocol bgp up {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import all; export where proto = "many"; }}; }}
"""
DST = head(3) + f"protocol bgp dl {{ local 192.0.2.6 as 64502; neighbor 192.0.2.5 as 64500; {T} ipv4 {{ import all; export none; }}; }}\n"


def _level(d):
    text = d("show status load").text
    m = re.search(r"Memory level:\s+(\S+)", text)
    return m[1].lower() if m else "unknown"


def run(t):
    import lab

    a, b, c = (t.lab.node(x) for x in "abc")
    link(a, b, "s0", "s0", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
    link(a, c, "d0", "d0", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)

    d = a.daemon("rbird", CONF, start=False)
    with open(f"{d.dir}/rbird.limits", "a") as fh:
        fh.write(LIMITS)
    d.start()
    p = t.peer(b, PEER)

    # 等上游路由收全
    d.wait_proto("src")
    lab.wait_until("上游路由收全", lambda: d(f"show route count").text.startswith(f"{N} of") or int(re.search(r"(\d+) of", d("show route count").text)[1]) >= N, 120, 1)

    time.sleep(2)
    level = _level(d)
    t.rec("有路由后过载级别", level)

    # 偏高或更高都算验到了小步慢走;如果还是 normal 就没测到
    if level == "normal":
        raise AssertionError(f"阈值没起作用,级别还是 normal;调低 memory-limit 或 memory-elevated")

    # 新建下游会话
    dst = t.peer(c, DST)
    d.wait_proto("dst")

    # 验证下游最终收全
    lab.wait_until(
        "下游收全",
        lambda: int(re.search(r"(\d+) of", dst("show route count").text)[1]) >= N,
        120, 1,
    )
    got = int(re.search(r"(\d+) of", dst("show route count").text)[1])
    t.rec("下游收到路由数", got)
    if got < N:
        raise AssertionError(f"下游只收到 {got}/{N} 条路由")
    t.rec("下游收全", True)

    # 验证查询能跑完
    q = d("show route count")
    if q.code == 8003:
        raise AssertionError("查询被拒绝(8003)")
    t.rec("查询不被拒绝", True)

    # 仍在偏高级别
    final_level = _level(d)
    if final_level == "normal":
        raise AssertionError(f"查询后级别回到 normal,应该仍在偏高")
    t.rec("查询后仍在偏高", True)
