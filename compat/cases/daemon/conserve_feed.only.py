"""保守模式真的放慢了整表下发(OVL-014):不信程序自己报的数,从对端量收齐一张表要多久。只跑 rbird。

两个被测各配一个官方 bird 当对端,表一样大;一个平时,一个杀三次之后处在保守模式(窗口配成一小时,量完之前不会恢复)。
对端断开重连,从会话建立到收齐计时;平时、保守轮流,各 3 遍。两组不许重叠,而且保守的要慢。
只证明整表下发慢了,慢多少只记下来,不判倍数:对端自己收表也花时间。读取量和在途批数从这里分不出来。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402
from conservelib import look, tight, usual  # noqa: E402

COVERS = ["OVL-014"]
ALONE = True  # 比快慢,不能与别的同时跑
N, ROUNDS = int(os.environ.get("CONSERVE_ROUTES", 300000)), 3
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"


def run(t):
    import lab

    # 198.18.0.0/15 放不下这么多条,用实验网里的私有地址段
    rows = "".join(f"route 10.{i >> 16}.{i >> 8 & 255}.{i & 255}/32 unreachable;\n" for i in range(N))
    dut = head() + f"protocol static s1 {{ ipv4; {rows} }}\nprotocol bgp p {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64502; passive; {T} ipv4 {{ import none; export where source = RTS_STATIC; }}; }}\n"
    far = head(2) + f"protocol bgp x {{ local 192.0.2.2 as 64502; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import all; export none; }}; }}\n"

    def pair(k):
        a, b = t.lab.node(f"a{k}"), t.lab.node(f"b{k}")
        link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"], k)
        d = a.daemon("rbird", dut, start=False)
        with open(f"{d.dir}/rbird.limits", "a") as f:
            f.write("crash-window = 3600 s\ncrash-count = 3\n")
        d.start()
        d.wait_route("10.0.0.0/32", timeout=60)
        return d, b

    def have(p):
        m = re.search(r"^(\d+) of \d+ routes", p("show route count").text, re.M)
        return int(m[1]) if m else 0

    def once(p):
        """重连一次,返回从会话建立到收齐的秒数。"""
        p("disable x")
        lab.wait_until("对端清空", lambda: have(p) == 0, 60)
        p("enable x")
        lab.wait_until("会话建立", lambda: "Established" in p("show protocols x").text, 60, 0.02)
        t0 = time.monotonic()
        lab.wait_until("收齐", lambda: have(p) == N, 300, 0.02)
        return time.monotonic() - t0

    (calm, pb), (hurt, qb) = pair(1), pair(2)
    base = look(calm)[3]
    for k in range(3):
        hurt.kill()
        lab.wait_until(f"第 {k + 1} 次被杀", lambda: hurt.pid() is None, 10)
        hurt.start()
        hurt.wait_route("10.0.0.0/32", timeout=60)
    p, q = t.peer(pb, far), t.peer(qb, far)
    for x in (p, q):
        lab.wait_until("头一次收齐", lambda: have(x) == N, 300)
    took = {"平时": [], "保守": []}
    for r in range(ROUNDS):
        # 先后逐轮倒过来
        for who, x in [("平时", p), ("保守", q)][:: 1 if r % 2 == 0 else -1]:
            took[who].append(round(once(x), 3))
    print(f"{N} 条收齐用时(秒):{took}", flush=True)
    if not usual(look(calm), base) or not tight(look(hurt), base):
        raise AssertionError(f"量完时状态不对,这几遍不作数:平时 {look(calm)},保守 {look(hurt)}")
    t.rec("每组各量了几遍", {k: len(v) for k, v in took.items()})
    if min(took["保守"]) <= max(took["平时"]):
        raise AssertionError(f"保守没有更慢,或两组有重叠:{took}")
    t.rec("保守的三遍都比平时的慢", True)
