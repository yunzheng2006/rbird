"""超限动作不能丢:对端一建立就灌过上限,反复许多遍,每一遍会话都必须停下来。

超限和"会话已建立"在实现里可能由不同线程报告,谁先到不一定;先到的若被丢掉,会话就带着超限的路由一直开着。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["BGP-040", "BGP-052"]
MUTATE = ("limit 10 action disable", "limit 60 action disable")
EMPTY_OK = {"超限后三秒仍开着的会话": "记的是没停下来的,该是一个也没有;每一遍先等到十二个会话都报了超限才来数"}
T = "connect delay time 1; connect retry time 1; error wait time 1, 1; error forget time 1;"
N, ROUNDS = 12, 12
KINDS = ("import", "receive", "export")
nets = lambda b: " ".join(f"route 198.{b}.{i}.0/24 unreachable;" for i in range(40))


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    ip = lambda i: f"192.0.2.{i + 10}"
    link(a, b, "eth0", "eth0", ["192.0.2.1/24"], [f"{ip(i)}/24" for i in range(N)])
    dut = head(1) + f"protocol static own {{ ipv4; {nets(18)} }}\n"
    peer = head(2) + f"protocol static s {{ ipv4; {nets(19)} }}\n"
    for i in range(N):
        k = KINDS[i % 3]
        dut += f"""ipv4 table t{i};
protocol bgp x{i} {{ disabled; local 192.0.2.1 as 64500; neighbor {ip(i)} as {64600 + i}; {T}
  ipv4 {{ {'' if k == 'export' else f'table t{i};'} import {'none' if k == 'export' else 'all'}; export {'where source = RTS_STATIC' if k == 'export' else 'none'}; {k} limit 10 action disable; }}; }}
"""
        peer += f"protocol bgp y{i} {{ local {ip(i)} as {64600 + i}; neighbor 192.0.2.1 as 64500; passive; {T} ipv4 {{ import none; export {'none' if k == 'export' else 'where source = RTS_STATIC'}; }}; }}\n"
    t.peer(b, peer)
    d = t.dut(a, dut)
    late, log = [], 0
    for r in range(ROUNDS):
        log = len(d.log())
        d('enable "x*"')
        lab.wait_until("都碰到上限", lambda: len(set(re.findall(r"Protocol (x\d+) hits route", d.log()[log:]))) == N, 30)
        end = time.monotonic() + 3
        while (up := re.findall(r"^(x\d+) .*Established", d("show protocols").text, re.M)) and time.monotonic() < end:
            time.sleep(0.1)
        late += [f"第 {r + 1} 遍 {x}" for x in up]
        d('disable "x*"')
        lab.wait_until("都停下", lambda: d("show protocols").text.count(" down ") == N, 20)
        time.sleep(1.2)
    t.rec("超限后三秒仍开着的会话", late)
    t.rec("最后一遍的日志", "\n".join(sorted({re.sub(r"^\S+ \S+ ", "", x) for x in d.log()[log:].split("\n") if "hits route" in x})))
