"""会话重开、整表正在下发时,show route / show route count / show protocols all 不得空等。

小规模版(共用场):两路各 10 万条同时重连,会话一建立就反复敲三种命令;
记录中位和最长用时,以及重连前已有的路由是否查得到。
反证:用例必须证明确实在灌表途中敲过命令(而不是灌完才开始)。
"""
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

# 与 CMD-089 有关,但还不算覆盖:缺五路各 50 万条、与官方对比、用旧程序做的反证。补齐后再写回编号
COVERS = []
N = 100000
T = "connect delay time 1; connect retry time 1; error wait time 1, 2; hold time 240;"
DUT = head() + f"""
protocol bgp p1 {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T}
  ipv4 {{ import filter {{ if net.len > 24 then reject; accept; }}; export none; }}; }}
protocol bgp p2 {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64502; {T}
  ipv4 {{ import filter {{ if net.len > 24 then reject; accept; }}; export none; }}; }}
"""


def run(t):
    import lab

    a, b1, b2 = t.lab.node("a"), t.lab.node("b1"), t.lab.node("b2")
    link(a, b1, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
    link(a, b2, "eth1", "eth0", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)

    d = t.dut(a, DUT)
    inject = os.path.join(os.path.dirname(os.path.abspath(__file__)), "inject.py")

    # 先灌一次表,等稳定
    # inject.py 参数:本地地址 本地AS 对端地址 前缀数 状态文件
    for nd, local, asn, peer, sf in [(b1, "192.0.2.2", "64501", "192.0.2.1", f"{b1.dir}/s1"),
                                     (b2, "192.0.2.6", "64502", "192.0.2.5", f"{b2.dir}/s2")]:
        nd.ask(op="spawn", argv=["python3", "-B", inject, local, asn, peer, str(N), sf],
               cwd="/", output=f"{nd.dir}/e")
    lab.wait_until("第一次灌完", lambda: int(re.search(r"(\d+) of", d("show route count").text)[1]) >= N, 180)
    time.sleep(2)

    # 记下一条一定在表里的路由
    baseline = d("show route 1.0.0.0/24").text
    assert "1.0.0.0/24" in baseline, "基线路由不在"
    t.rec("基线路由存在", "1.0.0.0/24" in baseline)

    # 断开两路让它们同时重连
    d("disable p1")
    d("disable p2")
    time.sleep(1)
    d("enable p1")
    d("enable p2")

    # 重连后立即开始反复敲命令
    times = {"show route count": [], "show protocols all p1": [], "show route 1.0.0.0/24": []}
    found_during = False
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        for cmd in times:
            t0 = time.monotonic()
            r = d(cmd)
            dt = time.monotonic() - t0
            times[cmd].append(dt)
            # 检查重连前的路由是否能查到
            if cmd == "show route 1.0.0.0/24" and "1.0.0.0/24" in r.text:
                found_during = True
        # 检查是否灌完
        cnt = int(re.search(r"(\d+) of", d("show route count").text)[1]) if re.search(r"(\d+) of", d("show route count").text) else 0
        if cnt >= N:
            break
        time.sleep(0.3)

    # 判断是否确实在灌表途中敲过:至少有一次查的时候还没灌满
    at_least_during = any(len(v) > 2 for v in times.values())
    t.rec("确实在灌表途中敲过", at_least_during)

    for cmd, ts in times.items():
        if not ts:
            continue
        ts.sort()
        med = ts[len(ts) // 2]
        mx = ts[-1]
        t.rec(f"{cmd}:中位 {med:.3f}s 最长 {mx:.3f}s 共 {len(ts)} 次",
              f"中位{'过' if med > 0.1 else '不过'}0.1s 最长{'过' if mx > 0.5 else '不过'}0.5s")

    t.rec("重连前的路由在灌表途中查得到", found_during)
    # 不在这里硬判:这是对拍——用 t.rec() 记录,由外层决定阈值
