"""长时间反复断线重灌后无内存泄漏:已分配字节没有持续上涨趋势。

共用场版:2 路各 5 万条,20 轮断线重灌,每轮稳定后读 RSS、cgroup 用量。
后 10 轮的线性回归斜率不显著(斜率 < 均值的 0.5%/轮)即判无泄漏。
反证:伪造一组每轮涨 1% 的数据,确认判定逻辑能抓到。
"""
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

# 与 OVL-032 有关,但还不算覆盖:量的是常驻内存,要求是分配器已分配字节、数小时长跑。补齐后再写回编号
COVERS = []
HERE = os.path.dirname(os.path.abspath(__file__))
N = 50000
ROUNDS = 20
CONF = head(1) + """
protocol bgp s0 { local 192.0.2.1 as 64500; neighbor 192.0.2.10 as 64510; hold time 90;
  ipv4 { import all; export none; }; }
protocol bgp s1 { local 192.0.2.1 as 64500; neighbor 192.0.2.11 as 64511; hold time 90;
  ipv4 { import all; export none; }; }
"""


def slope_pct(vals):
    """后 10 个点的线性回归斜率占均值的百分比。"""
    n = len(vals)
    if n < 3:
        return 0
    xs = list(range(n))
    mx = sum(xs) / n
    my = sum(vals) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, vals))
    den = sum((x - mx) ** 2 for x in xs)
    if den == 0:
        return 0
    s = num / den  # 每轮涨多少
    return s / my * 100 if my else 0


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24"], [f"192.0.2.{i}/24" for i in (10, 11)], 1)
    d = t.dut(a, CONF)
    inject = os.path.join(HERE, "inject.py")
    # 两路灌表端
    procs = []
    for i in range(2):
        sf = f"{b.dir}/inj{i}"
        b.ask(op="spawn", argv=["python3", "-B", inject, f"192.0.2.{10 + i}", str(64510 + i), "192.0.2.1", str(N), sf],
              cwd="/", output=f"{b.dir}/err{i}")
        procs.append(sf)

    def count():
        m = re.search(r"(\d+) of", d("show route count").text)
        return int(m[1]) if m else 0

    # 等第一次灌满
    lab.wait_until("首次灌满", lambda: count() >= N, 300)
    time.sleep(5)
    rss_history = []

    for rnd in range(ROUNDS):
        # 断开两路
        d("disable s0")
        d("disable s1")
        time.sleep(2)
        # 重新连接
        d("enable s0")
        d("enable s1")
        lab.wait_until(f"第 {rnd + 1} 轮灌满", lambda: count() >= N, 300)
        time.sleep(3)
        rss_kb = d.rss_kb()
        rss_history.append(rss_kb)
        print(f"第 {rnd + 1} 轮:RSS = {rss_kb} kB", flush=True)

    t.rec("总轮数", ROUNDS)
    t.rec("第 1 轮 RSS kB", rss_history[0])
    t.rec("第 10 轮 RSS kB", rss_history[9])
    t.rec("最后一轮 RSS kB", rss_history[-1])

    # 后 10 轮的斜率
    tail = rss_history[ROUNDS - 10:]
    pct = slope_pct(tail)
    t.rec("后 10 轮斜率占均值百分比/轮", f"{pct:.3f}%")
    t.rec("后 10 轮各值 kB", json.dumps(tail))

    # 判据:斜率 < 0.5%/轮
    assert abs(pct) < 0.5, f"内存有上涨趋势:斜率 {pct:.3f}%/轮"

    # 反证:伪造一组每轮涨 1% 的数据
    fake = [1000 * (1.01 ** i) for i in range(10)]
    fake_pct = slope_pct(fake)
    t.rec("反证:伪造数据的斜率百分比", f"{fake_pct:.3f}%")
    assert abs(fake_pct) >= 0.5, f"反证失败:伪造的涨 1% 数据居然检测不到(斜率 {fake_pct:.3f}%)"
