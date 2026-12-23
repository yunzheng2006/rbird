"""大前缀集:五万条的 define 能解析、匹配正确;解析用时与内存给上限(以官方 bird 的量级为准)。"""
import os
import random
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = []
MUTATE = ("define BIG = [ 20.0.0.0/24{24,28},", "define BIG = [ 20.0.0.0/24{25,28},")
random.seed(7)
NETS = [f"{20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/24" for i in range(0, 300000, 6)]
BIG = ", ".join([NETS[0] + "{24,28}"] + [x + random.choice(["", "+", "{24,26}", "{25,30}"]) for x in NETS[1:]])
CONF = head() + f"define BIG = [ {BIG} ];\nfilter f {{ if net ~ BIG then accept; reject; }}\nprotocol static s {{ ipv4 {{ import filter f; }}; " + " ".join(
    f"route {x} unreachable;" for x in ("20.0.0.0/24", "20.0.0.0/28", "20.0.0.0/29", "20.0.1.0/24", "20.0.6.0/24", "20.0.6.0/25", "20.0.12.0/24", "20.0.12.0/27", "24.0.0.0/24")) + " }\n"


def run(t):
    d = t.dut(t.lab.node("a"), CONF)
    time.sleep(1)
    t.cmd(d, "show route")
    pick = random.Random(3).sample(range(0, 300000), 60)
    q = [f"{20 + (i >> 16)}.{i >> 8 & 255}.{i & 255}.0/{random.Random(i).choice([23, 24, 25, 26, 27, 30])}" for i in pick]
    q = [x if not x.endswith("/23") else re.sub(r"\.(\d+)\.0/23", lambda m: f".{int(m[1]) & 254}.0/23", x) for x in q]
    t.rec("抽查", "\n".join(f"{x} => {d('eval ' + x + ' ~ BIG').raw}" for x in q))
    t0 = time.monotonic()
    r = d("configure check")
    dt = time.monotonic() - t0
    t.rec("检查一遍配置不超过 3 秒", (r.code, dt < 3))
    t.rec("常驻内存不超过 120 MB", d.rss_kb() < 120 << 10)
