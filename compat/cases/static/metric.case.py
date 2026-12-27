"""同一个 static 里同前缀写两条、igp_metric 不同时取哪条(`static_rte_better` 只比 igp_metric)。

每种都写两种先后:取谁只该看度量,不该看先后。另有一边没写度量的、两边相同的(平手看先后)、重配置时对调与改成别的。
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["CFG-076"]
A, B = "192.0.2.9", "192.0.2.10"
# 前缀序号 → 依次写的两条:(下一跳, 度量;None 是不写)
PAIRS = {
    1: ((A, 10), (B, 20)),
    2: ((B, 20), (A, 10)),
    3: ((A, 10), (B, None)),
    4: ((B, None), (A, 10)),
    5: ((A, 0), (B, 1)),
    6: ((B, 1), (A, 0)),
    7: ((A, 7), (B, 7)),
    8: ((B, 7), (A, 7)),
    9: ((A, 4294967294), (B, 4294967295)),
    10: ((B, 4294967295), (A, 4294967294)),
}


def text(pairs):
    one = lambda k, hop, m: f"  route 198.18.{k}.0/24 via {hop}{'' if m is None else f' {{ igp_metric = {m}; }}'};\n"
    return head() + "protocol static s {\n  ipv4;\n" + "".join(one(k, *x) for k, p in pairs.items() for x in p) + "}\nprotocol kernel k { kernel table 3100; scan time 600; metric 640; ipv4 { export all; }; }\n"


def run(t):
    import lab

    a = t.lab.node("a")
    a.ip("link add eth0 address 02:00:00:00:00:01 type dummy")
    a.up("eth0", "192.0.2.1/24")
    d = t.dut(a, text(PAIRS))

    def snap(what):
        # 每个前缀两条都在,才谈得上取哪条
        lab.wait_until(what, lambda: d("show route count").text.startswith(f"{2 * len(PAIRS)} of"), 15)
        lab.wait_until(what + " 进内核", lambda: a.routes(3100).count("198.18.") == len(PAIRS), 15)
        for k in PAIRS:
            t.times(f"{what}:第 {k} 组", d(f"show route 198.18.{k}.0/24 all").raw)
            t.times(f"{what}:第 {k} 组取的", d(f"show route 198.18.{k}.0/24 primary").raw)
        t.rec(what + ":内核", a.routes(3100))

    snap("开始")
    # 度量对调,写的先后不动
    d.write(text({k: ((x[0], y[1]), (y[0], x[1])) for k, (x, y) in PAIRS.items()}))
    d("configure")
    snap("度量对调")
    # 写的先后对调,度量跟着下一跳走
    d.write(text({k: (y, x) for k, (x, y) in PAIRS.items()}))
    d("configure")
    snap("先后对调")
    d("restart s")
    snap("重启协议")
