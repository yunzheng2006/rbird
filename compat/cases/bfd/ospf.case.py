"""BFD 由 OSPF 请求:参数、会话显示、静默丢包时按检测时间断开、恢复、改间隔不断会话。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from ospfnet import *  # noqa: E402, F403

COVERS = ["BFD-001", "BFD-002", "BFD-005", "OSPF-007", "CMD-049"]
MUTATE = ("bfd yes;", "bfd no;")

BFD = 'protocol bfd fast { interface "to-b" { min rx interval 200 ms; min tx interval 150 ms; multiplier 4; }; interface "to-c" { min rx interval 300 ms; min tx interval 300 ms; multiplier 3; }; }\n'
DUT = head(1) + "debug protocols { states, events };\n" + BFD + ospf("a", {"to-b": PTP.format(10) + " bfd yes;", "to-c": PTP.format(20) + " bfd yes;"})


def run(t):
    import re
    import time

    import lab
    ns = build(t)
    peers(t, ns, bfd="yes")
    d = t.dut(ns["a"], DUT)
    settle(t, d, "收敛", lambda: full(d, "core4", 2) and full(d, "core6", 2) and d("show bfd sessions").text.count(" Up ") == 4)
    show = lambda c: "\n".join(sorted(__import__("norm").times(d(c).raw).split("\n")))
    t.rec("会话", show("show bfd sessions"))
    t.rec("一个协议", show("show bfd sessions fast"))
    # 标识号随机、收发计时在变;其余字段都比
    det = re.sub(r"(discriminator:\s+)\d+", r"\1<号>", re.sub(r"timer:(\s+)[\d.-]+( / )", r"timer:\1<剩余>\2", d("show bfd sessions all").raw))
    # 各会话的先后取决于随机的标识号,排了序再比;协议名那一行单独记
    names = re.findall(r"^1020 (\S+:)$", det, re.M)
    rest = re.sub(r"^1020 \S+:\n", "", det, flags=re.M)
    t.times("详情", f"{names}\n" + "\n\n".join(sorted(x.strip("\n") for x in re.split(r"^1020 *\n", rest, flags=re.M))))
    t.cmd(d, "show protocols fast")

    def cut(on):
        """两头丢掉 to-b 这条线上的全部 IP 包,接口保持 up。"""
        for n, i in (("a", "to-b"), ("b", "to-a")):
            if on:
                ns[n].sh(["nft", f'add table netdev f; add chain netdev f i {{ type filter hook ingress device "{i}" priority 0; policy drop; }}'])
            else:
                ns[n].sh(["nft", "delete", "table", "netdev", "f"])

    for k in (1, 2):
        n0 = len(d.log())
        cut(True)
        t0 = time.monotonic()
        lab.wait_until("v4 与 v6 都断", lambda: full(d, "core4", 1) and full(d, "core6", 1), 10, 0.02)
        gone = time.monotonic() - t0
        # 本端检测时间 = max(本端收间隔 200, 对端发间隔 100)×对端倍数 3 = 600 毫秒;OSPF dead 是 4 秒
        t.rec(f"第 {k} 次断开用时在 0.4–1.6 秒", 0.4 < gone < 1.6 or gone)
        t.rec(f"第 {k} 次日志", "\n".join(sorted({x.split("> ", 1)[1] for x in d.log()[n0:].split("\n") if "BFD session down" in x})))
        t.rec(f"第 {k} 次断开后会话", show("show bfd sessions"))
        cut(False)
        settle(t, d, "恢复", lambda: full(d, "core4", 2) and full(d, "core6", 2) and d("show bfd sessions").text.count(" Up ") == 4)
    n0 = len(d.log())
    d.write(DUT.replace("150 ms", "250 ms").replace("multiplier 4", "multiplier 5"))
    t.rec("改参数", d("configure").raw.replace(d.dir, "<目录>"))
    time.sleep(3)
    t.rec("改后会话", show("show bfd sessions"))
    # 正对照:前面真断那两次,同一句话在日志里
    t.rec("真断时日志里有这句话", "session down" in d.log()[:n0])
    t.rec("改参数时断过吗", "session down" in d.log()[n0:])
