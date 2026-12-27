"""平局(同前缀、同优先级,只能靠先后分)时 rbird 的固定规则:每次启动选同一条,与配置里别的内容多少无关;日志给警告,点名前缀和协议。

官方 bird 没有对应行为(先到先得,结果随通道多少变),所以只跑 rbird。警告只进日志:`-p`、控制口的应答与官方相同。
"""
import importlib.util
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import every, head, link  # noqa: E402

COVERS = ["RIB-012"]
spec = importlib.util.spec_from_file_location("order", os.path.join(os.path.dirname(os.path.abspath(__file__)), "order.case.py"))
O = importlib.util.module_from_spec(spec)
spec.loader.exec_module(O)
SINGLE = "protocol static alone { ipv4; route 203.0.113.0/24 unreachable; }\n"
GAP = "protocol static gap1 { ipv4 { preference 150; }; route 203.0.114.0/24 unreachable; }\nprotocol static gap2 { ipv4 { preference 140; }; route 203.0.114.0/24 blackhole; }\n"


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    for i in range(3):
        link(a, b, f"eth{i}", f"eth{i}", [f"192.0.2.{4 * i + 1}/30"], [f"192.0.2.{4 * i + 2}/30"], i + 1)
    pre = head(1) + "protocol direct { ipv4; }\n" + SINGLE + GAP
    text = lambda groups: pre + "".join(re.sub(r"protocol bgp .*\n", "", O.group(*g)) for g in groups)
    ties = [g for g in O.GROUPS if g[2] == 200]
    d = t.dut(a, text(O.GROUPS))
    bad = []

    def best(groups):
        time.sleep(2)
        out = {}
        for k, _, _ in groups:
            for tb in (f"a{k}", f"b{k}"):
                m = re.search(r"\[(\S+) [^\]]*\] \* \(", d(f"show route table {tb}").text)
                out[tb] = m and m[1]
            out[f"内核 {k}"] = a.routes(3200 + 10 * k)
        return out

    def warned(n, what):
        lines = [x for x in d.log()[n:].split("\n") if "<WARN>" in x]
        for k, order, pref in O.GROUPS:
            hit = [x for x in lines if f"198.18.{k}.0/24" in x]
            names = [e for e in order if any(f"g{k}_{e}" in x for x in hit)]
            if pref == 200 and len(names) != 3:
                bad.append(f"{what}:第 {k} 组平局,警告应点名前缀和三个协议,实际 {hit}")
            if pref != 200 and hit:
                bad.append(f"{what}:第 {k} 组优先级不同,不该警告:{hit}")
        if any(x in y for x in ("203.0.113.0/24", "203.0.114.0/24") for y in lines):
            bad.append(f"{what}:没有平局的前缀也警告了")

    first = best(O.GROUPS)
    warned(0, "启动")
    for how in ("正常", "强杀", "正常", "强杀", "强杀"):
        d.stop() if how == "正常" else d.kill()
        lab.wait_until("没了", lambda: d.pid() is None)
        n = len(d.log())
        d.start()
        now = best(O.GROUPS)
        if now != first:
            bad.append(f"{how}重起后变了:{ {k: (first[k], now[k]) for k in now if now[k] != first[k]} }")
        warned(n, how + "重起")
    # 配置里别的内容多少不影响:每组单独一份配置,最优要和整套时相同
    for g in ties:
        d.stop()
        d.write(text([g]))
        d.start()
        now = best([g])
        if any(now[k] != first[k] for k in now):
            bad.append(f"第 {g[0]} 组单独一份配置时变了:{ {k: (first[k], now[k]) for k in now if now[k] != first[k]} }")
    # 重配置带进平局:也要警告;应答与 -p 的输出不变
    d.stop()
    d.write(pre)
    d.start()
    n = len(d.log())
    d.write(text(O.GROUPS))
    r = subprocess.run([d.bin, "-p", "-c", d.conf_path], capture_output=True, text=True, timeout=20)
    if (r.returncode, r.stdout, r.stderr) != (0, "", ""):
        bad.append(f"-p 的输出变了:{r}")
    r = d("configure")
    if [c for c, _ in r] not in ([2, 3], [2, 4]):
        bad.append(f"configure 的应答变了:{r}")
    time.sleep(2)
    warned(n, "重配置")
    if bad:
        raise AssertionError("\n".join(bad))
    # 每组平局各有哪些表、哪张内核表选中了谁;有一处没选出来就是没量到
    chosen = {k: first[k] for k in first for g in ties if k in (f"a{g[0]}", f"b{g[0]}", f"内核 {g[0]}")}
    if len(chosen) != 3 * len(ties) or not ties or not every(chosen.values(), bool, 3):
        raise lab.Fail(f"平局的那几组没有都选出最优:{chosen}")
    t.rec("平局各选了谁,重起五次、单独一份配置都没变", chosen)
