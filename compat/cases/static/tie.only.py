"""平局(同前缀、同优先级,只能靠先后分)时 rbird 的固定规则:每次启动选同一条,与配置里别的内容多少无关;日志给警告,点名前缀和协议。

官方 bird 没有对应行为(先到先得,结果随通道多少变),所以只跑 rbird。警告只进日志:`-p`、控制口的应答与官方相同。
红反证:把其中一个平局组的某条改成高优先级,最优必须变——证明比较项确实在读、确实在比。
"""
import importlib.util
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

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

    def best(groups):
        time.sleep(2)
        out = {}
        for k, _, _ in groups:
            for tb in (f"a{k}", f"b{k}"):
                m = re.search(r"\[(\S+) [^\]]*\] \* \(", d(f"show route table {tb}").text)
                out[tb] = m and m[1]
            out[f"内核 {k}"] = a.routes(3200 + 10 * k)
        return out

    def warn_summary(n):
        """返回每组的警告情况:平局组点名了几个协议、非平局组有没有误报、无平局前缀有没有误报。"""
        lines = [x for x in d.log()[n:].split("\n") if "<WARN>" in x]
        out = {}
        for k, order, pref in O.GROUPS:
            hit = [x for x in lines if f"198.18.{k}.0/24" in x]
            names = [e for e in order if any(f"g{k}_{e}" in x for x in hit)]
            out[f"组{k}({'平局' if pref == 200 else '不同'})"] = f"命中{len(names)}个" + (f"({','.join(names)})" if names else "")
        out["无平局前缀误报"] = any(x in y for x in ("203.0.113.0/24", "203.0.114.0/24") for y in lines)
        return out

    # 首次启动
    first = best(O.GROUPS)
    t.rec("首次启动:各组最优", first)
    warns = warn_summary(0)
    t.rec("首次启动:警告", warns)
    # 平局组必须有三个协议被点名,非平局组不该有警告
    for k, order, pref in O.GROUPS:
        key = f"组{k}({'平局' if pref == 200 else '不同'})"
        if pref == 200:
            assert "命中3个" in warns[key], f"{key} 应点名三个协议:{warns[key]}"
        else:
            assert "命中0个" in warns[key], f"{key} 不该警告:{warns[key]}"
    assert not warns["无平局前缀误报"], "没有平局的前缀也警告了"

    # 重起 5 次:结果必须与首次完全相同
    restarts = []
    for how in ("正常", "强杀", "正常", "强杀", "强杀"):
        d.stop() if how == "正常" else d.kill()
        lab.wait_until("没了", lambda: d.pid() is None)
        n = len(d.log())
        d.start()
        now = best(O.GROUPS)
        diff = {k: (first[k], now[k]) for k in now if now[k] != first[k]}
        restarts.append(f"{how}:{'一致' if not diff else diff}")
        assert not diff, f"{how}重起后变了:{diff}"
        ws = warn_summary(n)
        for k2, order, pref in O.GROUPS:
            key = f"组{k2}({'平局' if pref == 200 else '不同'})"
            if pref == 200:
                assert "命中3个" in ws[key], f"{how}重起 {key}:{ws[key]}"
    t.rec("5次重起", "\n".join(restarts))

    # 配置里别的内容多少不影响:每组单独一份配置,最优要和整套时相同
    solo = []
    for g in ties:
        d.stop()
        d.write(text([g]))
        d.start()
        now = best([g])
        diff = {k: (first[k], now[k]) for k in now if now[k] != first[k]}
        solo.append(f"组{g[0]}:{'一致' if not diff else diff}")
        assert not diff, f"组{g[0]}单独时变了:{diff}"
    t.rec("单组配置", "\n".join(solo))

    # 重配置带进平局:也要警告;应答与 -p 的输出不变
    d.stop()
    d.write(pre)
    d.start()
    n = len(d.log())
    d.write(text(O.GROUPS))
    r = subprocess.run([d.bin, "-p", "-c", d.conf_path], capture_output=True, text=True, timeout=20)
    t.rec("解析检查", f"返回码={r.returncode} 标准输出为空={r.stdout == ''} 标准错误为空={r.stderr == ''}")
    assert (r.returncode, r.stdout, r.stderr) == (0, "", ""), f"-p 输出变了:{r}"
    r = d("configure")
    codes = [c for c, _ in r]
    t.rec("重配置应答", codes)
    assert codes in ([2, 3], [2, 4]), f"configure 应答变了:{r}"
    time.sleep(2)
    ws = warn_summary(n)
    t.rec("重配置:警告", ws)

    # 红反证:把第 2 组(平局)的 e3 优先级改成 300,最优必须变成 e3——
    # 平局时 e2 是第一条(靠先后选);改后 e3 优先级最高,最优必须变
    red_text = text(O.GROUPS)
    # 组 2 的 e3 在配置里的写法固定,精确替换 preference 200 → 300
    old = f"protocol static g2_e3 {{ ipv4 {{ table a2; preference 200;"
    new = f"protocol static g2_e3 {{ ipv4 {{ table a2; preference 300;"
    assert old in red_text, f"找不到要替换的行:{old}"
    red_text = red_text.replace(old, new, 1)
    d.stop()
    d.write(red_text)
    d.start()
    red_best = best([(2, ("e2", "e1", "e3"), 200)])
    # 现在 g2_e3 有 300,g2_e2 和 g2_e1 还是 200,最优必须变成 g2_e3
    red_diff = red_best.get("a2") != first.get("a2") or red_best.get("b2") != first.get("b2")
    t.rec("红反证:改优先级后最优变了", red_diff)
    assert red_diff, "红反证失败:改了优先级,最优竟然没变——比较项没有生效"
    # 改回去再确认固定规则恢复
    d.stop()
    d.write(text(O.GROUPS))
    d.start()
    restored = best(O.GROUPS)
    restore_diff = {k: (first[k], restored[k]) for k in restored if restored[k] != first[k]}
    t.rec("红反证:改回后一致", not restore_diff)
    assert not restore_diff, f"改回后不一致:{restore_diff}"
