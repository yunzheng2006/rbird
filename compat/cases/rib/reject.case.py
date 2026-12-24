"""出方向过滤器必定拒绝的变化:导出计数、导出类命令、对端收到的、过滤器写的日志,都要与官方一样。

rbird 认得出"必被拒绝"时不真跑过滤器。八种写法各一条会话:认得出的(团体、大团体、前缀集合、单个前缀)、
不许跳过的(拒绝前写日志、带话的拒绝)、拒绝前改属性的、要查 ROA 的;另有一条 pipe。同几个前缀在"中"与
"不中"之间来回变,还有不中变成另一种不中、撤掉、换过滤器(带与不带 soft)。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import growth, head, link, wait_from  # noqa: E402

COVERS = ["RIB-007", "FLT-026", "CMD-088"]
MUTATE = ("if (65000, 1) ~ bgp_community then accept; reject; }", "if (65000, 3) ~ bgp_community then accept; reject; }")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
TAG = "if (65000, 1) ~ bgp_community then accept;"
OUT = {
    "xtag": f"{TAG} reject;",
    "xlarge": "if (65000, 1, 1) ~ bgp_large_community then accept; reject;",
    "xset": "if net ~ [ 198.18.2.0/24, 198.18.64.0/18+ ] then accept; reject;",
    "xone": f"if net = 198.18.3.0/24 then reject; {TAG} reject;",
    "xprint": f'{TAG} print "print says no: ", net; reject;',
    "xsays": f'{TAG} reject "says no: ", net;',
    "xmed": f"{TAG} bgp_med = 77; reject;",
    "xroa": f"if roa_check(r4, net, 65001) = ROA_INVALID then reject; {TAG} reject;",
}
SIDE = f"export filter {{ {TAG} reject; }};"


def dut(out=OUT, side=SIDE):
    s = head(1) + "roa4 table r4; ipv4 table side;\nprotocol static roas { roa4 { table r4; }; route 198.18.4.0/24 max 24 as 65009; }\n"
    s += f"protocol pipe pp {{ table master4; peer table side; import none; {side} }}\n"
    s += f"protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import where net.len < 25; import keep filtered; export none; }}; }}\n"
    for k, (n, f) in enumerate(out.items()):
        s += f"filter f_{n} {{ {f} }}\n"
        s += f"protocol bgp {n} {{ local 198.51.100.{2 * k + 1} as 64500; neighbor 198.51.100.{2 * k + 2} as {64510 + k}; {T} ipv4 {{ import none; export filter f_{n}; }}; }}\n"
    return s


NETS = [f"198.18.{k}.0/24" for k in range(1, 7)] + ["198.18.65.0/24", "198.18.7.128/25"]
# 同样的前缀,几份不同的属性;优先级高的盖住低的,开关它们就是换属性
KINDS = {
    "bare": (100, "bgp_med = 5;"),
    "other": (110, "bgp_community.add((65000, 2)); bgp_large_community.add((65000, 1, 2));"),
    "tagged": (120, "bgp_community.add((65000, 1)); bgp_large_community.add((65000, 1, 1));"),
    "half": (130, "bgp_large_community.add((65000, 1, 1));"),
}


def run(t):
    import lab

    a, b, o = t.lab.node("a"), t.lab.node("b"), t.lab.node("o")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24"], ["192.0.2.2/24"], 1)
    n = len(OUT)
    link(a, o, "eth1", "eth0", [f"198.51.100.{2 * k + 1}/24" for k in range(n)], [f"198.51.100.{2 * k + 2}/24" for k in range(n)], 2)
    d = t.dut(a, dut())
    feed = head(2) + f"protocol bgp x {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import none; export where source = RTS_STATIC; }}; }}\n"
    for k, (pref, set_) in KINDS.items():
        off = "" if k == "bare" else "disabled; "
        feed += f"protocol static {k} {{ {off}ipv4 {{ preference {pref}; }}; " + " ".join(f"route {p} unreachable {{ {set_} }};" for p in NETS) + " }\n"
    p = t.peer(b, feed)
    seen = head(3)
    for k, name in enumerate(OUT):
        seen += f"ipv4 table t_{name}; protocol bgp {name} {{ local 198.51.100.{2 * k + 2} as {64510 + k}; neighbor 198.51.100.{2 * k + 1} as 64500; {T} ipv4 {{ table t_{name}; import all; export none; }}; }}\n"
    r = t.peer(o, seen)
    wait_from(d, "up", NETS[0])
    for name in OUT:
        lab.wait_until(name, lambda: "Established" in d(f"show protocols {name}").text, 30)

    def snap(w):
        time.sleep(1)
        for name in (*OUT, "pp"):
            for c in ("export", "noexport", "preexport", "exported"):
                t.routes(f"{w}:show route {c} {name}", d(f"show route {c} {name}").raw)
        t.routes(f"{w}:另一张表", d("show route table side all").raw)
        t.routes(f"{w}:没让进来的", d("show route filtered").raw)
        for name in OUT:
            t.routes(f"{w}:{name} 收到的", r(f"show route table t_{name} all").raw)

    names = (*OUT, "pp", "up")
    snap("开头")
    # 每个动作后各项计数的增量必须与官方一模一样
    on, off = (lambda k: lambda: p(f"enable {k}")), (lambda k: lambda: p(f"disable {k}"))
    for w, act in [
        ("不中变成另一种不中", on("other")),
        ("不中变成中", on("tagged")),
        ("中变成只中大团体", on("half")),
        ("又变回中", off("half")),
        ("中变成不中", off("tagged")),
        ("不中再变", off("other")),
        ("全撤掉", off("bare")),
        ("再来", on("bare")),
        ("直接来中的", on("tagged")),
        ("重新导出", lambda: d("reload out all")),
    ]:
        growth(t, d, names, [(w, act)])
        snap(w)
    # 换过滤器:原来认得出的变成都收,都收的变成认得出
    new = {**OUT, "xtag": "accept;", "xmed": f"{TAG} reject;", "xlarge": "if (65000, 1, 2) ~ bgp_large_community then accept; reject;"}
    d.write(dut(new, "export all;"))
    growth(t, d, names, [("换过滤器 soft", lambda: d("configure soft"))])
    growth(t, d, names, [("soft 之后不中", off("tagged")), ("soft 之后另一种", on("other"))])
    snap("soft 之后")
    d.write(dut())
    growth(t, d, names, [("换回来", lambda: d("configure"))])
    snap("换回来")
    # 过滤器写的话一句不能少、一句不能多。几条会话谁先谁后不定,排序后比
    said = sorted(m[1] for m in re.finditer(r"((?:print )?says no: \S+)", d.log()))
    if not any(x.startswith("print") for x in said) or not any(x.startswith("says") for x in said):
        raise lab.Fail("过滤器一句话也没写,用例没测到")
    t.rec("过滤器写的日志", "\n".join(f"{said.count(x)} {x}" for x in sorted(set(said))))
