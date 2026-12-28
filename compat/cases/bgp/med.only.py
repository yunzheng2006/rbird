"""不在导出过滤器里设的 bgp_med:rbird 一律不发给 eBGP,加载时在日志里点名位置;没有 eBGP 会导出的不警告;严格模式下也只警告。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link, wait_from  # noqa: E402

COVERS = ["BGP-049"]
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
SET = {
    "静态路由": "protocol static s1 { ipv4; route 198.18.1.0/24 unreachable { bgp_med = 5; }; }",
    "导入过滤器": "protocol static s1 { ipv4 { import filter { bgp_med = 5; accept; }; }; route 198.18.1.0/24 unreachable; }",
    "具名过滤器": "filter imp { bgp_med = 5; accept; } protocol static s1 { ipv4 { import filter imp; }; route 198.18.1.0/24 unreachable; }",
    "pipe 过滤器": "ipv4 table side; protocol static s1 { ipv4 { table side; }; route 198.18.1.0/24 unreachable; } protocol pipe pp { table side; peer table master4; import none; export filter { bgp_med = 5; accept; }; }",
}
CLEAN = "protocol static s1 { ipv4; route 198.18.1.0/24 unreachable; }"


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    bgp = lambda asn, exp="export where proto = \"s1\"": f"protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as {asn}; {T} ipv4 {{ import all; {exp}; }}; }}\n"
    p = t.peer(b, head(2) + f"protocol bgp x {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import all; export none; }}; }}\n")
    d = t.dut(a, head(1) + CLEAN + "\n" + bgp(64501))
    bad = []

    def load(w, text, want):
        n = len(d.log())
        line = text.split("\n").index(next(x for x in text.split("\n") if "static s1" in x)) + 1
        d.write(text)
        r = d("configure")
        if r.code not in (3, 4):
            bad.append(f"{w}:configure 应答 {r}")
        time.sleep(1)
        got = [x for x in d.log()[n:].split("\n") if "<WARN>" in x and "bgp_med" in x]
        if want and not any(re.search(rf"bird\.conf:{line}:\d+", x) for x in got):
            bad.append(f"{w}:日志应点名第 {line} 行,实际 {got}")
        if not want and got:
            bad.append(f"{w}:不该警告:{got}")
        t.rec(f"{w}:日志", f"警告 {len(got)} 条" + (",点名第 " + "、".join(sorted({m[1] for x in got if (m := re.search(r"bird\.conf:(\d+):", x))})) + " 行" if got else ""))

    for mode in ("compat", "strict"):
        if mode == "strict":
            d.stop()
            d.write(f"state-dir = {d.dir}/state\nconfig-mode = strict\n", "rbird.limits")
            d.write(head(1) + CLEAN + "\n" + bgp(64501))
            d.start()
        if mode == "compat":
            for w, c in SET.items():
                load(w, head(1) + c + "\n" + bgp(64501), True)
                wait_from(p, "x", "198.18.1.0/24")
                x = p("show route 198.18.1.0/24 all").text
                t.rec(f"{w}:对端看到的", "带 MED" if "BGP.med" in x else "不带 MED")
                if "BGP.med" in x:
                    bad.append(f"{w}:发了 MED\n{x}")
                load(w + ",只有 iBGP", head(1) + c + "\n" + bgp(64500), False)
                load(w + ",eBGP 不导出", head(1) + c + "\n" + bgp(64501, "export none"), False)
            load("在导出过滤器里设", head(1) + CLEAN + "\n" + bgp(64501, "export filter { bgp_med = 5; accept; }"), False)
            wait_from(p, "x", "198.18.1.0/24")
            lab.wait_until("导出过滤器里设的要发", lambda: "BGP.med: 5" in p("show route 198.18.1.0/24 all").text, 10)
        else:
            # 严格模式:磁盘上的新配置启动时照样能用,只警告
            d.stop()
            n = len(d.log())
            d.write(head(1) + SET["静态路由"] + "\n" + bgp(64501))
            d.start()
            time.sleep(1)
            warned = any("<WARN>" in x and "bgp_med" in x for x in d.log()[n:].split("\n"))
            t.rec("严格模式起动", "起来了,有警告" if warned else "起来了,没有警告")
            if not warned:
                bad.append("严格模式:没有警告")
    if bad:
        raise AssertionError("\n".join(bad))
