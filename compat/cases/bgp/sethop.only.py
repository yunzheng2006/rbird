"""bgp_next_hop 的有意差异:不在导出过滤器里设的,发给 eBGP(没写 self / keep)时 rbird 一律发本机 / 网关地址,与"另有一个属性"时的官方结果相同;
加载时必须警告并点名过滤器、行、受影响的 eBGP 协议,日志与 `-p` 都要有。上线前检查把这条警告当阻断项。"""
import importlib.util
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import every, head, link  # noqa: E402

COVERS = ["BGP-051"]
spec = importlib.util.spec_from_file_location("sethop", os.path.join(os.path.dirname(os.path.abspath(__file__)), "sethop.case.py"))
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
NH = "bgp_next_hop = 203.0.113.77;"
# 说明: (配置, 应点名的行(从本段第几行起算), 应点名的过滤器)
SET = {
    "静态路由": (f"protocol static s1 {{ ipv4;\n  route 198.18.1.0/24 unreachable {{ {NH} }};\n}}", 1, None),
    "具名导入过滤器": (f"filter imp {{\n  accept;\n}}\nfilter setter {{\n  {NH}\n  accept;\n}}\nprotocol static s1 {{ ipv4 {{ import filter setter; }}; route 198.18.1.0/24 unreachable; }}", 4, "setter"),
    "过滤器里调用的函数": (f"function mark() {{\n  {NH}\n}}\nfilter setter {{ mark(); accept; }}\nprotocol static s1 {{ ipv4 {{ import filter setter; }}; route 198.18.1.0/24 unreachable; }}", 1, "setter"),
    "pipe 过滤器": (f"ipv4 table side;\nfilter through {{\n  {NH}\n  accept;\n}}\nprotocol static s1 {{ ipv4 {{ table side; }}; route 198.18.1.0/24 unreachable; }}\nprotocol pipe pp {{ table side; peer table master4; import none; export filter through; }}", 2, "through"),
}
PLAIN = "protocol static s1 { ipv4; route 198.18.1.0/24 unreachable; }"


def run(t):
    a, b = t.lab.node("a"), t.lab.node("b")
    ips = lambda k: [f"192.0.2.{k + i}/24" for i in range(len(S.SESS))]
    link(a, b, "eth0", "eth0", ips(10), ips(30))
    d, p = t.dut(a, head(1) + "protocol direct { ipv4; }\n" + S.CONF), t.peer(b, head(2) + "protocol direct { ipv4; }\n" + S.PEER)
    for i in range(len(S.SESS)):
        d.wait_proto(f"b{i}")
    time.sleep(3)
    bad = []
    how = {v: k for k, v in S.ROUTES.items()}
    for i, (kind, _, o) in enumerate(S.SESS):
        got = S.received(p, i)
        for net, v in S.ROUTES.items():
            if S.odd(kind, o, v):
                want = got.get(how[v.replace("只有它", "另有团体")])
                if not want or got.get(net) != want:
                    bad.append(f"{kind}:{v} 发了 {got.get(net)},应与另有团体时一样是 {want}")
    t.rec("有意差异", f"{len(bad)} 条不一致" if bad else "全部正确")
    bad_before = len(bad)

    # 警告
    def bgp(name, asn, chan="export where proto = \"s1\";", opt=""):
        return f"protocol bgp {name} {{ local 192.0.2.10 as 64500; neighbor 192.0.2.{30 + 'pqr'.index(name[0])} as {asn}; {opt} ipv4 {{ import all; {chan} }}; }}\n"

    def check(w, text, line=None, names=(), absent=()):
        full = head(1) + text
        n = len(d.log())
        d.write(full)
        r = subprocess.run([d.bin, "-p", "-c", d.conf_path], capture_output=True, text=True, timeout=20)
        if r.returncode or r.stdout:
            bad.append(f"{w}:-p 退出 {r.returncode},标准输出 {r.stdout!r}")
        d("configure")
        time.sleep(0.6)
        log = "\n".join(x for x in d.log()[n:].split("\n") if "<WARN>" in x)
        for where, got in (("-p", r.stderr), ("日志", log)):
            hit = [x for x in got.split("\n") if "bgp_next_hop" in x]
            if line is None:
                if hit:
                    bad.append(f"{w}:{where} 不该警告:{hit}")
                continue
            at = head(1).count("\n") + line + 1
            if not any(re.search(rf"bird\.conf:{at}:\d+", x) and every(names, lambda y: re.search(rf"\b{y}\b", x), 1) and not any(re.search(rf"\b{y}\b", x) for y in absent) for x in hit):
                bad.append(f"{w}:{where} 应点名第 {at} 行、{list(names)},不含 {list(absent)},实际 {hit}")

    for w, (c, line, flt) in SET.items():
        e = [flt] if flt else []
        check(w + ",eBGP", c + "\n" + bgp("peer1", 64501), line, [*e, "peer1"])
        check(w + ",eBGP 多跳", c + "\n" + bgp("peer1", 64501, opt="multihop;"), line, [*e, "peer1"])
        check(w + ",只点名受影响的", c + "\n" + bgp("peer1", 64501) + bgp("quiet1", 64500) + bgp("rest1", 64502, 'export where proto = "s1"; next hop self;'), line, [*e, "peer1"], ["quiet1", "rest1"])
        check(w + ",只有 iBGP", c + "\n" + bgp("peer1", 64500))
        check(w + ",next hop self", c + "\n" + bgp("peer1", 64501, 'export where proto = "s1"; next hop self;'))
        check(w + ",next hop keep", c + "\n" + bgp("peer1", 64501, 'export where proto = "s1"; next hop keep;'))
        check(w + ",不导出", c + "\n" + bgp("peer1", 64501, "export none;"))
    check("在导出过滤器里设", PLAIN + "\n" + bgp("peer1", 64501, f"export filter {{ {NH} accept; }};"))
    t.rec("警告", f"{len(bad) - bad_before} 条不一致" if len(bad) > bad_before else "全部正确")
    if bad:
        raise AssertionError(f"{len(bad)} 条:\n" + "\n".join(bad))
