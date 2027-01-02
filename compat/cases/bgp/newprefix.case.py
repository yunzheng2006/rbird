"""运行中从内部会话来了一条新前缀:转发给上游、撤回、再出现、去掉放行标记、再放行,上游收到的逐字节比。

会话早已建好、别的路由都稳定以后才出现。带内部用的 large community(导出时要删干净),v6 的下一跳还带链路本地地址;
v4、v6 各一条会话。另有一条一直在的路由,途中不许被牵动。
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from commitlib import need  # noqa: E402
from common import head, link, wait_from  # noqa: E402

COVERS = ["BGP-047", "BGP-004"]
MUTATE = ("bgp_path.prepend(64500);", "bgp_path.prepend(64499);")
T = "error wait time 1, 2; connect retry time 1; connect delay time 1;"
NEW = ("198.51.100.0/24", "2001:db8:100::/48")
OLD = ("203.0.113.0/24", "2001:db8:200::/48")
DUT = head(1) + """
filter up {
  if (64500, 8, 3) !~ bgp_large_community then reject;
  bgp_large_community.delete([(64500, *, *)]);
  bgp_path.prepend(64500);
  accept;
}
""" + f"""protocol direct {{ ipv4; ipv6; }}
protocol kernel k4 {{ ipv4 {{ export where source = RTS_BGP; }}; }}
protocol kernel k6 {{ ipv6 {{ export where source = RTS_BGP; }}; }}
protocol bgp in4 {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64500; direct; {T} ipv4 {{ import all; export none; }}; }}
protocol bgp in6 {{ local 2001:db8:1::1 as 64500; neighbor 2001:db8:1::2 as 64500; direct; {T} ipv6 {{ import all; export none; }}; }}
protocol bgp up4 {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64501; passive; {T} ipv4 {{ import none; export filter up; }}; }}
protocol bgp up6 {{ local 2001:db8:2::1 as 64500; neighbor 2001:db8:2::2 as 64501; passive; {T} ipv6 {{ import none; export filter up; }}; }}
"""
# (说明, 新前缀带的内部标记;None 是没有这条)
STEPS = [("出现", 3), ("撤回", None), ("再出现", 3), ("去掉放行标记", 4), ("再放行", 3)]


def inner(mark):
    out = head(2)
    for v in (0, 1):
        f, me, dut = [("ipv4", "192.0.2.2", "192.0.2.1"), ("ipv6", "2001:db8:1::2", "2001:db8:1::1")][v]
        lc = lambda m: f"{{ bgp_path.prepend(64502); bgp_community.add((64500, 77)); bgp_large_community.add((64500, 1, 218)); bgp_large_community.add((64500, 8, {m})); bgp_large_community.add((64502, 5, 6)); }}"
        new = f"route {NEW[v]} unreachable {lc(mark)};" if mark else ""
        out += f"""protocol static s{v} {{ {f}; route {OLD[v]} unreachable {lc(3)}; {new} }}
protocol bgp dut{v} {{ local {me} as 64500; neighbor {dut} as 64500; direct; {T} {f} {{ import none; export where proto = "s{v}"; next hop self; }}; }}
"""
    return out


def run(t):
    import lab

    a, b, c = t.lab.node("a"), t.lab.node("b"), t.lab.node("c")
    link(a, c, "e-in", "eth0", ["192.0.2.1/30", "2001:db8:1::1/64"], ["192.0.2.2/30", "2001:db8:1::2/64"], 1)
    link(a, b, "e-up", "eth0", ["192.0.2.5/30", "2001:db8:2::1/64"], ["192.0.2.6/30", "2001:db8:2::2/64"], 2)
    p = t.peer(c, inner(None))
    d = t.dut(a, DUT)
    for v in (0, 1):
        wait_from(d, f"in{4 + 2 * v}", OLD[v])
    raw = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../rawbgp.py")
    says = []
    for v, me, dut, mp in ((0, "192.0.2.6", "192.0.2.5", "0001"), (1, "2001:db8:2::2", "2001:db8:2::1", "0002")):
        s = [{"as": 64501, "id": "192.0.2.6", "hold": 240}, ["connect"], ["open", "0104" + mp + "0001" + "41040000fbf5"], ["ka"], ["mark", "建立"], ["recv", 5]]
        for w, _ in STEPS:
            s += [["mark", w], ["recv", 5]]
        with open(f"{b.dir}/s{v}.json", "w") as f:
            json.dump(s, f)
        b.ask(op="spawn", argv=["python3", "-B", raw, me, dut, f"{b.dir}/s{v}.json", f"{b.dir}/o{v}"], cwd="/", output=f"{b.dir}/e{v}")

    def out(v):
        try:
            with open(f"{b.dir}/o{v}") as f:
                return f.read()
        except FileNotFoundError:
            return ""

    for w, mark in STEPS:
        lab.wait_until(f"剧本走到「{w}」", lambda: all(f"== {w}" in out(v).split("\n") for v in (0, 1)), 30)
        p.write(inner(mark))
        p("configure")
        time.sleep(2)
        for v in (0, 1):
            r = d(f"show route {NEW[v]} all").raw
            if mark and v:
                need("fe80::" in r, f"新前缀的下一跳没带链路本地地址,测的不是这回事:{r}")
            t.routes(f"{w}:本机 {NEW[v]}", r)
            k = a.sh(["ip", f"-{4 + 2 * v}", "route", "show", NEW[v]], check=False).strip()
            need(bool(k) == bool(mark), f"{w}:内核里{'没有' if mark else '还有'} {NEW[v]}:{k}")
    lab.wait_until("剧本跑完", lambda: all("完" in out(v).split("\n") for v in (0, 1)), 40)
    for v in (0, 1):
        got = out(v)
        need(got.count("UPDATE") >= 6, f"上游只收到这些,太少:{got}")
        t.rec(f"上游 v{4 + 2 * v} 收到的", got)
    log = [x for x in d.log().split("\n") if any(w in x for w in ("<ERR>", "<BUG>", "<WARN>"))]
    need(not log, f"日志里有告警:{log[:3]}")
