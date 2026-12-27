"""OSPF 区域与实例选项:末梢、NSSA 与转换、汇总、外部路由范围、默认路由、等价多路径上限、同一链路上的多个实例。

    d ──(area 2,NSSA)── a ══ 两条等价 ══ b ──(area 3,末梢)── e       a 被测;area 0 在 a、b 之间

a 的 v2 把区域 2 写成点分的 0.0.0.2,v3 与对端写成数字:两种写法是同一个区。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = [
    "OSPF-001", "M6-ospf-rfc1583compat", "M6-ospf-rfc5838", "M6-ospf-instance-id", "M6-ospf-tick", "M6-ospf-ecmp", "M6-ospf-merge-external", "M6-ospf-stub", "M6-ospf-nssa",
    "M6-ospf-summary", "M6-ospf-default-nssa", "M6-ospf-default-cost", "M6-ospf-default-cost2", "M6-ospf-translator", "M6-ospf-translator-stability",
    "M6-ospf-networks", "M6-ospf-external"]
MUTATE = ("ecmp yes limit 2;", "ecmp yes limit 1;")
IF = "type ptp; hello 1; dead 5; retransmit 2;"


def areas(v, n):
    """v:地址族;n:节点。"""
    p = (lambda a, b: f"198.18.{a}.{b}/32") if v == 4 else (lambda a, b: f"2001:db8:{a:x}::{b:x}/128")
    r = (lambda a: f"198.18.{a}.0/24") if v == 4 else (lambda a: f"2001:db8:{a:x}::/64")
    x = (lambda k: f"198.51.{100 + k}.0/24") if v == 4 else (lambda k: f"2001:db8:e{k}::/48")
    i = lambda *l: "".join(f' interface "{k}" {{ {IF} }};' for k in l)
    # 2.x、3.x 段有的整段汇总,有的隐藏;外部的 1 汇总并改标记,2 隐藏
    return {
        "a": f"area 0 {{ stubnet {p(1, 1)}; {i('b1', 'b2')} }};\n  area {'0.0.0.2' if v == 4 else 2} {{ nssa; summary; default nssa; default cost2 77; translator; translator stability 2; networks {{ {r(2)}; {r(4)} hidden; }}; external {{ {x(1)} tag 55; {x(2)} hidden; }}; {i('d1')} }};",
        "b": f"area 0 {{ stubnet {p(1, 2)}; {i('a1', 'a2')} }};\n  area 3 {{ stub; summary off; default cost 33; {i('e1')} }};",
        "d": f"area 2 {{ nssa; stubnet {p(2, 1)}; stubnet {p(2, 9)}; stubnet {p(4, 1)}; stubnet {p(5, 1)}; {i('a1')} }};",
        "e": f"area 3 {{ stub; stubnet {p(3, 1)}; {i('b1')} }};",
    }[n]


def conf(n, k):
    ext4 = "route 198.51.101.0/25 unreachable { ospf_metric1 = 5; }; route 198.51.101.128/25 unreachable { ospf_metric2 = 7; }; route 198.51.102.0/24 unreachable; route 198.51.103.0/24 unreachable { ospf_tag = 9; };"
    ext6 = "route 2001:db8:e1:1::/64 unreachable { ospf_metric1 = 5; }; route 2001:db8:e1:2::/64 unreachable { ospf_metric2 = 7; }; route 2001:db8:e2::/48 unreachable; route 2001:db8:e3::/48 unreachable { ospf_tag = 9; };"
    both = "route 203.0.113.0/24 unreachable { ospf_metric2 = 10; };"
    st = f"protocol static s4 {{ ipv4; {ext4} }}\nprotocol static s6 {{ ipv6; {ext6} }}\n" if n == "d" else f"protocol static s4 {{ ipv4; {both} }}\n" if n in "b" else ""
    exp = 'where proto ~ "s?"' if n in "db" else "none"
    glob = {"a": "rfc1583compat; ecmp yes limit 2; merge external; tick 1;", "b": "tick 2; ecmp no;"}.get(n, "")
    out = head(k) + st + "protocol kernel { kernel table 3100; ipv4 { import none; export where source != RTS_STATIC; }; }\nprotocol kernel { kernel table 3100; ipv6 { import none; export where source != RTS_STATIC; }; }\n"
    for v, ver in ((4, "v2"), (6, "v3")):
        out += f"protocol ospf {ver} o{v} {{\n  {glob}\n  ipv{v} {{ import all; export {exp}; }};\n  {areas(v, n)}\n}}\n"
    if n in "ab":
        o = {"a": "b", "b": "a"}[n]
        # 同一条链路上再跑两个实例:v3 换实例号、v3 载 v4(RFC 5838)
        out += f"""ipv6 table six2; ipv4 table four2;
protocol ospf v3 inst {{ instance id 5; ipv6 {{ table six2; import all; export none; }}; area 0 {{ stubnet 2001:db8:77::{k}/128; interface "{o}1" {{ {IF} }}; }}; }}
protocol ospf v3 af4 {{ ipv4 {{ table four2; import all; export none; }}; area 0 {{ stubnet 198.18.77.{k}/32; interface "{o}1" {{ {IF} }}; }}; }}
protocol ospf v3 plain5838 {{ rfc5838 off; instance id 9; ipv6 {{ table six2; import all; export none; }}; area 0 {{ stubnet 2001:db8:78::{k}/128; interface "{o}2" {{ {IF} }}; }}; }}
"""
    return out


def run(t):
    import lab

    ns = {n: t.lab.node(n) for n in "abde"}
    for k, (x, y, i, j) in enumerate((("a", "b", "b1", "a1"), ("a", "b", "b2", "a2"), ("a", "d", "d1", "a1"), ("b", "e", "e1", "b1")), 1):
        link(ns[x], ns[y], i, j, [f"192.0.2.{4 * k + 1}/30"], [f"192.0.2.{4 * k + 2}/30"], k)
    ds = {}
    for k, n in enumerate("abde", 1):
        ds[n] = t.dut(ns[n], conf(n, k)) if n == "a" else t.peer(ns[n], conf(n, k))
    d = ds["a"]
    full = lambda x, i, n: x(f"show ospf neighbors {i}").text.count("Full/") == n
    lab.wait_until("邻居", lambda: all(full(d, i, n) for i, n in (("o4", 3), ("o6", 3), ("inst", 1), ("af4", 1), ("plain5838", 1))), 60)
    time.sleep(16)

    def snap(w):
        for i in ("o4", "o6", "inst", "af4", "plain5838"):
            t.cmd(d, f"show ospf state all {i}")
            # 区域网段官方按哈希次序列,这里只比内容
            t.times(f"{w}:{i} 概况", re.sub(r"((?:^1014 \t+ +\S+/\d+\t.*\n)+)", lambda m: "".join(sorted(m[1].splitlines(True))), d(f"show ospf {i}").raw, flags=re.M))
        t.routes(w + ":全部表", d("show route all table all").raw)
        t.rec(w + ":内核", ns["a"].routes(3100))
        for n in "bde":
            t.routes(f"{w}:{n} 学到的", ds[n]("show route all table all where source ~ [ RTS_OSPF, RTS_OSPF_IA, RTS_OSPF_EXT1, RTS_OSPF_EXT2 ]").raw)

    snap("稳定")
    # 段里的都没了,汇总要跟着撤
    ds["d"].write(conf("d", 3).replace("stubnet 198.18.2.1/32;", "").replace("stubnet 198.18.2.9/32;", ""))
    ds["d"]("configure")
    lab.wait_until("汇总撤了", lambda: ds["b"]("show route 198.18.2.0/24").code == 8001, 40)
    time.sleep(12)
    t.routes("汇总撤了:b", ds["b"]("show route all").raw)
    # 外部路由没了,NSSA 转换出来的也要撤
    ds["d"]("disable s4")
    lab.wait_until("转换的撤了", lambda: ds["b"]("show route 198.51.103.0/24").code == 8001, 40)
    time.sleep(12)
    t.routes("外部撤了:b", ds["b"]("show route all").raw)
    t.cmd(d, "show ospf state all o4")
