"""flowspec:收、发、存、显示,过滤器里用;校验(validate)照单播表定,单播表变了跟着变,没通过的留在表里、不外发。

b 是 64501 的邻居,c 是 64502 的,i 是内部的;三家各发单播路由和规则,被测方都开 validate。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link, settle  # noqa: E402

COVERS = ["CMD-091", "M6-flow-dst", "M6-flow-src", "M6-flow-proto", "M6-flow-port", "M6-flow-dport", "M6-flow-sport", "M6-flow-icmp-type", "M6-flow-icmp-code",
          "M6-flow-tcp-flags", "M6-flow-length", "M6-flow-dscp", "M6-flow-fragment", "M6-flow6-dst", "M6-flow6-src", "M6-flow6-next-header", "M6-flow6-label"]
MUTATE = ("flow4 { table f4; validate; import filter fin;", "flow4 { table f4; import filter fin;")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"

DUT = head(1) + f"""
debug protocols {{ states }};
ipv4 table master4 {{ trie yes; }}
ipv6 table master6 {{ trie yes; }}
ipv4 table plain4;
flow4 table f4;
flow4 table f4b;
flow6 table f6;
define R1 = flow4 {{ dst 198.51.100.0/25; dport 80; }};
filter fin {{
  if net.type = NET_FLOW4 && net.dst.len = 26 then bgp_community.add((64500, 26));
  if dest = RTD_UNREACHABLE then bgp_community.add((64500, 666));
  accept;
}}
protocol static own4 {{ flow4 {{ table f4; }};
  route flow4 {{ dst 10.0.0.0/8; proto 17; port > 24 && < 30 || 40..50,60..70,80; }} {{ bgp_ext_community.add((generic, 0x80060000, 0x00000000)); }};
  route flow4 {{ src 10.1.2.3/32; sport > 1024 && != 4000; icmp type 3; icmp code 1; tcp flags 0x03/0x0f; length 100..200; dscp 63; fragment dont_fragment, is_fragment || !first_fragment; }};
  route flow4 {{ dst 0.0.0.0/0; }};
  route flow4 {{ dst 10.0.0.0/9; tcp flags 0x10/0x10 || !0x02/0x02 && 0x01/0x01; }};
}}
protocol static own6 {{ flow6 {{ table f6; }};
  route flow6 {{ dst fec0:1122:3344:5566::/64; src fec0:1122:3344:5566:7788:99aa:bbcc:ddee/128 offset 64; next header 23; sport > 24 && < 30 || = 40 || 50,60,70..80; }};
  route flow6 {{ dst fec0::/16 offset 8; label 0xaaaa, 70000..80000; fragment !last_fragment; }};
}}
protocol pipe p {{ table f4; peer table f4b; import none; export where net.type = NET_FLOW4 && net.dst ~ [198.51.100.0/24+]; }}
template bgp e {{ local as 64500; {T}
  ipv4 {{ import all; export none; }}; ipv6 {{ import all; export none; }};
  flow4 {{ table f4; validate; import filter fin; export all; }};
  flow6 {{ table f6; validate; import all; export all; }};
}}
protocol bgp b from e {{ local 192.0.2.1; neighbor 192.0.2.2 as 64501; }}
protocol bgp c from e {{ local 192.0.2.5; neighbor 192.0.2.6 as 64502; }}
protocol bgp i from e {{ local 192.0.2.9; neighbor 192.0.2.10 as 64500; direct; }}
"""


def peer(n, local, remote, asn, body):
    return head(n) + f"""flow4 table f4; flow6 table f6;
{body}
protocol bgp d {{ local {local} as {asn}; neighbor {remote} as 64500; {T}
  ipv4 {{ import all; next hop self; export where source = RTS_STATIC; }}; ipv6 {{ import all; next hop self; export where source = RTS_STATIC; }};
  flow4 {{ table f4; import all; export where source = RTS_STATIC; }}; flow6 {{ table f6; import all; export where source = RTS_STATIC; }};
}}
"""


def static(n, kind, rows, off=False):
    fam = {"4": "ipv4;", "6": "ipv6;", "f4": "flow4 { table f4; };", "f6": "flow6 { table f6; };"}[kind]
    return f"protocol static {n} {{ {'disabled; ' if off else ''}{fam}\n" + "\n".join(f"  route {r};" for r in rows) + "\n}\n"


B = (static("u4", "4", ["198.51.100.0/24 unreachable", "203.0.113.0/24 unreachable"]) + static("u6", "6", ["2001:db8:1::/48 unreachable"])
     + static("more", "4", ["198.51.100.64/27 unreachable"], True)
     + static("r4", "f4", ["flow4 { dst 198.51.100.0/25; dport 80; }", "flow4 { dst 198.51.100.64/26; proto = 6; }", "flow4 { dst 198.51.100.0/24; }", "flow4 { src 198.51.100.0/24; }",
                           "flow4 { dst 198.18.0.0/16; }", "flow4 { dst 203.0.113.7/32; length < 60; }", "flow4 { dst 0.0.0.0/0; dport 53; }"])
     + static("r6", "f6", ["flow6 { dst 2001:db8:1::/48; }", "flow6 { dst 2001:db8:1:2::/64; dport 443; }", "flow6 { dst 2001:db8:2::/48; }", "flow6 { next header 17; }"]))
C = (static("u4", "4", ["198.18.0.0/15 unreachable"]) + static("deep", "4", ["198.51.100.96/28 unreachable"], True) + static("over", "4", ["203.0.113.0/28 unreachable"], True)
     + static("deep6", "6", ["2001:db8:1:2::/64 unreachable"], True) + static("def", "4", ["0.0.0.0/0 unreachable"], True) + static("def6", "6", ["::/0 unreachable"], True)
     + static("r4", "f4", ["flow4 { dst 198.51.100.0/25; dport 81; }", "flow4 { dst 198.18.5.0/24; }", "flow4 { dst 203.0.113.7/32; dport 1; }", "flow4 { dst 192.0.0.0/8; dport 2; }"])
     + static("r6", "f6", ["flow6 { dst 2001:db8:1:2::/64; dport 444; }", "flow6 { dst ::/64 offset 64; dport 445; }"]))
I = (static("u4", "4", ["198.51.101.0/24 unreachable"]) + static("mine", "4", ["198.51.100.0/26 unreachable"], True)
     + static("r4", "f4", ["flow4 { dst 198.51.100.0/25; dport 82; }", "flow4 { sport 82; }", "flow4 { dst 198.51.101.0/24; dport 82; } { bgp_path.prepend(64501); }",
                           "flow4 { dst 198.51.100.0/25; dport 83; } { bgp_path.prepend(64501); }"]))
SHOW = ["show route flow4 { dst 198.51.100.0/25; dport 80; } table f4 all", "show route flow4 { dst 198.51.100.0/25; dport 80; }", "show route table f4 flow4 { dst 198.51.100.0/25; dport 79; }",
        "show route table f4 R1", "show route flow4 { dport 80; dst 198.51.100.0/25; } table f4", "show route table f4 for flow4 { dst 198.51.100.0/25; }",
        "show route table f4 in flow4 { dst 198.51.100.0/25; }", "show route table f4 in 198.51.100.0/24", "show route table f4 198.51.100.0/25", "show route table f4 for 198.51.100.1",
        "show route flow6 { dst 2001:db8:1::/48; } table f6", "show route flow6 { dst 198.51.100.0/25; } table f6", "show route flow4 { dst 198.51.100.0/25 } table f4",
        "show route flow4 { dst 198.51.100.0/25; dport 70000; } table f4", "show route table f4 count", "show route table f4 stats", "show route table f4 filtered",
        "show route table f4 where net.dst ~ [198.51.100.0/24+]", "show route table f4 where net.src.len > 0", "show route table f4 where dest = RTD_UNREACHABLE",
        "show route table f4 where net = flow4 { dst 198.51.100.0/24; }", "show route table f4 where net ~ [198.51.100.0/24+]", "show route table f4 where net.len = 25",
        "show route table f4 export b", "show route table f4 noexport b", "show route table f4b", "show static own4", "show static own6", "eval R1", "eval R1.dst", "eval R1.type = NET_FLOW4"]
BAD = ["flow4 table x { trie yes; }", "protocol static x { flow4 { table f6; }; }", "protocol static x { flow4 { table f4; }; route 198.51.100.0/24 unreachable; }",
       "protocol static x { ipv4; route flow4 { dst 10.0.0.0/8; }; }", "protocol static x { flow4 { table f4; }; route flow4 { dst 10.0.0.0/8; } unreachable; }",
       "protocol static x { flow4 { table f4; }; route flow4 { dst 10.0.0.0/8; } via 192.0.2.2; }", "protocol static x { flow4 { table f4; }; route flow4 { dst 10.0.0.1/8; }; }",
       "protocol static x { flow4 { table f4; }; route flow4 { dport 1; dport 2; }; }", "protocol static x { flow4 { table f4; }; route flow4 { }; }",
       "protocol static x { flow4 { table f4; }; route flow4 { label 5; }; }", "protocol static x { flow4 { table f4; }; route flow4 { proto 256; }; }",
       "protocol static x { flow4 { table f4; }; route flow4 { dscp 64; }; }", "protocol static x { flow4 { table f4; }; route flow4 { dst 2001:db8::/32; }; }",
       "protocol static x { flow4 { table f4; }; route flow4 { fragment 0x20; }; }", "protocol static x { flow4 { table f4; }; route flow4 { tcp flags 0x1000/0x1000; }; }",
       "protocol static x { flow6 { table f6; }; route flow6 { dst 2001:db8::/32 offset 33; }; }", "protocol static x { flow6 { table f6; }; route flow6 { fragment dont_fragment; }; }",
       "protocol static x { flow6 { table f6; }; route flow6 { label 0x100000; }; }",
       *(f"protocol bgp x {{ local as 64500; neighbor 192.0.2.77 as 64509; {c} }}" for c in (
           "flow4 { table f4; import all; export all; validate; base table plain4; };", "flow4 { table f4; import all; export all; validate; base table master6; };",
           "flow4 { table f4; import all; export all; base table plain4; };", "flow4 { table f4; import all; export all; base table master4; validate off; };",
           "flow6 { table f6; import all; export all; validate; base table master6; };", "ipv4 { import all; export all; validate; };", "ipv4 { import all; export all; base table master4; };",
           "ipv4 { table plain4; import all; export all; }; flow4 { table f4; import all; export all; validate; };", "flow4 { table f6; import all; export all; };",
           "flow4 { table f4; import all; export all; next hop self; };", "flow4 { table f4; import all; export all; gateway direct; };", "flow4 { table f4; import all; export all; igp table master4; };",
           "flow4 { table f4; import all; export all; extended next hop; };", "flow4 { import all; export all; };")),
       "protocol pipe x { table f4; peer table f6; }", "protocol kernel x { flow4 { table f4; export all; }; }",
       "function f() -> bool { return flow4 { dst 10.0.0.0/8; }.src.len = 0; }", "function f() -> bool { return net ~ flow4 { dst 10.0.0.0/8; }; }"]


def run(t):
    import lab
    a, b, c, i = (t.lab.node(x) for x in "abci")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
    link(a, c, "eth1", "eth0", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)
    link(a, i, "eth2", "eth0", ["192.0.2.9/30"], ["192.0.2.10/30"], 3)
    d = t.dut(a, DUT)
    # 一家一家来:路由的先后和编号就定了
    ps = []
    for n, (x, body, l, r, asn) in enumerate([(b, B, "192.0.2.2", "192.0.2.1", 64501), (c, C, "192.0.2.6", "192.0.2.5", 64502), (i, I, "192.0.2.10", "192.0.2.9", 64500)]):
        ps.append(t.peer(x, peer(n + 2, l, r, asn, body)))
        d.wait_proto("bci"[n])
        time.sleep(3)
    pb, pc, pi = ps

    # 入方向过滤器只跑一次:会话重建时规则和单播路由哪个先到取决于对端,只在头一次比过滤器当时看到的结果
    def plain(raw):
        return re.sub(r" ?\(64500,666\)", "", re.sub(r"\n\d{4} \tBGP\.community: \(64500,666\)(?=\n)", "", raw))

    def look():
        return "\n".join(re.sub(r"\d{4}-\d\d-\d\d [\d:.]+", "时刻", d(f"show route table {x} all").raw) for x in ("f4", "f6"))

    def snap(w):
        # 等到两秒里不再变
        last, since = look(), time.time()
        end = time.time() + 20
        while time.time() < end and time.time() - since < 2:
            time.sleep(0.3)
            if (now := look()) != last:
                last, since = now, time.time()
        for x in ("f4", "f6", "f4b"):
            raw = d(f"show route table {x} all").raw
            t.routes(f"{w}:{x}", raw if w == "初始" else plain(raw))
        for n, p in (("b", pb), ("c", pc), ("i", pi)):
            t.routes(f"{w}:发给 {n}", plain(p("show route table f4 protocol d all").raw + p("show route table f6 protocol d all").raw))

    snap("初始")
    bad = d("show route table f4 where dest = RTD_UNREACHABLE").text
    # 改坏配置那遍本来就不该像样,留给逐项比较去抓
    if not t.mutate and ("198.18.0.0/16" not in bad or "dport 81" not in bad or "dport 80;" in bad):
        raise lab.Fail(f"校验的结果不像样:{bad}")
    for x in SHOW:
        # 规则写错时官方还列出该写什么,我们不列
        cut = lambda y: re.sub(r"(syntax error, unexpected [^,\n]+), expecting [^\n]*", r"\1", y)
        (t.routes if "show route" in x else t.rec)("命令:" + x, cut(d(x).raw) if " for " not in x else d(x).raw)
    for x in "bci":
        t.times(f"协议 {x}", d(f"show protocols all {x}").raw)
    for w, p, cmd in (("更具体的是别家的", pc, "enable deep"), ("更具体的是自家的", pb, "enable more"), ("别家的撤了", pc, "disable deep"), ("别家给了更具体的、不是最长匹配", pc, "enable over"),
                      ("又撤了", pc, "disable over"), ("v6 更具体的是别家的", pc, "enable deep6"), ("又撤了 v6", pc, "disable deep6"), ("有了默认路由", pc, "enable def"), ("有了 v6 默认路由,带偏移的通过", pc, "enable def6"), ("v6 默认路由撤了", pc, "disable def6"),
                      ("内部邻居给了更具体的", pi, "enable mine"), ("内部邻居的撤了", pi, "disable mine"), ("自家的撤了", pb, "disable u4"), ("自家的回来", pb, "enable u4")):
        p(cmd)
        time.sleep(1)
        snap(w)
    # 单播表里插一条不是 BGP 学来的;再去掉
    d.write(DUT + "protocol static own { ipv4; route 198.51.100.0/25 unreachable; }\n")
    t.cmd(d, "configure")
    snap("自己配的更具体")
    d.write(DUT)
    t.cmd(d, "configure")
    snap("去掉自己配的")
    # 不校验了,再校验
    d.write(DUT.replace("flow4 { table f4; validate;", "flow4 { table f4;"))
    t.cmd(d, "configure")
    for x in "bci":
        settle(f"{x} 起来", lambda: "Established" in d(f"show protocols {x}").text)
    snap("不校验")
    d.write(DUT)
    t.cmd(d, "configure")
    for x in "bci":
        settle(f"{x} 起来", lambda: "Established" in d(f"show protocols {x}").text)
    snap("又校验")
    # 单播会话断了:都不通过,回来又通过
    d("disable b")
    snap("邻居停了")
    d("enable b")
    d.wait_proto("b")
    time.sleep(2)
    snap("邻居回来")
    for x in BAD:
        d.write(DUT + x + "\n")
        t.rec("配置:" + x, re.sub(r", expecting .*", "", d("configure check").text.replace(d.dir, "<目录>")))
