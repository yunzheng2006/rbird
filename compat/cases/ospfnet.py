"""四个节点的 OSPF 拓扑,v2 与 v3 各一个实例。被测的是 a。

    a ──10── b ──(area 1,广播)── d       a→c 直连 20,经 b 是 10+10:等价多路径
    └──20── c ──10── b
"""
import re

from common import head, link, wait_from

IF = "hello 1; dead 4; retransmit 2;"
SEG = {"ab": (1, "a", "b"), "ac": (2, "a", "c"), "bc": (3, "b", "c"), "bd": (4, "b", "d")}
ID = {"a": 1, "b": 2, "c": 3, "d": 4}
LO4 = {n: f"198.18.255.{i}" for n, i in ID.items()}
LO6 = {n: f"2001:db8:ffff::{i}" for n, i in ID.items()}
EXT = """
protocol static e4 { ipv4; route 198.51.100.0/24 unreachable { ospf_metric1 = 5; }; route 198.51.101.0/24 unreachable { ospf_metric2 = 7; ospf_tag = 9; }; }
protocol static e6 { ipv6; route 2001:db8:100::/48 unreachable { ospf_metric1 = 5; }; route 2001:db8:101::/48 unreachable { ospf_metric2 = 7; }; }
"""
KERN = "".join(f"protocol kernel k{v} {{ kernel table 3100; metric 640; scan time 600; ipv{v} {{ import none; export where source != RTS_DEVICE && source != RTS_STATIC; }}; }}\n" for v in (4, 6))


def ospf(n, ifs, *, exp="none", imp="all", extra="", area1="", stub=True):
    """ifs:{接口: 选项};area1 同格式,放进区域 1。"""
    out = ""
    for v, ver, lo in ((4, "v2", LO4[n] + "/32"), (6, "v3", LO6[n] + "/128")):
        area = lambda d: "".join(f'    interface "{i}" {{ {o if v == 4 else re.sub(r"ptp (netmask|address) yes;", "", o)} {IF if "stub;" not in o else ""} }};\n' for i, o in d.items())
        out += f"protocol ospf {ver} core{v} {{\n  {extra}\n  ipv{v} {{ import {imp}; export {exp}; }};\n  area 0 {{\n"
        out += (f"    stubnet {lo} {{ cost 10; }};\n" if stub else "") + area(ifs) + "  };\n"
        out += (f"  area 1 {{\n{area(area1)}  }};\n" if area1 else "") + "}\n"
    return out


def build(t):
    ns = {n: t.lab.node(n) for n in "abcd"}
    for k, (i, x, y) in SEG.items():
        link(ns[x], ns[y], "to-" + y, "to-" + x, [f"192.0.2.{4 * i + 1}/30", f"2001:db8:{i}::1/64"], [f"192.0.2.{4 * i + 2}/30", f"2001:db8:{i}::2/64"], i)
    for n, node in ns.items():
        node.up("lo", LO4[n] + "/32", LO6[n] + "/128")
    return ns


PTP = "type ptp; cost {};"


def peers(t, ns, bfd="", only="bcd"):
    b = f" bfd {bfd};" if bfd else ""
    bp = 'protocol bfd { interface "*" { min rx interval 100 ms; min tx interval 100 ms; multiplier 3; }; }\n' if bfd else ""
    conf = {
        "b": bp + ospf("b", {"to-a": PTP.format(10) + b, "to-c": PTP.format(10)}, area1={"to-d": "type broadcast; cost 5; priority 9;"}),
        "c": bp + EXT + ospf("c", {"to-a": PTP.format(20) + b, "to-b": PTP.format(10)}, exp="where proto ~ \"e?\""),
        "d": ospf("d", {}, area1={"to-b": "type broadcast; cost 5; priority 1;"}, stub=False).replace("area 0 {\n  };", ""),
    }
    return {n: t.peer(ns[n], head(ID[n]) + conf[n]) for n in only}


def full(d, inst, n):
    return d(f"show ospf neighbors {inst}").text.count("Full/") == n


def settle(t, d, what, f, quiet=6, timeout=60):
    """等 f 成立并且 OSPF 路由在 quiet 秒内没有再变(重发 LSA 有 5 秒的最小间隔)。"""
    import time

    import lab

    def snap():
        return re.sub(r"\d\d:\d\d:\d\d(\.\d+)?", "", "\n".join(sorted(d("show route table all where source ~ [ RTS_OSPF, RTS_OSPF_IA, RTS_OSPF_EXT1, RTS_OSPF_EXT2 ]").text.split("\n"))))

    st = {"last": None, "since": 0}

    def ok():
        now = snap()
        if not f() or now != st["last"]:
            st.update(last=now, since=time.monotonic())
            return False
        return time.monotonic() - st["since"] >= quiet

    lab.wait_until(what, ok, timeout, 0.2)


def lsadb(text):
    """序号、老化时间、校验和随时机变化,只比条目本身与列位置。"""
    out = []
    for ln in text.split("\n"):
        out.append(re.sub(r"(\S+\s+\S+\s+\S+)\s+[0-9a-f]{8}\s+\d+\s+[0-9a-f]{4}$", r"\1", ln))
    return "\n".join(out)


__all__ = ["ospf", "build", "peers", "full", "settle", "lsadb", "PTP", "KERN", "EXT", "LO4", "LO6", "ID", "head", "wait_from"]
