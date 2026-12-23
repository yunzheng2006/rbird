"""条件宣告的步骤(v4 与 v6 共用)。

    d(被测)── r1 r3 r5 三个锚点、r4 普通内部节点(OSPF)、up 上游(eBGP);d 与 r1 另有 iBGP
"撤 / 发"以上游日志里收到的更新为准。
"""
import re

from common import head, link
from ospfnet import settle

SEG = {"up": 9, "r1": 1, "r3": 3, "r4": 4, "r5": 5}
OSPFIF = "type ptp; cost 100; hello 1; dead 4; retransmit 2;"


class V:
    def __init__(self, v):
        self.v, self.ver = v, {4: "v2", 6: "v3"}[v]
        self.bits = {4: 32, 6: 128}[v]
        self.nets = ["203.0.112.0/22", "203.0.114.0/23"] if v == 4 else ["2001:db8:e250::/44", "2001:db8:e250::/45"]
        self.default = "0.0.0.0/0" if v == 4 else "::/0"

    def lo(self, i):
        return f"198.18.255.{i}" if self.v == 4 else f"2001:db8:ffff::{i}"

    def addr(self, k, side):
        return f"192.0.2.{4 * k + side}" if self.v == 4 else f"2001:db8:{k}::{side}"

    def plen(self):
        return 30 if self.v == 4 else 64

    def sentinel(self, k):
        return f"192.0.2.0/{32 - k}" if self.v == 4 else f"2001:db8::/{128 - k}"


def block(x):
    v, src = x.v, "source ~ [ RTS_OSPF, RTS_OSPF_IA, RTS_OSPF_EXT1, RTS_OSPF_EXT2 ]"
    hosts = lambda ids: ", ".join(f"{x.lo(i)}/{x.bits}" for i in ids)
    out = f"define COND_COUNT{v} = 4;\n" + "".join(f"ipv{v} table {n}{v};\n" for n in ("cond", "condgate", "condprobe", "condany"))
    out += f"""protocol pipe cond_pipe{v} {{ table master{v}; peer table cond{v}; import none; export where net ~ [ {hosts((1, 3, 4, 5))} ] && {src}; }}
protocol pipe cond_gate{v} {{ table cond{v}; peer table condgate{v}; import none; export where net ~ [ {hosts((1, 3, 5))} ]; }}
"""
    for k, i in enumerate((1, 3, 5)):
        out += f"protocol static condprobe{v}_{k + 1} {{ igp table condgate{v}; ipv{v} {{ table condprobe{v}; }}; route {x.sentinel(k)} recursive {x.lo(i)}; }}\n"
    out += f"protocol pipe cond_any{v} {{ table condprobe{v}; peer table condany{v}; import none; export where dest = RTD_UNICAST; }}\n"
    for k, n in enumerate(x.nets):
        out += f"protocol static cond{v}_{k + 1} {{ igp table condany{v}; ipv{v}; route {n} recursive {x.sentinel(0).split('/')[0]}; }}\n"
    return out


def old_block(x):
    """反例:同一前缀每个锚点一条递归静态路由。首条变 unreachable 后仍是最优。"""
    v = x.v
    out = block(x).split(f"ipv{v} table condprobe{v};")[0]
    out += f"protocol pipe cond_pipe{v} {{ table master{v}; peer table cond{v}; import none; export where net ~ [ {', '.join(f'{x.lo(i)}/{x.bits}' for i in (1, 3, 4, 5))} ] && source ~ [ RTS_OSPF, RTS_OSPF_IA ]; }}\n"
    out += f"protocol pipe cond_gate{v} {{ table cond{v}; peer table condgate{v}; import none; export where net ~ [ {', '.join(f'{x.lo(i)}/{x.bits}' for i in (1, 3, 5))} ]; }}\n"
    for k, n in enumerate(x.nets):
        for j, i in enumerate((1, 3, 5)):
            out += f"protocol static cond{v}_{k + 1}_{j + 1} {{ igp table condgate{v}; ipv{v}; route {n} recursive {x.lo(i)}; }}\n"
    return out


T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"


def dut(x, blk):
    v = x.v
    ifs = "".join(f' interface "to-r{i}" {{ {OSPFIF} }};' for i in (1, 3, 4, 5))
    pins = "".join(f" route {x.lo(i)}/{x.bits} via {x.addr(i, 2)};" for i in (1, 3, 4, 5))
    return head(2) + f"""
debug protocols {{ states }};
protocol direct {{ ipv{v}; interface "to-*"; }}
protocol static fallback {{ ipv{v} {{ preference 135; }};{pins} }}
protocol static dflt {{ ipv{v}; route {x.default} via {x.addr(9, 2)}; }}
protocol ospf {x.ver} core{v} {{ ipv{v} {{ import all; export none; }}; area 0 {{ stubnet {x.lo(2)}/{x.bits} {{ cost 10; }};{ifs} }}; }}
{blk}
protocol kernel k {{ kernel table 3100; metric 640; scan time 600; ipv{v} {{ import none; export filter {{
  if proto ~ "cond*" then dest = RTD_UNREACHABLE;
  if net ~ [ {", ".join(x.nets)} ] then accept;
  reject; }}; }}; }}
filter up_out {{
    if proto ~ "cond*" && dest != RTD_UNICAST then reject;
    if net ~ [ {x.nets[0]}+ ] then accept;
    reject;
}}
protocol bgp up {{ local {x.addr(9, 1)} as 64500; neighbor {x.addr(9, 2)} as 64501; {T} ipv{v} {{ import none; export filter up_out; next hop self; }}; }}
protocol bgp int_r1 {{ local {x.addr(1, 1)} as 64500; neighbor {x.addr(1, 2)} as 64500; {T} ipv{v} {{ import none; export where net ~ [ {x.nets[0]}+ ]; next hop self; }}; }}
"""


def steps(t, v):
    import time

    import lab
    x = V(v)
    d_ = t.lab.node("d")
    n = {k: t.lab.node(k) for k in SEG}
    for k, i in SEG.items():
        link(d_, n[k], "to-" + k, "eth0", [f"{x.addr(i, 1)}/{x.plen()}"], [f"{x.addr(i, 2)}/{x.plen()}"], i)
    p = {"up": t.peer(n["up"], head(9) + f"debug protocols {{ routes }};\nprotocol bgp c_d {{ local {x.addr(9, 2)} as 64501; neighbor {x.addr(9, 1)} as 64500; {T} ipv{v} {{ import all; export none; }}; }}\n")}
    for i in (1, 3, 4, 5):
        c = head(i) + f'protocol ospf {x.ver} o {{ ipv{v} {{ import all; export none; }}; area 0 {{ stubnet {x.lo(i)}/{x.bits} {{ cost 10; }}; interface "eth0" {{ {OSPFIF} }}; }}; }}\n'
        if i == 1:
            c += f"protocol bgp c_int {{ local {x.addr(1, 2)} as 64500; neighbor {x.addr(1, 1)} as 64500; {T} ipv{v} {{ import all; export none; }}; }}\n"
        p[f"r{i}"] = t.peer(n[f"r{i}"], c)
    d = t.dut(d_, dut(x, block(x)))
    ours = re.compile("|".join(re.escape(q) + " " for q in x.nets))
    at_up = lambda: len(ours.findall(p["up"](f"show route table master{v}").text))
    at_ibgp = lambda: len(ours.findall(p["r1"]("show route protocol c_int").text))

    def seen():
        txt = d(f"show route table cond{v}").text
        return [i for i in (1, 3, 4, 5) if f"{x.lo(i)}/{x.bits} " in txt]

    pos = [0]

    def stable(what, reach, ups):
        settle(t, d, f"{what}:可达 {reach}、上游 {ups} 条", lambda: seen() == reach and at_up() == ups)

    def events():
        new, pos[0] = p["up"].log()[pos[0]:], len(p["up"].log())
        return new.count("c_d." + f"ipv{v} > removed"), new.count("c_d." + f"ipv{v} > added")

    def verdict(what, wd, ann, ups, exact=True):
        w, a = events()
        # 先对预期值,再给两边比
        ok = (wd is None or w == wd) and (ann is None or a == ann) and at_up() == ups and at_ibgp() == 2
        if not ok:
            raise AssertionError(f"{what}:撤 {w}(期望 {wd})、发 {a}(期望 {ann})、上游 {at_up()}(期望 {ups})、iBGP {at_ibgp()}(期望 2)")
        t.rec(what, (w, a, at_up(), at_ibgp()) if exact else (w - a, at_up(), at_ibgp()))

    sw = lambda on, *ids: [p[f"r{i}"](("enable" if on else "disable") + " o") for i in ids]
    every = [1, 3, 4, 5]
    stable("起始", every, 2)
    events()
    t.routes("起始:全部表", d("show route table all").raw)
    t.rec("起始:内核", d_.routes(3100))
    for cut in ((1,), (3,), (5,), (1, 3)):
        sw(False, *cut)
        stable(f"断 {cut}", [i for i in every if i not in cut], 2)
        sw(True, *cut)
        stable(f"恢复 {cut}", every, 2)
        verdict(f"只断 {cut}:上游不得看到撤销", 0, 0, 2)
    for _ in range(3):
        sw(False, 1)
        lab.wait_until("r1 掉", lambda: 1 not in seen(), 15)
        sw(True, 1)
        lab.wait_until("r1 回", lambda: 1 in seen(), 30)
    stable("抖动后", every, 2)
    verdict("首锚点抖动", 0, 0, 2)
    sw(False, 1, 3, 5)
    stable("锚点全断", [4], 0)
    verdict("锚点全断:撤", 2, 0, 0)
    t.routes("锚点全断:全部表", d(f"show route table all where proto ~ \"cond*\"").raw)
    t.rec("锚点全断:内核仍是 unreachable", d_.routes(3100))
    sw(True, 1, 3, 5)
    stable("锚点恢复", every, 2)
    verdict("锚点恢复:重发(OSPF 重启的假恢复会多带来几轮)", None, None, 2, exact=False)
    t.cmd(d, f"disable cond_gate{v}")
    stable("关开关", every, 0)
    verdict("关开关:撤,iBGP 照发", 2, 0, 0)
    sw(False, 1, 3, 5)
    stable("开关关着断锚点", [4], 0)
    sw(True, 1, 3, 5)
    stable("开关关着锚点恢复", every, 0)
    verdict("开关关着时锚点重启:不得重发", 0, 0, 0)
    t.rec("重载", d("configure").text.replace(d.dir, "<目录>"))
    t.cmd(d, f"show protocols cond_gate{v}")
    d(f"disable cond_gate{v}")
    stable("重载后再关上", every, 0)
    verdict("重载会重新打开开关,再关上后停在撤回状态", None, None, 0, exact=False)
    t.cmd(d, f"enable cond_gate{v}")
    stable("开开关", every, 2)
    verdict("开开关:重发", 0, 2, 2)
    # 反例
    d.write(dut(x, old_block(x)))
    d("configure")
    stable("旧写法", every, 2)
    events()
    sw(False, 1)
    stable("旧写法断首锚点", [3, 4, 5], 0)
    verdict("反例:旧写法只断首锚点就误撤", 2, 0, 0)
    t.routes("反例:最优是 unreachable", d(f"show route {x.nets[0]}").raw)
