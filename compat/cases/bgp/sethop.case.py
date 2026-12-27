"""本机设的 bgp_next_hop 发出去是什么:设在哪里 × 还有没有别的属性 × 路由有没有网关 × eBGP / iBGP × next hop self / keep / 默认。逐格记成一张表。

有意差异(协调方定):发给 eBGP、没写 self / keep、又不在导出过滤器里设时,官方在"路由没有别的属性"的情况下发设的地址(内部标记漏清),
加一个团体就改发本机 / 网关地址;rbird 一律发后者并在加载时警告。那几格这里不比,由 sethop.only 验。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link, wait_from  # noqa: E402

COVERS = ["BGP-003", "BGP-050"]
MUTATE = ("bgp_next_hop = 203.0.113.77;", "bgp_next_hop = 203.0.113.78;")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
NH = "bgp_next_hop = 203.0.113.77;"
MORE = "bgp_community.add((1, 1));"
# 前缀 → 怎么来的
ROUTES, CONF = {}, "ipv4 table side;\n"
n = 0
for dest, how in (("不可达", "unreachable"), ("有网关", "via 192.0.2.99")):
    for more in ("", MORE):
        tail = f"{dest},{'另有团体' if more else '只有它'}"
        for where in ("静态", "静态(同网段的地址)", "导入过滤器", "pipe 过滤器", "导出过滤器"):
            n += 1
            net = f"198.18.{n}.0/24"
            ROUTES[net] = f"{where},{tail}"
            attr = f"{{ {NH} {more} }}" if where == "静态" else f"{{ bgp_next_hop = 192.0.2.98; {more} }}" if "同网段" in where else f"{{ {more} }}" if more else ""
            imp = f"import filter {{ {NH} accept; }};" if where == "导入过滤器" else ""
            CONF += f"protocol static r{n} {{ ipv4 {{ {'table side;' if where == 'pipe 过滤器' else ''} {imp} }}; route {net} {how} {attr}; }}\n"
    n += 1
    ROUTES[f"198.18.{n}.0/24"] = f"没设,{dest}"
    CONF += f"protocol static r{n} {{ ipv4; route 198.18.{n}.0/24 {how}; }}\n"
OUT = [k for k, v in ROUTES.items() if v.startswith("导出")]
# 内核学来的本来就带着别的属性:导入过滤器里设的,两边应当相同(不在有意差异之内,也不必警告)
ROUTES["198.18.99.0/24"] = "内核学来的,导入过滤器里设"
CONF += f"protocol kernel kl {{ ipv4 {{ import filter {{ {NH} accept; }}; export none; }}; kernel table 3150; learn; scan time 5; }}\n"
CONF += f"protocol pipe pp {{ table side; peer table master4; import none; export filter {{ {NH} accept; }}; }}\n"
CONF += f"filter out {{ if net ~ [ {', '.join(OUT)} ] then {NH} if source = RTS_DEVICE then reject; accept; }}\n"
SESS = [(w, asn, f"{o}") for w, asn in (("eBGP", 64501), ("iBGP", 64500)) for o in ("", "next hop self;", "next hop keep;")] + [("eBGP 多跳", 64501, ""), ("iBGP 单跳", 64500, "")]
PEER = ""
for i, (w, asn, o) in enumerate(SESS):
    hop = {"eBGP 多跳": "multihop;", "iBGP 单跳": "direct;"}.get(w, "")
    CONF += f"protocol bgp b{i} {{ local 192.0.2.{10 + i} as 64500; neighbor 192.0.2.{30 + i} as {asn}; {hop} {T} ipv4 {{ import filter {{ if net = 203.0.115.0/24 then {{ {NH} }} accept; }}; export filter out; {o} }}; }}\n"
    # 用递归网关:下一跳到不了也照样留在表里,看得见收到的是什么
    PEER += f"ipv4 table t{i};\nprotocol bgp x{i} {{ local 192.0.2.{30 + i} as {asn}; neighbor 192.0.2.{10 + i} as 64500; {hop} {T} ipv4 {{ table t{i}; import all; export {'where proto = "s"' if i == 6 else 'none'}; gateway recursive; igp table master4; }}; }}\n"
PEER += "protocol static s { ipv4 { table t6; }; route 203.0.114.0/24 unreachable; route 203.0.115.0/24 unreachable; }\n"
ROUTES["203.0.114.0/24"], ROUTES["203.0.115.0/24"] = "eBGP 收来的", "eBGP 收来的,导入过滤器里改过"


def odd(kind, opt, how):
    """有意差异的那几格。"""
    return kind.startswith("eBGP") and not opt and "只有它" in how and not how.startswith("导出")


def received(p, i):
    got, net = {}, None
    for x in p(f"show route table t{i} protocol x{i} all").text.split("\n"):
        net = m[1] if (m := re.match(r"(\d\S*/\d+) ", x)) else net
        if m := re.search(r"BGP\.next_hop: (.*)", x):
            got[net] = m[1]
    return got


def run(t):
    a, b = t.lab.node("a"), t.lab.node("b")
    ips = lambda k: [f"192.0.2.{k + i}/24" for i in range(len(SESS))]
    link(a, b, "eth0", "eth0", ips(10), ips(30))
    a.ip("route add 198.18.99.0/24 via 192.0.2.99 table 3150 proto 99")
    d, p = t.dut(a, head(1) + "protocol direct { ipv4; }\n" + CONF), t.peer(b, head(2) + "protocol direct { ipv4; }\n" + PEER)
    for i in range(len(SESS)):
        d.wait_proto(f"b{i}")

    def table(w):
        time.sleep(3)
        for i, (kind, _, o) in enumerate(SESS):
            got = received(p, i)
            if len(got) < 10:
                raise AssertionError(f"{kind} {o}:只收到 {got}")
            t.rec(f"{w}:{kind},{o or '默认'}", "\n".join(f"{v}({k}):{'有意差异' if odd(kind, o, v) else got.get(k, '没收到')}" for k, v in ROUTES.items()))

    table("开始")
    for i in range(len(SESS)):
        p(f"restart x{i}")
    time.sleep(1)
    for i in range(len(SESS)):
        d.wait_proto(f"b{i}")
    table("会话重建后")
