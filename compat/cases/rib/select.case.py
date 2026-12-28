"""选路次序:每一步一个前缀,八条会话送来只差那一步的路由;再看撤掉最优后谁顶上。路由更新、相同路由忽略、导出从接受变拒绝、无效前缀。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link, wait_from  # noqa: E402

EMPTY_OK = {
    "对端原样重发:计数增量": "重发的都该计入“忽略”,拒绝、过滤、接受和撤销各栏就该是 0;收到、忽略两栏是 6",
}
COVERS = ["BGP-024", "RIB-003", "RIB-007", "FLT-021", "FLT-026"]
MUTATE = ("med metric off;", "med metric on;")
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
# 会话名、对端 AS、对端 router id、对端地址末位
PEERS = [("e1", 64501, 21, 6), ("e2", 64502, 22, 10), ("e3", 64501, 20, 14), ("i1", 64500, 24, 18), ("i2", 64500, 23, 22)]
# 前缀 → 各会话送来时带的改动
ROUTES = {
    "198.18.1.0/24": {"e1": "bgp_local_pref = 100;", "e2": "bgp_community.add((64500, 200));", "i1": "bgp_local_pref = 150;"},
    "198.18.2.0/24": {"e1": "bgp_path.prepend(65001);", "e2": "", "e3": "bgp_path.prepend(65001); bgp_path.prepend(65001);"},
    "198.18.3.0/24": {"e1": "bgp_origin = ORIGIN_INCOMPLETE;", "e2": "bgp_origin = ORIGIN_EGP;", "e3": "bgp_origin = ORIGIN_IGP;"},
    "198.18.4.0/24": {"e1": "bgp_med = 50;", "e3": "bgp_med = 40;", "e2": "bgp_med = 10;"},
    "198.18.5.0/24": {"e1": "bgp_med = 50;", "e3": ""},
    "198.18.6.0/24": {"e2": "", "i1": "bgp_path.prepend(65002);", "i2": "bgp_path.prepend(65002);"},
    "198.18.7.0/24": {"i1": "", "i2": ""},
    "198.18.8.0/24": {"e1": "", "e2": "", "e3": ""},
    "198.18.9.0/24": {"i1": "bgp_next_hop = 203.0.113.99;", "i2": ""},
}


def run(t):
    import lab

    a = t.lab.node("a")
    n, ps = {}, {}
    conf = head(1) + """protocol direct { ipv4; }
protocol static igp { ipv4; route 198.18.200.1/32 via 192.0.2.18 { igp_metric = 20; }; route 198.18.200.2/32 via 192.0.2.22 { igp_metric = 30; }; }
filter imp { if (64500, 200) ~ bgp_community then bgp_local_pref = 200; accept; }
"""
    for k, (name, asn, rid, h) in enumerate(PEERS):
        n[name] = t.lab.node(name)
        link(a, n[name], f"to{k}", "eth0", [f"192.0.2.{h - 1}/30"], [f"192.0.2.{h}/30"], k + 1)
        conf += f"protocol bgp {name} {{ local 192.0.2.{h - 1} as 64500; neighbor 192.0.2.{h} as {asn}; {T} med metric off; ipv4 {{ import filter imp; export none; }}; }}\n"
    # 看我方送出去的样子:重复的团体、过滤器里改下一跳
    obs = t.lab.node("o")
    link(a, obs, "to9", "eth0", ["192.0.2.41/30"], ["192.0.2.42/30"], 9)
    out = """filter exp {
  if source != RTS_STATIC || proto = "igp" then reject;
  if net = 198.18.101.0/24 then bgp_next_hop = 192.0.2.43;
  bgp_community.add((9, 9)); bgp_community.add((1, 1)); bgp_community.add((9, 9)); bgp_community.add((5, 5));
  bgp_large_community.add((3, 3, 3)); bgp_large_community.add((1, 2, 3)); bgp_large_community.add((3, 3, 3));
  if bgp_next_hop = 192.0.2.43 then bgp_med = 1; else bgp_med = 2;
  accept; }
protocol static own { ipv4; route 198.18.100.0/24 unreachable; route 198.18.101.0/24 unreachable; }
""" + f"protocol bgp obs {{ local 192.0.2.41 as 64500; neighbor 192.0.2.42 as 64509; {T} ipv4 {{ import none; export filter exp; next hop self; }}; }}\n"
    d = t.dut(a, conf + out)
    for name, asn, rid, h in PEERS:
        st = "".join(f"route {p} unreachable {{ {x[name]} }};\n" for p, x in ROUTES.items() if name in x)
        nh = "" if name[0] == "e" else f"if bgp_next_hop.type = NET_IP4 then accept;"
        ps[name] = t.peer(n[name], head(rid) + f"protocol static s {{ ipv4; {st} }}\nprotocol bgp x {{ local 192.0.2.{h} as {asn}; neighbor 192.0.2.{h - 1} as 64500; {T} "
                          + f"ipv4 {{ import all; export filter {{ if source != RTS_STATIC then reject; accept; }}; {'next hop self;' if name[0] == 'e' else ''} }}; }}\n")
        # 逐个起,让先后固定
        lab.wait_until(name, lambda: "Established" in d(f"show protocols {name}").text, 30)
        time.sleep(1)
    po = t.peer(obs, head(30) + f"protocol bgp x {{ local 192.0.2.42 as 64509; neighbor 192.0.2.41 as 64500; {T} ipv4 {{ import all; export none; }}; }}\n")
    wait_from(po, "x", "198.18.101.0/24")

    def snap(w):
        time.sleep(1)
        t.routes(w, "\n".join(d(f"show route {p}").raw for p in ROUTES))

    snap("全部到齐")
    t.routes("属性", d("show route 198.18.4.0/24 all").raw)
    for name in ("e3", "i2", "e2"):
        ps[name]("disable x")
        lab.wait_until("断", lambda: "Established" not in d(f"show protocols {name}").text)
        snap(f"再少 {name}")
    for name in ("e2", "i2", "e3"):
        ps[name]("enable x")
        lab.wait_until("回来", lambda: "Established" in d(f"show protocols {name}").text, 30)
        time.sleep(1)
    snap("都回来")
    # 我方送出去的
    t.routes("送出去的", po("show route all").raw)
    d.write(conf + out.replace("if source != RTS_STATIC ||", "if net = 198.18.100.0/24 || source != RTS_STATIC ||"))
    d("configure")
    lab.wait_until("改成拒绝后撤掉", lambda: po("show route 198.18.100.0/24").code == 8001, 10)
    t.routes("改成拒绝后", po("show route").raw)
    # 相同的更新计入 ignored,不同的替换
    stat = lambda: [x.split()[2:] for x in d("show protocols all e1").text.split("\n") if "Import updates" in x or "Import withdraws" in x]
    st0 = stat()
    ps["e1"]("reload out x")
    time.sleep(1.5)
    t.rec("对端原样重发:计数增量", [[int(y) - int(x) if y.isdigit() else y for x, y in zip(p, q)] for p, q in zip(st0, stat())])
    snap("重发之后")
