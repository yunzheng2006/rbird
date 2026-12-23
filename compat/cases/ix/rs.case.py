"""路由服务器:三个成员加 transit,控制团体、前缀集、RPKI 静态表、默认路由起源、IX 查询命令。

单文件配置(没有 timeformat、无名 direct、rs client、passive、strict bind);无效前缀表去掉了文档保留段。
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import exits, first_feed, growth, link, wait_from  # noqa: E402, F401

COVERS = ["SW-015", "SW-016", "BGP-010", "CFG-011", "CFG-015", "FLT-003", "FLT-023", "BGP-006", "BGP-014", "LOG-006"]
MUTATE = ("(64500, 50, 64502) ~ bgp_large_community", "(64500, 50, 64503) ~ bgp_large_community")

A = 64500
MEM = {64501: 11, 64502: 12, 64503: 13}


def member(asn, k, fam, transit, irr, rpki):
    v4 = fam == "v4"
    p, rs = (f"198.18.0.{k}", "198.18.0.1") if v4 else (f"2001:db8:18::{k}", "2001:db8:18::1")
    n = f"rs{asn}x{k}{fam}"
    imp = f"""    if bad_net() then reject;
    if bgp_path.len = 0 then reject;
    if bgp_path.first != {asn} then reject;
    if bgp_next_hop != {p} then reject;
    if bgp_path ~ [= * 4200000000..4294967294 * =] || bgp_path ~ [= * 23456 * =] || bgp_path ~ [= * 0 * =] then reject;
    bgp_large_community.delete([({A}, 0..49, *), ({A}, 52..800, *)]);
    bgp_large_community.delete([({A}, 804..4294967295, *)]);
""" + (f"    if !(net ~ ALLOW_{asn}_{fam.upper()}) then bgp_large_community.add(({A}, 2790, 2));\n" if irr else "") \
        + (f"    if rov() = ROA_INVALID then {rpki};\n") + f"""    bgp_large_community.add(({A}, 2710, {asn}));
    bgp_large_community.add(({A}, 2711, 1));
    accept;"""
    many = lambda c: f"({A}, {c}, {asn}) ~ bgp_large_community || ({A}, {c}, 0) ~ bgp_large_community"
    pp = "bgp_path.prepend(bgp_path.first); "
    exp = (f"    if source = RTS_STATIC then {{ bgp_next_hop = {rs}; bgp_path.prepend({A}); accept; }}\n" if transit else "") + f"""    if source != RTS_BGP then reject;
    if bgp_large_community ~ [({A}, 2790, *)] then reject;
    if ({A}, 2710, {asn}) ~ bgp_large_community then reject;
""" + (f"    if ({A}, 2721, 1) ~ bgp_large_community then bgp_next_hop = {rs};\n" if transit else f"    if ({A}, 2721, 1) ~ bgp_large_community then reject;\n") + f"""    if ({A}, 50, 0) ~ bgp_large_community || ({A}, 50, {asn}) ~ bgp_large_community then reject;
    if (65120, {A}) ~ bgp_community || (65120, {asn}) ~ bgp_community then reject;
    if bgp_large_community ~ [({A}, 51, *)] && !(({A}, 51, {asn}) ~ bgp_large_community || ({A}, 51, 0) ~ bgp_large_community) then reject;
    if bgp_community ~ [({A}, *)] && !(({A}, {asn}) ~ bgp_community || ({A}, 65000) ~ bgp_community) then reject;
    if {many(803)} then {{ {pp * 3}}}
    else if {many(802)} then {{ {pp * 2}}}
    else if {many(801)} then {pp}
    bgp_large_community.delete([({A}, 0..1999, *)]);
    bgp_community.delete([(65120, *), ({A}, *)]);
    accept;"""
    return f"""filter in_{n} {{
{imp}
}}
filter out_{n} {{
{exp}
}}
protocol bgp {n} {{
    description "AS{asn} Member {asn} port#{k}";
    local {rs} as {A};
    neighbor {p} as {asn};
    rs client;
{"" if asn == 64503 else "    passive on;"}
    strict bind;
    interpret communities off;
    hold time 90;
    error wait time 10, 120;
    {"ipv4" if v4 else "ipv6"} {{
        import limit 100 action disable;
        import filter in_{n};
        export filter out_{n};
    }};
}}
"""


def irr(asn):
    i = asn - 64500
    return f"""define ALLOW_{asn}_V4 = [
    198.51.{100 + i}.0/24{{24,24}},
    203.0.113.0/24{{24,24}}
];
define ALLOW_{asn}_V6 = [
    2001:db8:{i}00::/48{{48,48}}
];
"""


DUT = f"""router id 198.18.0.1;
log syslog all;
log "log" all;
debug protocols {{ states }};

protocol device {{ scan time 10; interface "lan0"; }}
protocol direct {{ ipv4; ipv6; interface "lan0"; }}

define MARTIAN4 = [ 0.0.0.0/8+, 10.0.0.0/8+, 192.88.99.0/24{{25,32}}, 224.0.0.0/4+ ];
define MARTIAN6 = [ ::/8+, fc00::/7+, 3ffe::/16+ ];
define LAN4 = [ 198.18.0.0/24+ ];
define LAN6 = [ 2001:db8:18::/64+ ];
{"".join(irr(m) for m in MEM)}
roa4 table r4;
roa6 table r6;
protocol static roas4 {{ roa4 {{ table r4; }}; route 198.51.101.0/24 max 24 as 64501; route 198.51.102.0/24 max 24 as 65000; route 198.51.103.0/24 max 24 as 65000; }}
protocol static roas6 {{ roa6 {{ table r6; }}; route 2001:db8:100::/48 max 48 as 64501; }}
function rov() -> enum roa {{
    case net.type {{
        NET_IP4: return roa_check(r4, net, bgp_path.last_nonaggregated);
        NET_IP6: return roa_check(r6, net, bgp_path.last_nonaggregated);
    }}
    return ROA_UNKNOWN;
}}
function bad_net() -> bool {{
    case net.type {{
        NET_IP4: return net ~ MARTIAN4 || net ~ LAN4 || net = 0.0.0.0/0 || net.len > 24 || net.len < 8;
        NET_IP6: return net ~ MARTIAN6 || net ~ LAN6 || net = ::/0 || net.len > 48 || net.len < 16;
    }}
    return true;
}}
{"".join(member(m, k, f, m == 64503, m != 64503, "reject" if m == 64502 else f"bgp_large_community.add(({A}, 2790, 3))") for m, k in MEM.items() for f in ("v4", "v6"))}
filter uplink_out {{
    if source != RTS_BGP then reject;
    if bgp_large_community ~ [({A}, 2790, *)] then reject;
    if !(bgp_large_community ~ [({A}, 2710, 64501), ({A}, 2710, 64502)]) then reject;
    bgp_large_community.delete([({A}, 0..1999, *)]);
    bgp_large_community.add(({A}, 2720, 1));
    accept;
}}
filter uplink_in {{
    if net = 0.0.0.0/0 || net = ::/0 then accept;
    if bad_net() then reject;
    bgp_large_community.add(({A}, 2721, 1));
    accept;
}}
protocol bgp uplink {{
    description "transit uplink (main bird on this host)";
    local 127.0.0.1 as {A};
    neighbor 127.0.0.2 as 64510;
    multihop 2;
    strict bind;
    hold time 90;
    ipv4 {{ import filter uplink_in; export filter uplink_out; next hop keep; }};
    ipv6 {{ import filter uplink_in; export filter uplink_out; next hop keep; extended next hop; }};
}}
protocol static dfl4 {{ ipv4; route 0.0.0.0/0 unreachable; }}
protocol static dfl6 {{ ipv6; route ::/0 unreachable; }}
"""


def peer(asn, k):
    """每个成员宣告:自己的合规前缀带各种控制团体、一条不在 IRR 里、一条太长、一条共有。"""
    i = asn - 64500
    com = {
        1: ["bgp_large_community.add((64500, 50, 64502));", "bgp_community.add((65120, 64503));", "bgp_large_community.add((64500, 802, 0)); bgp_large_community.add((64500, 2710, 9)); bgp_large_community.add((64501, 7, 7)); bgp_med = 33;"],
        2: ["bgp_large_community.add((64500, 51, 64503));", "", "bgp_community.add((65535, 65281));"],
        3: ["bgp_large_community.add((64500, 803, 64501));", "bgp_community.add((64500, 64501));", ""],
    }[i]
    return f"""log "log" all;
router id 198.18.0.{k};
protocol device {{}}
protocol static v4 {{ ipv4;
  route 198.51.{100 + i}.0/24 unreachable {{ {com[0]} }};
  route 203.0.113.0/24 unreachable {{ {com[2]} bgp_path.prepend({65100 + i}); }};
  route 198.51.{110 + i}.0/24 unreachable {{ {com[1]} }};
  route 198.51.{120 + i}.0/25 unreachable;
}}
protocol static v6 {{ ipv6; route 2001:db8:{i}00::/48 unreachable {{ {com[0]} }}; route 2001:db8:{i}01::/48 unreachable; }}
protocol bgp rs4 {{ local 198.18.0.{k} as {asn}; neighbor 198.18.0.1 as 64500; enforce first as off; connect delay time 1; error wait time 1, 2; interpret communities off; ipv4 {{ import all; export where source = RTS_STATIC; }}; }}
protocol bgp rs6 {{ local 2001:db8:18::{k} as {asn}; neighbor 2001:db8:18::1 as 64500; enforce first as off; connect delay time 1; error wait time 1, 2; interpret communities off; ipv6 {{ import all; export where source = RTS_STATIC; }}; }}
"""


# 同机的主进程:另一份进程,也绑 179,靠 strict bind 各绑各的地址
MAIN = """log "log" all;
router id 198.18.255.1;
protocol device {}
protocol static v4 { ipv4; route 198.51.150.0/24 unreachable; route 10.9.0.0/16 unreachable; }
protocol static v6 { ipv6; route 2001:db8:900::/48 unreachable; }
protocol bgp ix { local 127.0.0.2 as 64510; neighbor 127.0.0.1 as 64500; multihop 2; strict bind; connect delay time 1; error wait time 1, 2;
  ipv4 { import all; export where source = RTS_STATIC; next hop self; };
  ipv6 { import all; export where source = RTS_STATIC; next hop self; extended next hop; }; }
"""


def run(t):
    import re

    import lab
    r = t.lab.node("rs")
    r.ip("link add lan0 address 02:00:00:00:00:01 type bridge")
    r.up("lan0", "198.18.0.1/24", "2001:db8:18::1/64")
    nodes = {}
    for m, k in MEM.items():
        n = nodes[m] = t.lab.node(f"m{k}")
        r.ip(f"link add p{k} type veth peer name eth0 address 02:00:00:00:00:{k} netns {n.p.pid}")
        r.ip(f"link set p{k} master lan0 up")
        n.up("eth0", f"198.18.0.{k}/24", f"2001:db8:18::{k}/64")
        lab.wait_until("链路本地地址", lambda: "fe80::" in n.sh(["ip", "-6", "addr", "show", "dev", "eth0"]))
    d = t.dut(r, DUT)
    # 默认时间格式:只把数字换成 0,格式照比
    t.rec("成员没来", re.sub(r"\d", "0", d("show protocols").text))
    main = t.peer(r, MAIN, name="main")
    d.wait_proto("uplink")
    wait_from(d, "uplink", "198.51.150.0/24")
    wait_from(d, "uplink", "2001:db8:900::/48")
    ps = {}
    for m, k in MEM.items():
        ps[m] = t.peer(nodes[m], peer(m, k))
        i = m - 64500
        wait_from(d, f"rs{m}x{k}v4", f"198.51.{110 + i}.0/24" if m != 64502 else "203.0.113.0/24")
        wait_from(d, f"rs{m}x{k}v6", f"2001:db8:{i}01::/48")
    t.rec("监听", "\n".join(sorted(x.split()[3] for x in r.sh(["ss", "-Hltn", "sport", "=", ":179"]).splitlines())))
    import time
    time.sleep(3)
    for m, k in MEM.items():
        for f in ("v4", "v6"):
            t.cmd(d, f"show route protocol rs{m}x{k}{f} all")
        t.routes(f"成员 {m} 收到的 v4", ps[m]("show route all protocol rs4").raw)
        t.routes(f"成员 {m} 收到的 v6", ps[m]("show route all protocol rs6").raw)
    t.routes("主进程收到的", main("show route all protocol ix").raw)
    t.cmd(d, "show route protocol uplink all")
    for c in ("show protocols", "show route for 203.0.113.0/24 all", "show route for 198.51.101.7 all", "show route count", "show status"):
        t.cmd(d, c)
    drop = re.compile("messages|elapsed")
    # 首次下发途中导出的累计次数可以不同(CMD-029):遮掉累计,现存条数照比;之后每一步的增量都要一样
    t.times("协议详情", first_feed("\n".join(x for x in d("show protocols all rs64501x11v4").raw.split("\n") if not drop.search(x))))
    growth(t, d, [f"rs{m}x{k}{f}" for m, k in MEM.items() for f in ("v4", "v6")], [
        ("另一个成员撤路由", lambda: (ps[64502]("disable v4"), ps[64502]("disable v6"))),
        ("再宣告", lambda: (ps[64502]("enable v4"), ps[64502]("enable v6"))),
    ])
    t.rec("状态日志", "\n".join(sorted({x.split("> ", 1)[1] for x in d.log().split("\n") if "rs64501x11v4" in x})))
