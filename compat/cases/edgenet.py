"""一台边缘节点的整套配置:两条上游、一个对等、一个客户、两台内部节点(反射)、OSPF v2/v3 加 BFD、RPKI、四张内核表。

配置拆成多个文件 include。策略的分支按实际会遇到的情形设计:自己的前缀、内部服务、客户、按标记加长路径、按标记拒绝、ROA。
"""
import itertools
import os

from common import head, link

A = 64500
T = "hold time 30; connect delay time 1; connect retry time 2; error wait time 1, 4;"
# 名字: (AS, 我方地址, 对端地址, 第几条线)
EXT = {"up1": (64511, 1), "up2": (64512, 2), "peer": (64513, 3), "cust": (64520, 4)}
INT = {"r1": (11, 5), "r2": (12, 6)}
OWN4, OWN6 = "198.18.80.0/22", "2001:db8:80::/44"

DEFINE = f"""define ME = {A};
define NODE = 7;
define MART4 = [ 0.0.0.0/8+, 10.0.0.0/8+, 127.0.0.0/8+, 172.16.0.0/12+, 192.168.0.0/16+, 224.0.0.0/3+ ];
define MART6 = [ ::/8+, fc00::/7+, fe80::/10+, ff00::/8+ ];
define OWN4 = [ {OWN4}+ ];
define OWN6 = [ {OWN6}+ ];
define INNER4 = [ 198.18.83.0/24{{24,32}} ];
define INNER6 = [ 2001:db8:83::/48{{48,128}} ];
define HOSTS4 = [ 198.18.83.0/24{{32,32}} ];
define HOSTS6 = [ 2001:db8:83::/48{{128,128}} ];
define FAR4 = [ 198.18.82.0/24 ];
define FAR6 = [ 2001:db8:82::/48 ];
define CUST_AS4 = [
{chr(10).join(f"  198.18.{i}.0/24{{24,24}}," for i in range(96, 126))}
  198.18.126.0/23{{23,24}}
];
"""
FUNC = """function longer() -> bool { case net.type { NET_IP4: return net.len > 24; NET_IP6: return net.len > 48; } return false; }
function shorter() -> bool { case net.type { NET_IP4: return net.len < 8; NET_IP6: return net.len < 16; } return false; }
function dfl() -> bool { case net.type { NET_IP4: return net ~ [ 0.0.0.0/0 ]; NET_IP6: return net ~ [ ::/0 ]; } return false; }
function mart() -> bool { case net.type { NET_IP4: return net ~ MART4; NET_IP6: return net ~ MART6; } return false; }
function ours() -> bool { case net.type { NET_IP4: return net ~ OWN4; NET_IP6: return net ~ OWN6; } return false; }
function inner() -> bool { case net.type { NET_IP4: return net ~ INNER4; NET_IP6: return net ~ INNER6; } return false; }
function popular() -> bool { case net.type { NET_IP4: return net ~ [ 198.18.81.0/24 ]; NET_IP6: return net ~ [ 2001:db8:81::/48 ]; } return false; }
function agg_len() -> bool { case net.type { NET_IP4: return net.len <= 24; NET_IP6: return net.len <= 48; } return false; }
function own_as() -> bool { return bgp_path ~ [= * ME * =]; }
function sane() { if mart() || dfl() || longer() || shorter() then reject; }
function has(int a; int b) -> bool { return (ME, a, b) ~ bgp_large_community; }
function origin_mark(int n) { bgp_large_community.add((ME, 61, n)); }
function here() -> bool { return has(66, NODE); }
function to_up_ok() -> bool { if here() then { if has(65, 11) then return false; return true; } if has(65, 21) then return false; return true; }
function to_int_ok() -> bool { if here() then { if has(65, 21) && has(65, 22) then return false; return true; } return true; }
function scrub_ext() { bgp_large_community.delete([(ME, 61, *), (ME, 65, *), (ME, 66, *), (ME, 67, *), (ME, 60, 31..33)]); }
function scrub_in() { bgp_large_community.delete([(ME, *, *)]); bgp_community.delete([(64999, *)]); }
function pad(int up) {
  if has(60, 1) then { bgp_path.prepend(ME); }
  if has(60, 2) then { bgp_path.prepend(ME); bgp_path.prepend(ME); }
  if up > 0 then { if has(60, 11) then { bgp_path.prepend(ME); bgp_path.prepend(ME); bgp_path.prepend(ME); } }
}
function nh_me() { case net.type { NET_IP4: bgp_next_hop = 198.18.255.7; NET_IP6: bgp_next_hop = 2001:db8:ffff::7; } }
function lower(int n) { if bgp_local_pref > n then bgp_local_pref = bgp_local_pref - n; else bgp_local_pref = 1; }
"""
ROV = """roa4 table r4;
roa6 table r6;
%s
function rov() -> enum roa { case net.type { NET_IP4: return roa_check(r4, net, bgp_path.last_nonaggregated); NET_IP6: return roa_check(r6, net, bgp_path.last_nonaggregated); } return ROA_UNKNOWN; }
"""
RPKI = 'protocol rpki rtr { roa4 { table r4; }; roa6 { table r6; }; remote "192.0.2.6" port 8282; retry 2; refresh 900; expire 172800; }'


def imp(name, pref, kind):
    cust = 'if net.type = NET_IP4 && !(net ~ CUST_AS4) then reject; if bgp_path.first != %d then reject; bgp_large_community.add((ME, 60, 100)); bgp_large_community.add((ME, 66, NODE));' % EXT[name][0]
    return f"""filter in_{name} {{
  if own_as() then {{ case net.type {{ NET_IP4: if net ~ FAR4 then accept; NET_IP6: if net ~ FAR6 then accept; }} reject; }}
  sane();
  if ours() then reject;
  if rov() = ROA_INVALID then reject;
  scrub_in();
  {cust if kind == 3 else ""}
  bgp_local_pref = {pref};
  if bgp_path.len > 4 then lower(10);
  bgp_large_community.add((ME, 67, {kind}));
  origin_mark(NODE);
  accept;
}}
"""


def exp(name, up):
    asn = EXT[name][0]
    pad_net = "if popular() then { bgp_path.prepend(ME); bgp_path.prepend(ME); }" if name == "up1" else ""
    return f"""filter out_{name} {{
  if mart() || dfl() || shorter() then reject;
  if has(64, {asn}) then reject;
  if ours() then {{
    if source = RTS_DEVICE && !agg_len() then reject;
    if source != RTS_STATIC && source != RTS_BGP && source != RTS_DEVICE then reject;
    if longer() then reject;
    if source = RTS_BGP then {{ if has(65, 21) then reject; {pad_net} pad({up}); scrub_ext(); accept; }}
    {pad_net} pad({up}); scrub_ext(); accept;
  }}
  sane();
  if has(60, 100) then {{ if !to_up_ok() then reject; pad({up}); scrub_ext(); accept; }}
  {"if source = RTS_BGP then { scrub_ext(); accept; }" if name == "cust" else ""}
  reject;
}}
"""


def ses(name):
    asn, k = EXT[name]
    lo = name == "up1"  # 一条走环回地址、多跳、带密码
    out = ""
    for v, me, him in ((4, f"192.0.2.{4 * k + 1}", f"192.0.2.{4 * k + 2}"), (6, f"2001:db8:{k}::1", f"2001:db8:{k}::2")):
        opt = 'multihop 2; password "secret"; allow local as 1;' if lo else "graceful restart on;" if name == "up2" else ""
        lim = "import limit 5000 action restart; receive limit 9000 action disable;"
        out += f"""protocol bgp {name}_v{v} {{ description "AS{asn} v{v}"; local as ME; neighbor {him} as {asn}; source address {me}; {opt} {T}
  ipv{v} {{ import filter in_{name}; export filter out_{name}; next hop self; {lim} }}; }}
"""
    return imp(name, {"up1": 180, "up2": 170, "peer": 280, "cust": 380}[name], {"up1": 1, "up2": 1, "peer": 2, "cust": 3}[name]) + exp(name, int(name.startswith("up"))) + out


def ibgp(name):
    n, _ = INT[name]
    rr = "rr client;" if name == "r2" else ""
    out = f"""filter in_{name} {{
  if inner() || has(68, 1) then accept;
  if has(60, 100) then {{ sane(); if own_as() then reject; lower(50); if bgp_local_pref > 399 then bgp_local_pref = 399; accept; }}
  sane();
  if own_as() then reject;
  if ours() then {{ lower(50); accept; }}
  if has(67, 2) then {{ lower(50); if bgp_local_pref > 299 then bgp_local_pref = 299; if !has(69, 9) then bgp_local_pref = 150; accept; }}
  if has(67, 1) then {{ lower(50); accept; }}
  reject;
}}
filter out_{name} {{
  if proto ~ "pin_*" then reject;
  if inner() || has(68, 1) then {{
    if source != RTS_STATIC && source != RTS_BGP && source != RTS_DEVICE then reject;
    if source != RTS_BGP then nh_me();
    bgp_large_community.add((ME, 68, 1)); origin_mark(NODE); accept;
  }}
  if source = RTS_BGP && (ME, 61, {n}) ~ bgp_large_community then reject;
  if has(60, 100) then {{ sane(); if source != RTS_BGP then reject; if !to_int_ok() then reject; nh_me(); accept; }}
  if mart() || dfl() || shorter() then reject;
  if ours() then {{
    if source = RTS_DEVICE && !agg_len() then reject;
    if source != RTS_STATIC && source != RTS_BGP && source != RTS_DEVICE then reject;
    if source != RTS_BGP then {{ nh_me(); if net ~ FAR4 then bgp_large_community.add((ME, 65, 21)); }}
    origin_mark(NODE); accept;
  }}
  sane();
  if source = RTS_BGP && (has(67, 1) || has(67, 2)) then {{ nh_me(); accept; }}
  reject;
}}
"""
    for v, me, him in ((4, "198.18.255.7", f"198.18.255.{n}"), (6, "2001:db8:ffff::7", f"2001:db8:ffff::{n}")):
        out += f"""protocol bgp {name}_v{v} {{ local {me} as ME; neighbor {him} as ME; multihop; {rr} graceful restart on; {T}
  ipv{v} {{ import filter in_{name}; export filter out_{name}; next hop keep; }}; }}
"""
    return out


def base(rpki=True):
    out = 'log "log" all;\ntimeformat base iso long;\ntimeformat log iso long;\ntimeformat protocol iso long;\ntimeformat route iso long;\n'
    out += "ipv4 table master4;\nipv6 table master6;\n" + "".join(f"ipv{v} table {t}{v};\n" for t in ("side", "exits") for v in (4, 6))
    main = out + 'include "node.conf";\ninclude "define.conf";\ninclude "function.conf";\ninclude "rov.conf";\ninclude "protocols/*.conf";\ninclude "sessions/*.conf";\n'
    f = {"node.conf": "router id 198.18.255.7;\n", "define.conf": DEFINE, "function.conf": FUNC, "rov.conf": ROV % (RPKI if rpki else ""), "sessions/00-empty.conf": "# 占位\n"}
    f["protocols/device.conf"] = "protocol device { scan time 10; }\n"
    f["protocols/direct.conf"] = """protocol direct near { ipv4; ipv6; interface "eth*", "svc*", "dum*", "lo"; }
protocol direct tunnels { ipv4; ipv6; interface "tun*"; }
"""
    f["protocols/fast.conf"] = "protocol bfd fast { interface \"tun*\" { min rx interval 300 ms; min tx interval 300 ms; multiplier 5; }; }\n"
    o = ""
    for ver, v, lo in (("v2", 4, "198.18.255.7/32"), ("v3", 6, "2001:db8:ffff::7/128")):
        ptp = "ptp netmask yes; ptp address yes;" if v == 4 else ""
        o += f"""protocol ospf {ver} core{v} {{
  ipv{v} {{ import filter {{ if net ~ [ {"203.0.113.0/24+" if v == 4 else "2001:db8:dead::/48+"} ] then reject; accept; }};
    export filter {{ if source = RTS_DEVICE && ifname ~ "svc*" && net ~ HOSTS{v} then {{ ospf_metric1 = 10; accept; }} reject; }}; }};
  area 0 {{ stubnet {lo} {{ cost 1; }};
    interface "tun0" {{ type ptp; cost 100; hello 2; dead 8; bfd yes; {ptp} }};
    interface "tun1" {{ type ptp; cost 250; hello 2; dead 8; bfd yes; {ptp} }}; }}; }}
"""
    f["protocols/core.conf"] = o
    f["protocols/static.conf"] = f"""protocol static ann4 {{ ipv4 {{ export all; }}; route {OWN4} reject; route 198.18.81.0/24 reject {{ bgp_large_community.add((ME, 60, 1)); }}; route 198.18.82.0/24 reject; }}
protocol static ann6 {{ ipv6 {{ export all; }}; route {OWN6} reject; route 2001:db8:81::/48 reject {{ bgp_large_community.add((ME, 60, 11)); bgp_large_community.add((ME, 64, 64513)); }}; }}
protocol static node4 {{ ipv4; route 198.18.83.40/32 via "dum0"; route 198.18.83.41/32 reject; route 198.18.80.128/25 via 192.0.2.18 {{ krt_prefsrc = 198.18.255.7; }}; }}
protocol static node6 {{ ipv6; route 2001:db8:83::40/128 via "dum0"; route 2001:db8:83::41/128 reject; }}
"""
    f["protocols/pin.conf"] = """protocol static pin_v4 { ipv4 { preference 245; }; route 192.0.2.6/32 via "eth1"; route 203.0.113.7/32 via 192.0.2.10%eth2 onlink; route 192.0.2.20/30 via "tun0"; }
protocol static pin_v6 { ipv6 { preference 245; }; route 2001:db8:dead::7/128 via fe80::9%eth2 onlink; }
protocol static fallback4 { ipv4 { preference 135; }; route 198.18.255.11/32 via 192.0.2.22; route 198.18.255.12/32 via 192.0.2.22; }
protocol static fallback6 { ipv6 { preference 135; }; route 2001:db8:ffff::11/128 via 2001:db8:5::2; route 2001:db8:ffff::12/128 via 2001:db8:5::2; }
"""
    k = ""
    for v, lo in ((4, "198.18.255.7"), (6, "2001:db8:ffff::7")):
        z = "0.0.0.0/0" if v == 4 else "::/0"
        k += f"""protocol static exit{v} {{ ipv{v} {{ table exits{v}; }}; igp table master{v}; route {z} recursive {"192.0.2.6" if v == 4 else "2001:db8:1::2"}; }}
protocol pipe side_pipe{v} {{ table master{v}; peer table side{v}; import none; export where proto ~ "pin_*" || (source ~ [ RTS_OSPF, RTS_OSPF_EXT1 ] && net ~ HOSTS{v}); }}
protocol kernel main{v} {{ kernel table 3100; scan time 60; metric 640; ipv{v} {{ import none; export filter {{
  if proto = "hold_v4" || proto = "hold_v6" then reject;
  if net ~ [ {z} ] then reject;
  if proto = "pin_v{v}" then {{ unset(krt_prefsrc); accept; }}
  if inner() then {{ if source != RTS_STATIC && source != RTS_BGP && source != RTS_DEVICE && source != RTS_OSPF && source != RTS_OSPF_IA && source != RTS_OSPF_EXT1 && source != RTS_OSPF_EXT2 then reject; krt_prefsrc = {lo}; accept; }}
  if source = RTS_DEVICE && !ours() then reject;
  krt_prefsrc = {lo}; accept; }}; }}; }}
protocol kernel side_out{v} {{ kernel table 3101; scan time 60; metric 640; ipv{v} {{ table side{v}; import none; export filter {{ if net ~ [ {z} ] then reject; accept; }}; }}; }}
protocol kernel exit_out{v} {{ kernel table 3102; scan time 60; metric 640; ipv{v} {{ table exits{v}; import none; export filter {{ if dest != RTD_UNICAST then reject; accept; }}; }}; }}
"""
    f["protocols/kernel.conf"] = k
    for n in EXT:
        f[f"sessions/ext_{n}.conf"] = ses(n)
    for n in INT:
        f[f"sessions/int_{n}.conf"] = ibgp(n)
    return main, f


def feed(name):
    """对端宣告的路由:几种毛病、标记、路径长短逐个组合,四个对端大量重叠。返回 (v4, v6) 两段静态路由。"""
    asn, k = EXT[name]
    a4, a6 = [], []
    marks = ["", f"bgp_large_community.add(({A}, 60, 100));", f"bgp_large_community.add(({A}, 65, 21)); bgp_community.add((64999, 5));", "bgp_community.add((65535, 65281));", f"bgp_large_community.add(({asn}, 7, 7)); bgp_med = {k * 10};"]
    paths = ["", "bgp_path.prepend(65010);", "bgp_path.prepend(65010); bgp_path.prepend(4200000001); bgp_path.prepend(65012); bgp_path.prepend(65013);", f"bgp_path.prepend({A});"]
    origins = ["", "bgp_origin = ORIGIN_INCOMPLETE;"]
    for i, (m, p, o) in enumerate(itertools.product(marks, paths, origins)):
        n = 128 + i if name != "cust" else 96 + i % 34
        a4.append(f"route 198.18.{n}.0/24 unreachable {{ {m} {p} {o} }};")
        a6.append(f"route 2001:db8:{0x1000 + i:x}::/48 unreachable {{ {m} {p} {o} }};")
    a4 += [f"route {x} unreachable;" for x in ("0.0.0.0/0", "10.9.0.0/16", "198.18.80.0/24", "198.18.200.0/25", f"198.19.{k}.0/24", "198.19.200.0/24", "128.0.0.0/2")]
    a4.append(f"route 198.18.82.0/24 unreachable {{ bgp_path.prepend({A}); }};")
    a6 += [f"route {x} unreachable;" for x in ("::/0", "2001:db8:80:1::/64", "2001:db8:2000::/49", f"2001:db8:30{k:02x}::/48", "2001:db8:3100::/48")]
    if name == "cust":
        seen, keep = set(), []
        for x in a4:
            q = x.split()[1]
            if q not in seen:
                seen.add(q)
                keep.append(x)
        a4 = keep
    return "\n".join(a4), "\n".join(a6)


def ext_conf(name):
    asn, k = EXT[name]
    v4, v6 = feed(name)
    opt = 'multihop 2; password "secret";' if name == "up1" else "graceful restart on;" if name == "up2" else ""
    s = head(20 + k) + f"protocol static f4 {{ ipv4; {v4} }}\nprotocol static f6 {{ ipv6; {v6} }}\n"
    for v, me, him in ((4, f"192.0.2.{4 * k + 2}", f"192.0.2.{4 * k + 1}"), (6, f"2001:db8:{k}::2", f"2001:db8:{k}::1")):
        s += f"protocol bgp x{v} {{ local {me} as {asn}; neighbor {him} as {A}; {opt} {T} ipv{v} {{ import all; export where source = RTS_STATIC; {'next hop self;'} }}; }}\n"
    return s


def int_conf(name):
    n, k = INT[name]
    o = "r2" if name == "r1" else "r1"
    s = head(n) + f"protocol direct {{ ipv4; ipv6; interface \"dum*\"; }}\nprotocol bfd {{ interface \"*\" {{ min rx interval 300 ms; min tx interval 300 ms; multiplier 5; }}; }}\n"
    s += f"""protocol static f4 {{ ipv4; route 198.18.83.{n}/32 unreachable {{ bgp_large_community.add(({A}, 68, 1)); }}; route 198.18.{100 + n}.0/24 unreachable {{ bgp_large_community.add(({A}, 60, 100)); bgp_local_pref = 380; }};
  route 198.18.82.0/24 unreachable {{ bgp_large_community.add(({A}, 65, 21)); }}; route 198.18.130.0/24 unreachable {{ bgp_large_community.add(({A}, 67, 2)); bgp_large_community.add(({A}, 69, 9)); bgp_local_pref = 400; }};
  route 198.18.131.0/24 unreachable {{ bgp_large_community.add(({A}, 67, 2)); bgp_local_pref = 280; }}; route 198.18.132.0/24 unreachable {{ bgp_large_community.add(({A}, 67, 1)); bgp_local_pref = 180; }}; route 198.19.77.0/24 unreachable; }}
protocol static f6 {{ ipv6; route 2001:db8:83::{n}/128 unreachable {{ bgp_large_community.add(({A}, 68, 1)); }}; route 2001:db8:1002::/48 unreachable {{ bgp_large_community.add(({A}, 67, 1)); bgp_local_pref = 230; }}; }}
"""
    for ver, v, lo in (("v2", 4, f"198.18.255.{n}/32"), ("v3", 6, f"2001:db8:ffff::{n}/128")):
        s += f"""protocol ospf {ver} core{v} {{ ipv{v} {{ import all; export filter {{ if source = RTS_DEVICE && net.len = {32 if v == 4 else 128} then {{ ospf_metric1 = 10; accept; }} reject; }}; }}; area 0 {{ stubnet {lo} {{ cost 1; }};
  interface "tun0" {{ type ptp; cost 100; hello 2; dead 8; bfd yes; }}; interface "tun1" {{ type ptp; cost 100; hello 2; dead 8; bfd yes; }}; }}; }}
"""
    for v, me, him in ((4, f"198.18.255.{n}", "198.18.255.7"), (6, f"2001:db8:ffff::{n}", "2001:db8:ffff::7")):
        s += f"protocol bgp x{v} {{ local {me} as {A}; neighbor {him} as {A}; multihop; graceful restart on; {T} ipv{v} {{ import all; export where source = RTS_STATIC; next hop self; }}; }}\n"
    return s


def build(t):
    """搭好网、起全部对端(不起被测),返回 {名字: 节点}。内部三台成一个三角。"""
    n = {x: t.lab.node(x) for x in ("a", *EXT, *INT)}
    a = n["a"]
    for i, (x, (_, k)) in enumerate(EXT.items()):
        link(a, n[x], f"eth{i + 1}", "eth0", [f"192.0.2.{4 * k + 1}/30", f"2001:db8:{k}::1/64"], [f"192.0.2.{4 * k + 2}/30", f"2001:db8:{k}::2/64"], k)
    for i, (x, (m, k)) in enumerate(INT.items()):
        link(a, n[x], f"tun{i}", "tun0", [f"192.0.2.{4 * k + 1}/30", f"2001:db8:{k}::1/64"], [f"192.0.2.{4 * k + 2}/30", f"2001:db8:{k}::2/64"], k)
    link(n["r1"], n["r2"], "tun1", "tun1", ["192.0.2.29/30", "2001:db8:7::1/64"], ["192.0.2.30/30", "2001:db8:7::2/64"], 7)
    for x, m in (("a", 7), ("r1", 11), ("r2", 12)):
        n[x].ip(f"addr add 198.18.255.{m}/32 dev lo")
        n[x].ip(f"addr add 2001:db8:ffff::{m}/128 dev lo nodad")
        n[x].sysctl("net.ipv4.ip_forward", 1)
        n[x].sysctl("net.ipv6.conf.all.forwarding", 1)
        n[x].dummy("dum0", f"198.18.80.{100 + m}/32")
    a.dummy("svc0", "198.18.83.1/32", "2001:db8:83::1/128")
    # 用被测与对端自己写的内核路由转发会引入别的变数:内部环回地址走静态主表
    a.ip("route add 198.18.255.11/32 via 192.0.2.22 src 198.18.255.7")
    a.ip("route add 198.18.255.12/32 via 192.0.2.26 src 198.18.255.7")
    a.ip("route add 2001:db8:ffff::11/128 via 2001:db8:5::2 src 2001:db8:ffff::7")
    a.ip("route add 2001:db8:ffff::12/128 via 2001:db8:6::2 src 2001:db8:ffff::7")
    for x, k in (("r1", 5), ("r2", 6)):
        n[x].ip(f"route add 198.18.255.7/32 via 192.0.2.{4 * k + 1}")
        n[x].ip(f"route add 2001:db8:ffff::7/128 via 2001:db8:{k}::1")
    here = os.path.dirname(os.path.abspath(__file__))
    db = f"{n['up1'].dir}/roa"

    def roas(serial, rows):
        import json
        with open(db + ".new", "w") as f:
            json.dump({"serial": serial, "roas": rows, "mode": "ok"}, f)
        os.rename(db + ".new", db)

    roas(1, ROAS)
    n["up1"].ask(op="spawn", argv=["python3", "-B", f"{here}/rtr_server.py", "8282", db, "1", f"{db}.log"], cwd="/", output="/dev/null")
    return n, roas


ROAS = [["198.18.128.0/24", 24, 64511], ["198.18.129.0/24", 24, 64512], ["198.18.136.0/24", 24, 65010], ["198.19.200.0/24", 24, 64513], ["2001:db8:1000::/48", 48, 64511], ["2001:db8:3100::/48", 48, 64999]]
