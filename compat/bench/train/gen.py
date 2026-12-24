#!/usr/bin/env python3
"""造一份训练用的配置(PGO 用),写到给定目录:python3 gen.py <目录>

内容全部虚构:地址只用文档保留段、198.18.0.0/15 和 10.0.0.0/8,ASN 只用 64496-64511 与 65536-65551。
结构照一个带全表的中转节点:两个上游会话、七个 iBGP 邻居(双栈,四个是反射客户端)、两个只收不发的采集器,
OSPF 与 BFD 跑在七条隧道上,RPKI,按归属分表,分表用 pipe,内核表六张。过滤器的写法尽量铺开:
团体判断、前缀集合、AS 路径、ROA、循环、前置、改优先级、设源地址都有,免得训练只偏向某一种写法。
每个方向还有一串"多半不中"的前缀集和团体判断([`screen`]):真实的过滤器大半时间花在这上面。

`shape.json` 里的 file 是公开路由表快照里的对端编号,数据本身不进仓库,见 mrt_feed.rs。整表和更新取自 81 号;
量数用的那份形状(shape.py)更新取自 54、41 号。训练和量数不能用同一份更新,否则只证明对考题有效。
"""
import json
import os
import sys

ASN = 64500
UP = 65540
LINKS = [f"tun{i}" for i in range(1, 8)]
CLIENT = {1, 2, 3, 4}

HEAD = f"""
log stderr all;
router id 10.254.0.1;
graceful restart wait 60;
define MY_ASN = {ASN};
define NODE = 24;
define LC_CUSTOMER = (MY_ASN, 1, 1);
define LC_PEER = (MY_ASN, 1, 2);
define LC_UPSTREAM = (MY_ASN, 1, 3);
define LC_INTERNAL = (MY_ASN, 1, 4);
define LC_QUIET = (MY_ASN, 2, 0);
define OWN4 = [ 198.51.100.0/24{{24,32}}, 203.0.113.0/24+ ];
define OWN6 = [ 2001:db8:100::/40{{40,64}} ];
define CUST4 = [ 198.18.0.0/20{{20,24}}, 198.18.64.0/22, 198.18.128.0/18{{18,24}} ];
define CUST6 = [ 2001:db8:a00::/40{{40,48}} ];
define CUST_AS = [ 64501, 64502, 65536..65539 ];
define BAD_AS = [ 0, 23456, 65535, 4200000000..4294967295 ];
define BIG_AS = [ 65541, 65542, 65544..65546 ];
define BOGON4 = [ 0.0.0.0/8+, 10.0.0.0/8+, 100.64.0.0/10+, 127.0.0.0/8+, 169.254.0.0/16+, 172.16.0.0/12+, 192.168.0.0/16+, 198.18.0.0/15+, 224.0.0.0/3+ ];
define BOGON6 = [ ::/8+, 0100::/64+, 2001:db8::/32+, 2002::/17+, fc00::/7+, fe80::/10+, ff00::/8+ ];
ipv4 table own4; ipv6 table own6;
ipv4 table exit4; ipv6 table exit6;
roa4 table rpki4; roa6 table rpki6;

function bogon() -> bool {{
  case net.type {{
    NET_IP4: return net ~ BOGON4 || net.len > 24 || net.len < 8;
    NET_IP6: return net ~ BOGON6 || net !~ [ 2000::/3+ ] || net.len > 48 || net.len < 16;
  }}
  return true;
}}
function mine() -> bool {{
  case net.type {{ NET_IP4: return net ~ OWN4; NET_IP6: return net ~ OWN6; else: return false; }}
}}
function invalid() -> bool {{
  if net.type = NET_IP4 then return roa_check(rpki4, net, bgp_path.last_nonaggregated) = ROA_INVALID;
  return roa_check(rpki6, net, bgp_path.last_nonaggregated) = ROA_INVALID;
}}
function clean() {{
  bgp_large_community.delete([(MY_ASN, *, *)]);
  bgp_community.delete([(MY_ASN, *)]);
}}
SCREEN
function pad(int n) {{
  if n > 0 then bgp_path.prepend(MY_ASN);
  if n > 1 then bgp_path.prepend(MY_ASN);
  if n > 2 then bgp_path.prepend(MY_ASN);
}}
# (本 AS, 30, 邻居) 不发给它;(本 AS, 40 + 次数, 邻居) 前置几次;0 是全部邻居
function steer(int to) {{
  if (MY_ASN, 30, to) ~ bgp_large_community || (MY_ASN, 30, 0) ~ bgp_large_community then reject;
  for lc c in bgp_large_community do {{
    if c.asn = MY_ASN && (c.data2 = to || c.data2 = 0) then {{
      case c.data1 {{ 41: pad(1); 42: pad(2); 43: pad(3); }}
    }}
  }}
}}
function from_upstream(int asn; int pref) {{
  if bgp_path.len > 64 || bgp_path ~ BAD_AS then reject;
  screen(asn);
  if mine() || bogon() then reject;
  if bgp_path.first != asn then reject;
  if invalid() then reject;
  clean();
  bgp_local_pref = pref;
  if bgp_path ~ BIG_AS && bgp_path.len > 6 then bgp_local_pref = pref - 10;
  bgp_large_community.add(LC_UPSTREAM);
  bgp_large_community.add((MY_ASN, 20, asn));
  bgp_large_community.add((MY_ASN, 21, NODE));
  accept;
}}
function to_upstream(int asn) {{
  screen(asn);
  if source = RTS_STATIC && mine() then {{ steer(asn); accept; }}
  if LC_QUIET ~ bgp_large_community then reject;
  if LC_CUSTOMER !~ bgp_large_community && LC_INTERNAL !~ bgp_large_community then reject;
  if bogon() && !mine() then reject;
  steer(asn);
  clean();
  bgp_med = 0;
  accept;
}}
function from_inside(int peer; int cost) {{
  if (65535, 666) ~ bgp_community then {{ dest = RTD_BLACKHOLE; accept; }}
  screen(peer);
  if bogon() && !mine() then reject;
  if LC_UPSTREAM ~ bgp_large_community && invalid() then reject;
  if LC_CUSTOMER ~ bgp_large_community then bgp_local_pref = 300;
  else if LC_PEER ~ bgp_large_community then bgp_local_pref = 200 - cost;
  else if LC_UPSTREAM ~ bgp_large_community then bgp_local_pref = 100 - cost;
  bgp_large_community.add((MY_ASN, 8, peer));
  accept;
}}
function to_inside(int peer; bool client) {{
  screen(peer);
  if source = RTS_DEVICE || source = RTS_OSPF then reject;
  if source = RTS_STATIC then {{ if mine() then {{ bgp_large_community.add(LC_INTERNAL); accept; }} reject; }}
  if (MY_ASN, 8, peer) ~ bgp_large_community then reject;
  if !client && LC_UPSTREAM ~ bgp_large_community && (MY_ASN, 21, NODE) !~ bgp_large_community then reject;
  steer(peer);
  accept;
}}
# 小客户端只要默认和自己的
function to_stub(int peer) {{
  if source = RTS_STATIC && mine() then {{ bgp_large_community.add(LC_INTERNAL); accept; }}
  if LC_CUSTOMER ~ bgp_large_community || LC_INTERNAL ~ bgp_large_community then {{ steer(peer); accept; }}
  reject;
}}
filter to_kernel4 {{
  if source = RTS_DEVICE then reject;
  if source = RTS_STATIC && dest = RTD_BLACKHOLE then krt_metric = 900;
  krt_prefsrc = 198.51.100.1;
  accept;
}}
filter to_kernel6 {{
  if source = RTS_DEVICE then reject;
  if source = RTS_STATIC && dest = RTD_BLACKHOLE then krt_metric = 900;
  krt_prefsrc = 2001:db8:100::1;
  accept;
}}
protocol device {{ scan time 10; }}
protocol direct lo_only {{ ipv4; ipv6; interface "lo"; }}
protocol rpki validator {{ roa4 {{ table rpki4; }}; roa6 {{ table rpki6; }}; remote "rtr.example.net" port 3323; retry keep 90; }}
"""


def screen():
    """两张大表、十几个只有一两条的小集合、几句团体判断,v4、v6 各一套。都是保留地址,公网路由一条也不中。"""
    host4 = ", ".join(f"198.19.{i >> 8}.{i & 255}/32" for i in range(0, 1800, 4))
    pool4 = ", ".join(f"10.{64 + (i >> 8)}.{i & 255}.0/24{{24,32}}" for i in range(0, 540, 3))
    host6 = ", ".join(f"2001:db8:b{i:03x}::1/128" for i in range(0, 1800, 4))
    pool6 = ", ".join(f"2001:db8:c{i:03x}::/48+" for i in range(0, 540, 3))
    s = f"define HOSTS4 = [ {host4} ];\ndefine POOLS4 = [ {pool4} ];\ndefine HOSTS6 = [ {host6} ];\ndefine POOLS6 = [ {pool6} ];\n"
    s += "function screen(int to) {\n"
    for t, kind, one in (("NET_IP4", "4", lambda i: f"198.18.{200 + i}.0/24+"), ("NET_IP6", "6", lambda i: f"2001:db8:d{i:03x}::/48{{48,64}}")):
        s += f"  if net.type = {t} then {{\n    if net ~ HOSTS{kind} && (MY_ASN, 31, to) !~ bgp_large_community then reject;\n    if net ~ POOLS{kind} && (MY_ASN, 32, to) !~ bgp_large_community then reject;\n"
        for i in range(8):
            two = f", {one(i + 20)}" if i % 3 == 0 else ""
            s += f"    if net ~ [ {one(i)}{two} ] then {{ if (MY_ASN, {33 + i}, to) ~ bgp_large_community then bgp_med = {i}; else reject; }}\n"
        s += "  }\n"
    for i, act in enumerate(("bgp_med = 1;", "bgp_med = 2;", "bgp_local_pref = 90;", "reject;", "reject;")):
        s += f"  if (MY_ASN, {60 + i}, to) ~ bgp_large_community then {act}\n"
    return s + "}\n"


def config():
    s = HEAD.replace("SCREEN\n", screen())
    kernels = [("4", "master4", 1000, "filter to_kernel4"), ("6", "master6", 1000, "filter to_kernel6"), ("4", "own4", 1001, "all"), ("6", "own6", 1001, "all"), ("4", "exit4", 1002, "all"), ("6", "exit6", 1002, "all")]
    for k, (v, t, n, e) in enumerate(kernels):
        s += f"protocol kernel krt{k} {{ kernel table {n}; scan time 60; metric 32; ipv{v} {{ table {t}; import none; export {e}; }}; }}\n"
    for v, own in (("4", "OWN4"), ("6", "OWN6")):
        s += f"protocol pipe follow{v} {{ table master{v}; peer table own{v}; import none; export filter {{ if net ~ {own} && source ~ [ RTS_STATIC, RTS_BGP ] then accept; reject; }}; }}\n"
        s += f"protocol pipe leave{v} {{ table master{v}; peer table exit{v}; import none; export filter {{ if source = RTS_BGP && LC_PEER ~ bgp_large_community && (MY_ASN, 21, NODE) ~ bgp_large_community then accept; reject; }}; }}\n"
    s += "protocol static nets4 { ipv4; route 198.51.100.0/24 blackhole; route 203.0.113.0/24 blackhole; }\n"
    s += "protocol static nets6 { ipv6; route 2001:db8:100::/40 blackhole; }\n"
    # 隧道网段与上行网关
    s += "protocol static links4 { ipv4 { table own4; }; route 192.0.2.200/32 via 192.0.2.1;" + "".join(f' route 10.1.{i}.0/30 via "{l}";' for i, l in enumerate(LINKS, 1)) + " }\n"
    s += "protocol static links6 { ipv6 { table own6; }; route 2001:db8:1::200/128 via 2001:db8:1::1;" + "".join(f' route 2001:db8:2:{i}::/127 via "{l}";' for i, l in enumerate(LINKS, 1)) + " }\n"
    for v, name in (("v2", "igp4"), ("v3", "igp6")):
        f = "4" if v == "v2" else "6"
        ports = "".join(f'interface "{l}" {{ type ptp; cost {10 * i}; hello 5; dead 20; bfd; }}; ' for i, l in enumerate(LINKS, 1))
        s += f"protocol ospf {v} {name} {{ ipv{f} {{ import all; export where source = RTS_DEVICE; }}; area 0 {{ {ports}}}; }}\n"
    s += "protocol bfd { " + "".join(f'interface "{l}" {{ interval 300 ms; multiplier 5; }}; ' for l in LINKS) + "}\n"
    for i, _ in enumerate(LINKS, 1):
        c = i in CLIENT
        rr = " rr client;" if c else ""
        for v, me, a in (("4", "10.255.0.1", f"10.255.1.{i}"), ("6", "2001:db8:ffff::1", f"2001:db8:ffff::1:{i}")):
            out = f"to_stub({i})" if i in (2, 3, 4) else f"to_inside({i}, {'true' if c else 'false'})"
            s += (
                f"protocol bgp in{i}_v{v} {{ local {me} as MY_ASN; neighbor {a} as {ASN}; multihop; source address {me}; hold time 90;{rr} graceful restart yes; "
                f"ipv{v} {{ next hop self ebgp; import filter {{ from_inside({i}, {i}); }}; export filter {{ {out}; }}; import limit 2000000 action restart; }}; }}\n"
            )
    for v, me, a in (("4", "192.0.2.2", "198.18.255.1"), ("6", "2001:db8:1::2", "2001:db8:3::1")):
        s += (
            f"protocol bgp up_v{v} {{ local {me} as MY_ASN; neighbor {a} as {UP}; multihop; hold time 90; "
            f"ipv{v} {{ import keep filtered; import filter {{ from_upstream({UP}, 100); }}; export filter {{ to_upstream({UP}); }}; export limit 200 action block; import limit 2000000 action restart; }}; }}\n"
        )
    s += "protocol bgp tap { local 127.0.0.1 as MY_ASN; neighbor 127.0.0.1 port 1790 as " + str(ASN) + "; multihop; rr client; ipv4 { import none; export where source = RTS_BGP; }; }\n"
    s += "protocol bgp collector { local 192.0.2.2 as MY_ASN; neighbor 198.18.255.2 as 65550; multihop; ipv4 { import none; export filter { if source = RTS_BGP && LC_QUIET !~ bgp_large_community then { clean(); accept; } reject; }; }; ipv6 { import none; next hop address 2001:db8:1::2; export where source = RTS_BGP; }; }\n"
    return s


def shape():
    d = {}
    lc = lambda *v: ",".join(f"{ASN}:{a}:{b}" for a, b in v)
    for v in "46":
        big, small = (3000, 300) if v == "4" else (1000, 100)
        d[f"up_v{v}"] = {"file": "81", "first": UP, "share": 0.4 if v == "4" else 0.2}
        d[f"in1_v{v}"] = {"file": "81", "lp": 130, "large": lc((1, 3), (21, 1)), "share": 0.25 if v == "4" else 0.15}
        for i in (2, 3, 4):
            d[f"in{i}_v{v}"] = {"file": "54", "max": big if i == 2 else small, "lp": 200, "large": lc((1, 1), (21, i))}
        for i in (5, 6, 7):
            d[f"in{i}_v{v}"] = {"file": "41", "max": big, "lp": 200, "large": lc((1, 2), (21, i), (41, 5))}
    return d


if __name__ == "__main__":
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    with open(out + "/bird.conf", "w") as f:
        f.write(config())
    with open(out + "/shape.json", "w") as f:
        json.dump(shape(), f, indent=1)
