"""eBGP 双栈会话:导入导出过滤、属性、团体清洗、对端看到的结果、内核;断开与恢复。"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import exits, head, link, settle, wait_from  # noqa: E402, F401

COVERS = ["CFG-030", "CFG-032", "CFG-034", "BGP-003", "BGP-025", "BGP-029", "CMD-024", "CMD-025", "CMD-028",
          "CMD-030", "CMD-033", "FLT-001", "FLT-002", "FLT-004", "FLT-011", "FLT-017", "FLT-018", "FLT-019", "FLT-020", "FLT-025", "FLT-027", "EXC-001"]
MUTATE = ("(MYAS, 33, 501..504)", "(MYAS, 33, 502..504)")

DUT = head(1) + """
define MYAS = 64500;
define MARTIAN = [ 10.0.0.0/8+, 192.168.0.0/16+ ];
function own_as() -> bool { return bgp_path ~ [= * MYAS * =]; }
function is_long() -> bool { case net.type { NET_IP4: return net.len > 24; NET_IP6: return net.len > 48; } return false; }
function mark(int n) { bgp_large_community.add((MYAS, 21, n)); }
function base_check() { if net ~ MARTIAN || is_long() then reject; }
filter imp {
  base_check();
  if own_as() then reject;
  bgp_large_community.delete([(MYAS, *, *)]);
  bgp_community.delete([(64999, *)]);
  if (64501, 80) ~ bgp_community then bgp_local_pref = 80; else bgp_local_pref = 200;
  mark(1);
  if net.type = NET_IP4 then bgp_large_community.add((MYAS, 33, 501));
  accept;
}
filter exp {
  if source != RTS_BGP && source != RTS_STATIC then reject;
  if source = RTS_BGP then reject;
  if net ~ [ 198.18.1.0/24 ] then { bgp_path.prepend(MYAS); bgp_path.prepend(MYAS); bgp_community.add((MYAS, 1)); }
  if net ~ [ 198.18.2.0/24 ] then bgp_next_hop = 192.0.2.77;
  bgp_large_community.delete([(MYAS, 21, *), (MYAS, 33, 501..504)]);
  accept;
}
protocol static s4 { ipv4 { preference 245; };
  route 198.18.0.0/24 unreachable { bgp_large_community.add((MYAS, 33, 501)); bgp_large_community.add((MYAS, 33, 505)); bgp_med = 5; };
  route 198.18.1.0/24 unreachable; route 198.18.2.0/24 via 192.0.2.9 { bgp_path.prepend(64999); bgp_origin = ORIGIN_IGP; }; }
protocol static s6 { ipv6; route 2001:db8:5::/48 unreachable; }
protocol direct { ipv4; ipv6; }
protocol kernel k4 { kernel table 3100; metric 640; scan time 600; ipv4 { export where source = RTS_BGP; }; }
protocol kernel k6 { kernel table 3100; metric 640; scan time 600; ipv6 { export where source = RTS_BGP; }; }
protocol bgp up4 { description "AS64501 — 上游 #1"; local as MYAS; neighbor 192.0.2.2 as 64501; source address 192.0.2.1; error wait time 1, 2; connect retry time 1; connect delay time 1;
  ipv4 { import filter imp; export filter exp; next hop self; }; }
protocol bgp up6 { local as MYAS; neighbor 2001:db8::2 as 64501; error wait time 1, 2; connect retry time 1; connect delay time 1; ipv6 { import filter imp; export filter exp; next hop self; }; }
"""
PEER = head(2) + """
protocol static p4 { disabled; ipv4;
  route 198.51.100.0/24 unreachable { bgp_community.add((64501, 80)); bgp_community.add((64999, 3)); bgp_large_community.add((64500, 9, 9)); bgp_large_community.add((64501, 9, 9)); bgp_med = 77; };
  route 198.51.101.0/24 unreachable { bgp_path.prepend(65010); bgp_path.prepend(4200000001); };
  route 198.51.102.0/24 unreachable { bgp_path.prepend(64500); };
  route 198.51.103.0/25 unreachable; route 10.1.0.0/16 unreachable; }
protocol static p6 { disabled; ipv6; route 2001:db8:100::/48 unreachable; route 2001:db8:101::/64 unreachable; }
protocol bgp d4 { local as 64501; neighbor 192.0.2.1 as 64500; error wait time 1, 2; connect retry time 1; connect delay time 1; ipv4 { import all; export all; }; }
protocol bgp d6 { local as 64501; neighbor 2001:db8::1 as 64500; error wait time 1, 2; connect retry time 1; connect delay time 1; ipv6 { import all; export all; }; }
"""


def run(t):
    import lab
    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24", "2001:db8::1/64"], ["192.0.2.2/24", "2001:db8::2/64"])
    d, p = t.dut(a, DUT), t.peer(b, PEER)

    def up():
        for x, names in ((d, ("up4", "up6")), (p, ("d4", "d6"))):
            for n in names:
                x.wait_proto(n)
        # 首轮下发做完再放出路由:正好撞上时统计会多数一遍
        wait_from(p, "d4", "198.18.2.0/24")
        wait_from(p, "d6", "2001:db8:5::/48")
        time.sleep(1)
        p("enable p4")
        p("enable p6")
        d.wait_route("198.51.101.0/24")
        d.wait_route("2001:db8:100::/48")
        wait_from(p, "d4", "198.18.2.0/24")
        wait_from(p, "d6", "2001:db8:5::/48")
        lab.wait_until("内核 3 条", lambda: len(a.routes(3100).splitlines()) == 3)

    def snap(what):
        t.routes(what + ":本机", d("show route all where source = RTS_BGP").raw)
        t.routes(what + ":对端 v4", p("show route all protocol d4").raw)
        t.routes(what + ":对端 v6", p("show route all protocol d6").raw)
        t.rec(what + ":内核", a.routes(3100))
        t.cmd(d, "show protocols")

    up()
    snap("建立")
    # 更新条数取决于打包时机,不比统计行里的报文数
    t.times("协议详情", "\n".join(l for l in d("show protocols all up4").raw.split("\n") if "messages" not in l and "update elapsed" not in l))
    p.kill()
    lab.wait_until("对端退出", lambda: p.pid() is None)
    lab.wait_until("会话断", lambda: "Established" not in d("show protocols up4").text)
    lab.wait_until("内核清空", lambda: not a.routes(3100))
    settle("连接被拒", lambda: "Connection refused" in d("show protocols up4").text)
    t.rec("路由已撤", d("show route where source = RTS_BGP").raw)
    t.rec("错误写法", d("show protocols up4").text.split("\n")[1].split()[-3:])
    p.start()
    up()
    snap("恢复")
