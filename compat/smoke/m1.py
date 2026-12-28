"""里程碑 1:读配置 → 一个 BGP 会话 → 过滤器 → 路由表 → 内核表 → 控制口。"""

EMPTY_OK = {
    "退出码": "正常退出就是 0",
    "退出后的内核表": "退出时要清掉自己写的;前面几步这张表有内容",
}
COVERS = []
MUTATE = ("bgp_local_pref = 200;", "bgp_local_pref = 201;")

PEER = """
log "log" all;
router id 192.0.2.2;
protocol device {}
protocol static s4 {
  ipv4;
  route 198.51.100.0/24 blackhole;
  route 203.0.113.0/24 blackhole { bgp_community.add((64500, 7)); bgp_med = 50; };
  route 203.0.113.128/25 blackhole { bgp_path.prepend(64510); };
}
protocol static s6 { ipv6; route 2001:db8:100::/48 blackhole; }
protocol bgp dut {
  local 192.0.2.2 as 64500;
  neighbor 192.0.2.1 as 64501;
  ipv4 { import all; export all; };
}
protocol bgp dut6 {
  local 2001:db8::2 as 64500;
  neighbor 2001:db8::1 as 64501;
  ipv6 { import all; export all; };
}
"""

DUT = """
log "log" all;
log stderr all;
router id 192.0.2.1;
timeformat base iso long;
timeformat log iso long;
timeformat protocol iso long;
timeformat route iso long;
define MYAS = 64501;

function is_long() -> bool { return net ~ [ 0.0.0.0/0{25,32} ]; }

filter from_peer {
  if is_long() then reject;
  if (64500, 7) ~ bgp_community then { bgp_local_pref = 200; bgp_large_community.add((MYAS, 1, 7)); }
  accept;
}

ipv4 table master4;
ipv6 table master6;

protocol device { scan time 10; }
protocol direct { ipv4; ipv6; interface "lo", "eth*"; }
protocol static mine { ipv4; route 192.0.2.128/25 via 192.0.2.2; route 10.9.0.0/16 unreachable; }
protocol kernel k4 {
  ipv4 { import none; export filter { if source ~ [ RTS_BGP, RTS_STATIC ] then { krt_prefsrc = 192.0.2.1; accept; } reject; }; };
  kernel table 100;
  metric 77;
}
protocol kernel k6 { ipv6 { export where source = RTS_BGP; }; kernel table 100; }
protocol bgp peer1 {
  description "first peer";
  local 192.0.2.1 as MYAS;
  neighbor 192.0.2.2 as 64500;
  ipv4 { import filter from_peer; export where proto = "mine"; };
}
protocol bgp peer6 {
  local 2001:db8::1 as MYAS;
  neighbor 2001:db8::2 as 64500;
  ipv6 { import all; export none; };
}
"""


def run(t):
    a, b = t.lab.node("a"), t.lab.node("b")
    t.lab.link(
        a, b, "eth0", "eth0",
        ["192.0.2.1/25", "2001:db8::1/64"], ["192.0.2.2/25", "2001:db8::2/64"],
    )
    d, p = t.dut(a, DUT), t.peer(b, PEER)
    d.wait_proto("peer1")
    d.wait_proto("peer6")
    d.wait_route("198.51.100.0/24")
    d.wait_route("2001:db8:100::/48")
    p.wait_route("10.9.0.0/16")
    from lab import wait_until
    wait_until("内核路由", lambda: "2001:db8:100::/48" in a.routes(100) and "203.0.113.0/24" in a.routes(100))

    for c in (
        "show status", "show protocols", "show protocols all peer1",
        "show route", "show route all", "show route table master4", "show route count",
        "show route table master4 count", "show route 203.0.113.0/24 all", "show route for 203.0.113.9",
        "show route 203.0.113.128/25", "show route protocol peer1", "show route primary protocol peer1 count",
        "show route export peer1", "show route noexport peer1", "show route where bgp_local_pref = 200",
        "show route where (64501, 1, 7) ~ bgp_large_community", "show interfaces",
        "eval 1 + 2 * 3", 'show protocols "peer*"',
        "show protocols nosuch", "show route protocol nosuch", "nonsense",
    ):
        t.cmd(d, c)
    # 次序取决于官方符号表什么时候扩容,只比内容
    t.rec("符号", "\n".join(sorted(d("show symbols protocol").text.splitlines())))
    # 官方在通道刚起来时先逐条通告、随后又整表喂一遍,被过滤掉的直连路由会多记一次;
    # 多记几次取决于时机,这一行只比最后的"接受"
    import re
    t.times("内核协议", re.sub(r"(Export updates: +)\d+( +\d+ +)\d+", r"\1-\2-", d("show protocols all k4").raw))
    t.rec("内核表", a.routes(100))
    t.routes("对端收到的", p("show route protocol dut all").raw)
    t.times("birdc", "\n".join(map(str, d.birdc("show", "route", "for", "203.0.113.9"))))
    t.rec("birdc -r", "\n".join(map(str, d.birdc("-r", "disable", "peer1"))))
    t.rec("birdcl", "\n".join(map(str, d.birdc("show", "route", "count", bin="/usr/local/sbin/birdcl"))))

    # 撤销要一直传到内核
    p("disable s4")
    d.wait_route("203.0.113.0/24", present=False)
    wait_until("内核撤销", lambda: "203.0.113.0/24" not in a.routes(100))
    t.rec("撤销后的内核表", a.routes(100))
    p("enable s4")
    wait_until("内核恢复", lambda: "203.0.113.0/24" in a.routes(100))

    # 正常退出要清掉自己写的
    t.rec("退出码", d.stop())
    t.rec("退出后的内核表", a.routes(100))
