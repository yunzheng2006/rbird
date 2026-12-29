"""静态路由分到的本地标签:四种策略、写死的标签、过滤器里改策略和分类、标签用完、换标签段、随路由收放。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["M6-opt-mpls-domain", "M6-mpls-domain-label-range", "M6-mpls-channel-domain", "M6-mpls-channel-label-range", "M6-mpls-channel-label-policy", "M6-rta-mpls-label", "M6-rta-mpls-policy", "M6-rta-mpls-class", "M6-rta-gw-mpls", "M6-static-route-mpls"]
MUTATE = ("label range r1 { start 5000; length 4; };", "label range r1 { start 5001; length 4; };")

CONF = head() + """
mpls domain dom1 { label range r1 { start 5000; length 4; }; };
mpls domain dom2 { label range static { start 100; length 50; }; label range dynamic { start 7000; length 100; }; };
mpls table mt1;
mpls table mt2;
ipv4 table t2; ipv4 table t3; ipv4 table t4; ipv4 table igp4;
protocol static anchor { ipv4 { table igp4; }; route 203.0.113.0/24 via 192.0.2.8; }
protocol static pre {
  ipv4; mpls { domain dom1; label range r1; table mt1; label policy prefix; };
  route 198.51.100.0/28 via 192.0.2.9;
  route 198.51.100.16/28 via 192.0.2.9;
  route 198.51.100.32/28 mpls 200 via 192.0.2.10 mpls 300;
  route 198.51.100.32/28 mpls 200 via 192.0.2.11;
  route 198.51.100.48/28 mpls 9999 via 192.0.2.10;
  route 198.51.100.64/28 mpls 3 via 192.0.2.10;
}
protocol static agg {
  igp table igp4;
  ipv4 { table t2; import filter {
    if net = 198.51.100.48/28 then mpls_class = 7;
    if net = 198.51.100.64/28 then mpls_policy = MPLS_POLICY_NONE;
    if net = 198.51.100.80/28 then mpls_policy = MPLS_POLICY_PREFIX;
    if net = 198.51.100.96/28 then mpls_policy = MPLS_POLICY_VRF;
    if net = 198.51.100.112/28 then { gw_mpls = 77; }
    accept; }; };
  mpls { domain dom2; table mt2; label policy aggregate; };
  route 198.51.100.0/28 via 192.0.2.9;
  route 198.51.100.16/28 via 192.0.2.9;
  route 198.51.100.32/28 via 192.0.2.10;
  route 198.51.100.48/28 via 192.0.2.10;
  route 198.51.100.64/28 via 192.0.2.9;
  route 198.51.100.80/28 via 192.0.2.9;
  route 198.51.100.96/28 via 192.0.2.9;
  route 198.51.100.112/28 via 192.0.2.9;
  route 198.51.100.128/28 recursive 203.0.113.9 mpls 400;
  route 198.51.100.144/28 recursive 203.0.113.10 mpls 400;
  route 198.51.100.160/28 blackhole;
}
protocol static many {
  ipv4 { table t3; }; mpls { domain dom1; label range r1; table mt1; };
  route 198.51.101.0/28 via 192.0.2.9;
  route 198.51.101.16/28 via 192.0.2.9;
  route 198.51.101.32/28 via 192.0.2.9;
}
protocol static other { ipv4 { table t4; }; mpls { domain dom1; table mt1; }; route 198.51.102.0/28 mpls 200 via 192.0.2.9; }
protocol static only { mpls { domain dom2; table mt2; }; route mpls 120 via 192.0.2.9 mpls 121; }
"""


def run(t):
    import time

    a = t.lab.node("a")
    a.dummy("eth0", "192.0.2.1/24")
    d = t.dut(a, CONF)

    def snap(what):
        time.sleep(1.5)
        for tab in ("master4", "t2", "t3", "t4", "mt1", "mt2"):
            t.routes(f"{what}:{tab}", d(f"show route table {tab} all").raw)
        t.rec(what + ":标签段", d("show mpls ranges").raw)

    def change(what, *pairs):
        c = CONF
        for old, new in pairs:
            assert old in c, old
            c = c.replace(old, new)
        d.write(c)
        t.cmd(d, "configure")
        snap(what)

    snap("开始")
    t.rec("日志", "\n".join(sorted(x.split("<WARN>")[1] for x in d.log().split("\n") if "<WARN>" in x)))
    d("disable many")
    snap("放掉标签")
    d("reload in pre")
    snap("重新来过")
    d("disable anchor")
    snap("递归的下一跳没了")
    d("enable anchor")
    snap("递归的下一跳回来")
    # 同一次重配置里一处放掉标签、另一处正好缺:官方当场就还,给出去的号码不同;官方没分到的以后也不再试,本程序有了会补上。
    # 所以这几步错开:要么 many 先停着,要么把段放宽
    change("去掉一条、换一条的下一跳", ("protocol static many {", "protocol static many { disabled;"), ("  route 198.51.100.16/28 via 192.0.2.9;\n  route 198.51.100.32/28 mpls", "  route 198.51.100.32/28 mpls"), ("route 198.51.100.0/28 via 192.0.2.9;\n", "route 198.51.100.0/28 via 192.0.2.12;\n"))
    change("标签段变长", ("start 5000; length 4", "start 5000; length 400"))
    change("标签段挪走", ("start 5000; length 4", "start 6000; length 400"))
    change("换策略", ("label policy aggregate", "label policy prefix"), ("label policy prefix; };\n  route 198.51.100.0/28 via 192.0.2.9;\n  route 198.51.100.16", "label policy aggregate; };\n  route 198.51.100.0/28 via 192.0.2.9;\n  route 198.51.100.16"))
    change("换标签域", ("start 5000; length 4", "start 5000; length 400"), ("domain dom1; table mt1; }; route 198.51.102.0/28 mpls 200", "domain dom2; table mt1; }; route 198.51.102.0/28 mpls 120"))
    d("restart pre")
    snap("重启之后")
