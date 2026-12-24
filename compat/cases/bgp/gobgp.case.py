"""与 GoBGP v3.37.0 互通:四字节 AS、双栈单会话、各种团体、保持时间 300、两个方向的 add-path、更新与撤销、路由刷新、两边各自的平滑重启。

程序不进仓库:放在 GOBGP_DIR(默认 /root/lab/bin)。编法:`CGO_ENABLED=0 go install github.com/osrg/gobgp/v3/cmd/gobgpd@v3.37.0`(gobgp 同),
模块校验和 h1:+ObuOdvj7G7nxrT0fKFta+EAupdWf/q1WzbXydr8IOY=,标签对应提交 9bc8e113e4de。
"""
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link, wait_from  # noqa: E402

COVERS = ["BGP-045"]
MUTATE = ("bgp_large_community.add((64500, 1, 1));", "bgp_large_community.add((64500, 1, 2));")
BIN = os.environ.get("GOBGP_DIR", "/root/lab/bin")
AS = 4200000001
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
DUT = head() + f"""debug protocols {{ states }};
protocol static s1 {{ ipv4 {{ preference 210; }}; route 198.18.1.0/24 unreachable {{ bgp_large_community.add((64500, 1, 1)); bgp_community.add((100, 200)); bgp_ext_community.add((rt, 64500, 9)); }}; route 198.18.2.0/24 unreachable; }}
protocol static s2 {{ ipv4 {{ preference 205; }}; route 198.18.1.0/24 unreachable {{ bgp_path.prepend(65010); bgp_path.prepend(4200000009); }}; }}
protocol static s6 {{ ipv6; route 2001:db8:a::/48 unreachable {{ bgp_large_community.add((64500, 6, 6)); }}; }}
protocol bgp go {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as {AS}; hold time 300; graceful restart yes; {T}
  ipv4 {{ import filter {{ bgp_large_community.add((64500, 7, 7)); accept; }}; export where source = RTS_STATIC; add paths; }};
  ipv6 {{ import all; export where source = RTS_STATIC; next hop address 2001:db8::1; }}; }}
"""
GO = f"""[global.config]
  as = {AS}
  router-id = "192.0.2.2"
[[neighbors]]
  [neighbors.config]
    neighbor-address = "192.0.2.1"
    peer-as = 64500
  [neighbors.timers.config]
    hold-time = 300
    keepalive-interval = 100
    connect-retry = 2
    idle-hold-time-after-reset = 1
  [neighbors.graceful-restart.config]
    enabled = true
    restart-time = 40
""" + "".join(f"""  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "{f}"
    [neighbors.afi-safis.mp-graceful-restart.config]
      enabled = true
{'''    [neighbors.afi-safis.add-paths.config]
      receive = true
      send-max = 8
''' if f == "ipv4-unicast" else ""}""" for f in ("ipv4-unicast", "ipv6-unicast"))
ROUTES = ["203.0.113.0/24 origin igp nexthop 192.0.2.2 med 7 community 1:2,no-export large-community 1:2:3,4200000001:5:6 rt 1:2",
          "203.0.114.0/24 origin incomplete nexthop 192.0.2.2 aspath 65020,4200000003 identifier 1",
          "203.0.114.0/24 origin igp nexthop 192.0.2.2 aspath 65021,65022,65023 identifier 2", "-a ipv6 2001:db8:b::/48 origin igp nexthop 2001:db8::2 large-community 9:9:9"]


def run(t):
    import lab

    for x in ("gobgp", "gobgpd"):
        if not os.path.exists(f"{BIN}/{x}"):
            raise lab.Fail(f"没有 {BIN}/{x},编法见本文件开头")
    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24", "2001:db8::1/64"], ["192.0.2.2/24", "2001:db8::2/64"])
    with open(f"{b.dir}/go.toml", "w") as f:
        f.write(GO)
    gob = lambda *x: b.sh([f"{BIN}/gobgp", *x])
    pid = [None]

    def start(*extra):
        pid[0] = b.ask(op="spawn", argv=[f"{BIN}/gobgpd", "-f", f"{b.dir}/go.toml", "--pprof-disable", *extra], cwd=b.dir, output=f"{b.dir}/go.log")["pid"]
        lab.wait_until("gobgpd", lambda: b.run([f"{BIN}/gobgp", "global"])["rc"] == 0, 20, 0.2)

    def feed():
        for r in ROUTES:
            fam = r.split()[:2] if r.startswith("-a") else ["-a", "ipv4"]
            gob("global", "rib", "add", *fam, *(r.split()[2:] if r.startswith("-a") else r.split()))

    def seen(fam):
        """GoBGP 收到的:前缀 → 每条路径的属性,去掉时刻。"""
        j = json.loads(gob("neighbor", "192.0.2.1", "adj-in", "-a", fam, "-j") or "{}") or {}
        rows = [(p, json.dumps(x.get("attrs"), sort_keys=True), bool(x.get("stale"))) for p, v in j.items() for x in v]
        return "\n".join(f"{p} {'陈旧 ' if s else ''}{x}" for p, x, s in sorted(rows))

    est = lambda: "Established" in d("show protocols go").text
    start()
    d = t.dut(a, DUT)
    lab.wait_until("建立", est, 40)
    feed()
    full = lambda: d("show route 203.0.114.0/24").text.count("[go ") == 2 and "2001:db8:b::/48" in d("show route protocol go").text and seen("ipv4").count("198.18.1.0/24") == 2 and "2001:db8:a::" in seen("ipv6")

    def snap(w):
        lab.wait_until(w, full, 40, 0.3)
        time.sleep(1)
        t.routes(w + ":收到", d("show route protocol go all").raw)
        t.rec(w + ":GoBGP 收到 v4", seen("ipv4"))
        t.rec(w + ":GoBGP 收到 v6", seen("ipv6"))

    snap("开始")
    keep = [x for x in d("show protocols all go").raw.split("\n") if not re.search(r"pdates:|ithdraws:|messages|timer:", x)]
    t.times("协商结果", "\n".join(keep))
    t.rec("保持时间", re.findall(r"Hold timer: .*/(\d+)", d("show protocols all go").text))
    # 更新与撤销
    gob("global", "rib", "del", *ROUTES[2].split())
    gob("global", "rib", "add", *ROUTES[0].replace("med 7", "med 8").split())
    lab.wait_until("更新到", lambda: d("show route 203.0.114.0/24").text.count("[go ") == 1 and "BGP.med: 8" in d("show route 203.0.113.0/24 all").text, 15)
    t.routes("更新与撤销后", d("show route protocol go all").raw)
    d("disable s2")
    lab.wait_until("只剩一条", lambda: seen("ipv4").count("198.18.1.0/24") == 1, 15, 0.3)
    t.rec("我方少一条后 GoBGP 收到", seen("ipv4"))
    d("enable s2")
    feed()
    snap("恢复")
    # 路由刷新:对方请求我方重发;我方改导入过滤器,请对方重发
    gob("neighbor", "192.0.2.1", "softresetin")
    time.sleep(2)
    snap("对方请求刷新后")
    d.write(DUT.replace("(64500, 7, 7)", "(64500, 7, 8)"))
    d("configure")
    lab.wait_until("刷新后按新过滤器", lambda: "(64500, 7, 8)" in d("show route 203.0.113.0/24 all").text and "(64500, 7, 7)" not in d("show route protocol go all").text, 20)
    snap("我方请求刷新后")
    # 双方都支持平滑重启,断开时状态变成 start,不是 stop
    cuts = lambda: len(re.findall(r"go: State changed to (?:stop|down|start)", d.log()))
    n0 = cuts()
    t.rec("会话一直没断", n0)
    # 对方突然死掉再起来:路由先留着,回来后换成新的
    os.kill(int(b.sh(["pgrep", "-f", f"^{BIN}/gobgpd"]).split()[0]), 9)
    lab.wait_until("发现断开", lambda: not est(), 20)
    lab.wait_until("真断了日志里看得到", lambda: cuts() > n0, 5)
    time.sleep(1)
    t.rec("对方重启中:路由还留着", sorted(set(re.findall(r"^(\S+/\d+)", d("show route protocol go").text, re.M))))
    start("-r")
    feed()
    lab.wait_until("重新建立", est, 60)
    snap("对方重启后")
    # 我方突然死掉再起来
    d.kill()
    lab.wait_until("没了", lambda: d.pid() is None)
    time.sleep(2)
    t.rec("我方重启中:GoBGP 还留着几条", (seen("ipv4").count("198.18."), seen("ipv6").count("2001:db8:a")))
    d.start()
    lab.wait_until("重新建立", est, 60)
    snap("我方重启后")
