"""与 RouterOS 7(CHR)互通:四字节 AS、v4 与 v6 各一条会话、团体与大团体、保持时间 300、更新与撤销、会话重建;OSPF v2 / v3 点对点;BGP 与 OSPF 都带 BFD。

BGP 与 OSPF 各走一条链路:RouterOS 7.25.3 给两者各建一个 BFD 会话(本端地址一个不带接口、一个带),而 bird 对同一邻居只有一个,
同一条链路上都开 BFD 时编号对不上,BGP 起不来。官方 bird 就是这样,不是 rbird 的差异。
v6 不放进 v4 会话:RouterOS 会把下一跳写成自己的 v4 地址(过滤器里 set gw 也改不了),bird 拒收。

镜像不进仓库:ROS_IMG(默认 /root/lab/chr/chr-7.25.3.img,只读,另建增量盘)。要能用 KVM。CHR 起在节点自己的命名空间里,节点收尾时一起清掉。
"""
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link, wait_from  # noqa: E402

COVERS = []
ALONE = True
MUTATE = ("bgp_large_community.add((64500, 1, 1));", "bgp_large_community.add((64500, 1, 2));")
IMG = os.environ.get("ROS_IMG", "/root/lab/chr/chr-7.25.3.img")
AS = 4200000002
T = "connect delay time 1; connect retry time 2; error wait time 1, 4;"
IF = "type ptp; cost 10; hello 2; dead 8; bfd yes;"
DUT = head() + f"""debug protocols {{ states }};
protocol direct {{ ipv4; ipv6; interface "lo0"; }}
protocol bfd {{ interface "*" {{ min rx interval 300 ms; min tx interval 300 ms; multiplier 5; }}; }}
protocol static s1 {{ ipv4; route 198.18.1.0/24 unreachable {{ bgp_large_community.add((64500, 1, 1)); bgp_community.add((100, 200)); }}; route 198.18.2.0/24 unreachable {{ bgp_path.prepend(4200000009); bgp_path.prepend(65010); }}; }}
protocol static s6 {{ ipv6; route 2001:db8:a::/48 unreachable {{ bgp_large_community.add((64500, 6, 6)); }}; }}
protocol bgp ros {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as {AS}; hold time 300; bfd yes; {T}
  ipv4 {{ import all; export where source = RTS_STATIC; }}; }}
protocol bgp ros6 {{ local 2001:db8::1 as 64500; neighbor 2001:db8::2 as {AS}; hold time 300; bfd yes; {T} ipv6 {{ import all; export where source = RTS_STATIC; }}; }}
protocol ospf v2 o4 {{ ipv4 {{ import all; export none; }}; area 0 {{ stubnet 198.18.255.1/32 {{ cost 1; }}; interface "eth1" {{ {IF} }}; }}; }}
protocol ospf v3 o6 {{ ipv6 {{ import all; export none; }}; area 0 {{ stubnet 2001:db8:ffff::1/128 {{ cost 1; }}; interface "eth1" {{ {IF} }}; }}; }}
"""
SETUP = f"""/ip/address/add address=192.0.2.2/30 interface=ether2
/ipv6/address/add address=2001:db8::2/64 interface=ether2 advertise=no
/ip/address/add address=192.0.2.6/30 interface=ether3
/ipv6/address/add address=2001:db8:5::2/64 interface=ether3 advertise=no
/interface/bridge/add name=lo0
/ip/address/add address=198.18.255.2/32 interface=lo0
/ipv6/address/add address=2001:db8:ffff::2/128 interface=lo0 advertise=no
/ip/route/add dst-address=203.0.113.0/24 blackhole
/ip/route/add dst-address=203.0.114.0/24 blackhole
/ipv6/route/add dst-address=2001:db8:b::/48 blackhole
/routing/filter/rule/add chain=out rule="if (dst in 203.0.113.0/24) {{ append bgp-communities 1:2; append bgp-large-communities 1:2:3,{AS}:5:6; set bgp-med 7; accept }}"
/routing/filter/rule/add chain=out rule="accept"
/routing/bfd/configuration/add interfaces=ether2,ether3 min-rx=300ms min-tx=300ms multiplier=5
/routing/bgp/instance/add name=i1 as={AS} router-id=192.0.2.2
/routing/bgp/connection/add name=c1 instance=i1 remote.address=192.0.2.1 remote.as=64500 local.address=192.0.2.2 local.role=ebgp afi=ip hold-time=5m keepalive-time=1m40s use-bfd=yes output.redistribute=static output.filter-chain=out
/routing/bgp/connection/add name=c6 instance=i1 remote.address=2001:db8::1 remote.as=64500 local.address=2001:db8::2 local.role=ebgp afi=ipv6 hold-time=5m keepalive-time=1m40s use-bfd=yes output.redistribute=static output.filter-chain=out
/routing/ospf/instance/add name=o2 version=2 router-id=192.0.2.2
/routing/ospf/instance/add name=o3 version=3 router-id=192.0.2.2
/routing/ospf/area/add name=a2 area-id=0.0.0.0 instance=o2
/routing/ospf/area/add name=a3 area-id=0.0.0.0 instance=o3
/routing/ospf/interface-template/add area=a2 interfaces=ether3 type=ptp cost=10 hello-interval=2s dead-interval=8s use-bfd=yes
/routing/ospf/interface-template/add area=a3 interfaces=ether3 type=ptp cost=10 hello-interval=2s dead-interval=8s use-bfd=yes
/routing/ospf/interface-template/add area=a2 interfaces=lo0 passive cost=1
/routing/ospf/interface-template/add area=a3 interfaces=lo0 passive cost=1"""


class Ros:
    """节点里的一台 CHR:ether1 是只能从节点里访问的管理口,ether2、ether3 各桥到 eth0、eth1。"""

    def __init__(self, n, mem=384):
        import lab

        self.n = n
        if not os.path.exists(IMG) or not os.path.exists("/dev/kvm"):
            raise lab.Fail(f"需要 {IMG} 和 /dev/kvm")
        n.sh(["qemu-img", "create", "-q", "-f", "qcow2", "-b", IMG, "-F", "raw", f"{n.dir}/disk.qcow2"])
        for i in (0, 1):
            n.ip(f"link add br{i} type bridge")
            n.ip(f"tuntap add chr{i} mode tap")
            for x in (f"chr{i}", f"eth{i}"):
                n.ip(f"link set {x} master br{i}")
                n.ip(f"link set {x} up")
            n.ip(f"link set br{i} up")
        n.ask(op="spawn", cwd=n.dir, output=f"{n.dir}/qemu.log", argv=[
            "qemu-system-x86_64", "-name", "rbird-interop", "-machine", "pc,accel=kvm", "-cpu", "host", "-smp", "1", "-m", str(mem), "-display", "none", "-serial", f"file:{n.dir}/serial.log",
            "-drive", f"file={n.dir}/disk.qcow2,if=virtio,format=qcow2",
            "-netdev", "user,id=m,restrict=on,hostfwd=tcp:127.0.0.1:18081-:80", "-device", "virtio-net-pci,netdev=m,mac=52:54:00:00:09:01",
            "-netdev", "tap,id=l,ifname=chr0,script=no,downscript=no", "-device", "virtio-net-pci,netdev=l,mac=52:54:00:00:09:02",
            "-netdev", "tap,id=o,ifname=chr1,script=no,downscript=no", "-device", "virtio-net-pci,netdev=o,mac=52:54:00:00:09:03"])
        lab.wait_until("RouterOS 起来", lambda: '"name"' in self.get("/system/identity"), 120, 1)

    def curl(self, *a):
        # RouterOS 自己最多做 60 秒
        return self.n.run(["curl", "-s", "-m", "70", "-u", "admin:", "-H", "content-type: application/json", *a], timeout=80)["out"]

    def get(self, path):
        return self.curl(f"http://127.0.0.1:18081/rest{path}")

    def __call__(self, script, must=True):
        r = self.curl("-X", "POST", "http://127.0.0.1:18081/rest/execute", "--data-binary", json.dumps({"script": script, "as-string": True}))
        try:
            out = json.loads(r).get("ret", r) if r.strip().startswith("{") else r
        except ValueError:
            out = r
        if must and re.search(r"failure|expected|syntax error|bad command|invalid|no such", out):
            raise AssertionError(f"RouterOS 不收:{script}\n{out}")
        return out


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30", "2001:db8::1/64"], [], 1)
    link(a, b, "eth1", "eth1", ["192.0.2.5/30", "2001:db8:5::1/64"], [], 2)
    a.dummy("lo0", "198.18.255.1/32", "2001:db8:ffff::1/128")
    ros = Ros(b)
    for x in SETUP.split("\n"):
        if out := ros(x).strip():
            print(f"RouterOS:{x[:60]} → {out[:300]}")
    d = t.dut(a, DUT)
    up = lambda: d("show protocols \"ros*\"").text.count("Established")
    est = lambda: up() == 2

    def table(path):
        """RouterOS 的路由:前缀 → 属性,去掉编号与时刻。"""
        keep = ("dst-address", "gateway", "bgp", "ospf", "active", "bgp.as-path", "bgp.communities", "bgp.large-communities", "bgp.med", "bgp.origin", "bgp.local-pref", "distance", "ospf.metric", "ospf.type", "immediate-gw")
        rows = json.loads(ros.get(path) or "[]")
        return "\n".join(sorted(json.dumps({k: v for k, v in r.items() if k in keep}, sort_keys=True) for r in rows if r.get("bgp") == "true" or r.get("ospf") == "true"))

    def attrs():
        """/ip/route 不给 BGP 属性,要从 /routing/route 取;看不到我方加的团体就等于没比。"""
        rows = [r for r in json.loads(ros.get("/routing/route") or "[]") if r.get("bgp") == "true" or any(k.startswith("bgp.") for k in r)]
        text = "\n".join(sorted(json.dumps({k: v for k, v in r.items() if k in ("dst-address", "active") or (k.startswith("bgp.") and "id" not in k and "session" not in k)}, sort_keys=True) for r in rows))
        if "64500:1:" not in text:
            raise AssertionError("取不到 RouterOS 收到的大团体:" + json.dumps(rows[:2]))
        return text

    def ready():
        x = d("show route").text
        return est() and all(y in x for y in ("203.0.113.0/24", "203.0.114.0/24", "2001:db8:b::/48", "198.18.255.2/32", "2001:db8:ffff::2/128")) and d("show ospf neighbors").text.count("Full/") == 2

    def snap(w, limit=90):
        try:
            lab.wait_until(w, ready, limit, 0.5)
        except lab.Timeout:
            print(d("show protocols").text, d("show ospf neighbors").text, d("show bfd sessions").text, d("show route").text, d.log()[-1500:], sep="\n--\n")
            for x in ("/routing/bgp/session", "/routing/bgp/connection", "/routing/ospf/neighbor", "/routing/ospf/interface", "/routing/bfd/session", "/ip/route", "/ipv6/route", "/ip/address", "/interface"):
                print(x, ros.get(x)[:1500])
            print(ros("/log/print without-paging", must=False)[-2500:])
            raise
        time.sleep(6)
        t.routes(w + ":收到", d("show route all where source != RTS_DEVICE && source != RTS_STATIC").raw)
        for v, p in (("v4", "/ip/route"), ("v6", "/ipv6/route")):
            t.rec(f"{w}:RouterOS 的 {v}", table(p))
        t.rec(w + ":RouterOS 收到的 BGP 属性", attrs())
        ss = [x.split() for x in d("show bfd sessions").text.split("\n") if re.search(r" eth[01] ", x)]
        t.rec(w + ":BFD", sorted((x[0], x[2]) for x in ss))
        t.rec(w + ":OSPF 邻居", sorted(x.split()[2] for x in d("show ospf neighbors").text.split("\n") if "eth1" in x))

    snap("开始")
    t.rec("RouterOS 看会话", re.sub(r"\s+", " ", " ".join(re.findall(r'"(?:remote\.capabilities|local\.capabilities|established|hold-time|keepalive-time|remote\.as|local\.as|use-bfd)":"[^"]*"', ros.get("/routing/bgp/session")))))
    for n in ("ros", "ros6"):
        t.times(f"协商结果 {n}", "\n".join(x for x in d(f"show protocols all {n}").raw.split("\n") if not re.search(r"pdates:|ithdraws:|messages|timer:", x)))
    # 更新与撤销,两个方向
    ros("/ip/route/remove [find dst-address=203.0.114.0/24]")
    lab.wait_until("对方撤销", lambda: "203.0.114.0/24" not in d("show route").text, 20, 0.3)
    d("disable s6")
    lab.wait_until("我方撤销", lambda: "2001:db8:a::/48" not in table("/ipv6/route"), 20, 0.5)
    t.rec("撤销后 RouterOS 的 v6", table("/ipv6/route"))
    d("enable s6")
    ros("/ip/route/add dst-address=203.0.114.0/24 blackhole")
    snap("恢复")
    # 静默断线:BFD 应在两秒内发现,BGP 与 OSPF 一起断;恢复后都回来
    for i in (0, 1):
        b.ip(f"link set chr{i} nomaster")
    t0 = time.monotonic()
    lab.wait_until("发现断线", lambda: up() == 0 and "Full/" not in d("show ospf neighbors").text, 12, 0.05)
    t.rec("断线两秒半内发现", time.monotonic() - t0 <= 2.5)
    for i in (0, 1):
        b.ip(f"link set chr{i} master br{i}")
    snap("断线恢复", 150)
    # 我方突然死掉再起来
    d.kill()
    lab.wait_until("没了", lambda: d.pid() is None)
    d.start()
    snap("我方重启后", 150)
