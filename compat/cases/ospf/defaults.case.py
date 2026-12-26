"""只写必填项的 OSPF v2 / v3:全部缺省值与官方比,并单独证明四个缺省确实在起作用。

  export 缺省 none
  ecmp 缺省开、上限 16:a 到 b 有 18 条等价链路,内核里应是 16 个下一跳
  graceful restart 缺省 aware:c 平滑重启,到它回到 Full 之前 a 的内核路由一条不动
    (停着的时候邻居仍显示 Full 证不了什么:dead 有 40 秒,不当帮手也是这样)
  check link 缺省开:c 那头的网卡放倒,a 立刻撤掉,不等 dead(缺省 40 秒)
  hello 缺省 10、dead 缺省 40:报文里写的是这两个数,实际也每 10 秒发一次;b 强杀后(链路还通)从最后一个 hello 起满 40 秒才撤
接口类型也是缺省(广播),要等满 40 秒的 wait 才选出 DR,所以这个用例要跑一分多钟。
"""
import json
import os
import re
import statistics
import struct
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import every, head, link  # noqa: E402
from ospfcap import Cap, must  # noqa: E402
from ospfnet import KERN, full, lsadb  # noqa: E402

import lab  # noqa: E402
import routemon  # noqa: E402

COVERS = ["OSPF-002", "OSPF-010", "OSPF-018", "OSPF-019", "M6-ospf-check-link"]
N = 18
AREA = '  area 0 {\n    interface "l*";\n  };\n'
BREAKS = [
    ("ecmp 缺省:到 b 的下一跳个数", "  area 0 {", "  ecmp no;\n  area 0 {"),
    ("ecmp 缺省:到 b 的下一跳个数", "  area 0 {", "  ecmp yes limit 17;\n  area 0 {"),
    ("gr 缺省:c 回到 Full 之前 a 的内核里动过的路由", "  area 0 {", "  graceful restart no;\n  area 0 {"),
    ("export 缺省 none:b 学到的外部路由", "  ipv4;\n", "  ipv4 { export all; };\n"),
    ("hello、dead 缺省:报文里写的", 'interface "l*";', 'interface "l*" { dead 41; };'),
    ("check link 缺省:2 秒之内撤掉", 'interface "l*";', 'interface "l*" { check link no; };'),
]
MUTATE = BREAKS[0][1:]
EMPTY_OK = {"gr 缺省:c 回到 Full 之前 a 的内核里动过的路由": "一条不动才对;BREAKS 里关掉 graceful restart 那处会让它非空,证明量得到"}
# 只为证明 export 不写时是 none:这两条不许出现在别人那里
OWN = "protocol static x4 { ipv4; route 198.51.100.0/24 unreachable; }\nprotocol static x6 { ipv6; route 2001:db8:100::/48 unreachable; }\n"


def conf(n, extra="", own=("", "")):
    out = head(n)
    for v, ver, lo in ((4, "v2", own[0]), (6, "v3", own[1])):
        area = AREA.replace("  area 0 {\n", f"  area 0 {{\n    stubnet {lo};\n") if lo else AREA
        out += f"protocol ospf {ver} core{v} {{\n  ipv{v};\n{extra}{area}}}\n"
    return out


def run(t):
    a, b, c = (t.lab.node(x) for x in "abc")
    for i in range(N):
        link(a, b, f"l{i}", f"l{i}", [f"192.0.2.{4 * i + 1}/30", f"2001:db8:{i + 1}::1/64"], [f"192.0.2.{4 * i + 2}/30", f"2001:db8:{i + 1}::2/64"], i + 1)
    link(a, c, "l90", "l90", ["203.0.113.1/30", "2001:db8:90::1/64"], ["203.0.113.2/30", "2001:db8:90::2/64"], 90)
    cap = Cap(a)
    pb = t.peer(b, conf(2, own=("198.18.255.2/32", "2001:db8:ffff::2/128")))
    pc = t.peer(c, conf(3, extra="  graceful restart yes;\n", own=("198.18.255.3/32", "2001:db8:ffff::3/128")))
    d = t.dut(a, conf(1) + KERN + OWN)
    far = {2: ("198.18.255.2", "2001:db8:ffff::2"), 3: ("198.18.255.3", "2001:db8:ffff::3")}

    def hops(n):
        got = {r["dst"].split("/")[0]: len(r.get("nexthops", [0])) for r in map(json.loads, a.routes(3100).splitlines())}
        return [got.get(x, 0) for x in far[n]]

    def state(what="l90"):
        return [re.findall(rf"(\S+)/\S+\s+\S+\s+{what}\s", d(f"show ospf neighbors {i}").text) for i in ("core4", "core6")]

    def calm(quiet=8, limit=90):
        last, since, end = None, time.monotonic(), time.monotonic() + limit
        while time.monotonic() - since < quiet:
            now = [a.routes(3100)] + [lsadb(d(f"show ospf lsadb core{v}").text) for v in (4, 6)]
            if now != last:
                last, since = now, time.monotonic()
            if time.monotonic() > end:
                raise lab.Timeout("一直没有静止")
            time.sleep(0.5)

    index = int(a.sh(["ip", "-o", "link", "show", "dev", "l90"]).split(":")[0])
    ours = lambda v: [o for i, sent, _, o in cap.packets() if sent and i == index and o[:2] == bytes([v, 1])]
    lab.wait_until("发出 hello", lambda: ours(2) and ours(3), 20, 0.5)
    # v2 的 dead 是 4 字节,v3 是 2 字节
    said = []
    for v in (2, 3):
        o = ours(v)[-1]
        said.append((*struct.unpack("!H", o[28:30] if v == 2 else o[24:26]), *struct.unpack("!I" if v == 2 else "!H", o[32:36] if v == 2 else o[26:28])))
    must(t, "hello、dead 缺省:报文里写的", said, [(10, 40), (10, 40)])
    if t.mutate and said != [(10, 40), (10, 40)]:
        return  # 时限改坏了,邻居起不来;要红的那条上面已经记下
    lab.wait_until("邻居都到 Full", lambda: all(full(d, i, N + 1) for i in ("core4", "core6")), 90, 0.5)
    lab.wait_until("学到 b、c", lambda: every(hops(2) + hops(3), bool, 4), 60, 0.5)
    calm()

    # 一、全部缺省值
    for x in ("show protocols all core4", "show protocols all core6"):
        t.times(x, "\n".join(y for y in d(x).raw.split("\n") if "pdates:" not in y))
    for x in ("show ospf core4", "show ospf core6", "show ospf interface core4", "show ospf interface core6"):
        t.cmd(d, x)
    for v in (2, 3):
        mine = [o for i, sent, _, o in cap.packets() if sent and i == index and o[:2] == bytes([v, 1])]
        t.rec(f"v{v} hello 全文", mine[-1].hex() if mine else "没有")
    gaps = []
    for v in (2, 3):
        at = [x for x, i, sent, _, o in cap.timed() if sent and i == index and o[:2] == bytes([v, 1])]
        gaps.append([round(y - x, 2) for x, y in zip(at, at[1:])][1:])
    print(f"{t.impl} hello 实际间隔:{gaps}", flush=True)
    must(t, "hello 缺省:实际间隔", [len(g) >= 3 and round(statistics.median(g)) for g in gaps], [10, 10])
    t.rec("内核", a.routes(3100))
    for i in ("core4", "core6"):
        t.rec("数据库 " + i, lsadb(d("show ospf lsadb " + i).raw))
    must(t, "ecmp 缺省:到 b 的下一跳个数", hops(2), [16, 16])

    must(t, "export 缺省 none:b 学到的外部路由", [pb(f"show route {x}").code for x in ("198.51.100.0/24", "2001:db8:100::/48")], [8001, 8001])

    # 二、c 平滑重启
    mon = routemon.Mon(a)
    pc.birdc("graceful", "restart")
    lab.wait_until("c 退出", lambda: pc.pid() is None, 15)
    time.sleep(3)
    must(t, "gr 缺省:c 停着时 a 看到的邻居", state(), [["Full"], ["Full"]])
    pc.args.append("-R")
    pc.start()
    lab.wait_until("c 起来", lambda: any(full(pc, i, 1) for i in ("core4", "core6")), 90, 0.02)
    back = time.time()
    lab.wait_until("c 回来", lambda: all(full(pc, i, 1) for i in ("core4", "core6")) and state() == [["Full"], ["Full"]], 90, 0.5)
    calm()
    moved = mon.stop().pick(table=3100)
    # 官方作为重启的一方,宣布重启结束之后会冲掉自己的 router-LSA、5 秒后再发,那是 c 引起的,分开记
    must(t, "gr 缺省:c 回到 Full 之前 a 的内核里动过的路由", [f"{x.op} {x.net}" for x in moved if x.at < back], [])
    t.rec("gr 缺省:c 回来之后动过的", sorted(f"{x.op} {x.net}" for x in moved if x.at >= back))
    t.rec("平滑重启之后的内核", a.routes(3100))

    # 三、c 那头放倒:a 这头还是 up,只是没了载波
    t0 = time.monotonic()
    c.ip("link set l90 down")
    end = t0 + 60
    gone = {}
    while len(gone) < 2 and time.monotonic() < end:
        if "邻居" not in gone and state() == [[], []]:
            gone["邻居"] = time.monotonic() - t0
        if "路由" not in gone and hops(3) == [0, 0]:
            gone["路由"] = time.monotonic() - t0
        time.sleep(0.01)
    print(f"{t.impl} check link:从放倒到撤掉 " + "、".join(f"{k} {v:.3f} 秒" for k, v in sorted(gone.items())), flush=True)
    must(t, "check link 缺省:2 秒之内撤掉", {k: gone.get(k, 99) < 2 for k in ("邻居", "路由")}, {"邻居": True, "路由": True})
    calm()
    t.rec("放倒之后的内核", a.routes(3100))

    # 四、b 强杀,链路还通:只能等 dead
    l0 = int(a.sh(["ip", "-o", "link", "show", "dev", "l0"]).split(":")[0])
    must(t, "强杀之前 l0 上的邻居", state("l0"), [["Full"], ["Full"]])
    pb.kill()
    left, end = {}, time.monotonic() + 60
    while len(left) < 2 and time.monotonic() < end:
        for v, s in zip((2, 3), state("l0")):
            if not s:
                left.setdefault(v, time.time())
        time.sleep(0.05)
    took = []
    for v in (2, 3):
        last = [x for x, i, sent, _, o in cap.timed() if not sent and i == l0 and o[:2] == bytes([v, 1])][-1]
        took.append(round(left[v] - last, 2) if v in left else 99)
    print(f"{t.impl} dead 缺省:最后一个 hello 之后 {took} 秒撤掉邻居", flush=True)
    must(t, "dead 缺省:最后一个 hello 之后 40 秒撤掉", [39.5 <= x <= 41.5 for x in took], [True, True])
