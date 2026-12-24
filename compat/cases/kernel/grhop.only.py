"""带 -R 接手后放开的那一刻,不能先按还没算好的下一跳写一遍内核再改回来(KRN-026)。

iBGP 走环回:下一跳平时靠 OSPF 从 eth0 走,另有一条优先级低的静态兜底从 eth1 走。对端的会话先关着,等 OSPF 到 Full
之后 4 到 6 秒才打开:OSPF 重发 LSA 有 5 秒最短间隔,这样会话收齐、放开的时刻正好落在被测算出路由的前后。先放开
的话,全部前缀会短暂改走兜底那条路。最后的样子和接手之前一样,只看前后看不出来,要旁听内核。
(不关着的话,对端内核里还有去被测的旧路由,会话在 OSPF 通之前就建起来了,官方也会先走约 10 秒兜底,分不出好坏。)

官方停下,换被测带 -R 起来,旁听到停稳。判:没有一条写到过 eth1,也没删过。并着跑几场,时机各不相同。
`WHO=bird` 换成官方接官方,只打印不判。`FWD=late` 等换之前才打开转发,缺省一开始就开。`TICK=5` 把被测的 OSPF 节拍
放大:放开落在"重算排上了、还没做"这一段的机会变大,看这时会不会先写兜底。"""
import concurrent.futures
import datetime
import ipaddress
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["KRN-026"]
N, ROUNDS, AT_ONCE = 300, int(os.environ.get("ROUNDS", "40")), 5
WHO = os.environ.get("WHO", "rbird")
FWD, TICK = os.environ.get("FWD", "early"), int(os.environ.get("TICK", "1"))
NETS = {f"2001:db8:8:{i:x}::/64" for i in range(1, N + 1)}
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"


def ospf(tick):
    return f"""protocol ospf v3 o {{ tick {tick}; ipv6 {{ import all; export none; }}; area 0 {{ interface "eth0" {{ type ptp; hello 1; dead 4; }}; interface "lo0" {{ stub; }}; }}; }}"""


CONF = head(1).replace("log iso long;", "log iso long ms;") + f"""debug protocols {{ states, events }};
graceful restart wait 60;
protocol kernel k6 {{ graceful restart on; kernel table 3100; metric 640; scan time 20; ipv6 {{ export where source != RTS_DEVICE; }}; }}
protocol static back {{ ipv6 {{ preference 140; }}; route 2001:db8::102/128 via 2001:db8:2::2; }}
{ospf(TICK)}
protocol bgp i {{ local 2001:db8::101 as 64500; neighbor 2001:db8::102 as 64500; multihop; graceful restart on; {T} ipv6 {{ import all; export none; }}; }}
"""
PEER = head(2) + f"""protocol kernel k6 {{ kernel table 3100; metric 640; scan time 20; ipv6 {{ export where source != RTS_STATIC; }}; }}
protocol static s {{ ipv6; {" ".join(f"route {x} unreachable;" for x in sorted(NETS))} }}
{ospf(1)}
protocol bgp d {{ local 2001:db8::102 as 64500; neighbor 2001:db8::101 as 64500; multihop; graceful restart on; {T} ipv6 {{ import none; export where source = RTS_STATIC; next hop self; }}; }}
"""


def norm(x):
    return str(ipaddress.ip_network(x))


def forward(n):
    n.sysctl("net.ipv4.ip_forward", 1)
    n.sysctl("net.ipv6.conf.all.forwarding", 1)


def one(t, k):
    import lab
    import routemon

    a, b = t.lab.node(f"a{k}"), t.lab.node(f"b{k}")
    link(a, b, "eth0", "eth0", ["2001:db8:1::1/64"], ["2001:db8:1::2/64"], 1)
    link(a, b, "eth1", "eth1", ["2001:db8:2::1/64"], ["2001:db8:2::2/64"], 2)
    for n, ip in ((a, "2001:db8::101/128"), (b, "2001:db8::102/128")):
        n.dummy("lo0", ip)
        n.ip("-6 rule add pref 100 lookup 3100")
    forward(b)
    if FWD == "early":
        forward(a)
    d, p = a.daemon("bird", CONF), b.daemon("bird", PEER)
    kern = lambda: {norm(x.split()[0]): x for x in a.sh(["ip", "-6", "route", "show", "table", "3100"], check=False).split("\n") if x}
    right = lambda: len(m := {x: y for x, y in kern().items() if x in NETS}) == N and all("dev eth0" in y for y in m.values())
    lab.wait_until("写齐,都走 eth0", right, 60, 0.3)
    # 各场错开一点,换掉的时刻落在一秒里的不同地方
    time.sleep(2 + k * 0.13 % 1)
    index = {x.split(": ")[1].split("@")[0]: int(x.split(": ")[0]) for x in a.sh(["ip", "-o", "link"]).split("\n") if x}
    if FWD == "late":
        forward(a)
        time.sleep(1)
    assert a.sh(["cat", "/proc/sys/net/ipv6/conf/all/forwarding"]).strip() == "1"
    mon = routemon.Mon(a)
    d("graceful restart")
    lab.wait_until("没了", lambda: d.pid() is None, 20)
    n = len(d.log())
    p("disable d")
    d.impl, d.args = WHO, ["-R"]
    d.start()
    lab.wait_until("OSPF 到 Full", lambda: re.search("to Full$", d.log()[n:], re.M), 40, 0.05)
    late = 4 + 2 * k / ROUNDS
    time.sleep(late)
    p("enable d")
    lab.wait_until("放开", lambda: "Graceful restart done" in d.log()[n:], 70, 0.1)
    # OSPF 重发 LSA 有 5 秒最短间隔,走回 eth0 可能要等它
    try:
        lab.wait_until("走回 eth0", right, 15, 0.1)
    except lab.Timeout:
        pass
    time.sleep(1)
    r = mon.stop()
    log = d.log()[n:]
    at = lambda pat: [datetime.datetime.fromisoformat(x).timestamp() for x in re.findall(rf"^(\S+ \S+) <.*(?:{pat})", log, re.M)]
    done = at("Graceful restart done")[0]
    ev = [e for e in r.events if e.table == 3100 and e.net in NETS]
    wrong = {e.net for e in ev if e.op != "del" and any(h[2] == index["eth1"] for h in e.hops)}
    gone = {e.net for e in ev if e.op == "del"}
    way = {}
    for e in ev:
        if e.op != "del":
            way.setdefault(e.net, []).append((e.at, "兜底" if any(h[2] == index["eth1"] for h in e.hops) else "eth0"))
    # 每种写法有多少条,各在放开后多少毫秒写的(取最早和最晚)
    shape = {}
    for v in way.values():
        x = shape.setdefault("→".join(w for _, w in v), [0] + [[9e9, -9e9] for _ in v])
        x[0] += 1
        for q, (tm, _) in zip(x[1:], v):
            q[0], q[1] = min(q[0], round((tm - done) * 1000)), max(q[1], round((tm - done) * 1000))
    calc = [round(x - done, 2) for x in at("Starting routing table calculation$")]
    full = [round(x - done, 2) for x in at("to Full$")]
    up = [round(x - done, 2) for x in at("i: BGP session established")]
    # 要在停掉程序之前看:停了路由就清了
    good = right()
    # 从第一条写错到最后一条改回,多久(毫秒)
    bad = [x for v in way.values() for x in v if x[1] == "兜底"]
    span = round((max(tm for v in way.values() for tm, w in v if w == "eth0") - min(bad)[0]) * 1000) if bad and good else None
    print(f"{WHO} 转发 {FWD} tick {TICK} 第 {k} 场(Full 后 {late:.2f} 秒放行会话):写法 {shape};写错 {len(wrong)} 条,持续 {span} 毫秒;删过 {len(gone)} 条;停稳后{'都走 eth0' if good else '不对'};相对放开(秒):OSPF Full {full},iBGP 建立 {up},OSPF 重算 {calc}", flush=True)
    d.stop()
    p.stop()
    return not wrong and not gone and good


def run(t):
    with concurrent.futures.ThreadPoolExecutor(AT_ONCE) as ex:
        ok = list(ex.map(lambda k: one(t, k), range(ROUNDS)))
    print(f"{WHO} 转发 {FWD} tick {TICK}:{ROUNDS} 场,走错过或删过的 {ok.count(False)} 场", flush=True)
    assert WHO == "bird" or all(ok), "放开时写错过下一跳"
