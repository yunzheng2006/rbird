"""带 -R 接手后放开的那一刻,不能先按还没算好的下一跳写一遍内核再改回来(KRN-026)。

iBGP 走环回:下一跳平时靠 OSPF 从 eth0 走,另有一条优先级低的静态兜底从 eth1 走。要踩中的时机是"OSPF 重算已经排上、
还没开始"时会话收齐、放开:这时先写内核,全部前缀会短暂改走兜底。最后的样子和接手之前一样,要旁听内核才看得出来。
对端的环回由一条外部 LSA 宣告。换的时候先收回,会话也关着;等 OSPF 通了、去被测的路也有了,再差不多同时放出 LSA、
打开会话。去对端有兜底可走,所以会话不必等重算就能建起来。每场从日志看有没有踩中,没踩中的不能当"没有问题"。

官方停下,换被测带 -R 起来,旁听到停稳。官方踩中这个时机也先写兜底(登记在 KRN-026),所以只判:没删过、最后都改回、
已经算完再放开时不写错。按时机分类打印场数和持续时间,用来和官方比。
`WHO=bird` 换成官方接官方,判法相同。`FWD=late` 等换之前才打开转发,缺省一开始就开。`TICK=5` 把被测的 OSPF 节拍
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


def ospf(tick, export="none", lo='interface "lo0" { stub; };'):
    return f"""protocol ospf v3 o {{ tick {tick}; ipv6 {{ import all; export {export}; }}; area 0 {{ interface "eth0" {{ type ptp; hello 1; dead 4; }}; {lo} }}; }}"""


CONF = head(1).replace("log iso long;", "log iso long ms;") + f"""debug protocols {{ states, events }};
graceful restart wait 60;
protocol kernel k6 {{ graceful restart on; kernel table 3100; metric 640; scan time 20; ipv6 {{ export where source != RTS_DEVICE; }}; }}
protocol static back {{ ipv6 {{ preference 140; }}; route 2001:db8::102/128 via 2001:db8:2::2; }}
{ospf(TICK)}
protocol bgp i {{ local 2001:db8::101 as 64500; neighbor 2001:db8::102 as 64500; multihop; graceful restart on; {T} ipv6 {{ import all; export none; }}; }}
"""
PEER = head(2) + f"""protocol kernel k6 {{ kernel table 3100; metric 640; scan time 20; ipv6 {{ export where source != RTS_STATIC; }}; }}
protocol static s {{ ipv6; {" ".join(f"route {x} unreachable;" for x in sorted(NETS))} }}
{ospf(1, 'where proto = "lb"', "")}
protocol static lb {{ ipv6; route 2001:db8::102/128 via "lo0"; }}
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
    p("disable lb")
    d.impl, d.args = WHO, ["-R"]
    d.start()
    lab.wait_until("OSPF 到 Full", lambda: re.search("to Full$", d.log()[n:], re.M), 40, 0.05)
    # 双方重发 LSA 都有 5 秒最短间隔,等过了再动
    # 对端那条路可能是接手前留下的,它重算之后会先没掉,等被测发了新的 LSA 才又有
    back = lambda: "2001:db8::101" in b.sh(["ip", "-6", "route", "show", "table", "3100"])
    for _ in range(2):
        time.sleep(3)
        lab.wait_until("对端有去被测的路", back, 40, 0.1)
    time.sleep(6)
    # 正数:先放 LSA 再开会话。会话从打开到建立大约要 1 秒
    late = -0.9 + 1.2 * k / ROUNDS
    p("enable lb" if late > 0 else "enable d")
    time.sleep(abs(late))
    p("enable d" if late > 0 else "enable lb")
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
    plan = [round(x - done, 2) for x in at("Scheduling routing table calculation")]
    # 看最后那一次重算:它在放开之前就开始了,放开时排上了还没开始,还是放开时连排都没排上
    hit = "已算完" if calc[-1] < -0.02 else "踩中" if plan[-1] <= 0 else "还没排上"
    print(f"{WHO} 转发 {FWD} tick {TICK} 第 {k} 场(LSA 之后 {late:.2f} 秒开会话,{hit}):写法 {shape};写错 {len(wrong)} 条,持续 {span} 毫秒;删过 {len(gone)} 条;停稳后{'都走 eth0' if good else '不对'};相对放开(秒):OSPF Full {full},iBGP 建立 {up},OSPF 排上 {plan[-3:]},重算 {calc[-3:]}", flush=True)
    d.stop()
    p.stop()
    return hit, not wrong, span, not gone and good


def run(t):
    with concurrent.futures.ThreadPoolExecutor(AT_ONCE) as ex:
        v = list(ex.map(lambda k: one(t, k), range(ROUNDS)))
    for name in ("踩中", "还没排上", "已算完"):
        x = [r for r in v if r[0] == name]
        ms = sorted(r[2] for r in x if r[2] is not None)
        print(f"{WHO} 转发 {FWD} tick {TICK} {name} {len(x)} 场,其中写错 {sum(not r[1] for r in x)} 场,持续毫秒 {ms}", flush=True)
    # 重算还没开始就放开时先写兜底,官方每次也这样;不许比官方多出来的是:删路由、停稳后没改回,或已经算完还写错
    assert all(r[3] for r in v), "删过路由,或停稳后没改回"
    assert all(r[1] for r in v if r[0] == "已算完"), "已经算完才放开,还是写错"
    assert any(r[0] == "踩中" for r in v), "一场都没踩中,等于没测"
