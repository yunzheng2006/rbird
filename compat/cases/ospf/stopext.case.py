"""停机时邻居看到什么:先断邻居,不能先把引入的外部 LSA 一条条冲掉。

官方关机时一口气停完全部协议,之后才清路由表,OSPF 看不到清出来的撤销;邻居马上收到空的 hello,
外部 LSA 原样留在它的库里。反过来也查:从 OSPF 学来、发给 BGP 对端的路由,断开之前不许撤给它;平滑重启时内核里的
一条不许动。两种停法(普通、平滑重启)、信号停、BGP 与 OSPF 在配置里的两种先后都比。
"""
import datetime
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402
from ospfnet import full, ospf  # noqa: E402

COVERS = ["OSPF-012", "OSPF-018"]
MUTATE = ("route 198.51.100.0/24 unreachable;", "route 198.51.101.0/24 unreachable;")
# 每种停法之前都有正对照:真冲刷一条,b 的日志认得出;BGP 对端的日志认得出更新。旁听另由普通停法证明看得到清内核
EMPTY_OK = {
    "普通:BGP 对端先收到的更新": "停下时不该先撤路由",
    "普通:core4 断开之前收到的冲刷": "停下时不该先冲刷",
    "普通:core6 断开之前收到的冲刷": "停下时不该先冲刷",
    "平滑重启:BGP 对端先收到的更新": "停下时不该先撤路由",
    "平滑重启:core4 断开之前收到的冲刷": "停下时不该先冲刷",
    "平滑重启:core6 断开之前收到的冲刷": "停下时不该先冲刷",
    "信号:BGP 对端先收到的更新": "停下时不该先撤路由",
    "信号:core4 断开之前收到的冲刷": "停下时不该先冲刷",
    "信号:core6 断开之前收到的冲刷": "停下时不该先冲刷",
    "普通,OSPF 写在 BGP 前面:BGP 对端先收到的更新": "停下时不该先撤路由",
    "普通,OSPF 写在 BGP 前面:core4 断开之前收到的冲刷": "停下时不该先冲刷",
    "普通,OSPF 写在 BGP 前面:core6 断开之前收到的冲刷": "停下时不该先冲刷",
    "平滑重启:内核里动过的": "平滑重启要留着内核路由",
}
N = int(os.environ.get("STOP_N", 600))  # 每族条数,最多 16000;大了要另给 STOP_WAIT
WAIT = float(os.environ.get("STOP_WAIT", 1))  # 各处等待上限的倍数
PTP = "type ptp; cost 10;"
FAST = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
WAYS = [("普通", "down", False), ("平滑重启", "graceful restart", False), ("信号", None, False), ("普通,OSPF 写在 BGP 前面", "down", True)]
# 条数多时再加一种:路由还在往里灌,OSPF 手里积着没发完的,这时停。停在哪一条每次不同,只比有没有先冲刷、断得快不快
if N >= 4000:
    WAYS.append(("灌到一半", None, False))


def ms(x):
    # dead 调大:没收到空的 hello 就要等很久才断,一眼看得出
    return x.replace("log iso long;", "log iso long ms;").replace("dead 4;", "dead 20;")


def dut(first):
    igp = ospf("a", {"to-b": PTP}, exp="where source ~ [ RTS_BGP, RTS_STATIC ]")
    out = "next hop self; export where source ~ [ RTS_OSPF_EXT1, RTS_OSPF_EXT2 ];"
    bgp = f"""protocol bgp up {{ local 192.0.2.9 as 64500; neighbor 192.0.2.10 as 64501; graceful restart on; {FAST}
  ipv4 {{ import all; {out} }}; ipv6 {{ import all; {out} }}; }}
"""
    kern = "".join(f"protocol kernel k{v} {{ graceful restart; kernel table 3100; scan time 600; ipv{v} {{ import none; export where source ~ [ RTS_BGP, RTS_OSPF_EXT1, RTS_OSPF_EXT2 ]; }}; }}\n" for v in (4, 6))
    own = "protocol static s4 { ipv4; route 198.51.100.0/24 unreachable; }\nprotocol static s6 { ipv6; route 2001:db8:100::/48 unreachable; }\n"
    return ms(head(1) + kern + own + (igp + bgp if first else bgp + igp))


def far():
    r4 = "".join(f"route 198.18.{i // 64}.{i % 64 * 4}/30 unreachable;\n" for i in range(N))
    r6 = "".join(f"route 2001:db8:{0x1000 + i:x}::/48 unreachable;\n" for i in range(N))
    return ms(head(3)) + f"""protocol static r4 {{ ipv4; {r4} }}
protocol static r6 {{ ipv6; {r6} }}
protocol bgp d {{ debug {{ states, events, packets }}; local 192.0.2.10 as 64501; neighbor 192.0.2.9 as 64500; graceful restart on; {FAST}
  ipv4 {{ import all; export where source = RTS_STATIC; }}; ipv6 {{ import all; export where source = RTS_STATIC; }}; }}
"""


M = 50
B4 = "protocol static x4 { ipv4; " + "".join(f"route 203.0.113.{i * 4}/30 unreachable; " for i in range(M)) + "}\n"
B6 = "protocol static x6 { ipv6; " + "".join(f"route 2001:db8:{0xf000 + i:x}::/48 unreachable; " for i in range(M)) + "}\n"


def left(b, i):
    """b 的库里还有几条 a 引入的外部 LSA(没被冲掉的)。"""
    rows = [x.split() for x in b(f"show ospf lsadb {i} global").text.split("\n")]
    return sum(len(f) == 6 and f[2] == "192.0.2.1" and re.fullmatch("[0-9a-f]{8}", f[3]) is not None and int(f[4]) < 3600 for f in rows)


def flush(x, i):
    """这一行日志是不是 b 收到了 a 的 LSA 冲刷(老化时间 3600)。官方的写法:Type、Id、Rt、Seq、Age 依次排。"""
    return re.search(rf" {i}: +LSA +Type: \w+, .*Rt: 192\.0\.2\.1, Seq: \w+, Age: 3600\b", x) is not None


def run(t):
    import lab
    import routemon

    for k, (name, how, first) in enumerate(WAYS):
        a, bn, cn = (t.lab.node(f"{x}{k}") for x in "abc")
        link(a, bn, "to-b", "to-a", ["192.0.2.5/30", "2001:db8:1::1/64"], ["192.0.2.6/30", "2001:db8:1::2/64"], 1)
        link(a, cn, "eth1", "eth0", ["192.0.2.9/30", "2001:db8:2::1/64"], ["192.0.2.10/30", "2001:db8:2::2/64"], 2)
        b = t.peer(bn, ms(head(2) + B4 + B6 + ospf("b", {"to-a": PTP}, exp='where source = RTS_STATIC').replace("  \n", "  debug { states, events, packets };\n", 1).replace("ospf v3 core6 {\n", "ospf v3 core6 {\n  debug { states, events, packets };\n")))
        c = t.peer(cn, far())
        d = t.dut(a, dut(first))
        d.wait_proto("up")
        half = name == "灌到一半"
        if half:
            # 查一次库要几十毫秒,那时已经灌完了:盯 b 的日志,见到 a 的第一批外部 LSA 就停
            come = re.compile(r"Installing LSA: Type: 4005, .*Rt: 192\.0\.2\.1,")
            lab.wait_until("b 收到第一批", lambda: come.search(b.log()), 60 * WAIT, 0.002)
        lab.wait_until("b 收全", lambda: half or all(full(b, i, 1) and left(b, i) >= N for i in ("core4", "core6")), 60 * WAIT, 0.3)
        got = lambda: [c(f"show route count protocol d table master{v}").text.split(" of ")[0].split()[-1] for v in (4, 6)]
        lab.wait_until("c 收全", lambda: half or got() == [str(M)] * 2, 20 * WAIT, 0.3)
        lab.wait_until("内核写全", lambda: half or len(a.routes(3100).splitlines()) == 2 * (N + M), 20 * WAIT, 0.3)
        if not half:
            time.sleep(3)
            # 正对照:真冲刷一条,b 的日志里必须认得出,否则后面的"收到 0 条"不算数
            had, mark = [left(b, i) for i in ("core4", "core6")], len(b.log())
            for s in ("s4", "s6"):
                d(f"disable {s}")
            lab.wait_until("没测到:真冲刷时 b 的日志认不出", lambda: [any(flush(x, i) for x in b.log()[mark:].split("\n")) for i in ("core4", "core6")] == [True, True], 20)
            for s in ("s4", "s6"):
                d(f"enable {s}")
            lab.wait_until("撤掉的又宣告", lambda: [left(b, i) for i in ("core4", "core6")] == had, 30, 0.3)
            if not re.search(r"\bd: Got UPDATE", c.log()):
                raise lab.Fail("没测到:BGP 对端的日志里认不出更新")
            time.sleep(3)
            t.rec(f"{name}:停之前 b 库里 a 的外部 LSA", [left(b, i) for i in ("core4", "core6")])
        mon = routemon.Mon(a)
        cat = len(c.log())
        at, t0 = len(b.log()), datetime.datetime.now()
        if how:
            d.birdc(*how.split())
        else:
            d.signal(15)
        lab.wait_until("退出", lambda: d.pid() is None, 20 * WAIT)
        took = (datetime.datetime.now() - t0).total_seconds()
        lab.wait_until("b 断开邻居", lambda: all(full(b, i, 0) for i in ("core4", "core6")), 40, 0.05)
        time.sleep(1)
        rest = [left(b, i) for i in ("core4", "core6")]
        if half:
            print(f"{t.impl} {name}:停下时 b 已收到 {rest} 条,共 {N}", flush=True)
            if not any(x < N for x in rest):
                raise AssertionError(f"没有停在半路:{rest}")
        else:
            t.rec(f"{name}:停之后 b 库里 a 的外部 LSA", rest)
        r = mon.stop()
        if how == "graceful restart":
            t.rec(f"{name}:内核里动过的", len(r.pick(table=3100)))
        elif not half:
            # 正对照:普通停法要清内核,旁听必须看得到
            t.rec(f"{name}:旁听看得到清内核", len(r.pick(table=3100)) > 0)
        said = re.findall(r"d: (Got \w+|.*[Cc]onnection.*|Received: .*)", c.log()[cat:])
        said = [x for x in said if x != "Got KEEPALIVE"]
        print(f"{t.impl} {name}:BGP 对端收到 {said[:6]}", flush=True)
        if not half:
            t.rec(f"{name}:BGP 对端先收到的更新", sum(x == "Got UPDATE" for x in said))
            t.rec(f"{name}:BGP 对端还留着几条", got())
        log = b.log()[at:].split("\n")
        for i in ("core4", "core6"):
            flushed, gone = 0, None
            for x in log:
                if f" {i}: " not in x:
                    continue
                # 灌到一半时邻居可能还在 Loading
                if re.search(r"Neighbor .* changed state from \w+ to (Init|Down)", x):
                    gone = datetime.datetime.fromisoformat(x[:23])
                    break
                flushed += flush(x, i)
            dt = (gone - t0).total_seconds() if gone else None
            print(f"{t.impl} {name} {i}:断开前收到冲刷 {flushed} 条,{dt} 秒后断开,进程 {took:.2f} 秒后退出", flush=True)
            t.rec(f"{name}:{i} 断开之前收到的冲刷", flushed)
            t.rec(f"{name}:{i} 两秒之内断开", dt is not None and dt <= 2)
