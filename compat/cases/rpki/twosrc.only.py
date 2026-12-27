"""两个来源灌同一张 ROA 表:都收齐才判,只齐一个时一条也不撤。

三台同时跑,约六分钟:
- differ:两个来源内容不同,后一个第 60 秒才给。照头一个判该拒、后一个才放行的路由,一直都在。
- never:后一个永远连不上。一条不撤,满 300 秒写警告;停用它以后当场判。
- restart:同 never,内核协议开着平滑重启,用 -R 起动。恢复照常结束(最多多等 10 秒),路由写进内核,不因此去判。
官方不重判(RPKI-005),只给 rbird 跑。
"""
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402

COVERS = ["RPKI-013"]
N = 60
ALL = {f"10.0.{k}.0/24" for k in range(N)}
BAD = {f"10.0.{k}.0/24" for k in range(0, N, 10)}
# 头一个来源里只有别的 AS 的,后一个才放行
SAVED = {f"10.0.{k}.0/24" for k in range(0, N, 20)}
FIRST = [[n, 24, 65000 if n in BAD else 64501] for n in sorted(ALL)]
SECOND = [[n, 24, 64501] for n in sorted(SAVED)]
T = "error wait time 1, 2; connect retry time 1; connect delay time 1;"


def dut(two="", kernel=""):
    return head(1) + f"""
graceful restart wait 60;
roa4 table r4;
protocol rpki one {{ roa4 {{ table r4; }}; remote 192.0.2.2 port 8282; retry 8; refresh 900; expire 7200; }}
protocol rpki two {{ {two} roa4 {{ table r4; }}; remote 192.0.2.2 port 8283; retry 8; refresh 900; expire 7200; }}
filter imp {{ if roa_check(r4, net, bgp_path.last) = ROA_INVALID then reject; accept; }}
protocol kernel k4 {{ kernel table 3100; scan time 600; {kernel} ipv4 {{ import none; export where source = RTS_BGP; }}; }}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; graceful restart; {T} ipv4 {{ import filter imp; export none; }}; }}
"""


PEER = head(2) + "protocol static s { ipv4;\n" + "".join(f"  route {n} unreachable;\n" for n in sorted(ALL)) + f"""}}
protocol bgp src {{ debug {{ packets }}; local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; graceful restart; {T} ipv4 {{ import none; export all; }}; }}
"""


def run(t):
    import lab

    t0, c = time.monotonic(), {}
    for name in ("differ", "never", "restart"):
        a, b = t.lab.node(name), t.lab.node(name + "peer")
        link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
        gives = []
        for port in (8282, 8283):
            db = f"{b.dir}/db{port}"

            def give(serial, roas, mode="ok", db=db):
                with open(db + ".new", "w") as f:
                    json.dump({"serial": serial, "roas": roas, "mode": mode}, f)
                os.rename(db + ".new", db)

            give(1, [], "cut")
            gives.append(give)
            b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../rtr_server.py"), str(port), db, "2", f"{b.dir}/log{port}"], cwd="/", output=f"{b.dir}/err{port}")
        p = t.peer(b, PEER)
        k = "persist; graceful restart;" if name == "restart" else ""
        d = t.dut(a, dut(kernel=k), args=["-R"] if name == "restart" else [])
        c[name] = (d, gives, p, a)
    table = lambda n: set(re.findall(r"^(10\.\S+/24)", c[n][0]("show route protocol up").text, re.M))
    checked = lambda n: len(re.findall(r"up\.ipv4: Checked \d+ routes again", c[n][0].log()))
    kern = lambda: set(re.findall(r"(10\.0\.\d+\.0/24)", c["restart"][3].sh(["ip", "route", "show", "table", "3100"])))
    lab.wait_until("都收完", lambda: all(table(n) == ALL for n in c), 40)
    for n in c:
        c[n][1][0](2, FIRST)
    lab.wait_until("头一个来源收齐", lambda: all(len(re.findall(r"^10\.", c[n][0]("show route table r4").text, re.M)) == N for n in c), 30)
    lab.wait_until("恢复结束、写进内核", lambda: "Graceful restart done" in c["restart"][0].log() and kern() == ALL, 60)
    print(f"恢复在第 {time.monotonic() - t0:.0f} 秒结束")
    time.sleep(max(0, 58 - (time.monotonic() - t0)))
    for n in c:
        if table(n) != ALL or checked(n):
            raise lab.Fail(f"{n}:只齐了一个来源就动了:少 {sorted(ALL - table(n))},判过 {checked(n)} 次")
    c["differ"][1][1](2, SECOND)
    lab.wait_until("differ 判好", lambda: table("differ") == ALL - (BAD - SAVED), 40)
    time.sleep(max(0, 310 - (time.monotonic() - t0)))
    for n in ("never", "restart"):
        said = re.findall(r"up\.ipv4: (\d+) routes are still waiting to be checked again, no complete ROA set in r4 \(two is \w+\)\. Fix that source or disable it", c[n][0].log())
        print(n, "警告", said)
        if len(said) != 1 or table(n) != ALL or checked(n):
            raise lab.Fail(f"{n}:警告 {said},少 {sorted(ALL - table(n))},判过 {checked(n)} 次")
    if kern() != ALL:
        raise lab.Fail("restart:内核里的变了")
    c["never"][0]("disable two")
    c["restart"][0].write(dut("disabled;", "persist; graceful restart;"))
    c["restart"][0]("configure")
    for n in ("never", "restart"):
        lab.wait_until(f"{n} 停用以后当场判", lambda: table(n) == ALL - BAD, 15)
    lab.wait_until("内核跟着撤", lambda: kern() == ALL - BAD, 10)
    time.sleep(3)
    for n in c:
        if checked(n) != 1 or "Got ROUTE-REFRESH" in c[n][2].log():
            raise lab.Fail(f"{n}:不是正好判一次,或请对端重发了")
    t.rec("各台都正好判一次,没请对端重发", len(c))
