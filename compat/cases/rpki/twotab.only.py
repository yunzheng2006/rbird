"""过滤器用到几张 ROA 表,一张收齐、一张一直没有:没收齐齐就不判,一条也不先撤,只写警告。

四台同时跑,约七分钟:
- family:一个函数里 v4 查 r4、v6 查 r6,只给 r4。v4 通道照常重判;v6 的一直等,有警告。
- both:v4 通道要两张 roa4,乙表第 400 秒才给。之前一条不撤、有警告;给了以后判一次,撤对的那些。
- either:甲表判无效、而且乙表没判有效才拒。乙表晚到,最后该留的一条不少。
- fixed:v4 通道拿一个写死的 v6 前缀去查 r6:答案会随 r6 变,要等 r6。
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
V4 = {f"10.0.{k}.0/24" for k in range(N)}
V6 = {f"2001:db8:{k:x}::/48" for k in range(1, N)}
BAD4 = {f"10.0.{k}.0/24" for k in range(0, N, 10)}
# 甲表说无效、乙表给它放行
SAVED = {f"10.0.{k}.0/24" for k in range(0, N, 20)}
ROA4 = [[n, 24, 65000 if n in BAD4 else 64501] for n in sorted(V4)]
SECOND = [[n, 24, 64501] for n in sorted(V4 - BAD4 | SAVED)] + [[n, 24, 65000] for n in sorted(BAD4 - SAVED)]
ROA6 = [["2001:db8:ffff::/48", 48, 64501]]
T = "error wait time 1, 2; connect retry time 1; connect delay time 1;"
INV = "roa_check({}, net, bgp_path.last) = ROA_INVALID"
FILTERS = {
    "family": ("roa6 table second;", "roa6", "case net.type { NET_IP4: if " + INV.format("first") + " then reject; NET_IP6: if " + INV.format("second") + " then reject; } accept;"),
    "both": ("roa4 table second;", "roa4", "if " + INV.format("first") + " || " + INV.format("second") + " then reject; accept;"),
    "either": ("roa4 table second;", "roa4", "if " + INV.format("first") + " && roa_check(second, net, bgp_path.last) != ROA_VALID then reject; accept;"),
    "fixed": ("roa6 table second;", "roa6", "if roa_check(second, 2001:db8:ffff::/48, 64501) = ROA_VALID && " + INV.format("first") + " then reject; accept;"),
}


def dut(name):
    table, kind, body = FILTERS[name]
    return head(1) + f"""
roa4 table first;
{table}
protocol rpki one {{ roa4 {{ table first; }}; remote 192.0.2.2 port 8282; retry 8; refresh 900; expire 7200; }}
protocol rpki two {{ {kind} {{ table second; }}; remote 192.0.2.2 port 8283; retry 8; refresh 900; expire 7200; }}
filter imp {{ {body} }}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import filter imp; export none; }}; ipv6 {{ import filter imp; export none; }}; }}
"""


PEER = head(2) + "protocol static s4 { ipv4;\n" + "".join(f"  route {n} unreachable;\n" for n in sorted(V4)) + "}\nprotocol static s6 { ipv6;\n" + "".join(f"  route {n} unreachable;\n" for n in sorted(V6)) + f"""}}
protocol bgp src {{ debug {{ packets }}; local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import none; export all; }}; ipv6 {{ import none; export all; next hop self; }}; }}
"""


def run(t):
    import lab

    t0, c = time.monotonic(), {}
    for name in FILTERS:
        a, b = t.lab.node(name), t.lab.node(name + "peer")
        link(a, b, "eth0", "eth0", ["192.0.2.1/30", "2001:db8:f000::1/64"], ["192.0.2.2/30", "2001:db8:f000::2/64"])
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
        c[name] = (t.dut(a, dut(name)), gives[1], p, gives[0])
    table = lambda n, v: set(re.findall(r"^([0-9a-f.:]+/(?:24|48)) ", c[n][0](f"show route table master{v} protocol up").text, re.M))
    log = lambda n: c[n][0].log()
    late = [n for n in c if n != "family"]
    lab.wait_until("都收完", lambda: all(table(n, 6) == V6 for n in c) and all(table(n, 4) == V4 for n in c), 40)
    # 路由都放进来了,甲表才到:要撤的、不该先撤的都在表里
    for n in c:
        c[n][3](2, ROA4)
    lab.wait_until("甲表收齐", lambda: all(len(re.findall(r"^10\.", c[n][0]("show route table first").text, re.M)) == N for n in c), 30)
    lab.wait_until("family 的 v4 判好", lambda: table("family", 4) == V4 - BAD4, 20)
    time.sleep(3)
    before = {n: (table(n, 4), table(n, 6)) for n in c}
    for n in late:
        if "up.ipv4: Checked" in log(n):
            raise lab.Fail(f"{n}:表没收齐就判了")
        if before[n][0] != V4:
            raise lab.Fail(f"{n}:先撤了 {sorted(V4 - before[n][0])}")
    time.sleep(max(0, 395 - (time.monotonic() - t0)))
    for n in c:
        if (table(n, 4), table(n, 6)) != before[n]:
            raise lab.Fail(f"{n}:还没收齐就动了路由")
        said = re.findall(r"up\.(ipv[46]): (\d+) routes are still waiting to be checked again, no complete ROA set in second \(two is \w+\)", log(n))
        print(n, "警告", said)
        if len({x[0] for x in said}) != len(said) or not said or n == "family" and [x[0] for x in said] != ["ipv6"] or n != "family" and "ipv4" not in [x[0] for x in said]:
            raise lab.Fail(f"{n}:警告不对 {said}")
    for n in late:
        c[n][1](2, ROA6 if n == "fixed" else SECOND)
    want = {"both": V4 - BAD4, "either": V4 - (BAD4 - SAVED), "fixed": V4 - BAD4}
    for n, w in want.items():
        lab.wait_until(f"{n} 判好", lambda: table(n, 4) == w, 40)
    time.sleep(5)
    for n in c:
        if len(re.findall(r"up\.ipv4: Checked \d+ routes again", log(n))) != 1:
            raise lab.Fail(f"{n}:v4 不是正好判一次")
        if n in want and table(n, 4) != want[n] or "Got ROUTE-REFRESH" in c[n][2].log():
            raise lab.Fail(f"{n}:又变了,或请对端重发了")
    t.rec("各台都正好判一次,没请对端重发", len(c))
