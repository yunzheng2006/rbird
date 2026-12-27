"""起动时 ROA 只到了一半,路由先到:漏放的、错拒的,都在首次收齐后自己改过来。

核四处:主表、内核、eBGP 对端、iBGP 对端。只动结论变了的,不请对端重发;之后 ROA 再变,已收的不动。
官方不会自己改(RPKI-005),所以只给 rbird 跑;拿官方跑应当在"主表"那一步见红。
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
EMPTY_OK = {"请对端重发几次": "本机重判,一次都不该请对端重发;对端日志抓没抓到,由会话建立那一行核"}
N = 300
nth = lambda k: f"10.{k >> 8}.{k & 255}.0/24"
WHOLE = [(nth(k), 24, 65000) for k in range(N) if k % 10 in (0, 1)] + [(nth(k), 24, 64501) for k in range(N) if k % 10 not in (0, 2)]
# 先到的:该放行的那三十条只见到别的 AS 的;无效的三十条一条没见到;有效的见到一半
HALF = [r for r in WHOLE if (k := int(r[0].split(".")[1]) * 256 + int(r[0].split(".")[2])) % 10 == 1 and r[2] == 65000 or k % 10 > 2 and k < N / 2]
BAD = {nth(k) for k in range(0, N, 10)}
LOST = {nth(k) for k in range(1, N, 10)}
ALL = {nth(k) for k in range(N)}

# 三个邻居同在 b 上,往外发都要写 next hop self:不写就照协议保留原下一跳 192.0.2.2,那是 b 自己的地址,b 会当无效全拒掉
T = "error wait time 1, 2; connect retry time 1; connect delay time 1;"
DUT = head(1) + f"""
roa4 table r4;
protocol rpki rtr {{ roa4 {{ table r4; }}; remote 192.0.2.2 port 8282; retry 8; refresh 900; expire 7200; }}
filter imp {{ if roa_check(r4, net, bgp_path.last) = ROA_INVALID then reject; accept; }}
protocol kernel k4 {{ kernel table 3100; scan time 600; ipv4 {{ import none; export where source = RTS_BGP; }}; }}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import filter imp; export none; }}; }}
protocol bgp out {{ local 192.0.2.1 as 64500; neighbor 192.0.2.3 as 64503; {T} ipv4 {{ import none; export all; next hop self; }}; }}
protocol bgp mate {{ local 192.0.2.1 as 64500; neighbor 192.0.2.4 as 64500; {T} ipv4 {{ import none; export all; next hop self; }}; }}
"""
PEER = head(2) + "ipv4 table mine;\nprotocol static s { ipv4 { table mine; };\n" + "".join(f"  route {nth(k)} unreachable;\n" for k in range(N)) + f"""}}
protocol bgp src {{ debug {{ packets, events, states }}; local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ table mine; import none; export all; }}; }}
ipv4 table e;
ipv4 table i;
protocol bgp ebgp {{ local 192.0.2.3 as 64503; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ table e; import all; export none; }}; }}
protocol bgp ibgp {{ local 192.0.2.4 as 64500; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ table i; import all; export none; }}; }}
"""


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24"], [f"192.0.2.{i}/24" for i in (2, 3, 4)])
    db = f"{b.dir}/db"

    def give(serial, roas, mode="ok"):
        with open(db + ".new", "w") as f:
            json.dump({"serial": serial, "roas": roas, "mode": mode}, f)
        os.rename(db + ".new", db)

    give(1, HALF, "short")
    b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../rtr_server.py"), "8282", db, "2", f"{b.dir}/log"], cwd="/", output=f"{b.dir}/err")
    lab.wait_until("ROA 来源开始监听", lambda: b.sh(["ss", "-Hltn", "sport = :8282"]).strip(), 10)
    d = t.dut(a, DUT)
    lab.wait_until("ROA 收到一半", lambda: f" {len(set(HALF))} routes" in (x := d("show route table r4 count").text) or f"{len(set(HALF))} of" in x, 10, 0.05)
    p = t.peer(b, PEER)
    nets = lambda x: set(re.findall(r"^(10\.\S+/24)", x, re.M))
    places = {
        "主表": lambda: nets(d("show route protocol up").text),
        "内核": lambda: nets(a.sh(["ip", "route", "show", "table", "3100"])),
        "eBGP 对端": lambda: nets(p("show route table e").text),
        "iBGP 对端": lambda: nets(p("show route table i").text),
    }
    # 收齐之前,四处都是错的样子;不是的话这份用例没造出要测的情形
    for n, f in places.items():
        lab.wait_until(f"收齐前的{n}", lambda: f() == ALL - LOST, 6)
    t.rec("等着时", re.findall(r"ROA recheck:.*", d("show protocols all up").text))
    heard = lambda: [[int(x) for x in re.findall(r"\d+", m)][:1] for m in re.findall(r"Import (?:updates|withdraws):(.*)", p("show protocols all ebgp").text)]
    was = heard()
    give(2, WHOLE)
    for n, f in places.items():
        lab.wait_until(f"收齐后的{n}", lambda: f() == ALL - BAD, 30)
    t.rec("日志", re.findall(r"up\.ipv4: Checked .*", d.log()))
    now = heard()
    t.rec("eBGP 对端又收到几条更新、几条撤销", [y[0] - x[0] for x, y in zip(was, now)])
    t.rec("做完以后不再显示", "ROA recheck" not in d("show protocols all up").text)
    # 只有这一次:有效的全改成别的 AS,已收的也不动
    give(3, [(n, 24, 65000) for n in sorted(ALL)])
    lab.wait_until("ROA 换过", lambda: "AS64501" not in d("show route table r4").text, 10)
    time.sleep(6)
    for n, f in places.items():
        t.rec(f"ROA 再变以后{n}没动", f() == ALL - BAD)
    t.rec("请对端重发几次", p.log().count("Got ROUTE-REFRESH"))
    if len(re.findall(r"BGP session established", p.log())) != 1:
        raise lab.Fail("对端日志里应当正好建立一次会话")
    want = "up.ipv4: Checked 195 routes again after the first ROA load: 30 now rejected, 30 now accepted, 0 not checked"
    if want not in d.log():
        raise lab.Fail("日志里没有:" + want)
    if [y[0] - x[0] for x, y in zip(was, now)] != [30, 30]:
        raise lab.Fail(f"对端收到的不是 30 条更新、30 条撤销:{was} → {now}")
    if p.log().count("Got ROUTE-REFRESH"):
        raise lab.Fail("请对端重发了")
