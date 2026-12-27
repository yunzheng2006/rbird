"""首次灌表时先给了半份就断,重连才收齐:先前独有的 ROA 收齐时清掉,重判只做一次,清掉几条要写警告。

两台同时跑:
- more:半份里有后来没有的,v4 两条、v6 一条。一条警告,条数对;被它错拒的回来,靠它放行的还留着(已知限制),`reload in` 以后没了。
- same:半份是后来的一部分,没有清掉的:不许有警告。
之后服务器平常地撤几条 ROA,两台都不许再写。官方不重判(RPKI-005),只给 rbird 跑。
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
N = 40
nth = lambda k: f"10.0.{k}.0/24"
ALL = {nth(k) for k in range(N)}
BAD = {nth(k) for k in range(0, N, 10)}
# 第 10 条本该无效,半份里给它放行;第 11 条有效,半份里只有别的 AS 的
WHOLE = [[n, 24, 65000 if n in BAD else 64501] for n in sorted(ALL)] + [["2001:db8:1::/48", 48, 64501]]
PART = [r for r in WHOLE if r[0] not in (nth(10), nth(11))][:20]
EXTRA = [[nth(10), 24, 64501], [nth(11), 24, 65000], ["2001:db8:2::/48", 48, 64501]]
T = "error wait time 1, 2; connect retry time 1; connect delay time 1;"
DUT = head(1) + f"""
roa4 table r4;
roa6 table r6;
protocol rpki rtr {{ roa4 {{ table r4; }}; roa6 {{ table r6; }}; remote 192.0.2.2 port 8282; retry 15; refresh 900; expire 7200; }}
filter imp {{ if roa_check(r4, net, bgp_path.last) = ROA_INVALID then reject; accept; }}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import filter imp; export none; }}; }}
"""
PEER = head(2) + "protocol static s { ipv4;\n" + "".join(f"  route {n} unreachable;\n" for n in sorted(ALL)) + f"""}}
protocol bgp src {{ debug {{ packets }}; local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import none; export all; }}; }}
"""
SAID = r"rtr: (\d+) IPv4 and (\d+) IPv6 ROAs received before the first complete load were dropped by it\."


def run(t):
    import lab

    c = {}
    for name, first in (("more", PART + EXTRA), ("same", PART)):
        a, b = t.lab.node(name), t.lab.node(name + "peer")
        link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
        db = f"{b.dir}/db"

        def give(serial, roas, mode="ok", db=db):
            with open(db + ".new", "w") as f:
                json.dump({"serial": serial, "roas": roas, "mode": mode}, f)
            os.rename(db + ".new", db)

        give(1, first, "half")
        b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../rtr_server.py"), "8282", db, "2", f"{b.dir}/log"], cwd="/", output=f"{b.dir}/err")
        lab.wait_until("ROA 来源开始监听", lambda: b.sh(["ss", "-Hltn", "sport = :8282"]).strip(), 10)
        c[name] = (t.dut(a, DUT), give, t.peer(b, PEER))
    table = lambda n: set(re.findall(r"^(10\.\S+/24)", c[n][0]("show route protocol up").text, re.M))
    lab.wait_until("more 照半份判完", lambda: nth(10) in table("more") and nth(11) not in table("more") and len(table("more")) > 30, 12, 0.05)
    lab.wait_until("same 收完", lambda: len(table("same")) > 30, 12, 0.05)
    for n in c:
        if "Checked" in c[n][0].log():
            raise lab.Fail(f"{n}:没收齐就重判了")
        c[n][1](2, WHOLE)
    lab.wait_until("same 判好", lambda: table("same") == ALL - BAD, 60)
    lab.wait_until("more 判好", lambda: table("more") == (ALL - BAD) | {nth(10)}, 60)
    time.sleep(2)
    if re.findall(SAID, c["more"][0].log()) != [("2", "1")]:
        raise lab.Fail("more:警告不是正好一条、v4 两条、v6 一条")
    c["more"][0]("reload in up")
    lab.wait_until("more 请对端重发以后", lambda: table("more") == ALL - BAD, 20)
    for n in c:
        c[n][1](3, WHOLE[:-6])
    lab.wait_until("ROA 平常地撤掉几条", lambda: all("2001:db8:1::" not in c[n][0]("show route table r6").text for n in c), 20)
    time.sleep(3)
    for n, want in (("more", 1), ("same", 0)):
        log = c[n][0].log()
        if len(re.findall(SAID, log)) != want or log.count("routes again after the first ROA load") != 1:
            raise lab.Fail(f"{n}:警告或重判的次数不对")
    t.rec("两台的警告、重判次数都对", len(c))
