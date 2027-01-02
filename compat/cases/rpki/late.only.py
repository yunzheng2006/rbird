"""ROA 来源起动后很久都连不成(连上一问就断),过了五分钟才好:不许按空表判完了事,一直留着,收齐才判。

三台同时跑,约七分钟:
- late:第 400 秒给数据,无效的要归零,一条不漏。
- never:一直不给,到 420 秒:一条都没放掉、没判过,告警只写过一次,在等看得见。
- small:同上,但只许留很少:放不下的要计数,收齐之前一次都不请对端重发;420 秒时给数据,先本机重判,再请对端重发一次,
  无效的归零,"没重判"那行也没了。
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
N = 300
nth = lambda k: f"10.{k >> 8}.{k & 255}.0/24"
BAD = {nth(k) for k in range(0, N, 10)}
ALL = {nth(k) for k in range(N)}
WHOLE = [(n, 24, 65000 if n in BAD else 64501) for n in sorted(ALL)]
T = "error wait time 1, 2; connect retry time 1; connect delay time 1;"
DUT = head(1) + f"""
roa4 table r4;
protocol rpki rtr {{ roa4 {{ table r4; }}; remote 192.0.2.2 port 8282; retry 8; refresh 900; expire 7200; }}
filter imp {{ if roa_check(r4, net, bgp_path.last) = ROA_INVALID then reject; accept; }}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import filter imp; export none; }}; }}
"""
# 起源(路径最后一个)都是 64501,和 ROA 对得上;中间那个各不相同,属性就不会合成一份
PEER = head(2) + "protocol static s { ipv4;\n" + "".join(f"  route {nth(k)} unreachable {{ bgp_path.prepend(64501); bgp_path.prepend({k + 1}); }};\n" for k in range(N)) + f"""}}
protocol bgp src {{ debug {{ packets }}; local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import none; export all; }}; }}
"""
WARN = "routes are still waiting to be checked again, no complete ROA set in r4 (rtr is "


def run(t):
    import lab

    t0, c = time.monotonic(), {}
    for name, extra in (("late", ""), ("never", ""), ("small", "roa-recheck-memory = 8K\n")):
        a, b = t.lab.node(name), t.lab.node(name + "peer")
        link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
        db = f"{b.dir}/db"

        def give(serial, roas, mode, db=db):
            with open(db + ".new", "w") as f:
                json.dump({"serial": serial, "roas": roas, "mode": mode}, f)
            os.rename(db + ".new", db)

        give(1, [], "cut")
        b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../rtr_server.py"), "8282", db, "2", f"{b.dir}/log"], cwd="/", output=f"{b.dir}/err")
        d = t.dut(a, DUT)
        if extra:
            d.stop()
            with open(f"{d.dir}/rbird.limits", "a") as f:
                f.write(extra)
            d.start()
        p = t.peer(b, PEER)
        c[name] = (d, p, give)
    table = lambda n: set(re.findall(r"^(10\.\S+/24)", c[n][0]("show route protocol up").text, re.M))
    line = lambda n: "\n".join(re.findall(r"ROA recheck:.*", c[n][0]("show protocols all up").text))

    def kept(n):
        m = re.search(r"waiting for the first full load, (\d+) kept, (\d+) not kept", line(n))
        if not m:
            raise lab.Fail(f"{n}:这时该在等,显示的是 {line(n)!r}")
        return int(m[1]), int(m[2])

    for n in c:
        lab.wait_until(f"{n} 收完", lambda: table(n) == ALL, 30)
    time.sleep(2)
    first = {n: kept(n) for n in c}
    if first["late"] != (N, 0) or first["never"] != (N, 0) or sum(first["small"]) != N or not first["small"][1]:
        raise lab.Fail(f"留下的条数不对:{first}")
    time.sleep(max(0, 400 - (time.monotonic() - t0)))
    for n in c:
        if kept(n) != first[n] or table(n) != ALL:
            raise lab.Fail(f"{n}:五分钟过后变了,{first[n]} → {kept(n)},表里 {len(table(n))} 条")
        if (x := c[n][0].log().count(WARN)) != 1:
            raise lab.Fail(f"{n}:告警该正好一次,实际 {x} 次")
    c["late"][2](2, WHOLE, "ok")
    lab.wait_until("late 无效的归零", lambda: table("late") == ALL - BAD, 40)
    if f"up.ipv4: Checked {N} routes again after the first ROA load: {len(BAD)} now rejected, 0 now accepted, 0 not checked" not in c["late"][0].log():
        raise lab.Fail("late:日志里的条数不对")
    time.sleep(20)
    if kept("never") != first["never"]:
        raise lab.Fail("never:没收齐就放掉了")
    if "Got ROUTE-REFRESH" in c["small"][1].log():
        raise lab.Fail("small:没收齐就请对端重发了")
    c["small"][2](2, WHOLE, "ok")
    d = c["small"][0]
    lab.wait_until("small 做完", lambda: re.search(r"up\.ipv4: .*not checked", d.log()), 40)
    lab.wait_until("small 无效的归零", lambda: table("small") == ALL - BAD, 40)
    lab.wait_until("small 不欠了", lambda: "ROA recheck" not in line("small"), 20)
    time.sleep(5)
    for n in c:
        if (x := c[n][1].log().count("Got ROUTE-REFRESH")) != (n == "small"):
            raise lab.Fail(f"{n}:请对端重发了 {x} 次")
    t.rec("三台里留着的、归零的、没留住的都对", len(c))
