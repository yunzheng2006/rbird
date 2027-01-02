"""首次 ROA 收齐时没留住的路由:请对端整张重发一遍,判错的都改过来。

几台各测一种,同时跑,约一分钟:
- basic:漏放的撤掉、错拒的补上;正好请一次;下游只收到这些变化,别的一条更新、一条撤销都没有;之后 ROA 再变,不再请。
- plain:对端不支持增强刷新:一样会改对,但说不清发到哪里为止,不能说成还清了,警告要在。
- norefresh:对端不支持路由刷新,只警告,说明还欠几条。
- never:ROA 一直收不齐,一次不请;收齐了才请。
- two:两条上游都没留住,一条收完才请另一条。
- high:内存一直偏高,不请。
- restart:平滑重启恢复里没留住,恢复结束才请。
- late:会话建立得比 ROA 晚,一条都不用重判,每条上游也要有一行日志。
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
LOST = {nth(k) for k in range(1, N, 10)}
ALL = {nth(k) for k in range(N)}
# 收齐后:BAD 无效,LOST 有效。先到的一半里,LOST 只见到别的 AS,所以被错拒;BAD 一条没见到,所以漏放
WHOLE = [(n, 24, 65000) for n in sorted(BAD | LOST)] + [(n, 24, 64501) for n in sorted(ALL - BAD)]
HALF = [(n, 24, 65000) for n in sorted(LOST)]
T = "error wait time 1, 2; connect retry time 1; connect delay time 1;"
SMALL = "roa-recheck-memory = 8K\n"


def dut(ups, out=True):
    text = head(1) + """
debug protocols { states, events };
roa4 table r4;
protocol rpki rtr { roa4 { table r4; }; remote 192.0.2.2 port 8282; retry 8; refresh 900; expire 7200; }
filter imp { if roa_check(r4, net, bgp_path.last) = ROA_INVALID then reject; accept; }
"""
    for k in range(ups):
        text += f"protocol bgp up{k} {{ debug {{ packets }}; local 192.0.2.1 as 64500; neighbor 192.0.2.{2 + k} as {64501 + k * 10}; {T} ipv4 {{ import filter imp; export none; }}; }}\n"
    if out:
        text += f"protocol bgp out {{ local 192.0.2.1 as 64500; neighbor 192.0.2.9 as 64509; {T} ipv4 {{ import none; export all; next hop self; }}; }}\n"
    return text


def peer(ups, extra=""):
    text = head(2)
    for k in range(ups):
        # 起源都是 64501;中间那个各不相同,属性就不会合成一份
        routes = "".join(f"  route {nth(i)} unreachable {{ bgp_path.prepend(64501); bgp_path.prepend({i + 1}); }};\n" for i in range(N))
        text += f"ipv4 table m{k};\nprotocol static s{k} {{ ipv4 {{ table m{k}; }};\n{routes}}}\n"
        text += f"protocol bgp src{k} {{ debug {{ packets }}; {extra} local 192.0.2.{2 + k} as {64501 + k * 10}; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ table m{k}; import none; export all; }}; }}\n"
    return text + f"ipv4 table e;\nprotocol bgp ebgp {{ local 192.0.2.9 as 64509; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ table e; import all; export none; }}; }}\n"


def run(t):
    import lab

    nets = lambda x: set(re.findall(r"^(10\.\S+/24)", x, re.M))
    C = {}

    class One:
        def __init__(self, name, limits=SMALL, ups=1, extra="", roas=HALF, mode="short", args=None, start=True):
            self.name = name
            self.a, b = t.lab.node(name), t.lab.node(name + "p")
            link(self.a, b, "eth0", "eth0", ["192.0.2.1/24"], [f"192.0.2.{i}/24" for i in (2, 3, 9)])
            self.db = f"{b.dir}/db"
            self.give(1, roas, mode)
            b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../rtr_server.py"), "8282", self.db, "2", f"{b.dir}/log"], cwd="/", output=f"{b.dir}/err")
            lab.wait_until(f"{name}:ROA 来源开始监听", lambda: b.sh(["ss", "-Hltn", "sport = :8282"]).strip(), 10)
            self.d = t.dut(self.a, dut(ups))
            self.d.stop()
            self.old = len(self.d.log())  # 前一次起动写的不算
            with open(f"{self.d.dir}/rbird.limits", "a") as f:
                f.write(limits)
            self.b, self.conf = b, peer(ups, extra)
            if args:
                self.d.args = args
            self.d.start()
            if start:
                n = len({r[0] for r in roas})
                lab.wait_until(f"{name}:ROA 到了一半", lambda: re.search(rf"\b{n} (?:routes|of)", self.d("show route table r4 count").text), 15, 0.1)
                self.p = t.peer(b, self.conf)
            C[name] = self

        def give(self, serial, roas, mode="ok"):
            with open(self.db + ".new", "w") as f:
                json.dump({"serial": serial, "roas": roas, "mode": mode}, f)
            os.rename(self.db + ".new", self.db)

        has = lambda self, k=0: nets(self.d(f"show route protocol up{k}").text)
        down = lambda self: nets(self.p("show route table e").text)
        asked = lambda self: self.p.log().count("Got ROUTE-REFRESH")
        owes = lambda self, k=0: re.findall(r"ROA recheck:\s+(.*)", self.d(f"show protocols all up{k}").text)
        heard = lambda self: [int(re.findall(r"\d+", m)[0]) for m in re.findall(r"Import (?:updates|withdraws):(.*)", self.p("show protocols all ebgp").text)]

        def wrong(self):
            """还没收齐:该拒的放着,该放的拒了。不是这样就没造出要测的情形。"""
            lab.wait_until(f"{self.name}:收齐前的样子", lambda: self.has() == ALL - LOST, 30)
            lab.wait_until(f"{self.name}:下游收完", lambda: self.down() == ALL - LOST, 15)
            if not (m := re.search(r"(\d+) not kept", " ".join(self.owes()))) or not int(m[1]):
                raise lab.Fail(f"{self.name}:没有放不下的:{self.owes()}")

        def right(self, sec=40, k=0):
            lab.wait_until(f"{self.name}:第 {k} 条上游都改对", lambda: self.has(k) == ALL - BAD, sec)
            lab.wait_until(f"{self.name}:第 {k} 条上游不欠了", lambda: not self.owes(k), 30)

        def times(self, n):
            if (x := self.asked()) != n:
                raise lab.Fail(f"{self.name}:请对端重发了 {x} 次,该 {n} 次")

        def says(self, text, n=1):
            if (x := self.d.log()[self.old:].count(text)) != n:
                raise lab.Fail(f"{self.name}:日志里 {text!r} 有 {x} 次,该 {n} 次\n" + "\n".join(re.findall(r".*(?:checked|check again|again in time).*", self.d.log())))

    basic, plain = One("basic"), One("plain", extra="enable enhanced route refresh off;")
    nore, never = One("nore", extra="enable route refresh off;"), One("never")
    two, high = One("two", ups=2), One("high", SMALL + "memory-limit = 128M\nmemory-elevated = 1%\nmemory-high = 2%\nmemory-critical = 99%\n")
    restart = One("restart", args=["-R"])
    late = One("late", roas=WHOLE, mode="ok", start=False)
    for c in (basic, plain, nore, never, two, high):
        c.wrong()
    for c in C.values():
        if c is not late:
            c.times(0)
    was = basic.heard()
    for c in (basic, plain, nore, two, high):
        c.give(2, WHOLE)
    basic.right()
    lab.wait_until("下游也对", lambda: basic.down() == ALL - BAD, 15)
    time.sleep(3)
    got = [y - x for x, y in zip(was, basic.heard())]
    if got != [len(LOST), len(BAD)]:
        raise lab.Fail(f"basic:下游多收到 {got} 条更新、撤销,该正好是改判的 {[len(LOST), len(BAD)]}")
    basic.times(1)
    basic.says("up0.ipv4: All routes were sent again and checked against the full ROA set")
    lab.wait_until("plain 都改对", lambda: plain.has() == ALL - BAD, 80)
    lab.wait_until("plain 说了没确认", lambda: "NOT CONFIRMED" in plain.d.log(), 60)
    if not plain.owes():
        raise lab.Fail("plain:对端没标明结尾,却不欠了")
    plain.says("All routes were sent again", 0)
    plain.times(1)
    for k in (0, 1):
        two.right(k=k)
    two.times(2)
    log = re.findall(r"up(\d): (Sending ROUTE-REFRESH|Got END-OF-RR)", two.d.log())
    if [x[1] for x in log] != ["Sending ROUTE-REFRESH", "Got END-OF-RR"] * 2 or log[0][0] != log[1][0] or log[2][0] != log[3][0] or log[0][0] == log[2][0]:
        raise lab.Fail(f"two:不是一条收完才请另一条:{log}")
    lab.wait_until("nore 说明了", lambda: "up0.ipv4: The peer cannot send its routes again (no route refresh)" in nore.d.log(), 20)
    nore.times(0)
    if not nore.has() & BAD or not nore.owes():
        raise lab.Fail(f"nore:该还欠着:{nore.owes()}")
    # 级别没升上去就没测到东西
    if "high" not in (x := " ".join(re.findall(r"Memory level:.*", high.d("show status load").text))):
        raise lab.Short(f"high:内存级别没到高:{x!r}")
    high.times(0)
    if not high.owes():
        raise lab.Fail("high:没重收,却不欠了")
    never.times(0)
    if never.has() != ALL - LOST:
        raise lab.Fail("never:没收齐就动了")
    never.give(2, WHOLE)
    never.right()
    never.times(1)
    # 恢复期里收齐:先放开恢复,再请
    restart.give(2, WHOLE)
    restart.right(330)
    restart.times(1)
    log = restart.d.log()
    if "Graceful restart done" not in log or log.index("Sending ROUTE-REFRESH") < log.index("Graceful restart done"):
        raise lab.Fail("restart:恢复没结束就请了,或日志里没有恢复结束那句")
    # 收齐时会话还没建立
    lab.wait_until("late 有一行", lambda: "up0.ipv4: No routes to check again after the first ROA load" in late.d.log(), 20)
    late.says("No routes to check again after the first ROA load")
    late.p = t.peer(late.b, late.conf)
    lab.wait_until("late 收完", lambda: late.has() == ALL - BAD, 20)
    late.times(0)
    # 之后 ROA 再变:不再请,已收的不动
    basic.give(3, [(n, 24, 65000) for n in sorted(ALL)])
    lab.wait_until("ROA 换过", lambda: "AS64501" not in basic.d("show route table r4").text, 10)
    time.sleep(8)
    basic.times(1)
    if basic.has() != ALL - BAD:
        raise lab.Fail("basic:ROA 再变以后动了")
    t.rec("几种情形都对", len(C))
