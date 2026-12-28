"""对端断开、路由按长期平滑重启留着的那段时间里,ROA 才收齐:主表、标记、往外发的都比。

官方这时不会改判(RPKI-005),rbird 会在本机重判一次(RPKI-013)。预计不同的只有一组前缀,先写明,各按各的核:
- 收齐前漏放的(BAD):官方接着留、接着发;rbird 撤掉。
收齐前错拒的(LOST):两边都等对端回来重发。陈旧的只许撤、不许放回,刷新可能已经结束了;rbird 另外要报出几条没重判。
对端写明不许长期保留的(NO_LLGR),不管哪一组,两边都不该有。
其余前缀逐字比较。对端回来重发之后,全部前缀逐字比较,一条不许差。
"""
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402

EMPTY_OK = {
    "结论没变的,主表里动过几条": "没改判的一条都不许动",
    "结论没变的,认得的对端里动过几条": "没改判的一条都不许动",
}
COVERS = ["RPKI-013"]
MUTATE = ("long lived graceful restart yes;", "long lived graceful restart off;")
N = 300
nth = lambda k: f"10.{k >> 8}.{k & 255}.0/24"
some = lambda f: {nth(k) for k in range(N) if f(k)}
ALL, BAD, LOST = some(lambda k: True), some(lambda k: k % 10 == 0), some(lambda k: k % 10 == 1)
NO_LLGR = some(lambda k: k >= 200)
SAME = ALL - BAD - LOST
WHOLE = [(nth(k), 24, 65000) for k in range(N) if k % 10 in (0, 1)] + [(nth(k), 24, 64501) for k in range(N) if k % 10 not in (0, 2)]
# 先到的:LOST 只见到别的 AS 的,BAD 一条没见到
HALF = [(n, 24, 65000) for n in sorted(LOST)]

T = "error wait time 1, 2; connect retry time 1; connect delay time 1;"
GR = "graceful restart yes; graceful restart time 2; long lived graceful restart yes; long lived stale time 300;"
DUT = head(1) + f"""
roa4 table r4;
protocol rpki rtr {{ roa4 {{ table r4; }}; remote 192.0.2.2 port 8282; retry 8; refresh 900; expire 7200; }}
filter imp {{ if roa_check(r4, net, bgp_path.last) = ROA_INVALID then reject; accept; }}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} {GR} ipv4 {{ import filter imp; export none; }}; }}
protocol bgp out {{ local 198.51.100.1 as 64500; neighbor 198.51.100.3 as 64503; {T} {GR} ipv4 {{ import none; export all; }}; }}
protocol bgp mate {{ local 198.51.100.1 as 64500; neighbor 198.51.100.4 as 64500; {T} ipv4 {{ import none; export all; next hop self; }}; }}
"""
PEER = head(2) + "protocol static s { ipv4;\n" + "".join(f"  route {nth(k)} unreachable" + (" { bgp_community.add((65535, 7)); };\n" if nth(k) in NO_LLGR else ";\n") for k in range(N)) + f"""}}
protocol bgp src {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} {GR} ipv4 {{ import none; export all; }}; }}
"""
# out 认得长期平滑重启,mate 不认得:过期的路由不许发给不认得的
FAR = head(3) + f"""ipv4 table e;
ipv4 table i;
protocol bgp ebgp {{ local 198.51.100.3 as 64503; neighbor 198.51.100.1 as 64500; {T} {GR} ipv4 {{ table e; import all; export none; }}; }}
protocol bgp ibgp {{ local 198.51.100.4 as 64500; neighbor 198.51.100.1 as 64500; {T} graceful restart off; long lived graceful restart off; ipv4 {{ table i; import all; export none; }}; }}
"""


def blocks(text):
    """`show route all` → {前缀: 那一段原文}"""
    out, at = {}, None
    for x in text.split("\n"):
        if m := re.match(r"(10\.\S+/24)", x):
            at = m[1]
            out[at] = []
        elif not x[:1].isspace():
            at = None
        if at:
            out[at].append(x)
    return {n: "\n".join(v) for n, v in out.items()}


def run(t):
    import lab

    a, b, c = (t.lab.node(x) for x in "abc")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24"], ["192.0.2.2/24"])
    link(a, c, "eth1", "eth0", ["198.51.100.1/24"], ["198.51.100.3/24", "198.51.100.4/24"], k=2)
    db = f"{b.dir}/db"

    def give(serial, roas, mode="ok"):
        with open(db + ".new", "w") as f:
            json.dump({"serial": serial, "roas": roas, "mode": mode}, f)
        os.rename(db + ".new", db)

    give(1, HALF, "short")
    b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../rtr_server.py"), "8282", db, "2", f"{b.dir}/log"], cwd="/", output=f"{b.dir}/err")
    lab.wait_until("ROA 来源开始监听", lambda: b.sh(["ss", "-Hltn", "sport = :8282"]).strip(), 10)
    d = t.dut(a, DUT)
    roas = lambda: len(re.findall(r"^10\.", d("show route table r4").text, re.M))
    lab.wait_until("ROA 收到一半", lambda: roas() == len(HALF), 10, 0.05)
    f = t.peer(c, FAR)
    for x in ("out", "mate"):
        d.wait_proto(x)
    p = t.peer(b, PEER)
    places = {
        "主表": lambda: blocks(d("show route table master4 all").text),
        "认得的对端": lambda: blocks(f("show route table e all").text),
        "不认得的对端": lambda: blocks(f("show route table i all").text),
    }

    def settle(what, want, wait=6):
        """三处各等到该有的那些前缀,再把两边该一样的逐字记下。"""
        for n, g in places.items():
            ok = want[n]
            try:
                lab.wait_until(f"{what}:{n}", lambda: set(g()) == ok, wait)
            except lab.Fail:
                now = set(g())
                raise lab.Fail(f"{what}:{n} 不是预计的样子:多 {sorted(now - ok)[:5]} 共 {len(now - ok)},少 {sorted(ok - now)[:5]} 共 {len(ok - now)}")
        time.sleep(1)
        got = {n: g() for n, g in places.items()}
        for n, r in got.items():
            if set(r) != want[n]:
                raise lab.Fail(f"{what}:{n} 到过预计的样子,又变了")
        return got

    def write(what, got, only):
        for n, r in got.items():
            t.times(f"{what}:{n}", "\n".join(r[x] for x in sorted(only & set(r))) or "没有")

    three = lambda main, aware, other: dict(zip(places, (main, aware, other)))
    first = ALL - LOST
    write("断开前", settle("断开前", three(first, first, first), 20), SAME)
    p.kill()
    kept = first - NO_LLGR
    old = settle("进了长期保留", three(kept, kept, set()), 20)
    write("进了长期保留", old, SAME)
    give(2, WHOLE)
    lab.wait_until("ROA 收齐", lambda: roas() == len(set(WHOLE)), 30)
    time.sleep(3)
    if "Established" in d("show protocols up").text:
        raise lab.Fail("对端不该回来")
    # 写明的不同:rbird 撤掉 BAD,官方不动
    kept = first - NO_LLGR - (BAD if t.impl == "rbird" else set())
    got = settle("收齐之后", three(kept, kept, set()))
    write("收齐之后", got, SAME)
    for n in ("主表", "认得的对端"):
        bare = [x for x, r in got[n].items() if "(65535,6)" not in r.replace(" ", "") and "llgr_stale" not in r.lower()]
        if bare:
            raise lab.Fail(f"{n}里 {len(bare)} 条没带过期标记:{sorted(bare)[:5]}")
    if t.impl == "rbird":
        # 判错了没改过来的,一条都不许少报
        for w, text, want in (("日志", d.log(), r"up\.ipv4: Checked .*, (\d+) not checked"), ("show protocols all", d("show protocols all up").text, r"ROA recheck:\s+done, (\d+) not checked")):
            n = [int(x) for x in re.findall(want, text)]
            if len(n) != 1 or n[0] < len(LOST):
                raise lab.Fail(f"{w}里报的没重判是 {n},实际判错没改的有 {len(LOST)} 条")
    # 没改判的一条都不该动过,连收到的时刻也一样
    for n in ("主表", "认得的对端"):
        moved = [x for x in SAME & set(old[n]) if old[n][x] != got[n][x]]
        t.rec(f"结论没变的,{n}里动过几条", len(moved))
    p.start()
    lab.wait_until("对端回来", lambda: "Established" in d("show protocols up").text, 40)
    good = ALL - BAD
    write("对端重发之后", settle("对端重发之后", three(good, good, good), 20), ALL)
