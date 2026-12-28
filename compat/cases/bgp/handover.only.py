"""换装:官方停下、rbird 带 -R 接手,以及换回。同一份配置、同一个目录,官方接官方作对照。

停法两种:birdc graceful restart、强杀。停着的时候对端少了一条路由:放开之后要清掉,放开之前什么都不许删。
每一场都看:几秒放开、内核里对方写的路由删过没有、改写过几条、对端收到过撤销没有、停稳后三处的路由。
最后两场故意不带 -R:删和撤都必须报得出来,否则上面的"没有"不算数。
"""
import datetime
import json
import os
import re
import statistics
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = ["BGP-056"]
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
RAW = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../rawbgp.py")
# 自制对端 64503:多协议 v4、平滑重启(120 秒、v4 保留转发)、四字节 AS;宣告 203.0.113.0/24,从不发 End-of-RIB
CAPS = "010400010001" + "4006007800010180" + "41040000fbf7"
ATTR = bytes.fromhex("40010100" + "40020602010000fbf7" + "400304c000020a")
UPDATE = b"\0\0" + len(ATTR).to_bytes(2, "big") + ATTR + bytes.fromhex("18cb0071")
UPDATE = (b"\xff" * 16 + (19 + len(UPDATE)).to_bytes(2, "big") + b"\2" + UPDATE).hex()
WAIT = 12
# 名字:(有没有一条起不来、一条不发 End-of-RIB, 那两条的平滑重启, 该几秒放开;None 是会话好了就放开)
KINDS = {"全部起得来": (False, "yes", None), "两条不好,等上限": (True, "yes", WAIT), "两条不好,都写 off": (True, "off", None)}
OLD = {"198.18.9.0/24", "2001:db8:1809::/48"}
# 写了 off 的会话没人等:放开时它还没重新建立,它的路由会先被清掉、学到了再写回。官方也这样,只量缺多久
LATE = {"203.0.113.0/24"}


def dut(bad, gr):
    more = "" if not bad else "".join(
        f"protocol bgp {n} {{ local 192.0.2.{x} as 64500; neighbor 192.0.2.{x + 1} as {asn}; {f"graceful restart {gr};" if gr else ""} {T} ipv4 {{ import all; export where source = RTS_STATIC; }}; }}\n"
        for n, x, asn in (("dead", 5, 64502), ("noeor", 9, 64503)))
    return head(1).replace("log iso long;", "log iso long ms;") + f"""graceful restart wait {WAIT};
protocol static own4 {{ ipv4; route 198.51.100.0/24 unreachable; }}
protocol static own6 {{ ipv6; route 2001:db8:5100::/48 unreachable; }}
protocol kernel k4 {{ graceful restart yes; ipv4 {{ export where source = RTS_BGP; }}; kernel table 3100; metric 640; scan time 5; }}
protocol kernel k6 {{ graceful restart yes; ipv6 {{ export where source = RTS_BGP; }}; kernel table 3100; metric 640; scan time 5; }}
protocol bgp good {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; graceful restart yes; {T}
  ipv4 {{ import all; export where source = RTS_STATIC; }};
  ipv6 {{ import all; export where source = RTS_STATIC; next hop address 2001:db8:1::1; }}; }}
{more}"""


def far(old):
    x4, x6 = ("route 198.18.9.0/24 unreachable;", "route 2001:db8:1809::/48 unreachable;") if old else ("", "")
    return head(2) + f"""debug protocols {{ routes, states }};
protocol static s4 {{ ipv4; route 198.18.1.0/24 unreachable; route 198.18.2.0/24 unreachable; {x4} }}
protocol static s6 {{ ipv6; route 2001:db8:1801::/48 unreachable; route 2001:db8:1802::/48 unreachable; {x6} }}
protocol bgp d {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; graceful restart yes; {T}
  ipv4 {{ import all; export where source = RTS_STATIC; }};
  ipv6 {{ import all; export where source = RTS_STATIC; next hop address 2001:db8:1::2; }}; }}
"""


def nets_at(r, at):
    """照记下来的增删,那一刻 3100 表里有哪些前缀。"""
    import routemon

    st = dict(r.before)
    for e in r.events:
        if e.at < at:
            routemon._apply(st, e.op, (e.af, e.table, e.net, e.metric), e.hops)
    return {k[2] for k in st if k[1] == 3100}


def run(t):
    import lab
    import routemon

    gaps = {}

    def one(k, old, new, stop, kind, recover=True):
        bad, gr, when = KINDS[kind]
        a, b, c, e = (t.lab.node(f"{x}{k}") for x in "abce")
        link(a, b, "eth0", "eth0", ["192.0.2.1/30", "2001:db8:1::1/64"], ["192.0.2.2/30", "2001:db8:1::2/64"], 1)
        link(a, c, "eth1", "eth0", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)
        link(a, e, "eth2", "eth0", ["192.0.2.9/30"], ["192.0.2.10/30"], 3)
        d, p = a.daemon(old, dut(bad, gr)), b.daemon("bird", far(True))
        d.write(f"state-dir = {d.dir}/state\n", "rbird.limits")
        if bad:
            once = [["listen"], ["open", CAPS], ["ka"], ["recv", 1], ["send", UPDATE], ["ka"], ["recv", 60], ["close"]]
            with open(f"{e.dir}/play", "w") as f:
                json.dump([{"as": 64503, "id": "192.0.2.10"}, *once, *once], f)
            e.ask(op="spawn", argv=["python3", "-B", RAW, "192.0.2.10", "192.0.2.9", f"{e.dir}/play", f"{e.dir}/got"], cwd="/", output=f"{e.dir}/raw")
            d.wait_proto("noeor")
        d.wait_proto("good")
        kern = lambda: sorted(x for x in a.routes(3100).split("\n") if x.strip())
        # 对端那边只看我们宣告的两条
        mine = lambda: re.sub(r"\[d [^\]]*\]", "[d]", p("show route protocol d all").text)
        whole = 7 if bad else 6
        lab.wait_until("收全", lambda: len(kern()) == whole and "198.51.100.0/24" in mine() and "2001:db8:5100::/48" in mine(), 20)
        time.sleep(1.5)
        was, theirs = kern(), mine()
        mon = routemon.Mon(a)
        at = len(p.log())
        if stop == "强杀":
            d.kill()
        else:
            d("graceful restart")
        lab.wait_until("没了", lambda: d.pid() is None, 20)
        time.sleep(0.5)
        left = kern()
        p.write(far(False))
        p("configure")
        n = len(d.log())
        d.impl, d.args = new, ["-R"] if recover else []
        t0 = time.time()
        d.start()
        # 放开前再看一次整表。会话都好的那几场一秒左右就放开,只能一起来就看
        time.sleep(WAIT - 3 if when else 0)
        mid, tm = {json.loads(x)["dst"] for x in kern()}, mon.mark()
        stamp = lambda x: datetime.datetime.fromisoformat(re.search(rf"^(\S+ \S+) .*Graceful restart {x}", d.log()[n:], re.M)[1]).timestamp()
        if recover:
            lab.wait_until("放开", lambda: "Graceful restart done" in d.log()[n:], WAIT + 10)
            done, took = stamp("done"), stamp("done") - stamp("started")
        else:
            done, took = float("inf"), None
        clean = lambda: not any(x in y for x in OLD for y in kern())
        try:
            lab.wait_until("旧的清掉", clean, 15)
        except lab.Timeout:
            pass
        time.sleep(3)
        r = mon.stop()  # 听漏了、与前后两张整表对不上,都会抛
        early = dict(r.gone(table=3100, until=done))
        late = sorted(r.gone(table=3100, since=done))
        # 收到的时刻比发生晚几十毫秒:放开前一点点删的会记成放开后。所以给出最早一次离放开多久;留着的前缀则任何时候都不许删
        first = min((e.at - done for e in r.pick("del", table=3100, since=done)), default=None)
        wrote = sorted({e.net for e in r.events if e.table == 3100 and e.op != "del" and e.net not in OLD})
        stay = {k[2] for k in r.before if k[1] == 3100} - OLD
        loose = LATE & stay if gr == "off" else set()
        short = r.short(stay - loose, 3100)[0]
        gap = r.short(loose, 3100)
        gap = gap[0] and [round(x - done, 3) if x else "没回来" for x in gap[1:]]
        if recover and mid != nets_at(r, tm) and not (when is None and mid == nets_at(r, tm) | OLD):
            raise AssertionError(f"放开前那次整表与记下来的增删对不上:{mid} / {nets_at(r, tm)}")
        pulled = sorted(set(re.findall(r"d\S* > (?:removed|withdrawn?)\S* \S*(?: \S+)?", p.log()[at:])))
        want = [x for x in was if not any(o in x for o in OLD)]
        facts = {"放开": took and round(took, 3), "停着时内核": "没变" if left == was else f"变了 {left}", "放开前删": early, "放开后删": late, "最早在放开后几秒": first and round(first, 3), "最多同时缺": short, "写了 off 的那条的路由从放开后几秒缺到几秒": gap, "改写过": wrote, "对端撤": pulled,
                 "最后内核": "对" if kern() == want else kern(), "对端手里": "没变" if mine() == theirs else mine()}
        print(f"{old}→{new} {stop} {kind}{'' if recover else ' 不带 -R'}:{json.dumps(facts, ensure_ascii=False)}", flush=True)
        t.rec(f"第 {k + 1} 场 {old}→{new} {stop} {kind}{'' if recover else ' 不带 -R'}", f"量到 {json.dumps(facts, ensure_ascii=False)}")
        d.stop()
        if not recover:
            return bool(r.gone(table=3100)) and short > 0 and bool(pulled)
        if loose:
            # 断过之后必须补回来;三个方向的长短最后一起比
            if not gap or "没回来" in gap:
                return False
            gaps.setdefault(f"{old}→{new}", []).append(round(gap[1] - gap[0], 3))
        fast = took < 3 if when is None else abs(took - when) <= 0.5
        return fast and left == was and not early and not short and set(late) - loose == OLD and not pulled and kern_ok(facts)

    kern_ok = lambda f: f["最后内核"] == "对" and f["对端手里"] == "没变"
    todo = [(o, n, s, k) for k in KINDS for s in ("graceful restart", "强杀") for o, n in (("bird", "bird"), ("bird", "rbird"), ("rbird", "bird"))]
    todo += 2 * [x for x in todo if x[3] == "两条不好,都写 off"]  # 断口长短要比,多跑几次
    todo += [("bird", "rbird", "强杀", "全部起得来", False), ("rbird", "bird", "强杀", "全部起得来", False)]
    bad = []
    for k, x in enumerate(todo):
        try:
            ok = one(k, *x)
        except Exception as e:
            print(f"{x} 没跑成:{type(e).__name__} {e}", flush=True)
            ok = False
        if not ok:
            bad.append(x)
    # 误差:重连前的等待是随机的 0.75–1 秒,自制对端的下一步也有几十毫秒出入
    mid = {k: statistics.median(v) for k, v in gaps.items()}
    print(f"写了 off 的那条,路由断几秒:{gaps},中位 {mid}", flush=True)
    if len(gaps) < 3 or mid["bird→rbird"] > mid["bird→bird"] + 0.3:
        bad.append("rbird 接手时断口比官方长,或没量到")
    print(f"{len(todo)} 场,不合要求 {len(bad)} 场:{bad}", flush=True)
    t.rec("合计", f"{len(todo)} 场,不合要求 {len(bad)} 场;断口中位(秒)官方接官方 {mid.get('bird→bird')}、本程序接官方 {mid.get('bird→rbird')}、官方接本程序 {mid.get('rbird→bird')}")
    if bad:
        raise lab.Fail(f"不合要求:{bad}")
