"""接手时恢复期要等 OSPF:OSPF 学来的旧路由,在 OSPF 重新算出来之前不许从内核里撤掉。

官方跑稳后 `graceful restart` 停,被测带 -R 起。官方的恢复期只等 BGP:BGP 先收齐就放开,内核里 OSPF 还没认领的旧路由
当场被清掉,等算出来才补回;这里要求比官方多等一步。每种情形都旁听内核,并记下四个时刻(秒,被测启动是 0):
OSPF 到 Full、OSPF 路由头一次进表、恢复期结束、旧路由被撤和补回。

  normal  都正常        ibgp   BGP 建在环回口上,对端要先从 OSPF 学到我们的环回口才连得上
  late    邻居过 12 秒才到得了 Full        never  邻居一直在、一直到不了 Full:到点必须结束;结束之前一条不许撤,结束之后没人认领的必须清掉
          这两种的 BGP 路由下一跳是对端的环回口,靠 OSPF 解析
  none    有能建邻居的接口,但对端不跑 OSPF:至多等到时限
  stub    只有 stub 接口,建不了邻居:不必等,BGP 收齐就放开
  two     两个邻居,走后一个更近,它晚 8 秒才有 hello:不许先改走前一个再改回来
  slowlsa 到 Full 之后,对端重发的 LSA 再被挡 4 秒:Full 不等于算得出路由
  parallel 跟一个邻居之间有主备两条链路,主用的那条晚 3 秒:不许先走备用再改回来
  crash  恢复期里再崩一次       dead   有一条 BGP 连不上,等满时限

  OLD=bird|rbird NEW=rbird|bird(对照)BFD=倍数(OSPF 口都开 BFD,间隔 1 秒)SHARE=1(BGP 也开 BFD:邻居删掉 OSPF 邻居时会话还在,很快又到 Up)YES=1(官方的 OSPF 写 graceful restart yes,让它也等)WAYS=normal,late…  python3 -B compat/run.py --impl rbird compat/cases/ospf/grwait.only.py
"""
import datetime
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import every, head, link  # noqa: E402
from ospfnet import full  # noqa: E402

import lab  # noqa: E402
import routemon  # noqa: E402

COVERS = ["KRN-026"]
ALONE = True
# 旁听每次都故意加一条、删一条来证明看得到;没修的程序在这几项上见红
EMPTY_OK = {
    "normal:起点里有的路由撤过几次": "一次都不许撤",
    "normal:中途写成别的下一跳": "不许写",
    "normal:BGP 路由撤过或变成 unreachable 的条数": "不许有",
    "ibgp:起点里有的路由撤过几次": "一次都不许撤",
    "ibgp:中途写成别的下一跳": "不许写",
    "ibgp:BGP 路由撤过或变成 unreachable 的条数": "不许有",
    "late:起点里有的路由撤过几次": "一次都不许撤",
    "late:中途写成别的下一跳": "不许写",
    "late:BGP 路由撤过或变成 unreachable 的条数": "不许有",
    "none:起点里有的路由撤过几次": "一次都不许撤",
    "none:中途写成别的下一跳": "不许写",
    "none:BGP 路由撤过或变成 unreachable 的条数": "不许有",
    "stub:起点里有的路由撤过几次": "一次都不许撤",
    "stub:中途写成别的下一跳": "不许写",
    "stub:BGP 路由撤过或变成 unreachable 的条数": "不许有",
    "two:起点里有的路由撤过几次": "一次都不许撤",
    "two:中途写成别的下一跳": "不许写",
    "two:BGP 路由撤过或变成 unreachable 的条数": "不许有",
    "parallel:起点里有的路由撤过几次": "一次都不许撤",
    "parallel:中途写成别的下一跳": "不许写",
    "parallel:BGP 路由撤过或变成 unreachable 的条数": "不许有",
    "slowlsa:起点里有的路由撤过几次": "一次都不许撤",
    "slowlsa:中途写成别的下一跳": "不许写",
    "slowlsa:BGP 路由撤过或变成 unreachable 的条数": "不许有",
    "crash:起点里有的路由撤过几次": "一次都不许撤",
    "crash:中途写成别的下一跳": "不许写",
    "crash:BGP 路由撤过或变成 unreachable 的条数": "不许有",
    "dead:起点里有的路由撤过几次": "一次都不许撤",
    "dead:中途写成别的下一跳": "不许写",
    "dead:BGP 路由撤过或变成 unreachable 的条数": "不许有",
    "never:没有到过 Full": "不该到",
    "never:结束之前撤过的": "结束之前不许撤",
    "never:放开之后清掉了 OSPF 那几条": "列的是没清掉的",
}
OLD, NEW = os.environ.get("OLD", "bird"), os.environ.get("NEW", "rbird")
ALL = ["normal", "ibgp", "late", "never", "none", "stub", "two", "parallel", "slowlsa", "crash", "dead"]
WAYS = os.environ.get("WAYS", ",".join(ALL)).split(",")
YES = "graceful restart yes; " if os.environ.get("YES") else ""
# 倍数取 5 时,停机后 5 秒旧会话才超时,邻居会在新程序连上之后又断一次
BFD = " bfd yes;" if os.environ.get("BFD") else ""
BFDP = 'protocol bfd { interface "*" { min rx interval 1000 ms; min tx interval 1000 ms; multiplier ' + os.environ["BFD"] + '; }; }\n' if BFD else ""
SHARE = "bfd yes; " if os.environ.get("SHARE") else ""
WAIT = 60 if BFD else 25  # 恢复期最长几秒
LATE = 12
N = 20
LO = {4: "198.18.255.{}/32", 6: "2001:db8:ffff::{}/128"}
MAIN = 254
# 直连网段 OSPF 也算得出来,不写进内核:只看从邻居学来的
OWN = {4: "[ 192.0.2.0/24, 198.18.1.0/30 ]", 6: "[ 2001:db8:1::/64, 2001:db8:2::/64 ]"}


def must(t, name, got, want):
    """专有用例没有对照,不符就抛;OLD、NEW 换成官方时一样判,没修的必须见红。"""
    t.rec(name, got)
    if got != want:
        BAD.append(f"{name}:得到 {str(got)[:300]},应为 {want!r}")


BAD = []


def conf(n, way):
    """n=1 是被测,2 是对端。"""
    peer, ospf = 3 - n, n == 1 or way not in ("none", "stub")
    out = head(n).replace("iso long;", "iso long ms;") + f"graceful restart wait {WAIT};\ndebug protocols {{ states, events, packets }};\n" + BFDP
    for v in (4, 6):
        me, it = (LO[v].format(x).split("/")[0] for x in (n, peer))
        here, there = (f"192.0.2.{x}" if v == 4 else f"2001:db8:1::{x}" for x in (n, peer))
        out += f"protocol kernel k{v} {{ graceful restart on; ipv{v} {{ import none; export where source != RTS_DEVICE && source != RTS_STATIC && !(net ~ {OWN[v]}); }}; }}\n"
        if ospf:
            out += f'protocol ospf v{v // 2} o{v} {{ {YES if n == 1 else ""}ipv{v} {{ import all; export none; }}; area 0 {{ stubnet {LO[v].format(n)}; interface {'"lo" { stub; }' if way == "stub" else '"eth0" { type ptp;' + BFD + ' }'}; }}; }}\n'
        more = SHARE + "graceful restart on; connect delay time 1; connect retry time 1; error wait time 1, 2;"
        if way == "ibgp":
            out += f"protocol bgp b{v} {{ local {me} as 64500; neighbor {it} as 64500; {more} ipv{v} {{ import all; export where source = RTS_STATIC; next hop self; }}; }}\n"
        elif way in ("late", "never"):
            out += f"protocol bgp b{v} {{ local {here} as 64500; neighbor {there} as 64500; {more} ipv{v} {{ import all; export where source = RTS_STATIC; next hop address {me}; }}; }}\n"
        else:
            out += f"protocol bgp b{v} {{ local {here} as {64500 + n}; neighbor {there} as {64500 + peer}; {more} ipv{v} {{ import all; export where source = RTS_STATIC; }}; }}\n"
        if n == 2:
            out += f"protocol static s{v} {{ ipv{v}; " + "".join(f"route {f'198.51.{100 + i}.0/24' if v == 4 else f'2001:db8:{256 + i:x}::/48'} unreachable; " for i in range(N)) + "}\n"
    if n == 1 and way == "dead":
        out += "protocol bgp gone { local 192.0.2.1 as 64501; neighbor 192.0.2.9 as 64509; graceful restart on; ipv4 { import all; export none; }; }\n"
    return out


def twin(n):
    """parallel 用:1 被测、2 对端,eth0 开销 100,eth1 开销 10;BGP 走 eth0 的地址,下一跳是 2 的环回口。"""
    out = triangle(n)
    for x in (3, 2):
        out = out.replace(LO[4].format(x).split("/")[0] + ";", LO[4].format(2).split("/")[0] + ";").replace(LO[6].format(x).split("/")[0] + ";", LO[6].format(2).split("/")[0] + ";")
    return out.replace("cost 5;", "cost 10;")


def triangle(n):
    """two 用:1 被测,2 和 3 是邻居,互相也连着。到 3 的环回口直走 10,绕 2 是 100+5;BGP 只跟 2 建,下一跳是 3 的环回口。"""
    ifs = {1: 'interface "eth0" { type ptp; cost 100;BFD }; interface "eth1" { type ptp; cost 10;BFD };',
           2: 'interface "eth0" { type ptp; cost 100;BFD }; interface "eth1" { type ptp; cost 5;BFD };',
           3: 'interface "eth0" { type ptp; cost 10;BFD }; interface "eth1" { type ptp; cost 5;BFD };'}[n].replace("BFD", BFD)
    out = head(n).replace("iso long;", "iso long ms;") + f"graceful restart wait {WAIT};\ndebug protocols {{ states, events, packets }};\n" + BFDP
    for v in (4, 6):
        here, there = (f"192.0.2.{x}" if v == 4 else f"2001:db8:1::{x}" for x in (n, 3 - n))
        out += f"protocol kernel k{v} {{ graceful restart on; ipv{v} {{ import none; export where source != RTS_DEVICE && source != RTS_STATIC && !(net ~ {OWN[v]}); }}; }}\n"
        out += f'protocol ospf v{v // 2} o{v} {{ {YES if n == 1 else ""}ipv{v} {{ import all; export none; }}; area 0 {{ stubnet {LO[v].format(n)}; {ifs} }}; }}\n'
        if n < 3:
            nh = f"next hop address {LO[v].format(3).split('/')[0]};" if n == 2 else ""
            out += f"protocol bgp b{v} {{ local {here} as 64500; neighbor {there} as 64500; graceful restart on; connect delay time 1; connect retry time 1; error wait time 1, 2; ipv{v} {{ import all; export where source = RTS_STATIC; {nh} }}; }}\n"
        if n == 2:
            out += f"protocol static s{v} {{ ipv{v}; " + "".join(f"route {f'198.51.{100 + i}.0/24' if v == 4 else f'2001:db8:{256 + i:x}::/48'} unreachable; " for i in range(N)) + "}\n"
    return out


BLOCK = "add table inet x; add chain inet x i { type filter hook input priority 0; }; add chain inet x o { type filter hook output priority 0; }; "


def one(t, way):
    a, b = t.lab.node(way + "a"), t.lab.node(way + "b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24", "2001:db8:1::1/64"], ["192.0.2.2/24", "2001:db8:1::2/64"], 1)
    for n, x in ((1, a), (2, b)):
        x.up("lo", *(LO[v].format(n) for v in (4, 6)))
    if way == "two":
        c = t.lab.node(way + "c")
        link(a, c, "eth1", "eth0", ["198.18.1.1/30", "2001:db8:2::1/64"], ["198.18.1.2/30", "2001:db8:2::2/64"], 2)
        link(b, c, "eth1", "eth1", ["198.18.2.1/30", "2001:db8:3::1/64"], ["198.18.2.2/30", "2001:db8:3::2/64"], 3)
        c.up("lo", *(LO[v].format(3) for v in (4, 6)))
        t.peer(c, triangle(3))
        d = a.daemon(OLD, triangle(1))
        p = t.peer(b, triangle(2))
    elif way == "parallel":
        link(a, b, "eth1", "eth1", ["198.18.1.1/30", "2001:db8:2::1/64"], ["198.18.1.2/30", "2001:db8:2::2/64"], 2)
        p = t.peer(b, twin(2))
        d = a.daemon(OLD, twin(1))
    else:
        p = t.peer(b, conf(2, way))
        d = a.daemon(OLD, conf(1, way))
    ospf = way not in ("none", "stub")
    lo = {v: LO[v].format(3 if way == "two" else 2) for v in (4, 6)} if ospf else {}
    count = 2 if way in ("two", "parallel") else 1  # 几个邻居
    # 不可达的路由行前面多一个词
    mine = lambda: {next(w for w in ln.split() if w != "unreachable") for v in (4, 6) for ln in a.sh(["ip", f"-{v}", "route", "show", "table", "main", "proto", "bird"]).split("\n") if ln.strip()}
    # two:两个环回口之外,还有 2、3 之间那条链路
    size = 2 * N + len(lo) * (3 if way == "two" else 1)
    lab.wait_until("旧程序写齐", lambda: len(mine()) == size, 90, 0.5)
    time.sleep(3)
    was = mine()
    if len(was) != size or {x.split("/")[0] for x in lo.values()} - {y.split("/")[0] for y in was}:
        raise lab.Fail(f"起点不对:{sorted(was)}")

    mon = routemon.Mon(a)
    # 正对照:加一条再删掉,旁听必须看得到
    a.ip("route add unreachable 203.0.113.0/24 proto bird metric 77")
    a.ip("route del unreachable 203.0.113.0/24 proto bird metric 77")
    if way in ("late", "never"):
        b.sh(["nft", "add table inet x; add chain inet x i { type filter hook input priority 0; }; add rule inet x i meta l4proto ospf drop"])
    if way == "two":
        # 只挡 3 到被测这条链路;3 与 2 照常
        c.sh(["nft", BLOCK + "add rule inet x i iifname eth0 meta l4proto ospf drop; add rule inet x o oifname eth0 meta l4proto ospf drop"])
    if way == "parallel":
        b.sh(["nft", BLOCK + "add rule inet x i iifname eth1 meta l4proto ospf drop; add rule inet x o oifname eth1 meta l4proto ospf drop"])
    d("graceful restart")
    lab.wait_until("旧程序退出", lambda: d.pid() is None, 30)
    left = mine()
    if left != was:
        raise lab.Fail(f"旧程序退出时就少了:{sorted(was - left)}")
    d.impl, d.args = NEW, ["-R"]
    said = len(p.log())
    mark = os.path.getsize(d.log_path)
    recovering = lambda: "recovery in progress" in d("show status").text
    d.start()
    if not recovering():
        raise lab.Fail("带 -R 起来却没有在恢复")
    if way == "crash":
        # 没修的程序不到 1 秒就放开,所以一进恢复期就崩
        time.sleep(0.2)
        if not recovering():
            raise lab.Fail("没测到:崩之前恢复期已经结束")
        d.kill()
        lab.wait_until("崩掉", lambda: d.pid() is None, 10)
        d.start()
    t0, at = time.time(), {}
    opened, shut = way not in ("late", "two", "parallel"), None
    while time.time() - t0 < WAIT + 15:
        now = lambda: round(time.time() - t0, 2)
        if not opened and now() >= {"two": 8, "parallel": 3}.get(way, LATE):
            (c if way == "two" else b).sh(["nft", "delete table inet x"])
            opened = True
        if way == "slowlsa" and "v2 Full" in at and "v3 Full" in at:
            # OSPF 头里第二个字节是类型,4 是 LSUPD
            if shut is None:
                a.sh(["nft", BLOCK + "add rule inet x i meta l4proto ospf @th,8,8 4 drop"])
                shut = now()
                at["开始挡 LSUPD"] = shut
            elif shut and now() >= shut + 4:
                a.sh(["nft", "delete table inet x"])
                shut = 0
                at["不挡了"] = now()
        if "恢复期结束" not in at and not recovering():
            at["恢复期结束"] = now()
        for v in lo:
            ov = v // 2
            if f"v{ov} Full" not in at and full(d, f"o{v}", count):
                at[f"v{ov} Full"] = now()
            if f"v{ov} 指回" not in at or f"v{ov} 自己有链路" not in at:
                # 被测的库里:对端的 router-LSA 有没有到我们的链路,我们自己的有没有到它们的
                m = dict(re.findall(r"^\trouter 192\.0\.2\.([123])\n(.*?)(?=^\t\S|\Z)", d(f"show ospf state all o{v}").text, re.M | re.S))
                has = lambda n, to: len(re.findall(rf"^\t\trouter 192\.0\.2\.{to} ", m.get(str(n), ""), re.M)) >= (2 if way == "parallel" else 1)
                near = (2, 3) if way == "two" else (2,)
                if [n for n in near if has(n, 1)] == list(near):
                    at.setdefault(f"v{ov} 指回", now())
                if [n for n in near if has(1, n)] == list(near):
                    at.setdefault(f"v{ov} 自己有链路", now())
            if f"v{ov} 进表" not in at and f"[o{v} " in d(f"show route {lo[v]} protocol o{v}").text:
                at[f"v{ov} 进表"] = now()
        time.sleep(0.02)
    end_ = mine()
    r = mon.stop()
    ev = [e for e in r.events if e.table == MAIN and e.proto == 12]
    if not [e for e in ev if e.op == "del" and e.net == "203.0.113.0/24"]:
        raise lab.Fail("没测到:故意删的那条旁听没看见")
    norm = lambda n: n if "/" in n else n + ("/128" if ":" in n else "/32")
    start = {norm(x) for x in was}
    gone = [(round(e.at - t0, 2), e.op, e.net) for e in ev if e.net in start]
    dels = [x for x in gone if x[1] == "del"]
    hops = {}
    for (_, tb, net, _), h in r.before.items():
        if tb == MAIN:
            hops.setdefault(net, set()).add(h)
    # 中途写成别的下一跳
    wrote = [(round(e.at - t0, 2), e.net, sorted(e.hops)) for e in ev if e.op != "del" and e.net in start and e.hops not in hops.get(e.net, set())]
    print(f"{OLD}→{NEW}{'(OSPF yes)' if YES else ''}{'(BFD×' + os.environ["BFD"] + (',BGP 共用' if SHARE else '') + ')' if BFD else ''} {way}:{dict(sorted(at.items(), key=lambda x: x[1]))};撤过 {len({x[2] for x in dels})} 条,写成别的下一跳 {len({x[1] for x in wrote})} 条:{wrote[:3]}", flush=True)
    own = [x for x in gone if x[2] in lo.values()]
    print(f"  OSPF 学来的旧路由在内核里的动静:{own[:12]};其余被撤的前几条:{[x for x in dels if x not in own][:4]}", flush=True)
    if BFD:
        for x in p.log()[said:].split("\n"):
            if re.search(r"changed state|BFD session|raceful restart", x) and "TRACE" in x:
                print("  对端 " + x[:140], flush=True)
    # 对端的墙上时刻与 t0 同一台机器,直接减
    eor = [round(datetime.datetime.fromisoformat(x[:23]).timestamp() - t0, 2) for x in p.log()[said:].split("\n") if re.search(r"(?i)end-of-rib", x) and "Got" in x]
    print(f"  对端收到我们的 End-of-RIB:{eor}", flush=True)
    print(f"  最后内核里 {len(end_)} 条,起点 {len(was)} 条;少了 {sorted(was - end_)[:6]} 共 {len(was - end_)} 条,多了 {sorted(end_ - was)[:6]}", flush=True)
    with open(d.log_path, "rb") as f:
        f.seek(mark)
        for x in f.read().decode(errors="replace").split("\n"):
            if re.search(r"raceful restart|recovered in time|changed state|BFD session|(Originat|ostpon|Updating).*LSA.*Rt: 192\.0\.2\.1", x):
                print("  日志 " + x[:150], flush=True)
    # 198.51.x 和 2001:db8:1xx 是 BGP 灌的;7 是 unreachable
    bgp = {x for x in start if x.startswith(("198.51.", "2001:db8:10", "2001:db8:11"))}
    if len(bgp) != 2 * N:
        raise lab.Fail(f"认出的 BGP 路由是 {len(bgp)} 条,应为 {2 * N}")
    harm = len({x[2] for x in dels if x[2] in bgp} | {x[1] for x in wrote if x[1] in bgp and [h for h in x[2] if h[0] == 7]})
    print(f"  BGP 路由撤过或变成 unreachable:{harm} 条,共 {len(bgp)}", flush=True)
    end = at.get("恢复期结束")
    if ospf and way != "never":
        must(t, f"{way}:OSPF 路由进了表", every(lo, lambda v: f"v{v // 2} 进表" in at, 2), True)
        must(t, f"{way}:恢复期结束时 OSPF 路由已进表", end is not None and every(lo, lambda v: at.get(f"v{v // 2} 进表", 1e9) <= end + 0.1, 2), True)
    if way == "never":
        must(t, "never:没有到过 Full", [k for k in at if "Full" in k], [])
        must(t, "never:到点结束", end is not None and WAIT - 2 <= end <= WAIT + 3, True)
        # 到点之后没人认领的旧路由该清掉,不能永远留着
        must(t, "never:结束之前撤过的", [x for x in dels if end is None or x[0] < end - 0.1], [])
        must(t, "never:放开之后清掉了 OSPF 那几条", sorted(x for x in end_ if x.split("/")[0] in {y.split("/")[0] for y in lo.values()}), [])
        last = sorted({ln.split(" metric ")[0].split(" proto ")[0].split(" dev ")[0] for v in (4, 6) for ln in a.sh(["ip", f"-{v}", "route", "show", "table", "main", "proto", "bird"]).split("\n") if ln.strip()})
        print(f"  never 最后的内核 {len(last)} 条:{last}", flush=True)
        t.rec("never:最后的内核", last)
        return
    must(t, f"{way}:到点之前结束", end is not None and end <= WAIT + 3, True)
    must(t, f"{way}:起点里有的路由撤过几次", dels, [])
    must(t, f"{way}:中途写成别的下一跳", wrote, [])
    must(t, f"{way}:BGP 路由撤过或变成 unreachable 的条数", harm, 0)
    if way == "stub":
        must(t, "stub:没有空等", end <= WAIT - 8, True)
    if way == "dead":
        must(t, "dead:是等满时限结束的", end >= WAIT - 2, True)


def run(t):
    BAD.clear()
    lost = []
    for w in WAYS:
        if w not in ALL:
            raise lab.Fail(f"没有这种情形:{w}")
        n = len(BAD)
        try:
            one(t, w)
        except lab.Fail as e:
            lost.append(f"{w}:{e}")
            print(f"  没测到 {lost[-1]}", flush=True)
        for x in BAD[n:]:
            print(f"  不过:{x}", flush=True)
    if BAD:
        raise AssertionError("\n".join(BAD + lost))
    if lost:
        raise lab.Fail("\n".join(lost))
