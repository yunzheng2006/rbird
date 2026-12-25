"""内核表里已有别的程序写的、同前缀同 metric 的路由:我方写入、换下一跳、撤销,三个时刻内核里各是什么样,与官方逐条比(KRN-003)。

v6 里同键的两条可以并存,还可能被内核并成一条多下一跳:换和撤时认错了对象,就会改掉或删掉别人的。v4 同键的写不进去,一并比。
别人那条先在、后来才加,各一遍;下一跳不同、下一跳相同、黑洞,各一条;另有一条没人占的作对照。每个时刻之后都等过一次扫描再看。
"""
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import every, head  # noqa: E402

COVERS = ["KRN-003"]
MUTATE = ("metric 640;", "metric 641;")
EMPTY_OK = {
    "别人的先在,换下一跳:告警": "官方在这一步不报;同一个抓法在「别人的先在,写入」那步抓得到告警,不是抓不到",
    "别人的先在,撤销:告警": "同上",
    "别人的后加,写入:告警": "同上",
    "别人的后加,换下一跳:告警": "同上",
    "别人的后加,撤销:告警": "同上",
}
# 前缀 → 别人那条的写法;最后一条没人占
THEIRS = {
    "2001:db8:1::/48": "via 2001:db8::9", "2001:db8:2::/48": "via 2001:db8::2", "2001:db8:3::/48": "blackhole", "2001:db8:4::/48": "",
    "198.18.1.0/24": "via 192.0.2.9", "198.18.2.0/24": "via 192.0.2.2", "198.18.3.0/24": "blackhole", "198.18.4.0/24": "",
}
V6, V4 = [x for x in THEIRS if ":" in x], [x for x in THEIRS if ":" not in x]


def conf(hop):
    """hop:下一跳的末位;None 是全撤掉。"""
    r = lambda nets, gw: " ".join(f"route {x} via {gw}{hop};" for x in nets) if hop else ""
    return head() + f"""protocol direct {{ ipv4; ipv6; }}
protocol static s4 {{ ipv4; {r(V4, "192.0.2.")} }}
protocol static s6 {{ ipv6; {r(V6, "2001:db8::")} }}
protocol kernel k4 {{ kernel table 3100; metric 640; scan time 2; ipv4 {{ import none; export where source = RTS_STATIC; }}; }}
protocol kernel k6 {{ kernel table 3100; metric 640; scan time 2; ipv6 {{ import none; export where source = RTS_STATIC; }}; }}
"""


def run(t):
    import lab

    for order in ("别人的先在", "别人的后加"):
        a = t.lab.node("a" if order == "别人的先在" else "b")
        a.dummy("eth0", "192.0.2.1/24", "2001:db8::1/64")

        def theirs():
            for x, how in THEIRS.items():
                if how:
                    kind, via = ("blackhole ", "dev lo" if ":" in x else "") if how == "blackhole" else ("", f"{how} dev eth0")
                    # append:同键的已经在了也照加,不替换
                    a.ip(f"route append {kind}{x} {via} table 3100 metric 640 proto static", check=False)

        def show():
            out = []
            for f in ("-4", "-6"):
                for r in json.loads(a.sh(["ip", f, "-N", "-d", "-j", "route", "show", "table", "3100"], check=False) or "[]"):
                    hops = r.get("nexthops") or [r]
                    out.append((r["dst"], r.get("protocol"), r.get("type"), r.get("metric"), sorted(h.get("gateway", "-") for h in hops)))
            return sorted(out, key=str)

        def snap(what):
            time.sleep(5)  # 至少扫过两次
            v = show()
            for x, how in THEIRS.items():
                # 逐条列:谁写的、什么样、一共几条。别人的(proto 4)有没有少、有没有多,都在里面
                t.rec(f"{order},{what}:{x}(别人 {how or '没有'})", "\n".join(map(str, [r for r in v if r[0] == x])) or "内核里没有")
            return v

        def warned(n):
            return "\n".join(sorted({re.sub(r"^\S+ \S+ ", "", x) for x in d.log()[n:].split("\n") if re.search("<(WARN|ERR|BUG)>", x)}))

        mark = lambda v: {r[0] for r in v if r[1] == "4"}
        busy = [x for x, how in THEIRS.items() if how]
        if order == "别人的先在":
            theirs()
            assert every(busy, lambda x: x in mark(show()), len(busy)), "别人的没放进去,下面比的不是这回事"
        d = t.dut(a, conf(2))
        lab.wait_until("没人占的写进去了", lambda: every(("2001:db8:4::/48", "198.18.4.0/24"), lambda x: x in {r[0] for r in show()}, 2), 20)
        n = 0
        if order == "别人的后加":
            snap("我方写入,别人还没来")
            theirs()
            # 下一跳不同的那两条:别人的网关真的进了内核(单独一条,或被内核并进多下一跳),下面才有得比
            assert every((V6[0], V4[0]), lambda x: "9" in {g[-1] for r in show() if r[0] == x for g in r[4]}, 2), "别人的没加进去"
        snap("我方写入后")
        t.rec(f"{order},写入:告警", warned(n))
        n = len(d.log())
        d.write(conf(3))
        d("configure")
        snap("换下一跳后")
        t.rec(f"{order},换下一跳:告警", warned(n))
        n = len(d.log())
        d.write(conf(None))
        d("configure")
        snap("撤销后")
        t.rec(f"{order},撤销:告警", warned(n))
        d.stop()
        snap("退出后")
