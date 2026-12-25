"""-R 起来恢复时什么时候放开:都起得来、有会话起不来(拒绝连接、不应答、只等对方来连)、有对端从不发 End-of-RIB,再加上调小上限、那条会话关掉平滑重启、对端没声明能力。

放开时刻取日志里 Graceful restart started 到 done 的间隔。停着和恢复期间,对端手里我们的路由、内核里的路由都不许少。
"""
import datetime
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import every, head, link  # noqa: E402

COVERS = ["BGP-056"]
MUTATE = ("graceful restart wait 12;", "graceful restart wait 15;")
# 原因只写官方那一遍实际记下的
EMPTY_OK = {
    "都起得来:内核期间删过": "官方记录:({}, 0)",
    "都起得来:对端期间撤过": "官方记录:[]",
    "一条被拒绝连接:内核期间删过": "官方记录:({}, 0)",
    "一条被拒绝连接:对端期间撤过": "官方记录:[]",
    "一条不应答:内核期间删过": "官方记录:({}, 0)",
    "一条不应答:对端期间撤过": "官方记录:[]",
    "一条只等对方来连:内核期间删过": "官方记录:({}, 0)",
    "一条只等对方来连:对端期间撤过": "官方记录:[]",
    "一条从不发 End-of-RIB:内核期间删过": "官方记录:({}, 0)",
    "一条从不发 End-of-RIB:对端期间撤过": "官方记录:[]",
    "被拒绝,上限 6:内核期间删过": "官方记录:({}, 0)",
    "被拒绝,上限 6:对端期间撤过": "官方记录:[]",
    "无 End-of-RIB,上限 6:内核期间删过": "官方记录:({}, 0)",
    "无 End-of-RIB,上限 6:对端期间撤过": "官方记录:[]",
    "对端没声明平滑重启能力:内核期间删过": "官方记录:({}, 0)",
    "对端没声明平滑重启能力:对端期间撤过": "官方记录:[]",
    "被拒绝,那条关掉平滑重启:内核期间删过": "官方记录:({}, 0)",
    "被拒绝,那条关掉平滑重启:对端期间撤过": "官方记录:[]",
    "无 End-of-RIB,那条关掉平滑重启:内核期间删过": "官方记录:({}, 0)",
    "无 End-of-RIB,那条关掉平滑重启:对端期间撤过": "官方记录:[]",
}
PAIR = True
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
RAW = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../rawbgp.py")
# 自制对端:多协议 v4、平滑重启(120 秒、v4 保留转发)、四字节 AS
GR, REST = "4006007800010180", "010400010001" + "41040000fbf6"
# 宣告 203.0.113.0/24,AS 路径 64502,下一跳 192.0.2.6
UPDATE = bytes.fromhex("40010100" + "40020602010000fbf6" + "400304c0000206")
UPDATE = b"\0\0" + len(UPDATE).to_bytes(2, "big") + UPDATE + bytes.fromhex("18cb0071")
UPDATE = (b"\xff" * 16 + (19 + len(UPDATE)).to_bytes(2, "big") + b"\2" + UPDATE).hex()
# 名字:(第二个对端怎样, 上限, 那条会话的平滑重启, 该在什么时候放开)。None:会话恢复好就放开,不等上限
CASES = {
    "都起得来": ("ok", 12, "on", None),
    "一条被拒绝连接": ("refuse", 12, "on", 12),
    "一条不应答": ("silent", 12, "on", 12),
    "一条只等对方来连": ("passive", 12, "on", 12),
    "一条从不发 End-of-RIB": ("noeor", 12, "on", 12),
    "被拒绝,上限 6": ("refuse", 6, "on", 6),
    "无 End-of-RIB,上限 6": ("noeor", 6, "on", 6),
    "对端没声明平滑重启能力": ("nogr", 12, "on", None),
    "被拒绝,那条关掉平滑重启": ("refuse", 12, "off", None),
    "无 End-of-RIB,那条关掉平滑重启": ("noeor", 12, "off", None),
}


def dut(wait, gr, passive):
    return head(1).replace("log iso long;", "log iso long ms;") + f"""debug protocols {{ packets }};
graceful restart wait {wait};
protocol static own {{ ipv4; route 198.51.100.0/24 unreachable; route 198.51.101.0/24 unreachable; }}
protocol kernel k {{ persist; graceful restart; ipv4 {{ export where source = RTS_BGP; }}; kernel table 3100; scan time 5; }}
protocol bgp one {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; graceful restart on; {T} ipv4 {{ import all; export all; }}; }}
protocol bgp two {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64502; graceful restart {gr}; {passive} {T} ipv4 {{ import all; export all; }}; }}
"""


def far(n):
    return head(n).replace("log iso long;", "log iso long ms;") + f"""debug protocols {{ routes, states, packets }};
protocol static own {{ ipv4; route 198.18.{n}.0/24 unreachable; route 203.0.113.0/24 unreachable; }}
protocol bgp d {{ local 192.0.2.{4 * n - 6} as {64499 + n}; neighbor 192.0.2.{4 * n - 7} as 64500; graceful restart on; {T} ipv4 {{ import all; export where proto = "own"; }}; }}
"""


def run(t):
    import lab
    import routemon

    def one(k, name, kind, wait, gr, when):
        a, b, c = (t.lab.node(f"{x}{k}") for x in "abc")
        link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
        link(a, c, "eth1", "eth0", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)
        d, p = t.dut(a, dut(wait, gr, "passive;" if kind == "passive" else "")), t.peer(b, far(2))
        peers = [p]
        if kind == "ok":
            peers.append(t.peer(c, far(3)))
        elif kind == "silent":
            c.sh(["nft", "add table inet x; add chain inet x i { type filter hook input priority 0; policy drop; }; add rule inet x i meta l4proto { icmp, icmpv6 } accept"])
        elif kind in ("noeor", "nogr"):
            two = [["listen"], ["open", REST + (GR if kind == "noeor" else "")], ["ka"], ["recv", 1], ["send", UPDATE], ["ka"], ["recv", 60], ["close"]]
            with open(f"{c.dir}/play", "w") as f:
                json.dump([{"as": 64502, "id": "192.0.2.6"}, *two, *two], f)
            c.ask(op="spawn", argv=["python3", "-B", RAW, "192.0.2.6", "192.0.2.5", f"{c.dir}/play", f"{c.dir}/got"], cwd="/", output=f"{c.dir}/raw")
        d.wait_proto("one")
        if kind in ("ok", "noeor", "nogr"):
            d.wait_proto("two")
        kern = lambda: a.routes(3100)
        table = lambda: d("show route all").raw
        whole = 3 if kind == "ok" else 2
        lab.wait_until("收全", lambda: len(kern().splitlines()) == whole and every(peers, lambda q: q("show route protocol d").text.count("198.51.10") == 2, 1), 20)
        time.sleep(2)
        t.routes(f"{name}:之前的路由", table())
        was = kern()
        t.rec(f"{name}:之前的内核", was)
        mon = routemon.Mon(a)
        at = [len(q.log()) for q in peers]
        d.kill()
        lab.wait_until("没了", lambda: d.pid() is None)
        t.rec(f"{name}:停着时内核没变", kern() == was)
        n = len(d.log())
        d.args = ["-R"]
        d.start()
        time.sleep(0.2)
        # 官方在这里报出的上限与在等几个通道;剩余时间随时刻变
        t.rec(f"{name}:状态", [re.sub(r"is [\d.]+/", "is N/", x) for x in d("show status").text.split("\n") if "raceful" in x or "ait" in x])
        lab.wait_until("放开", lambda: "Graceful restart done" in d.log()[n:], wait + 10)
        when_ = [datetime.datetime.fromisoformat(re.search(rf"^(\S+ \S+) .*Graceful restart {x}", d.log()[n:], re.M)[1]) for x in ("started", "done")]
        took = (when_[1] - when_[0]).total_seconds()
        print(f"{t.impl} {name}:{took:.3f} 秒放开", flush=True)
        t.rec(f"{name}:放开时刻对不对", abs(took - when) <= 0.5 if when else took < 3)
        time.sleep(3)
        t.routes(f"{name}:之后的路由", table())
        t.rec(f"{name}:之后的内核", kern())
        gone = lambda q, i: sorted(set(re.findall(r"d\S* [><] (?:removed|withdrawn?)\S* .*", q.log()[i:])))
        # 对端什么时候收到第一条路由。不看被测自己的日志:rbird 发 UPDATE 时不写那一行
        got = [re.findall(r"^(\S+ \S+) \S+ d: Got UPDATE", q.log()[i:], re.M) for q, i in zip(peers, at)]
        if not every(got, bool, 1):
            raise AssertionError("放开之后对端也没收到路由:下面这项检查没用")
        t.rec(f"{name}:放开之前没往外发路由", every(got, lambda g: datetime.datetime.fromisoformat(g[0]) >= when_[1], len(peers)))
        r = mon.stop()  # 听漏了、与前后两张整表对不上,都会抛
        t.rec(f"{name}:内核期间删过", (dict(r.gone(table=3100)), r.short({k[2] for k in r.before if k[1] == 3100}, 3100)[0]))
        for q, i in zip(peers, at):
            t.rec(f"{name}:对端期间撤过", gone(q, i))
            t.routes(f"{name}:对端手里", q("show route protocol d all").raw)
        # 反证:真撤、真删的时候,上面几样检查都看得见
        d("disable own")
        lab.wait_until("对端撤路由看得见", lambda: every(zip(peers, at), lambda x: gone(*x), len(peers)), 10)
        mon = routemon.Mon(a)
        peers[0]("disable own")
        lab.wait_until("内核真删了", lambda: kern() != was, 10)
        if not mon.stop().gone(table=3100):
            raise AssertionError("真删了却没听到")
        d.stop()

    # 一种情形没跑成,别的照跑,最后一起报
    bad = []
    for k, (name, x) in enumerate(CASES.items()):
        try:
            one(k, name, *x)
        except Exception as e:
            print(f"{t.impl} {name} 没跑成:{type(e).__name__} {e}", flush=True)
            bad.append(name)
    if bad:
        for n, x in t.items:
            print(f"{t.impl} [{n}]\n{x}")
        raise lab.Fail(f"没跑成:{bad}")
