"""下一跳单独解析的拓扑:a 是被测的,b、c 是 iBGP 对端,环回靠 OSPF 传。

    a ──10── b ──10── c ──ac── a   ac 缺省 15;20 时 a 到 c 有两条等价路
    LO = 198.18.255.{1,2,3},v6 同理

a 的主表里除了 OSPF 的主机路由,还有一条更差的静态兜底;只收 OSPF 主机路由的单独一张表经管道得来。
在主表里解析的会话,OSPF 没了就用兜底;在单独表里解析的会话,OSPF 没了就是不可达。
"""
import re
import time

from common import head
from ospfnet import LO4, LO6, PTP, build, ospf

T = "error wait time 1, 2; connect retry time 1; connect delay time 1; hold time 240;"
SRC = "source ~ [ RTS_OSPF, RTS_OSPF_IA, RTS_OSPF_EXT1, RTS_OSPF_EXT2 ]"
X4, X6 = "198.18.255.99", "2001:db8:ffff::99"
IGP = {4: "igp table hosts4;", 6: "igp table hosts6;"}
# 会话:(本端, 对端地址, 用不用单独的表)。old 与 one 是同一个对端
SESS = {"one": (LO4["a"], LO4["b"], True), "two": (LO4["a"], LO4["c"], True), "old": ("192.0.2.5", "192.0.2.6", False)}


def session(n, igp):
    local, peer, _ = SESS[n]
    ch = "".join(f" ipv{v} {{ {IGP[v] if igp else ''} import all; export none; }};" for v in (4, 6))
    return f"protocol bgp {n} {{ local {local} as 64500; neighbor {peer} as 64500; {'multihop;' if n != 'old' else 'direct;'} {T}{ch} }}\n"


def dut(igp=(), more="", kern="", ac=15):
    """igp:{会话: 用不用单独的表},不写的照 SESS;more:管道过滤器里再加的条件。"""
    igp = {n: s[2] for n, s in SESS.items()} | dict(igp)
    out = head(1) + "debug protocols { states };\n" + ospf("a", {"to-b": PTP.format(10), "to-c": PTP.format(ac)}) + kern
    for v, n in ((4, 32), (6, 128)):
        out += f"ipv{v} table hosts{v};\n"
        out += f"protocol pipe pick{v} {{ table master{v}; peer table hosts{v}; import none; export where net.len = {n} && ( {SRC}{more.format(v)} ); }}\n"
    out += f"protocol static pin4 {{ ipv4 {{ preference 135; }}; route {LO4['b']}/32 via 192.0.2.10; route {LO4['c']}/32 via 192.0.2.6; }}\n"
    out += f"protocol static pin6 {{ ipv6 {{ preference 135; }}; route {LO6['b']}/128 via 2001:db8:2::2; route {LO6['c']}/128 via 2001:db8:1::2; }}\n"
    out += f"protocol static extra4 {{ ipv4; route {X4}/32 via 192.0.2.6; }}\nprotocol static extra6 {{ ipv6; route {X6}/128 via 2001:db8:1::2; }}\n"
    return out + "".join(session(n, igp[n]) for n in SESS)


def far(n, ac=15):
    """b、c 的配置。100 两边都有;102 的下一跳只在 a 的静态里有;110 走 old。"""
    k = {"b": 2, "c": 3}[n]
    own = {"b": (100, 101, 102), "c": (100, 103)}[n]
    out = head(k) + ospf(n, {"to-a": PTP.format(10 if n == "b" else ac), ("to-c" if n == "b" else "to-b"): PTP.format(10)})
    for v, net in ((4, "198.51.{}.0/24"), (6, "2001:db8:{}::/48")):
        for s, l in (("own", own), ("old", (110,) if n == "b" else ())):
            out += f"protocol static {s}{v} {{ ipv{v}; " + "".join(f"route {net.format(i)} unreachable; " for i in l) + "}\n"
    for s in ("own", "old") if n == "b" else ("own",):
        local, peer = (LO4[n], LO4["a"]) if s == "own" else ("192.0.2.6", "192.0.2.5")
        ch = "".join(f" ipv{v} {{ import none; export filter {{ if proto != \"{s}{v}\" then reject; bgp_next_hop = {lo[n]}; if net = {net} then bgp_next_hop = {x}; accept; }}; }};"
                     for v, lo, net, x in ((4, LO4, "198.51.102.0/24", X4), (6, LO6, "2001:db8:102::/48", X6)))
        out += f"protocol bgp s_{s} {{ local {local} as 64500; neighbor {peer} as 64500; {'multihop;' if s == 'own' else 'direct;'} passive; {T}{ch} }}\n"
    return out


def start(t, conf, ac=15):
    """起全部节点,返回 (节点, 被测, {名字: 对端进程})。会话地址另有系统路由可达:OSPF 怎么变都不断会话。"""
    ns = build(t)
    for x, y, gw in (("a", "b", "192.0.2.6"), ("a", "c", "192.0.2.10"), ("b", "a", "192.0.2.5"), ("c", "a", "192.0.2.9")):
        ns[x].ip(f"route add {LO4[y]} via {gw}")
    d = t.dut(ns["a"], conf)
    ps = {}
    for n in "bc":  # 逐个起:同一前缀里落选的先后取决于谁先到
        ps[n] = t.peer(ns[n], far(n, ac))
        d.wait_proto({"b": "one", "c": "two"}[n])
    d.wait_proto("old")
    return ns, d, ps


def ups(d):
    """各会话起来过几次。"""
    return {n: len(re.findall(rf" {n}: State changed to up", d.log())) for n in SESS}


OSPF = ("core4", "core6")
# common.link 定死了 MAC,链路本地地址是固定的
GW = {4: {"b": "192.0.2.6", "c": "192.0.2.10"}, 6: {"b": "fe80::ff:fe00:102", "c": "fe80::ff:fe00:202"}}

B, C = ({GW[4][n], GW[6][n]} for n in "bc")
# 101 只有 b 宣告:b 不在 OSPF 里时用配置里写的兜底,仍指向 b。b 退出时先断的可能是 a、b 之间,这时经 c 还到得了 b,
# 所以途中经 c 也算对(官方就这样写过)。102 的下一跳哪里都解析不出
ONLY_B = ("198.51.101.0/24", "2001:db8:101::/48")


def kern():
    out = ""
    for v, lo in ((4, LO4), (6, LO6)):
        pick = " ".join(f'if bgp_next_hop = {lo[n]} then {{ ifname = "to-{n}"; gw = {GW[v][n]}; }}' for n in "bc")
        out += f"protocol kernel k{v} {{ kernel table 3100; metric 640; scan time 600; ipv{v} {{ import none; export filter {{ if source != RTS_BGP then reject; if source = RTS_BGP && dest = RTD_UNREACHABLE then {{ {pick} }} accept; }}; }}; }}\n"
    return out


def wrong(r, allow):
    """途中不该有的:缺过的、下一跳指到了当时不通的。allow:{前缀: 允许的网关},"" 键是其余前缀。"""
    nets = {k[2] for k in r.before if k[1] == 3100}
    bad = [f"最多同时缺 {n} 条" for n in [r.short(nets, 3100)[0]] if n]
    for e in r.events:
        if e.table == 3100 and e.op != "del":
            ok = allow.get(e.net, allow[""])
            bad += [f"{e.net} 写成 {'经 ' + gw if gw else '类型 ' + str(kind)}" for kind, gw, _ in sorted(e.hops) if gw not in ok]
    return bad


class Watch:
    """旁听内核,逐步记录。给了 allow 就不逐条比途中写过什么,改按 [`wrong`] 判。"""

    def __init__(self, t, ns, d, between=True):
        import routemon

        self.t, self.a, self.d, self.between, self.new = t, ns["a"], d, between, routemon.Mon
        self.mon = self.new(self.a)

    def __call__(self, w, allow=None, back=False):
        """back:改回这一步开始时那个首跳的不比。"""
        t, d = self.t, self.d
        time.sleep(2)
        r = self.mon.stop()  # 听漏了、与前后两张整表对不上,都会抛
        ev = [(e.op, e.net, sorted(e.hops)) for e in r.events if e.table == 3100]
        t.rec(w + ":会话", ups(d))
        t.routes(w + ":BGP 路由", d("show route all where source = RTS_BGP").raw)
        for v in (4, 6):
            t.routes(f"{w}:单独的表 v{v}", d(f"show route table hosts{v}").raw)
        t.rec(w + ":内核", self.a.routes(3100))
        # 途中换过哪些首跳、删过哪些;次数与先后取决于两族 OSPF 各自算完的时刻,不比
        if self.between and not allow:
            was = {(k[2], tuple(sorted(h))) for k, h in r.before.items() if k[1] == 3100} if back else ()
            t.rec(w + ":期间写过的", sorted({str(x[1:]) for x in ev if x[0] != "del" and (x[1], tuple(x[2])) not in was}))
        t.rec(w + ":期间删过的", sorted({str(x[1:]) for x in ev if x[0] == "del"}))
        t.rec(w + ":最多同时缺几条", r.short({k[2] for k in r.before if k[1] == 3100}, 3100)[0])
        if allow:
            bad = wrong(r, allow)
            many = sum(len(e.hops) > 1 for e in r.events if e.table == 3100)
            print(f"{t.impl} {w}:写过等价多路径 {many} 次", flush=True)
            t.rec(w + ":途中不该有的", bad)
            if bad and not t.mutate:
                raise AssertionError(f"{w}:{bad}")
        self.mon = self.new(self.a)


class First:
    """b 回来时定死它先跟谁建好邻接:另一头先不收 OSPF,等先建的那边通了再放开。

    途中写过什么取决于这个先后:先跟 c 建好,到 b 的路就先经 c,再改回直连。官方自己两种都会出现,不定死比不了。
    """

    def __init__(self, ns, d, ps, who):
        self.d, self.ps, self.who = d, ps, who
        self.shut = ns[{"a": "c", "c": "a"}[who]]

    def __enter__(self):
        self.shut.sh(["nft", "add table inet x; add chain inet x i { type filter hook input priority 0; }; add rule inet x i iifname to-b meta l4proto ospf drop"])

    def __exit__(self, *exc):
        import lab

        if exc[0]:
            return
        gw = "b" if self.who == "a" else "c"
        src = "where source ~ [ RTS_OSPF, RTS_OSPF_IA ]"
        there = lambda: all(GW[v][gw] in self.d(f"show route {lo['b']}/{n} {src}").text for v, lo, n in ((4, LO4, 32), (6, LO6, 128)))
        lab.wait_until(f"先跟 {self.who} 建好", there, 60, 0.1)
        time.sleep(3)
        # 另一头这时必须还没建好,先建的必须建好了;不然先后没定住,后面比的不是想比的
        for i in OSPF:
            on = {n: re.search(r"^\s*192\.0\.2\.2\s.*Full/", p(f"show ospf neighbors {i}").text, re.M) is not None for n, p in (("a", self.d), ("c", self.ps["c"]))}
            if on != {"a": self.who == "a", "c": self.who == "c"}:
                raise lab.Fail(f"没测到:先后没定住 {i} {on}")
        self.shut.sh(["nft", "delete table inet x"])
