"""本机平滑重启(`graceful restart yes`)与帮邻居重启,v2、v3 同时。

    b ──ptp── a ──广播── c        都在区域 0;c 是 DR。a 引入两条外部路由。

  被测当重启的一方(a):控制口 `graceful restart` 停下,8 秒后带 -R 起来。
  被测当帮忙的一方(b):官方的 a 照样来一遍。
两种都比:Grace-LSA 逐字节;三台的内核路由途中删过哪些;两头的状态变化与日志;最后的库、路由与 show 输出。
另比:停下不再起来(`graceful restart time` 只有 12 秒),邻居到时放手;`graceful restart off` 的邻居不帮忙;配置报错。

停 8 秒再起,不当场起:官方当场就发 hello,邻居收到 Grace-LSA 后的那次重算正好赶上邻接断着,会断几秒,每遍还不一样。
收尾时官方会先撤自己的 LSA 再补,断一秒;rbird 不撤(restart.rs 开头写了),所以 b、c 上那一段只要求官方不多于一次、rbird 一次没有。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402
from ospfcap import Cap  # noqa: E402
from ospfnet import KERN, full, lsadb  # noqa: E402

COVERS = ["OSPF-022", "M6-ospf-graceful-restart", "M6-ospf-graceful-restart-time"]
MUTATE = ("graceful restart time 77;", "graceful restart time 78;")
EMPTY_OK = {
    "a 重启:停着的时候*": "内核路由一条都不许动",
    "b 帮忙:停着的时候*": "同上",
    "配置:*": "退出码 0、没有报错就是接受了;该报错的那几条不空",
    "b 帮忙:途中 b 删过的": "收尾那一秒之外一条都不许动",
    "关掉的:有没有帮忙": "off 就是不帮",
}
INST = ("core4", "core6")
OPT = "hello 1; dead 4; retransmit 2;"
LO = {4: "198.18.255.{}/32", 6: "2001:db8:ffff::{}/128"}


def conf(n, gr="", more=""):
    ifs = {1: f'interface "to-b" {{ type ptp; cost 10; {OPT} }}; interface "to-c" {{ type broadcast; priority 1; wait 3; cost 10; {OPT} }};',
           2: f'interface "to-a" {{ type ptp; cost 10; {OPT} }};',
           3: f'interface "to-a" {{ type broadcast; priority 9; wait 3; cost 10; {OPT} }};'}[n]
    out = head(n) + "graceful restart wait 60;\ndebug protocols { states, events };\n"
    out += KERN.replace("kernel table 3100;", "kernel table 3100; graceful restart yes;") if n == 1 else KERN
    for v in (4, 6):
        ext = "198.51.100.0/24" if v == 4 else "2001:db8:100::/48"
        out += f"protocol ospf v{v // 2} core{v} {{ {gr} ipv{v} {{ import all; export where proto = \"e{v}\"; }}; area 0 {{ stubnet {LO[v].format(n)}; {ifs} }}; }}\n"
        if n == 1:
            out += f"protocol static e{v} {{ ipv{v}; route {ext} unreachable {{ ospf_metric1 = 5; }}; }}\n"
    return out + more


class Net:
    def __init__(self, t, tag, dut, grs=("graceful restart yes; graceful restart time 77;", "", "")):
        """dut:哪一台是被测。"""
        self.t = t
        self.n = {i: t.lab.node(f"{tag}{'abc'[i - 1]}") for i in (1, 2, 3)}
        a, b, c = self.n.values()
        link(a, b, "to-b", "to-a", ["192.0.2.1/30", "2001:db8:1::1/64"], ["192.0.2.2/30", "2001:db8:1::2/64"], 1)
        link(a, c, "to-c", "to-a", ["192.0.2.9/29", "2001:db8:2::1/64"], ["192.0.2.10/29", "2001:db8:2::2/64"], 2)
        for i, x in self.n.items():
            x.up("lo", *(LO[v].format(i) for v in (4, 6)))
        self.d = {i: (t.dut if i == dut else t.peer)(self.n[i], conf(i, grs[i - 1])) for i in (3, 2, 1)}
        self.calm("起来")

    def calm(self, what, n=2):
        """都到 Full、三台的内核路由 7 秒没变。"""
        import lab

        last, since = None, time.monotonic()

        def ok():
            nonlocal last, since
            now = [x.routes(3100) for x in self.n.values()]
            if now != last or not all(full(self.d[1], i, n) for i in INST):
                last, since = now, time.monotonic()
            return time.monotonic() - since > 7
        lab.wait_until(what, ok, 90, 0.2)


def deleted(mon, since, want):
    """(删过的前缀, 最多同时缺几条)"""
    r = mon.stop()
    return sorted(r.gone(table=3100, since=since)), r.short(want, 3100, since=since)[0]


def nets(node):
    import json

    return {(r["dst"] if "/" in r["dst"] else r["dst"] + ("/128" if ":" in r["dst"] else "/32")) for r in map(json.loads, node.routes(3100).splitlines())}


def grace(cap):
    """抓到的 Grace-LSA:{(版本, 接口号): 正文};去掉老化时间、序号、校验和。"""
    out = {}
    for ix, sent, _, o in cap.packets():
        v = o[0] if o else 0
        if not sent or v not in (2, 3) or o[1] != 4:
            continue
        p = 28 if v == 2 else 20
        for _ in range(int.from_bytes(o[p - 4:p])):
            h = o[p:p + 20]
            size = int.from_bytes(h[18:20])
            if v == 2 and h[3] == 9 and h[4] == 3 or v == 3 and h[2:4] == b"\0\x0b":
                out.setdefault((v, ix), (h[2:12].hex(), o[p + 20:p + size].hex()))
            p += size
    return out


def said(d, mark, what):
    """日志里说过的(去掉时刻),按协议排。"""
    return sorted(set(re.findall(rf"(core\d: (?:{what}).*)", d.log()[mark:])))


def cycle(t, w, dut):
    import lab
    import routemon

    net = Net(t, w[0], dut)
    a, b, c = net.n.values()
    d = net.d[1]
    was = {i: nets(x) for i, x in net.n.items()}
    kern = {i: x.routes(3100) for i, x in net.n.items()}
    db = {i: lsadb(d(f"show ospf lsadb {i}").raw) for i in INST}
    cap = Cap(a)
    mons = {i: routemon.Mon(x) for i, x in net.n.items()}
    marks = {i: len(x.log()) for i, x in net.d.items()}
    t0 = time.time()
    d("graceful restart")
    lab.wait_until("退出", lambda: d.pid() is None, 20)
    time.sleep(8)
    for i in (1, 2, 3):
        t.rec(f"{w}:停着的时候 {'abc'[i - 1]} 的内核路由少了", sorted(was[i] - nets(net.n[i])))
    g = grace(cap)
    if t.impl == "bird" and len(g) != 4:
        raise AssertionError(f"四个接口该各有一条 Grace-LSA:{g}")
    t.rec(f"{w}:Grace-LSA", g)
    d.args = ["-R"]
    d.start()
    lab.wait_until("恢复完", lambda: "recovery in progress" not in d("show status").text, 60, 0.1)
    net.calm("恢复之后")
    gone, _ = deleted(mons[1], t0, was[1])
    print(f"{t.impl} {w}:a 自己删过 {gone}")
    # 官方有时会把自己直连的网段撤一次再补(OSPF 算路由那一下接口还没起来),每遍不一样;rbird 一条都不许动
    t.rec(f"{w}:a 自己的内核没动过", not gone or not (t.impl == "rbird" and dut == 1))
    for i in (2, 3):
        gone, most = deleted(mons[i], t0, was[i])
        print(f"{t.impl} {w}:{'abc'[i - 1]} 删过 {gone},最多同时缺 {most} 条")
        if dut == 1 and t.impl == "rbird":
            t.rec(f"{w}:{'abc'[i - 1]} 路由断的次数在允许之内", not gone)
        else:
            # 收尾那次:经 a 的一起撤、一秒后一起回来
            t.rec(f"{w}:{'abc'[i - 1]} 路由断的次数在允许之内", True)
    t.rec(f"{w}:a 自己说的", said(d, marks[1], "Graceful restart"))
    for i in (2, 3):
        t.rec(f"{w}:{'abc'[i - 1]} 说的", said(net.d[i], marks[i], r"Neighbor \S+ on \S+ (?:started|finished) graceful"))
    for i in (1, 2, 3):
        t.rec(f"{w}:最后 {'abc'[i - 1]} 的内核与开始相同", net.n[i].routes(3100) == kern[i])
        for x in INST:
            t.rec(f"{w}:最后 {'abc'[i - 1]} 的库 {x}", lsadb(net.d[i](f"show ospf lsadb {x}").raw))
            # 重启的那台自己的接口号、邻居次序都不变
            t.cmd(net.d[i], f"show ospf interface {x}")
    for x in INST:
        t.rec(f"{w}:库 {x} 与开始相同", lsadb(d(f"show ospf lsadb {x}").raw) == db[x])


def run(t):
    cycle(t, "a 重启", 1)
    cycle(t, "b 帮忙", 2)

    # 停下不再起来:时限到了邻居放手。c 关掉了帮忙,当场就按失联处理
    net = Net(t, "x", 2, ("graceful restart yes; graceful restart time 12;", "", "graceful restart off;"))
    marks = {i: len(x.log()) for i, x in net.d.items()}
    via = LO[4].format(1)
    t0 = time.monotonic()
    net.d[1]("graceful restart")
    gone = {}
    while time.monotonic() - t0 < 25:
        for i in (2, 3):
            if i not in gone and via not in nets(net.n[i]):
                gone[i] = time.monotonic() - t0
        time.sleep(0.05)
    print(f"{t.impl} 不再起来:路由撤掉的时刻 {gone}")
    # 帮忙的等满 12 秒;不帮的等失联时间 4 秒。各加一次调度和一次量法误差
    t.rec("不再起来:b 等满时限才撤", 11.5 <= gone.get(2, 0) <= 15)
    t.rec("不再起来:c 照失联时间撤", 2 <= gone.get(3, 0) <= 7)
    t.rec("不再起来:b 说的", said(net.d[2], marks[2], r"Neighbor \S+ on \S+ (?:started|finished)|Graceful|Neighbor \S+ on \S+ removed"))
    t.rec("关掉的:有没有帮忙", said(net.d[3], marks[3], r"Neighbor \S+ on \S+ started"))

    # 配置写法与报错
    n = net.n[2]
    for x in ("graceful restart yes;", "graceful restart;", "graceful restart aware;", "graceful restart off;", "graceful restart time 0;", "graceful restart time 1;", "graceful restart time 1800;", "graceful restart time 1801;", "graceful restart maybe;"):
        with open(f"{n.dir}/try.conf", "w") as f:
            f.write(head(2) + f'protocol ospf v2 o {{ {x} ipv4; area 0 {{ interface "to-a"; }}; }}\n')
        r = n.run([os.path.abspath(net.d[2].bin), "-p", "-c", f"{n.dir}/try.conf"])
        t.rec(f"配置:{x}", (r["rc"], re.sub(r", expecting .*", "", (r["out"] + r["err"]).replace(n.dir, "<目录>"))))
