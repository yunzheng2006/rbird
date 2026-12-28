"""v3 的一个接口上有两个链路本地地址:只用先来的那个,别的停在 Down;在用的撤掉了才换下一个。

    b ── a ── c      a 是被测的;b、c 是官方

  to-b  起动之前就有两个地址
  to-c  起动时一个,运行中:加第二个 → 删掉在用的 → 把它加回来 → 删掉在用的又换回去 → 删掉没在用的

都启用的话,对端按路由器号认成同一个邻居,多出来的接口每重发一次 DBDES 就把 Full 打回重来一次。
每一步之后看够三个重传间隔(5 秒):对端状态变了几次、两头内核里经这条链路的路由撤过几次、断了多久。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import link  # noqa: E402
from ospfnet import KERN, LO6, full, head, ospf  # noqa: E402

EMPTY_OK = {
    "起动前就有两个:到位之后离开 Full 几次": "就是要一次都没有,不是 0 直接报错",
    "起动前就有两个:Bad DBDES 几条": "就是要一条都没有,不是 0 直接报错",
    "运行中加第二个:到位之后离开 Full 几次": "就是要一次都没有,不是 0 直接报错",
    "运行中加第二个:Bad DBDES 几条": "就是要一条都没有,不是 0 直接报错",
    "删掉在用的:到位之后离开 Full 几次": "就是要一次都没有,不是 0 直接报错",
    "删掉在用的:Bad DBDES 几条": "就是要一条都没有,不是 0 直接报错",
    "把它加回来:到位之后离开 Full 几次": "就是要一次都没有,不是 0 直接报错",
    "把它加回来:Bad DBDES 几条": "就是要一条都没有,不是 0 直接报错",
    "又删掉在用的:到位之后离开 Full 几次": "就是要一次都没有,不是 0 直接报错",
    "又删掉在用的:Bad DBDES 几条": "就是要一条都没有,不是 0 直接报错",
    "删掉没在用的:到位之后离开 Full 几次": "就是要一次都没有,不是 0 直接报错",
    "删掉没在用的:Bad DBDES 几条": "就是要一条都没有,不是 0 直接报错",
    "起动前就有两个:内核路由撤过几次": "就是要两头都没撤过,不是 0 直接报错",
    "运行中加第二个:内核路由撤过几次": "就是要两头都没撤过,不是 0 直接报错",
    "把它加回来:内核路由撤过几次": "就是要两头都没撤过,不是 0 直接报错",
    "删掉没在用的:内核路由撤过几次": "就是要两头都没撤过,不是 0 直接报错",
}
COVERS = ["OSPF-025"]
MUTATE = ('"to-c"', '"to-x"')
NEW = "fe80::99"
WATCH = 17
LINK = "type ptp; cost 10;"


def must(t, name, got, want):
    """官方必须等于按源码推出的期望值,不等就是用例写错;rbird 不等时照常往下走,由比较逐条报红。"""
    t.rec(name, got)
    if t.impl == "bird" and t.mutate is None and got != want:
        raise AssertionError(f"{name}:得到 {got!r},应为 {want!r}")


def settle(what, f, timeout):
    """等到为止;等不到也往下走,让后面的记录项显出差别。"""
    import lab

    try:
        lab.wait_until(what, f, timeout)
    except lab.Timeout:
        print(f"没等到:{what}", flush=True)


class Routes:
    """盯着内核里到 net 的路由。"""

    def __init__(self, node, net):
        self.net, self.path = net, f"{node.dir}/monitor"
        node.ask(op="spawn", argv=["ip", "-6", "-ts", "monitor", "route"], output=self.path)

    def lines(self):
        with open(self.path) as f:
            return [x for x in f.read().split("\n") if f" {self.net} " in x and "table 3100" in x]

    @staticmethod
    def gone(lines):
        """(撤了几次, 一共断了几毫秒);到最后还没回来的记 None。"""
        n, ms, since = 0, 0, None
        for x in lines:
            h, m, s = re.match(r"\[\S+T(\d+):(\d+):([\d.]+)\]", x).groups()
            at = int(h) * 3600 + int(m) * 60 + float(s)
            if "] Deleted " in x:
                n, since = n + 1, at
            elif since is not None:
                ms, since = ms + round((at - since) % 86400 * 1000), None
        return n, None if since is not None else ms


def run(t):
    a, b, c = (t.lab.node(x) for x in "abc")
    link(a, b, "to-b", "to-a", k=1)
    link(a, c, "to-c", "to-a", k=2)
    for n, x in (("a", a), ("b", b), ("c", c)):
        x.up("lo", LO6[n] + "/128")

    def v3(n, ifs, extra=""):
        return head("abc".index(n) + 1) + KERN + "protocol ospf v3" + ospf(n, ifs, extra=extra).split("protocol ospf v3")[1]

    def addr(op, ip):
        a.ip(f"addr {op} {ip}/64 dev to-c" + (" nodad" if op == "add" else ""))

    def lls(dev):
        """内核给出的先后,就是进程起动时看到的先后。"""
        return re.findall(r"inet6 (fe80::\S+)/", a.sh(["ip", "-6", "addr", "show", "dev", dev, "scope", "link"]))

    [auto] = lls("to-c")
    a.ip(f"addr add {NEW}/64 dev to-b nodad")
    first, second = lls("to-b")
    ps = {n: t.peer(x, v3(n, {"to-a": LINK}, "debug { events };")) for n, x in (("b", b), ("c", c))}
    # 每条链路:对端看 a 的环回,a 看对端的环回
    mon = {"b": Routes(b, LO6["a"]), "c": Routes(c, LO6["a"])}
    own = {n: Routes(a, LO6[n]) for n in "bc"}
    d = t.dut(a, v3("a", {"to-b": LINK, "to-c": LINK}))

    def used(n):
        """对端眼里 a 的地址;没到 Full 的不算。"""
        m = re.search(r"Full/\S+\s+\S+\s+to-a\s+(\S+)", ps[n]("show ospf neighbors core6").text)
        return m[1] if m else "没有 Full"

    def ifaces(dev):
        """a 上这个接口的各个 OSPF 接口,各在什么状态。"""
        return re.findall(rf"Interface {dev} \(IID 0\)\n(?:\t(?!State).*\n)*\tState: (.*)", d("show ospf interface core6").text)

    def has(node, net):
        """现在内核里真有。只看撤没撤不够:从没装上过也是没撤过。"""
        return f'"dst": "{net}"' in node.routes(3100)

    def watch(what, n, act, use, states, quiet=True):
        """act 之后等到 use 在用且两头 Full,再看 WATCH 秒。quiet:从头到尾对端不该有动静。"""
        at = [len(x) for x in (ps[n].log(), mon[n].lines(), own[n].lines())]
        t0 = time.monotonic()
        act()
        settle(what, lambda: used(n) == use, 40)
        took = time.monotonic() - t0
        # 换地址以后先静下来再看:重发自己的 LSA 要隔 5 秒
        mark = at[0] if quiet else len(ps[n].log())
        time.sleep(WATCH)
        log = ps[n].log()
        lost = lambda s: len(re.findall(r"changed state from Full ", s))
        there, here = Routes.gone(mon[n].lines()[at[1]:]), Routes.gone(own[n].lines()[at[2]:])
        moves = re.findall(r"Neighbor \S+ on \S+ changed state from (\S+) to (\S+)", log[at[0]:])
        print(f"{t.impl} {what}:对端的状态 {' → '.join([moves[0][0]] + [m[1] for m in moves]) if moves else '没变'}", flush=True)
        print(f"{t.impl} {what}:{took:.1f} 秒到位;对端离开 Full {lost(log[at[0]:])} 次,"
              f"Bad DBDES {log[at[0]:].count('Bad DBDES')} 条;内核路由撤了几次、断了几毫秒:对端 {there},被测 {here}", flush=True)
        must(t, f"{what}:在用的", used(n), use)
        must(t, f"{what}:各接口的状态", ifaces("to-" + n), states)
        must(t, f"{what}:到位之后离开 Full 几次", lost(log[mark:]), 0)
        must(t, f"{what}:Bad DBDES 几条", log[mark:].count("Bad DBDES"), 0)
        if quiet:
            must(t, f"{what}:内核路由撤过几次", [there[0], here[0]], [0, 0])
        else:
            t.rec(f"{what}:对端一共离开 Full 几次", lost(log[at[0]:]))
        must(t, f"{what}:两头最后都有路由", [has(x, net) for x, net in ((ps[n].node, LO6["a"]), (a, LO6[n]))], [True, True])

    settle("邻居都到 Full", lambda: full(d, "core6", 2) and used("b") == first and used("c") == auto, 60)
    time.sleep(8)
    watch("起动前就有两个", "b", lambda: None, first, ["PtP", "Down"])
    t.cmd(d, "show ospf interface core6")
    watch("运行中加第二个", "c", lambda: addr("add", NEW), auto, ["PtP", "Down"])
    watch("删掉在用的", "c", lambda: addr("del", auto), NEW, ["PtP"], quiet=False)
    watch("把它加回来", "c", lambda: addr("add", auto), NEW, ["PtP", "Down"])
    watch("又删掉在用的", "c", lambda: addr("del", NEW), auto, ["PtP"], quiet=False)
    addr("add", NEW)
    watch("删掉没在用的", "c", lambda: addr("del", NEW), auto, ["PtP"])
    t.cmd(d, "show ospf interface core6")
