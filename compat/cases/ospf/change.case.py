"""变化:改 cost、断链改道、恢复、加删接口、stub router、loopback 退出;不相关的邻居不得断。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from ospfnet import *  # noqa: E402, F403

COVERS = ["OSPF-013", "EXC-003"]
MUTATE = ("cost 20;", "cost 20; stub;")
# 这几步邻居本来就不该断;"断 to-b"那步必须断,下面的 snap 当场核对,所以空的不是没量到
EMPTY_OK = {
    "开始:邻居断过吗": "不该断",
    "cost 20→15:邻居断过吗": "不该断",
    "加 stub 口:邻居断过吗": "不该断",
    "删 stub 口:邻居断过吗": "不该断",
    "stub router:邻居断过吗": "不该断",
    "还原:邻居断过吗": "不该断",
    "不宣告 loopback:邻居断过吗": "不该断",
    "再宣告:邻居断过吗": "不该断",
    "恢复 to-b:邻居断过吗": "不该断",
}

IFS = {"to-b": PTP.format(10), "to-c": PTP.format(20)}


def dut(ifs=IFS, **k):
    return head(1) + "debug protocols { states, events };\n" + KERN + ospf("a", ifs, **k)


def run(t):
    import re
    ns = build(t)
    ps = peers(t, ns)
    a = ns["a"]
    d = t.dut(a, dut())
    both = lambda n: full(d, "core4", n) and full(d, "core6", n)
    settle(t, d, "收敛", lambda: both(2))
    seen = [0]

    def snap(w):
        t.routes(w + ":路由", d("show route").raw)
        t.rec(w + ":内核", a.routes(3100))
        t.routes(w + ":b 看", ps["b"]("show route where source ~ [ RTS_OSPF, RTS_OSPF_IA ]").raw)
        new, seen[0] = d.log()[seen[0]:], len(d.log())
        t.rec(w + ":邻居断过吗", got := "\n".join(sorted({x.split("> ", 1)[1] for x in new.split("\n") if re.search(r"Neighbor .* changed state from Full|Restarting protocol", x)})))
        # 拔线那一步必须看得到断开,否则前面各步的"没断过"就不算证据
        if bool(got) != (w == "断 to-b"):
            raise AssertionError(f"{w}:邻居状态变化与预期不符:{got!r}")

    def conf(w, c, n):
        d.write(c)
        r = d("configure")
        t.rec(w + ":应答", r.raw.replace(d.dir, "<目录>"))
        settle(t, d, w, lambda: both(n))
        snap(w)

    snap("开始")
    conf("cost 20→15", dut({**IFS, "to-c": PTP.format(15)}), 2)
    a.dummy("new0", "198.18.40.1/24", "2001:db8:40::1/64")
    conf("加 stub 口", dut({**IFS, "new0": "stub; cost 4;"}), 2)
    conf("删 stub 口", dut(), 2)
    conf("stub router", dut(extra="stub router yes;"), 2)
    t.routes("stub router 时 c 看", ps["c"]("show route where source ~ [ RTS_OSPF, RTS_OSPF_IA ]").raw)
    conf("还原", dut(), 2)
    conf("不宣告 loopback", dut(stub=False), 2)
    conf("再宣告", dut(), 2)
    a.ip("link set to-b down")
    settle(t, d, "断 to-b", lambda: both(1))
    snap("断 to-b")
    a.ip("link set to-b up")
    a.ip("addr add 2001:db8:1::1/64 dev to-b nodad", check=False)
    settle(t, d, "恢复 to-b", lambda: both(2), timeout=90)
    snap("恢复 to-b")
