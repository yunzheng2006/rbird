"""重起、突然消失、单向丢包、协议撤掉:旧 LSA 的序号与清除、收敛结果,以及收敛用时不比官方慢太多。"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from ospfnet import *  # noqa: E402, F403

COVERS = ["OSPF-011", "OSPF-012", "OSPF-017"]
MUTATE = ("cost 20;", "cost 21;")
EMPTY_OK = {
    "强杀后重起:条目": "列的是重起前后只有一边有的;两边都有的至少 4 条,当场核对",
    "正常退出后重起:条目": "同上",
}
CONF = head(1) + KERN + ospf("a", {"to-b": PTP.format(10), "to-c": PTP.format(20)})
RID = "192.0.2.1"


def run(t):
    import lab

    ns = build(t)
    ps = peers(t, ns)
    a, b = ns["a"], ns["b"]
    d = t.dut(a, CONF)
    ready = lambda: full(d, "core4", 2) and full(d, "core6", 2) and "198.51.101.0/24" in d("show route").text and "2001:db8:101::/48" in d("show route").text

    def mine():
        """b 的数据库里由 a 生成的:{(类型, 编号): (序号, 老化时间)}。"""
        out = {}
        for i in ("core4", "core6"):
            for x in ps["b"](f"show ospf lsadb {i} router {RID}").text.split("\n"):
                f = x.split()
                if len(f) == 6 and f[2] == RID and re.fullmatch("[0-9a-f]{8}", f[3]):
                    out[i, f[0], f[1]] = (int(f[3], 16), int(f[4]))
        return out

    def calm():
        """全部节点的路由与 b 的数据库都 7 秒没变:对端重起后它自己也要收敛(重发同一条 LSA 至少隔 5 秒)。"""
        def view():
            v = [re.sub(r"\d\d:\d\d:\d\d", "", p("show route").text) for p in (d, *ps.values())]
            return v + [lsadb(ps["b"](f"show ospf lsadb {i}").text) for i in ("core4", "core6")]
        last, since, end = None, time.monotonic(), time.monotonic() + 90
        while time.monotonic() - since < 7:
            now = view()
            if now != last or not all(x in now[3] for x in ("198.51.101.0/24", "2001:db8:101::/48")):
                last, since = now, time.monotonic()
            if time.monotonic() > end:
                raise AssertionError("一直没有静止")
            time.sleep(0.3)

    def snap(w):
        calm()
        t.routes(w + ":路由", d("show route where source != RTS_DEVICE").raw)
        t.rec(w + ":内核", a.routes(3100))
        for n, p in ps.items():
            t.routes(f"{w}:{n} 的路由", p("show route where source ~ [ RTS_OSPF, RTS_OSPF_IA, RTS_OSPF_EXT1, RTS_OSPF_EXT2 ]").raw)
        for i in ("core4", "core6"):
            t.rec(f"{w}:a 的数据库 {i}", lsadb(d(f"show ospf lsadb {i}").raw))
            t.rec(f"{w}:b 的数据库 {i}", lsadb(ps["b"](f"show ospf lsadb {i}").raw))

    def timed(w, act, f, limit):
        t0 = time.monotonic()
        act()
        lab.wait_until(w, f, limit + 40)
        dt = time.monotonic() - t0
        print(f"{t.impl} {w}:{dt:.1f} 秒")
        t.rec(f"{w}:{limit} 秒之内", dt <= limit)

    settle(t, d, "收敛", ready)
    snap("开始")
    for w, stop in (("强杀后重起", d.kill), ("正常退出后重起", d.stop)):
        was = mine()
        if len(was) < 4:
            raise AssertionError(was)
        stop()
        lab.wait_until("没了", lambda: d.pid() is None)
        if w[0] == "正":
            time.sleep(1)
            t.rec("正常退出后 b 里还剩的", sorted(k for k, v in mine().items() if v[1] < 3600))
        timed(w, d.start, ready, 25)
        settle(t, d, w, ready)
        now = mine()
        if len(set(was) & set(now)) < 4:
            raise AssertionError(f"没测到:重起前后都有的条目太少 {was} {now}")
        t.rec(w + ":每条的序号都比旧的大", [k for k in was if k in now and now[k][0] <= was[k][0]])
        t.rec(w + ":条目", sorted(set(was) ^ set(now)))
        snap(w)
    # b 收得到 a 的,a 收不到 b 的:两边都得放弃这个邻居,改走 c
    drop = "add table inet x; add chain inet x i { type filter hook input priority 0; }; add rule inet x i iifname to-b meta l4proto ospf drop"
    timed("单向丢包", lambda: a.sh(["nft", drop]), lambda: full(d, "core4", 1) and full(d, "core6", 1), 8)
    settle(t, d, "改走 c", lambda: full(d, "core4", 1))
    snap("单向丢包")
    timed("丢包恢复", lambda: a.sh(["nft", "delete table inet x"]), ready, 25)
    settle(t, d, "丢包恢复", ready)
    snap("丢包恢复")
    # 对端强杀再起
    timed("对端消失", ps["b"].kill, lambda: full(d, "core4", 1) and full(d, "core6", 1), 8)
    timed("对端回来", ps["b"].start, ready, 25)
    settle(t, d, "对端回来", ready)
    snap("对端回来")
    # 从配置里去掉整个 v3 实例:它的条目要在别人那里清掉
    d.write(CONF.split("protocol ospf v3")[0])
    d("configure")
    time.sleep(3)
    t.rec("去掉 v3 后 b 里还剩的", sorted(k for k, v in mine().items() if v[1] < 3600))
