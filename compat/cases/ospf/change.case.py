"""变化:改 cost、断链改道、恢复、加删接口、stub router、loopback 退出;不相关的邻居不得断。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from ospfnet import *  # noqa: E402, F403

COVERS = ["OSPF-006", "OSPF-013", "EXC-003"]
MUTATE = ("cost 20;", "cost 20; stub;")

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
    # OSPF-006:stub router yes → 链路度量变 max(65535),自己的 stubnet 仍可达
    sr_state = d("show ospf state core4").text
    # 提取 DUT(distance 0)段中 router-to-router 链路的度量
    in_dut = False
    sr_link_metrics = []
    for ln in sr_state.split("\n"):
        s = ln.strip()
        if s.startswith("router 192.0.2.1") and "metric" not in s:
            in_dut = True
            continue
        if in_dut:
            if s.startswith("router ") and "metric" not in s:
                break  # 下一个顶层 router 段
            # 只看 router-to-router 链路(非 stubnet/external/distance)
            if s.startswith("router ") and "metric" in s:
                m = re.search(r"metric (\d+)", s)
                if m:
                    sr_link_metrics.append(int(m.group(1)))
    t.rec("OSPF-006 stub router 链路度量", sr_link_metrics)
    # stub router → router-to-router 链路度量应为 65535
    if sr_link_metrics:
        assert all(v == 65535 for v in sr_link_metrics), \
            f"stub router yes 但链路度量不全是 65535: {sr_link_metrics}"
    # 对端仍能通过直连到达 DUT 的 loopback
    b_rt = ps["b"]("show route for 198.18.255.1").text
    t.rec("OSPF-006 b 仍达 DUT loopback", "198.18.255.1" in b_rt)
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
