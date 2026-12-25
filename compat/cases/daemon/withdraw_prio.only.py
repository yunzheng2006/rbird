"""撤销先于新增处理(OVL-002)。只跑 rbird。

做法:两个 eBGP 对端,各有路由;一端正在猛灌新路由的同时,在另一端用 birdc
禁用静态协议触发真正的 BGP 撤销(而不是断链路——断链路会让内核自行删路由,
测不到 rbird 的处理);量撤销路由从内核消失的延迟:应该在灌还没结束时就生效。

灌路由用 inject.py(最小 BGP 发送端),不经过 bird;exist 端用 bird 预装静态路由。
existing 路由是 /16,灌的是 /24,靠子网掩码区分。
"""
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402

COVERS = ["OVL-002"]
# 灌这么多条,足够让它积压
N = int(os.environ.get("WD_ROUTES", 200000))
EXISTING = 1000  # 另一端预装的 /16 路由数
T = "connect delay time 1; connect retry time 1; error wait time 1, 2; hold time 10;"
CONF = head() + f"""protocol kernel k {{ ipv4 {{ export all; }}; }}
protocol bgp flood {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; passive; {T} ipv4 {{ import all; export none; }}; }}
protocol bgp exist {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64502; {T} ipv4 {{ import all; export none; }}; }}
"""
EXIST_CONF = head(3) + f"""protocol static many {{ ipv4; {chr(10).join(f"route {30 + (i >> 8)}.{i & 255}.0.0/16 unreachable;" for i in range(EXISTING))} }}
protocol bgp e {{ local 192.0.2.6 as 64502; neighbor 192.0.2.5 as 64500; {T} ipv4 {{ import none; export where proto = "many"; }}; }}
"""


def run(t):
    import lab

    a, b, c = (t.lab.node(x) for x in "abc")
    link(a, b, "f0", "f0", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
    link(a, c, "e0", "e0", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)

    d = a.daemon("rbird", CONF, start=False)
    with open(f"{d.dir}/rbird.limits", "a") as fh:
        fh.write("memory-limit = 300M\n")
    d.start()
    exist = t.peer(c, EXIST_CONF)

    # 等 existing 路由收全并进内核(靠 /16 区分,灌的是 /24)
    d.wait_proto("exist")
    lab.wait_until("existing 路由进内核",
                   lambda: int(a.sh(["sh", "-c", "ip route show proto bird | grep -c '/16' || true"])) >= EXISTING,
                   30)

    # 用 inject.py 灌新路由(它自己建 BGP 连接,不用 bird)
    state = f"{b.dir}/inj"
    with open(state + ".cmd", "w") as fh:
        fh.write("quiet")
    b.ask(op="spawn", argv=[
        "python3", "-B", os.path.join(HERE, "..", "load", "inject.py"),
        "192.0.2.2", "64501", "192.0.2.1", str(N), state,
    ], cwd="/", output=f"{b.dir}/err")

    # 等 flood 会话建立
    d.wait_proto("flood", timeout=30)

    # 等灌到一半(积压建立起来)
    import json
    lab.wait_until("灌到一半", lambda: (
        os.path.isfile(state) and
        json.load(open(state)).get("sent", 0) > N // 4
    ), 120, 0.5)

    # 此时大量路由在积压;用 birdc 禁用 exist 端的静态协议,触发 BGP 撤销。
    # 不用 ip link set e0 down: 断链路会让内核自行删路由,测不到 rbird 的处理。
    t0 = time.monotonic()
    exist("disable many")

    # 量 existing /16 路由从内核消失的延迟
    lab.wait_until("existing 路由消失",
                   lambda: int(a.sh(["sh", "-c", "ip route show proto bird | grep -c '/16' || true"])) == 0,
                   60, 0.1)
    delay = time.monotonic() - t0

    # 此时灌的 /24 路由应该还没全到(如果全到了说明积压不够)
    flood_now = int(a.sh(["sh", "-c", "ip route show proto bird | grep -c '/24' || true"]))
    flood_done = flood_now >= N

    t.rec("撤销延迟(秒)", round(delay, 2))
    if flood_done:
        raise AssertionError(f"灌的 {N} 条已全部到达({flood_now}),积压不够,撤销优先无法验证")
    t.rec("撤销时灌还没结束", True)
    if delay >= 10:
        raise AssertionError(f"撤销延迟 {delay:.2f}s >= 10s,撤销没有优先于新增")
    t.rec("撤销延迟合理(10 秒内)", True)
