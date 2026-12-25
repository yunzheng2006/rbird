"""撤销先于新增处理。只跑 rbird,也不验下一跳失效,所以不算 OVL-002 的覆盖:那条看 bench/withdraw_latency.py。

做法:两个 eBGP 对端,各有路由;一端正在猛灌新路由的同时,另一端发来 BGP
WITHDRAW UPDATE 报文(由自写 BGP 发端 marker_peer.py 构造);量撤销路由
从内核消失的延迟:应该在灌还没结束时就生效。

灌路由用 inject.py(最小 BGP 发送端);marker 端用 marker_peer.py(直接构
造 BGP WITHDRAW UPDATE,不经 Bird,不用 birdc)。
existing 路由是 /16,灌的是 /24,靠子网掩码区分。
"""
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402

COVERS = []
# 灌这么多条,足够让它积压
N = int(os.environ.get("WD_ROUTES", 200000))
EXISTING = 1000  # marker 端预装的 /16 路由数
T = "connect delay time 1; connect retry time 1; error wait time 1, 2; hold time 10;"
CONF = head() + f"""protocol kernel k {{ ipv4 {{ export all; }}; }}
protocol bgp flood {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; passive; {T} ipv4 {{ import all; export none; }}; }}
protocol bgp marker {{ local 192.0.2.5 as 64500; neighbor 192.0.2.6 as 64502; passive; {T} ipv4 {{ import all; export none; }}; }}
"""

MARKER_PEER_PY = os.path.join(HERE, "..", "..", "bench", "marker_peer.py")


def run(t):
    import lab

    a, b, c = (t.lab.node(x) for x in "abc")
    link(a, b, "f0", "f0", ["192.0.2.1/30"], ["192.0.2.2/30"], 1)
    link(a, c, "e0", "e0", ["192.0.2.5/30"], ["192.0.2.6/30"], 2)

    d = a.daemon("rbird", CONF, start=False)
    with open(f"{d.dir}/rbird.limits", "a") as fh:
        fh.write("memory-limit = 300M\n")
    d.start()

    # 启动 marker_peer.py(自写 BGP 发端)宣告 1000 条 /16 路由
    state = f"{c.dir}/marker"
    for fn in [state, state + ".cmd", state + ".new"]:
        try:
            os.unlink(fn)
        except FileNotFoundError:
            pass

    c.ask(op="spawn", argv=[
        "python3", "-B", os.path.abspath(MARKER_PEER_PY),
        "192.0.2.6", "64502", "192.0.2.5", state,
        "--gen-base", "30.0.0.0", "--gen-len", "16", "--gen-count", str(EXISTING),
    ], cwd="/", output=f"{c.dir}/marker_err")

    # 等 marker 宣告完成
    lab.wait_until("marker 宣告完成",
                   lambda: os.path.isfile(state) and
                   json.load(open(state)).get("phase") == "announced",
                   60, 0.5)

    # 等 marker /16 路由进 DUT 内核
    d.wait_proto("marker")
    lab.wait_until("marker 路由进内核",
                   lambda: int(a.sh(["sh", "-c", "ip route show proto bird | grep -c '/16' || true"])) >= EXISTING,
                   30)

    # 用 inject.py 灌新路由(它自己建 BGP 连接,不用 bird)
    inj_state = f"{b.dir}/inj"
    with open(inj_state + ".cmd", "w") as fh:
        fh.write("quiet")
    b.ask(op="spawn", argv=[
        "python3", "-B", os.path.join(HERE, "..", "load", "inject.py"),
        "192.0.2.2", "64501", "192.0.2.1", str(N), inj_state,
    ], cwd="/", output=f"{b.dir}/err")

    # 等 flood 会话建立
    d.wait_proto("flood", timeout=30)

    # 等灌到一半(积压建立起来)
    lab.wait_until("灌到一半", lambda: (
        os.path.isfile(inj_state) and
        json.load(open(inj_state)).get("sent", 0) > N // 4
    ), 120, 0.5)

    # 此时大量路由在积压;让 marker_peer.py 发 WITHDRAW UPDATE 报文。
    # 不用 birdc disable:那是 Bird 内部操作,不经过"收到对端撤销报文"这条路。
    # marker_peer.py 直接构造 WITHDRAW UPDATE 并记录精确发出时刻。
    with open(state + ".cmd", "w") as fh:
        fh.write("withdraw")

    # 等 marker 写回 t0 时间戳
    lab.wait_until("marker 发出撤销",
                   lambda: os.path.isfile(state) and
                   json.load(open(state)).get("phase") == "withdrawn",
                   30, 0.05)

    t0 = json.load(open(state))["t0"]

    # 量 marker /16 路由从内核消失的延迟
    lab.wait_until("marker 路由消失",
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
