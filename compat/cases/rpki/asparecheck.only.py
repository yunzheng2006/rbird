"""起动时 ASPA 只到了一半,路由先到:漏放的、错拒的,首次收齐后自己改过来(照 recheck.only,换成 aspa_check)。

没开 import table,也不请对端重发。之后 ASPA 再变,已收的不动。官方不会自己改,所以只给 rbird 跑。"""
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from common import head, link  # noqa: E402

COVERS = ["RPKI-013", "M6-fi-aspa-check-explicit"]
nth = lambda g, k: f"198.18.{g * 32 + k}.0/24"
N = 20
# 组:先判成什么 → 收齐后:0 未知放行 → 无效;1 未知拒掉 → 有效;2 一直有效;3 一直无效;
# 4 有效 → 无效:收齐之前,同一个客户 AS 的提供者整份换掉了
VIA = {0: 64600, 1: 64601, 2: 64602, 3: 64603, 4: 64604}
WHOLE = [[64600, [64700]], [64601, [64501]], [64602, [64700, 64501]], [64603, [64700]], [64604, [64700]]]
HALF = [*WHOLE[2:4], [64604, [64501]]]
G = {g: {nth(g, k) for k in range(N)} for g in VIA}
T = "error wait time 1, 2; connect retry time 1; connect delay time 1;"
DUT = head(1) + f"""
aspa table at;
protocol rpki rtr {{ aspa {{ table at; }}; remote 192.0.2.2 port 8282; retry 8; refresh 900; expire 7200; }}
filter imp {{
  if aspa_check_upstream(at) = ASPA_INVALID then reject;
  if net ~ [ 198.18.32.0/19+ ] && aspa_check_upstream(at) != ASPA_VALID then reject;
  accept;
}}
protocol kernel k4 {{ kernel table 3100; scan time 600; ipv4 {{ import none; export where source = RTS_BGP; }}; }}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import filter imp; export none; }}; }}
"""
PEER = head(2) + "protocol static s { ipv4;\n" + "".join(f"  route {n} unreachable {{ bgp_path.prepend({VIA[g]}); }};\n" for g in VIA for n in sorted(G[g])) + f"""}}
protocol bgp src {{ debug {{ packets, events, states }}; local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import none; export all; }}; }}
"""


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24"], ["192.0.2.2/24"])
    db = f"{b.dir}/db"

    def give(serial, aspas, mode="ok"):
        with open(db + ".new", "w") as f:
            json.dump({"serial": serial, "roas": [], "aspas": aspas, "mode": mode}, f)
        os.rename(db + ".new", db)

    give(1, HALF, "short")
    b.ask(op="spawn", argv=["python3", "-B", os.path.join(HERE, "../rtr_server.py"), "8282", db, "2", f"{b.dir}/log"], cwd="/", output=f"{b.dir}/err")
    lab.wait_until("来源开始监听", lambda: b.sh(["ss", "-Hltn", "sport = :8282"]).strip(), 10)
    d = t.dut(a, DUT)
    lab.wait_until("收到一半", lambda: all(f"{c[0]} " in d("show route table at").text for c in HALF), 10, 0.05)
    p = t.peer(b, PEER)
    nets = lambda x: set(re.findall(r"^(198\.18\.\S+/24)", x, re.M))
    places = {"主表": lambda: nets(d("show route protocol up").text), "内核": lambda: nets(a.sh(["ip", "route", "show", "table", "3100"]))}
    for n, f in places.items():
        lab.wait_until(f"收齐前的{n}", lambda: f() == G[0] | G[2] | G[4], 6)
    give(2, WHOLE)
    for n, f in places.items():
        lab.wait_until(f"收齐后的{n}", lambda: f() == G[1] | G[2], 30)
    said = re.findall(r"up\.ipv4: Checked .*", d.log())
    t.rec("日志", said)
    if not said or f"{2 * N} now rejected, {N} now accepted, 0 not checked" not in said[0]:
        raise lab.Fail(f"重判的条数不对:{said}")
    # 只有这一次
    give(3, [[c, [64700]] for c, _ in WHOLE])
    lab.wait_until("ASPA 换过", lambda: d("eval aspa_check(at, +empty+.prepend(64602).prepend(64501), true) = ASPA_INVALID").text.strip().endswith("TRUE"), 10)
    time.sleep(4)
    for n, f in places.items():
        t.rec(f"ASPA 再变以后{n}没动", f() == G[1] | G[2])
    if p.log().count("Got ROUTE-REFRESH"):
        raise lab.Fail("请对端重发了")
