"""整表带条件的查询,一条都选不中时:分片里就能断定的不搬出来。只跑 rbird。

一路 30 万条的 BGP 整表。下面几句各问几遍,量整个进程用了多少处理器:
- 找得出线索的 `where`(团体)、出方向过滤器凭来源必拒的 `export`、什么都没宣告的 `exported`;
- 拿来比的 `where bgp_med > 4000000000`:也是一条不中,但事先断定不了,每条都要搬出来判。
前三样各自不许超过它的四成;三个总数都要对得上。结果与逐条送出来再判的对照在 crates/filter/tests/shown.rs。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head, link  # noqa: E402

COVERS = []
ALONE = True  # 量处理器,不能与别的同时跑
N, ROUNDS = int(os.environ.get("QUERY_ROUTES", 300000)), 5
T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
CONF = head() + f"""filter own {{ if source = RTS_STATIC && proto ~ "mine*" then accept; reject; }}
protocol static mine {{ ipv4; route 198.51.100.0/24 unreachable; }}
protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import all; export filter own; next hop self; }}; }}
"""
UP = (
    head(2)
    + "protocol static many { ipv4;\n"
    + "".join(f"route 10.{i >> 16}.{i >> 8 & 255}.{i & 255}/32 unreachable {{ bgp_large_community.add((64501, {i % 7}, {i // 6})); }};\n" for i in range(N))
    + "}\n"
    + f'protocol bgp dn {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import all; export where proto = "many"; }}; }}\n'
)
ASK = {
    "事先断定不了": "show route where bgp_med > 4000000000",
    "团体": "show route where (64500, 8, 3) ~ bgp_large_community",
    "export": "show route export up where source = RTS_BGP",
    "exported": "show route exported up where source = RTS_BGP",
}


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    d = t.dut(a, CONF)
    p = t.peer(b, UP)
    want = f"{N + 1} of {N + 1} routes"
    lab.wait_until("收齐", lambda: d("show route count").text.startswith(want), 180, 0.5)
    lab.wait_until("宣告过去", lambda: "198.51.100.0/24" in p("show route protocol dn").text, 30)
    time.sleep(3)
    hz = os.sysconf("SC_CLK_TCK")

    def cpu():
        with open(f"/proc/{d.pid()}/stat") as f:
            v = f.read().rsplit(")", 1)[1].split()
        return (int(v[11]) + int(v[12])) / hz

    took = {k: [] for k in ASK}
    for _ in range(ROUNDS):
        for k, cmd in ASK.items():
            c = cpu()
            r = d(cmd)
            took[k].append(round(cpu() - c, 2))
            if re.search(r"^\d+\.", r.text, re.M) or r.code not in (0, 8001):
                raise AssertionError(f"{cmd}:不该有结果,应答 {r.code}:{r.text[:300]}")
    print(f"{N} 条,每次用的处理器(秒):{took}", flush=True)
    for k, cmd in ASK.items():
        s = d(f"{cmd} count").text
        t.rec(f"{k}:总数", s)
        if not s.startswith(f"0 of {N + 1} routes for {N + 1} networks"):
            raise AssertionError(f"{cmd} count:{s}")
    mid = {k: sorted(v)[ROUNDS // 2] for k, v in took.items()}
    if mid["事先断定不了"] < 0.2:
        raise lab.Short(f"拿来比的只用了 {mid['事先断定不了']} 秒,量不准")
    for k, v in mid.items():
        if k != "事先断定不了" and v > 0.4 * mid["事先断定不了"]:
            raise AssertionError(f"{k}:{v} 秒,拿来比的 {mid['事先断定不了']} 秒")
    # 选得中的也要选得出
    t.rec("只宣告了自己那条", d("show route exported up").text)
    t.rec("现在能出去的", d("show route export up").text)
