"""边缘节点稳态:六个对端、整套收发策略、四种内核表,每个视角逐条比(路由、属性、对端收到的、内核)。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from edgecheck import Edge  # noqa: E402

COVERS = ["FLT-033", "SW-011"]
MUTATE = ("lower(50)", "lower(51)")
EMPTY_OK = {"异常日志": "全程没有出错;日志没抓到时会先报错"}


def run(t):
    e = Edge(t)
    e.converged()
    e.snap("稳态")
    # 换个角度再过一遍导出过滤器
    for x in ("up1_v4", "peer_v4", "cust_v4", "r1_v4", "r2_v6"):
        t.routes(f"show route export {x}", e.d(f"show route export {x}").raw)
    for c in ("show route where (64500, 67, 1) ~ bgp_large_community count", "show route where bgp_path ~ [= * 65010 * =] primary", "show route where source = RTS_OSPF_EXT1", "show route protocol up2_v4 count", "show ospf neighbors core4", "show static pin_v4"):
        r = e.d(c).raw
        t.routes(c, "\n".join(x for x in r.split("\n")) if "neighbors" not in c else "\n".join(" ".join(x.split()[:3]) for x in r.split("\n")))
    log = e.d.log().split("\n")
    if not any(x.endswith("<INFO> Started") for x in log):
        raise AssertionError("日志里连启动那一行都没有:没抓到日志,空的不算数")
    t.rec("异常日志", sorted({x.split(" ", 2)[2] for x in log if "<ERR>" in x or "<BUG>" in x}))
