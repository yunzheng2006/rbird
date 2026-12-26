"""还没做 ASPA:三种写法在加载配置和 eval 时都明确报错,不许接受了再给出"未知";报错之后原配置照常运行。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["CFG-014"]
CONF = head() + """
roa4 table r4;
protocol static s4 { ipv4 { import %s; }; route 198.51.100.0/24 unreachable { bgp_path.prepend(64501); }; }
"""
FORMS = {
    "aspa_check": "aspa_check(r4, bgp_path, true)",
    "aspa_check_upstream": "aspa_check_upstream(r4)",
    "aspa_check_downstream": "aspa_check_downstream(r4)",
}


def run(t):
    d = t.dut(t.lab.node("a"), CONF % "all")
    d.wait_route("198.51.100.0/24")

    def need(what, r, code, text):
        t.routes(what, r.raw.replace(d.dir, "<目录>"))
        if r.code != code or text not in r.text:
            raise AssertionError(f"{what}:应为 {code}、含 {text!r},实得\n{r.raw}")

    for w, e in FORMS.items():
        said = f"{w} is not supported"
        need(f"eval {w}", d("eval " + e.replace("bgp_path", "+empty+")), 9001, said)
        d.write(CONF % f"where {e} = ASPA_UNKNOWN")
        need(f"configure check {w}", d("configure check"), 8002, said)
        need(f"configure {w}", d("configure"), 8002, said)
        need(f"{w} 被拒之后,路由还在", d("show route 198.51.100.0/24"), 0, "198.51.100.0/24")
    # 对照:同一个位置换成 roa_check 就能加载,说明上面拒的是 ASPA,不是这份配置别处有错
    d.write(CONF % "where roa_check(r4) = ROA_UNKNOWN")
    need("对照 roa_check", d("configure check"), 20, "Configuration OK")
