"""aspa_check 三种写法在 rbird 解析期被拒绝(ASPA 整套尚未实现)。
eval 和 configure check 都应该报含 "aspa" 的错误。
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["CFG-014"]

CONF = head(1) + """
roa4 table r4;
"""


def run(t):
    d = t.dut(t.lab.node("a"), CONF)

    # --- eval 里的三种 aspa_check 写法都应该被解析器拒绝 ---
    for expr in ("aspa_check(r4, +empty+, true)",
                 "aspa_check_upstream(r4)",
                 "aspa_check_downstream(r4)"):
        r = d(f"eval {expr}")
        ok = r.code == 9001 and "aspa" in r.text.lower()
        t.rec(f"eval {expr}", f"code={r.code} ok={ok}\n{r.raw}")

    # --- 配置文件里使用 aspa_check 加载也应该失败 ---
    # 反证:正常配置能过
    d.write(CONF)
    r0 = d("configure check")
    t.rec("正常配置", f"code={r0.code}")

    for label, snippet in [
        ("aspa_check", 'filter f { if aspa_check(r4, +empty+, true) = ROA_UNKNOWN then accept; reject; }\nprotocol static s { ipv4 { import filter f; export none; }; }'),
        ("aspa_check_upstream", 'filter f { if aspa_check_upstream(r4) = ROA_UNKNOWN then accept; reject; }\nprotocol static s { ipv4 { import filter f; export none; }; }'),
        ("aspa_check_downstream", 'filter f { if aspa_check_downstream(r4) = ROA_UNKNOWN then accept; reject; }\nprotocol static s { ipv4 { import filter f; export none; }; }'),
    ]:
        d.write(CONF + snippet)
        r = d("configure check")
        ok = r.code != 20 and "aspa" in r.text.lower()
        t.rec(f"configure check: {label}", f"code={r.code} ok={ok}\n{r.raw}")
        # 还原正常配置(确保下一轮不受影响)
        d.write(CONF)
