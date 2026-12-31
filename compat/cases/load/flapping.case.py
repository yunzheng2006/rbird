"""长时间抖动(EXC-006):每 2 秒断线、断会话或改配置,持续 10 分钟;之后状态与开始时一样,内存和描述符不涨。

做法在 flap.py;那里可以只反复做一种动作,找是哪一种在涨。FLAP_SECS 只供试跑,少于 600 秒的不算数。
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..")]
import flap  # noqa: E402

COVERS = ["EXC-006"]
EMPTY_OK = {
    "与开始时不同的": "要的就是没有不同",
    "BUG、FATAL 日志": "要的就是没有",
}
MUTATE = ("hello 1; dead 4;", "hello 1; dead 4; cost 30;")
PAIR = True
SECS = int(os.environ.get("FLAP_SECS", 600))


def run(t):
    a, b = t.lab.node("a"), t.lab.node("b")
    flap.wires(a, b)
    r = flap.shake(a, b, t.dut(a, flap.DUT), t.peer(b, flap.PEER), SECS)
    flap.report(t.impl, r)
    if r["rounds"] < SECS / 3:
        raise AssertionError(f"没测到:{SECS} 秒只抖了 {r['rounds']} 轮")
    for w, x in zip(("全部路由表", "内核", "对端收到的"), r["last"]):
        t.routes("抖完之后:" + w, "\n".join(x) if isinstance(x, list) else x)
    t.rec("与开始时不同的", r["bad"])
    t.rec("BUG、FATAL 日志", r["odd"])
    t.rec("描述符在涨", r["leak"])
    t.rec("内存后段比中段多一成以上", r["grow"] > 1.1)
