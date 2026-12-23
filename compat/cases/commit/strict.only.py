"""`strict` 模式:脚本与 SIGHUP 被拒绝,两段式可用;模式不进 bird 语法。只跑 rbird。"""
import os
import signal
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from commitlib import BASE, MARK2, V2, C, need  # noqa: E402

COVERS = ["CMT-012", "CMT-013", "CMT-016"]


def run(t):
    c = C(t, t.lab.node("a"), BASE, mode="strict")
    d = c.d
    d.write(V2)
    for cmd in ("configure", "configure soft", "configure timeout 30"):
        r = c.ask(cmd, ok=False)
        need("configure plan" in r, f"`{cmd}` 的拒绝没有提示两段式命令:{r}")
        c.running()
    need(d.birdc("configure")[0] == 1, "官方 birdc 应以 1 退出")
    n = len(d.log())
    d.signal(signal.SIGHUP)
    c.wait("SIGHUP 写日志", lambda: "SIGHUP" in d.log()[n:])
    time.sleep(1)
    c.running()
    c.ask("configure check")
    c.commit(V2, confirm=True)
    c.running(v2=True)
    c.ask("configure rollback")
    need(not c.has(MARK2), "strict 下回退不应要求确认")
    # 写进 bird 配置必须报错
    d.write("config-mode = strict;\n" + BASE)
    c.ask("configure check", ok=False)
    t.rec("strict", "通过")
