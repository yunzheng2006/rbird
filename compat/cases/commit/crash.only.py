"""倒计时中强杀进程:用上一个确认过的版本启动。只跑 rbird。"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from commitlib import BASE, V2, V3, C, need  # noqa: E402

COVERS = ["CMT-037"]


def run(t):
    for name, wipe, unit in (("前台", False, False), ("转后台", False, True), ("前台,配置全删", True, False)):
        n = t.lab.node("n" + str(len(t.lab.nodes)))
        c = C(t, n, BASE, unit=unit)
        c.commit(V2, confirm=True)
        c.commit(V3, timeout=60)
        c.running(v3=True)
        c.crash()
        if wipe:
            c.wipe()
        c.d.start()
        c.running(v2=True)
        need("undo in" not in c.ask("configure status"), "重启后不该还在倒计时")
        need(any("current" in x and "unconfirmed" not in x for _, x in c.history()), "当前版本应是确认过的")
        need("unconfirmed" in c.d.log(), "日志没有说明丢弃了未确认的提交")
        if not wipe:
            need("differs from" in c.ask("show status"), "磁盘上还是未确认的那份,应当说明不一致")
        # 再重启一次(已经没有未确认的提交):仍不得用回那份没确认过的
        c.crash()
        c.d.start()
        need(not c.has("198.18.3.0/24"), "再次重启后用上了没确认过的版本")
        t.rec(name, "通过")
    # 确认之后强杀:用新版本
    c = C(t, t.lab.node("z"), BASE)
    c.commit(V2, confirm=True)
    c.crash()
    c.d.start()
    c.running(v2=True)
    t.rec("确认之后", "通过")
