"""倒计时中强杀进程:用上一个确认过的版本启动,哪怕磁盘上又成了第三份内容;没有未确认的提交时一律读磁盘。只跑 rbird。

待定(DESIGN 没写,主线定了再补):已经自动退回之后再重启,磁盘上仍是被退掉的那份时用哪一份。
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from commitlib import BASE, V2, V3, C, need  # noqa: E402

COVERS = ["CMT-037"]


def run(t):
    for name, disk, unit in (("前台", None, False), ("转后台", None, True), ("磁盘上又成了第三份", "third", False), ("配置全删", "wipe", False)):
        n = t.lab.node("n" + str(len(t.lab.nodes)))
        c = C(t, n, BASE, unit=unit)
        c.commit(V2, confirm=True)
        c.commit(V3, timeout=60)
        c.running(v3=True)
        c.crash()
        if disk == "wipe":
            c.wipe()
        elif disk == "third":
            c.d.write(BASE.replace("198.51.100.0/24", "198.18.77.0/24"))
        c.d.start()
        c.running(v2=True)
        need("undo in" not in c.ask("configure status"), "重启后不该还在倒计时")
        need(any("current" in x and "unconfirmed" not in x for _, x in c.history()), "当前版本应是确认过的")
        need("unconfirmed" in c.d.log(), "日志没有说明丢弃了未确认的提交")
        need("differs from" in c.d.log(), "日志没有说明与磁盘不一致")
        # 启动时用的是存档:两条命令都要说明,最后一行不变
        for cmd in ("show status", "configure status"):
            need("differs from" in c.ask(cmd), f"`{cmd}` 没有说明用的是存档")
        need(c.ask("show status").split("\n")[-1] == "Daemon is up and running", "show status 的末行变了")
        t.rec(name, "通过")
    # 确认之后强杀:用新版本
    c = C(t, t.lab.node("z"), BASE)
    c.commit(V2, confirm=True)
    c.crash()
    c.d.start()
    c.running(v2=True)
    # 没有未确认的提交时读磁盘,与 bird 相同
    c.crash()
    c.d.write(V3)
    c.d.start()
    c.running(v3=True)
    # 读磁盘启动:之前用过新命令也不保留,磁盘再变应答也与 bird 一致
    c.d.write(BASE)
    for cmd in ("show status", "configure status"):
        need("differs from" not in c.ask(cmd), f"`{cmd}`:重启后没用过新命令,不该多一行")
    t.rec("确认之后", "通过")
