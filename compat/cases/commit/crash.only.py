"""重启时用哪一份配置(DESIGN 6.4)。只跑 rbird。

倒计时中强杀:用上一个确认过的版本,哪怕磁盘上又成了第三份内容。自动退回之后:磁盘仍是被退掉的那份就继续用存档,一变就读磁盘。
确认过的、以及 compat 下直接 configure 的版本,反复强杀也不退。其余一律读磁盘。
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from commitlib import BASE, MARK2, V2, V3, C, need  # noqa: E402

COVERS = ["CMT-037", "CMT-038", "CMT-053"]


def after_undo(t):
    """自动退回之后重启:磁盘没变用存档(连着两次),磁盘变了读磁盘。"""
    c = C(t, t.lab.node("u"), BASE)
    c.commit(V2, confirm=True)
    c.commit(V3, timeout=2)
    c.running(v3=True)
    c.wait("自动退回", lambda: c.has(MARK2), 10)
    for _ in range(2):
        c.crash()
        c.d.start()
        c.running(v2=True)
        for cmd in ("show status", "configure status"):
            need("differs from" in c.ask(cmd), f"`{cmd}` 没有说明用的是存档")
    c.crash()
    c.d.write(BASE)
    c.d.start()
    c.running()
    need("differs from" not in c.ask("show status"), "已经读了磁盘,不该再说不一致")
    t.rec("自动退回之后", "通过")


def repeated(t):
    """很快崩溃不等于没确认:反复强杀后仍用新版本。"""
    for name, direct in (("w", False), ("x", True)):
        c = C(t, t.lab.node(name), BASE)
        if direct:
            c.d.write(V2)
            c.ask("configure")
        else:
            c.commit(V2, confirm=True)
        for _ in range(4):
            c.crash()
            c.d.start()
            c.running(v2=True)
            need("differs from" not in c.ask("show status"), "磁盘与运行的一致,不该说不一致")
    t.rec("反复强杀", "通过")


def run(t):
    after_undo(t)
    repeated(t)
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
