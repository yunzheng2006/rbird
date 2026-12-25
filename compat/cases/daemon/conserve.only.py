"""短时间内异常退出 3 次,下次启动进入保守模式;杀 1、2 次都不得进(OVL-014)。只跑 rbird。

窗口用 20 秒的(默认 600 秒),一个守护进程连杀 3 次,每次启动都看两样:
- 有没有写那行警告(配置应用之前写的,在 stderr 里;日志文件一并看)
- 线程数:限额里要了 3 个分片、3 个会话线程,保守模式各只开 1 个。shards、bgp-threads 默认就是 1,不调大就看不出它起没起作用
窗口过期后正常停、再启动,线程数回到原样。

只有 rbird 一遍,没有对照:不符合的一律抛异常,不能只用 t.rec 记真假,那样记下"假"也算过。
没有测:运行中自己恢复(现在的程序只在启动时定一次)、较小批量、eBGP 逐个放开。
也没有测跑了一阵才崩的:这里每次启动后马上就杀,启动时刻和退出时刻分不开。程序的窗口按启动时刻算;
每次跑 0.4 个窗口再杀、连杀三次,第 4 次启动时按启动时刻只有 2 次在窗口里,按退出时刻是 3 次。算哪个还没定,定了再加这一档。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["OVL-014"]
WINDOW, COUNT, WANT = 20, 3, 3
CONF = head() + "protocol static s1 { ipv4; route 198.18.1.0/24 unreachable; }\n"
WARN = re.compile(r"(\d+) unclean exits recently, starting in conservative mode")


def run(t):
    import lab

    d = t.lab.node("a").daemon("rbird", CONF, start=False)
    with open(f"{d.dir}/rbird.limits", "a") as f:
        f.write(f"crash-window = {WINDOW} s\ncrash-count = {COUNT}\nshards = {WANT}\nbgp-threads = {WANT}\n")

    def text():
        # 第一次启动之前两个文件都还没有
        return "".join(open(p).read() if os.path.exists(p) else "" for p in (f"{d.dir}/stderr", d.log_path))

    def start():
        """启动一次,返回 (警告里报的次数,没警告是 None;线程数)。"""
        n = len(WARN.findall(text()))
        d.start()
        d.wait_route("198.18.1.0/24", timeout=30)
        time.sleep(0.5)
        new = WARN.findall(text())[n:]
        return int(new[0]) if new else None, len(os.listdir(f"/proc/{d.pid()}/task"))

    first = time.time()
    said, full = start()
    if said is not None:
        raise AssertionError("头一次启动就进了保守模式")
    for k in range(1, COUNT + 1):
        d.kill()
        lab.wait_until(f"第 {k} 次被杀", lambda: d.pid() is None, 10)
        said, n = start()
        if time.time() - first >= WINDOW - 1:
            raise lab.Fail(f"机器太慢,杀到第 {k} 次已经出了 {WINDOW} 秒窗口,这遍不作数")
        t.rec(f"杀 {k} 次", f"警告里报 {said} 次,线程 {full} -> {n}")
        if k < COUNT and (said is not None or n != full):
            raise AssertionError(f"只杀了 {k} 次就进了保守模式:警告 {said},线程 {full} -> {n}")
        if k == COUNT and (said != COUNT or n >= full):
            raise AssertionError(f"杀了 {k} 次没进保守模式:警告 {said},线程 {full} -> {n}")

    # 最后一次启动也要出窗口;正常停会把它自己那笔划掉
    time.sleep(WINDOW + 2)
    d.stop()
    said, n = start()
    t.rec("窗口过期后再启动", f"警告里报 {said} 次,线程 {full} -> {n}")
    if said is not None or n != full:
        raise AssertionError(f"窗口过期后仍然保守:警告 {said},线程 {full} -> {n}")
