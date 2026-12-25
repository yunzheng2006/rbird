"""10 分钟内异常退出 3 次进入保守模式,稳定后自动恢复(OVL-014)。只跑 rbird。

做法:用短窗口(15 秒),杀 3 次,第 4 次启动验 stderr;等窗口过期后正常关、再启动,不再保守。
状态文件是 {socket}.starts,每次启动记时刻,正常退出划掉;窗口内没划掉的就是异常退出。
保守模式的警告在 boot() 之前写到 stderr(日志目标还没配好),不在 d.log() 里。
"""
import os
import signal
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["OVL-014"]
WINDOW = 15  # 秒;默认 600,测试用短的
CONF = head() + "protocol static s1 { ipv4; route 198.18.1.0/24 unreachable; }\n"


def run(t):
    import lab

    a = t.lab.node("a")
    d = a.daemon("rbird", CONF, start=False)
    # 追加到框架写的默认 rbird.limits 里
    with open(f"{d.dir}/rbird.limits", "a") as fh:
        fh.write(f"crash-window = {WINDOW} s\ncrash-count = 3\n")
    d.start()
    d.wait_route("198.18.1.0/24")

    # 阶段一:杀 3 次
    kill_time = None
    for i in range(3):
        pid = d.pid()
        assert pid, f"第 {i + 1} 次杀之前进程不在"
        os.kill(pid, signal.SIGKILL)
        lab.wait_until(f"第 {i + 1} 次退出", lambda: d.pid() is None, 10)
        kill_time = time.monotonic()
        d.start()
        lab.wait_until(f"第 {i + 1} 次重启", lambda: d.pid() is not None, 10)
        time.sleep(0.5)

    # 此时第 4 次启动(杀了 3 次,窗口内有 3 次异常退出)
    d.wait_route("198.18.1.0/24", timeout=60)
    # 保守警告在 boot() 前写 stderr,不在 log 里
    err4 = d.stderr()
    t.rec("杀 3 次后进入保守模式", "conservative" in err4.lower())

    # 阶段二:等窗口过期
    elapsed = time.monotonic() - kill_time
    wait = max(0, WINDOW + 2 - elapsed)
    if wait > 0:
        time.sleep(wait)

    # 正常关闭(划掉本次的记录)
    d.stop()
    lab.wait_until("正常关闭", lambda: d.pid() is None, 30)

    # 再启动:窗口已过期,不该是保守模式
    d.start()
    d.wait_route("198.18.1.0/24", timeout=60)
    err5 = d.stderr()
    # 第 5 次的 stderr 不该包含 conservative;
    # 但 stderr 文件可能跨启动追加,所以用 err5 比 err4 多出来的部分判断
    new_err = err5[len(err4):]
    if "conservative" in new_err.lower():
        raise AssertionError(f"窗口过期后仍然保守: {new_err[:200]}")
    t.rec("窗口过期后不再保守", True)
