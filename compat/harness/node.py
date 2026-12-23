"""常驻在节点命名空间里,替外面执行命令。

从外面进入挂载命名空间需要 CAP_SYS_CHROOT,沙箱不给;由里面的进程来起就不需要。
每个连接一条 JSON 请求、一条 JSON 应答。
"""
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time

import guard

procs = {}


def handle(q):
    if q["op"] == "run":
        try:
            r = subprocess.run(
                q["argv"], cwd=q.get("cwd"), capture_output=True, text=True,
                errors="replace", timeout=q["timeout"], stdin=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired:
            return {"rc": -1, "out": "", "err": f"超过 {q['timeout']} 秒"}
        return {"rc": r.returncode, "out": r.stdout, "err": r.stderr}
    if q["op"] == "spawn":
        with open(q["output"], "a") as f:
            p = subprocess.Popen(
                q["argv"], cwd=q.get("cwd"), stdin=subprocess.DEVNULL, stdout=f, stderr=f
            )
        procs[p.pid] = p
        return {"pid": p.pid}
    if q["op"] == "poll":
        return {"rc": procs[q["pid"]].poll()}
    raise ValueError(q["op"])


def serve(c):
    with c, c.makefile("rw") as f:
        try:
            r = handle(json.loads(f.readline()))
        except Exception as e:  # 错误交给请求方报告
            r = {"error": f"{type(e).__name__}: {e}"}
        f.write(json.dumps(r) + "\n")


def reap():
    """外面的进程没了(标准输入到头):清掉本命名空间里的全部进程再退出,不留抢占程序和守护进程。

    只认网络命名空间相同的;启动时已核对过它不是主命名空间。"""
    keep = sys.stdin.buffer.read()
    me = os.stat("/proc/self/ns/net").st_ino
    end = time.monotonic() + 30
    left = True
    while left and time.monotonic() < end:  # 卡在内核里的进程要等它出来才会死
        left = False
        for p in os.listdir("/proc"):
            try:
                if not p.isdigit() or int(p) == os.getpid() or os.stat(f"/proc/{p}/ns/net").st_ino != me:
                    continue
                os.kill(int(p), signal.SIGKILL)
                left = True
            except OSError:
                continue
        time.sleep(0.02)
    if not keep:
        shutil.rmtree(os.path.dirname(os.path.dirname(sys.argv[1])), ignore_errors=True)
    os._exit(0)


def main():
    guard.need_isolated()  # 之后所有命令都在这个命名空间里执行
    threading.Thread(target=reap, daemon=True).start()
    s = socket.socket(socket.AF_UNIX)
    s.bind(sys.argv[1])
    s.listen(16)
    while True:
        threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()


main()
