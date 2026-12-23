"""在伪终端里执行命令并应答提示。参数是一段 JSON:{"argv": […], "steps": [["等到的正则", "输入"], …], "timeout": 秒}。

输入为 null 表示直接挂断。打印 {"rc": 退出码或 null, "out": 全部输出, "asked": 用掉几步}。
"""
import json
import os
import pty
import re
import select
import signal
import sys
import time

q = json.loads(sys.argv[1])
pid, fd = pty.fork()
if pid == 0:
    os.execv(q["argv"][0], q["argv"])
out, pos, asked, steps, rc = "", 0, 0, list(q["steps"]), None
end = time.monotonic() + q.get("timeout", 10)
while time.monotonic() < end:
    r, _, _ = select.select([fd], [], [], 0.1)
    if r:
        try:
            b = os.read(fd, 65536)
        except OSError:
            b = b""
        if not b:
            break
        out += b.decode("utf-8", "replace")
    if steps and (m := re.search(steps[0][0], out[pos:])):
        pos += m.end()
        s = steps.pop(0)[1]
        asked += 1
        if s is None:
            os.close(fd)
            fd = None
            break
        os.write(fd, s.encode())
if fd is not None:
    try:
        os.kill(pid, 0)
        for _ in range(20):
            p, st = os.waitpid(pid, os.WNOHANG)
            if p:
                rc = os.waitstatus_to_exitcode(st)
                break
            time.sleep(0.05)
        else:
            os.kill(pid, signal.SIGKILL)
    except OSError:
        pass
print(json.dumps({"rc": rc, "out": out, "asked": asked}))
