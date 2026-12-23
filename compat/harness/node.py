"""常驻在节点命名空间里,替外面执行命令。

从外面进入挂载命名空间需要 CAP_SYS_CHROOT,沙箱不给;由里面的进程来起就不需要。
每个连接一条 JSON 请求、一条 JSON 应答。
"""
import json
import socket
import subprocess
import sys
import threading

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


def main():
    s = socket.socket(socket.AF_UNIX)
    s.bind(sys.argv[1])
    s.listen(16)
    while True:
        threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()


main()
