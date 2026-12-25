"""阈值只在 `rbird.limits` 或命令行:没有该文件照常启动;写错要报文件与行;同样的设置写进 bird 配置必须报语法错。"""
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["OVL-016"]
CONF = head() + "protocol static s1 { ipv4; route 198.18.1.0/24 unreachable; }\n"
KEYS = ["memory-limit = 100M", "kernel-share = 50%", "config-mode = strict", "shed-received-routes = yes", "realtime = no"]


def run(t):
    import lab

    a, bad = t.lab.node("a"), []
    d = a.daemon("rbird", CONF, start=False)

    def once(args=()):
        """前台起 2 秒:(还在跑, 退出码, 标准错误)。"""
        p = subprocess.Popen(["nsenter", f"--net=/proc/{a.p.pid}/ns/net", d.bin, "-f", "-c", d.conf_path, "-s", d.sock, *args], stderr=subprocess.PIPE, text=True, cwd=d.dir)
        try:
            lab.wait_until("起来或退出", lambda: p.poll() is not None or d_ready(), 10)
            alive = p.poll() is None
        finally:
            p.terminate()
        return alive, p.wait(15), p.stderr.read()

    def d_ready():
        try:
            d.ctl().close()
            return True
        except OSError:
            return False

    os.unlink(f"{d.dir}/rbird.limits")
    r = once()
    if not r[0] or r[1] != 0 or r[2]:
        bad.append(f"没有 rbird.limits 时应照常启动、没有多余输出:{r}")
    seen, refused = {}, 0
    for text, line in (("memory-limit = 100M\nnope = 1\n", 2), ("kernel-share = lots\n", 1), ("# 说明\n\nmemory-limit\n", 3), ("memory-elevated = 90%\nmemory-high = 80%\n", None)):
        d.write(text, "rbird.limits")
        r = once()
        seen[text] = r[2].strip()
        if r[0] or r[1] == 0 or "rbird.limits" not in r[2] or (line and not re.search(rf"rbird\.limits:{line}:", r[2])):
            bad.append(f"写错的 rbird.limits 应拒绝启动并点名文件与行 {line}:{text!r} → {r}")
    other = f"{d.dir}/other.limits"
    d.write("memory-limit = 100M\n", "other.limits")
    r = once(("--limits", other))
    if not r[0]:
        bad.append(f"--limits 指定文件:{r}")
    d.write("", "rbird.limits")
    for k in KEYS:
        for text in (k + ";", k.replace(" =", "") + ";", k.replace("-", " ").replace(" =", "") + ";"):
            d.write(CONF + text + "\n")
            r = subprocess.run([d.bin, "-p", "-c", d.conf_path], capture_output=True, text=True, timeout=20)
            refused += r.returncode != 0
            if r.returncode == 0 or not re.search(r"bird\.conf:\d+:\d+", r.stderr):
                bad.append(f"bird 配置里不该认得:{text!r} → {r.returncode} {r.stderr}")
    if bad:
        raise AssertionError("\n".join(bad))
    t.rec("写错的阈值文件各报了什么", "\n".join(x.replace(d.dir, "<目录>") for x in seen.values()))
    t.rec("写进 bird 配置被拒的有几种写法", refused)
