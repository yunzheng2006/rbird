"""内存上限取 配置 / cgroup memory.max / 物理内存比例 三者最小(OVL-004)。只跑 rbird。

三轮,每轮让不同的来源最小,用 show load 验生效的上限。
"""
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["OVL-004"]
CONF = head() + "protocol static s1 { ipv4; route 198.18.1.0/24 unreachable; }\n"


def _effective(d):
    """从 show load 的 Memory 行取生效上限(字节)。格式:Memory:  X.Y UB of X.Y UB"""
    text = d("show status load").text
    # size() 输出 "50.0 MB"(数字 空格 单位B),trim 后 of 两侧也有空格
    m = re.search(r"Memory:\s+[\d.]+ [kMGT]?B of ([\d.]+) ([kMGT]?)B", text, re.I)
    if not m:
        raise AssertionError(f"show load 里没有 Memory 行:\n{text}")
    n = float(m[1])
    u = {"": 1, "K": 1024, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40}.get(m[2].upper(), 1)
    return int(n * u)


def _phys():
    """物理内存(字节)。"""
    with open("/proc/meminfo") as f:
        for line in f:
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) * 1024
    raise AssertionError("读不到 MemTotal")


class _Group:
    """简易 cgroup:只管 memory.max。"""

    def __init__(self, tag):
        self.dir = f"/sys/fs/cgroup/memlim-{tag}-{os.getpid()}"
        os.mkdir(self.dir)

    def put(self, k, v, d=None):
        with open(f"{d or self.dir}/{k}", "w") as f:
            f.write(v)

    def start(self, node, f):
        with open(f"/proc/{node.p.pid}/cgroup") as g:
            home = "/sys/fs/cgroup" + g.read().strip().split("::", 1)[1]
        self.put("cgroup.procs", str(node.p.pid))
        try:
            return f()
        finally:
            self.put("cgroup.procs", str(node.p.pid), home)

    def close(self):
        try:
            os.rmdir(self.dir)
        except OSError:
            pass


def run(t):
    import lab

    phys = _phys()
    bad = []

    # --- 场景 A:配置值最小 ---
    a = t.lab.node("a")
    d = a.daemon("rbird", CONF, start=False)
    with open(f"{d.dir}/rbird.limits", "a") as fh:
        fh.write("memory-limit = 50M\nram-share = 100%\n")
    d.start()
    d.wait_route("198.18.1.0/24")
    time.sleep(2)
    got_a = _effective(d)
    expect_a = 50 << 20
    if abs(got_a - expect_a) > expect_a * 0.05:
        bad.append(f"场景 A(配置 50M):生效 {got_a},期望 {expect_a}")
    d.stop()
    lab.wait_until("A 退出", lambda: d.pid() is None, 15)
    t.rec("配置值最小时生效", got_a)

    # --- 场景 B:cgroup 最小 ---
    b = t.lab.node("b")
    d2 = b.daemon("rbird", CONF, start=False)
    with open(f"{d2.dir}/rbird.limits", "a") as fh:
        fh.write("memory-limit = 1G\nram-share = 100%\n")
    g = _Group("b")
    try:
        g.put("memory.max", str(100 << 20))
        g.start(b, d2.start)
        d2.wait_route("198.18.1.0/24")
        time.sleep(2)
        got_b = _effective(d2)
        expect_b = 100 << 20
        if got_b > expect_b * 1.05:
            bad.append(f"场景 B(cgroup 100M):生效 {got_b},期望 <= {expect_b}")
        d2.stop()
        lab.wait_until("B 退出", lambda: d2.pid() is None, 15)
    finally:
        g.close()
    t.rec("cgroup 最小时生效", got_b)

    # --- 场景 C:物理比例最小 ---
    # ram-share = 10 (千分之十 = 1%);物理 8G -> 上限 ~80M
    c = t.lab.node("c")
    d3 = c.daemon("rbird", CONF, start=False)
    with open(f"{d3.dir}/rbird.limits", "a") as fh:
        fh.write("memory-limit = 1G\nram-share = 1%\n")
    d3.start()
    d3.wait_route("198.18.1.0/24")
    time.sleep(2)
    got_c = _effective(d3)
    expect_c = phys // 100  # 1% of physical
    if abs(got_c - expect_c) > expect_c * 0.2:
        bad.append(f"场景 C(1% 物理):生效 {got_c},期望 ~{expect_c}")
    d3.stop()
    lab.wait_until("C 退出", lambda: d3.pid() is None, 15)
    t.rec("物理比例最小时生效", got_c)

    if bad:
        raise AssertionError("\n".join(bad))
