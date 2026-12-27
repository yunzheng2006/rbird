"""内存上限取 配置 / cgroup memory.max / 物理内存比例 三者最小(OVL-004)。只跑 rbird。

- 三轮,每轮让不同的来源最小,`show status load` 里生效的上限要与该来源相差不到 5%,大了小了都不行
- PSI:控制组设 memory.high、不许换页,同组另起一个吃内存的,级别要升,原因写 memory stall
- 换页:同上但许换页,把 PSI 的界线调到最高,原因要写 swapping
  后两轮本进程自己的用量离上限都很远,升级只能是这两样引起的;吃内存的停掉之后要回到 normal
换页那轮要有交换分区:没有的机器直接报错,不算过。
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


# 反复改写 160 MB:每 4 MB 歇一下,不把整组都堵死
HOG = """import time
b = bytearray(160 << 20)
k = 0
while True:
    k += 1
    for i in range(0, len(b), 4096):
        b[i] = k & 255
        if not i % (4 << 20):
            time.sleep(0.005)
"""


def _press(t, tag, more, swap, why, row):
    """同组另起一个吃内存的,等级别因为 `why` 升起来;停掉它,等回到 normal。"""
    import lab

    n = t.lab.node(tag)
    d = n.daemon("rbird", CONF, start=False)
    with open(f"{d.dir}/rbird.limits", "a") as fh:
        fh.write("recover-hold = 2 s\n" + more)

    def level():
        s = d("show status load").text
        m = re.search(r"^.*?Memory level:\s+(\S+) \((.+)\)", s, re.M)
        x = re.search(rf"{row}:\s+(\d+)", s)
        if not m or not x:
            raise AssertionError(f"show status load 认不出:\n{s}")
        return m[1], m[2], int(x[1])

    g = _Group(tag)
    pid = None
    try:
        g.put("memory.high", str(60 << 20))
        g.put("memory.swap.max", swap)
        g.start(n, d.start)
        d.wait_route("198.18.1.0/24")
        time.sleep(3)
        if level()[0] != "normal":
            raise AssertionError(f"还没加压就不是 normal:{level()}")
        pid = n.ask(op="spawn", argv=["python3", "-c", HOG], cwd=d.dir, output=f"{d.dir}/hog")["pid"]
        g.put("cgroup.procs", str(pid))
        seen = []

        def risen():
            seen.append(level())
            return seen[-1][0] != "normal" and seen[-1][1] == why and seen[-1][2] > 0

        try:
            lab.wait_until("级别升起来", risen, 60, 0.2)
        except lab.Timeout:
            raise AssertionError(f"加压 60 秒没有因为 {why} 升级,见过的:{sorted(set(seen))[:10]}") from None
        up = seen[-1]
        os.kill(pid, 9)
        pid = None
        lab.wait_until("停掉之后回到 normal", lambda: level()[0] == "normal", 60, 0.5)
        print(f"{row}:{up}", flush=True)
        d.stop()
        return f"升级了,原因 {up[1]};停掉之后回到 normal"
    finally:
        if pid:
            os.kill(pid, 9)
        if d.pid():
            d.kill()
        time.sleep(0.5)
        g.close()


def run(t):
    import lab

    phys = _phys()
    with open("/proc/meminfo") as f:
        if not int(re.search(r"^SwapTotal:\s+(\d+)", f.read(), re.M)[1]):
            raise lab.Fail("这台机器没有交换分区,换页那轮测不了;换一台跑")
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
        if abs(got_b - expect_b) > expect_b * 0.05:
            bad.append(f"场景 B(cgroup 100M):生效 {got_b},期望 {expect_b}")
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
    if abs(got_c - expect_c) > expect_c * 0.05:
        bad.append(f"场景 C(1% 物理):生效 {got_c},期望 ~{expect_c}")
    d3.stop()
    lab.wait_until("C 退出", lambda: d3.pid() is None, 15)
    t.rec("物理比例最小时生效", got_c)

    # --- PSI、换页各一轮 ---
    for name, tag, more, swap, why, row in (
        ("PSI", "p", "", "0", "memory stall", "Memory stall"),
        ("换页", "s", "memory-stall-some = 100%\nmemory-stall-full = 100%\n", "max", "swapping", "Swapping"),
    ):
        try:
            t.rec(f"{name}:升级的原因、停掉之后", _press(t, tag, more, swap, why, row))
        except AssertionError as e:
            bad.append(f"{name}:{e}")

    if bad:
        raise AssertionError("\n".join(bad))
