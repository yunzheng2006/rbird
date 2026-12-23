"""被 OOM 杀掉、段错误、被中止之后:内核里的路由原样留着;重启后对账,相同的不删,最后一条不差。

进程从启动起就在自己的 cgroup 里(内存才记在这个组上),不许换页;写完内核后把上限压到用量的一半,由内核把它杀掉。
只在自己的组里触发,不影响整机。手工跑大表用同目录的 `oom.py`。
"""
import json
import os
import signal
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import head  # noqa: E402

COVERS = ["OVL-019", "KRN-008"]
MUTATE = ("export all; }; kernel table 3100", "export none; }; kernel table 3100")
N4, N6 = 4000, 1000
CONF = head() + f"""protocol static s4 {{ ipv4; {" ".join(f"route 198.18.{i >> 8}.{i & 255}/32 via 192.0.2.2;" for i in range(N4))} }}
protocol static s6 {{ ipv6; {" ".join(f"route 2001:db8:1::{i + 1:x}/128 via 2001:db8::2;" for i in range(N6))} }}
protocol kernel k4 {{ ipv4 {{ export all; }}; kernel table 3100; scan time 5; }}
protocol kernel k6 {{ ipv6 {{ export all; }}; kernel table 3100; scan time 5; }}
"""


class Group:
    """一个 cgroup:先放进起进程的助手,子进程随它进组,起完再把助手搬走。"""

    def __init__(self, tag):
        self.since = time.time()
        self.dir = f"/sys/fs/cgroup/compat-{tag}-{os.getpid()}"
        os.mkdir(self.dir)
        self.put("memory.swap.max", "0")

    def put(self, k, v, d=None):
        with open(f"{d or self.dir}/{k}", "w") as f:
            f.write(v)

    def get(self, k):
        with open(f"{self.dir}/{k}") as f:
            return f.read()

    def kills(self):
        return int(dict(x.split() for x in self.get("memory.events").strip().split("\n"))["oom_kill"])

    def start(self, node, f):
        with open(f"/proc/{node.p.pid}/cgroup") as g:
            home = "/sys/fs/cgroup" + g.read().strip().split("::", 1)[1]
        self.put("cgroup.procs", str(node.p.pid))
        try:
            return f()
        finally:
            self.put("cgroup.procs", str(node.p.pid), home)

    def close(self):
        """删组之前先把内核记下的 OOM 和 memory.events 打出来;两种程序的数本来就不同,不参加比较。"""
        import lab

        print("本组内存记录", json.dumps(lab.oom_report(self.dir, self.since), ensure_ascii=False), flush=True)
        for _ in range(100):
            try:
                return os.rmdir(self.dir)
            except OSError:
                time.sleep(0.1)
        raise AssertionError(f"{self.dir} 里还有进程")


def alive(pid):
    """僵尸也算死了。"""
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


def run(t):
    import lab

    a = t.lab.node("a")
    a.dummy("eth0", "192.0.2.1/24", "2001:db8::1/64")
    kern = lambda: a.routes(3100)
    g = Group("oom")
    try:
        d = g.start(a, lambda: t.dut(a, CONF))
        want = N4 + N6 if not t.mutate else 0
        lab.wait_until("写完", lambda: len(kern().split()) and kern().count("\n") + 1 == want, 60, 0.5)
        time.sleep(1)
        before = kern()
        t.rec("写完", before)
        for how in ("OOM", "SIGSEGV", "SIGBUS", "SIGABRT"):
            pid, n = d.pid(), g.kills()
            if how == "OOM":
                g.put("memory.max", str(int(g.get("memory.current")) // 2))
                end = time.monotonic() + 40
                while alive(pid) and time.monotonic() < end:
                    try:
                        # 让它不停地用内存,上限才起作用
                        d("show route all")
                        d("configure")
                    except (OSError, lab.Fail):
                        pass
                assert not alive(pid) and g.kills() > n, "没有真的被 OOM 杀掉,这次不算"
                g.put("memory.max", "max")
            else:
                os.kill(pid, getattr(signal, how))
                lab.wait_until("死掉", lambda: not alive(pid), 20)
            time.sleep(1)
            t.rec(f"{how}:死后内核路由没变", kern() == before)
            mon = f"{a.dir}/mon-{how}"
            w = a.ask(op="spawn", argv=["ip", "monitor", "route"], cwd="/", output=mon)["pid"]
            time.sleep(0.5)
            g.start(a, d.start)
            lab.wait_until("重启后收齐", lambda: d("show route count").text.startswith(f"{N4 + N6} of") or f"Total: {N4 + N6} of" in d("show route count").text, 60)
            time.sleep(8)  # 过一次扫描
            os.kill(w, 9)
            with open(mon) as f:
                gone = [x for x in f if x.startswith("Deleted") and ("198.18." in x or "2001:db8:1:" in x)]
            t.rec(f"{how}:重启对账时删过的", len(gone))
            t.rec(f"{how}:重启后内核路由没变", kern() == before)
        d.stop()
    except BaseException:
        # 组里还有进程时删不掉,别盖住真正的错
        for x in g.get("cgroup.procs").split():
            os.kill(int(x), 9)
        raise
    finally:
        g.close()
