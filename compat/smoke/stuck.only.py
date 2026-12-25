"""过载判定分得清三种情形:整个进程停 3 秒(不算过载);一个会话线程被单独按住 3 秒、监视线程照常(必须算);
两者叠加(必须算)。机器本来是闲的。只跑 rbird。"""
import ctypes
import os
import re
import signal
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cases"))
from common import head, link  # noqa: E402

T = "connect delay time 1; connect retry time 1; error wait time 1, 2;"
CONF = head() + f"protocol bgp up {{ local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; {T} ipv4 {{ import all; export none; }}; }}\n"
PEER = head(2) + f"""protocol static s {{ ipv4; route 198.51.100.0/24 unreachable; }}
protocol bgp d {{ local 192.0.2.2 as 64501; neighbor 192.0.2.1 as 64500; {T} ipv4 {{ import none; export all; }}; }}
"""
SEIZE, INTERRUPT, DETACH = 0x4206, 0x4207, 17


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/30"], ["192.0.2.2/30"])
    d = t.dut(a, CONF)
    t.peer(b, PEER)
    d.wait_proto("up")
    pid = d.pid()
    tid = next(int(x) for x in os.listdir(f"/proc/{pid}/task") if open(f"/proc/{pid}/task/{x}/comm").read().startswith("bgp"))
    level = lambda: re.search(r"CPU level: *(\w+)", d("show status load").text)[1]
    changes = lambda n: [x for x in d.log()[n:].split("\n") if "Load level" in x]
    libc = ctypes.CDLL(None, use_errno=True)
    libc.ptrace.argtypes = [ctypes.c_long] * 4

    def ptrace(op):
        assert libc.ptrace(op, tid, 0, 0) == 0, os.strerror(ctypes.get_errno())

    def ask():
        # 会话线程不答时,这条命令自己会超时;要的是让消息进它的队
        c = d.ctl()
        c.s.settimeout(20)
        try:
            c("show protocols all up")
        finally:
            c.close()

    def calm():
        lab.wait_until("平静", lambda: level() == "normal", 60)
        time.sleep(3)  # 监视线程睡下
        return len(d.log())

    n = calm()
    for _ in range(3):
        # 停住前后都有消息在路上
        h = threading.Thread(target=ask)
        h.start()
        os.kill(pid, signal.SIGSTOP)
        g = [threading.Thread(target=ask) for _ in range(3)]
        [x.start() for x in g]
        time.sleep(3)
        os.kill(pid, signal.SIGCONT)
        [x.join() for x in [h, *g]]
        time.sleep(2)
    assert not changes(n), ("整个进程停住被当成过载", changes(n))

    for stop in (False, True):
        n = calm()
        ptrace(SEIZE)
        ptrace(INTERRUPT)
        g = [threading.Thread(target=ask) for _ in range(3)]
        [x.start() for x in g]
        time.sleep(3)
        if stop:
            os.kill(pid, signal.SIGSTOP)
            time.sleep(3)
            os.kill(pid, signal.SIGCONT)
        ptrace(DETACH)
        [x.join() for x in g]
        time.sleep(1)
        got = changes(n)
        assert got and "high" in got[-1] + got[0], ("会话线程被按住没有报过载", stop, got, d("show status load").text)
        t.rec("按住会话线程" + (",再停住整个进程" if stop else "") + ":报了几次过载、头一次", (len(got), got[0].split("> ", 1)[-1]))
        print("按住会话线程", "再停住整个进程" if stop else "", got)
