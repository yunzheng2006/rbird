"""平静了一阵(监视线程睡着)之后,对端突然以最快速度灌进许多各带大属性的路由,内存一下子冲到上限:
级别要照样及时升上去,不能因为睡着而晚。只跑 rbird;拿不睡的版本跑同一个用例作对照。

从组里的用量过某一档的界线,到日志里报出那一档,量中间隔了多久。日志是主线程写的,所以这是整条路的时延。"""
import importlib.util
import os
import re
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "cases"))
from common import head, link  # noqa: E402

COVERS = []
MIB, N, QUIET = int(os.environ.get("MIB", "160")), 300000, 13
CONF = head() + """protocol bgp up { local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; passive; hold time 240; ipv4 { import all; export none; }; }
"""
# 报文先全部备好,叫了才发,发送本身不拖慢
FEED = r'''
import socket, struct, sys, time
N = int(sys.argv[1])
msg = lambda t, b=b"": b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b
def ann(k):
    c = b"".join(struct.pack("!HH", k >> 8 & 65535, (k & 255) << 8 | i) for i in range(50))
    a = b"\x40\x01\x01\0" + b"\x40\x02\x06\x02\x01" + struct.pack("!I", 64501) + b"\x40\x03\x04\xc0\0\2\2" + b"\xc0\x08" + bytes([len(c)]) + c
    return msg(2, struct.pack("!HH", 0, len(a)) + a + struct.pack("!BI", 24, (20 << 24) + (k << 8))[:4])
all = b"".join(map(ann, range(N)))
s = socket.create_connection(("192.0.2.1", 179), 20, ("192.0.2.2", 0))
s.sendall(msg(1, struct.pack("!BHH", 4, 64501, 240) + socket.inet_aton("192.0.2.2") + b"\x0e\x02\x0c\x01\x04\0\x01\0\x01\x41\x04" + struct.pack("!I", 64501)) + msg(4))
for _ in range(2):
    hdr = b""
    while len(hdr) < 19: hdr += s.recv(19 - len(hdr))
    need = struct.unpack_from("!H", hdr, 16)[0]
    while len(hdr) < need: hdr += s.recv(need - len(hdr))
print("up", flush=True); sys.stdin.readline()
try:
    s.sendall(all); print("sent", flush=True)
except OSError as e: print("断了", e, flush=True)
sys.stdin.readline()
'''
LEVELS = ("elevated", "high", "critical")


def run(t):
    import lab

    sp = importlib.util.spec_from_file_location("oomcase", os.path.join(HERE, "../cases/load/oom.case.py"))
    oom = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(oom)
    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24"], ["192.0.2.2/24"])
    g = oom.Group("burst")
    g.put("memory.max", str(MIB << 20))
    d = g.start(a, lambda: t.dut(a, CONF))
    pid = d.pid()
    f = subprocess.Popen(["nsenter", "-t", str(b.p.pid), "-n", "python3", "-c", FEED, str(N)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        assert f.stdout.readline() == "up\n"
        tid = next(x for x in os.listdir(f"/proc/{pid}/task") if open(f"/proc/{pid}/task/{x}/comm").read() == "pressure\n")
        turns = lambda: int(re.search(r"^voluntary_ctxt_switches:\s*(\d+)", open(f"/proc/{pid}/task/{tid}/status").read(), re.M)[1])
        time.sleep(QUIET)
        n = turns()
        time.sleep(3)
        print(f"灌之前 3 秒,监视线程醒 {turns() - n} 次", flush=True)
        max_b = MIB << 20
        cross, told, use, stop = {}, {}, [], threading.Event()

        def watch():
            at, buf = os.path.getsize(d.log_path), ""
            log = open(d.log_path)
            log.seek(at)
            while not stop.is_set():
                now = time.monotonic()
                try:
                    # 和程序同一口径:组的用量、进程自己的常驻加换出,取大的(后者含未必记在组上的程序文件页)
                    st = open(f"/proc/{pid}/status").read()
                    own = sum(int(x) for x in re.findall(r"^Vm(?:RSS|Swap):\s+(\d+)", st, re.M)) * 1024
                    u = max(int(g.get("memory.current")), own)
                except (OSError, ValueError):
                    break
                use.append((now, u))
                for lv, p in zip(LEVELS, (700, 850, 950)):
                    if u * 1000 >= max_b * p:
                        cross.setdefault(lv, now)
                buf += log.read()
                for m in re.finditer(r"Load level (\w+): memory (\w+)", buf):
                    # 一下跳过几档时,低的几档也算报了
                    if m[2] in LEVELS:
                        for lv in LEVELS[:LEVELS.index(m[2]) + 1]:
                            told.setdefault(lv, now)
                buf = buf[buf.rfind("\n") + 1:]
                time.sleep(0.005)

        w = threading.Thread(target=watch)
        w.start()
        t0 = time.monotonic()
        f.stdin.write("go\n")
        f.stdin.flush()
        while time.monotonic() - t0 < 25 and oom.alive(pid):
            time.sleep(0.05)
        end, live = time.monotonic(), oom.alive(pid)
        time.sleep(0.3)
        stop.set()
        w.join()
        late = {lv: None if lv not in cross else round((told[lv] - cross[lv]) * 1000) if lv in told else "没报" for lv in LEVELS}
        print(f"上限 {MIB} MiB:{'25 秒后还活着' if live else f'{end - t0:.2f} 秒时被杀'},用量最高 {max(u for _, u in use) >> 20} MiB;"
              f"从开始灌到过各档界线(毫秒){ {k: round((v - t0) * 1000) for k, v in cross.items()} };过线到报出(毫秒){late}", flush=True)
        assert "elevated" in cross, "内存没冲上去,这次不算"
        # 不睡的版本每 0.2 秒看一次;多给主线程写日志一点
        bad = {k: v for k, v in late.items() if v is not None and (v == "没报" or v > 500)}
        # 过线后马上就被杀的,来不及报不算晚
        bad = {k: v for k, v in bad.items() if not (v == "没报" and not live and end - cross[k] < 0.5)}
        assert not bad, bad
    finally:
        f.kill()
        for x in g.get("cgroup.procs").split():
            os.kill(int(x), 9)
        g.close()
