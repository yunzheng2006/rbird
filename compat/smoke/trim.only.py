"""撤掉一大半路由之后,空出来的内存多久还给系统、还回多少。灌 30 万条各带大属性的,撤掉八成,静止 25 秒,来两轮;
第二轮之前先平静一阵,让监视线程睡着。只跑 rbird;拿别的版本跑同一个用例作对照。"""
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cases"))
from common import head, link  # noqa: E402

COVERS = []
N, KEEP = 300000, 60000
CONF = head() + """protocol bgp up { local 192.0.2.1 as 64500; neighbor 192.0.2.2 as 64501; passive; hold time 240; ipv4 { import all; export none; }; }
"""
# 每收到一行 add / del 就做一遍,全交给内核后回一行
FEED = r'''
import socket, struct, sys, threading, time
N, KEEP = int(sys.argv[1]), int(sys.argv[2])
msg = lambda t, b=b"": b"\xff" * 16 + struct.pack("!HB", 19 + len(b), t) + b
net = lambda k: struct.pack("!BI", 24, (20 << 24) + (k << 8))[:4]
def ann(k):
    c = b"".join(struct.pack("!HH", k >> 8 & 65535, (k & 255) << 8 | i) for i in range(50))
    a = b"\x40\x01\x01\0" + b"\x40\x02\x06\x02\x01" + struct.pack("!I", 64501) + b"\x40\x03\x04\xc0\0\2\2" + b"\xc0\x08" + bytes([len(c)]) + c
    return msg(2, struct.pack("!HH", 0, len(a)) + a + net(k))
def wd(a, b):
    n = b"".join(map(net, range(a, b)))
    return msg(2, struct.pack("!H", len(n)) + n + b"\0\0")
add = b"".join(map(ann, range(KEEP, N))); first = b"".join(map(ann, range(KEEP)))
rm = b"".join(wd(i, min(N, i + 500)) for i in range(KEEP, N, 500))
s = socket.create_connection(("192.0.2.1", 179), 20, ("192.0.2.2", 0))
s.sendall(msg(1, struct.pack("!BHH", 4, 64501, 240) + socket.inet_aton("192.0.2.2") + b"\x0e\x02\x0c\x01\x04\0\x01\0\x01\x41\x04" + struct.pack("!I", 64501)) + msg(4))
for _ in range(2):
    hdr = b""
    while len(hdr) < 19: hdr += s.recv(19 - len(hdr))
    need = struct.unpack_from("!H", hdr, 16)[0]
    while len(hdr) < need: hdr += s.recv(need - len(hdr))
s.sendall(first); print("up", flush=True)
for l in sys.stdin:
    s.sendall(add if l.strip() == "add" else rm); print("ok", flush=True)
'''


def run(t):
    import lab

    a, b = t.lab.node("a"), t.lab.node("b")
    link(a, b, "eth0", "eth0", ["192.0.2.1/24"], ["192.0.2.2/24"])
    d = t.dut(a, CONF)
    pid = d.pid()
    f = subprocess.Popen(["nsenter", "-t", str(b.p.pid), "-n", "python3", "-c", FEED, str(N), str(KEEP)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    rss = lambda: int(re.search(r"VmRSS:\s+(\d+)", open(f"/proc/{pid}/status").read())[1]) / 1024
    count = lambda: int(re.search(r"^\d{4}[- ](\d+) of", d("show route count").raw, re.M)[1])

    def tell(x):
        f.stdin.write(x + "\n")
        f.stdin.flush()
        assert f.stdout.readline() == "ok\n"

    try:
        assert f.stdout.readline() == "up\n"
        for k in (1, 2):
            tell("add")
            lab.wait_until("灌齐", lambda: count() == N, 60, 0.3)
            time.sleep(4 if k == 1 else 15)
            full = rss()
            tell("del")
            lab.wait_until("撤完", lambda: count() == KEEP, 60, 0.1)
            t0, at, v = time.monotonic(), rss(), []
            while time.monotonic() - t0 < 25:
                v.append((time.monotonic() - t0, rss()))
                time.sleep(0.05)
            end = v[-1][1]
            # 掉下去一大步的时刻
            when = next((x for x, y in v if y < (at + end) / 2), None) if at - end > 5 else None
            print(f"第 {k} 轮:灌满 {full:.0f} MiB,撤完那一刻 {at:.0f},25 秒后 {end:.0f};撤完后 {'没有还' if when is None else f'{when:.1f} 秒时还掉'}", flush=True)
            assert full - end > (full - 10) * 0.4, "撤掉八成,常驻没少四成"
    finally:
        f.kill()
